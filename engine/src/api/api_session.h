#pragma once

// Internal session state shared by the facade translation units
// (api_scan.cpp scan lifecycle, api_recovery.cpp recovery gate). Not
// installed, not part of the public ABI — the public surface is
// include/byteback_api.h. Must stay POSIX-compilable
// (engine/scripts/posix-syntax-check.sh).

#include "byteback_api.h"
#include "byteback_db.h"
#include "byteback_io.h"
#include "fs/raid_detect.h"
#include "fs/virtual_raid.h"
#include "scan_coordinator.h"
#include "scan_progress.h"
#include "scan/dedup_index.h"
#include "forensic/audit_logger.h"
#include "fs/volume_identity.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

struct sqlite3;

// In-memory identity of the physical media bound at scan start. The id
// string itself (\\.\PhysicalDriveN) is positional and can change meaning
// across removal/re-enumeration, so resume/recovery compare this snapshot
// before re-resolving that string. Phase 2 has no cross-restart scan-adopt
// API; when one is added this identity must become scan-db durable rather
// than session-local.
struct PhysicalMediaIdentity {
    bool captured = false;
    std::string model;
    std::string serial;
    uint64_t sizeBytes = 0;
    uint32_t sectorSize = 0;
    std::vector<byteback::VolumeIdentity> volumes;
};

struct bb_scan_session {
    // Options copied at create; the caller keeps ownership of the originals.
    std::string sourceId;
    bool deep = false;
    std::string dbPath;
    // Unlock: the secret lives only until bb_scan_start unlocks the source.
    // fvek is the unlocked reader; legs, recovery and previews copy its key.
    int unlockKind = 0;
    std::string unlockSecret;
    std::shared_ptr<byteback::DiskReader> fvek;
    // RAID set assembled at create time from "raid:<image>|<image>..."; scanned as the "raid" drive path.
    std::shared_ptr<byteback::VirtualVolume> raid;
    int64_t unlockPayloadSector = -1; // LUKS payload start; -1 when not LUKS
    uint64_t unlockSizeSectors = 0;
    int64_t partitionStartSector = -1; // optional explicit partition scan start
    uint64_t partitionSizeSectors = 0;
    std::string runtimeImagePath;      // optional on-the-fly sparse cache image path
    int thermalMaxTempC = 0;           // 0 = disabled; 45..90 C auto-pause threshold
    std::atomic<bool> holdsScanSlot{false};

    byteback::MetadataStore store;
    byteback::ScanCoordinator coordinator;
    byteback::DedupIndex dedup;

    bb_progress_cb progCb = nullptr;
    bb_result_cb resCb = nullptr;
    bb_scan_event_cb eventCb = nullptr;
    void* user = nullptr;

    enum State : int {
        StateCreated = 0, // never started
        StateRunning = 1, // scan thread live or checkpoint-stop in flight
        StatePaused  = 2, // checkpoint-stop finished, resumable
        StateFinished = 3 // terminal: complete, cancelled, or failed
    };
    std::atomic<int> state{StateCreated};
    // Serializes complete public lifecycle operations (start/pause/cancel/
    // resume) against one another. Held for the whole facade call: resume's
    // old-leg join, preparation and commit are one serialized operation, so
    // a concurrent caller can neither join the same std::thread nor stop a
    // leg committed by another caller. This mutex is needed in addition to
    // lifecycleMu because lifecycleMu can never be held across that join —
    // the scan worker takes lifecycleMu during pause finalization, so doing
    // so would self-deadlock. Lock order is lifecycleOpMu -> lifecycleMu;
    // the worker never touches lifecycleOpMu, so resume can wait for it in
    // the join while the worker still reaches its lifecycleMu critical
    // section.
    std::mutex lifecycleOpMu;
    // Validates the individual state-machine transitions at their
    // linearization points:
    // - the worker's pause finalization decides running-vs-paused under it,
    //   so a cancel landing while PAUSED is emitted is recorded before the
    //   worker publishes Paused and becomes the serialized worker-emitted
    //   STOPPED instead of being lost;
    // - bb_scan_cancel and bb_scan_pause issue their stop requests under it,
    //   and bb_scan_start/bb_scan_resume hold it across their StateRunning
    //   publication + leg spawn, so a stop request can never be overwritten
    //   by ScanCoordinator::startScan's stop-flag reset inside leg startup;
    // - bb_scan_resume validates the resumable shape under it before the
    //   join attempt, then validates StatePaused continuously through
    //   preparation + commit, so a cancel that linearized first rejects the
    //   resume instead of being resurrected.
    // Never held across a scan-thread join; lifecycleOpMu supplies caller
    // serialization around that wait instead.
    std::mutex lifecycleMu;
    std::atomic<bool> pauseRequested{false};
    std::atomic<bool> cancelRequested{false};
    // Test-only interleaving gate for bb_scan_resume, patterned on the
    // ScanCoordinator setParallelCarveWorkers hook: 0 inert (production
    // value — costs one atomic load in a cold path), 1 armed, 2 entered,
    // 3 release. Never set outside tests; internal headers are required to
    // reach it.
    std::atomic<int> testResumeCommitGate{0};
    // Test-only resume interleaving hook. Phase 1 fires after the entry state
    // checks and before the prior leg is joined; phase 2 fires after a new
    // leg successfully spawns. Empty in production. Tests install it before
    // starting concurrent callers and never mutate it while calls are live.
    std::function<void(int)> testResumeHook;

    int64_t scanId = -1;
    uint64_t sectorSize = 512;
    PhysicalMediaIdentity mediaIdentity;

    // Resume cursor, fed by the engine checkpoint callback and progress.
    std::atomic<bool> checkpointMeta{false};
    std::atomic<uint64_t> checkpointCarve{0};
    std::atomic<uint64_t> lastScanned{0};
    std::atomic<uint32_t> filesFound{0};
    std::atomic<bool> dbFlushFailed{false};
    std::atomic<bool> clearRecordsOnFirstFile{false};
    std::atomic<bool> checkpointPending{false};

    // Scan-thread-only state (no concurrency — see api_scan.cpp header
    // comment).
    std::vector<byteback::FileRecord> fileBuffer;
    // Entries staged in parallel with fileBuffer (same ordering): a result
    // entry cannot stream before its row exists, because bb_file_entry
    // carries the row id as the recovery identity. At each files flush the
    // inserted rowids zip onto the staged entries and they stream.
    std::vector<bb_file_entry> pendingEntries;
    std::vector<byteback::TimelineEvent> timelineBuffer;
    std::vector<bb_file_entry> resultBatch;
    // High-watermark of files.id zipped into entries. AUTOINCREMENT rowids
    // are never reused — not even across the clearScanRecords of a metadata
    // resume — so the watermark stays valid for the session's lifetime.
    int64_t lastFileRowId = 0;
    std::chrono::steady_clock::time_point lastDbProgress{};
    std::chrono::steady_clock::time_point lastCheckpointWrite{};
    std::chrono::steady_clock::time_point lastProgCb{};
    bool totalSectorsSet = false;

    // Recovery worker (api_recovery.cpp). One recovery batch at a time per
    // session: recoverMu serializes thread join/spawn between
    // bb_recover_files and bb_scan_destroy, recoverActive is the re-entry
    // flag the worker clears as its last action. bb_scan_destroy joins the
    // thread under the mutex, so no recovery callback outlives it.
    std::mutex recoverMu;
    std::thread recoverThread;
    std::atomic<bool> recoverActive{false};
    std::atomic<bool> recoverContinue{false};
    std::mutex recoverHashMu;
    std::unordered_map<uint64_t, std::pair<std::string, std::string>> recoveredHashes;

    // Audit binding (N1): one hash-chained log per scan db. Sessions on the
    // same db path share one logger through the keyed registry in
    // api_scan.cpp (the chain is single-writer by construction); sessions on
    // different db paths can never cross-write — the process-wide singleton
    // re-initialized per scan db could, because queued events drain into
    // whichever file is current at write time. Owned shared: the last
    // session using a db path shuts the logger down inside bb_scan_destroy.
    std::shared_ptr<forensic::AuditLogger> auditLogger;

    // RESET generation guard (N2): resolveMu serializes recovery id
    // resolution (api_recovery.cpp resolveIds) against the results-generation
    // reset in scanFileFound. The row clear happens inside this lock and
    // BB_SCAN_EVENT_RESET fires only after it, so a resolution either
    // completes before the clear (the rows were still valid — RESET had not
    // fired, the consumer could not know) or after it (the rows are gone and
    // resolution fails). resetWatermark is the highest scan-row id of the
    // dying generation, captured inside the same critical section; because
    // files.id is AUTOINCREMENT the replacement generation's ids are all
    // strictly greater, so any id at or below the watermark belongs to a
    // dead generation and resolution rejects it before touching the db.
    std::mutex resolveMu;
    uint64_t resetWatermark = 0;

    // Results generation for bb_query_files: bumped on every RESET, after the
    // dying generation's rows are cleared (see scanFileFound).
    std::atomic<uint32_t> resultsGeneration{0};
    // Set before the bump when a RESET clear fails: the rows of the dying
    // generation survive, so bb_query_files refuses every read from then on.
    std::atomic<bool> resetFailed{false};
    // Bad-sector telemetry recorded during the scan leg.
    // scanBadSectorsScratch is scan-worker-thread-only; snapshots copy into
    // badSectorLbas under badSectorMu on progress/finish.
    std::vector<uint64_t> scanBadSectorsScratch;
    std::mutex badSectorMu;
    uint64_t badSectorCount = 0;
    std::vector<uint64_t> badSectorLbas;

    // Read-only scan-db connection for bb_query_files. Opened on first use,
    // closed by bb_scan_destroy. queryMu guards only this handle; the query
    // path takes no lifecycle lock.
    std::mutex queryMu;
    sqlite3* queryDb = nullptr;
    std::atomic<bool> hideKnownOs{false};

    // Persistent cached reader & media-verify TTL for preview/prefix/range
    // reads (api_recovery.cpp). Guarded by previewMu; torn down cleanly in
    // bb_scan_destroy before the store closes.
    std::mutex previewMu;
    std::unique_ptr<byteback::DiskReader> previewReader;
    bool previewReaderBound = false;
    std::chrono::steady_clock::time_point lastPreviewMediaVerify{};
    uint64_t cachedPreviewFileId = 0;
    uint32_t cachedPreviewGen = UINT32_MAX;
    byteback::FileRecord cachedPreviewRec;

    ~bb_scan_session() {
        if (!unlockSecret.empty()) {
            volatile char* p = &unlockSecret[0];
            for (size_t i = 0; i < unlockSecret.size(); ++i) p[i] = 0;
            unlockSecret.clear();
        }
    }
};

namespace byteback::api {

// \\.\PhysicalDriveN (the bb_drive_info id form) or a bare number maps to a
// physical drive; anything else is an evidence image path. Volume device
// paths (\\.\X:) are not a facade source form — they fall into the image
// branch and fail cleanly in attachEvidenceImage. Defined in api_scan.cpp;
// shared with api_recovery.cpp, which re-derives the reader binding from the
// session source exactly like the scan legs do.
bool resolveSource(const std::string& sourceId, std::string& drivePath,
                   byteback::ScanTarget& target, int& driveIndex);

// Capture/compare physical-media identity for the positional PhysicalDriveN
// re-resolution guard. reader may be an already-open probe; when present its
// partition boot serials become part of the snapshot. The matcher fails
// closed unless either the device serial matches or at least one volume
// serial+size pair overlaps.
PhysicalMediaIdentity capturePhysicalMediaIdentity(int driveIndex, byteback::DiskReader* reader);
bool physicalMediaIdentityMatches(const PhysicalMediaIdentity& original,
                                  const PhysicalMediaIdentity& current);
// The session's source for reads: a RAID set resolves to the "raid" drive path with no drive index.
bool resolveScanSource(const bb_scan_session& session, std::string& drivePath, byteback::ScanTarget& target,
                       int& driveIndex);
bool verifySessionPhysicalMedia(const bb_scan_session& session, int driveIndex,
                                std::string& err);

// Process-wide NSRL lookup helpers exported from api_expert.cpp.
bool hasNsrlLoaded();
bool isNsrlKnownMd5(const char* md5Hex, size_t len);
bool isNsrlKnownMd5(const std::string& md5Hex);

} // namespace byteback::api
