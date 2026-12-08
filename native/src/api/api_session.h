#pragma once

// Internal session state shared by the facade translation units
// (api_scan.cpp scan lifecycle, api_recovery.cpp recovery gate). Not
// installed, not part of the public ABI — the public surface is
// include/byteback_api.h. Must stay POSIX-compilable
// (native/scripts/posix-syntax-check.sh).

#include "byteback_api.h"
#include "byteback_db.h"
#include "scan_coordinator.h"
#include "scan/dedup_index.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct bb_scan_session {
    // Options copied at create; the caller keeps ownership of the originals.
    std::string sourceId;
    bool deep = false;
    std::string dbPath;
    std::atomic<bool> holdsScanSlot{false};

    byteback::MetadataStore store;
    byteback::ScanCoordinator coordinator;
    byteback::DedupIndex dedup;

    bb_progress_cb progCb = nullptr;
    bb_result_cb resCb = nullptr;
    void* user = nullptr;

    enum State : int {
        StateCreated = 0, // never started
        StateRunning = 1, // scan thread live or checkpoint-stop in flight
        StatePaused  = 2, // checkpoint-stop finished, resumable
        StateFinished = 3 // terminal: complete, cancelled, or failed
    };
    std::atomic<int> state{StateCreated};
    std::atomic<bool> pauseRequested{false};
    std::atomic<bool> cancelRequested{false};

    int64_t scanId = -1;
    uint64_t sectorSize = 512;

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
    std::vector<byteback::TimelineEvent> timelineBuffer;
    std::vector<bb_file_entry> resultBatch;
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

} // namespace byteback::api
