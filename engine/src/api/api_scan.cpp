// api_scan.cpp — scan lifecycle of the plain-C facade, wrapping
// ScanCoordinator. Mirrors the bridge scan pipeline (bridge_scan.cpp)
// without the N-API delivery machinery: records stream to the scan database
// in batches AND to the caller as marshalled bb_file_entry arrays, pause is
// the engine's checkpoint-stop model, and resume restarts the scan from the
// captured checkpoint inside the same session.
//
// Threading: ScanCoordinator emits every record/progress/checkpoint callback
// on its single scan thread (the parallel carve phase funnels emission
// through one consumer — see scan_coordinator.cpp), so the session's buffers
// are only ever touched by that thread, or by a caller thread after the scan
// thread is joined. bb_scan_destroy joins it; no callback outlives it.
#include "byteback_api.h"
#include "api_common.h"
#include "api_session.h"
#include "scan_coordinator.h"
#include "byteback_db.h"
#include "byteback_io.h"
#include "scan/dedup_index.h"
#include "recovery/path_util.h"
#include "forensic/audit_logger.h"
#include "fs/bitlocker_unlock.h"
#include "search/content_search.h"
#include "fs/luks.h"
#include "../../third_party/sqlite3.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace byteback::api {

namespace {
thread_local std::string g_error;
} // namespace

void setError(const std::string& msg) { g_error = msg; }
const char* errorSlot() { return g_error.c_str(); }

} // namespace byteback::api

namespace {

// Single-active-scan enforcement, mirroring the bridge's heavyOps
// serialization: scan phase/progress state in scan_coordinator.cpp is
// process-global (g_scanPhase, g_phaseCurrent, ...), so concurrent scans
// would interleave it. A session holds the slot only while its scan thread
// is alive — a checkpoint-stopped (paused) scan releases it exactly like the
// bridge releases the heavy op when a stopped scan tears down, and resume
// re-acquires it.
std::atomic<bool> g_facadeScanActive{false};

bool tryAcquireScanSlot() {
    bool expected = false;
    return g_facadeScanActive.compare_exchange_strong(expected, true);
}

// Audit logger registry, keyed by the canonical database file identity
// (N1): one hash-chained log per scan db. Sessions on the same db share one
// logger, so the chain stays single-writer even when sessions overlap in
// time; sessions on different dbs can never cross-write, which the
// process-wide AuditLogger singleton could not guarantee — re-initializing
// it per scan db rebinds the file while older sessions' queued events are
// still draining, and synchronous critical writers land in whichever file
// is current. The registry holds weak refs only: the last session using a
// db shuts the logger down inside bb_scan_destroy.
//
// The key is NOT the verbatim db_path string: the filesystem resolves
// aliases (slash variants, case variants on case-insensitive volumes,
// relative-vs-absolute spellings, junctions/symlinks, "/./" components) that
// verbatim keying would treat as distinct databases. Two logger objects
// writing one physical .audit.log each read the same tail hash in
// Initialize and then compute sibling next-hashes — the chain forks at the
// first interleaving. The db file always exists by the time the logger is
// requested (MetadataStore::open ran first), so std::filesystem::canonical
// resolves it.
// Slot states per key: the weak is LIVE (shareable), EXPIRED/non-empty or
// EMPTY (a deleter or an in-flight construction owns resolution — creators
// must wait), or the entry is ABSENT (no logger, safe to claim). Erasure is
// the "safe to reincarnate" signal and only ever happens after the dying
// logger's destructor has completed inside the registry mutex, so a
// creator that waits for absence can never Initialize while the previous
// logger is still draining. Every state transition notifies the CV.
std::mutex g_auditRegistryMu;
std::condition_variable g_auditRegistryCv;
std::unordered_map<std::string, std::weak_ptr<forensic::AuditLogger>> g_auditRegistry;

std::string auditKeyForDb(const std::string& dbPath) {
    std::error_code ec;
    const auto canon = std::filesystem::canonical(byteback::utf8Path(dbPath), ec);
    std::string key;
    if (!ec) {
        key = byteback::pathToUtf8(canon);
    } else {
        // Abnormal (the store opened this db moments ago): fall back to a
        // normalized absolute spelling — weaker aliasing resistance, but
        // never a key for the wrong database before the case fold below.
        const auto abs = std::filesystem::absolute(byteback::utf8Path(dbPath), ec);
        key = ec ? dbPath : byteback::pathToUtf8(abs.lexically_normal());
    }
#ifdef _WIN32
    // Default Windows volumes are case-insensitive and slash-agnostic, and
    // canonical() does not fold case: fold both so case/slash variants of
    // one file share the logger. shortcut: NTFS per-directory case
    // sensitivity (fsutil setCaseSensitiveInfo) can make a case-folded pair
    // two genuinely distinct files, which this fold would incorrectly merge
    // into one chain — accepted limitation, upgrade to an OS file identity
    // (volume serial + file index) if that configuration matters in
    // practice. The fold direction was chosen because the chain fork it
    // prevents on ordinary volumes is the far worse failure.
    for (char& c : key) {
        if (c == '/') c = '\\';
        c = byteback::api::asciiLower(c);
    }
#endif
    return key;
}

// Deleter for registry-managed loggers. Destruction ordering is the whole
// point: the destructor (Shutdown — drain, join, close) runs to completion
// INSIDE the registry mutex and BEFORE the entry is erased, so entry
// absence is a guarantee that no writer of the previous generation still
// exists. The erase is conditioned on the entry being expired: a live
// entry would belong to a logger whose strong refs have not run out, which
// cannot be this one. Erase-on-death also bounds registry memory to live
// sessions. The notify wakes creators waiting for reincarnation safety.
// const&: shared_ptr deleters must not throw, and copying the key string
// inside the deleter could allocate — the copy happens once at capture time
// instead, inside the claim-canceling try in auditLoggerForDb.
void auditLoggerDelete(const std::string& key, forensic::AuditLogger* dying) {
    {
        std::lock_guard<std::mutex> registryLock(g_auditRegistryMu);
        delete dying;
        const auto it = g_auditRegistry.find(key);
        if (it != g_auditRegistry.end() && it->second.expired())
            g_auditRegistry.erase(it);
    }
    g_auditRegistryCv.notify_all();
}

std::shared_ptr<forensic::AuditLogger> auditLoggerForDb(const std::string& dbPath) {
    const std::string key = auditKeyForDb(dbPath) + ".audit.log";
    std::unique_lock<std::mutex> lock(g_auditRegistryMu);
    for (;;) {
        const auto it = g_auditRegistry.find(key);
        if (it == g_auditRegistry.end()) break;
        if (std::shared_ptr<forensic::AuditLogger> live = it->second.lock())
            return live;
        // The entry is expired or empty: either the last reference already
        // dropped and its deleter is in flight (it will erase + notify when
        // destruction is complete), or another creator is mid-construction
        // (it will publish or erase + notify). Constructing now would read
        // the chain tail before the dying logger's final entries drain —
        // the stale-tail fork — so wait for the resolution instead.
        g_auditRegistryCv.wait(lock);
    }
    // Claim the key with an empty weak: other creators read it as
    // resolution-in-progress and wait. Construction and Initialize run
    // OUTSIDE the registry mutex — if anything throws here the custom
    // deleter can fire (shared_ptr control-block failure) or not fire, but
    // it never re-enters a mutex this thread still holds.
    g_auditRegistry[key] = {};
    lock.unlock();

    // Exception-safety of the claim critical path: every allocation needed
    // between the claim and the ownership transfer happens inside this try,
    // so any throw lands in the catch, which cancels the claim and wakes
    // the waiters — the claimed slot can never be orphaned into a permanent
    // wait. (Allocation injection is impractical to test black-box; the
    // guarantee is structural — enumerate the operations: keyHolder
    // construction, new, Initialize, the path concatenation inside
    // Initialize's argument, and nothing else throwing remains outside.)
    std::shared_ptr<const std::string> keyHolder;
    forensic::AuditLogger* raw = nullptr;
    try {
        keyHolder = std::make_shared<const std::string>(key);
        raw = new forensic::AuditLogger();
        raw->Initialize(dbPath + ".audit.log");
    } catch (...) {
        delete raw;
        lock.lock();
        g_auditRegistry.erase(key);
        lock.unlock();
        g_auditRegistryCv.notify_all();
        throw;
    }
    // The lambda captures the key through the shared_ptr, so copying the
    // lambda into the control block is noexcept. The only fallible step
    // left is the control-block allocation itself, and a throw there
    // invokes the deleter by the shared_ptr contract — which erases the
    // (empty, expired) claim, deletes the object, and notifies.
    std::shared_ptr<forensic::AuditLogger> fresh(
        raw, [keyHolder](forensic::AuditLogger* dying) { auditLoggerDelete(*keyHolder, dying); });

    lock.lock();
    g_auditRegistry[key] = fresh;
    lock.unlock();
    g_auditRegistryCv.notify_all();
    return fresh;
}

} // namespace

// struct bb_scan_session lives in api_session.h — shared with
// api_recovery.cpp, which extends it with the recovery worker state.

namespace {

using byteback::api::asciiLower;
using byteback::api::copyTruncated;
using byteback::api::setError;

// No numeric file-type id exists in scan results: the carver's signature id
// (FileSignature.id / ActiveCarve.sigId) is internal to the carve state
// machine and is never stamped on FileRecord — what crosses the scan
// boundary is the subtype-resolved extension and the category. type_tag is
// therefore FNV-1a of a normalized type key: the lowercased extension
// without its leading dot when present (so "jpg" from metadata and ".jpg"
// from the carver hash alike — the tag is stable across scan sources and
// unique per type up to hash collision), falling back to the category for
// extension-less records. The key namespaces are prefixed so an extension
// can never collide with a category.
uint32_t typeTagOf(const byteback::FileRecord& fr) {
    std::string key;
    if (!fr.extension.empty()) {
        key = "ext:";
        for (const char c : fr.extension) {
            if (c == '.' && key.size() == 4) continue; // strip one leading dot
            key.push_back(asciiLower(c));
        }
    } else {
        key = "cat:" + fr.category;
    }
    uint32_t h = 2166136261u;
    for (const unsigned char c : key) {
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

void marshalEntry(bb_file_entry& out, const byteback::FileRecord& fr) {
    copyTruncated(out.path, sizeof(out.path), fr.path);
    copyTruncated(out.name, sizeof(out.name), fr.name);
    out.size_bytes = fr.sizeBytes;
    // confidence_tier mirrors the renderer's triage mapping
    // (results-view-utils.ts confidenceTier): >=80 good(2), >=50 fair(1),
    // everything below — including 0/unknown — poor(0).
    out.confidence_tier = fr.confidence >= 80 ? 2 : fr.confidence >= 50 ? 1 : 0;
    out.type_tag = typeTagOf(fr);
}

std::string columnText(sqlite3_stmt* stmt, int col) {
    const char* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, col));
    return text ? std::string(text, static_cast<size_t>(sqlite3_column_bytes(stmt, col)))
                : std::string();
}

// One keyset page of a scan's rows, marshalled through marshalEntry — the same
// conversion the streaming path uses. Returns false with the error slot set.
bool queryFilePage(sqlite3* db, int64_t scanId, uint64_t afterFileId, uint32_t limit,
                   bb_file_entry* out, uint32_t& n) {
    n = 0;
    // No row id exceeds int64: a larger cursor cannot have a successor.
    if (afterFileId > static_cast<uint64_t>(INT64_MAX)) return true;
    static const char kSql[] =
        "SELECT id, name, path, size_bytes, confidence, extension, category "
        "FROM files WHERE scan_id = ? AND id > ? ORDER BY id LIMIT ?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, kSql, -1, &stmt, nullptr) != SQLITE_OK) {
        setError(std::string("bb_query_files: ") + sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return false;
    }
    sqlite3_bind_int64(stmt, 1, scanId);
    sqlite3_bind_int64(stmt, 2, static_cast<sqlite3_int64>(afterFileId));
    sqlite3_bind_int64(stmt, 3, limit);
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        byteback::FileRecord rec;
        rec.id = sqlite3_column_int64(stmt, 0);
        rec.name = columnText(stmt, 1);
        rec.path = columnText(stmt, 2);
        rec.sizeBytes = static_cast<uint64_t>(sqlite3_column_int64(stmt, 3));
        rec.confidence = sqlite3_column_int(stmt, 4);
        rec.extension = columnText(stmt, 5);
        rec.category = columnText(stmt, 6);
        out[n] = bb_file_entry{};
        marshalEntry(out[n], rec);
        out[n].file_id = static_cast<uint64_t>(rec.id);
        ++n;
    }
    if (rc != SQLITE_DONE) setError(std::string("bb_query_files: ") + sqlite3_errmsg(db));
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

void fireResults(bb_scan_session* s, const bb_file_entry* batch, uint32_t count) {
    if (!s->resCb) return;
    try {
        s->resCb(batch, count, s->user);
    } catch (...) {
        // A throwing user callback must not corrupt scan state; the scan db
        // rows are already written independently of callback delivery.
    }
}

void fireProgress(bb_scan_session* s, const bb_scan_progress& p) {
    if (!s->progCb) return;
    try {
        s->progCb(&p, s->user);
    } catch (...) {
    }
}

void fireEvent(bb_scan_session* s, bb_scan_event_kind kind, const char* error) {
    if (!s->eventCb) return;
    try {
        s->eventCb(kind, error ? error : "", s->user);
    } catch (...) {
    }
}

// ---- scan db batching (mirror of bridge_scan.cpp flush helpers) ----

void flushResultBatch(bb_scan_session* s);

bool flushFiles(bb_scan_session* s) {
    if (s->fileBuffer.empty()) return true;
    const size_t count = s->fileBuffer.size();
    if (!s->store.insertFilesBatch(s->scanId, s->fileBuffer)) {
        s->dbFlushFailed.store(true);
        return false;
    }
    s->fileBuffer.clear();
    if (s->pendingEntries.empty()) return true;

    // The rows exist now, so their ids can zip onto the staged entries:
    // bb_file_entry.file_id is the scan-db row id, the recovery identity.
    // id order is insertion order (AUTOINCREMENT), so the positional zip is
    // exact. A count mismatch means the db contract broke — fail the scan
    // rather than stream entries whose ids recover the wrong file.
    const std::vector<int64_t> ids = s->store.getFileIdsAfter(s->scanId, s->lastFileRowId);
    if (ids.size() != count) {
        s->dbFlushFailed.store(true);
        return false;
    }
    s->lastFileRowId = ids.back();
    for (size_t i = 0; i < count; ++i) {
        bb_file_entry entry = s->pendingEntries[i];
        entry.file_id = static_cast<uint64_t>(ids[i]);
        s->resultBatch.push_back(entry);
        if (s->resultBatch.size() >= 64) flushResultBatch(s);
    }
    s->pendingEntries.clear();
    return true;
}

bool flushTimeline(bb_scan_session* s) {
    if (s->timelineBuffer.empty()) return true;
    if (!s->store.appendTimelineEventsBatch(s->scanId, s->timelineBuffer)) {
        s->dbFlushFailed.store(true);
        return false;
    }
    s->timelineBuffer.clear();
    return true;
}

void flushResultBatch(bb_scan_session* s) {
    if (s->resultBatch.empty()) return;
    // The payload array is engine-owned for the duration of the callback;
    // fireResults copies nothing but the contract only covers the call.
    fireResults(s, s->resultBatch.data(), static_cast<uint32_t>(s->resultBatch.size()));
    s->resultBatch.clear();
}

// The stored checkpoint must never be ahead of the stored records: rows
// still buffered when the scan stops would be skipped by a resume.
void writeCheckpoint(bb_scan_session* s, bool force) {
    const auto now = std::chrono::steady_clock::now();
    if (!force && now - s->lastCheckpointWrite < std::chrono::seconds(1)) return;
    if (!flushFiles(s) || !flushTimeline(s)) {
        s->coordinator.requestStop();
        return;
    }
    if (!s->checkpointPending.exchange(false)) return;
    s->lastCheckpointWrite = now;
    s->store.updateScanCheckpoint(s->scanId, s->checkpointMeta.load(), s->checkpointCarve.load());
}

// ---- engine callback wiring (all run on the scan thread) ----

void scanFileFound(bb_scan_session* s, const byteback::FileRecord& fr) {
    if (s->clearRecordsOnFirstFile.exchange(false)) {
        // Metadata-incomplete resume re-walks the tables: the old generation's
        // rows are cleared here and everything re-streams with new rowids.
        // RESET tells the consumer to drop every entry streamed so far —
        // the re-stream is a replacement, so nothing is ever duplicated in
        // consumer state (I2), and the old ids die with their rows.
        //
        // Generation guard (N2): the watermark and the row clear are atomic
        // against recovery resolution through resolveMu, and RESET fires only
        // after the boundary is in place — so no recovery call that races the
        // reset can resolve pre-reset rows: resolution either completed before
        // the clear (the consumer could not yet know the ids were dead) or it
        // starts after and fails the generation check. The watermark is the
        // zipped-id high-watermark: every scan-row id this generation exposed
        // is at or below it, and AUTOINCREMENT guarantees every replacement id
        // is above it.
        bool cleared = false;
        {
            std::lock_guard<std::mutex> lock(s->resolveMu);
            s->resetWatermark = static_cast<uint64_t>(s->lastFileRowId);
            cleared = s->store.clearScanRecords(s->scanId);
        }
        // Bumped after the clear commits and before RESET fires: a query that
        // reads the new generation can only see the cleared rows. A failed
        // clear still bumps, but resetFailed is set first, so no page is served
        // under a generation whose clear did not complete.
        if (!cleared) s->resetFailed.store(true);
        s->resultsGeneration.fetch_add(1);
        fireEvent(s, BB_SCAN_EVENT_RESET, "");
        if (!cleared) {
            s->dbFlushFailed.store(true);
            s->coordinator.requestStop();
            return;
        }
    }
    // USN journal records are timeline events, not files; logfile hints are
    // discovery noise. Routing mirrors the bridge exactly.
    if (fr.source == "usn_journal") {
        byteback::TimelineEvent ev;
        ev.scanId = s->scanId;
        ev.timestamp = fr.createdAt;
        ev.mftRef = fr.parentId > 0 ? static_cast<uint64_t>(fr.parentId) : 0;
        ev.source = "usn_journal";
        ev.fileName = fr.name;
        const uint32_t reason = static_cast<uint32_t>(fr.status);
        if (reason & 0x00000002)      ev.eventType = "delete";
        else if (reason & 0x00010000) ev.eventType = "rename_old";
        else if (reason & 0x00020000) ev.eventType = "rename_new";
        else if (reason & 0x00000010) ev.eventType = "truncate";
        else if (reason & 0x00000008) ev.eventType = "extend";
        else if (reason & 0x00000004) ev.eventType = "overwrite";
        else if (reason & 0x00000001) ev.eventType = "create";
        else                          ev.eventType = "touch";
        s->timelineBuffer.push_back(std::move(ev));
        if (s->timelineBuffer.size() >= 500 && !flushTimeline(s)) {
            s->coordinator.requestStop();
        }
        return;
    }
    if (fr.source == "ntfs_logfile" || fr.source == "ntfs_logfile_restart") {
        return;
    }

    // A resumed carve re-reads the span behind its checkpoint: files found
    // again must not double-enter results or the db.
    if (s->dedup.isStoredCarve(fr)) return;

    byteback::FileRecord out = fr;
    s->dedup.observe(out);
    s->dedup.markDuplicate(out);

    s->fileBuffer.push_back(out);
    s->filesFound.fetch_add(1, std::memory_order_relaxed);

    if (s->resCb) {
        // Stage, don't stream: the entry's file_id is its scan-db rowid,
        // which does not exist until the rows flush. The zip happens in
        // flushFiles.
        bb_file_entry entry{};
        marshalEntry(entry, out);
        s->pendingEntries.push_back(entry);
    }

    // The flush must follow entry staging: flushFiles zips one pending entry
    // per buffered file, so a flush firing before this file's entry is
    // staged (exactly the 500th-file boundary) would index past the end of
    // pendingEntries.
    if (s->fileBuffer.size() >= 500 && !flushFiles(s)) {
        s->coordinator.requestStop();
        return;
    }
}

void scanProgress(bb_scan_session* s, uint64_t current, uint64_t total) {
    s->lastScanned.store(current, std::memory_order_relaxed);
    const auto now = std::chrono::steady_clock::now();
    if (total > 0 && !s->totalSectorsSet) {
        s->totalSectorsSet = true;
        s->store.setScanTotalSectors(s->scanId, total);
    }
    if (current == total ||
        now - s->lastDbProgress >= std::chrono::milliseconds(500)) {
        s->store.updateScanProgress(s->scanId, current);
        s->lastDbProgress = now;
    }

    // Caller-visible progress is throttled like the bridge UI feed; the
    // completion tick (current == total) is never dropped.
    if (!s->progCb) return;
    if (current != total && now - s->lastProgCb < std::chrono::milliseconds(250)) return;
    s->lastProgCb = now;

    bb_scan_progress p{};
    p.bytes_scanned = current * s->sectorSize;
    p.bytes_total = total * s->sectorSize;
    p.files_found = s->filesFound.load(std::memory_order_relaxed);
    fireProgress(s, p);
}

void scanCheckpoint(bb_scan_session* s, bool metadataComplete, uint64_t carveResumeSector) {
    const bool metaChanged = s->checkpointMeta.exchange(metadataComplete) != metadataComplete;
    s->checkpointCarve.store(carveResumeSector);
    s->checkpointPending.store(true);
    writeCheckpoint(s, metaChanged);
}

void releaseScanSlot(bb_scan_session* s) {
    if (s->holdsScanSlot.exchange(false)) {
        g_facadeScanActive.store(false, std::memory_order_release);
    }
}

void scanFinished(bb_scan_session* s, int status) {
    if (!flushFiles(s) || !flushTimeline(s)) status = 3;
    if (s->dbFlushFailed.load(std::memory_order_relaxed)) status = 3;
    if (status != 3 && s->checkpointPending.exchange(false)) {
        s->store.updateScanCheckpoint(s->scanId, s->checkpointMeta.load(), s->checkpointCarve.load());
    }
    s->store.updateScanProgress(s->scanId, s->lastScanned.load(std::memory_order_relaxed));

    // Every remaining record reaches the caller before the session flips
    // terminal, so resume/destroy can never strand undelivered results.
    flushResultBatch(s);

    // status: 1=complete 2=stopped 3=failed. A pause-requested stop mirrors
    // bridge_scan.cpp flushScanToDb exactly: stopped mid-scan — after first
    // progress, before the last sector — is paused(4) for ANY scan type,
    // quick included (the bridge then rejects the quick-scan resume; so does
    // bb_scan_resume). bb_scan_cancel stays terminal at stopped(2): it is a
    // facade-only concept with no bridge equivalent, and cancel wins over an
    // in-flight pause because it is the terminal intent.
    int dbStatus = status;
    if (status == 2) {
        const uint64_t scanned = s->lastScanned.load(std::memory_order_relaxed);
        const uint64_t total = s->store.getScanState(s->scanId).totalSectors;
        if (s->pauseRequested.load() && !s->cancelRequested.load() &&
            total > 0 && scanned > 0 && scanned < total) {
            dbStatus = 4;
        }
    }
    s->store.completeScan(s->scanId, dbStatus);
    // I5-lite: lifecycle audit parity with the bridge — the scan's terminal
    // transition is a forensic event. Per-db binding: the session's own
    // keyed logger, so the event lands in this scan db's chain regardless of
    // what other sessions do (N1).
    s->auditLogger->LogEvent(
        "SCAN_END | scanId=" + std::to_string(s->scanId) + " | status=" + std::to_string(dbStatus));

    // PAUSED is special: publishing StatePaused before the event would let
    // bb_scan_cancel emit STOPPED concurrently with — or even before — the
    // PAUSED callback. Emit PAUSED while the session is still running, then
    // linearize the final state against cancel. A cancel that landed during
    // pause finalization is converted here and emitted by this same worker
    // after PAUSED, preserving one serialized lifecycle order.
    if (dbStatus == 4) {
        fireEvent(s, BB_SCAN_EVENT_PAUSED, "");
        bool cancelAfterPause = false;
        bool validTransition = false;
        {
            std::lock_guard<std::mutex> lock(s->lifecycleMu);
            // A live scan leg can finish only from Running. Paused ->
            // Finished belongs to the synchronous paused-cancel path, never
            // to this worker; validating that inside lifecycleMu keeps the
            // worker transition single-owner even if a future control path
            // is added.
            if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateRunning) {
                cancelAfterPause = s->cancelRequested.load(std::memory_order_acquire);
                s->state.store(cancelAfterPause ? bb_scan_session::StateFinished
                                                : bb_scan_session::StatePaused,
                               std::memory_order_release);
                validTransition = true;
            }
        }
        if (!validTransition) {
            releaseScanSlot(s);
            return;
        }
        if (cancelAfterPause) {
            s->store.completeScan(s->scanId, 2);
            // SCAN_END status=4 was already chained above; the conversion to
            // stopped(2) is a separate terminal transition and is chained as
            // such, so the forensic log represents the cancelled end state.
            s->auditLogger->LogEvent(
                "SCAN_CANCEL | scanId=" + std::to_string(s->scanId) + " | status=2");
            fireEvent(s, BB_SCAN_EVENT_STOPPED, "");
        }
    } else {
        // Terminal states are safe to publish before their event: no later
        // non-terminal lifecycle event exists for these outcomes, and every
        // result batch has already been delivered above.
        bool validTransition = false;
        {
            std::lock_guard<std::mutex> lock(s->lifecycleMu);
            if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateRunning) {
                s->state.store(bb_scan_session::StateFinished, std::memory_order_release);
                validTransition = true;
            }
        }
        if (!validTransition) {
            releaseScanSlot(s);
            return;
        }
        switch (dbStatus) {
        case 1: fireEvent(s, BB_SCAN_EVENT_COMPLETED, ""); break;
        case 2: fireEvent(s, BB_SCAN_EVENT_STOPPED, ""); break;
        default:
            fireEvent(s, BB_SCAN_EVENT_FAILED,
                      s->dbFlushFailed.load(std::memory_order_relaxed)
                          ? "scan database write failed" : "scan failed");
            break;
        }
    }

    // The scan thread of this leg is done — paused or terminal alike — so
    // the global scan slot frees here, mirroring the bridge releasing its
    // heavy op when a stopped scan tears down. bb_scan_resume re-acquires.
    releaseScanSlot(s);
}

// Opens the source and unlocks it with the session's secret. The unlocked reader
// stays on the session for the legs, recovery and previews. Returns false, with
// the facade error set, when the secret is wrong or the source does not match.
bool unlockSession(bb_scan_session* s) {
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveSource(s->sourceId, drivePath, target, driveIndex)) {
        setError("bb_scan_start: invalid source id: " + s->sourceId);
        return false;
    }
    auto reader = std::make_shared<byteback::DiskReader>();
    std::string err;
    const bool opened = !target.imagePath.empty() ? reader->attachEvidenceImage(target.imagePath, &err)
                                                   : reader->openDrive(driveIndex);
    if (!opened) {
        setError("bb_scan_start: cannot open the source to unlock it");
        return false;
    }
    if (s->unlockKind == BB_UNLOCK_LUKS1) {
        const byteback::LuksUnlockResult unlocked =
            byteback::unlockLuks1WithPassword(*reader, s->unlockSecret, 0);
        if (!unlocked.success || !byteback::applyLuksMasterKey(*reader, unlocked)) {
            setError("bb_scan_start: could not unlock the volume: check the passphrase");
            return false;
        }
        s->unlockPayloadSector = static_cast<int64_t>(unlocked.payloadOffsetBytes / 512);
        s->unlockSizeSectors = (reader->getDiskSize() - unlocked.payloadOffsetBytes) / 512;
    } else {
        const byteback::BitLockerUnlockResult unlocked =
            s->unlockKind == BB_UNLOCK_BITLOCKER_RECOVERY
                ? byteback::unlockBitLockerWithRecoveryPassword(*reader, s->unlockSecret, 0)
                : byteback::unlockBitLockerWithPassword(*reader, s->unlockSecret, 0);
        if (!unlocked.success || !reader->setXtsFvek(unlocked.fvek.data(), unlocked.fvek.size())) {
            setError("bb_scan_start: could not unlock the volume: check the password or recovery key");
            return false;
        }
    }
    s->fvek = std::move(reader);
    s->unlockSecret.clear();
    return true;
}

void startLeg(bb_scan_session* s, const std::string& drivePath, byteback::ScanTarget target) {
    // A LUKS container is scanned as the partition its payload forms, so the
    // filesystem walk starts at the payload and reads through the unlocked key.
    if (s->unlockPayloadSector >= 0) {
        target.partitionStartSector = s->unlockPayloadSector;
        target.partitionSizeSectors = s->unlockSizeSectors;
    }
    auto onFileFound = [s](const byteback::FileRecord& fr) { scanFileFound(s, fr); };
    auto onProgress = [s](uint64_t cur, uint64_t total) { scanProgress(s, cur, total); };
    auto onFinished = [s](int status) { scanFinished(s, status); };
    byteback::ScanCheckpointCallback onCheckpoint =
        [s](bool meta, uint64_t carve) { scanCheckpoint(s, meta, carve); };
    s->coordinator.startScan(drivePath, s->deep ? "deep" : "quick",
                             onFileFound, onProgress, nullptr, s->raid, onFinished,
                             s->fvek.get(), std::move(target), onCheckpoint);
}

} // namespace

namespace byteback::api {

namespace {

// ASCII case-insensitive prefix test — same discipline as asciiLower usage
// elsewhere in the facade.
bool startsWithNoCase(const std::string& s, const char* prefix) {
    for (size_t i = 0; prefix[i] != '\0'; ++i) {
        if (i >= s.size()) return false;
        if (asciiLower(s[i]) != asciiLower(prefix[i])) return false;
    }
    return true;
}

} // namespace

// See api_session.h for the contract comment. Device-namespace discipline
// (C1): the evidence guard's correctness depends on scan-source identity,
// not spelling. "\\?\PhysicalDriveN" is the extended-length alias of the
// same device object as "\\.\PhysicalDriveN" and scan-classifies as the
// drive. Every other NT device namespace form — GLOBALROOT, \Device\,
// \??\, volume-device spellings, malformed PhysicalDrive suffixes — is
// REJECTED outright: never image-classified, because image scans are
// exempt from the recovery overwrite guard and a device scan posing as an
// image scan makes overwriting evidence legal. Only regular-file spellings
// (plain paths, "\\?\X:\..." and "\\?\UNC\..." file forms) reach the image
// class; anything else carrying a device-namespace prefix fails closed.
//
// Slash normalization (C1 residual): Windows accepts forward slashes in
// these device namespace spellings — "//?/PhysicalDrive0", "//./PhysicalDrive0"
// and "//?/GLOBALROOT/Device/Harddisk0/DR0" resolve to the same device objects
// as their backslash forms (verified with read-only CreateFileW probes). The
// classification therefore runs on a slash-normalized copy. Normalization
// only ever ADDS device likeness, never removes it — every backslash form
// is already spelled with backslashes — so the compare can never turn a
// device spelling into a non-device one. The evidence-image path handed to
// the engine stays the caller's original spelling.
//
// The folding is Windows-only: slash folding is a Windows path-parser
// behavior, while on POSIX forward slashes are ordinary pathname bytes —
// "/Device/case.dd" or "//?/tmp/case.dd" are legitimate image files there
// and must not be rejected for merely LOOKING like a Windows device
// namespace. POSIX device evidence (/dev/...) is rejected separately in
// attachEvidenceImage, so nothing here weakens the POSIX boundary.
// A RAID set is a source id "raid:<image>|<image>|...". Only the scan path accepts
// it (resolveScanSource); every other facade call treats it as an unknown source.
constexpr const char kRaidPrefix[] = "raid:";
bool isRaidSourceId(const std::string& sourceId) {
    return startsWithNoCase(sourceId, kRaidPrefix);
}

bool resolveSource(const std::string& sourceId, std::string& drivePath,
                   byteback::ScanTarget& target, int& driveIndex) {
    if (isRaidSourceId(sourceId)) return false;
    std::string norm = sourceId;
#ifdef _WIN32
    for (char& c : norm) {
        if (c == '/') c = '\\';
    }
#endif
    static const char kDosPrefix[] = "\\\\.\\PhysicalDrive";
    static const char kExtPrefix[] = "\\\\?\\PhysicalDrive";
    std::string digits;
    bool driveSpelling = false;
    for (const char* prefix : {kDosPrefix, kExtPrefix}) {
        const size_t n = std::strlen(prefix);
        if (norm.size() > n && startsWithNoCase(norm, prefix)) {
            digits = norm.substr(n);
            driveSpelling = true;
            break;
        }
    }
    if (!driveSpelling) digits = norm; // bare-number convenience form
    if (const auto idx = byteback::parseDriveIndex(digits)) {
        drivePath = std::to_string(*idx);
        driveIndex = *idx;
        return true;
    }
    if (driveSpelling) return false; // PhysicalDrive spelling with junk suffix

    // Device namespace forms that are not regular files — fail closed.
    if (startsWithNoCase(norm, "\\\\?\\GLOBALROOT\\") ||
        startsWithNoCase(norm, "\\Device\\") ||
        startsWithNoCase(norm, "\\??\\") ||
        startsWithNoCase(norm, "\\\\?\\Volume{") ||
        startsWithNoCase(norm, "\\\\.\\Volume{") ||
        startsWithNoCase(norm, "\\\\.\\") ||
        startsWithNoCase(norm, "\\\\?\\")) {
        // The surviving "\\?\" cases after the drive-letter/UNC file forms
        // below are unknown namespace shapes — fail closed rather than guess.
        const bool fileForm =
            (norm.size() > 6 && startsWithNoCase(norm, "\\\\?\\") &&
             ((norm[4] >= 'A' && norm[4] <= 'Z') || (norm[4] >= 'a' && norm[4] <= 'z')) &&
             norm[5] == ':') ||
            startsWithNoCase(norm, "\\\\?\\UNC\\");
        if (!fileForm) return false;
    }
    target.imagePath = sourceId;
    drivePath = "image";
    driveIndex = byteback::kScanImageDriveIndex;
    return true;
}

PhysicalMediaIdentity capturePhysicalMediaIdentity(int driveIndex, byteback::DiskReader* reader) {
    PhysicalMediaIdentity identity;
    byteback::DiskReader enumeration;
    for (const byteback::DriveInfo& drive : enumeration.enumerateDrives()) {
        if (drive.index != driveIndex) continue;
        identity.captured = true;
        identity.model = drive.model;
        identity.serial = drive.serial;
        identity.sizeBytes = drive.sizeBytes;
        identity.sectorSize = drive.sectorSize;
        break;
    }
    if (reader != nullptr && reader->isOpen()) {
        identity.volumes = byteback::collectVolumeIdentities(*reader);
    }
    return identity;
}

bool physicalMediaIdentityMatches(const PhysicalMediaIdentity& original,
                                  const PhysicalMediaIdentity& current) {
    if (!original.captured || !current.captured) return false;
    if (original.model != current.model ||
        original.serial != current.serial ||
        original.sizeBytes != current.sizeBytes ||
        original.sectorSize != current.sectorSize) {
        return false;
    }

    // A non-empty device serial is the strong identity. Model+size equality
    // alone is not: two same-model drives can occupy the renumbered slot.
    if (!original.serial.empty()) return true;

    // Serial-less devices need a content-derived corroborator. Require an
    // exact boot serial plus volume-size overlap; if either side cannot
    // produce volume identities, the media is unverifiable and fails closed.
    if (original.volumes.empty() || current.volumes.empty()) return false;
    for (const byteback::VolumeIdentity& before : original.volumes) {
        for (const byteback::VolumeIdentity& now : current.volumes) {
            if (byteback::volumeIdentityMatches(before, now.serial, now.sizeBytes)) {
                return true;
            }
        }
    }
    return false;
}

bool verifySessionPhysicalMedia(const bb_scan_session& session, int driveIndex,
                                std::string& err) {
    byteback::DiskReader probe;
    if (!probe.openDrive(driveIndex)) {
        err = "cannot reopen positional scan source for media verification";
        return false;
    }
    const PhysicalMediaIdentity current = capturePhysicalMediaIdentity(driveIndex, &probe);
    if (!physicalMediaIdentityMatches(session.mediaIdentity, current)) {
        err = "physical media identity changed or is unverifiable";
        return false;
    }
    return true;
}

} // namespace byteback::api

namespace byteback::api {

// Detects the layout of a RAID set's member images and builds the assembled volume.
// Members must be image files in this release; a physical drive is refused.
std::shared_ptr<byteback::VirtualRaid> assembleRaidSet(const std::string& sourceId, std::string& err) {
    if (!isRaidSourceId(sourceId)) {
        err = "not a RAID set: " + sourceId;
        return nullptr;
    }
    const std::string memberList = sourceId.substr(sizeof(kRaidPrefix) - 1);
    std::vector<std::string> paths;
    for (size_t start = 0;;) {
        const size_t bar = memberList.find('|', start);
        paths.push_back(memberList.substr(start, bar == std::string::npos ? std::string::npos : bar - start));
        if (bar == std::string::npos) break;
        start = bar + 1;
    }
    if (paths.size() < 2 || paths.size() > 16) {
        err = "a RAID set needs 2 to 16 members";
        return nullptr;
    }
    std::vector<std::unique_ptr<byteback::DiskReader>> owned;
    std::vector<byteback::DiskReader*> members;
    for (const std::string& path : paths) {
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = 0;
        if (!resolveSource(path, drivePath, target, driveIndex) || target.imagePath.empty()) {
            err = "RAID members must be image files: " + path;
            return nullptr;
        }
        owned.push_back(std::make_unique<byteback::DiskReader>());
        if (!owned.back()->attachEvidenceImage(target.imagePath, &err)) {
            err = "cannot open RAID member: " + path;
            return nullptr;
        }
        members.push_back(owned.back().get());
    }
    const uint64_t size = members[0]->getDiskSize();
    for (const byteback::DiskReader* m : members) {
        if (m->getDiskSize() != size) {
            err = "RAID members differ in size";
            return nullptr;
        }
    }
    byteback::RaidGeometry geometry;
    if (!byteback::detectRaidGeometry(members, geometry)) {
        err = "no RAID layout reached the confidence floor for these members";
        return nullptr;
    }
    // Assembled slot i is input member memberOrder[i]; an empty order is the input order.
    std::vector<std::string> ordered;
    for (size_t slot = 0; slot < paths.size(); ++slot) {
        ordered.push_back(paths[geometry.memberOrder.empty() ? slot : geometry.memberOrder[slot]]);
    }
    try {
        auto raid = std::make_shared<byteback::VirtualRaid>(byteback::VirtualRaid::fromEvidencePaths(
            geometry.level, ordered, geometry.blockSize, geometry.dataOffsetSectors * 512, geometry.raid5Algorithm));
        if (raid->read(0, 512).size() < 512) {
            err = "the RAID volume could not be read from its members";
            return nullptr;
        }
        return raid;
    } catch (const std::exception& e) {
        err = std::string("the RAID volume could not be assembled: ") + e.what();
        return nullptr;
    }
}

// The scan path's source: a RAID set resolves to the "raid" drive path with no drive index.
bool resolveScanSource(const bb_scan_session& s, std::string& drivePath, byteback::ScanTarget& target,
                       int& driveIndex) {
    if (s.raid) {
        drivePath = "raid";
        driveIndex = -1;
        return true;
    }
    return resolveSource(s.sourceId, drivePath, target, driveIndex);
}

} // namespace byteback::api

bb_scan_session* bb_scan_create(const bb_scan_options* opts) {
    if (!opts) {
        setError("bb_scan_create: options are null");
        return nullptr;
    }
    if (!opts->source_id || opts->source_id[0] == '\0') {
        setError("bb_scan_create: source_id is empty");
        return nullptr;
    }
    if (!opts->db_path || opts->db_path[0] == '\0') {
        setError("bb_scan_create: db_path is empty");
        return nullptr;
    }
    auto* s = new (std::nothrow) bb_scan_session();
    if (!s) {
        setError("bb_scan_create: out of memory");
        return nullptr;
    }
    s->sourceId = opts->source_id;
    s->deep = opts->deep != 0;
    s->dbPath = opts->db_path;
    if (opts->unlock_kind < BB_UNLOCK_NONE || opts->unlock_kind > BB_UNLOCK_LUKS1) {
        setError("bb_scan_create: unknown unlock kind");
        delete s;
        return nullptr;
    }
    s->unlockKind = opts->unlock_kind;
    if (opts->unlock_secret) s->unlockSecret = opts->unlock_secret;
    if (s->unlockKind != BB_UNLOCK_NONE && s->unlockSecret.empty()) {
        setError("bb_scan_create: an unlock kind needs a secret");
        delete s;
        return nullptr;
    }
    if (byteback::api::isRaidSourceId(s->sourceId)) {
        if (s->unlockKind != BB_UNLOCK_NONE) {
            setError("bb_scan_create: a RAID set cannot be unlocked in this release");
            delete s;
            return nullptr;
        }
        std::string err;
        s->raid = byteback::api::assembleRaidSet(s->sourceId, err);
        if (!s->raid) {
            setError("bb_scan_create: " + err);
            delete s;
            return nullptr;
        }
    }
    if (!s->store.open(s->dbPath)) {
        setError("bb_scan_create: cannot open scan database: " + s->dbPath);
        delete s;
        return nullptr;
    }
    // Audit chain parity with the bridge: one hash-chained log per scan db.
    // Keyed per-db binding (N1) — see auditLoggerForDb. Logger creation
    // spawns the writer thread; an exception here fails the session rather
    // than scan without forensic evidence. Note AuditLogger::Initialize
    // itself reports a file-open failure only on stderr (void return — a
    // pre-existing shared-code contract), so a session can exist whose
    // chain file never opens.
    try {
        s->auditLogger = auditLoggerForDb(s->dbPath);
    } catch (...) {
        setError("bb_scan_create: cannot initialize audit log");
        delete s;
        return nullptr;
    }
    s->auditLogger->LogEvent("SESSION_START | facade=1");
    return s;
}

// ---- facade lifecycle serialization design ----
//
// lifecycleOpMu is the end-to-end operation serializer for the public scan
// lifecycle entry points below (start/pause/cancel/resume). It makes each
// control call one linearizable operation: no concurrent caller can enter
// the join/prep/commit pipeline while another caller is inside it.
// lifecycleMu is the shorter state-machine validation mutex. Every facade or
// worker state transition is validated and published inside lifecycleMu, and
// every coordinator stop request or leg spawn that depends on that state is
// issued inside the same critical section.
//
// lifecycleMu deliberately is NOT held across the old-leg join in resume:
// the worker being joined acquires lifecycleMu to finalize pause state, so
// that ordering would self-deadlock. The operation lock closes the resulting
// window instead — while one lifecycle operation waits for the worker, every
// other public lifecycle operation is still serialized behind it. Lock order
// is lifecycleOpMu -> lifecycleMu. Scan workers acquire lifecycleMu but never
// lifecycleOpMu, so there is no join cycle.
//
// Linearization points:
// - start: StateCreated validation inside lifecycleMu, then the
//   Created -> Running publication and leg spawn inside that same lock;
// - pause/cancel: state validation plus pauseRequested/cancelRequested and
//   the coordinator stop request inside lifecycleMu;
// - resume: entry validation inside lifecycleMu, the prior-leg join outside
//   lifecycleMu but inside lifecycleOpMu, then StatePaused
//   revalidation and all preparation/commit mutation inside lifecycleMu;
// - worker finish: Paused/Finished publication inside lifecycleMu. PAUSED is
//   emitted just before that publication so a synchronous STOPPED can never
//   overlap or precede it; a cancel recorded in the window is converted by
//   the same worker after the mutex-protected state decision.
//
// bb_scan_destroy is the lifetime boundary rather than a control operation:
// the public contract makes overlapping use of the handle invalid once
// destroy is entered. It still joins the worker before deleting the session.

int bb_scan_start(bb_scan_session* s, bb_progress_cb prog, bb_result_cb res,
                  bb_scan_event_cb events, void* user) {
    if (!s) {
        setError("bb_scan_start: session is null");
        return -1;
    }
    std::lock_guard<std::mutex> opLock(s->lifecycleOpMu);
    std::lock_guard<std::mutex> lifecycleLock(s->lifecycleMu);
    if (s->state.load() != bb_scan_session::StateCreated) {
        setError("bb_scan_start: scan already started");
        return -1;
    }

    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveScanSource(*s, drivePath, target, driveIndex)) {
        setError("bb_scan_start: invalid source id: " + s->sourceId);
        return -1;
    }

    if (s->unlockKind != BB_UNLOCK_NONE && !s->fvek && !unlockSession(s)) {
        return -1;
    }

    // Probe-open the source: scan failure is otherwise silent in this API
    // (errors surface synchronously here or not at all), and the probe
    // yields the sector size for byte conversion. The scan worker re-opens
    // the same source on its own thread.
    {
        byteback::DiskReader probe;
        bool opened = false;
        std::string err;
        if (s->raid) {
            probe.setRaidBackend(s->raid);
            opened = true;
        } else if (!target.imagePath.empty()) {
            opened = probe.attachEvidenceImage(target.imagePath, &err);
        } else {
            opened = probe.openDrive(driveIndex);
            if (!opened) err = "openDrive failed (index " + std::to_string(driveIndex) + ")";
        }
        if (!opened) {
            setError("bb_scan_start: cannot open scan source: " +
                     (err.empty() ? std::string("unknown error") : err));
            return -1;
        }
        const uint32_t ss = probe.getSectorSize();
        s->sectorSize = ss ? ss : 512;
        s->mediaIdentity = driveIndex >= 0
            ? byteback::api::capturePhysicalMediaIdentity(driveIndex, &probe)
            : PhysicalMediaIdentity{};
    }

    if (!tryAcquireScanSlot()) {
        setError("bb_scan_start: another scan is already running");
        return -1;
    }
    s->holdsScanSlot.store(true);

    const char* scanType = s->deep ? "deep" : "quick";
    s->scanId = s->store.createScan(driveIndex, scanType, 0);
    if (s->scanId <= 0) {
        releaseScanSlot(s);
        setError("bb_scan_start: cannot create scan row in database");
        return -1;
    }

    // Retain the scan-volume binding in the scan row for diagnostics and a
    // future scan-adopt API. For physical drives this disk set is positional
    // metadata, not media proof: the enforceable Phase 2 identity is the
    // in-memory snapshot captured above and checked on resume/recovery.
    {
        const std::string bindPath = target.imagePath;
        const std::vector<int> evidenceDisks =
            (driveIndex >= 0) ? std::vector<int>{driveIndex} : std::vector<int>{};
        if (!bindPath.empty() || !evidenceDisks.empty()) {
            s->store.setScanVolumeBinding(s->scanId, bindPath, evidenceDisks);
        }
    }

    s->progCb = prog;
    s->resCb = res;
    s->eventCb = events;
    s->user = user;
    s->filesFound.store(0);
    s->lastScanned.store(0);
    s->checkpointMeta.store(false);
    s->checkpointCarve.store(0);
    s->checkpointPending.store(false);
    s->dbFlushFailed.store(false);
    s->clearRecordsOnFirstFile.store(false);
    s->pauseRequested.store(false);
    s->cancelRequested.store(false);
    s->totalSectorsSet = false;
    s->lastFileRowId = 0;
    s->pendingEntries.clear();
    s->lastDbProgress = {};
    s->lastCheckpointWrite = {};
    s->lastProgCb = {};
    s->dedup.clear();
    // SCAN_START is chained BEFORE the worker spawns (N1): a tiny scan can
    // otherwise reach scanFinished and chain SCAN_END before this thread
    // enqueued SCAN_START — end-before-start even within one session. Both
    // events are non-critical, so they travel the same FIFO queue, and
    // enqueue order is the chain order.
    s->auditLogger->LogEvent(
        "SCAN_START | drive=" + drivePath + " | type=" + scanType +
        " | scanId=" + std::to_string(s->scanId));
    // StateRunning publication and the leg spawn are one lifecycleMu critical
    // section. ScanCoordinator::startScan resets the coordinator stop flag as
    // the leg starts, so a stop request landing inside that startup window
    // would be overwritten and lost. bb_scan_pause/bb_scan_cancel issue their
    // stop requests under the same mutex, and they can observe StateRunning
    // — the precondition for issuing one at all — only after this section
    // has ended, so their requestStop always lands after the window closed.
    bool legStarted = false;
    std::string legSpawnError;
    {
        s->state.store(bb_scan_session::StateRunning, std::memory_order_release);
        try {
            startLeg(s, drivePath, std::move(target));
            legStarted = true;
        } catch (const std::exception& e) {
            legSpawnError = e.what();
        } catch (...) {
        }
        if (!legStarted) {
            // Thread spawn failed: no scan worker means scanFinished never
            // runs, so the slot, the state machine and the scan row all
            // unwind here. The audit chain still closes the lifecycle it
            // opened: the scan row is failed(3) and the chain records the
            // same terminal transition below.
            s->state.store(bb_scan_session::StateCreated, std::memory_order_release);
            s->store.completeScan(s->scanId, 3);
            releaseScanSlot(s);
        }
    }
    if (!legStarted) {
        s->auditLogger->LogEvent(
            "SCAN_END | scanId=" + std::to_string(s->scanId) + " | status=3");
        setError(legSpawnError.empty()
                     ? std::string("bb_scan_start: cannot start scan thread")
                     : "bb_scan_start: cannot start scan thread: " + legSpawnError);
        return -1;
    }
    return 0;
}

int bb_scan_cancel(bb_scan_session* s) {
    if (!s) {
        setError("bb_scan_cancel: session is null");
        return -1;
    }
    std::lock_guard<std::mutex> opLock(s->lifecycleOpMu);
    bool fireStopped = false;
    {
        std::lock_guard<std::mutex> lock(s->lifecycleMu);
        const int st = s->state.load();
        if (st == bb_scan_session::StateCreated || st == bb_scan_session::StateFinished) {
            return 0; // nothing running: the cancelled end state already holds
        }
        s->cancelRequested.store(true, std::memory_order_release);
        if (st == bb_scan_session::StatePaused) {
            // The scan already checkpoint-stopped and its row is paused(4);
            // cancellation is final, so the row closes as stopped(2).
            s->store.completeScan(s->scanId, 2);
            s->state.store(bb_scan_session::StateFinished, std::memory_order_release);
            fireStopped = true;
        } else {
            // Issued inside lifecycleMu because every leg startup publishes
            // StateRunning and spawns under the same mutex: this stop request
            // therefore linearizes strictly after the startup window in which
            // ScanCoordinator::startScan resets the stop flag, so it can
            // never be overwritten by the leg it is meant to stop.
            s->coordinator.requestStop();
        }
    }

    if (fireStopped) {
        // The paused scan's chain recorded SCAN_END status=4 when it
        // checkpoint-stopped; the conversion to stopped(2) is a separate
        // terminal transition and is chained as such.
        s->auditLogger->LogEvent(
            "SCAN_CANCEL | scanId=" + std::to_string(s->scanId) + " | status=2");
        // StatePaused is published only after the worker's PAUSED emission
        // returns, so this synchronous STOPPED cannot overlap or precede it.
        // Results cannot be stranded: the paused leg flushed its last batch
        // before firing PAUSED.
        fireEvent(s, BB_SCAN_EVENT_STOPPED, "");
    }
    return 0;
}

int bb_scan_pause(bb_scan_session* s) {
    if (!s) {
        setError("bb_scan_pause: session is null");
        return -1;
    }
    std::lock_guard<std::mutex> opLock(s->lifecycleOpMu);
    // Pause participates in the same lifecycleMu serialization as cancel and
    // the resume/start commit: the stop request must never land inside a
    // leg-startup window, because ScanCoordinator::startScan resets the
    // coordinator stop flag as the leg spawns. Leg startups hold lifecycleMu
    // for their StateRunning publication and spawn, so a requestStop issued
    // under the mutex — and only ever issued for a scan already observed
    // running — always lands after that window closed.
    std::lock_guard<std::mutex> lock(s->lifecycleMu);
    if (s->state.load() != bb_scan_session::StateRunning) {
        setError("bb_scan_pause: scan is not running");
        return -1;
    }
    // Checkpoint-stop per spec: workers stop at the next checkpoint, the
    // checkpoint cursor lands in the scan db, and the in-flight completion
    // moves the session to StatePaused. The stop is asynchronous — the scan
    // thread winds down inside bb_scan_resume/destroy if they come next.
    s->pauseRequested.store(true);
    s->coordinator.requestStop();
    return 0;
}

int bb_scan_resume(bb_scan_session* s) {
    if (!s) {
        setError("bb_scan_resume: session is null");
        return -1;
    }
    // The whole resume — entry validation, old-leg join, preparation and
    // commit — is one serialized lifecycle operation. lifecycleOpMu remains
    // held across the join, where lifecycleMu cannot be held; therefore no
    // concurrent resume can join the same std::thread, mutate dedup state,
    // or stop the leg this operation later commits.
    std::lock_guard<std::mutex> opLock(s->lifecycleOpMu);
    {
        std::lock_guard<std::mutex> entryLock(s->lifecycleMu);
        const int st = s->state.load();
        if (st == bb_scan_session::StateCreated) {
            setError("bb_scan_resume: scan never started");
            return -1;
        }
        if (st == bb_scan_session::StateFinished) {
            setError("bb_scan_resume: scan already finished; nothing to resume");
            return -1;
        }
        if (st == bb_scan_session::StateRunning && !s->pauseRequested.load()) {
            setError("bb_scan_resume: scan is running; pause it first");
            return -1;
        }
    }

    // The checkpoint-stop may still be in flight: join the scan thread so
    // the resume cursor, dedup state and db row are final before continuing.
    // scanFinished runs inside that join — by the time stopScan returns the
    // session is either Paused or terminally Finished. The join must stay
    // OUTSIDE lifecycleMu: the worker's pause finalization takes that mutex,
    // so joining while holding it would deadlock. lifecycleOpMu is still held,
    // so only the worker can change the lifecycle state during this wait.
    if (s->testResumeHook) s->testResumeHook(1);
    s->coordinator.stopScan();

    // From here through the spawn, every preparation mutation and lifecycle
    // transition is inside the state-machine lock. Holding the lock across
    // preparation is deliberate: dedup hydration, RESET arming, the scan-slot
    // acquisition, the row update and StateRunning publication all belong to
    // one validated Paused -> Running transition, with no stale-prep window
    // for a later lifecycle operation to race.
    std::lock_guard<std::mutex> lifecycleLock(s->lifecycleMu);
    // Resume is valid ONLY from a genuinely-paused session. Observing
    // StatePaused under lifecycleMu proves no cancel has linearized: a
    // cancel that landed before pause finalization was converted into the
    // worker-emitted terminal STOPPED, and a cancel landing after it
    // converts the paused session synchronously — both publish StateFinished.
    // A cancel racing this operation blocks on lifecycleOpMu until the whole
    // commit is done and then linearizes against the running new leg instead.
    // cancelRequested is therefore guaranteed false here and is deliberately
    // NOT cleared: clearing a recorded cancel is exactly the resurrection
    // this serialization exists to prevent.
    if (s->state.load() != bb_scan_session::StatePaused) {
        setError("bb_scan_resume: scan finished during stop; nothing to resume");
        return -1;
    }
    if (!s->deep) {
        // Reachable now that any mid-scan pause stores paused(4): quick
        // scans have no carve checkpoint, so the bridge rejects their resume
        // outright (bridge_scan.cpp resumeScanId path) and the facade
        // mirrors it.
        setError("bb_scan_resume: quick scan cannot resume; start a new scan");
        return -1;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveScanSource(*s, drivePath, target, driveIndex)) {
        setError("bb_scan_resume: invalid source id: " + s->sourceId);
        return -1;
    }
    if (driveIndex >= 0) {
        // PhysicalDriveN is only a positional slot. Before reusing it, prove
        // that the media now behind N is the media captured when this scan
        // started; otherwise a remove/reinsert or enumeration change could
        // splice another disk into this scan generation.
        std::string mediaErr;
        if (!byteback::api::verifySessionPhysicalMedia(*s, driveIndex, mediaErr)) {
            setError("bb_scan_resume: " + mediaErr + "; refusing resume");
            return -1;
        }
    }
    target.resumeAtSector = s->lastScanned.load();
    target.metadataComplete = s->checkpointMeta.load();
    target.carveResumeSector = s->checkpointCarve.load();

    if (!target.metadataComplete) {
        // Resumed inside the metadata phase: the tables are walked again, so
        // the old rows must go or every file is listed twice. They go with
        // the first new record — a resume that cannot open its source keeps
        // the browsable results (bridge semantics, copied).
        s->clearRecordsOnFirstFile.store(true);
    } else {
        // Hydrate dedup from the stored rows so the resumed carve drops the
        // files it already stored behind the checkpoint. Rows observed in
        // this session are a subset of the db rows, so re-observing through
        // loadFromRecords is additive noise, not corruption.
        std::vector<byteback::FileRecord> all;
        constexpr int kHydratePage = 1000;
        for (int off = 0;; off += kHydratePage) {
            auto batch = s->store.getFiles(s->scanId, off, kHydratePage);
            if (batch.empty()) break;
            all.insert(all.end(), batch.begin(), batch.end());
            if (static_cast<int>(batch.size()) < kHydratePage) break;
        }
        s->dedup.loadFromRecords(all);
    }

    // Test-only interleaving gate (bb_scan_session::testResumeCommitGate):
    // a deterministic pause inside the serialized commit window, after the
    // old leg is joined and before the lifecycle mutation completes. Inert
    // when unarmed.
    if (s->testResumeCommitGate.load(std::memory_order_acquire) == 1) {
        s->testResumeCommitGate.store(2, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (s->testResumeCommitGate.load(std::memory_order_acquire) != 3 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        s->testResumeCommitGate.store(0, std::memory_order_release);
    }

    if (!tryAcquireScanSlot()) {
        // Another session took the slot while this one was paused — the
        // pause itself stays valid (row still paused(4)); resume can be
        // retried once the other scan finishes.
        setError("bb_scan_resume: another scan is already running");
        return -1;
    }
    s->holdsScanSlot.store(true);
    if (!s->store.setScanRunning(s->scanId)) {
        releaseScanSlot(s);
        setError("bb_scan_resume: cannot mark scan running in database");
        return -1;
    }
    s->pauseRequested.store(false);
    // StateRunning publication and the leg spawn are one critical section —
    // see bb_scan_start. A pause/cancel linearizing after this point issues
    // its stop request strictly after ScanCoordinator::startScan's stop-flag
    // reset window closed, so the new leg can never run uncancelled.
    s->state.store(bb_scan_session::StateRunning, std::memory_order_release);
    try {
        startLeg(s, drivePath, std::move(target));
    } catch (...) {
        // No scan worker spawned: the session goes back to Paused so the
        // resume can be retried, and the row goes back to paused(4) with it
        // (completeScan is a plain status UPDATE — safe to reuse here).
        s->state.store(bb_scan_session::StatePaused, std::memory_order_release);
        s->pauseRequested.store(true);
        s->store.completeScan(s->scanId, 4);
        releaseScanSlot(s);
        setError("bb_scan_resume: cannot start scan thread");
        return -1;
    }
    if (s->testResumeHook) s->testResumeHook(2);
    return 0;
}

void bb_scan_destroy(bb_scan_session* s) {
    // Contract: destroying NULL is a no-op. Destroying the same non-null
    // handle twice is undefined, as with any plain-C handle. Calling destroy
    // from inside one of the session's own callbacks self-joins the scan
    // thread — the header documents that as forbidden.
    if (!s) return;
    s->coordinator.stopScan(); // requestStop + join; no callback outlives this
    {
        // A recovery batch (api_recovery.cpp) can still be in flight; join
        // it before closing the store it reads through, so no recovery
        // callback outlives destroy either.
        std::lock_guard<std::mutex> lock(s->recoverMu);
        if (s->recoverThread.joinable()) s->recoverThread.join();
    }
    sqlite3_close(s->queryDb); // NULL-safe: no-op when no query ran
    s->store.close();
    delete s;
}

// Takes no lifecycle lock: a read must never wait behind start/pause/resume/cancel.
int bb_query_files(bb_scan_session* s, uint64_t afterFileId, uint32_t limit,
                   bb_file_entry* out, uint32_t* count, uint32_t* generation) {
    if (!s || !out || !count || !generation) {
        setError("bb_query_files: null argument");
        return -1;
    }
    // Acquire pairs with start's publication, which orders scanId before this read.
    if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateCreated) {
        setError("bb_query_files: no scan has started on this session");
        return -1;
    }
    std::lock_guard<std::mutex> lock(s->queryMu);
    if (!s->queryDb) {
        // READONLY: a missing scan db is an error, never a fresh empty file.
        if (sqlite3_open_v2(s->dbPath.c_str(), &s->queryDb,
                            SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
            sqlite3_close(s->queryDb);
            s->queryDb = nullptr;
            setError("bb_query_files: cannot open scan database: " + s->dbPath);
            return -1;
        }
        sqlite3_busy_timeout(s->queryDb, byteback::kScanDbBusyTimeoutMs);
    }
    // The generation is read before and after the page. RESET clears rows
    // before it bumps, so a page whose generation holds across the read
    // contains only that generation's rows. Otherwise the read is retried.
    for (int attempt = 0; attempt < 3; ++attempt) {
        const uint32_t before = s->resultsGeneration.load();
        uint32_t n = 0;
        if (!queryFilePage(s->queryDb, s->scanId, afterFileId, limit, out, n)) return -1;
        if (s->resultsGeneration.load() == before) {
            // resetFailed is set before the bump, so a read that finished
            // unchanged while the failure was pending is refused as well.
            if (s->resetFailed.load()) {
                setError("bb_query_files: results could not be reset; the scan stopped");
                return -1;
            }
            *count = n;
            *generation = before;
            return 0;
        }
    }
    setError("bb_query_files: results generation changed during read; retry");
    return -1;
}

const char* bb_last_error(void) {
    return byteback::api::errorSlot();
}

int bb_detect_encryption(const char* source_id) {
    if (!source_id || source_id[0] == '\0') {
        setError("bb_detect_encryption: source_id is empty");
        return -1;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveSource(source_id, drivePath, target, driveIndex)) {
        setError(std::string("bb_detect_encryption: invalid source id: ") + source_id);
        return -1;
    }
    byteback::DiskReader reader;
    const bool opened = !target.imagePath.empty() ? reader.attachEvidenceImage(target.imagePath)
                                                   : reader.openDrive(driveIndex);
    if (!opened) {
        setError("bb_detect_encryption: cannot open the source");
        return -1;
    }
    uint8_t head[512] = {};
    if (!reader.readBytes(0, sizeof(head), head).success) {
        setError("bb_detect_encryption: cannot read the start of the source");
        return -1;
    }
    if (byteback::looksLikeLuks1(head, sizeof(head))) return BB_ENCRYPTION_LUKS1;
    // BitLocker's volume header carries the OEM id "-FVE-FS-" at offset 3.
    if (std::memcmp(head + 3, "-FVE-FS-", 8) == 0) return BB_ENCRYPTION_BITLOCKER;
    return BB_ENCRYPTION_NONE;
}

int bb_content_search(bb_scan_session* s, const char* query, int use_regex,
                      int (*progress)(uint64_t current, uint64_t total, void* user),
                      bb_content_match_cb cb, void* user) {
    if (!s || !query || !cb) {
        setError("bb_content_search: null argument");
        return -1;
    }
    const int state = s->state.load(std::memory_order_acquire);
    if (state == bb_scan_session::StateCreated || state == bb_scan_session::StateRunning ||
        state == bb_scan_session::StatePaused) {
        setError("bb_content_search: finish the scan before searching its content");
        return -1;
    }
    if (s->resetFailed.load()) {
        setError("bb_content_search: results could not be reset; the scan stopped");
        return -1;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveScanSource(*s, drivePath, target, driveIndex)) {
        setError("bb_content_search: invalid source id: " + s->sourceId);
        return -1;
    }
    std::string err;
    if (driveIndex >= 0 && !byteback::api::verifySessionPhysicalMedia(*s, driveIndex, err)) {
        setError("bb_content_search: " + err);
        return -1;
    }
    byteback::DiskReader reader;
    bool opened = false;
    if (s->raid) {
        reader.setRaidBackend(s->raid);
        opened = true;
    } else if (!target.imagePath.empty()) {
        opened = reader.attachEvidenceImage(target.imagePath, &err);
    } else {
        opened = reader.openDrive(driveIndex);
    }
    if (!opened) {
        setError("bb_content_search: cannot open the source");
        return -1;
    }
    // copyXtsFvekFrom carries the key and the LUKS payload offset together.
    if (s->fvek) reader.copyXtsFvekFrom(*s->fvek);

    byteback::ContentSearchOptions opts;
    opts.useRegex = use_regex != 0;
    int matches = 0;
    std::atomic<bool> running{true};
    const int status = byteback::runContentSearch(
        s->store, reader, s->scanId, query, opts,
        [&](const byteback::FileRecord& fr) {
            bb_file_entry entry{};
            entry.file_id = static_cast<uint64_t>(fr.id);
            marshalEntry(entry, fr);
            ++matches;
            cb(&entry, user);
        },
        [&](uint64_t current, uint64_t total) {
            if (progress && progress(current, total, user) == 0) running.store(false);
        },
        &running);
    if (status == byteback::kContentSearchComplete) return matches;
    if (status == byteback::kContentSearchStopped) {
        setError("bb_content_search: stopped");
        return -2;
    }
    setError("bb_content_search: search stopped with status " + std::to_string(status));
    return -1;
}

int bb_audit_verify(bb_scan_session* s, bb_audit_result* out) {
    if (!s || !out) {
        setError("bb_audit_verify: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateCreated) {
        setError("bb_audit_verify: no scan has started on this session");
        return -1;
    }
    // The logger writes to <db path>.audit.log (see auditLoggerForDb).
    const auto result = forensic::VerifyAuditChainFile(s->dbPath + ".audit.log");
    out->ok = result.ok ? 1 : 0;
    out->entries = result.entries;
    out->broken_at = result.brokenAt;
    std::snprintf(out->detail, sizeof(out->detail), "%s", result.detail.c_str());
    return 0;
}
