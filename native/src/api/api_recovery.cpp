// api_recovery.cpp — bb_recover_files: path-based recovery over the scan
// database, the plain-C port of the bridge's batch recovery path
// (bridge_wipe.cpp BatchRecoverWorker) without the N-API promise machinery.
// The facade contract hands paths back (bb_file_entry.path), not file ids,
// so each path is resolved against the session's scan rows; the records are
// then recovered exactly like the bridge recovers them — per-record reader
// binding through bindReaderForRecord, flat output into dest_dir, scan-row
// recovered-count bookkeeping on success.
//
// Threading: recovery runs on one worker thread per session, spawned here
// and joined by bb_scan_destroy under recoverMu, so no recovery callback
// outlives destroy (the byteback_api.h contract). Progress is reported in
// FILES, not bytes — done counts attempted files after each completes, the
// per-file byte meter inside RecoveryEngine does not cross the facade.
//
// Reader binding: resolveSource re-derives what the scan legs use — an
// evidence-image source is passed to bindReaderForRecord as the volumePath
// argument (non-device volumePath is exactly how the bridge re-attaches
// images, see bridge_scan.cpp setScanVolumeBinding), a physical drive falls
// through to openDrive. Per-record VSS bindings inside bindReaderForRecord
// win over both, same as the bridge. BitLocker FVEK copying is a bridge-only
// concern: the facade has no unlock API, so no key material exists to copy.
//
// Known limit: resolution is a point-in-time scan-db read. During an active
// scan a result callback can deliver an entry whose row is still buffered
// behind the 500-row db batch, so an immediate recovery request for it can
// fail with "not in scan results" — the row appears within moments and the
// call can be retried. After scan completion every row is flushed.
#include "byteback_api.h"
#include "api_common.h"
#include "api_session.h"
#include "byteback_recovery.h"
#include "byteback_io.h"
#include "recovery/path_util.h"

#include <atomic>
#include <filesystem>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using byteback::api::setError;

// Everything the worker needs, copied at call time — the caller-owned
// strings die with the call, the session itself is kept alive by the
// destroy-join contract.
struct RecoverJob {
    bb_scan_session* session = nullptr;
    int64_t scanId = -1;
    std::vector<byteback::FileRecord> records;
    std::string destDir;
    bb_recover_progress_cb cb = nullptr;
    void* user = nullptr;
    int driveIndex = 0;
    std::string volumePath; // evidence image path; empty for physical drives
};

void fireProgress(const RecoverJob& job, uint32_t done, uint32_t total) {
    if (!job.cb) return;
    try {
        job.cb(done, total, job.user);
    } catch (...) {
        // A throwing user callback must not corrupt recovery state — same
        // discipline as the scan callbacks in api_scan.cpp.
    }
}

void recoverWorker(RecoverJob job) {
    try {
        byteback::RecoveryEngine engine;
        const uint32_t total = static_cast<uint32_t>(job.records.size());
        uint32_t done = 0;
        for (const auto& rec : job.records) {
            byteback::RecoveryResult one;
            try {
                // Per-record binding mirrors BatchRecoverWorker: resident
                // payloads need no reader at all, everything else re-opens
                // the source so a mixed batch (VSS records, plain runs)
                // binds each file correctly.
                byteback::DiskReader reader;
                if (!rec.residentData.empty()) {
                    one = engine.recoverFile(reader, rec, job.destDir);
                } else {
                    std::string err;
                    if (!byteback::bindReaderForRecord(reader, rec, job.driveIndex,
                                                       nullptr, err, job.volumePath)) {
                        one.success = false;
                        one.error = err;
                    } else {
                        one = engine.recoverFile(reader, rec, job.destDir);
                    }
                }
            } catch (...) {
                one.success = false;
                one.error = "recovery failed with an internal error";
            }
            // Bridge bookkeeping mirror: only a clean full recovery counts
            // against the scan row (countsAsRecovered rejects zero-filled
            // and failed writes).
            if (byteback::countsAsRecovered(one) && job.scanId > 0) {
                job.session->store.incrementRecovered(job.scanId);
            }
            ++done;
            fireProgress(job, done, total);
        }
    } catch (...) {
        // Allocation failure and worse: the batch dies, but the re-entry
        // flag below must still clear or the session can never recover
        // again.
    }
    job.session->recoverActive.store(false, std::memory_order_release);
}

// Resolve one batch of caller paths against the scan rows in a single paged
// walk. Exact-match on FileRecord.path — the caller feeds back the verbatim
// bb_file_entry.path strings it received. First row wins when several rows
// share a path (deleted twins, carve/metadata overlap); ranking duplicates
// is renderer policy, not facade recovery policy.
bool resolvePaths(bb_scan_session* s, const std::vector<std::string>& wanted,
                  std::vector<byteback::FileRecord>& out, std::string& missing) {
    out.resize(wanted.size());
    std::vector<bool> found(wanted.size(), false);
    size_t remaining = wanted.size();
    constexpr int kPage = 1000;
    for (int off = 0; remaining > 0; off += kPage) {
        const auto batch = s->store.getFiles(s->scanId, off, kPage);
        if (batch.empty()) break;
        for (const auto& rec : batch) {
            for (size_t i = 0; i < wanted.size(); ++i) {
                if (!found[i] && rec.path == wanted[i]) {
                    out[i] = rec;
                    found[i] = true;
                    --remaining;
                }
            }
        }
        if (static_cast<int>(batch.size()) < kPage) break;
    }
    for (size_t i = 0; i < wanted.size(); ++i) {
        if (!found[i]) {
            missing = wanted[i];
            return false;
        }
    }
    return true;
}

} // namespace

int bb_recover_files(bb_scan_session* s, const char** paths, uint32_t count,
                     const char* dest_dir, bb_recover_progress_cb cb, void* user) {
    if (!s) {
        setError("bb_recover_files: session is null");
        return -1;
    }
    if (!paths || count == 0) {
        setError("bb_recover_files: no paths to recover");
        return -1;
    }
    if (!dest_dir || dest_dir[0] == '\0') {
        setError("bb_recover_files: dest_dir is empty");
        return -1;
    }
    if (s->scanId <= 0) {
        setError("bb_recover_files: scan not started; nothing to recover from");
        return -1;
    }

    // Destination gate, synchronous per the facade error contract: the
    // directory must exist, be a directory, and not traverse upwards. The
    // engine re-checks safety per file (destDirIsSafe inside recoverFile);
    // the exists check is the facade's — recovery never silently creates a
    // directory tree the caller may have typoed.
    const std::string destDir = dest_dir;
    if (!byteback::destDirIsSafe(destDir)) {
        setError("bb_recover_files: unsafe destination directory");
        return -1;
    }
    {
        std::error_code ec;
        const auto fsPath = byteback::utf8Path(destDir);
        if (!std::filesystem::exists(fsPath, ec) ||
            !std::filesystem::is_directory(fsPath, ec)) {
            setError("bb_recover_files: destination directory does not exist: " + destDir);
            return -1;
        }
    }

    // Copy every path before validation deepens — caller-owned memory is
    // only read inside this call.
    std::vector<std::string> wanted(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (!paths[i] || paths[i][0] == '\0') {
            setError("bb_recover_files: path " + std::to_string(i) + " is empty");
            return -1;
        }
        wanted[i] = paths[i];
    }

    RecoverJob job;
    job.session = s;
    job.scanId = s->scanId;
    job.destDir = destDir;
    job.cb = cb;
    job.user = user;

    std::string missing;
    if (!resolvePaths(s, wanted, job.records, missing)) {
        setError("bb_recover_files: path not in scan results: " + missing);
        return -1;
    }

    // Reader binding parameters, derived exactly like the scan legs derive
    // them (see file header). target carries the image path for evidence
    // sources; physical drives bind through driveIndex alone.
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveSource(s->sourceId, drivePath, target, driveIndex)) {
        setError("bb_recover_files: invalid source id: " + s->sourceId);
        return -1;
    }
    job.driveIndex = driveIndex;
    job.volumePath = target.imagePath;

    // One recovery batch at a time per session. The mutex serializes the
    // thread lifecycle against bb_scan_destroy's join; the flag is the
    // re-entry gate the worker clears as its very last action, so a cleared
    // flag can still leave a joinable (finished) thread — joined here before
    // the respawn.
    {
        std::lock_guard<std::mutex> lock(s->recoverMu);
        if (s->recoverActive.load(std::memory_order_acquire)) {
            setError("bb_recover_files: recovery already in progress");
            return -1;
        }
        if (s->recoverThread.joinable()) s->recoverThread.join();
        s->recoverActive.store(true, std::memory_order_release);
        try {
            s->recoverThread = std::thread(recoverWorker, std::move(job));
        } catch (...) {
            s->recoverActive.store(false, std::memory_order_release);
            setError("bb_recover_files: cannot start recovery thread");
            return -1;
        }
    }
    return 0;
}
