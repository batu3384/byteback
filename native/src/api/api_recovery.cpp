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
//
// Evidence protection (the cardinal rule of recovery software): a physical
// drive scan must never write recovery output back onto the scanned disk —
// every write can destroy unrecovered data. The Electron shell enforces this
// in its main process (recover-dest-guard via resolveVolume); the facade has
// no shell above it, so the guard lives here at the facade boundary. The
// destination is canonicalized FIRST (GetFinalPathNameByHandleW on Windows,
// std::filesystem::canonical on POSIX) so junctions, symlinks, 8.3 aliases
// and "\\?\" wrapping cannot disguise the volume, then the backing physical
// disks of that volume are compared with the scanned drive index. Volume
// identity is resolved through the volume GUID path (GetVolumePathName +
// GetVolumeNameForVolumeMountPoint composition), never the DOS letter — a
// letterless volume folder-mounted inside another volume would otherwise
// extent the host disk and evade the guard. The guard FAILS CLOSED: when
// the destination volume cannot be classified, recovery is rejected rather
// than risk overwriting evidence. The canonical path — not the caller's
// spelling — is what the worker writes into, so the validated location is
// also the written location (single validation point; the residual
// validate/write race is documented below). Image scans are exempt exactly
// like the bridge: the evidence is a static file, writes to its host
// volume cannot destroy it.
//
// Residual TOCTOU (documented, inherent): the guard runs synchronously at
// call time while the writes happen later on the worker thread. Re-validated
// input is frozen to the canonical target, but an attacker (or a careless
// script) with write access can still swap a path component for a reparse
// point after validation, or delete and recreate the destination; no
// user-mode API closes that window without re-validating every write, which
// still races. This mirrors the shell's own validate-then-write model.
#include "byteback_api.h"
#include "api_common.h"
#include "api_session.h"
#include "byteback_recovery.h"
#include "byteback_io.h"
#include "recovery/path_util.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#define NOMINMAX // windows.h min/max macros break std::min/std::max
#include <windows.h>
#include <winioctl.h>
#endif

namespace byteback::api {

std::string canonicalizeExistingDir(const std::string& dir) {
    if (dir.empty()) return {};
#ifdef _WIN32
    // Open the directory itself; FILE_FLAG_BACKUP_SEMANTICS is the only way
    // to open a directory handle. Access 0 — metadata query only, no read.
    // The open resolves junctions/symlinks/8.3 aliases, so the final-path
    // query below reports the real target, never the disguise.
    const std::wstring wide = byteback::utf8Path(dir).wstring();
    HANDLE h = CreateFileW(wide.c_str(), 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    wchar_t buf[32768];
    const DWORD n = GetFinalPathNameByHandleW(
        h, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])) - 1,
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0])) return {};
    buf[n] = L'\0';
    return byteback::pathToUtf8(std::filesystem::path(std::wstring(buf, n)));
#else
    // realpath semantics: the destination must exist (the facade requires an
    // existing directory anyway), so std::filesystem::canonical never needs
    // the walk-up fallback the Electron shell's JS validator carries.
    std::error_code ec;
    const auto canon = std::filesystem::canonical(byteback::utf8Path(dir), ec);
    if (ec) return {};
    return byteback::pathToUtf8(canon);
#endif
}

namespace {

#ifdef _WIN32
// ASCII case-insensitive prefix match — locale-independent, same discipline
// as asciiLower elsewhere in the facade.
bool startsWithNoCase(const std::string& s, const char* prefix) {
    for (size_t i = 0; prefix[i] != '\0'; ++i) {
        if (i >= s.size()) return false;
        if (asciiLower(s[i]) != asciiLower(prefix[i])) return false;
    }
    return true;
}

// IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS on an open volume device, growing the
// buffer for multi-extent (spanned) volumes — the same loop shape as
// resolveDriveLetter in volume_mapper_win.cpp. The ioctl does NOT work on
// plain directory handles (ERROR_INVALID_PARAMETER, verified empirically);
// it must target the volume device itself.
std::vector<int> diskExtentsOfVolumeHandle(HANDLE hVol) {
    std::vector<int> out;
    std::vector<uint8_t> buf(sizeof(VOLUME_DISK_EXTENTS) + 16 * sizeof(DISK_EXTENT));
    DWORD br = 0;
    auto* ext = reinterpret_cast<VOLUME_DISK_EXTENTS*>(buf.data());
    for (;;) {
        if (DeviceIoControl(hVol, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                            nullptr, 0, ext, static_cast<DWORD>(buf.size()), &br, nullptr)
            && ext->NumberOfDiskExtents > 0) {
            break;
        }
        if (GetLastError() != ERROR_MORE_DATA) return {};
        if (buf.size() > sizeof(VOLUME_DISK_EXTENTS) + 256 * sizeof(DISK_EXTENT)) return {};
        buf.resize(buf.size() + 16 * sizeof(DISK_EXTENT));
        ext = reinterpret_cast<VOLUME_DISK_EXTENTS*>(buf.data());
    }
    for (DWORD i = 0; i < ext->NumberOfDiskExtents; ++i) {
        const int disk = static_cast<int>(ext->Extents[i].DiskNumber);
        if (std::find(out.begin(), out.end(), disk) == out.end()) out.push_back(disk);
    }
    return out;
}

// Environment root as UTF-8, empty when unset. Wide read so non-ASCII
// profile paths survive (Turkish user profiles are a real case here).
std::string envVarUtf8(const wchar_t* name) {
    wchar_t buf[32768];
    const DWORD n = GetEnvironmentVariableW(name, buf,
        static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0])) return {};
    return byteback::pathToUtf8(std::filesystem::path(std::wstring(buf, n)));
}

// Backslash-normalized ASCII-lowercase — the comparison form for every
// destination policy check, same discipline as the shell validator's
// canon().
std::string canonicalCompareForm(std::string s) {
    for (char& c : s) {
        if (c == '/') c = '\\';
        c = asciiLower(c);
    }
    return s;
}

// dest == root or dest underneath root. Root already compare-formed.
bool underRootNoCase(const std::string& destCompare, const std::string& rootCompare) {
    if (rootCompare.empty()) return false;
    if (destCompare == rootCompare) return true;
    return destCompare.size() > rootCompare.size() &&
           destCompare.compare(0, rootCompare.size(), rootCompare) == 0 &&
           destCompare[rootCompare.size()] == '\\';
}
#endif // _WIN32

} // namespace

const char* destPolicyViolation(const std::string& canonicalDest) {
#ifdef _WIN32
    // The structural+location policy of the shell's recover-dest-validator,
    // ported to operate on the already-canonical destination. What does NOT
    // need porting: the "\\?\"-strip, 8.3 and junction collapse (already
    // done by canonicalizeExistingDir — the canonical form IS the truth),
    // the absolute-shape test (the canonical form is absolute by
    // construction) and the trailing dot/space test (writes go through the
    // "\\?\"-prefixed canonical path, where Win32 name normalization — the
    // collapse that made dotted names dangerous — is off).
    if (startsWithNoCase(canonicalDest, "\\\\?\\UNC\\")) {
        return "network shares are not valid recovery destinations";
    }
    std::string body = canonicalDest;
    if (startsWithNoCase(body, "\\\\?\\")) body = body.substr(4);
    const std::string dest = canonicalCompareForm(body);

    const std::string systemRoot = envVarUtf8(L"SystemRoot");
    const std::string programFiles = envVarUtf8(L"ProgramFiles");
    const std::string programFilesX86 = envVarUtf8(L"ProgramFiles(x86)");
    const std::string appData = envVarUtf8(L"APPDATA");
    const std::string programData = envVarUtf8(L"ProgramData");

    struct Root { std::string path; const char* reason; };
    std::vector<Root> roots = {
        { systemRoot.empty() ? "C:\\Windows" : systemRoot, "inside the system root" },
        { programFiles.empty() ? "C:\\Program Files" : programFiles, "inside Program Files" },
        { programFilesX86.empty() ? "C:\\Program Files (x86)" : programFilesX86, "inside Program Files" },
    };
    // Persistence locations: any file written here is auto-executed at
    // logon/boot — recovery output must never land in one. No fallback when
    // the variable is unset, same as the shell validator.
    if (!appData.empty()) {
        roots.push_back({ appData + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
                          "inside a startup folder" });
    }
    if (!programData.empty()) {
        roots.push_back({ programData + "\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
                          "inside a startup folder" });
    }
    for (const auto& root : roots) {
        if (underRootNoCase(dest, canonicalCompareForm(root.path))) return root.reason;
    }
    return nullptr;
#else
    // POSIX has neither the Windows persistence locations nor the UNC/device
    // path forms; the evidence guard still applies there unchanged.
    (void)canonicalDest;
    return nullptr;
#endif
}

std::optional<std::vector<int>> destDiskNumbers(const std::string& canonicalDest) {
#ifdef _WIN32
    // Input is the canonicalizeExistingDir output form: "\\?\X:\...",
    // "\\?\Volume{guid}\..." or "\\?\UNC\server\share\...".
    //
    // Volume identity is resolved through the volume GUID path, never the
    // DOS drive letter. A letterless volume can be folder-mounted inside
    // another volume (C:\mnt\disk2): the canonical DOS path of a destination
    // inside it carries the HOST volume's letter, so letter-keyed resolution
    // extents the wrong disk and the evidence guard is evadable.
    // GetVolumePathName finds the mount point actually hosting the path (a
    // folder mount point when one shadows the path), and
    // GetVolumeNameForVolumeMountPoint maps that mount point to the volume's
    // own GUID name regardless of letters. Composition verified empirically:
    // on a lettered volume both the GUID path and the direct \\.\X: device
    // open yield the same extents; nonexistent volumes and UNC shapes fail
    // the first step. The volume device open + extents ioctl need no admin
    // (verified), unlike resolveDriveLetter, which finishes by opening the
    // physical disk for sector probing.
    std::string rest = canonicalDest;
    if (startsWithNoCase(rest, "\\\\?\\UNC\\")) return std::nullopt;
    if (startsWithNoCase(rest, "\\\\?\\")) rest = rest.substr(4);
    if (rest.size() >= 2 && rest[0] == '\\' && rest[1] == '\\') return std::nullopt;

    std::wstring deviceWide;
    if (startsWithNoCase(rest, "Volume{")) {
        // Input already in volume-GUID form (a letterless volume spelled
        // directly): the volume device path is the guid prefix itself, no
        // mount-point lookup needed.
        const size_t close = rest.find('}');
        if (close == std::string::npos) return std::nullopt;
        deviceWide = byteback::utf8Path("\\\\?\\" + rest.substr(0, close + 1)).wstring();
    } else {
        // Anything that is not an absolute drive-letter path is
        // unclassifiable here — critically, GetVolumePathName silently
        // resolves RELATIVE input against the process CWD, which would
        // classify the wrong volume entirely.
        if (!(rest.size() >= 2 && rest[1] == ':' &&
              ((rest[0] >= 'A' && rest[0] <= 'Z') || (rest[0] >= 'a' && rest[0] <= 'z'))))
            return std::nullopt;
        const std::wstring wide = byteback::utf8Path(rest).wstring();
        wchar_t mountRoot[4096];
        if (!GetVolumePathNameW(wide.c_str(), mountRoot,
                                static_cast<DWORD>(sizeof(mountRoot) / sizeof(mountRoot[0]))))
            return std::nullopt;
        wchar_t guidName[512];
        if (!GetVolumeNameForVolumeMountPointW(mountRoot, guidName,
                                               static_cast<DWORD>(sizeof(guidName) / sizeof(guidName[0]))))
            return std::nullopt;
        // "\\?\Volume{guid}\" minus the trailing backslash is the volume
        // device object; with the backslash it is the root directory.
        deviceWide = guidName;
        if (!deviceWide.empty() && deviceWide.back() == L'\\') deviceWide.pop_back();
    }
    HANDLE hVol = CreateFileW(deviceWide.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, 0, nullptr);
    if (hVol == INVALID_HANDLE_VALUE) return std::nullopt;
    std::vector<int> out = diskExtentsOfVolumeHandle(hVol);
    CloseHandle(hVol);
    if (out.empty()) return std::nullopt;
    return out;
#else
    // POSIX has no physical-drive scans in this engine generation and no
    // disk-extents machinery — always unclassifiable, so any future
    // physical-drive scan fails closed rather than unguarded.
    (void)canonicalDest;
    return std::nullopt;
#endif
}

DestEvidenceVerdict destEvidenceVerdict(const std::string& canonicalDest, int scannedDriveIndex) {
    // Evidence-image scans are exempt exactly like the bridge: the image is
    // a static file, host-volume writes cannot destroy it.
    if (scannedDriveIndex < 0) return DestEvidenceVerdict::clean;
    const std::optional<std::vector<int>> disks = destDiskNumbers(canonicalDest);
    if (!disks) return DestEvidenceVerdict::unclassifiable;
    if (std::find(disks->begin(), disks->end(), scannedDriveIndex) != disks->end())
        return DestEvidenceVerdict::evidence;
    return DestEvidenceVerdict::clean;
}

} // namespace byteback::api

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

// Writability preflight: create and remove a uniquely-named empty probe in
// the canonical destination. Existence plus directory-ness says nothing
// about write access — without this probe an unwritable destination is
// accepted at call time and the failure surfaces only as per-file worker
// failures the caller cannot attribute (the ABI carries no per-file
// status). Runs through the canonical path, so the probed location is the
// written location.
bool probeWritable(const std::string& canonicalDest) {
    static std::atomic<unsigned long long> ctr{0};
    const unsigned long long tick = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const std::string name = ".bb-wprobe-" + std::to_string(tick) + "-" +
                             std::to_string(ctr.fetch_add(1)) + ".tmp";
    const auto probe = byteback::utf8Path(canonicalDest) / name;
    {
        std::ofstream os(probe, std::ios::binary | std::ios::trunc);
        if (!os.good()) return false;
    }
    std::error_code ec;
    std::filesystem::remove(probe, ec);
    return true;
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
//
// The walk only identifies rows: getFiles deliberately omits resident_blob
// (list paging would haul every small file's payload through the renderer's
// page queries), so every matched id is reloaded through getFileById — the
// exact row loader the bridge recovery path uses (loadRecoverRecord) — and
// NTFS resident payloads reach RecoveryEngine intact. A row that vanishes
// between walk and reload (resume restarts the metadata phase and clears
// scan records) counts as not found.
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
        const byteback::FileRecord full = s->store.getFileById(out[i].id, s->scanId);
        if (full.id <= 0) {
            missing = wanted[i];
            return false;
        }
        out[i] = full;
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

    // Reader binding parameters, derived exactly like the scan legs derive
    // them (see file header). target carries the image path for evidence
    // sources; physical drives bind through driveIndex alone. Resolved
    // before the destination gate because the evidence guard needs the
    // scanned disk index.
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveSource(s->sourceId, drivePath, target, driveIndex)) {
        setError("bb_recover_files: invalid source id: " + s->sourceId);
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

    // Canonicalize BEFORE the evidence comparison and keep the canonical
    // form for writing: junctions/symlinks/8.3/\\?\ disguises collapse onto
    // the real target, and the validated location is the written location.
    // See the file header for the guard model and the residual TOCTOU.
    const std::string canonicalDest = byteback::api::canonicalizeExistingDir(destDir);
    if (canonicalDest.empty()) {
        setError("bb_recover_files: cannot resolve destination directory: " + destDir);
        return -1;
    }
    {
        std::error_code ec;
        if (!std::filesystem::is_directory(byteback::utf8Path(canonicalDest), ec)) {
            setError("bb_recover_files: destination is not a directory: " + destDir);
            return -1;
        }
    }

    // System/persistence location policy: the shell's recover-dest-validator
    // blocklist, enforced here at the facade boundary because facade
    // consumers have no shell above them. Operates on the canonical form, so
    // no spelling disguise reaches the comparison.
    if (const char* violation = byteback::api::destPolicyViolation(canonicalDest)) {
        setError(std::string("bb_recover_files: destination rejected: ") + violation);
        return -1;
    }

    // Evidence guard: a physical-drive scan must never write onto the
    // scanned disk. driveIndex < 0 means an evidence image — the image is a
    // static file and host-volume writes cannot destroy it, matching the
    // bridge exactly (isDestOnEvidence only fires for scannedDriveIndex >= 0).
    // FAIL CLOSED otherwise: a destination volume that cannot be classified
    // rejects the recovery — an unverifiable destination is indistinguishable
    // from evidence media.
    const byteback::api::DestEvidenceVerdict evidenceVerdict =
        byteback::api::destEvidenceVerdict(canonicalDest, driveIndex);
    if (evidenceVerdict == byteback::api::DestEvidenceVerdict::evidence) {
        setError("bb_recover_files: destination is on the scanned source disk; "
                 "writing would destroy unrecovered data");
        return -1;
    }
    if (evidenceVerdict == byteback::api::DestEvidenceVerdict::unclassifiable) {
        setError("bb_recover_files: cannot verify the destination volume's physical "
                 "disk; refusing recovery rather than risk overwriting evidence");
        return -1;
    }

    // Writability preflight: existence is not write access, and a failure
    // discovered only on the worker cannot be attributed through the ABI.
    if (!probeWritable(canonicalDest)) {
        setError("bb_recover_files: destination directory is not writable: " + destDir);
        return -1;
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
    job.destDir = canonicalDest;
    job.cb = cb;
    job.user = user;

    std::string missing;
    if (!resolvePaths(s, wanted, job.records, missing)) {
        setError("bb_recover_files: path not in scan results: " + missing);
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
