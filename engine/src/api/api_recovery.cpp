// api_recovery.cpp — bb_recover_files: id-based recovery over the scan
// database, the plain-C port of the bridge's batch recovery path
// (bridge_wipe.cpp BatchRecoverWorker) without the N-API promise machinery.
// The facade contract hands stable scan-row ids back in bb_file_entry, so
// each id resolves straight to its row — no path round-trip, no truncation
// limit — and the records are then recovered exactly like the bridge
// recovers them: per-record reader binding through bindReaderForRecord,
// flat output into dest_dir, scan-row recovered-count bookkeeping on
// success, per-file outcome visible in the ABI.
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
// PhysicalDriveN itself is positional, not media identity. Before recovery
// re-resolves it, verifySessionPhysicalMedia compares the device/volume
// identity snapshot captured at scan start; a renumbered or unverifiable
// slot fails closed before either evidence reads or destination validation.
// Phase 2 sessions are in-memory, so a future cross-restart scan-adopt API
// must persist the same identity in the scan database.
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
#include "fs/vss_scanner.h"
#include "recovery/media_repair.h"
#include "recovery/path_util.h"
#include "recovery/preview_reader.h"
#include "forensic/audit_logger.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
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
#else
#include <sys/statvfs.h>
#include "io/volume_mapper_posix.h"
#endif

namespace byteback::api {

std::string canonicalizeExistingDir(const std::string& dir) {
    if (dir.empty()) return {};
#ifdef _WIN32
    // Open the directory itself; FILE_FLAG_BACKUP_SEMANTICS is the only way
    // to open a directory handle. Access 0 — metadata query only, no read.
    // The open resolves junctions/symlinks/8.3 aliases, so the final-path
    // query below reports the real target, never the disguise.
    auto path = byteback::utf8Path(dir);
    path.make_preferred();
    std::wstring wide = path.wstring();
    if (wide.find(L'\0') != std::wstring::npos) return {};
    const bool localAbsolute = wide.size() >= 3 && wide[1] == L':' && wide[2] == L'\\' &&
        ((wide[0] >= L'A' && wide[0] <= L'Z') || (wide[0] >= L'a' && wide[0] <= L'z'));
    if (localAbsolute && wide.size() >= MAX_PATH) {
        // Extended paths bypass Win32 dot-segment normalization. Normalize
        // first, then still resolve junctions by handle before applying policy.
        wchar_t full[32768];
        const DWORD length = GetFullPathNameW(wide.c_str(), static_cast<DWORD>(std::size(full)), full, nullptr);
        if (!length || length >= std::size(full) - 4) return {};
        wide = L"\\\\?\\" + std::wstring(full, length);
    }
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
    // POSIX destination policy: block protected OS/kernel/virtual-fs roots
    // and user/system persistence directories (autostart, LaunchAgents/Daemons, SSH).
    if (canonicalDest.empty()) return nullptr;
    std::string norm;
    norm.reserve(canonicalDest.size());
    for (char c : canonicalDest) {
        if (c == '/' && !norm.empty() && norm.back() == '/') continue;
        norm.push_back(c);
    }
    while (norm.size() > 1 && norm.back() == '/') norm.pop_back();
    if (norm.empty() || norm[0] != '/') {
        // Non-POSIX absolute paths (e.g. Windows "\\?\C:\Windows" in cross-platform tests)
        // are not POSIX system directories.
        return nullptr;
    }

    std::string lower;
    lower.reserve(norm.size());
    for (char c : norm) lower.push_back(asciiLower(c));

    auto isUnderPosixRoot = [](const std::string& path, const char* root) {
        const size_t n = std::strlen(root);
        if (path.size() < n) return false;
        if (path.compare(0, n, root) != 0) return false;
        return path.size() == n || path[n] == '/';
    };

    static constexpr const char* kProtectedExactRoots[] = {
        "/etc", "/private/etc", "/usr", "/bin", "/sbin",
        "/boot", "/lib", "/lib64", "/sys", "/proc", "/dev"
    };
    for (const char* root : kProtectedExactRoots) {
        if (isUnderPosixRoot(norm, root)) {
            return "inside a protected system directory";
        }
    }

    static constexpr const char* kProtectedCiRoots[] = {
        "/system", "/library", "/applications"
    };
    for (const char* root : kProtectedCiRoots) {
        if (isUnderPosixRoot(lower, root)) {
            return "inside a protected system directory";
        }
    }

    auto hasBoundedSegment = [](const std::string& haystack, const char* needle) {
        const size_t n = std::strlen(needle);
        size_t pos = 0;
        while ((pos = haystack.find(needle, pos)) != std::string::npos) {
            const size_t end = pos + n;
            if (end == haystack.size() || haystack[end] == '/') return true;
            pos += 1;
        }
        return false;
    };
    if (hasBoundedSegment(norm, "/.config/autostart") ||
        hasBoundedSegment(norm, "/.ssh") ||
        hasBoundedSegment(lower, "/library/launchagents") ||
        hasBoundedSegment(lower, "/library/launchdaemons")) {
        return "inside a persistence or credential directory";
    }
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
        const std::wstring wide = byteback::utf8Path(
            rest.size() >= MAX_PATH ? canonicalDest : rest).wstring();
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
    // POSIX: the mount table maps the destination directory to its backing
    // block device; nullopt means "not a physical disk" (tmpfs/network), and
    // the overlap check treats unknown as unclassifiable exactly like Windows.
    return byteback::posixmap::diskNumbersForDir(canonicalDest);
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
    bb_recover_result_cb resultCb = nullptr;
    void* user = nullptr;
    int driveIndex = 0;
    std::vector<uint64_t> ids; // request-order echo for per-file results
    std::string volumePath; // evidence image path; empty for physical drives
    std::shared_ptr<byteback::VirtualVolume> raid; // assembled RAID set, when the source is one
    std::shared_ptr<byteback::DiskReader> fvek; // unlocked key of an encrypted source, if any
    bool preserveStructure = false;
    bool repairCorruptedMedia = false;
    bb_conflict_policy conflictPolicy = BB_CONFLICT_RENAME;
};

bool isUnderCanonicalRoot(const std::string& canonicalRoot, const std::string& canonicalChild) {
    if (canonicalChild.size() < canonicalRoot.size()) return false;
#ifdef _WIN32
    auto eq = [](char a, char b) { return byteback::api::asciiLower(a) == byteback::api::asciiLower(b); };
    const char sep = '\\';
#else
    auto eq = [](char a, char b) { return a == b; };
    const char sep = '/';
#endif
    for (size_t i = 0; i < canonicalRoot.size(); ++i) {
        if (!eq(canonicalRoot[i], canonicalChild[i])) return false;
    }
    if (canonicalChild.size() == canonicalRoot.size()) return true;
    return canonicalRoot.back() == sep || canonicalChild[canonicalRoot.size()] == sep;
}

std::string parentDirectoryOf(const std::string& recordPath) {
    const size_t pos = recordPath.find_last_of("/\\");
    if (pos == std::string::npos) return {};
    return recordPath.substr(0, pos);
}

bool prepareRecordDestDir(const std::string& canonicalRoot, const byteback::FileRecord& rec,
                          bool preserveStructure, std::string& outDir, std::string& err) {
    outDir = canonicalRoot;
    if (!preserveStructure) return true;
    const std::string rel = byteback::safeRelativeDir(parentDirectoryOf(rec.path));
    if (rel.empty()) return true;
    const std::string joined = byteback::joinDestDir(canonicalRoot, rel);
    std::error_code ec;
    std::filesystem::create_directories(byteback::utf8Path(joined), ec);
    if (ec) {
        err = "cannot create destination subdirectory";
        return false;
    }
    const std::string canonSub = byteback::api::canonicalizeExistingDir(joined);
    if (canonSub.empty() || !isUnderCanonicalRoot(canonicalRoot, canonSub)) {
        err = "destination subdirectory escaped destination root";
        return false;
    }
    outDir = canonSub;
    return true;
}

void fireProgress(const RecoverJob& job, uint32_t done, uint32_t total) {
    if (!job.cb) return;
    try {
        job.cb(done, total, job.user);
    } catch (...) {
        // A throwing user callback must not corrupt recovery state — same
        // discipline as the scan callbacks in api_scan.cpp.
    }
}

void fireResult(const RecoverJob& job, size_t index, bb_recover_status status,
                const std::string& path, const std::string& error, int repaired = 0) {
    if (!job.resultCb) return;
    bb_recover_result r{};
    r.file_id = index < job.ids.size() ? job.ids[index] : 0;
    r.status = status;
    byteback::api::copyTruncated(r.path, sizeof(r.path), path);
    byteback::api::copyTruncated(r.error, sizeof(r.error), error);
    r.repaired = repaired;
    try {
        job.resultCb(&r, job.user);
    } catch (...) {
        // Same discipline as every facade callback.
    }
}

// RecoveryEngine collapses read-dead and write-failed into success=false;
// the error string is the only signal. Write failures carry write/dest in
// their messages — heuristic mapping, documented: statuses exist so the
// consumer can distinguish retryable-write from dead-source, not so the
// facade re-engineers the engine error taxonomy.
bb_recover_status statusOfFailure(const byteback::RecoveryResult& r) {
    std::string low;
    low.reserve(r.error.size());
    for (char c : r.error) low.push_back(byteback::api::asciiLower(c));
    if (low.find("write") != std::string::npos || low.find("dest") != std::string::npos) {
        return BB_RECOVER_WRITE_FAILED;
    }
    return BB_RECOVER_SOURCE_GONE;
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
    size_t index = 0;
    auto& running = job.session->recoverContinue;
    const uint32_t total = static_cast<uint32_t>(job.records.size());
    try {
        byteback::RecoveryEngine engine;
        // Reuse one source reader across non-VSS records instead of re-opening
        // the drive/image (CreateFile / E01 / VHD header parse) on every file.
        byteback::DiskReader sharedReader;
        bool sharedBound = false;
        std::string sharedBindErr;
        for (; index < job.records.size() && running.load(); ++index) {
            const auto& rec = job.records[index];
            byteback::RecoveryResult one;
            bool skipped = false;
            std::string skippedPath;
            try {
                std::string targetDir;
                std::string dirErr;
                if (!prepareRecordDestDir(job.destDir, rec, job.preserveStructure, targetDir, dirErr)) {
                    one.success = false;
                    one.error = dirErr;
                } else {
                    bool readyToWrite = true;
                    if (job.conflictPolicy != BB_CONFLICT_RENAME) {
                        const auto candidate = byteback::utf8Path(targetDir) /
                                               byteback::utf8Path(byteback::safeBasename(rec.name));
                        std::error_code ec;
                        const auto st = std::filesystem::symlink_status(candidate, ec);
                        if (!ec && std::filesystem::exists(st)) {
                            if (job.conflictPolicy == BB_CONFLICT_SKIP) {
                                skipped = true;
                                skippedPath = byteback::pathToUtf8(candidate);
                                readyToWrite = false;
                            } else if (job.conflictPolicy == BB_CONFLICT_OVERWRITE) {
                                if (std::filesystem::is_symlink(st) || !std::filesystem::is_regular_file(st)) {
                                    one.success = false;
                                    one.error = "cannot overwrite non-regular destination entry";
                                    readyToWrite = false;
                                } else if (!std::filesystem::remove(candidate, ec) || ec) {
                                    one.success = false;
                                    one.error = "cannot remove existing destination file for overwrite";
                                    readyToWrite = false;
                                }
                            }
                        }
                    }
                    if (readyToWrite) {
                        if (!rec.residentData.empty()) {
                            byteback::DiskReader unusedReader;
                            one = engine.recoverFile(unusedReader, rec, targetDir, nullptr, &running, job.repairCorruptedMedia);
                        } else if (!byteback::vssDevicePathFromRecord(rec).empty()) {
                            byteback::DiskReader vssReader;
                            std::string err;
                            if (!byteback::bindReaderForRecord(vssReader, rec, job.driveIndex,
                                                               job.raid, err, job.volumePath)) {
                                one.success = false;
                                one.error = err;
                            } else {
                                one = engine.recoverFile(vssReader, rec, targetDir, nullptr, &running, job.repairCorruptedMedia);
                            }
                        } else {
                            if (!sharedBound) {
                                sharedBound = byteback::bindReaderForRecord(
                                    sharedReader, rec, job.driveIndex, job.raid, sharedBindErr, job.volumePath);
                                if (sharedBound && job.fvek) {
                                    sharedReader.copyXtsFvekFrom(*job.fvek);
                                }
                            }
                            if (!sharedBound) {
                                one.success = false;
                                one.error = sharedBindErr;
                            } else {
                                one = engine.recoverFile(sharedReader, rec, targetDir, nullptr, &running, job.repairCorruptedMedia);
                            }
                        }
                    }
                }
            } catch (...) {
                one.success = false;
                one.error = "recovery failed with an internal error";
            }
            if (skipped) {
                fireResult(job, index, BB_RECOVER_SKIPPED, skippedPath, "");
                fireProgress(job, static_cast<uint32_t>(index + 1), total);
                continue;
            }
            // Bridge bookkeeping mirror: only a clean full recovery counts
            // against the scan row (countsAsRecovered rejects zero-filled
            // and failed writes).
            if (byteback::countsAsRecovered(one) && job.scanId > 0) {
                job.session->store.incrementRecovered(job.scanId);
            }
            // I5-lite: recovery audit parity with BatchRecoverWorker — only
            // successful recoveries with a real output path are chained.
            // Per-db binding (N1): the session's own keyed logger — a recovery
            // worker outliving its scan can overlap a later session, and the
            // event must still land in THIS scan db's chain.
            if (one.success && !one.destPath.empty()) {
                const uint64_t fid = index < job.ids.size() ? job.ids[index] : 0;
                if (fid != 0 && (!one.md5Hash.empty() || !one.sha256Hash.empty())) {
                    std::lock_guard<std::mutex> hlock(job.session->recoverHashMu);
                    job.session->recoveredHashes[fid] = {one.md5Hash, one.sha256Hash};
                }
                job.session->auditLogger->LogEvent(
                    "RECOVER | scan=" + std::to_string(job.scanId) +
                    " file=" + std::to_string(fid) +
                    " dest=" + one.destPath +
                    " bytes=" + std::to_string(one.bytesRecovered) +
                    (one.md5Hash.empty() ? "" : " md5=" + one.md5Hash) +
                    (one.sha256Hash.empty() ? "" : " sha256=" + one.sha256Hash));
            }
            // Per-file outcome: a dead source or failed write is visible in
            // the ABI now instead of hiding inside the progress count.
            if (byteback::countsAsRecovered(one)) {
                fireResult(job, index, BB_RECOVER_OK, one.destPath, "", one.repairedPath.empty() ? 0 : 1);
            } else if (one.cancelled) {
                fireResult(job, index, BB_RECOVER_ABORTED, "", one.error);
            } else if (one.success) {
                // Written but zero-filled: the extents no longer carry data.
                fireResult(job, index, BB_RECOVER_SOURCE_GONE, "",
                           one.error.empty()
                               ? "source extents no longer carry data; zero-filled stub"
                               : one.error);
            } else {
                fireResult(job, index, statusOfFailure(one), "", one.error);
            }
            fireProgress(job, static_cast<uint32_t>(index + 1), total);
        }
    } catch (...) {
        // Allocation failure and worse: the batch dies, but the re-entry
        // flag below must still clear or the session can never recover
        // again. Files never attempted still owe the consumer a result —
        // the ABI promises one per requested file.
    }
    if (index < job.records.size()) {
        for (; index < job.records.size(); ++index) {
            fireResult(job, index, BB_RECOVER_ABORTED, "", "recovery batch aborted");
        }
        fireProgress(job, total, total);
    }
    job.session->recoverActive.store(false, std::memory_order_release);
}

// Resolve caller file ids straight against the scan rows: getFileById is
// scan-scoped, so an id from another scan — or a dead id from before a
// RESET (resume row-clearing deletes the rows, and AUTOINCREMENT never
// reissues them) — simply fails to load. The rows ARE the generation, and
// resolveMu makes the check atomic against the reset itself (N2): the
// generation boundary — watermark plus row clear — lands inside the same
// lock before BB_SCAN_EVENT_RESET fires, so a resolution either completed
// before the consumer could know the ids were dead, or it runs here after
// the boundary and fails. The watermark check rejects the dead generation
// even before the db roundtrip: every id the dying generation exposed is at
// or below it, every replacement id above it. getFileById returns the full
// row including resident_blob, so NTFS resident payloads reach
// RecoveryEngine intact.
bool resolveIds(bb_scan_session* s, const uint64_t* fileIds, uint32_t count,
                std::vector<byteback::FileRecord>& out, uint64_t& missing) {
    std::lock_guard<std::mutex> lock(s->resolveMu);
    out.resize(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (fileIds[i] <= s->resetWatermark) {
            missing = fileIds[i];
            return false;
        }
        const byteback::FileRecord full =
            s->store.getFileById(static_cast<int64_t>(fileIds[i]), s->scanId);
        if (full.id <= 0) {
            missing = fileIds[i];
            return false;
        }
        out[i] = full;
    }
    return true;
}

} // namespace

int bb_recover_files(bb_scan_session* s, const uint64_t* file_ids, uint32_t count,
                     const char* dest_dir, bb_recover_progress_cb cb,
                     bb_recover_result_cb result_cb, void* user) {
    return bb_recover_files_ex(s, file_ids, count, dest_dir, nullptr, cb, result_cb, user);
}

int bb_check_dest_space(const char* folder, uint64_t* available_bytes_out) {
    if (!folder || folder[0] == '\0' || !available_bytes_out) {
        setError("bb_check_dest_space: invalid argument");
        return -1;
    }
    // Walk up to the nearest existing parent: the destination folder itself
    // often does not exist before recovery creates it.
    std::filesystem::path probe;
    {
        const std::filesystem::path start = byteback::utf8Path(folder);
        std::error_code ec;
        probe = std::filesystem::weakly_canonical(start, ec);
        if (ec || probe.empty()) probe = start;
        while (!std::filesystem::exists(probe, ec) && probe.has_parent_path()) {
            probe = probe.parent_path();
        }
    }
    std::error_code existsEc;
    if (!std::filesystem::exists(probe, existsEc)) {
        setError("bb_check_dest_space: path does not exist");
        return -1;
    }
#ifdef _WIN32
    ULARGE_INTEGER avail{};
    if (!GetDiskFreeSpaceExW(probe.c_str(), &avail, nullptr, nullptr)) {
        setError("bb_check_dest_space: free space query failed");
        return -1;
    }
    *available_bytes_out = static_cast<uint64_t>(avail.QuadPart);
#else
    struct statvfs st {};
    if (statvfs(probe.c_str(), &st) != 0) {
        setError("bb_check_dest_space: free space query failed");
        return -1;
    }
    *available_bytes_out = static_cast<uint64_t>(st.f_bavail) * st.f_frsize;
#endif
    return 0;
}


int bb_recover_files_ex(bb_scan_session* s, const uint64_t* file_ids, uint32_t count,
                        const char* dest_dir, const bb_recover_options* opts,
                        bb_recover_progress_cb cb, bb_recover_result_cb result_cb,
                        void* user) {
    if (opts && (opts->conflict_policy < BB_CONFLICT_RENAME ||
                 opts->conflict_policy > BB_CONFLICT_OVERWRITE)) {
        setError("bb_recover_files_ex: invalid conflict policy");
        return -1;
    }
    if (!s) {
        setError("bb_recover_files: session is null");
        return -1;
    }
    if (!file_ids || count == 0) {
        setError("bb_recover_files: no files to recover");
        return -1;
    }
    if (!dest_dir || dest_dir[0] == '\0') {
        setError("bb_recover_files: dest_dir is empty");
        return -1;
    }
    {
        std::lock_guard<std::mutex> lk(s->lifecycleMu);
        if (s->scanId <= 0) {
            setError("bb_recover_files: scan not started; nothing to recover from");
            return -1;
        }
    }

    // Reader binding parameters, derived exactly like the scan legs derive
    // them (see file header). target carries the image path for evidence
    // sources; physical drives bind through driveIndex alone. Resolved
    // before the destination gate because the evidence guard needs the
    // scanned disk index.
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveScanSource(*s, drivePath, target, driveIndex)) {
        setError("bb_recover_files: invalid source id: " + s->sourceId);
        return -1;
    }
    if (driveIndex >= 0) {
        // Recovery resolves file bytes through the same positional drive
        // string. Verify the media before both reading and applying the
        // evidence-destination guard; otherwise renumbering can read the
        // wrong disk and can make the overwrite guard compare the wrong disk.
        std::string mediaErr;
        if (!byteback::api::verifySessionPhysicalMedia(*s, driveIndex, mediaErr)) {
            setError("bb_recover_files: " + mediaErr + "; refusing recovery");
            return -1;
        }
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

    RecoverJob job;
    job.session = s;
    job.scanId = s->scanId;
    job.destDir = canonicalDest;
    job.cb = cb;
    job.resultCb = result_cb;
    job.user = user;
    job.ids.assign(file_ids, file_ids + count);

    uint64_t missing = 0;
    if (!resolveIds(s, file_ids, count, job.records, missing)) {
        setError("bb_recover_files: file id not in scan results: " + std::to_string(missing));
        return -1;
    }

    // When s->raid wraps a physical drive via RuntimeImageVolume, bindReaderForRecord
    // selects the cached VirtualVolume only when driveIndex == -1 (evidence-disk and
    // physical-media guards already ran above against the real driveIndex).
    job.driveIndex = s->raid ? -1 : driveIndex;
    job.volumePath = target.imagePath;
    job.fvek = s->fvek;
    job.raid = s->raid;
    if (opts) {
        job.preserveStructure = opts->preserve_structure != 0;
        job.repairCorruptedMedia = opts->repair_corrupted_media != 0;
        job.conflictPolicy = static_cast<bb_conflict_policy>(opts->conflict_policy);
    }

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
        s->recoverContinue.store(true);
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

void bb_recover_cancel(bb_scan_session* s) {
    if (s) s->recoverContinue.store(false);
}

// Resolves one file of the current generation and executes fn(rec, reader)
// using the session's persistent cached reader (or a fresh reader for VSS
// snapshots) so streaming video/hex/thumbnail calls avoid per-call drive opens,
// storage property IOCTLs, container BAT parses, and repeated SQLite lookups.
template <typename Fn>
int withPreviewReader(bb_scan_session* s, uint64_t fileId, const char* caller, Fn&& fn) {
    if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateCreated) {
        setError(std::string(caller) + ": no scan has started on this session");
        return -1;
    }
    if (s->resetFailed.load()) {
        setError(std::string(caller) + ": results could not be reset; the scan stopped");
        return -1;
    }
    std::lock_guard<std::mutex> previewLock(s->previewMu);
    const uint32_t curGen = s->resultsGeneration.load();
    byteback::FileRecord rec;
    if (s->cachedPreviewFileId == fileId && s->cachedPreviewGen == curGen) {
        rec = s->cachedPreviewRec;
    } else {
        std::vector<byteback::FileRecord> records;
        uint64_t missing = 0;
        if (!resolveIds(s, &fileId, 1, records, missing)) {
            setError(std::string(caller) + ": file is not in scan results");
            return -1;
        }
        rec = std::move(records[0]);
        if (s->resultsGeneration.load() == curGen) {
            s->cachedPreviewFileId = fileId;
            s->cachedPreviewGen = curGen;
            s->cachedPreviewRec = rec;
        }
    }

    if (!rec.residentData.empty()) {
        byteback::DiskReader unusedReader;
        return fn(rec, unusedReader);
    }

    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveScanSource(*s, drivePath, target, driveIndex)) {
        setError(std::string(caller) + ": invalid source id: " + s->sourceId);
        return -1;
    }

    const bool isVss = !byteback::vssDevicePathFromRecord(rec).empty();
    if (isVss) {
        std::string err;
        if (driveIndex >= 0 && !byteback::api::verifySessionPhysicalMedia(*s, driveIndex, err)) {
            setError(std::string(caller) + ": " + err);
            return -1;
        }
        byteback::DiskReader localReader;
        if (!byteback::bindReaderForRecord(localReader, rec, s->raid ? -1 : driveIndex, s->raid, err, target.imagePath)) {
            setError(std::string(caller) + ": " + err);
            return -1;
        }
        // VSS shadow copies already expose decrypted filesystem blocks through the
        // OS volume device — never double-decrypt them with the raw FVEK.
        return fn(rec, localReader);
    }

    const auto now = std::chrono::steady_clock::now();
    if (driveIndex >= 0 &&
        (!s->previewReaderBound || now - s->lastPreviewMediaVerify >= std::chrono::seconds(5))) {
        std::string err;
        if (!byteback::api::verifySessionPhysicalMedia(*s, driveIndex, err)) {
            s->previewReader.reset();
            s->previewReaderBound = false;
            setError(std::string(caller) + ": " + err);
            return -1;
        }
        s->lastPreviewMediaVerify = now;
    }

    if (!s->previewReaderBound || !s->previewReader || !s->previewReader->isOpen()) {
        auto r = std::make_unique<byteback::DiskReader>();
        std::string err;
        if (!byteback::bindReaderForRecord(*r, rec, s->raid ? -1 : driveIndex, s->raid, err, target.imagePath)) {
            setError(std::string(caller) + ": " + err);
            return -1;
        }
        if (s->fvek) {
            r->copyXtsFvekFrom(*s->fvek);
        }
        s->previewReader = std::move(r);
        s->previewReaderBound = true;
    }
    return fn(rec, *s->previewReader);
}

int bb_read_preview(bb_scan_session* s, uint64_t file_id, uint8_t* buf, uint32_t cap,
                    bb_preview_info* info) {
    if (!s || !buf || !info) {
        setError("bb_read_preview: null argument");
        return -1;
    }
    if (cap < byteback::kPreviewMaxBytes) {
        setError("bb_read_preview: buffer smaller than the preview prefix");
        return -1;
    }
    std::memset(info, 0, sizeof(*info));
    info->kind = BB_PREVIEW_NONE;
    return withPreviewReader(s, file_id, "bb_read_preview",
        [&](const byteback::FileRecord& rec, byteback::DiskReader& reader) -> int {
            const size_t previewCap = std::min<size_t>(cap, byteback::kImagePreviewMaxBytes);
            const byteback::FilePreviewResult preview =
                byteback::readFilePreview(reader, rec, previewCap);
            if (!preview.success) {
                setError("bb_read_preview: " + preview.error);
                return -1;
            }

            std::snprintf(info->mime, sizeof(info->mime), "%s", preview.mime.c_str());
            std::snprintf(info->note, sizeof(info->note), "%s", preview.note.c_str());
            if (preview.kind == "image") {
                info->kind = BB_PREVIEW_IMAGE;
            } else if (preview.kind == "text") {
                info->kind = BB_PREVIEW_TEXT;
            } else if (preview.kind == "binary") {
                info->kind = BB_PREVIEW_NONE;
                return 0;
            } else {
                info->kind = BB_PREVIEW_OTHER;
                return 0;
            }
            const uint32_t n = static_cast<uint32_t>(std::min<size_t>(preview.data.size(), cap));
            std::memcpy(buf, preview.data.data(), n);
            return static_cast<int>(n);
        });
}

int bb_read_prefix(bb_scan_session* s, uint64_t file_id, uint8_t* buf, uint32_t cap) {
    if (!s || !buf) {
        setError("bb_read_prefix: null argument");
        return -1;
    }
    if (cap < byteback::kPreviewMaxBytes) {
        setError("bb_read_prefix: buffer smaller than the preview prefix");
        return -1;
    }
    return withPreviewReader(s, file_id, "bb_read_prefix",
        [&](const byteback::FileRecord& rec, byteback::DiskReader& reader) -> int {
            std::vector<uint8_t> bytes;
            if (!byteback::readRecordPrefix(reader, rec, bytes, byteback::kPreviewMaxBytes)) {
                setError("bb_read_prefix: could not read the file's bytes");
                return -1;
            }
            const uint32_t n = static_cast<uint32_t>(std::min<size_t>(bytes.size(), cap));
            std::memcpy(buf, bytes.data(), n);
            return static_cast<int>(n);
        });
}

int bb_read_file_range(bb_scan_session* s, uint64_t file_id, uint64_t offset,
                       uint32_t len, uint8_t* buf, uint32_t* out_len) {
    if (!s || !buf || !out_len) {
        setError("bb_read_file_range: null argument");
        return -1;
    }
    *out_len = 0;
    if (len == 0) return 0;
    const uint32_t want = std::min<uint32_t>(len, static_cast<uint32_t>(byteback::kPreviewMaxBytes));
    return withPreviewReader(s, file_id, "bb_read_file_range",
        [&](const byteback::FileRecord& rec, byteback::DiskReader& reader) -> int {
    if (!rec.residentData.empty()) {
        if (offset >= rec.residentData.size()) return 0;
        const uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(want, rec.residentData.size() - offset));
        std::memcpy(buf, rec.residentData.data() + offset, take);
        *out_len = take;
        return 0;
    }
    if (rec.compressed) {
        setError("bb_read_file_range: compressed streams require full recovery or preview decode");
        return -1;
    }
    for (const auto& run : rec.runs) {
        if (run.apfsCryptoId != 0 || run.zfsCodec != 0 || run.btrfsCompression != 0) {
            setError("bb_read_file_range: encoded/encrypted runs require full recovery decode");
            return -1;
        }
    }
    if (rec.sizeBytes > 0 && offset >= rec.sizeBytes) return 0;
    const uint64_t remaining = rec.sizeBytes > 0 ? std::min<uint64_t>(want, rec.sizeBytes - offset) : want;
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;

    if (!rec.runs.empty()) {
        uint64_t logicalPos = 0;
        uint32_t written = 0;
        bool firstRun = true;
        for (const auto& run : rec.runs) {
            if (written >= remaining) break;
            if (run.sectorCount > UINT64_MAX / sectorSize) {
                setError("bb_read_file_range: run size overflow");
                return -1;
            }
            const uint64_t skip = (run.startSector == UINT64_MAX)
                ? 0
                : (run.byteOffset > 0 ? run.byteOffset : (firstRun ? rec.startByteOffset : 0));
            const uint64_t runBytes = byteback::dataRunPayloadBytes(run, sectorSize, skip);
            if (run.startSector != UINT64_MAX && run.startSector > UINT64_MAX / sectorSize) {
                setError("bb_read_file_range: run start overflow");
                return -1;
            }
            uint64_t runStart = (run.startSector == UINT64_MAX) ? 0 : (run.startSector * sectorSize);
            if (skip > 0 && run.startSector != UINT64_MAX) {
                if (runStart > UINT64_MAX - skip) {
                    setError("bb_read_file_range: run offset overflow");
                    return -1;
                }
                runStart += skip;
            }
            firstRun = false;
            if (logicalPos > UINT64_MAX - runBytes) break;
            if (logicalPos + runBytes <= offset) {
                logicalPos += runBytes;
                continue;
            }
            const uint64_t inRun = (offset > logicalPos) ? (offset - logicalPos) : 0;
            const uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(runBytes - inRun, remaining - written));
            if (run.startSector == UINT64_MAX) {
                std::memset(buf + written, 0, take);
                written += take;
            } else {
                if (runStart > UINT64_MAX - inRun) {
                    setError("bb_read_file_range: read offset overflow");
                    return -1;
                }
                const auto res = reader.readBytes(runStart + inRun, take, buf + written);
                if (!res.success || res.bytesRead == 0) {
                    setError("bb_read_file_range: read failed");
                    return -1;
                }
                const uint32_t got = static_cast<uint32_t>(std::min<size_t>(take, res.bytesRead));
                written += got;
                if (got < take) break;
            }
            logicalPos += runBytes;
        }
        *out_len = written;
        return 0;
    }

    if (rec.startSector > UINT64_MAX / sectorSize) {
        setError("bb_read_file_range: record start overflow");
        return -1;
    }
    const uint64_t baseOff = rec.startSector * sectorSize;
    if (baseOff > UINT64_MAX - rec.startByteOffset ||
        baseOff + rec.startByteOffset > UINT64_MAX - offset) {
        setError("bb_read_file_range: offset overflow");
        return -1;
    }
    const uint64_t start = baseOff + rec.startByteOffset + offset;
    if (rec.sizeBytes == 0 && start >= reader.getDiskSize()) {
        *out_len = 0;
        return 0;
    }
    const auto res = reader.readBytes(start, static_cast<uint32_t>(remaining), buf);
    if (!res.success) {
        setError("bb_read_file_range: read failed");
        return -1;
    }
    *out_len = static_cast<uint32_t>(std::min<size_t>(remaining, res.bytesRead));
    return 0;
        });
}

int bb_recover_file_hashes(bb_scan_session* s, uint64_t file_id,
                           char* md5_out, size_t md5_cap,
                           char* sha256_out, size_t sha256_cap) {
    if (!s || file_id == 0) {
        setError("bb_recover_file_hashes: invalid argument");
        return -1;
    }
    if (md5_out && md5_cap > 0) md5_out[0] = '\0';
    if (sha256_out && sha256_cap > 0) sha256_out[0] = '\0';
    std::lock_guard<std::mutex> hlock(s->recoverHashMu);
    auto it = s->recoveredHashes.find(file_id);
    if (it == s->recoveredHashes.end()) return 0;
    if (md5_out && md5_cap > 0) {
        byteback::api::copyTruncated(md5_out, md5_cap, it->second.first);
    }
    if (sha256_out && sha256_cap > 0) {
        byteback::api::copyTruncated(sha256_out, sha256_cap, it->second.second);
    }
    return 1;
}

int bb_repair_media_file(const char* corrupt_path, const char* reference_path,
                         const char* output_path, char* summary_out, size_t summary_cap) {
    if (summary_out && summary_cap > 0) summary_out[0] = '\0';
    if (!corrupt_path || corrupt_path[0] == '\0' || !output_path || output_path[0] == '\0') {
        setError("bb_repair_media_file: corrupt_path and output_path are required");
        return -1;
    }
    // Evidence & destination policy guard: never overwrite corrupt/reference inputs
    // or write into protected Windows system/Program Files/Startup directories.
    {
        const auto outFsPath = byteback::utf8Path(output_path);
        const auto parentPath = outFsPath.parent_path();
        if (parentPath.empty()) {
            setError("bb_repair_media_file: output_path must include a valid parent folder");
            return -1;
        }
        const std::string canonParent = byteback::api::canonicalizeExistingDir(byteback::pathToUtf8(parentPath));
        if (canonParent.empty()) {
            setError("bb_repair_media_file: output parent folder does not exist");
            return -1;
        }
        if (const char* violation = byteback::api::destPolicyViolation(canonParent)) {
            setError(std::string("bb_repair_media_file: refused destination (") + violation + ")");
            return -1;
        }
        std::error_code ec;
        const auto canonOut = std::filesystem::weakly_canonical(
            byteback::utf8Path(canonParent) / outFsPath.filename(), ec);
        const auto canonCorrupt = std::filesystem::weakly_canonical(byteback::utf8Path(corrupt_path), ec);
        if (!canonOut.empty() && !canonCorrupt.empty() && canonOut == canonCorrupt) {
            setError("bb_repair_media_file: output_path cannot overwrite corrupt_path");
            return -1;
        }
        if (reference_path && reference_path[0] != '\0') {
            const auto canonRef = std::filesystem::weakly_canonical(byteback::utf8Path(reference_path), ec);
            if (!canonOut.empty() && !canonRef.empty() && canonOut == canonRef) {
                setError("bb_repair_media_file: output_path cannot overwrite reference_path");
                return -1;
            }
        }
    }
    auto readAll = [](const char* path, std::vector<uint8_t>& out, size_t maxCap) -> bool {
        std::ifstream f(byteback::utf8Path(path), std::ios::binary | std::ios::ate);
        if (!f) return false;
        const auto sz = f.tellg();
        if (sz <= 0 || static_cast<uint64_t>(sz) > maxCap) return false;
        f.seekg(0, std::ios::beg);
        out.resize(static_cast<size_t>(sz));
        return static_cast<bool>(f.read(reinterpret_cast<char*>(out.data()), sz));
    };

    std::vector<uint8_t> corrupt;
    if (!readAll(corrupt_path, corrupt, 512u << 20)) {
        setError("bb_repair_media_file: cannot read corrupt input file (or exceeds 512 MiB)");
        return -1;
    }
    std::vector<uint8_t> ref;
    if (reference_path && reference_path[0] != '\0') {
        if (!readAll(reference_path, ref, 256u << 20)) {
            setError("bb_repair_media_file: cannot read reference file");
            return -1;
        }
    }

    byteback::repair::RepairOutcome outcome;
    const uint8_t* d = corrupt.data();
    const size_t n = corrupt.size();
    const uint8_t* r = ref.empty() ? nullptr : ref.data();
    const size_t rn = ref.size();

    if (n >= 4 && d[0] == 0xFF && d[1] == 0xD8) {
        outcome = byteback::repair::repairJpegWithReference(d, n, r, rn);
    } else if (n >= 8 && d[0] == 0x89 && d[1] == 'P' && d[2] == 'N' && d[3] == 'G') {
        outcome = byteback::repair::repairPng(d, n);
    } else if (n >= 16 && ((d[0] == 'I' && d[1] == 'I' && d[2] == 0x2A && d[3] == 0x00) ||
                           (d[0] == 'M' && d[1] == 'M' && d[2] == 0x00 && d[3] == 0x2A))) {
        outcome = byteback::repair::repairTiffRaw(d, n);
    } else {
        outcome = byteback::repair::repairMp4WithReference(d, n, r, rn);
    }

    if (!outcome.repaired || outcome.data.empty()) {
        if (summary_out && summary_cap > 0) {
            byteback::api::copyTruncated(summary_out, summary_cap, "no repairable structural defect found");
        }
        return 1;
    }

    std::ofstream out(byteback::utf8Path(output_path), std::ios::binary | std::ios::trunc);
    if (!out) {
        setError("bb_repair_media_file: cannot open output file for writing");
        return -1;
    }
    out.write(reinterpret_cast<const char*>(outcome.data.data()),
              static_cast<std::streamsize>(outcome.data.size()));
    out.flush();
    if (!out.good()) {
        setError("bb_repair_media_file: failed writing repaired output");
        return -1;
    }

    const char* label = "repaired";
    switch (outcome.kind) {
        case byteback::repair::RepairKind::JpegEoiAppended:        label = "JPEG EOI appended"; break;
        case byteback::repair::RepairKind::JpegTablesGrafted:      label = "JPEG standard tables grafted"; break;
        case byteback::repair::RepairKind::JpegDonorTablesGrafted: label = "JPEG camera donor tables grafted"; break;
        case byteback::repair::RepairKind::JpegScanTruncated:      label = "JPEG corrupt tail truncated"; break;
        case byteback::repair::RepairKind::PngIdatFixed:           label = "PNG truncated IDAT fixed"; break;
        case byteback::repair::RepairKind::PngIendAppended:        label = "PNG IEND appended"; break;
        case byteback::repair::RepairKind::RawIfdRepaired:         label = "TIFF/RAW IFD strip bounds repaired"; break;
        case byteback::repair::RepairKind::Mp4Rebuilt:             label = "MP4/MOV moov rebuilt"; break;
        default: break;
    }
    if (summary_out && summary_cap > 0) {
        byteback::api::copyTruncated(summary_out, summary_cap, label);
    }
    return 0;
}
