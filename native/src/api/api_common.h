#pragma once

// Internal helpers shared by the facade translation units. Not installed,
// not part of the public ABI — the public surface is include/byteback_api.h.
// Must stay POSIX-compilable (native/scripts/posix-syntax-check.sh).

#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

namespace byteback::api {

// Thread-local error slot backing bb_last_error. Defined in api_scan.cpp;
// overwritten only by failing bb_* calls, per the header contract.
void setError(const std::string& msg);
const char* errorSlot();

// Canonicalize an existing path for the recovery evidence guard and the
// write path: junctions/symlinks, 8.3 aliases and "\\?\" wrapping all
// collapse onto the real target, so a destination cannot disguise which
// volume it sits on. Windows: GetFinalPathNameByHandleW on an open handle
// ("\\?\X:\..." / "\\?\UNC\..." / "\\?\Volume{guid}\..." form). POSIX:
// std::filesystem::canonical. Empty string on any failure (nonexistent,
// unopenable). Defined in api_recovery.cpp; declared here for the facade
// tests, which exercise the canonicalization directly (white-box, same
// pattern as copyTruncated in test_api_scan.cpp).
std::string canonicalizeExistingDir(const std::string& dir);

// Physical disk numbers backing the volume of an already-canonicalized
// destination path. Windows: opens the volume device directly and queries
// IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS (the same ioctl family the bridge
// evidence machinery uses) — both drive-letter volumes and letterless
// "Volume{guid}" mounts. resolveDriveLetter is deliberately not reused: it
// finishes by opening the physical disk for sector probing, which needs
// admin, while a destination check must work unprivileged. Empty when not
// classifiable (UNC/network, unopenable volume, non-Windows — POSIX has no
// physical-drive scans in this engine generation, so the guard degrades to
// a no-op there). Defined in api_recovery.cpp.
std::vector<int> destDiskNumbers(const std::string& canonicalDest);

// The evidence guard itself, single comparison point used by
// bb_recover_files: true when a canonicalized destination sits on a physical
// disk backing the scanned source. scannedDriveIndex < 0 (evidence image,
// RAID sentinel) is never evidence-on-disk — the image is a static file,
// mirroring the bridge guard's scannedDriveIndex >= 0 condition.
// Unclassifiable destinations fail OPEN (empty disk list), matching the
// bridge's resolveVolume == null behavior.
bool destOnEvidenceDisk(const std::string& canonicalDest, int scannedDriveIndex);

// System/persistence location policy for an already-canonicalized
// destination — the shell's recover-dest-validator blocklist ported to the
// facade boundary: network shares, the system root, Program Files and the
// startup folders (any file written there is auto-executed at logon).
// Returns a static reason fragment on violation, nullptr when policy-clean.
// Pure string comparison (plus environment roots on Windows), so facade
// tests exercise it directly with synthetic inputs. POSIX is a no-op: the
// Windows persistence locations and path forms do not exist there.
const char* destPolicyViolation(const std::string& canonicalDest);

// ASCII-only lowercase. std::tolower with the default C locale is
// locale-dependent in practice ('I'→'ı' under Turkish/Azeri locales), which
// would make type tags and prefix matching unstable across user machines.
inline char asciiLower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

// Length of the longest byte prefix of [data, data+n) that does not split a
// UTF-8 multi-byte sequence. Input is UTF-8 per the facade contract; stray
// continuation bytes (already-invalid input) pass through as single bytes —
// the guarantee is that a VALID sequence is never cut in the middle.
inline std::size_t utf8CompletePrefixBytes(const char* data, std::size_t n) {
    std::size_t len = 0;
    while (len < n) {
        const unsigned char c = static_cast<unsigned char>(data[len]);
        std::size_t seq = 1;
        if (c >= 0xC2 && c <= 0xDF)      seq = 2;
        else if (c >= 0xE0 && c <= 0xEF) seq = 3;
        else if (c >= 0xF0 && c <= 0xF4) seq = 4;
        if (len + seq > n) break;
        len += seq;
    }
    return len;
}

// String contract: fixed-size char arrays are always NUL-terminated;
// overlong input is truncated, never unterminated, and truncation backs off
// to the last complete UTF-8 codepoint boundary so the output stays valid
// UTF-8.
inline void copyTruncated(char* dst, std::size_t cap, const std::string& s) {
    if (cap == 0) return;
    std::size_t n = s.size() < cap - 1 ? s.size() : cap - 1;
    n = utf8CompletePrefixBytes(s.data(), n);
    std::memcpy(dst, s.data(), n);
    dst[n] = '\0';
}

} // namespace byteback::api
