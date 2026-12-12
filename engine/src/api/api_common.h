#pragma once

// Internal helpers shared by the facade translation units. Not installed,
// not part of the public ABI — the public surface is include/byteback_api.h.
// Must stay POSIX-compilable (engine/scripts/posix-syntax-check.sh).

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "util/utf8_sanitize.h"

namespace byteback {
class VirtualVolume;
}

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
// destination path, std::nullopt when the volume cannot be classified.
// Windows: resolves volume identity through the volume GUID path — never
// the DOS drive letter, because a letterless volume folder-mounted inside
// another volume would otherwise extent the HOST disk and evade the guard
// (GetVolumePathName + GetVolumeNameForVolumeMountPoint composition, then
// IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS on the volume device — the same
// ioctl family the bridge evidence machinery uses, verified to need no
// admin). resolveDriveLetter is deliberately not reused: it finishes by
// opening the physical disk for sector probing, which needs admin. POSIX
// has no disk-extents machinery and is always unclassifiable — see
// destEvidenceVerdict for what that means. Defined in api_recovery.cpp.
std::optional<std::vector<int>> destDiskNumbers(const std::string& canonicalDest);

// Tri-state outcome of the evidence comparison for one canonicalized
// destination against the scanned drive.
enum class DestEvidenceVerdict {
    clean,          // not on evidence media — or N/A (see below)
    evidence,       // on a physical disk backing the scanned source
    unclassifiable, // the destination volume could not be classified
};

// The evidence guard itself, single comparison point used by
// bb_recover_files. scannedDriveIndex < 0 (evidence image, RAID sentinel)
// is the documented N/A exemption — the image is a static file, mirroring
// the bridge guard's scannedDriveIndex >= 0 condition — and yields clean.
// Everything else FAILS CLOSED: a physical-drive scan whose destination
// volume cannot be classified yields unclassifiable, and bb_recover_files
// rejects the recovery rather than risk overwriting evidence. This is
// deliberately stricter than the bridge's resolveVolume == null pass-through:
// the facade is the reusable core API and has no shell above it.
DestEvidenceVerdict destEvidenceVerdict(const std::string& canonicalDest, int scannedDriveIndex);

// System/persistence location policy for an already-canonicalized
// destination — the shell's recover-dest-validator blocklist ported to the
// facade boundary: network shares, the system root, Program Files and the
// startup folders (any file written there is auto-executed at logon).
// Returns a static reason fragment on violation, nullptr when policy-clean.
// Pure string comparison (plus environment roots on Windows), so facade
// tests exercise it directly with synthetic inputs. POSIX is a no-op: the
// Windows persistence locations and path forms do not exist there.
const char* destPolicyViolation(const std::string& canonicalDest);

// A RAID set is the source id "raid:<image>|<image>|...". Only RAID-aware paths accept it.
bool isRaidSourceId(const std::string& sourceId);
// Detects the layout of the members and builds the assembled volume; err set on failure.
std::shared_ptr<byteback::VirtualVolume> assembleRaidSet(const std::string& sourceId, std::string& err);

// ASCII-only lowercase. std::tolower with the default C locale is
// locale-dependent in practice ('I'→'ı' under Turkish/Azeri locales), which
// would make type tags and prefix matching unstable across user machines.
inline char asciiLower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

// Length of the longest byte prefix of [data, data+n) that does not split a
// UTF-8 multi-byte sequence. Input is already sanitized valid UTF-8 at the
// copyTruncated boundary; the guarantee is that a valid sequence is never
// cut in the middle.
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
// UTF-8. Byte-oriented filesystems and device descriptors do not always honor
// the facade's valid-UTF-8 input assumption, so invalid input is repaired at
// this marshaling boundary instead of being allowed to falsify the public
// string contract.
inline void copyTruncated(char* dst, std::size_t cap, const std::string& s) {
    if (cap == 0) return;
    const std::string valid = byteback::utf8SanitizeLenientPreserving(s);
    std::size_t n = valid.size() < cap - 1 ? valid.size() : cap - 1;
    n = utf8CompletePrefixBytes(valid.data(), n);
    std::memcpy(dst, valid.data(), n);
    dst[n] = '\0';
}

// bb_drive_info.is_ssd from one StorageDeviceSeekPenaltyProperty query.
// wellFormed is false when the query failed or the reply was short or of an
// unknown version. FALSE (no seek penalty) is SSD, TRUE is HDD. Anything else
// is -1: an undetermined drive is never reported as HDD. removable is the
// same isRemovable the drive info reports. Defined in api_drives.cpp;
// declared here for the facade tests.
int seekPenaltyToIsSsd(bool wellFormed, uint8_t incursSeekPenalty, bool removable);

} // namespace byteback::api
