#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace byteback {

struct NetworkSourceInfo {
    std::string id;           // e.g. "\\.\PhysicalDriveN" (iSCSI) or "\\server\share\disk.dd" (SMB image)
    std::string displayName;
    std::string protocol;     // "iSCSI" or "SMB"
    uint64_t sizeBytes = 0;
};

// Discover Windows iSCSI LUNs (BusTypeiScsi) and scannable disk image files on
// mapped SMB/CIFS network shares.
std::vector<NetworkSourceInfo> discoverNetworkSources();

// Normalize "smb://server/share/path/to/image.dd" into Windows UNC
// "\\server\share\path\to\image.dd". Non-SMB strings are returned unchanged.
std::string normalizeNetworkImageUri(const std::string& uri);

// Returns true when `filename` ends with a Byteback-scannable disk image extension
// (.dd, .raw, .img, .e01, .ex01, .aff4, .vhd, .vhdx, .vmdk, .vdi, .qcow2, .dmg, .iso).
bool isScannableNetworkImageExtension(const std::string& filename);

// Enumerate top-level regular disk image files (non-recursive, max 256 entries,
// skipping directories and symlinks) in `dirPath`.
std::vector<NetworkSourceInfo> discoverNetworkImagesInDirectory(
    const std::string& dirPath, const std::string& labelPrefix);

} // namespace byteback
