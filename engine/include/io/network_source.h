#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace byteback {

struct NetworkSourceInfo {
    std::string id;           // e.g. "\\.\PhysicalDriveN" (iSCSI) or "\\server\share"
    std::string displayName;
    std::string protocol;     // "iSCSI" or "SMB"
    uint64_t sizeBytes = 0;
};

// Discover Windows iSCSI LUNs (BusTypeiScsi) and mapped SMB/CIFS network shares.
std::vector<NetworkSourceInfo> discoverNetworkSources();

// Normalize "smb://server/share/path/to/image.dd" into Windows UNC
// "\\server\share\path\to\image.dd". Non-SMB strings are returned unchanged.
std::string normalizeNetworkImageUri(const std::string& uri);

} // namespace byteback
