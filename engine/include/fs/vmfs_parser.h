#pragma once

// Read-only VMFS-5 filesystem parser (VMware ESXi, little-endian on-disk
// structures). Scope: volinfo/lvminfo/fsinfo validation, FDC/FBB/PBC/SBC
// bitmap metafiles, 2 KiB file descriptors, linear directories, direct FB/SB
// and single-indirect PB data addressing, inline small files, and a deleted-FD
// sweep. VMFS-6 and multi-extent aggregation are deliberately rejected here;
// their dialect/translation tables can be added without changing this API.

#include "byteback_io.h"
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

struct VmfsVolumeInfo {
    uint32_t version = 0;
    uint64_t lvmSizeBytes = 0;
    uint32_t firstSegment = 0;
    uint32_t lastSegment = 0;
    uint32_t numExtents = 0;
    std::string name;
};

struct VmfsFsInfo {
    uint32_t volumeVersion = 0;
    uint8_t version = 0;
    uint64_t blockSize = 0;
    uint32_t subblockSize = 0;
    uint32_t fdcHeaderSize = 0;
    uint32_t fdcBitmapCount = 0;
    std::string label;
};

inline constexpr const char* kVmfsDirUnreadPath = "/vmfs-dir-unread/";
inline constexpr const char* kVmfsDirUnreadSource = "vmfs_dir_unread";
inline constexpr const char* kVmfsFdUnreadPath = "/vmfs-fd-unread/";
inline constexpr const char* kVmfsFdUnreadSource = "vmfs_fd_unread";
inline constexpr const char* kVmfsBitmapUnreadPath = "/vmfs-bitmap-unread/";
inline constexpr const char* kVmfsBitmapUnreadSource = "vmfs_bitmap_unread";
inline constexpr const char* kVmfsDeletedPathPrefix = "/vmfs-deleted/";
inline constexpr const char* kVmfsDeletedSource = "vmfs_deleted";
inline constexpr const char* kVmfsVolNamePathPrefix = "/vmfs-vol-name/";
inline constexpr const char* kVmfsVolNameSource = "vmfs_vol_name";

class VmfsParser {
public:
    using FileCallback = std::function<void(const std::string& path, uint64_t fdId,
                                            uint64_t sizeBytes, bool isDirectory,
                                            const std::vector<std::pair<uint64_t, uint64_t>>& runs,
                                            int confidence, int64_t modifiedAt)>;

    VmfsParser();
    ~VmfsParser();

    bool open(DiskReader& reader, uint64_t partitionOffsetBytes);
    const VmfsVolumeInfo& volumeInfo() const { return volume_; }
    const VmfsFsInfo& fsInfo() const { return fs_; }

    // Recursive namespace walk, then the free-FD sweep. Runs are byte
    // offset/length pairs relative to the partition start.
    bool walkTree(const FileCallback& cb);

    // FBB free file blocks as partition-relative byte runs, clipped to
    // volumeSizeBytes. Used by unallocated_map; false means the map is unknown.
    bool freeFileBlockRanges(uint64_t volumeSizeBytes,
                             std::vector<std::pair<uint64_t, uint64_t>>& out);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    VmfsVolumeInfo volume_{};
    VmfsFsInfo fs_{};
};

} // namespace byteback
