#pragma once

// Linux F2FS (Flash-Friendly File System — Android / Linux Flash / Steam Deck)
// read-only recovery parser.
//
// Follows Linux kernel <linux/f2fs_fs.h> on-disk specification:
//   - Superblock at byte offset 1024 (backup at 5120): magic 0xF2F52010
//   - NAT (Node Address Table) at nat_blkaddr * 4096: 455 entries/block (9 bytes/entry)
//   - f2fs_inode: i_mode @0, i_inline @2, i_links @8, i_size @16, i_mtime @40,
//     i_namelen @92, i_name[255] @96, i_addr[] @360 (+ extra_isize), i_nid[5] @4052
//   - Supports direct blocks, single indirect nodes, inline data, regular & inline
//     dentry blocks, plus unreferenced/deleted inode sweep across the NAT.

#include "byteback_fs.h"
#include "byteback_io.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

namespace byteback {
namespace f2fs {

constexpr uint32_t kF2fsSuperMagic = 0xF2F52010u;
constexpr uint32_t kF2fsBlockSize = 4096u;
constexpr uint8_t kInlineData = 0x02u;
constexpr uint8_t kInlineDentry = 0x04u;
constexpr uint8_t kExtraAttr = 0x08u;

struct F2fsSuperblock {
    uint32_t magic = 0;
    uint16_t majorVer = 0;
    uint16_t minorVer = 0;
    uint32_t blockSize = kF2fsBlockSize;
    uint32_t segmentCount = 0;
    uint32_t segmentCountNat = 0;
    uint32_t cpBlkAddr = 0;
    uint32_t natBlkAddr = 0;
    uint32_t mainBlkAddr = 0;
    uint32_t rootIno = 3;
    std::string volumeName;
};

// Probe a valid F2FS superblock at partitionOffsetBytes + 1024 (or backup + 5120).
bool probeF2fsSuperblock(DiskReader& reader, uint64_t partitionOffsetBytes, F2fsSuperblock& out);

// Scan an F2FS partition: walks the live directory tree from root_ino and sweeps
// NAT entries for deleted/unreferenced regular inodes.
bool scanF2fsAt(DiskReader& reader,
                std::function<void(const FileRecord&)> callback,
                std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes,
                uint64_t partitionSizeBytes);

} // namespace f2fs
} // namespace byteback
