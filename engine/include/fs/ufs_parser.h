#pragma once

// Read-only BSD UFS1 (0x00011954) & UFS2 (0x19540119) filesystem parser
// following FreeBSD/OpenBSD/NetBSD <ufs/ffs/fs.h> & <ufs/ufs/dinode.h>.
// Supports both little-endian and big-endian superblocks, direct + single/double
// indirect blocks, live directory tree reconstruction, and deleted inode sweep.

#include "byteback_io.h"
#include "byteback_db.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

namespace byteback {
namespace ufs {

constexpr uint32_t kUfs1Magic = 0x00011954u;
constexpr uint32_t kUfs2Magic = 0x19540119u;
constexpr uint64_t kSuperblockOffsets[3] = {8192ull, 65536ull, 262144ull};
constexpr size_t kSuperblockSize = 1536u;
constexpr size_t kMagicOffset = 0x55Cu; // 1372

struct UfsSuperblock {
    bool valid = false;
    bool isUfs2 = false;
    bool bigEndian = false;
    uint64_t sbOffset = 0;
    uint32_t sblkno = 0;
    uint32_t cblkno = 0;
    uint32_t iblkno = 0;
    uint32_t ncg = 0;
    uint32_t bsize = 0;
    uint32_t fsize = 0;
    uint32_t frag = 0;
    uint32_t ipg = 0;
    uint32_t fpg = 0;
    uint64_t totalFrags = 0;
    std::string volname;
};

// Probe partitionOffsetBytes for a valid UFS1 or UFS2 superblock.
bool probeUfsSuperblock(DiskReader& reader, uint64_t partitionOffsetBytes, UfsSuperblock& out);

// Walk live directories from root inode 2 plus unreferenced/deleted inodes.
bool scanUfsAt(DiskReader& reader,
               std::function<void(const FileRecord&)> callback,
               std::atomic<bool>* isRunning,
               uint64_t partitionOffsetBytes,
               uint64_t partitionSizeBytes);

} // namespace ufs
} // namespace byteback
