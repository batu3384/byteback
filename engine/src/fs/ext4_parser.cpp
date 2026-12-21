#include "byteback_fs.h"
#include "byteback_memory.h"
#include <iostream>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>
#include <cmath>
#include <unordered_map>
#include <unordered_set>
#include <cstddef>

namespace byteback {

Ext4Parser::Ext4Parser() {}
Ext4Parser::~Ext4Parser() {}

#pragma pack(push, 1)
struct Ext4_SuperBlock {
    uint32_t s_inodes_count;
    uint32_t s_blocks_count_lo;
    uint32_t s_r_blocks_count_lo;
    uint32_t s_free_blocks_count_lo;
    uint32_t s_free_inodes_count;
    uint32_t s_first_data_block;
    uint32_t s_log_block_size;
    uint32_t s_log_cluster_size;
    uint32_t s_blocks_per_group;
    uint32_t s_clusters_per_group;
    uint32_t s_inodes_per_group;
    uint32_t s_mtime;
    uint32_t s_wtime;
    uint16_t s_mnt_count;
    uint16_t s_max_mnt_count;
    uint16_t s_magic;
    uint16_t s_state;
    uint16_t s_errors;
    uint16_t s_minor_rev_level;
    uint32_t s_lastcheck;
    uint32_t s_checkinterval;
    uint32_t s_creator_os;
    uint32_t s_rev_level;
    uint16_t s_def_resuid;
    uint16_t s_def_resgid;
    uint32_t s_first_ino;
    uint16_t s_inode_size;
    uint16_t s_block_group_nr;
    uint32_t s_feature_compat;
    uint32_t s_feature_incompat;
    uint32_t s_feature_ro_compat;
    uint8_t  s_uuid[16];
    char     s_volume_name[16];
    char     s_last_mounted[64];
    uint32_t s_algorithm_usage_bitmap;
    uint8_t  s_prealloc_blocks;
    uint8_t  s_prealloc_dir_blocks;
    uint16_t s_reserved_gdt_blocks;
    uint8_t  s_journal_uuid[16];
    uint32_t s_journal_inum;
    uint32_t s_journal_dev;
    uint32_t s_last_orphan;
    uint32_t s_hash_seed[4];
    uint8_t  s_def_hash_version;
    uint8_t  s_jnl_backup_type;
    uint16_t s_desc_size;
    uint32_t s_default_mount_opts;
    uint32_t s_first_meta_bg;
    uint32_t s_mkfs_time;
    uint32_t s_jnl_blocks[17];
    uint32_t s_blocks_count_hi;
    uint32_t s_r_blocks_count_hi;
    uint32_t s_free_blocks_count_hi;
    uint16_t s_min_extra_isize;
    uint16_t s_want_extra_isize;
    uint32_t s_flags;
    uint16_t s_raid_stride;
    uint16_t s_mmp_interval;
    uint64_t s_mmp_block;
    uint32_t s_raid_stripe_width;
    uint8_t  s_log_groups_per_flex;
    uint8_t  s_checksum_type;
};

struct Ext4_GroupDesc {
    uint32_t bg_block_bitmap_lo;
    uint32_t bg_inode_bitmap_lo;
    uint32_t bg_inode_table_lo;
    uint16_t bg_free_blocks_count_lo;
    uint16_t bg_free_inodes_count_lo;
    uint16_t bg_used_dirs_count_lo;
    uint16_t bg_flags;
    uint32_t bg_exclude_bitmap_lo;
    uint16_t bg_block_bitmap_csum_lo;
    uint16_t bg_inode_bitmap_csum_lo;
    uint16_t bg_itable_unused_lo;
    uint16_t bg_checksum;
    uint32_t bg_block_bitmap_hi;
    uint32_t bg_inode_bitmap_hi;
    uint32_t bg_inode_table_hi;
    uint16_t bg_free_blocks_count_hi;
    uint16_t bg_free_inodes_count_hi;
    uint16_t bg_used_dirs_count_hi;
    uint16_t bg_itable_unused_hi;
    uint32_t bg_exclude_bitmap_hi;
    uint16_t bg_block_bitmap_csum_hi;
    uint16_t bg_inode_bitmap_csum_hi;
    uint32_t bg_reserved;
};

struct Ext4_Inode {
    uint16_t i_mode;
    uint16_t i_uid;
    uint32_t i_size_lo;
    uint32_t i_atime;
    uint32_t i_ctime;
    uint32_t i_mtime;
    uint32_t i_dtime;
    uint16_t i_gid;
    uint16_t i_links_count;
    uint32_t i_blocks_lo;
    uint32_t i_flags;
    uint32_t i_osd1;
    uint32_t i_block[15];
    uint32_t i_generation;
    uint32_t i_file_acl_lo;
    uint32_t i_size_hi;
    uint32_t i_obso_faddr;
    uint16_t i_blocks_hi;
    uint16_t i_file_acl_hi;
    uint16_t i_uid_high;
    uint16_t i_gid_high;
    uint16_t i_checksum_lo;
    uint16_t i_reserved;
    uint16_t i_extra_isize;
    uint16_t i_checksum_hi;
    uint32_t i_ctime_extra;
    uint32_t i_mtime_extra;
    uint32_t i_atime_extra;
    uint32_t i_crtime;
    uint32_t i_crtime_extra;
    uint32_t i_version_hi;
};

// Extent tree structures (i_block[] when EXT4_EXTENTS_FL is set).
struct Ext4_ExtentHeader {
    uint16_t eh_magic;   // 0xF30A
    uint16_t eh_entries;
    uint16_t eh_max;
    uint16_t eh_depth;   // 0 = leaf node with extents, >0 = internal with indexes
    uint32_t eh_generation;
};
struct Ext4_Extent {
    uint32_t ee_block;      // logical first block
    uint16_t ee_len;        // length in blocks (high bit = unwritten)
    uint16_t ee_start_hi;   // high 16 bits of physical start
    uint32_t ee_start_lo;   // low 32 bits of physical start
};
struct Ext4_ExtentIdx {
    uint32_t ei_block;
    uint32_t ei_leaf_lo;
    uint16_t ei_leaf_hi;
    uint16_t ei_unused;
};

// Directory entry inside a directory's data blocks.
struct Ext4_Dirent {
    uint32_t inode;
    uint16_t rec_len;
    uint8_t  name_len;
    uint8_t  file_type;
    // name[] follows, NOT NUL-terminated
};
#pragma pack(pop)

static_assert(offsetof(Ext4_SuperBlock, s_journal_inum) == 0xE0, "jbd2 s_journal_inum");
static_assert(offsetof(Ext4_SuperBlock, s_first_meta_bg) == 0x104, "ext4 s_first_meta_bg");

namespace {
constexpr uint16_t EXT4_EXT_MAGIC = 0xF30A;
constexpr uint32_t EXT4_EXTENTS_FLAG = 0x80000;
constexpr uint32_t EXT4_INLINE_DATA_FLAG = 0x10000000u;
constexpr uint32_t EXT4_FEATURE_INCOMPAT_META_BG = 0x0010u;
constexpr uint32_t EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER = 0x0001u;
constexpr uint64_t EXT4_ROOT_INO = 2;

bool ext4IsPowerOf(uint32_t n, uint32_t base) {
    if (n == 0 || base <= 1) return false;
    while (n > 1) {
        if (n % base != 0) return false;
        n /= base;
    }
    return true;
}

bool ext4BgHasSuper(uint32_t roCompat, uint32_t group) {
    if ((roCompat & EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER) == 0) return true;
    if (group <= 1) return true;
    return ext4IsPowerOf(group, 3) || ext4IsPowerOf(group, 5) || ext4IsPowerOf(group, 7);
}

// Metadata extracted in pass 1, consumed in pass 2.
struct InodeMeta {
    uint64_t size = 0;
    std::vector<FileRecord::DataRun> runs;
    std::vector<uint8_t> inlineData;
    int64_t crtime = 0;
    int64_t mtime = 0;
    bool deleted = false;
    bool isDir = false;
};

constexpr uint32_t kJbd2Magic = 0xC03B3998;
constexpr uint32_t kJbd2Desc = 1;
constexpr uint32_t kJbd2Commit = 2;
constexpr uint32_t kJbd2FlagSameUuid = 2;
constexpr uint32_t kJbd2FlagDeleted = 4;
constexpr uint32_t kJbd2FlagLastTag = 8;
constexpr uint32_t kJbd2Incompat64Bit = 0x02u;
constexpr uint32_t kJbd2IncompatCsumV2 = 0x08u;
constexpr uint32_t kJbd2IncompatCsumV3 = 0x10u;

uint16_t jbd2Be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t jbd2Be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

struct Jbd2Applied {
    uint64_t fsBlock = 0;
    size_t jbufOff = 0;
};

struct Jbd2Overlay {
    const std::unordered_map<uint64_t, size_t>* fsToOff = nullptr;
    const std::vector<uint8_t>* jbuf = nullptr;
    const std::vector<FileRecord::DataRun>* journalRuns = nullptr;
};

bool jbufOffToRun(const std::vector<FileRecord::DataRun>& runs, uint32_t sectorSize,
                  size_t off, uint32_t blockSize, FileRecord::DataRun& run) {
    if (sectorSize == 0) return false;
    uint64_t byteOff = 0;
    for (const auto& r : runs) {
        const uint64_t runBytes = r.sectorCount * static_cast<uint64_t>(sectorSize);
        if (off >= byteOff && off < byteOff + runBytes) {
            const uint64_t within = off - byteOff;
            run.startSector = r.startSector + within / sectorSize;
            run.sectorCount = (blockSize + sectorSize - 1) / sectorSize;
            return true;
        }
        byteOff += runBytes;
    }
    return false;
}

void pushRunCoalesced(std::vector<FileRecord::DataRun>& runs, uint64_t startSec, uint64_t secCount) {
    if (secCount == 0) return;
    if (!runs.empty()) {
        auto& back = runs.back();
        if (startSec == UINT64_MAX && back.startSector == UINT64_MAX) {
            back.sectorCount += secCount;
            return;
        }
        if (startSec != UINT64_MAX && back.startSector != UINT64_MAX &&
            back.startSector + back.sectorCount == startSec) {
            back.sectorCount += secCount;
            return;
        }
    }
    FileRecord::DataRun run;
    run.startSector = startSec;
    run.sectorCount = secCount;
    runs.push_back(run);
}

void pushFsBlocksWithOverlay(uint64_t physBlock, uint64_t lenBlocks,
                             uint32_t blockSize, uint32_t sectorSize,
                             uint64_t volumeOffsetBytes,
                             const Jbd2Overlay* overlay,
                             std::vector<FileRecord::DataRun>& runs) {
    if (lenBlocks == 0 || sectorSize == 0) return;
    const uint64_t sectorsPerBlock = blockSize / sectorSize;
    if (overlay && overlay->fsToOff && overlay->journalRuns && !overlay->fsToOff->empty()) {
        bool anyJournaled = false;
        if (lenBlocks <= 1024) {
            for (uint64_t b = 0; b < lenBlocks; ++b) {
                if (overlay->fsToOff->count(physBlock + b)) {
                    anyJournaled = true;
                    break;
                }
            }
        } else {
            for (const auto& kv : *overlay->fsToOff) {
                if (kv.first >= physBlock && kv.first < physBlock + lenBlocks) {
                    anyJournaled = true;
                    break;
                }
            }
        }
        if (anyJournaled) {
            for (uint64_t b = 0; b < lenBlocks; ++b) {
                const uint64_t fb = physBlock + b;
                auto dit = overlay->fsToOff->find(fb);
                FileRecord::DataRun jrun{};
                if (dit != overlay->fsToOff->end() &&
                    jbufOffToRun(*overlay->journalRuns, sectorSize, dit->second, blockSize, jrun)) {
                    pushRunCoalesced(runs, jrun.startSector, jrun.sectorCount);
                } else {
                    const uint64_t startSec = (volumeOffsetBytes + fb * blockSize) / sectorSize;
                    pushRunCoalesced(runs, startSec, sectorsPerBlock);
                }
            }
            return;
        }
    }
    const uint64_t startSec = (volumeOffsetBytes + physBlock * blockSize) / sectorSize;
    pushRunCoalesced(runs, startSec, lenBlocks * sectorsPerBlock);
}

bool readBlockWithOverlay(DiskReader& reader, uint64_t fsBlock, uint32_t blockSize,
                          uint64_t volumeOffsetBytes, const Jbd2Overlay* overlay,
                          uint8_t* outBuf) {
    if (overlay && overlay->fsToOff && overlay->jbuf) {
        auto it = overlay->fsToOff->find(fsBlock);
        if (it != overlay->fsToOff->end() && it->second + blockSize <= overlay->jbuf->size()) {
            std::memcpy(outBuf, overlay->jbuf->data() + it->second, blockSize);
            return true;
        }
    }
    auto res = reader.readSectors(volumeOffsetBytes + fsBlock * blockSize, blockSize, outBuf);
    return readComplete(res, blockSize);
}
} // namespace

// Walk direct and single/double/triple indirect block pointers and append physical runs to `runs`.
static void collectLegacyBlockRuns(DiskReader& reader, const uint32_t* i_block,
                                   uint32_t blockSize, uint32_t sectorSize,
                                   uint64_t volumeOffsetBytes, uint64_t fileSize,
                                   std::vector<FileRecord::DataRun>& runs, bool& unread,
                                   uint64_t maxBlocks = 0,
                                   const Jbd2Overlay* overlay = nullptr) {
    if (!i_block || blockSize == 0 || sectorSize == 0) return;
    const uint32_t ptrsPerBlock = blockSize / 4;
    const uint64_t sectorsPerBlock = blockSize / sectorSize;
    uint64_t bytesMapped = 0;

    auto addBlock = [&](uint32_t blockNum) -> bool {
        if (fileSize > 0 && bytesMapped >= fileSize) return false;
        if (blockNum == 0) {
            if (fileSize == 0) return false;
            pushRunCoalesced(runs, UINT64_MAX, sectorsPerBlock);
            bytesMapped += blockSize;
            return bytesMapped < fileSize;
        }
        if (maxBlocks > 0 && blockNum >= maxBlocks &&
            !(overlay && overlay->fsToOff && overlay->fsToOff->count(blockNum))) {
            pushRunCoalesced(runs, UINT64_MAX, sectorsPerBlock);
            bytesMapped += blockSize;
            return fileSize == 0 || bytesMapped < fileSize;
        }
        pushFsBlocksWithOverlay(blockNum, 1, blockSize, sectorSize, volumeOffsetBytes, overlay, runs);
        bytesMapped += blockSize;
        return fileSize == 0 || bytesMapped < fileSize;
    };

    auto readBlockPtrs = [&](uint32_t blockNum, uint64_t spanBlocks, auto&& visitor) {
        if (ptrsPerBlock == 0) return;
        if (blockNum == 0) {
            if (fileSize > 0 && bytesMapped < fileSize) {
                const uint64_t remainBlocks = (fileSize - bytesMapped + blockSize - 1) / blockSize;
                const uint64_t skipBlocks = std::min<uint64_t>(spanBlocks, remainBlocks);
                pushRunCoalesced(runs, UINT64_MAX, skipBlocks * sectorsPerBlock);
                bytesMapped += skipBlocks * blockSize;
            }
            return;
        }
        std::vector<uint8_t> buf(blockSize);
        if (!readBlockWithOverlay(reader, blockNum, blockSize, volumeOffsetBytes, overlay, buf.data())) {
            unread = true;
            return;
        }
        for (uint32_t i = 0; i < ptrsPerBlock; ++i) {
            if (fileSize > 0 && bytesMapped >= fileSize) break;
            const uint32_t ptr = buf[i * 4] | (buf[i * 4 + 1] << 8) | (buf[i * 4 + 2] << 16) |
                                 (buf[i * 4 + 3] << 24);
            if (!visitor(ptr)) break;
        }
    };

    for (int i = 0; i < 12; ++i) {
        if (!addBlock(i_block[i])) {
            if (fileSize == 0 || bytesMapped >= fileSize) break;
        }
    }
    if (fileSize > 0 && bytesMapped >= fileSize) return;

    const uint64_t singleSpan = ptrsPerBlock;
    const uint64_t doubleSpan = singleSpan * ptrsPerBlock;
    const uint64_t tripleSpan = doubleSpan * ptrsPerBlock;

    if (i_block[12] != 0 || (fileSize > 0 && bytesMapped < fileSize && (i_block[13] != 0 || i_block[14] != 0))) {
        readBlockPtrs(i_block[12], singleSpan, [&](uint32_t ptr) { return addBlock(ptr); });
    }
    if (fileSize > 0 && bytesMapped >= fileSize) return;

    if (i_block[13] != 0 || (fileSize > 0 && bytesMapped < fileSize && i_block[14] != 0)) {
        readBlockPtrs(i_block[13], doubleSpan, [&](uint32_t indirect) {
            readBlockPtrs(indirect, singleSpan, [&](uint32_t ptr) { return addBlock(ptr); });
            return fileSize == 0 || bytesMapped < fileSize;
        });
    }
    if (fileSize > 0 && bytesMapped >= fileSize) return;

    if (i_block[14] != 0) {
        readBlockPtrs(i_block[14], tripleSpan, [&](uint32_t indirect1) {
            readBlockPtrs(indirect1, doubleSpan, [&](uint32_t indirect2) {
                readBlockPtrs(indirect2, singleSpan, [&](uint32_t ptr) { return addBlock(ptr); });
                return fileSize == 0 || bytesMapped < fileSize;
            });
            return fileSize == 0 || bytesMapped < fileSize;
        });
    }
}

// Walk an extent tree rooted in i_block[] and append physical runs to `runs`.
// depth>0 nodes are read from disk recursively (bounded to prevent cycles on
// corrupt trees). Physical runs are converted to sector units. nodeLen is the
// capacity of nodeBytes (60 for the i_block root, blockSize for disk nodes):
// eh_entries is attacker-controlled and is clamped to fit before any array
// access — otherwise a crafted header reads past the node buffer.
static void collectExtentRunsImpl(DiskReader& reader, const uint8_t* nodeBytes, size_t nodeLen,
                                  uint32_t blockSize, uint32_t sectorSize,
                                  uint64_t volumeOffsetBytes,
                                  std::vector<FileRecord::DataRun>& runs,
                                  uint64_t& expectedLogicalBlock,
                                  int depthBudget, bool& unread,
                                  uint64_t maxBlocks,
                                  bool recoverZeroEntries,
                                  const Jbd2Overlay* overlay) {
    if (nodeLen < sizeof(Ext4_ExtentHeader) + sizeof(Ext4_Extent) || sectorSize == 0) return;
    const Ext4_ExtentHeader* hdr = reinterpret_cast<const Ext4_ExtentHeader*>(nodeBytes);
    if (hdr->eh_magic != EXT4_EXT_MAGIC) return;
    if (depthBudget <= 0) return; // corrupt/deep tree guard
    const size_t maxEntries = (nodeLen - sizeof(Ext4_ExtentHeader)) / 12; // extent & idx are 12 bytes
    const bool scanningZeroedLeaf = (hdr->eh_depth == 0 && hdr->eh_entries == 0 &&
                                     recoverZeroEntries && maxEntries > 0 && maxBlocks > 0);
    const size_t entries = scanningZeroedLeaf
                               ? maxEntries
                               : (hdr->eh_entries > maxEntries ? maxEntries : hdr->eh_entries);
    const uint64_t sectorsPerBlock = blockSize / sectorSize;

    if (hdr->eh_depth == 0) {
        const Ext4_Extent* ext = reinterpret_cast<const Ext4_Extent*>(nodeBytes + sizeof(Ext4_ExtentHeader));
        for (size_t i = 0; i < entries; ++i) {
            const uint64_t logicalBlock = ext[i].ee_block;
            const uint64_t physBlock = (static_cast<uint64_t>(ext[i].ee_start_hi) << 32) | ext[i].ee_start_lo;
            // Per Linux ext4_extents.h: ee_len <= 32768 (EXT_INIT_MAX_LEN) is
            // an initialized extent; ee_len > 32768 is unwritten (preallocated
            // zeros) of length (ee_len - 32768).
            const bool unwritten = (ext[i].ee_len > 32768u);
            const uint64_t len = unwritten ? static_cast<uint64_t>(ext[i].ee_len - 32768u)
                                           : static_cast<uint64_t>(ext[i].ee_len);
            if (scanningZeroedLeaf) {
                if (ext[i].ee_block == 0 && ext[i].ee_len == 0 && physBlock == 0) break;
                if (len == 0 || physBlock == 0 || physBlock >= maxBlocks || len > maxBlocks - physBlock) continue;
                if (i > 0 && logicalBlock < expectedLogicalBlock) break;
            }
            if (len == 0) continue;
            if (logicalBlock > expectedLogicalBlock) {
                const uint64_t holeBlocks = logicalBlock - expectedLogicalBlock;
                pushRunCoalesced(runs, UINT64_MAX, holeBlocks * sectorsPerBlock);
            }
            if (unwritten || physBlock == 0) {
                pushRunCoalesced(runs, UINT64_MAX, len * sectorsPerBlock);
            } else if (overlay && maxBlocks > 0 && physBlock >= maxBlocks &&
                       !(overlay->fsToOff && overlay->fsToOff->count(physBlock))) {
                pushRunCoalesced(runs, UINT64_MAX, len * sectorsPerBlock);
            } else {
                pushFsBlocksWithOverlay(physBlock, len, blockSize, sectorSize,
                                        volumeOffsetBytes, overlay, runs);
            }
            expectedLogicalBlock = std::max<uint64_t>(expectedLogicalBlock, logicalBlock + len);
        }
        return;
    }

    // Internal node: read each child block and recurse.
    const Ext4_ExtentIdx* idx = reinterpret_cast<const Ext4_ExtentIdx*>(nodeBytes + sizeof(Ext4_ExtentHeader));
    for (size_t i = 0; i < entries; ++i) {
        const uint64_t childBlock = (static_cast<uint64_t>(idx[i].ei_leaf_hi) << 32) | idx[i].ei_leaf_lo;
        if (childBlock == 0) continue;
        std::vector<uint8_t> child(blockSize);
        if (!readBlockWithOverlay(reader, childBlock, blockSize, volumeOffsetBytes, overlay, child.data())) {
            unread = true;
            continue;
        }
        collectExtentRunsImpl(reader, child.data(), child.size(), blockSize, sectorSize,
                              volumeOffsetBytes, runs, expectedLogicalBlock, depthBudget - 1, unread,
                              maxBlocks, recoverZeroEntries, overlay);
    }
}

static void collectExtentRuns(DiskReader& reader, const uint8_t* nodeBytes, size_t nodeLen,
                              uint32_t blockSize, uint32_t sectorSize,
                              uint64_t volumeOffsetBytes,
                              std::vector<FileRecord::DataRun>& runs,
                              int depthBudget, bool& unread,
                              uint64_t maxBlocks = 0,
                              bool recoverZeroEntries = false,
                              const Jbd2Overlay* overlay = nullptr) {
    uint64_t expectedLogicalBlock = 0;
    collectExtentRunsImpl(reader, nodeBytes, nodeLen, blockSize, sectorSize,
                          volumeOffsetBytes, runs, expectedLogicalBlock, depthBudget, unread,
                          maxBlocks, recoverZeroEntries, overlay);
}

// Walk descriptor+commit across the circular JBD2 ring (including s_start == 0
// clean-unmount journals and transactions that wrap past s_maxlen to s_first).
// Uncommitted data is marked consumed so the naive dirent pass cannot treat it
// as a live name. Disk is never written.
void walkCommittedJbd2(const std::vector<uint8_t>& jbuf, uint32_t blockSize,
                       std::vector<Jbd2Applied>& out, std::unordered_set<size_t>& consumed) {
    if (blockSize < 48 || jbuf.size() < blockSize) return;
    const uint8_t* sb = jbuf.data();
    if (jbd2Be32(sb) != kJbd2Magic) return;
    const uint32_t btype = jbd2Be32(sb + 4);
    if (btype != 3 && btype != 4) return;
    const uint32_t jbs = jbd2Be32(sb + 12);
    if (jbs != blockSize) return;
    const uint32_t sMaxlen = jbd2Be32(sb + 16);
    const uint32_t sFirst = jbd2Be32(sb + 20);
    const uint32_t sStart = jbd2Be32(sb + 28);
    // s_feature_incompat sits at byte offset 40 (0x28) of journal_superblock_s:
    //   0x02 = JBD2_FEATURE_INCOMPAT_64BIT
    //   0x08 = JBD2_FEATURE_INCOMPAT_CSUM_V2
    //   0x10 = JBD2_FEATURE_INCOMPAT_CSUM_V3
    const uint32_t incompat = jbd2Be32(sb + 40);
    const bool isCsumV3 = (incompat & kJbd2IncompatCsumV3) != 0;
    const bool is64Bit = (incompat & kJbd2Incompat64Bit) != 0;
    const bool hasTailCsum = isCsumV3 || ((incompat & kJbd2IncompatCsumV2) != 0);
    const size_t tagSize = isCsumV3 ? 16u : (is64Bit ? 12u : 8u);
    const size_t tagLimit = (hasTailCsum && blockSize > 16) ? (blockSize - 4u) : blockSize;

    const size_t totalBlocks = jbuf.size() / blockSize;
    const size_t ringEnd = (sMaxlen > 0 && sMaxlen <= totalBlocks)
                               ? static_cast<size_t>(sMaxlen)
                               : totalBlocks;
    const size_t ringFirst = (sFirst >= 1 && sFirst < ringEnd) ? static_cast<size_t>(sFirst) : 1u;
    consumed.insert(0);
    if (ringEnd <= ringFirst) return;
    const size_t ringLen = ringEnd - ringFirst;

    auto nextBlk = [&](size_t b) -> size_t {
        return (b + 1 < ringEnd) ? (b + 1) : ringFirst;
    };

    struct Jbd2Txn {
        uint32_t seq = 0;
        std::vector<Jbd2Applied> blocks;
    };
    std::vector<Jbd2Txn> txns;
    std::unordered_set<size_t> visitedDescs;
    std::unordered_set<size_t> committedSlots;

    size_t rel = (sStart >= ringFirst && sStart < ringEnd) ? static_cast<size_t>(sStart) : ringFirst;
    size_t scanned = 0;
    int hops = 0;
    const int maxHops = static_cast<int>(std::min<size_t>(ringLen + 64u, 65536u));

    while (scanned < ringLen && hops++ < maxHops) {
        const size_t jb = rel * static_cast<size_t>(blockSize);
        if (jb + blockSize > jbuf.size()) break;
        const uint8_t* p = jbuf.data() + jb;
        if (jbd2Be32(p) != kJbd2Magic) {
            rel = nextBlk(rel);
            ++scanned;
            continue;
        }
        consumed.insert(rel);
        const uint32_t type = jbd2Be32(p + 4);
        const uint32_t seq = jbd2Be32(p + 8);
        if (type != kJbd2Desc || !visitedDescs.insert(rel).second) {
            rel = nextBlk(rel);
            ++scanned;
            continue;
        }

        std::vector<uint64_t> tags;
        size_t tagOff = 12;
        while (tagOff + tagSize <= tagLimit) {
            const uint32_t tblockLo = jbd2Be32(p + tagOff);
            uint32_t tflags = 0;
            uint32_t tblockHi = 0;
            if (isCsumV3) {
                tflags = jbd2Be32(p + tagOff + 4);
                tblockHi = jbd2Be32(p + tagOff + 8);
            } else {
                // Non-v3 journal_block_tag_t: t_checksum@+4 (u16), t_flags@+6 (u16),
                // optional t_blocknr_high@+8 (u32) when 64BIT is enabled.
                tflags = jbd2Be16(p + tagOff + 6);
                if (is64Bit) tblockHi = jbd2Be32(p + tagOff + 8);
            }
            tagOff += tagSize;
            if ((tflags & kJbd2FlagSameUuid) == 0) {
                if (tagOff + 16 > tagLimit) break;
                tagOff += 16;
            }
            const uint64_t fullBlock = (static_cast<uint64_t>(tblockHi) << 32) | tblockLo;
            if ((tflags & kJbd2FlagDeleted) == 0) tags.push_back(fullBlock);
            if (tflags & kJbd2FlagLastTag) break;
        }

        if (tags.empty() || tags.size() + 2 > ringLen) {
            rel = nextBlk(rel);
            ++scanned;
            continue;
        }

        std::vector<size_t> drels;
        drels.reserve(tags.size());
        size_t cur = nextBlk(rel);
        bool overlapCommitted = false;
        for (size_t i = 0; i < tags.size(); ++i) {
            if (committedSlots.count(cur)) {
                overlapCommitted = true;
                break;
            }
            drels.push_back(cur);
            cur = nextBlk(cur);
        }
        const size_t crel = cur;
        bool committed = false;
        if (!overlapCommitted && !committedSlots.count(crel) &&
            crel * static_cast<size_t>(blockSize) + blockSize <= jbuf.size()) {
            const uint8_t* cp = jbuf.data() + crel * static_cast<size_t>(blockSize);
            committed = jbd2Be32(cp) == kJbd2Magic && jbd2Be32(cp + 4) == kJbd2Commit &&
                        jbd2Be32(cp + 8) == seq;
        }

        if (committed) {
            committedSlots.insert(rel);
            consumed.insert(rel);
            Jbd2Txn txn;
            txn.seq = seq;
            txn.blocks.reserve(tags.size());
            for (size_t i = 0; i < tags.size(); ++i) {
                committedSlots.insert(drels[i]);
                consumed.insert(drels[i]);
                Jbd2Applied a;
                a.fsBlock = tags[i];
                a.jbufOff = drels[i] * static_cast<size_t>(blockSize);
                txn.blocks.push_back(a);
            }
            committedSlots.insert(crel);
            consumed.insert(crel);
            txns.push_back(std::move(txn));
            rel = nextBlk(crel);
            scanned += 2 + tags.size();
        } else {
            for (size_t drel : drels) {
                if (!committedSlots.count(drel)) consumed.insert(drel);
            }
            rel = crel;
            scanned += 1 + tags.size();
        }
    }

    std::stable_sort(txns.begin(), txns.end(),
                     [](const Jbd2Txn& a, const Jbd2Txn& b) { return a.seq < b.seq; });
    for (const auto& txn : txns) {
        out.insert(out.end(), txn.blocks.begin(), txn.blocks.end());
    }
}

bool Ext4Parser::scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning) {
    return scanAt(reader, callback, isRunning, 0);
}

bool Ext4Parser::scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                        uint64_t volumeOffsetBytes) {
    if (!reader.isOpen() && !reader.hasRaidBackend()) return false;

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    uint32_t sb_read_len = ((2048 + sectorSize - 1) / sectorSize) * sectorSize;
    std::vector<uint8_t> sb_buffer(sb_read_len);
    if (!readComplete(reader.readSectors(volumeOffsetBytes, sb_read_len, sb_buffer.data()),
                      sb_read_len)) {
        return false;
    }

    Ext4_SuperBlock* sb = reinterpret_cast<Ext4_SuperBlock*>(sb_buffer.data() + 1024);
    auto acceptSb = [&](const uint8_t* p) {
        const auto* cand = reinterpret_cast<const Ext4_SuperBlock*>(p);
        if (cand->s_magic != 0xEF53 || cand->s_log_block_size > 6) return false;
        const size_t n = std::min<size_t>(1024, sb_buffer.size() - 1024);
        std::memcpy(sb_buffer.data() + 1024, p, n);
        sb = reinterpret_cast<Ext4_SuperBlock*>(sb_buffer.data() + 1024);
        return true;
    };
    if (sb->s_magic != 0xEF53) {
        bool found = false;
        uint32_t search_len = 4 * 1024 * 1024;
        std::vector<uint8_t> search_buf(search_len);
        auto searchRes = reader.readSectors(volumeOffsetBytes, search_len, search_buf.data());
        const uint64_t walk = readComplete(searchRes, search_len)
            ? search_len
            : (searchRes.success ? std::min<uint64_t>(searchRes.bytesRead, search_len) : 0);
        for (uint32_t i = 1024; i + 1024 < walk; i += 512) {
            if (acceptSb(search_buf.data() + i)) {
                found = true;
                break;
            }
        }
        if (!found) {
            const uint64_t disk = reader.getDiskSize();
            const uint64_t extra[] = {
                4ull << 20,
                8193ull * 1024,
                16384ull * 1024,
                32768ull * 4096,
            };
            std::vector<uint8_t> extraBuf(2048);
            for (uint64_t rel : extra) {
                const uint64_t abs = volumeOffsetBytes + rel;
                if (abs + extraBuf.size() > disk) continue;
                if (!readComplete(reader.readSectors(abs, static_cast<uint32_t>(extraBuf.size()),
                                                     extraBuf.data()),
                                  extraBuf.size())) {
                    continue;
                }
                if (acceptSb(extraBuf.data()) || acceptSb(extraBuf.data() + 1024)) {
                    found = true;
                    break;
                }
            }
        }
        if (!found) return false;
    }
    // s_log_block_size is validated (0..6 => 1K..64K blocks); a larger value
    // would be a shift UB and an absurd block size.
    if (sb->s_log_block_size > 6) return false;

    {
        size_t n = 16;
        while (n > 0 && (sb->s_volume_name[n - 1] == 0 || sb->s_volume_name[n - 1] == ' ')) --n;
        if (n > 0) {
            FileRecord fr;
            fr.id = -1;
            fr.name.assign(sb->s_volume_name, n);
            fr.path = "/";
            fr.status = 1;
            fr.confidence = 5;
            fr.category = "System";
            fr.source = "ext4_vol_name";
            callback(fr);
        }
    }

    uint32_t block_size = 1024 << sb->s_log_block_size;
    uint32_t inodes_per_group = sb->s_inodes_per_group;
    uint64_t blocks_count = static_cast<uint64_t>(sb->s_blocks_count_lo);
    if ((sb->s_feature_incompat & 0x80) != 0) {
        blocks_count |= (static_cast<uint64_t>(sb->s_blocks_count_hi) << 32);
    }
    uint32_t blocks_per_group = sb->s_blocks_per_group;

    if (blocks_per_group == 0 || inodes_per_group == 0) return false;

    // Clamp to what the underlying reader can actually hold: a corrupt 64-bit
    // block count would otherwise size the group-descriptor buffer in TiB.
    const uint64_t spanBytes = reader.getDiskSize() > volumeOffsetBytes
        ? reader.getDiskSize() - volumeOffsetBytes : 0;
    const uint64_t maxBlocksBySpan = spanBytes / block_size;
    if (blocks_count > maxBlocksBySpan) blocks_count = maxBlocksBySpan;

    uint32_t num_groups = (blocks_count + blocks_per_group - 1) / blocks_per_group;

    uint16_t inode_size = sb->s_inode_size;
    if (inode_size == 0) inode_size = 128;
    if (inode_size < 128 || inode_size > block_size) return false;

    uint32_t desc_size = sb->s_desc_size;
    if ((sb->s_feature_incompat & 0x80) == 0 || desc_size < 32) {
        desc_size = 32;
    }
    if (desc_size > 1024) return false;

    uint64_t gdt_block = (block_size == 1024) ? 2 : 1;
    uint64_t gdt_offset = volumeOffsetBytes + gdt_block * block_size;

    uint64_t gdt_bytes = static_cast<uint64_t>(num_groups) * desc_size;
    constexpr uint64_t kMaxGdtBytes = 64ull * 1024 * 1024;
    if (gdt_bytes == 0 || gdt_bytes > kMaxGdtBytes) return false;
    uint32_t gdt_read_len = static_cast<uint32_t>(((gdt_bytes + sectorSize - 1) / sectorSize) * sectorSize);
    std::vector<uint8_t> gdt_buffer(gdt_read_len, 0);

    // ---- Pass 1: inode tables -> metadata map (extent runs, sizes, times) ----
    // ponytail: the map holds every regular/directory inode in memory; for a
    // 10M-inode filesystem that is ~1 GiB. Upgrade path: spill to the SQLite
    // store and stream pass 2 from it.
    std::unordered_map<uint32_t, InodeMeta> inodeMap;
    std::unordered_map<uint32_t, InodeMeta> jInodes;
    std::vector<uint32_t> dirInodes;
    bool dirUnread = false;
    const uint32_t journalIno = sb->s_journal_inum;
    InodeMeta journalMeta;
    bool haveJournal = false;
    bool journalUnread = false;

    const bool hasMetaBg = (sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_META_BG) != 0;
    const uint32_t descPerBlock = block_size / desc_size;
    const uint32_t totalGdtBlocks = descPerBlock ? (num_groups + descPerBlock - 1) / descPerBlock : 0;
    const uint32_t firstMetaBg = hasMetaBg ? sb->s_first_meta_bg : totalGdtBlocks;
    const uint32_t linearGdtBlocks = (hasMetaBg && firstMetaBg < totalGdtBlocks) ? firstMetaBg : totalGdtBlocks;
    const uint32_t linearGdtReadLen = static_cast<uint32_t>(
        std::min<uint64_t>(gdt_read_len,
                           static_cast<uint64_t>(linearGdtBlocks) * block_size));

    std::vector<uint8_t> gdtSector(sectorSize);
    auto loadGdtAt = [&](uint64_t off, uint32_t readLen) {
        if (readLen == 0) return false;
        std::fill(gdt_buffer.begin(), gdt_buffer.begin() + readLen, 0);
        bool anyUnread = false;
        for (uint32_t o = 0; o < readLen; o += sectorSize) {
            uint32_t take = std::min<uint32_t>(sectorSize, readLen - o);
            auto gdtRes = reader.readSectors(off + o, take, gdtSector.data());
            if (!readComplete(gdtRes, take)) {
                anyUnread = true;
                continue;
            }
            std::memcpy(gdt_buffer.data() + o, gdtSector.data(), take);
        }
        return anyUnread;
    };
    auto gdtGroup0HasInodeTable = [&]() {
        if (gdt_buffer.size() < desc_size) return false;
        const auto* gd0 = reinterpret_cast<const Ext4_GroupDesc*>(gdt_buffer.data());
        uint64_t it = gd0->bg_inode_table_lo;
        if (desc_size > 32) it |= static_cast<uint64_t>(gd0->bg_inode_table_hi) << 32;
        return it != 0;
    };

    if (linearGdtReadLen > 0) {
        if (loadGdtAt(gdt_offset, linearGdtReadLen)) dirUnread = true;
        if (!gdtGroup0HasInodeTable()) {
            const uint64_t group0Sb = (block_size == 1024) ? 1ull : 0ull;
            const uint32_t tryGroups[] = {1, 3, 5, 7};
            for (uint32_t g : tryGroups) {
                if (g >= num_groups) break;
                const uint64_t bakBlock = group0Sb + static_cast<uint64_t>(g) * blocks_per_group + 1ull;
                const uint64_t bakOff = volumeOffsetBytes + bakBlock * block_size;
                const uint64_t disk = reader.getDiskSize();
                if (bakOff + linearGdtReadLen > disk) continue;
                if (loadGdtAt(bakOff, linearGdtReadLen)) continue;
                if (gdtGroup0HasInodeTable()) break;
            }
        }
    }

    // EXT4_FEATURE_INCOMPAT_META_BG: group descriptor blocks starting at
    // s_first_meta_bg live inside the first block group of each meta-group
    // (with backup copies in firstGroup+1 and the last group of the meta-group).
    if (hasMetaBg && descPerBlock > 0 && firstMetaBg < totalGdtBlocks) {
        std::vector<uint8_t> metaBlock(block_size);
        const uint64_t disk = reader.getDiskSize();
        for (uint32_t bgBlk = firstMetaBg; bgBlk < totalGdtBlocks; ++bgBlk) {
            const uint32_t firstGroup = bgBlk * descPerBlock;
            const size_t dstOff = static_cast<size_t>(bgBlk) * static_cast<size_t>(descPerBlock) * desc_size;
            if (dstOff >= gdt_bytes) break;
            const size_t copyBytes = static_cast<size_t>(
                std::min<uint64_t>(static_cast<uint64_t>(descPerBlock) * desc_size, gdt_bytes - dstOff));
            bool loadedMeta = false;
            const uint32_t candidates[2] = {firstGroup, firstGroup + 1u};
            for (uint32_t cg : candidates) {
                if (cg >= num_groups) continue;
                const uint64_t grpFirstBlk = static_cast<uint64_t>(sb->s_first_data_block) +
                                             static_cast<uint64_t>(cg) * blocks_per_group;
                const uint64_t metaGdtBlk = grpFirstBlk +
                                            (ext4BgHasSuper(sb->s_feature_ro_compat, cg) ? 1ull : 0ull);
                const uint64_t off = volumeOffsetBytes + metaGdtBlk * block_size;
                if (off + block_size > disk) continue;
                if (!readComplete(reader.readSectors(off, block_size, metaBlock.data()), block_size)) {
                    continue;
                }
                std::memcpy(gdt_buffer.data() + dstOff, metaBlock.data(), copyBytes);
                loadedMeta = true;
                break;
            }
            if (!loadedMeta) dirUnread = true;
        }
    }

    for (uint32_t g = 0; g < num_groups; ++g) {
        if (isRunning && !(*isRunning)) break;

        Ext4_GroupDesc* gd = reinterpret_cast<Ext4_GroupDesc*>(gdt_buffer.data() + g * desc_size);

        uint64_t inode_table_block = static_cast<uint64_t>(gd->bg_inode_table_lo);
        if (desc_size > 32) {
            inode_table_block |= (static_cast<uint64_t>(gd->bg_inode_table_hi) << 32);
        }

        if (inode_table_block == 0) continue;

        uint64_t inode_table_offset = volumeOffsetBytes + inode_table_block * block_size;
        uint64_t inode_table_bytes = static_cast<uint64_t>(inodes_per_group) * inode_size;
        constexpr uint64_t kMaxInodeTableBytes = 256ull * 1024 * 1024;
        if (inode_table_bytes == 0 || inode_table_bytes > kMaxInodeTableBytes) continue;

        uint32_t inode_read_len = static_cast<uint32_t>(((inode_table_bytes + sectorSize - 1) / sectorSize) * sectorSize);

        uint32_t chunk_size = 1024 * 1024;
        if (chunk_size % sectorSize != 0) chunk_size = (chunk_size / sectorSize) * sectorSize;

        std::vector<uint8_t> inode_buffer(std::min((uint32_t)inode_read_len, chunk_size));

        for (uint32_t offset = 0; offset < inode_read_len; offset += chunk_size) {
            if (isRunning && !(*isRunning)) break;

            uint32_t to_read = std::min(chunk_size, inode_read_len - offset);
            auto inodeRes = reader.readSectors(inode_table_offset + offset, to_read, inode_buffer.data());
            if (!readComplete(inodeRes, to_read)) {
                dirUnread = true;
                continue;
            }

            uint32_t inodes_in_chunk = std::min((uint32_t)(to_read / inode_size), inodes_per_group - (offset / inode_size));

            auto readCrtime = [&](const uint8_t* rawInode) -> uint32_t {
                constexpr size_t kCrtimeEnd = offsetof(Ext4_Inode, i_crtime) + sizeof(uint32_t);
                if (inode_size < kCrtimeEnd) return 0;
                uint32_t crtime = 0;
                std::memcpy(&crtime, rawInode + offsetof(Ext4_Inode, i_crtime), sizeof(crtime));
                return crtime;
            };

            for (uint32_t i = 0; i < inodes_in_chunk; ++i) {
                const uint8_t* rawInode = inode_buffer.data() + i * inode_size;
                const Ext4_Inode* inode = reinterpret_cast<const Ext4_Inode*>(rawInode);

                if (inode->i_mode == 0) continue;

                bool is_regular = (inode->i_mode & 0xF000) == 0x8000;
                bool is_directory = (inode->i_mode & 0xF000) == 0x4000;
                bool allocated = inode->i_links_count > 0 && inode->i_dtime == 0;

                if (!is_regular && !is_directory) continue;

                uint64_t file_size = inode->i_size_lo;
                if (is_regular) {
                    file_size |= (static_cast<uint64_t>(inode->i_size_hi) << 32);
                }

                uint32_t inode_idx = (offset / inode_size) + i;
                uint32_t inode_num = g * inodes_per_group + inode_idx + 1;
                if (inode_num < 11 && inode_num != EXT4_ROOT_INO) {
                    if (journalIno != 0 && inode_num == journalIno && (is_regular || is_directory)) {
                        journalMeta.size = file_size;
                        journalMeta.crtime = readCrtime(rawInode);
                        journalMeta.mtime = inode->i_mtime;
                        if (inode->i_flags & EXT4_EXTENTS_FLAG) {
                            collectExtentRuns(reader, reinterpret_cast<const uint8_t*>(inode->i_block),
                                              sizeof(inode->i_block),
                                              block_size, sectorSize, volumeOffsetBytes, journalMeta.runs, 5, journalUnread);
                        } else if (inode->i_block[0] != 0) {
                            collectLegacyBlockRuns(reader, inode->i_block, block_size, sectorSize,
                                                   volumeOffsetBytes, file_size, journalMeta.runs, journalUnread);
                        }
                        haveJournal = true;
                    }
                    continue;
                }

                InodeMeta meta;
                meta.size = file_size;
                meta.crtime = readCrtime(rawInode);
                meta.mtime = inode->i_mtime;
                meta.deleted = !allocated;
                meta.isDir = is_directory;

                if ((inode->i_flags & EXT4_INLINE_DATA_FLAG) && is_regular && file_size > 0 && file_size <= sizeof(inode->i_block)) {
                    const uint8_t* rawInline = reinterpret_cast<const uint8_t*>(inode->i_block);
                    meta.inlineData.assign(rawInline, rawInline + static_cast<size_t>(file_size));
                } else if ((inode->i_flags & EXT4_EXTENTS_FLAG) ||
                           ((inode->i_block[0] & 0xFFFFu) == EXT4_EXT_MAGIC && meta.deleted)) {
                    collectExtentRuns(reader, reinterpret_cast<const uint8_t*>(inode->i_block),
                                      sizeof(inode->i_block),
                                      block_size, sectorSize, volumeOffsetBytes, meta.runs, 5, dirUnread,
                                      blocks_count, meta.deleted, nullptr);
                } else if (inode->i_block[0] != 0 || (meta.deleted && file_size > 0)) {
                    collectLegacyBlockRuns(reader, inode->i_block, block_size, sectorSize,
                                           volumeOffsetBytes, file_size, meta.runs, dirUnread,
                                           0, nullptr);
                }

                if (is_directory && !meta.runs.empty()) {
                    dirInodes.push_back(inode_num);
                }
                inodeMap[inode_num] = std::move(meta);
            }
        }

        FileRecord progressTick;
        progressTick.id = -1;
        progressTick.startSector = (inode_table_block * block_size) / sectorSize;
        callback(progressTick);
    }

    // ---- Pass 2: walk directory blocks -> real names, parents, deleted slack ----
    // Emits are buffered so paths can be resolved AFTER all directory parents
    // are discovered — a child's dirent may be read before its parent dir's.
    // PendingEmit references inodeMap / jInodes by (metaOrigin, ino) instead of
    // copying InodeMeta run vectors for every file.
    enum class MetaOrigin : uint8_t { None = 0, InodeMap = 1, JournalMap = 2 };
    struct PendingEmit {
        uint32_t ino;
        uint32_t parentIno;
        MetaOrigin metaOrigin;
        int confidence;
        int status;
        bool isOrphan;
        const char* source;
        std::string name;
    };
    std::vector<PendingEmit> pending;
    std::unordered_set<uint32_t> emittedInodes;
    auto emitFile = [&](const std::string& name, uint32_t ino, MetaOrigin origin,
                        int confidence, int status, uint32_t parentIno,
                        const char* source = "ext4_dirent", bool isOrphan = false) {
        if (ino != 0) emittedInodes.insert(ino);
        pending.push_back(PendingEmit{ino, parentIno, origin, confidence, status, isOrphan, source, name});
    };

    // Directory inode -> (parent dir inode, name) for path reconstruction.
    // Mode bit decides "is a dir" — an empty dir has no runs but still names
    // children that were deleted before their content blocks were reused.
    std::unordered_map<uint32_t, uint32_t> dirParent;
    std::unordered_map<uint32_t, std::string> dirName;

    // Dedup per (parent directory, name): a live IMG_0001.JPG in /a must not
    // suppress a deleted IMG_0001.JPG in /b.
    std::unordered_set<std::string> seenNames;
    auto seen = [&](uint32_t parentIno, const std::string& n) {
        return !seenNames.insert(std::to_string(parentIno) + '\x1f' + n).second;
    };
    auto namePrintable = [](const uint8_t* p, size_t len) {
        for (size_t i = 0; i < len; ++i)
            if (p[i] < 0x20 || p[i] == '/') return false;
        return true;
    };

    // ext4 merges a deleted dirent's rec_len into its predecessor — the old
    // dirent survives in slack inside the live entry. Scan that slack at
    // 4-byte alignment for plausible dirent headers.
    auto scanSlack = [&](const uint8_t* base, size_t from, size_t to, uint32_t parentIno) {
        for (size_t s = from; s + sizeof(Ext4_Dirent) <= to; s += 4) {
            const Ext4_Dirent* d = reinterpret_cast<const Ext4_Dirent*>(base + s);
            if (d->rec_len < 8 || d->rec_len > to - s) continue;
            if (d->name_len == 0 || d->name_len > d->rec_len - sizeof(Ext4_Dirent)) continue;
            if (d->file_type > 7) continue;
            const uint8_t* np = base + s + sizeof(Ext4_Dirent);
            if (!namePrintable(np, d->name_len)) continue;
            std::string nm(reinterpret_cast<const char*>(np), d->name_len);
            if (nm == "." || nm == ".." || seen(parentIno, nm)) continue;
            if (d->inode != 0) {
                auto mit = inodeMap.find(d->inode);
                if (mit != inodeMap.end()) {
                    if (!mit->second.deleted) continue; // stale shadow of a live name
                    emitFile(nm, d->inode, MetaOrigin::InodeMap, 60, 0, parentIno, "ext4_slack");
                } else {
                    emitFile(nm, d->inode, MetaOrigin::None, 35, 0, parentIno, "ext4_slack");
                }
            } else {
                emitFile(nm, 0, MetaOrigin::None, 30, 0, parentIno, "ext4_slack");
            }
        }
    };

    std::vector<uint8_t> dirBuf;
    for (uint32_t dirIno : dirInodes) {
        if (isRunning && !(*isRunning)) break;
        auto it = inodeMap.find(dirIno);
        if (it == inodeMap.end()) continue;
        const InodeMeta& dm = it->second;

        for (const auto& run : dm.runs) {
            uint64_t runBytes = run.sectorCount * static_cast<uint64_t>(sectorSize);
            if (runBytes == 0 || runBytes > 64ull * 1024 * 1024) {
                if (runBytes > 64ull * 1024 * 1024) dirUnread = true;
                continue;
            }
            dirBuf.resize(static_cast<size_t>(runBytes));
            auto dirRes = reader.readSectors(run.startSector * sectorSize,
                                            static_cast<uint32_t>(runBytes), dirBuf.data());
            if (!readComplete(dirRes, runBytes)) {
                dirUnread = true;
                continue;
            }

            size_t pos = 0;
            while (pos + sizeof(Ext4_Dirent) <= dirBuf.size()) {
                const Ext4_Dirent* de = reinterpret_cast<const Ext4_Dirent*>(dirBuf.data() + pos);
                if (de->rec_len < 8 || pos + de->rec_len > dirBuf.size()) break; // corrupt

                if (de->name_len > 0 && sizeof(Ext4_Dirent) + de->name_len <= de->rec_len) {
                    std::string name(reinterpret_cast<const char*>(dirBuf.data() + pos + sizeof(Ext4_Dirent)),
                                     de->name_len);

                    if (namePrintable(dirBuf.data() + pos + sizeof(Ext4_Dirent), de->name_len)
                        && name != "." && name != "..") {
                        auto dmit = de->inode != 0 ? inodeMap.find(de->inode) : inodeMap.end();
                        if (dmit != inodeMap.end() && dmit->second.isDir) {
                            // Directory named inside dirIno: record its parent.
                            dirName[de->inode] = name;
                            dirParent[de->inode] = dirIno;
                        }
                        if (de->inode != 0 && !seen(dirIno, name)) {
                            if (dmit != inodeMap.end()) {
                                const InodeMeta& meta = dmit->second;
                                emitFile(name, de->inode, MetaOrigin::InodeMap,
                                         meta.deleted ? 60 : 95,
                                         meta.deleted ? 0 : 1, dirIno);
                            } else {
                                emitFile(name, de->inode, MetaOrigin::None, 50, 1, dirIno);
                            }
                        } else if (de->inode == 0 && de->file_type == 1 /*EXT4_FT_REG_FILE*/
                                   && !seen(dirIno, name)) {
                            emitFile(name, 0, MetaOrigin::None, 45, 0, dirIno);
                        }
                    }

                    // Deleted dirents live in this entry's slack tail.
                    const size_t minLen = (sizeof(Ext4_Dirent) + de->name_len + 3) & ~size_t(3);
                    if (pos + minLen < pos + de->rec_len)
                        scanSlack(dirBuf.data(), pos + minLen, pos + de->rec_len, dirIno);
                }
                pos += de->rec_len;
            }
        }
    }

    // Resolve buffered emits now that every directory parent is known.
    auto flushEmits = [&]() {
        std::unordered_map<uint32_t, std::string> dirPathMemo;
        auto dirPath = [&](uint32_t ino) -> std::string {
            auto cached = dirPathMemo.find(ino);
            if (cached != dirPathMemo.end()) return cached->second;
            std::vector<std::string> segs;
            std::unordered_set<uint32_t> hops{ino};
            uint32_t node = ino;
            for (int h = 0; h < 64 && node != 0 && node != 2; ++h) {
                auto pn = dirParent.find(node);
                auto nn = dirName.find(node);
                if (pn == dirParent.end() || nn == dirName.end()) break;
                segs.push_back(nn->second);
                node = pn->second;
                if (!hops.insert(node).second) break;
            }
            std::string out;
            for (auto rit = segs.rbegin(); rit != segs.rend(); ++rit) out += "/" + *rit;
            dirPathMemo[ino] = out;
            return out;
        };
        for (const auto& pe : pending) {
            const InodeMeta* meta = nullptr;
            if (pe.metaOrigin == MetaOrigin::InodeMap) {
                auto it = inodeMap.find(pe.ino);
                if (it != inodeMap.end()) meta = &it->second;
                if (pe.status == 0 && (!meta || (meta->runs.empty() && meta->inlineData.empty()))) {
                    auto jit = jInodes.find(pe.ino);
                    if (jit != jInodes.end() && (!jit->second.runs.empty() || !jit->second.inlineData.empty()))
                        meta = &jit->second;
                }
            } else if (pe.metaOrigin == MetaOrigin::JournalMap) {
                auto jit = jInodes.find(pe.ino);
                if (jit != jInodes.end()) meta = &jit->second;
            }
            FileRecord fr;
            fr.id = pe.ino;
            fr.parentId = pe.parentIno;
            fr.name = pe.name;
            size_t dotPos = pe.name.find_last_of('.');
            fr.extension = (dotPos != std::string::npos && dotPos + 1 < pe.name.size())
                           ? pe.name.substr(dotPos + 1) : "";
            fr.path = pe.isOrphan ? ("/Lost/" + pe.name) : (dirPath(pe.parentIno) + "/" + pe.name);
            fr.sizeBytes = meta ? meta->size : 0;
            if (meta && !meta->runs.empty()) {
                uint64_t firstPhys = 0;
                uint64_t lastEnd = 0;
                bool havePhys = false;
                for (const auto& r : meta->runs) {
                    if (r.startSector == UINT64_MAX) continue;
                    if (!havePhys) { firstPhys = r.startSector; havePhys = true; }
                    lastEnd = r.startSector + r.sectorCount;
                }
                fr.startSector = firstPhys;
                fr.endSector = lastEnd;
                fr.runs = meta->runs;
            } else if (meta && !meta->inlineData.empty()) {
                fr.residentData = meta->inlineData;
                fr.startSector = 0;
                fr.endSector = 0;
            } else {
                fr.startSector = 0;
                fr.endSector = 0;
            }
            fr.status = pe.status;
            fr.confidence = pe.confidence;
            fr.category = "File";
            fr.source = pe.source;
            fr.createdAt = meta ? meta->crtime : 0;
            fr.modifiedAt = meta ? meta->mtime : 0;
            callback(fr);
        }
    };

    if (dirUnread) {
        FileRecord fr;
        fr.id = -1;
        fr.name = "Ext4_DirectoryUnread";
        fr.path = "/ext4-dir-unread/";
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = "ext4_dir_unread";
        callback(fr);
    }

    if (haveJournal) {
        std::vector<uint8_t> jbuf;
        for (const auto& run : journalMeta.runs) {
            if (isRunning && !(*isRunning)) break;
            uint64_t runBytes = run.sectorCount * static_cast<uint64_t>(sectorSize);
            // ext4 journals are ~128 MiB+ in a single extent; the old 8 MiB
            // cap silently disabled the only content-recovery path on almost
            // every real filesystem. Cap only by memory, and flag it.
            if (runBytes == 0) continue;
            if (runBytes > 256ull * 1024 * 1024 ||
                jbuf.size() > 256ull * 1024 * 1024 - static_cast<size_t>(runBytes)) {
                journalUnread = true;
                continue;
            }
            const size_t at = jbuf.size();
            jbuf.resize(at + static_cast<size_t>(runBytes));
            auto jres = reader.readSectors(run.startSector * sectorSize,
                                           static_cast<uint32_t>(runBytes), jbuf.data() + at);
            if (!readComplete(jres, runBytes)) {
                journalUnread = true;
                jbuf.resize(at);
                continue;
            }
        }

        std::vector<Jbd2Applied> applied;
        std::unordered_set<size_t> consumed;
        walkCommittedJbd2(jbuf, block_size, applied, consumed);

        std::unordered_map<uint64_t, size_t> fsToOff;
        for (const auto& a : applied) fsToOff[a.fsBlock] = a.jbufOff;
        const Jbd2Overlay jOverlay{&fsToOff, &jbuf, &journalMeta.runs};

        const uint32_t inodesPerBlk = inode_size ? (block_size / inode_size) : 0;
        const uint32_t itableBlocks = inodesPerBlk
            ? (inodes_per_group + inodesPerBlk - 1) / inodesPerBlk : 0;
        // Journal copies of inode-table blocks can belong to ANY block group,
        // not just group 0 — most inodes live elsewhere.
        auto itableGroup = [&](uint64_t fsBlock) -> int32_t {
            if (inodesPerBlk == 0) return -1;
            for (uint32_t g = 0; g < num_groups; ++g) {
                if ((g + 1) * desc_size > gdt_buffer.size()) break;
                const auto* gd = reinterpret_cast<const Ext4_GroupDesc*>(
                    gdt_buffer.data() + g * desc_size);
                uint64_t it = gd->bg_inode_table_lo;
                if (desc_size > 32)
                    it |= static_cast<uint64_t>(gd->bg_inode_table_hi) << 32;
                if (it != 0 && fsBlock >= it && fsBlock < it + itableBlocks)
                    return static_cast<int32_t>(g);
            }
            return -1;
        };
        auto itableStart = [&](int32_t g) -> uint64_t {
            const auto* gd = reinterpret_cast<const Ext4_GroupDesc*>(
                gdt_buffer.data() + g * desc_size);
            uint64_t it = gd->bg_inode_table_lo;
            if (desc_size > 32) it |= static_cast<uint64_t>(gd->bg_inode_table_hi) << 32;
            return it;
        };

        auto readJournalCrtime = [&](const uint8_t* rawInode) -> uint32_t {
            constexpr size_t kCrtimeEnd = offsetof(Ext4_Inode, i_crtime) + sizeof(uint32_t);
            if (inode_size < kCrtimeEnd) return 0;
            uint32_t crtime = 0;
            std::memcpy(&crtime, rawInode + offsetof(Ext4_Inode, i_crtime), sizeof(crtime));
            return crtime;
        };

        for (const auto& a : applied) {
            if (a.jbufOff + block_size > jbuf.size()) continue;
            const uint8_t* p = jbuf.data() + a.jbufOff;
            const int32_t itg = itableGroup(a.fsBlock);
            if (itg >= 0) {
                const uint64_t it = itableStart(itg);
                const uint32_t first = static_cast<uint32_t>(itg) * inodes_per_group +
                    1 + static_cast<uint32_t>((a.fsBlock - it) * inodesPerBlk);
                for (uint32_t i = 0; i < inodesPerBlk; ++i) {
                    const uint8_t* rawIno = p + static_cast<size_t>(i) * inode_size;
                    const auto* ino = reinterpret_cast<const Ext4_Inode*>(rawIno);
                    if ((ino->i_mode & 0xF000) != 0x8000) continue;
                    InodeMeta m;
                    m.size = static_cast<uint64_t>(ino->i_size_lo) |
                             (static_cast<uint64_t>(ino->i_size_hi) << 32);
                    m.crtime = readJournalCrtime(rawIno);
                    m.mtime = ino->i_mtime;
                    m.deleted = ino->i_links_count == 0 || ino->i_dtime != 0;
                    // Resolve pre-deletion inode data extents/pointers to real
                    // filesystem disk sectors (using journal copies ONLY when the
                    // data block itself was journaled under data=journal, so
                    // data=ordered recovers deleted files on real Linux systems).
                    bool jDataUnread = false;
                    if ((ino->i_flags & EXT4_INLINE_DATA_FLAG) && m.size > 0 &&
                        m.size <= sizeof(ino->i_block)) {
                        const uint8_t* rawInline = reinterpret_cast<const uint8_t*>(ino->i_block);
                        m.inlineData.assign(rawInline, rawInline + static_cast<size_t>(m.size));
                    } else if ((ino->i_flags & EXT4_EXTENTS_FLAG) ||
                               (ino->i_block[0] & 0xFFFFu) == EXT4_EXT_MAGIC) {
                        collectExtentRuns(reader, reinterpret_cast<const uint8_t*>(ino->i_block),
                                          sizeof(ino->i_block), block_size, sectorSize,
                                          volumeOffsetBytes, m.runs, 5, jDataUnread,
                                          blocks_count, true, &jOverlay);
                    } else if (ino->i_block[0] != 0 || m.size > 0) {
                        collectLegacyBlockRuns(reader, ino->i_block, block_size, sectorSize,
                                               volumeOffsetBytes, m.size, m.runs, jDataUnread,
                                               blocks_count, &jOverlay);
                    }
                    const uint32_t inoNum = first + i;
                    const bool newHasData = !m.runs.empty() || !m.inlineData.empty();
                    auto existing = jInodes.find(inoNum);
                    if (existing == jInodes.end() || newHasData ||
                        (existing->second.runs.empty() && existing->second.inlineData.empty())) {
                        jInodes[inoNum] = std::move(m);
                    }
                }
            }
        }

        for (const auto& a : applied) {
            if (a.jbufOff + block_size > jbuf.size()) continue;
            if (itableGroup(a.fsBlock) >= 0) continue;
            const uint8_t* p = jbuf.data() + a.jbufOff;
            size_t pos = 0;
            while (pos + sizeof(Ext4_Dirent) <= block_size) {
                const Ext4_Dirent* de = reinterpret_cast<const Ext4_Dirent*>(p + pos);
                if (de->rec_len < 8 || pos + de->rec_len > block_size) break;
                if (de->name_len > 0 && sizeof(Ext4_Dirent) + de->name_len <= de->rec_len) {
                    std::string name(reinterpret_cast<const char*>(p + pos + sizeof(Ext4_Dirent)),
                                     de->name_len);
                    if (namePrintable(p + pos + sizeof(Ext4_Dirent), de->name_len)
                        && name != "." && name != ".." && !seen(0, name)) {
                        auto iit = jInodes.find(de->inode);
                        if (iit != jInodes.end() &&
                            (!iit->second.runs.empty() || !iit->second.inlineData.empty())) {
                            emitFile(name, de->inode, MetaOrigin::JournalMap, 48, 0, 0, "ext4_journal_replay");
                        }
                    }
                    const size_t minLen = (sizeof(Ext4_Dirent) + de->name_len + 3) & ~size_t(3);
                    if (pos + minLen < pos + de->rec_len)
                        scanSlack(p, pos + minLen, pos + de->rec_len, 0);
                }
                pos += de->rec_len;
            }
        }

        for (size_t blk = 0; blk + block_size <= jbuf.size(); blk += block_size) {
            if (consumed.count(blk / block_size)) continue;
            const uint8_t* p = jbuf.data() + blk;
            if (block_size >= 8 && jbd2Be32(p) == kJbd2Magic) continue;
            size_t pos = 0;
            while (pos + sizeof(Ext4_Dirent) <= block_size) {
                const Ext4_Dirent* de = reinterpret_cast<const Ext4_Dirent*>(p + pos);
                if (de->rec_len < 8 || pos + de->rec_len > block_size) break;
                if (de->name_len > 0 && sizeof(Ext4_Dirent) + de->name_len <= de->rec_len) {
                    std::string name(reinterpret_cast<const char*>(p + pos + sizeof(Ext4_Dirent)),
                                     de->name_len);
                    if (namePrintable(p + pos + sizeof(Ext4_Dirent), de->name_len)
                        && name != "." && name != ".." && !seen(0, name)) {
                        emitFile(name, de->inode, MetaOrigin::None, 40, 0, 0, "ext4_journal");
                    }
                    const size_t minLen = (sizeof(Ext4_Dirent) + de->name_len + 3) & ~size_t(3);
                    if (pos + minLen < pos + de->rec_len)
                        scanSlack(p, pos + minLen, pos + de->rec_len, 0);
                }
                pos += de->rec_len;
            }
        }
    }

    // Emit orphan deleted inodes (no surviving live/slack/journal dirent, but
    // valid extents or inline data and size > 0) under /Lost/inode_<N>.
    for (const auto& kv : inodeMap) {
        const uint32_t ino = kv.first;
        const InodeMeta& meta = kv.second;
        if (ino < 11 || meta.isDir || !meta.deleted || meta.size == 0) continue;
        if (meta.runs.empty() && meta.inlineData.empty()) continue;
        if (emittedInodes.count(ino)) continue;
        emitFile("inode_" + std::to_string(ino), ino, MetaOrigin::InodeMap,
                 45, 0, 0, "ext4_orphan", true);
    }
    for (const auto& kv : jInodes) {
        const uint32_t ino = kv.first;
        const InodeMeta& meta = kv.second;
        if (ino < 11 || meta.isDir || meta.size == 0) continue;
        if (meta.runs.empty() && meta.inlineData.empty()) continue;
        if (emittedInodes.count(ino)) continue;
        auto liveIt = inodeMap.find(ino);
        if (liveIt != inodeMap.end() && !liveIt->second.deleted) continue;
        emitFile("inode_" + std::to_string(ino), ino, MetaOrigin::JournalMap,
                 45, 0, 0, "ext4_orphan", true);
    }

    flushEmits();

    if (journalUnread) {
        FileRecord fr;
        fr.id = -1;
        fr.name = "Ext4_JournalUnread";
        fr.path = "/ext4-journal-unread/";
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = "ext4_journal_unread";
        callback(fr);
    }

    return true;
}

} // namespace byteback
