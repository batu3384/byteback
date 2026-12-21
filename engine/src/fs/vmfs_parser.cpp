// Read-only VMFS-5 / VMFS-6 filesystem parser (VMware ESXi).
//
// vmfs-tools is GPLv2, so it is used here only as an on-disk-format oracle.
// The offsets are format facts re-implemented in byteback style:
//   libvmfs/vmfs_volume.h   - volinfo/lvminfo packed member order
//   libvmfs/vmfs_fs.h       - fsinfo packed member order
//   libvmfs/vmfs_block.h    - FB/SB/PB/FD/LFB bitfield layouts and TBZ flag
//   libvmfs/vmfs_bitmap.h   - bitmap header/entry layouts and free-bit polarity
//   libvmfs/vmfs_inode.h    - 2 KiB VMFS-5 / 4 KiB VMFS-6 FD layout and ZLA base
//   libvmfs/vmfs_dirent.h   - fixed 140-byte linear directory records
// Addressing note: vmfs_volume.c reads VOLINFO at partition+0x100000, then its
// volume I/O layer adds another 0x1000000 to every logical filesystem offset.
// Logical byte zero is therefore partition+0x1100000 for extent 0.
#include "fs/vmfs_parser.h"
#include "io/volume_mapper_win.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace byteback {
namespace {

// ---- little-endian field readers -------------------------------------------

inline uint32_t Le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
inline uint64_t Le64(const uint8_t* p) {
    return static_cast<uint64_t>(Le32(p)) | (static_cast<uint64_t>(Le32(p + 4)) << 32);
}
inline bool IsPow2(uint64_t v) { return v != 0 && (v & (v - 1)) == 0; }

// ---- fixed-volume constants --------------------------------------------------

constexpr uint64_t kVolInfoOffset = 0x100000;
constexpr uint64_t kFsInfoProbeOffset = 0x200000;
constexpr uint64_t kFsInfoLogicalOffset = 0x200000;
constexpr uint64_t kDataRegionOffset = 0x1100000; // VOLINFO base plus the 16 MiB volume-I/O bias
constexpr uint32_t kVolInfoMagic = 0xC001D00D;
constexpr uint32_t kFsInfoMagic = 0x2FABF15E;
constexpr uint32_t kFsInfoVmfsLMagic = 0x2FABF15F;

// vmfs_fs.h: heartbeat bytes are logical 0x300000..0x3FFFFF (2048 × 512).
constexpr uint64_t kHeartbeatEndLogical = 0x400000;

// File/object type values shared by FDs and dirents (vmfs_file.h).
constexpr uint32_t kTypeDir = 2;
constexpr uint32_t kTypeFile = 3;
constexpr uint32_t kTypeSymlink = 4;
constexpr uint32_t kTypeMeta = 5;
constexpr uint32_t kTypeRdm = 6;

// Block-ID type tags in the low three bits (vmfs_block.h + ESXi VMFS-6 LFB).
constexpr uint32_t kBlkNone = 0;
constexpr uint32_t kBlkFb = 1;
constexpr uint32_t kBlkSb = 2;
constexpr uint32_t kBlkPb = 3;
constexpr uint32_t kBlkFd = 4;
constexpr uint32_t kBlkLfb = 6; // VMFS-6 512 MiB Large File Block
constexpr uint64_t kVmfs6LfbSize = 512ull << 20;

// Bitmap-entry metadata magics (vmfs_bitmap.h).
constexpr uint32_t kBitmapMagicFbb = 0x10C00002;
constexpr uint32_t kBitmapMagicSbc = 0x10C00003;
constexpr uint32_t kBitmapMagicPbc = 0x10C00004;
constexpr uint32_t kBitmapMagicFdc = 0x10C00005;

constexpr size_t kBitmapEntrySize = 0x400;
constexpr size_t kBitmapBitsOffset = 528;
constexpr size_t kBitmapBitsBytes = 0x1F0;
constexpr uint32_t kMaxItemsPerBitmapEntry = kBitmapBitsBytes * 8;
constexpr uint32_t kMaxBitmapTotalItems = 512u * 1024u * 1024u;
constexpr int kMaxWalkDepth = 64;
constexpr int kMaxResolveDepth = 8;
constexpr uint64_t kMaxDirectoryBytes = 64ull << 20;

// VMFS-5 dialect offsets. A future VMFS-6 dialect belongs in a second table
// entry rather than in conditionals scattered through the parser.
struct VmfsDialectOffsets {
    uint32_t fdSize = 0;
    uint32_t fdMagic = 0;
    uint32_t fdIdOff = 0;
    uint32_t fdId2Off = 0;
    uint32_t fdNlinkOff = 0;
    uint32_t fdTypeOff = 0;
    uint32_t fdFlagsOff = 0;
    uint32_t fdSizeOff = 0;
    uint32_t fdBlkSizeOff = 0;
    uint32_t fdBlkCountOff = 0;
    uint32_t fdMtimeOff = 0;
    uint32_t fdZlaOff = 0;
    uint32_t fdBlockArrayOff = 0;
    uint32_t fdBlockCount = 0;
    uint32_t fdContentOff = 0;
    uint32_t inlineZla = 0;
    uint32_t direntSize = 0;
    bool isVmfs6 = false;
};

// Packed vmfs_inode_raw member order: metadata header 0..511, then u32/u64
// fields at 512..599 and the 256-entry u32 block/inline-content union at 1024.
constexpr VmfsDialectOffsets kVmfs5Dialect{
    0x800, 0x10C00001,
    512, 516, 520, 524, 528, 532, 540, 548, 556, 580,
    1024, 256, 1024,
    4301 + kBlkFd,
    0x8C,
    false
};

// VMFS-6 dialect (ESXi 6.5–8.x): 4 KiB file descriptors (0x1000), 1 MiB SFB /
// 512 MiB LFB dual block model, 64 KiB sub-blocks, and 64-bit block IDs.
constexpr VmfsDialectOffsets kVmfs6Dialect{
    0x1000, 0x10C00001,
    512, 516, 520, 524, 528, 532, 540, 548, 556, 580,
    1024, 256, 1024,
    4301 + kBlkFd,
    0x8C,
    true
};

const VmfsDialectOffsets* dialectForVmfs5() { return &kVmfs5Dialect; }
const VmfsDialectOffsets* dialectForVmfs6() { return &kVmfs6Dialect; }

// ---- block-ID bitfield helpers ------------------------------------------------
// VMFS-5 stores 32-bit block IDs; VMFS-6 stores 64-bit block IDs in FD blocks[]
// and pointer blocks. Widening the helpers to uint64_t preserves exact VMFS-5
// bit masks while supporting >2^26 FB/LFB items on VMFS-6 datastores.

inline uint32_t blkType(uint64_t id) { return static_cast<uint32_t>(id & 0x7ull); }
inline uint64_t fbItem(uint64_t id) { return id >> 6; }
inline uint32_t fbFlags(uint64_t id) { return static_cast<uint32_t>((id & 0x38ull) >> 3); }
inline bool fbTbz(uint64_t id) { return (fbFlags(id) & 4u) != 0; }
inline uint64_t fbBuild(uint64_t item) { return (item << 6) | kBlkFb; }

inline uint32_t sbEntry(uint64_t id) { return static_cast<uint32_t>((id & 0x0FFFFFC0ull) >> 6); }
inline uint32_t sbItem(uint64_t id) {
    return static_cast<uint32_t>(((id & 0xF0000000ull) >> 28) | (((id & 0x18ull) >> 3) << 4));
}
inline uint32_t pbEntry(uint64_t id) { return static_cast<uint32_t>((id & 0x0FFFFFC0ull) >> 6); }
inline uint32_t pbItem(uint64_t id) { return static_cast<uint32_t>((id & 0xF0000000ull) >> 28); }
inline uint32_t fdEntry(uint64_t id) { return static_cast<uint32_t>((id & 0x003FFFC0ull) >> 6); }
inline uint32_t fdItem(uint64_t id) { return static_cast<uint32_t>((id & 0xFFC00000ull) >> 22); }
inline uint32_t fdBuild(uint32_t entry, uint32_t item) {
    return ((entry << 6) & 0x003FFFC0u) | ((item << 22) & 0xFFC00000u) | kBlkFd;
}

inline uint32_t zlaType(uint32_t zla) {
    constexpr uint32_t kVmfs5ZlaBase = 4301;
    return zla >= kVmfs5ZlaBase ? zla - kVmfs5ZlaBase : zla;
}

inline bool addOverflows(uint64_t a, uint64_t b) { return a > UINT64_MAX - b; }
inline bool mulOverflows(uint64_t a, uint64_t b) { return b != 0 && a > UINT64_MAX / b; }

// ---- decoded on-disk records ---------------------------------------------------

struct Inode {
    uint32_t id = 0;
    uint32_t id2 = 0;
    uint32_t nlink = 0;
    uint32_t type = 0;
    uint32_t flags = 0;
    uint64_t size = 0;
    uint64_t blkSize = 0;
    uint64_t blkCount = 0;
    int64_t mtime = 0;
    uint32_t zla = 0;
    std::array<uint64_t, 256> blocks{};
    std::vector<uint8_t> inlineContent;
    uint64_t fdcLogicalPos = 0;
};

struct BitmapHeader {
    uint32_t itemsPerBitmapEntry = 0;
    uint32_t entriesPerArea = 0;
    uint32_t headerSize = 0;
    uint32_t dataSize = 0;
    uint32_t areaSize = 0;
    uint32_t totalItems = 0;
    uint32_t areaCount = 0;
};

struct BitmapFile {
    Inode inode;
    BitmapHeader header;
    uint32_t entryMagic = 0;
    bool valid = false;
};

struct BitmapEntry {
    uint32_t id = 0;
    uint32_t total = 0;
    uint32_t free = 0;
    uint32_t firstFree = 0;
    std::array<uint8_t, kBitmapBitsBytes> bits{};
};

struct BitmapBits {
    std::vector<uint8_t> freeBytes;
    uint64_t totalItems = 0;
    uint32_t itemsPerEntry = 0;

    bool freeAt(uint64_t linear) const {
        if (linear >= totalItems) return false;
        return (freeBytes[static_cast<size_t>(linear / 8)] & static_cast<uint8_t>(1u << (linear % 8))) != 0;
    }
};

struct DirEnt {
    uint32_t type = 0;
    uint32_t blockId = 0;
    uint32_t recordId = 0;
    std::string name;
};

struct RunStats {
    uint64_t dataTotal = 0;
    uint64_t dataFree = 0;
    uint64_t dataReused = 0;
    uint64_t pointerTotal = 0;
    uint64_t pointerReused = 0;
    uint64_t unchecked = 0;
};

struct RunFilter {
    const BitmapBits* fbb = nullptr;
    const BitmapBits* pbc = nullptr;
    const BitmapBits* sbc = nullptr;
    RunStats* stats = nullptr;
};

struct PbCache {
    uint64_t id = 0;
    bool loaded = false;
    std::vector<uint8_t> data;
};

bool decodeInode(const uint8_t* buf, size_t len, const VmfsDialectOffsets& d, Inode& out) {
    if (len < d.fdSize || Le32(buf) != d.fdMagic) return false;
    out = Inode{};
    out.id = Le32(buf + d.fdIdOff);
    out.id2 = Le32(buf + d.fdId2Off);
    out.nlink = Le32(buf + d.fdNlinkOff);
    out.type = Le32(buf + d.fdTypeOff);
    out.flags = Le32(buf + d.fdFlagsOff);
    out.size = Le64(buf + d.fdSizeOff);
    out.blkSize = Le64(buf + d.fdBlkSizeOff);
    out.blkCount = Le64(buf + d.fdBlkCountOff);
    out.mtime = static_cast<int64_t>(Le32(buf + d.fdMtimeOff));
    out.zla = Le32(buf + d.fdZlaOff);
    if (out.zla == d.inlineZla) {
        const uint64_t n64 = std::min<uint64_t>(out.size, d.fdSize - d.fdContentOff);
        out.inlineContent.assign(buf + d.fdContentOff, buf + d.fdContentOff + static_cast<size_t>(n64));
    } else if (d.isVmfs6) {
        for (uint32_t i = 0; i < d.fdBlockCount; ++i) {
            const size_t off = static_cast<size_t>(d.fdBlockArrayOff) + static_cast<size_t>(i) * 8u;
            if (off + 8u > len) break;
            out.blocks[i] = Le64(buf + off);
        }
    } else {
        for (uint32_t i = 0; i < d.fdBlockCount; ++i) {
            const size_t off = static_cast<size_t>(d.fdBlockArrayOff) + static_cast<size_t>(i) * 4u;
            if (off + 4u > len) break;
            out.blocks[i] = Le32(buf + off);
        }
    }
    return true;
}

bool validName(const uint8_t* p, size_t n) {
    if (n == 0 || n > 127) return false;
    for (size_t i = 0; i < n; ++i) {
        if (p[i] == 0 || p[i] == '/' || p[i] < 0x20) return false;
    }
    return true;
}

bool systemMetaName(const std::string& n) {
    return n == ".fbb.sf" || n == ".fdc.sf" || n == ".pbc.sf" || n == ".sbc.sf" || n == ".pb2.sf";
}

void appendRun(std::vector<std::pair<uint64_t, uint64_t>>& out, uint64_t off, uint64_t len) {
    if (len == 0) return;
    if (!out.empty()) {
        if (off == UINT64_MAX && out.back().first == UINT64_MAX) {
            out.back().second += len;
            return;
        }
        if (off != UINT64_MAX && out.back().first != UINT64_MAX &&
            out.back().first + out.back().second == off) {
            out.back().second += len;
            return;
        }
    }
    out.emplace_back(off, len);
}

std::string hex8(uint32_t v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(8, '0');
    for (int i = 7; i >= 0; --i) {
        out[static_cast<size_t>(i)] = kHex[v & 0xF];
        v >>= 4;
    }
    return out;
}

} // namespace

struct VmfsParser::Impl {
    DiskReader* reader = nullptr;
    uint64_t partOffset = 0;
    const VmfsDialectOffsets* dialect = nullptr;
    uint64_t dataOffset = kDataRegionOffset;
    uint64_t blockSize = 0;
    uint32_t subblockSize = 0;

    bool metadataReady = false;
    bool metadataFailed = false;
    bool ioUnread = false;
    bool dirUnread = false;
    bool fdUnread = false;
    bool bitmapUnread = false;

    Inode root;
    BitmapFile fdc;
    BitmapFile fbb;
    BitmapFile pbc;
    BitmapFile sbc;

    bool readAbsRaw(uint64_t rel, uint32_t len, uint8_t* out) const {
        if (!reader || addOverflows(partOffset, rel)) return false;
        return readComplete(reader->readBytes(partOffset + rel, len, out), len);
    }

    bool readAbs(uint64_t rel, uint32_t len, uint8_t* out) {
        if (!readAbsRaw(rel, len, out)) {
            ioUnread = true;
            return false;
        }
        return true;
    }

    bool parseBitmapHeaderBytes(const uint8_t* buf, BitmapHeader& h) const {
        h.itemsPerBitmapEntry = Le32(buf);
        h.entriesPerArea = Le32(buf + 4);
        h.headerSize = Le32(buf + 8);
        h.dataSize = Le32(buf + 12);
        h.areaSize = Le32(buf + 16);
        h.totalItems = Le32(buf + 20);
        h.areaCount = Le32(buf + 24);

        if (h.itemsPerBitmapEntry == 0 || h.itemsPerBitmapEntry > kMaxItemsPerBitmapEntry) return false;
        if (h.entriesPerArea == 0 || h.entriesPerArea > 4096) return false;
        if (h.areaCount == 0 || h.areaCount > 4096) return false;
        if (!IsPow2(h.dataSize) || h.dataSize < 512 || h.dataSize > (16u << 20)) return false;
        if (h.totalItems == 0 || h.totalItems > kMaxBitmapTotalItems) return false;
        if (h.headerSize > (16u << 20) || h.areaSize > (1u << 30)) return false;
        const uint64_t entryBytes = static_cast<uint64_t>(h.entriesPerArea) * kBitmapEntrySize;
        if (h.areaSize < entryBytes) return false;
        if (mulOverflows(h.itemsPerBitmapEntry, h.entriesPerArea)) return false;
        return true;
    }

    bool bitmapItemPos(const BitmapFile& b, uint32_t entry, uint32_t item, uint64_t& pos) const {
        const BitmapHeader& h = b.header;
        if (!b.valid || item >= h.itemsPerBitmapEntry) return false;
        if (mulOverflows(entry, h.itemsPerBitmapEntry)) return false;
        const uint64_t linear = static_cast<uint64_t>(entry) * h.itemsPerBitmapEntry + item;
        if (linear >= h.totalItems) return false;
        const uint64_t itemsPerArea = static_cast<uint64_t>(h.entriesPerArea) * h.itemsPerBitmapEntry;
        if (itemsPerArea == 0) return false;
        const uint64_t area = linear / itemsPerArea;
        if (area >= h.areaCount) return false;
        const uint64_t inArea = linear % itemsPerArea;
        if (mulOverflows(area, h.areaSize) || mulOverflows(inArea, h.dataSize)) return false;
        pos = h.headerSize + area * h.areaSize +
              static_cast<uint64_t>(h.entriesPerArea) * kBitmapEntrySize + inArea * h.dataSize;
        return true;
    }

    bool bitmapEntryPos(const BitmapFile& b, uint32_t entryIndex, uint64_t& pos) const {
        const BitmapHeader& h = b.header;
        if (!b.valid) return false;
        if (mulOverflows(entryIndex, h.itemsPerBitmapEntry)) return false;
        const uint64_t linear = static_cast<uint64_t>(entryIndex) * h.itemsPerBitmapEntry;
        const uint64_t itemsPerArea = static_cast<uint64_t>(h.entriesPerArea) * h.itemsPerBitmapEntry;
        if (itemsPerArea == 0) return false;
        const uint64_t area = linear / itemsPerArea;
        if (area >= h.areaCount) return false;
        const uint64_t inArea = linear % itemsPerArea;
        const uint64_t entryInArea = inArea / h.itemsPerBitmapEntry;
        pos = h.headerSize + area * h.areaSize + entryInArea * kBitmapEntrySize;
        return true;
    }

    uint64_t lfbSize() const { return kVmfs6LfbSize; }

    bool blockIdAt(const Inode& inode, uint64_t pos, uint64_t& id, int depth,
                   PbCache& cache, const RunFilter* filter, bool applyFilter) {
        id = 0;
        if (depth > kMaxResolveDepth || inode.blkSize == 0) return false;
        const uint64_t blkIndex64 = pos / inode.blkSize;
        if (blkIndex64 > UINT32_MAX) return false;
        const uint32_t blkIndex = static_cast<uint32_t>(blkIndex64);
        const uint32_t ztype = zlaType(inode.zla);
        if (ztype == kBlkFb || ztype == kBlkSb || (dialect->isVmfs6 && ztype == kBlkLfb)) {
            if (blkIndex >= dialect->fdBlockCount) return false;
            id = inode.blocks[blkIndex];
            return true;
        }
        if (ztype == kBlkFd && inode.zla == dialect->inlineZla) {
            id = inode.id;
            return true;
        }
        if (ztype != kBlkPb) return false;
        const uint32_t ptrBytes = dialect->isVmfs6 ? 8u : 4u;
        if (!pbc.valid || pbc.header.dataSize < ptrBytes || (pbc.header.dataSize % ptrBytes) != 0) return false;
        const uint32_t ptrsPerPb = pbc.header.dataSize / ptrBytes;
        const uint32_t pbIndex = blkIndex / ptrsPerPb;
        const uint32_t subIndex = blkIndex % ptrsPerPb;
        if (pbIndex >= dialect->fdBlockCount) return false;
        const uint64_t pbId = inode.blocks[pbIndex];
        if (pbId == 0) return true; // sparse pointer-block slot
        if (blkType(pbId) != kBlkPb) return false;

        if (applyFilter && filter && filter->stats) {
            ++filter->stats->pointerTotal;
            if (filter->pbc) {
                const uint64_t linear = static_cast<uint64_t>(pbEntry(pbId)) * pbc.header.itemsPerBitmapEntry + pbItem(pbId);
                if (!filter->pbc->freeAt(linear)) {
                    ++filter->stats->pointerReused;
                    return true; // leave id zero: this pointer chain is no longer recoverable
                }
            } else {
                ++filter->stats->unchecked;
            }
        }

        if (!cache.loaded || cache.id != pbId) {
            uint64_t itemPos = 0;
            if (!bitmapItemPos(pbc, pbEntry(pbId), pbItem(pbId), itemPos)) return false;
            cache.data.assign(pbc.header.dataSize, 0);
            if (!readInodeDataAt(pbc.inode, itemPos, pbc.header.dataSize, cache.data.data(), depth + 1)) {
                cache.loaded = false;
                return false;
            }
            cache.id = pbId;
            cache.loaded = true;
        }
        id = dialect->isVmfs6
                 ? Le64(cache.data.data() + static_cast<size_t>(subIndex) * 8u)
                 : static_cast<uint64_t>(Le32(cache.data.data() + static_cast<size_t>(subIndex) * 4u));
        return true;
    }

    bool readInodeDataAt(const Inode& inode, uint64_t pos, uint32_t len, uint8_t* out, int depth) {
        if (depth > kMaxResolveDepth || len == 0) return len == 0;
        if (pos >= inode.size || static_cast<uint64_t>(len) > inode.size - pos) return false;
        if (inode.zla == dialect->inlineZla) {
            if (pos >= inode.inlineContent.size()) return false;
            const uint64_t avail = inode.inlineContent.size() - pos;
            if (len > avail) return false;
            std::memcpy(out, inode.inlineContent.data() + static_cast<size_t>(pos), len);
            return true;
        }

        PbCache cache;
        uint64_t done = 0;
        while (done < len) {
            const uint64_t cur = pos + done;
            if (inode.blkSize == 0) return false;
            const uint64_t inBlock = cur % inode.blkSize;
            const uint32_t chunk = static_cast<uint32_t>(std::min<uint64_t>(inode.blkSize - inBlock, len - done));
            uint64_t id = 0;
            if (!blockIdAt(inode, cur, id, depth, cache, nullptr, false)) return false;
            const uint32_t type = fbTbz(id) ? kBlkNone : blkType(id);
            if (type == kBlkNone) {
                std::memset(out + done, 0, chunk);
            } else if (type == kBlkFb || (dialect->isVmfs6 && type == kBlkLfb)) {
                const uint64_t unitBlk = (type == kBlkLfb) ? lfbSize() : blockSize;
                const uint64_t item = fbItem(id);
                if (mulOverflows(item, unitBlk) || addOverflows(dataOffset, item * unitBlk) ||
                    addOverflows(dataOffset + item * unitBlk, inBlock)) {
                    return false;
                }
                const uint64_t rel = dataOffset + item * unitBlk + inBlock;
                if (!readAbs(rel, chunk, out + done)) return false;
            } else if (type == kBlkSb) {
                if (!sbc.valid) return false;
                uint64_t itemPos = 0;
                if (!bitmapItemPos(sbc, sbEntry(id), sbItem(id), itemPos) ||
                    addOverflows(itemPos, inBlock)) {
                    return false;
                }
                if (!readInodeDataAt(sbc.inode, itemPos + inBlock, chunk, out + done, depth + 1)) return false;
            } else {
                return false;
            }
            done += chunk;
        }
        return true;
    }

    bool readBitmapHeader(BitmapFile& b) {
        std::array<uint8_t, 64> buf{};
        if (!readInodeDataAt(b.inode, 0, static_cast<uint32_t>(buf.size()), buf.data(), 0)) return false;
        return parseBitmapHeaderBytes(buf.data(), b.header);
    }

    bool readBitmapEntryAt(BitmapFile& b, uint32_t entryIndex, BitmapEntry& entry) {
        uint64_t pos = 0;
        if (!bitmapEntryPos(b, entryIndex, pos)) return false;
        std::array<uint8_t, kBitmapEntrySize> buf{};
        if (!readInodeDataAt(b.inode, pos, kBitmapEntrySize, buf.data(), 0)) {
            if (ioUnread) bitmapUnread = true;
            return false;
        }
        if (Le32(buf.data()) != b.entryMagic) return false;
        entry.id = Le32(buf.data() + 512);
        entry.total = Le32(buf.data() + 516);
        entry.free = Le32(buf.data() + 520);
        entry.firstFree = Le32(buf.data() + 524);
        std::memcpy(entry.bits.data(), buf.data() + kBitmapBitsOffset, kBitmapBitsBytes);
        return entry.total <= b.header.itemsPerBitmapEntry;
    }

    bool loadBitmapBits(BitmapFile& b, BitmapBits& bits) {
        bits = BitmapBits{};
        bits.totalItems = b.header.totalItems;
        bits.itemsPerEntry = b.header.itemsPerBitmapEntry;
        bits.freeBytes.assign(static_cast<size_t>((bits.totalItems + 7) / 8), 0);
        const uint64_t entriesByTotal = (bits.totalItems + b.header.itemsPerBitmapEntry - 1) /
                                        b.header.itemsPerBitmapEntry;
        const uint64_t entriesByGeometry = static_cast<uint64_t>(b.header.areaCount) * b.header.entriesPerArea;
        const uint64_t entryCount = std::min<uint64_t>(entriesByTotal, entriesByGeometry);
        if (entryCount == 0) return false;
        for (uint32_t entryIndex = 0; entryIndex < entryCount; ++entryIndex) {
            BitmapEntry e;
            if (!readBitmapEntryAt(b, entryIndex, e)) return false;
            if (e.id != entryIndex) return false; // block IDs encode this compact index
            const uint64_t base = static_cast<uint64_t>(entryIndex) * b.header.itemsPerBitmapEntry;
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(e.total, bits.totalItems - base));
            for (uint32_t item = 0; item < n; ++item) {
                if ((e.bits[item / 8] & static_cast<uint8_t>(1u << (item % 8))) != 0) {
                    const uint64_t linear = base + item;
                    bits.freeBytes[static_cast<size_t>(linear / 8)] |= static_cast<uint8_t>(1u << (linear % 8));
                }
            }
        }
        return true;
    }

    bool readFdPair(const BitmapFile& store, uint32_t entry, uint32_t item, uint32_t expectedId, Inode& out) {
        if (!store.valid || !dialect) return false;
        uint64_t pos = 0;
        if (!bitmapItemPos(store, entry, item, pos)) return false;
        std::vector<uint8_t> buf(dialect->fdSize);
        if (!readInodeDataAt(store.inode, pos, dialect->fdSize, buf.data(), 0)) {
            if (ioUnread) fdUnread = true;
            return false;
        }
        if (!decodeInode(buf.data(), buf.size(), *dialect, out)) return false;
        if (expectedId != 0 && out.id != expectedId) return false;
        out.fdcLogicalPos = pos;
        return true;
    }

    bool readFd(uint32_t id, Inode& out) {
        if (blkType(id) != kBlkFd) return false;
        return readFdPair(fdc, fdEntry(id), fdItem(id), id, out);
    }

    bool loadBitmapFile(uint32_t fdId, uint32_t entryMagic, BitmapFile& out) {
        out = BitmapFile{};
        out.entryMagic = entryMagic;
        if (!readFd(fdId, out.inode) || out.inode.type != kTypeMeta) return false;
        if (!readBitmapHeader(out)) return false;
        out.valid = true;
        return true;
    }

    bool readDirectoryEntries(const Inode& inode, std::vector<DirEnt>& out) {
        out.clear();
        if (inode.type != kTypeDir || inode.size == 0) return inode.type == kTypeDir;
        if (inode.size > kMaxDirectoryBytes) return false;
        constexpr uint32_t kEnt = 0x8C;
        constexpr uint32_t kChunk = kEnt * 256;
        std::vector<uint8_t> buf(kChunk);
        for (uint64_t pos = 0; pos < inode.size;) {
            const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(kChunk, inode.size - pos));
            if (!readInodeDataAt(inode, pos, want, buf.data(), 0)) {
                if (ioUnread) dirUnread = true;
                return false;
            }
            const uint32_t records = want / kEnt;
            bool zeroTerminator = false;
            for (uint32_t i = 0; i < records; ++i) {
                const uint8_t* p = buf.data() + static_cast<size_t>(i) * kEnt;
                const uint32_t type = Le32(p);
                const uint32_t blockId = Le32(p + 4);
                if (type == 0 && blockId == 0 && p[12] == 0) {
                    zeroTerminator = true;
                    break;
                }
                size_t nameLen = 0;
                while (nameLen < 128 && p[12 + nameLen] != 0) ++nameLen;
                if (!validName(p + 12, nameLen)) continue;
                if (type < kTypeDir || type > kTypeRdm) continue;
                DirEnt de;
                de.type = type;
                de.blockId = blockId;
                de.recordId = Le32(p + 8);
                de.name.assign(reinterpret_cast<const char*>(p + 12), nameLen);
                out.push_back(std::move(de));
            }
            pos += want;
            if (zeroTerminator) break;
        }
        return true;
    }

    uint32_t findDirent(const std::vector<DirEnt>& entries, const char* name) const {
        for (const DirEnt& e : entries) {
            if (e.name == name) return e.blockId;
        }
        return 0;
    }

    bool openMetadata() {
        if (metadataReady) return true;
        if (metadataFailed) return false;
        metadataFailed = true; // cleared only on the success path
        if (!dialect || blockSize == 0) return false;

        // Bootstrap FDC: first file block after the heartbeat area. This is the
        // same arithmetic fact vmfs_fs.c uses before the real .fdc.sf FD is known.
        uint64_t fdcBase = kHeartbeatEndLogical / blockSize;
        if (fdcBase == 0) fdcBase = 1;
        if (fdcBase > UINT32_MAX >> 6) return false;

        BitmapFile bootFdc;
        bootFdc.entryMagic = kBitmapMagicFdc;
        bootFdc.inode.type = kTypeMeta;
        bootFdc.inode.size = blockSize;
        bootFdc.inode.blkSize = blockSize;
        bootFdc.inode.blkCount = 1;
        bootFdc.inode.zla = kBlkFb;
        bootFdc.inode.blocks[0] = fbBuild(static_cast<uint32_t>(fdcBase));
        if (!readBitmapHeader(bootFdc)) return false;
        if (bootFdc.header.dataSize != dialect->fdSize) return false;
        bootFdc.valid = true;
        fdc = bootFdc;

        const uint32_t rootId = fdBuild(0, 0);
        if (!readFd(rootId, root) || root.type != kTypeDir) return false;
        std::vector<DirEnt> rootEntries;
        if (!readDirectoryEntries(root, rootEntries)) return false;

        const uint32_t fdcId = findDirent(rootEntries, ".fdc.sf");
        const uint32_t fbbId = findDirent(rootEntries, ".fbb.sf");
        const uint32_t pbcId = findDirent(rootEntries, ".pbc.sf");
        const uint32_t sbcId = findDirent(rootEntries, ".sbc.sf");
        if (!fdcId || !fbbId || !pbcId || !sbcId) return false;

        BitmapFile realFdc;
        if (!loadBitmapFile(fdcId, kBitmapMagicFdc, realFdc)) return false;
        if (realFdc.header.dataSize != dialect->fdSize) return false;
        fdc = realFdc;

        if (!loadBitmapFile(fbbId, kBitmapMagicFbb, fbb)) return false;
        if (!loadBitmapFile(pbcId, kBitmapMagicPbc, pbc)) return false;
        const uint32_t ptrBytes = dialect->isVmfs6 ? 8u : 4u;
        if ((pbc.header.dataSize % ptrBytes) != 0) return false;
        if (!loadBitmapFile(sbcId, kBitmapMagicSbc, sbc)) return false;
        if (sbc.header.dataSize != subblockSize) return false;

        metadataReady = true;
        metadataFailed = false;
        return true;
    }

    bool mapLogicalBytes(const Inode& inode, uint64_t pos, uint64_t len,
                         std::vector<std::pair<uint64_t, uint64_t>>& out, int depth,
                         const RunFilter* filter, bool applyFilter) {
        if (depth > kMaxResolveDepth || len == 0) return len == 0;
        if (addOverflows(pos, len)) return false;
        PbCache cache;
        uint64_t done = 0;
        while (done < len) {
            const uint64_t cur = pos + done;
            if (inode.blkSize == 0) return false;
            const uint64_t inBlock = cur % inode.blkSize;
            const uint64_t chunk = std::min<uint64_t>(inode.blkSize - inBlock, len - done);
            uint64_t id = 0;
            if (!blockIdAt(inode, cur, id, depth, cache, filter, applyFilter)) return false;
            const uint32_t type = fbTbz(id) ? kBlkNone : blkType(id);
            if (type == kBlkNone) {
                // Preserve sparse / TBZ (To-Be-Zeroed) blocks in thin VMDKs so later runs do not shift.
                appendRun(out, UINT64_MAX, chunk);
                done += chunk;
                continue;
            }
            if (type == kBlkFb || (dialect->isVmfs6 && type == kBlkLfb)) {
                const bool isLfb = (type == kBlkLfb);
                const uint64_t unitBlk = isLfb ? lfbSize() : blockSize;
                const uint64_t item = fbItem(id);
                bool skip = false;
                if (applyFilter && filter && filter->stats) {
                    ++filter->stats->dataTotal;
                    if (!isLfb && filter->fbb) {
                        if (filter->fbb->freeAt(item)) ++filter->stats->dataFree;
                        else {
                            ++filter->stats->dataReused;
                            skip = true;
                        }
                    } else {
                        ++filter->stats->unchecked;
                    }
                }
                if (!skip) {
                    if (mulOverflows(item, unitBlk) || addOverflows(dataOffset, item * unitBlk) ||
                        addOverflows(dataOffset + item * unitBlk, inBlock)) {
                        return false;
                    }
                    appendRun(out, dataOffset + item * unitBlk + inBlock, chunk);
                }
            } else if (type == kBlkSb) {
                if (!sbc.valid) return false;
                bool skip = false;
                if (applyFilter && filter && filter->stats) {
                    ++filter->stats->dataTotal;
                    if (filter->sbc) {
                        const uint64_t linear = static_cast<uint64_t>(sbEntry(id)) * sbc.header.itemsPerBitmapEntry + sbItem(id);
                        if (filter->sbc->freeAt(linear)) ++filter->stats->dataFree;
                        else {
                            ++filter->stats->dataReused;
                            skip = true;
                        }
                    } else {
                        ++filter->stats->unchecked;
                    }
                }
                if (!skip) {
                    uint64_t itemPos = 0;
                    if (!bitmapItemPos(sbc, sbEntry(id), sbItem(id), itemPos) || addOverflows(itemPos, inBlock)) {
                        return false;
                    }
                    std::vector<std::pair<uint64_t, uint64_t>> subRuns;
                    if (!mapLogicalBytes(sbc.inode, itemPos + inBlock, chunk, subRuns, depth + 1, nullptr, false)) {
                        return false;
                    }
                    for (const auto& r : subRuns) appendRun(out, r.first, r.second);
                }
            } else {
                return false;
            }
            done += chunk;
        }
        return true;
    }

    bool collectDataRuns(const Inode& inode, std::vector<std::pair<uint64_t, uint64_t>>& out,
                         const RunFilter* filter) {
        out.clear();
        if (inode.size == 0) return true;
        if (inode.type != kTypeFile && inode.type != kTypeDir && inode.type != kTypeMeta) return false;
        if (inode.zla == dialect->inlineZla) {
            const uint64_t contentCap = dialect->fdSize - dialect->fdContentOff;
            if (inode.size > contentCap || addOverflows(inode.fdcLogicalPos, dialect->fdContentOff)) return false;
            return mapLogicalBytes(fdc.inode, inode.fdcLogicalPos + dialect->fdContentOff,
                                   inode.size, out, 0, nullptr, false);
        }
        return mapLogicalBytes(inode, 0, inode.size, out, 0, filter, filter != nullptr);
    }

    void walkInode(const Inode& inode, const std::string& path, const FileCallback& cb,
                   std::set<uint32_t>& visited, int depth) {
        if (depth > kMaxWalkDepth || !visited.insert(inode.id).second) return;
        if (inode.type == kTypeDir) {
            cb(path.empty() ? "/" : path, inode.id, inode.size, true, {}, 90, inode.mtime);
            std::vector<DirEnt> entries;
            if (!readDirectoryEntries(inode, entries)) return;
            for (const DirEnt& de : entries) {
                if (de.name == "." || de.name == ".." || systemMetaName(de.name)) continue;
                if (de.type != kTypeDir && de.type != kTypeFile) continue;
                Inode child;
                if (!readFd(de.blockId, child)) continue;
                if (child.type != kTypeDir && child.type != kTypeFile) continue;
                const std::string parent = path.empty() ? "/" : path;
                walkInode(child, parent == "/" ? parent + de.name : parent + "/" + de.name,
                          cb, visited, depth + 1);
            }
            return;
        }
        if (inode.type != kTypeFile) return;
        std::vector<std::pair<uint64_t, uint64_t>> runs;
        int confidence = 90;
        if (!collectDataRuns(inode, runs, nullptr)) {
            runs.clear();
            confidence = 45;
        }
        cb(path, inode.id, inode.size, false, runs, confidence, inode.mtime);
    }

    void sweepDeletedFds(const FileCallback& cb, const std::set<uint32_t>& visited) {
        BitmapBits fdcBits;
        if (!loadBitmapBits(fdc, fdcBits)) return;
        BitmapBits fbbBits;
        BitmapBits pbcBits;
        BitmapBits sbcBits;
        const bool haveFbb = loadBitmapBits(fbb, fbbBits);
        const bool havePbc = loadBitmapBits(pbc, pbcBits);
        const bool haveSbc = loadBitmapBits(sbc, sbcBits);

        RunFilter filter;
        filter.fbb = haveFbb ? &fbbBits : nullptr;
        filter.pbc = havePbc ? &pbcBits : nullptr;
        filter.sbc = haveSbc ? &sbcBits : nullptr;

        for (uint64_t linear = 0; linear < fdcBits.totalItems; ++linear) {
            if (!fdcBits.freeAt(linear)) continue;
            const uint32_t entry = static_cast<uint32_t>(linear / fdcBits.itemsPerEntry);
            const uint32_t item = static_cast<uint32_t>(linear % fdcBits.itemsPerEntry);
            const uint32_t id = fdBuild(entry, item);
            if (visited.count(id) != 0) continue;
            Inode inode;
            if (!readFdPair(fdc, entry, item, id, inode)) continue;
            if (inode.type != kTypeFile) continue;

            RunStats stats;
            filter.stats = &stats;
            std::vector<std::pair<uint64_t, uint64_t>> runs;
            if (!collectDataRuns(inode, runs, &filter)) continue;
            filter.stats = nullptr;

            if (stats.pointerReused > 0 && stats.dataFree == 0) continue;
            if (stats.dataTotal > 0 && stats.dataReused == stats.dataTotal) continue;
            int confidence = 55;
            if (stats.unchecked > 0) confidence = 45;
            if (stats.dataReused > 0 || stats.pointerReused > 0) confidence = 32;
            cb(std::string(kVmfsDeletedPathPrefix) + "fd-" + hex8(id), id, inode.size,
               false, runs, confidence, inode.mtime);
        }
    }
};

VmfsParser::VmfsParser() : impl_(new Impl) {}
VmfsParser::~VmfsParser() = default;

bool VmfsParser::open(DiskReader& reader, uint64_t partitionOffsetBytes) {
    impl_.reset(new Impl);
    volume_ = {};
    fs_ = {};
    if (!reader.isOpen() && !reader.hasRaidBackend()) return false;

    if (addOverflows(partitionOffsetBytes, kVolInfoOffset) ||
        addOverflows(partitionOffsetBytes, kDataRegionOffset + kFsInfoLogicalOffset)) {
        return false;
    }

    uint8_t volBuf[1024] = {};
    if (!readComplete(reader.readBytes(partitionOffsetBytes + kVolInfoOffset, sizeof(volBuf), volBuf),
                      sizeof(volBuf))) {
        return false;
    }
    if (Le32(volBuf) != kVolInfoMagic) return false;
    const uint32_t volVersion = Le32(volBuf + 4);
    if (volVersion != 5 && volVersion != 6) return false;

    VmfsVolumeInfo vol;
    vol.version = volVersion;
    {
        size_t n = 0;
        while (n < 28 && volBuf[0x12 + n] != 0) ++n;
        if (n > 0) vol.name.assign(reinterpret_cast<const char*>(volBuf + 0x12), n);
    }
    // vmfs_lvminfo_raw at volinfo+0x200: size@0, first_segment@0x78,
    // last_segment@0x80, num_extents@0x90 (packed member order).
    vol.lvmSizeBytes = Le64(volBuf + 0x200);
    vol.firstSegment = Le32(volBuf + 0x200 + 0x78);
    vol.lastSegment = Le32(volBuf + 0x200 + 0x80);
    vol.numExtents = Le32(volBuf + 0x200 + 0x90);
    if (vol.numExtents == 0 || vol.firstSegment != 0) return false;

    auto parseFsInfo = [](const uint8_t* buf, VmfsFsInfo& out) {
        if (Le32(buf) != kFsInfoMagic) return false;
        out.volumeVersion = Le32(buf + 4);
        out.version = buf[8];
        {
            size_t n = 0;
            while (n < 128 && buf[0x1D + n] != 0) ++n;
            if (n > 0) out.label.assign(reinterpret_cast<const char*>(buf + 0x1D), n);
        }
        // Packed vmfs_fsinfo_raw: blocksize u64 @0xA1, fdc fields @0xD1/@0xD5,
        // subblock_size u32 @0xD9.
        out.blockSize = Le64(buf + 0xA1);
        out.fdcHeaderSize = Le32(buf + 0xD1);
        out.fdcBitmapCount = Le32(buf + 0xD5);
        out.subblockSize = Le32(buf + 0xD9);
        return true;
    };

    uint8_t probeBuf[512] = {};
    if (!readComplete(reader.readBytes(partitionOffsetBytes + kFsInfoProbeOffset,
                                       sizeof(probeBuf), probeBuf), sizeof(probeBuf))) {
        return false;
    }
    if (Le32(probeBuf) == kFsInfoVmfsLMagic) return false; // VMFS-L is explicitly skipped
    VmfsFsInfo detected;
    if (!parseFsInfo(probeBuf, detected)) return false;

    // The operational copy lives in the logical filesystem region. Prefer it
    // when present; the blkid-visible probe copy remains the fallback for
    // damaged or partial images.
    VmfsFsInfo operational;
    uint8_t opBuf[512] = {};
    VmfsFsInfo fs = detected;
    if (readComplete(reader.readBytes(partitionOffsetBytes + kDataRegionOffset + kFsInfoLogicalOffset,
                                      sizeof(opBuf), opBuf), sizeof(opBuf)) &&
        parseFsInfo(opBuf, operational)) {
        fs = operational;
    }

    const uint64_t maxBlk = (vol.version == 6) ? (512ull << 20) : (8ull << 20);
    if (!IsPow2(fs.blockSize) || fs.blockSize < (1ull << 20) || fs.blockSize > maxBlk) return false;
    if (!IsPow2(fs.subblockSize) || fs.subblockSize < 4096 || fs.subblockSize > fs.blockSize) return false;
    if (fs.fdcHeaderSize == 0 || fs.fdcBitmapCount == 0) return false;

    impl_->reader = &reader;
    impl_->partOffset = partitionOffsetBytes;
    impl_->dialect = (vol.version == 6) ? dialectForVmfs6() : dialectForVmfs5();
    impl_->blockSize = fs.blockSize;
    impl_->subblockSize = fs.subblockSize;
    volume_ = vol;
    fs_ = fs;
    return true;
}

bool VmfsParser::walkTree(const FileCallback& cb) {
    if (!impl_ || !impl_->reader || !cb) return false;
    if (!fs_.label.empty()) {
        cb(std::string(kVmfsVolNamePathPrefix) + fs_.label, 0, 0, false, {}, 5, 0);
    }
    if (!impl_->openMetadata()) {
        if (impl_->fdUnread || impl_->ioUnread) {
            cb(kVmfsFdUnreadPath, 0, 0, false, {}, 20, 0);
            return true;
        }
        return false;
    }

    std::set<uint32_t> visited;
    impl_->walkInode(impl_->root, std::string(), cb, visited, 0);
    impl_->sweepDeletedFds(cb, visited);
    if (impl_->dirUnread) cb(kVmfsDirUnreadPath, 0, 0, false, {}, 20, 0);
    if (impl_->fdUnread) cb(kVmfsFdUnreadPath, 0, 0, false, {}, 20, 0);
    if (impl_->bitmapUnread) cb(kVmfsBitmapUnreadPath, 0, 0, false, {}, 20, 0);
    return true;
}

bool VmfsParser::freeFileBlockRanges(uint64_t volumeSizeBytes,
                                     std::vector<std::pair<uint64_t, uint64_t>>& out) {
    out.clear();
    if (!impl_ || !impl_->reader || !impl_->openMetadata()) return false;
    BitmapBits bits;
    if (!impl_->loadBitmapBits(impl_->fbb, bits)) return false;
    if (volumeSizeBytes <= impl_->dataOffset || impl_->blockSize == 0) return true;
    const uint64_t volumeBlocks = (volumeSizeBytes - impl_->dataOffset) / impl_->blockSize;
    const uint64_t limit = std::min<uint64_t>(bits.totalItems, volumeBlocks);

    uint64_t start = UINT64_MAX;
    uint64_t count = 0;
    auto flush = [&]() {
        if (count == 0) return;
        if (!mulOverflows(start, impl_->blockSize) && !mulOverflows(count, impl_->blockSize)) {
            const uint64_t rel = impl_->dataOffset + start * impl_->blockSize;
            const uint64_t len = count * impl_->blockSize;
            if (rel < volumeSizeBytes) {
                out.emplace_back(rel, std::min<uint64_t>(len, volumeSizeBytes - rel));
            }
        }
        start = UINT64_MAX;
        count = 0;
    };

    for (uint64_t item = 0; item < limit; ++item) {
        if (bits.freeAt(item)) {
            if (count == 0) start = item;
            ++count;
        } else {
            flush();
        }
    }
    flush();
    return true;
}

namespace {

class VmfsMultiExtentVolume final : public VirtualVolume {
public:
    struct Extent {
        std::shared_ptr<DiskReader> reader;
        uint64_t dataStart = 0; // byte offset in member where LVM payload starts (0 for extent 0, kDataRegionOffset for >0)
        uint64_t length = 0;
        uint32_t firstSegment = 0;
    };

    explicit VmfsMultiExtentVolume(std::vector<Extent> extents) : extents_(std::move(extents)) {
        for (const auto& e : extents_) totalCapacity_ += e.length;
    }

    uint64_t capacity() const override { return totalCapacity_; }

    std::string resumeKey() const override {
        return "vmfs:ext=" + std::to_string(extents_.size()) + ":sz=" + std::to_string(totalCapacity_);
    }

    std::vector<uint8_t> read(size_t offset, size_t len) const override {
        if (offset >= totalCapacity_ || len == 0) return {};
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(len, totalCapacity_ - offset));
        std::vector<uint8_t> out(avail, 0);
        size_t done = 0;
        uint64_t pos = static_cast<uint64_t>(offset);
        for (const auto& ext : extents_) {
            if (done >= avail) break;
            if (pos >= ext.length) {
                pos -= ext.length;
                continue;
            }
            const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - done, ext.length - pos));
            const auto rr = ext.reader->readBytes(ext.dataStart + pos, static_cast<uint32_t>(take),
                                                  out.data() + done);
            if (!rr.success || rr.bytesRead == 0) {
                out.resize(done);
                break;
            }
            done += rr.bytesRead;
            pos = 0;
            if (rr.bytesRead < take) {
                out.resize(done);
                break;
            }
        }
        return out;
    }

private:
    std::vector<Extent> extents_;
    uint64_t totalCapacity_ = 0;
};

} // namespace

std::shared_ptr<VirtualVolume> VmfsParser::assembleMultiExtent(
    const std::vector<std::string>& paths, std::string& err) {
    if (paths.empty() || paths.size() > 32) {
        err = "VMFS multi-extent volume requires 1 to 32 extents";
        return nullptr;
    }
    std::vector<VmfsMultiExtentVolume::Extent> extents;
    extents.reserve(paths.size());
    for (const std::string& p : paths) {
        auto r = std::make_shared<DiskReader>();
        bool opened = false;
        const bool isPhys = (p.size() > 17 &&
            (p.compare(0, 17, "\\\\.\\PhysicalDrive") == 0 ||
             p.compare(0, 17, "\\\\?\\PhysicalDrive") == 0));
        if (isPhys) {
            int idx = -1;
            const char* b = p.data() + 17;
            const char* e = p.data() + p.size();
            const auto rc = std::from_chars(b, e, idx);
            if (rc.ec == std::errc{} && rc.ptr == e && idx >= 0 && idx < 256) opened = r->openDrive(idx);
        } else if (isEvidenceImagePath(p)) {
            opened = r->attachEvidenceImage(p, &err);
        }
        if (!opened) {
            err = "cannot open VMFS extent: " + p;
            return nullptr;
        }
        uint8_t volBuf[1024]{};
        if (!readComplete(r->readBytes(kVolInfoOffset, sizeof(volBuf), volBuf), sizeof(volBuf)) ||
            Le32(volBuf) != kVolInfoMagic) {
            err = "VMFS VOLINFO header missing on extent: " + p;
            return nullptr;
        }
        const uint32_t ver = Le32(volBuf + 4);
        if (ver != 5 && ver != 6) {
            err = "unsupported VMFS extent version";
            return nullptr;
        }
        VmfsMultiExtentVolume::Extent ext;
        ext.reader = std::move(r);
        ext.firstSegment = Le32(volBuf + 0x200 + 0x78);
        const uint64_t diskSz = ext.reader->getDiskSize();
        // Extent 0 retains its full header + data region from offset 0 so VmfsParser::open works directly;
        // subsequent extents append their payload starting after kDataRegionOffset.
        ext.dataStart = (ext.firstSegment == 0) ? 0 : (diskSz > kDataRegionOffset ? kDataRegionOffset : 0);
        ext.length = (diskSz > ext.dataStart) ? (diskSz - ext.dataStart) : 0;
        if (ext.length == 0) {
            err = "VMFS extent has zero payload bytes: " + p;
            return nullptr;
        }
        extents.push_back(std::move(ext));
    }
    std::sort(extents.begin(), extents.end(),
              [](const VmfsMultiExtentVolume::Extent& a, const VmfsMultiExtentVolume::Extent& b) {
                  return a.firstSegment < b.firstSegment;
              });
    if (extents.front().firstSegment != 0) {
        err = "VMFS multi-extent set is missing extent 0";
        return nullptr;
    }
    return std::make_shared<VmfsMultiExtentVolume>(std::move(extents));
}

} // namespace byteback
