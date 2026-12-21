#include "fs/f2fs_parser.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <list>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace byteback {
namespace f2fs {

namespace {

constexpr uint32_t kNullAddr = 0x00000000u;
constexpr uint32_t kComprAddr = 0xFFFFFFFEu;
constexpr uint32_t kNewAddr = 0xFFFFFFFFu;
constexpr uint32_t kNatEntriesPerBlock = 455u;
constexpr size_t kAddrsPerBlock = 1018u;
constexpr size_t kNidsPerBlock = 1018u;
constexpr size_t kNatCacheCapacity = 256u;

// Checkpoint flags (include/linux/f2fs_fs.h)
constexpr uint32_t kCpUmountFlag = 0x00000001u;
constexpr uint32_t kCpCompactSumFlag = 0x00000004u;
constexpr uint32_t kCpLargeNatBitmapFlag = 0x00000400u;

// Summary block journal geometry (include/linux/f2fs_fs.h):
// SUM_ENTRY_SIZE = 512 * 7 = 3584, SUM_JOURNAL_SIZE = 507, NAT_JOURNAL_ENTRIES = 38.
constexpr size_t kSumEntrySize = 3584u;
constexpr size_t kMaxNatJournalEntries = 38u;

uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rdLe64(const uint8_t* p) {
    return static_cast<uint64_t>(rdLe32(p)) | (static_cast<uint64_t>(rdLe32(p + 4)) << 32);
}

// Linux fs/f2fs: crc32_le(F2FS_SUPER_MAGIC, buf, len) — IEEE 802.3 reversed
// polynomial 0xEDB88320 with seed 0xF2F52010 and no final inversion.
uint32_t f2fsCrc32(const uint8_t* data, size_t len) {
    uint32_t crc = kF2fsSuperMagic;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ ((crc & 1u) ? 0xEDB88320u : 0u);
        }
    }
    return crc;
}

// Linux fs/f2fs/f2fs.h: f2fs_test_bit uses MSB-first bit order inside each byte.
bool f2fsTestBit(const std::vector<uint8_t>& bitmap, uint32_t nr) {
    const size_t byteIdx = static_cast<size_t>(nr >> 3);
    if (byteIdx >= bitmap.size()) return false;
    return (bitmap[byteIdx] & static_cast<uint8_t>(1u << (7u - (nr & 7u)))) != 0;
}

struct F2fsSbExtended {
    F2fsSuperblock sb;
    uint32_t blocksPerSeg = 512u;
    uint32_t segmentCountCkpt = 2u;
    uint32_t ssaBlkAddr = 0u;
    bool kernelLayout = false;
};

bool parseSuperblockBuf(const uint8_t* buf, size_t len, F2fsSbExtended& extOut) {
    if (!buf || len < 1024) return false;
    const uint32_t magic = rdLe32(buf + 0);
    if (magic != kF2fsSuperMagic) return false;
    const uint32_t logBlk = rdLe32(buf + 16);
    if (logBlk != 12u) return false; // F2FS fixed 4096-byte blocks
    const uint32_t logBlksPerSeg = rdLe32(buf + 20);
    const uint32_t blocksPerSeg = (logBlksPerSeg >= 1u && logBlksPerSeg <= 16u)
                                      ? (1u << logBlksPerSeg)
                                      : 512u;

    // Try real Linux kernel <linux/f2fs_fs.h> struct f2fs_super_block offsets first:
    //   segment_count@48, segment_count_ckpt@52, segment_count_nat@60,
    //   cp_blkaddr@76, nat_blkaddr@84, ssa_blkaddr@88, main_blkaddr@92, root_ino@96.
    const uint32_t kSegCount = rdLe32(buf + 48);
    const uint32_t kCkptSegs = rdLe32(buf + 52);
    const uint32_t kNatSegs = rdLe32(buf + 60);
    const uint32_t kCpBlk = rdLe32(buf + 76);
    const uint32_t kNatBlk = rdLe32(buf + 84);
    const uint32_t kSsaBlk = rdLe32(buf + 88);
    const uint32_t kMainBlk = rdLe32(buf + 92);
    const uint32_t kRootIno = rdLe32(buf + 96);

    bool useKernel = (kSegCount > 0 && kNatSegs > 0 && kNatSegs <= 65536u &&
                      kCpBlk > 0 && kNatBlk > 0 && kMainBlk > kNatBlk && kRootIno >= 3u);

    uint32_t segCount = 0;
    uint32_t natSegs = 0;
    uint32_t cpBlk = 0;
    uint32_t natBlk = 0;
    uint32_t mainBlk = 0;
    uint32_t rootIno = 0;
    uint32_t ckptSegs = 2u;
    uint32_t ssaBlk = 0u;

    if (useKernel) {
        segCount = kSegCount;
        ckptSegs = kCkptSegs ? kCkptSegs : 2u;
        natSegs = kNatSegs;
        cpBlk = kCpBlk;
        natBlk = kNatBlk;
        ssaBlk = kSsaBlk;
        mainBlk = kMainBlk;
        rootIno = kRootIno;
    } else {
        // Legacy compact fixture fallback (segment_count@36, nat_segs@48,
        // cp_blkaddr@72, nat_blkaddr@80, main_blkaddr@88, root_ino@92).
        segCount = rdLe32(buf + 36);
        natSegs = rdLe32(buf + 48);
        cpBlk = rdLe32(buf + 72);
        natBlk = rdLe32(buf + 80);
        mainBlk = rdLe32(buf + 88);
        rootIno = rdLe32(buf + 92);
        if (segCount == 0 || natSegs == 0 || natSegs > 65536u || natBlk == 0 || rootIno == 0)
            return false;
    }

    extOut = F2fsSbExtended{};
    extOut.blocksPerSeg = blocksPerSeg;
    extOut.segmentCountCkpt = ckptSegs;
    extOut.ssaBlkAddr = ssaBlk;
    extOut.kernelLayout = useKernel;

    F2fsSuperblock& out = extOut.sb;
    out.magic = magic;
    out.majorVer = rdLe16(buf + 4);
    out.minorVer = rdLe16(buf + 6);
    out.blockSize = 1u << logBlk;
    out.segmentCount = segCount;
    out.segmentCountNat = natSegs;
    out.cpBlkAddr = cpBlk;
    out.natBlkAddr = natBlk;
    out.mainBlkAddr = mainBlk;
    out.rootIno = rootIno;

    // Volume label: UTF-16LE[512] at offset 124
    for (size_t i = 0; i < 256 && 124 + i * 2 + 1 < len; ++i) {
        const uint16_t ch = rdLe16(buf + 124 + i * 2);
        if (ch == 0) break;
        if (ch < 0x80) out.volumeName.push_back(static_cast<char>(ch));
    }
    return true;
}

struct NatEntry {
    uint32_t ino = 0;
    uint32_t blkAddr = 0;
};

struct F2fsCheckpointInfo {
    bool valid = false;
    uint64_t version = 0;
    uint32_t ckptFlags = 0;
    std::vector<uint8_t> natBitmap;
    std::unordered_map<uint32_t, NatEntry> natJournal;
};

bool verifyCheckpointBlock(const uint8_t blk[kF2fsBlockSize], uint64_t& verOut) {
    const uint32_t csumOff = rdLe32(blk + 164);
    if (csumOff < 192u || csumOff > kF2fsBlockSize - 4u) return false;
    const uint32_t stored = rdLe32(blk + csumOff);
    if (f2fsCrc32(blk, csumOff) != stored) return false;
    verOut = rdLe64(blk + 0);
    return true;
}

void parseNatJournalAt(const uint8_t* journalPtr, size_t availBytes,
                       std::unordered_map<uint32_t, NatEntry>& journalOut) {
    if (availBytes < 2u) return;
    const uint16_t rawCount = rdLe16(journalPtr);
    const size_t maxBySpace = (availBytes - 2u) / 13u;
    const size_t count = std::min<size_t>(rawCount, std::min<size_t>(kMaxNatJournalEntries, maxBySpace));
    for (size_t i = 0; i < count; ++i) {
        const uint8_t* ent = journalPtr + 2u + i * 13u;
        const uint32_t nid = rdLe32(ent + 0);
        // ent[4] is nat version; ent[5..8] is ino; ent[9..12] is block_addr
        const uint32_t ino = rdLe32(ent + 5);
        const uint32_t ba = rdLe32(ent + 9);
        if (nid != 0) {
            journalOut[nid] = NatEntry{ino, ba};
        }
    }
}

bool tryLoadCheckpointPack(DiskReader& reader, uint64_t partOff, uint64_t maxPartBlocks,
                           const F2fsSbExtended& sbExt, uint64_t packStartBlk,
                           F2fsCheckpointInfo& out) {
    out = F2fsCheckpointInfo{};
    if (packStartBlk == 0 || packStartBlk >= maxPartBlocks) return false;

    uint8_t hdr1[kF2fsBlockSize]{};
    if (!readComplete(reader.readBytes(partOff + packStartBlk * kF2fsBlockSize, kF2fsBlockSize, hdr1),
                      kF2fsBlockSize)) {
        return false;
    }
    uint64_t ver1 = 0;
    if (!verifyCheckpointBlock(hdr1, ver1)) return false;

    const uint32_t ckptFlags = rdLe32(hdr1 + 132);
    const uint32_t cpPackTotal = rdLe32(hdr1 + 136);
    const uint32_t cpStartSum = rdLe32(hdr1 + 140);
    const uint32_t sitBitmapBytes = rdLe32(hdr1 + 156);
    const uint32_t natBitmapBytes = rdLe32(hdr1 + 160);
    const uint32_t csumOff = rdLe32(hdr1 + 164);

    if (cpPackTotal == 0 || cpPackTotal > sbExt.blocksPerSeg ||
        packStartBlk + cpPackTotal > maxPartBlocks) {
        return false;
    }

    // F2FS writes a second matching header copy at the tail of the CP pack.
    if (cpPackTotal >= 2u) {
        uint8_t hdr2[kF2fsBlockSize]{};
        const uint64_t tailBlk = packStartBlk + cpPackTotal - 1u;
        if (!readComplete(reader.readBytes(partOff + tailBlk * kF2fsBlockSize, kF2fsBlockSize, hdr2),
                          kF2fsBlockSize)) {
            return false;
        }
        uint64_t ver2 = 0;
        if (!verifyCheckpointBlock(hdr2, ver2) || ver2 != ver1) return false;
    }

    // Extract nat_bitmap per Linux fs/f2fs/f2fs.h:__bitmap_ptr:
    //   - CP_LARGE_NAT_BITMAP_FLAG: crc at +192, NAT bitmap starts at +196.
    //   - Standard: SIT bitmap at +192, NAT bitmap at +192 + sit_ver_bitmap_bytesize
    //     (or inside CP payload blocks [1 .. cpStartSum - 1] when overflowing block 0).
    if (natBitmapBytes > 0 && natBitmapBytes <= (4u << 20)) {
        if ((ckptFlags & kCpLargeNatBitmapFlag) != 0) {
            const size_t inlineCap = kF2fsBlockSize - 196u;
            const size_t take = std::min<size_t>(natBitmapBytes, inlineCap);
            out.natBitmap.assign(hdr1 + 196u, hdr1 + 196u + take);
        } else {
            const size_t inlineCap = (csumOff > 192u) ? (csumOff - 192u) : 0u;
            if (static_cast<uint64_t>(sitBitmapBytes) + natBitmapBytes <= inlineCap) {
                const uint8_t* natPtr = hdr1 + 192u + sitBitmapBytes;
                out.natBitmap.assign(natPtr, natPtr + natBitmapBytes);
            } else if (cpStartSum > 1u && cpStartSum < cpPackTotal) {
                const uint32_t payloadBlocks = std::min<uint32_t>(cpStartSum - 1u, 1024u);
                std::vector<uint8_t> payload(static_cast<size_t>(payloadBlocks) * kF2fsBlockSize, 0);
                bool payloadOk = true;
                for (uint32_t b = 0; b < payloadBlocks; ++b) {
                    const uint64_t pBlk = packStartBlk + 1u + b;
                    if (!readComplete(reader.readBytes(partOff + pBlk * kF2fsBlockSize,
                                                       kF2fsBlockSize,
                                                       payload.data() + static_cast<size_t>(b) * kF2fsBlockSize),
                                      kF2fsBlockSize)) {
                        payloadOk = false;
                        break;
                    }
                }
                if (payloadOk && static_cast<uint64_t>(sitBitmapBytes) + natBitmapBytes <= payload.size()) {
                    out.natBitmap.assign(payload.begin() + sitBitmapBytes,
                                         payload.begin() + sitBitmapBytes + natBitmapBytes);
                }
            }
        }
    }

    // Load curseg nat_journal overrides from compact summary or CURSEG_HOT_DATA summary.
    uint64_t sumBlkAddr = 0;
    const bool isCompactSum = (ckptFlags & kCpCompactSumFlag) != 0;
    if (cpStartSum > 0 && cpStartSum < cpPackTotal &&
        (isCompactSum || (ckptFlags & kCpUmountFlag) != 0)) {
        sumBlkAddr = packStartBlk + cpStartSum;
    } else if (!isCompactSum && sbExt.ssaBlkAddr > 0) {
        const uint32_t curHotDataSeg = rdLe32(hdr1 + 84);
        sumBlkAddr = static_cast<uint64_t>(sbExt.ssaBlkAddr) + curHotDataSeg;
    }
    if (sumBlkAddr > 0 && sumBlkAddr < maxPartBlocks) {
        uint8_t sumBlk[kF2fsBlockSize]{};
        if (readComplete(reader.readBytes(partOff + sumBlkAddr * kF2fsBlockSize, kF2fsBlockSize, sumBlk),
                         kF2fsBlockSize)) {
            if (isCompactSum) {
                parseNatJournalAt(sumBlk, 507u, out.natJournal);
            } else {
                parseNatJournalAt(sumBlk + kSumEntrySize, kF2fsBlockSize - kSumEntrySize - 5u, out.natJournal);
            }
        }
    }

    out.valid = true;
    out.version = ver1;
    out.ckptFlags = ckptFlags;
    return true;
}

F2fsCheckpointInfo loadBestCheckpoint(DiskReader& reader, uint64_t partOff, uint64_t maxPartBlocks,
                                      const F2fsSbExtended& sbExt) {
    F2fsCheckpointInfo cp1, cp2;
    const uint64_t cp1Blk = sbExt.sb.cpBlkAddr;
    const uint64_t cp2Blk = cp1Blk + static_cast<uint64_t>(sbExt.blocksPerSeg);
    const bool ok1 = tryLoadCheckpointPack(reader, partOff, maxPartBlocks, sbExt, cp1Blk, cp1);
    const bool ok2 = tryLoadCheckpointPack(reader, partOff, maxPartBlocks, sbExt, cp2Blk, cp2);
    if (ok1 && ok2) return (cp2.version > cp1.version) ? cp2 : cp1;
    if (ok1) return cp1;
    if (ok2) return cp2;
    return F2fsCheckpointInfo{};
}

// Demand-lookup NAT resolver with bounded 256-block LRU cache, ping-pong
// nat_bitmap half selection (fs/f2fs/node.c:current_nat_addr), and curseg
// nat_journal overrides. Abolishes the old 512-block NAT cap.
class NatCache {
public:
    NatCache(DiskReader& reader, uint64_t partOff, uint64_t maxPartBlocks,
             const F2fsSbExtended& sbExt, const F2fsCheckpointInfo& ckpt)
        : reader_(reader), partOff_(partOff), maxPartBlocks_(maxPartBlocks),
          sbExt_(sbExt), ckpt_(ckpt) {}

    uint64_t currentNatBlockAddr(uint32_t natBlkIdx) const {
        if (!ckpt_.valid) {
            return static_cast<uint64_t>(sbExt_.sb.natBlkAddr) + natBlkIdx;
        }
        const uint64_t bps = sbExt_.blocksPerSeg;
        const uint64_t segIdx = natBlkIdx / bps;
        const uint64_t inSeg = natBlkIdx % bps;
        uint64_t phys = static_cast<uint64_t>(sbExt_.sb.natBlkAddr) + segIdx * (2ull * bps) + inSeg;
        if (f2fsTestBit(ckpt_.natBitmap, natBlkIdx)) phys += bps;
        return phys;
    }

    const std::array<uint8_t, kF2fsBlockSize>* getPhysicalBlock(uint64_t physBlk) {
        if (physBlk == 0 || physBlk >= maxPartBlocks_) return nullptr;
        auto it = map_.find(physBlk);
        if (it != map_.end()) {
            lru_.splice(lru_.begin(), lru_, it->second.lruIt);
            return &it->second.data;
        }
        std::array<uint8_t, kF2fsBlockSize> blk{};
        const uint64_t off = partOff_ + physBlk * kF2fsBlockSize;
        if (!readComplete(reader_.readBytes(off, kF2fsBlockSize, blk.data()), kF2fsBlockSize)) {
            return nullptr;
        }
        if (map_.size() >= kNatCacheCapacity && !lru_.empty()) {
            const uint64_t victim = lru_.back();
            lru_.pop_back();
            map_.erase(victim);
        }
        lru_.push_front(physBlk);
        auto inserted = map_.emplace(physBlk, Slot{blk, lru_.begin()});
        return &inserted.first->second.data;
    }

    bool lookup(uint32_t nid, NatEntry& out) {
        if (nid == 0) return false;
        auto jit = ckpt_.natJournal.find(nid);
        if (jit != ckpt_.natJournal.end()) {
            out = jit->second;
            return out.ino != 0 && out.blkAddr != 0 && out.blkAddr < maxPartBlocks_;
        }
        const uint32_t natBlkIdx = nid / kNatEntriesPerBlock;
        const uint32_t entryIdx = nid % kNatEntriesPerBlock;
        const uint64_t physBlk = currentNatBlockAddr(natBlkIdx);
        const auto* blk = getPhysicalBlock(physBlk);
        if (!blk) return false;
        const uint8_t* p = blk->data() + static_cast<size_t>(entryIdx) * 9u;
        out.ino = rdLe32(p + 1);
        out.blkAddr = rdLe32(p + 5);
        return out.ino != 0 && out.blkAddr != 0 && out.blkAddr < maxPartBlocks_;
    }

    bool hasJournalOverride(uint32_t nid) const {
        return ckpt_.natJournal.count(nid) != 0;
    }

    const std::unordered_map<uint32_t, NatEntry>& journal() const {
        return ckpt_.natJournal;
    }

    bool hasCheckpoint() const { return ckpt_.valid; }
    size_t natBitmapBits() const { return ckpt_.natBitmap.size() * 8u; }

private:
    struct Slot {
        std::array<uint8_t, kF2fsBlockSize> data{};
        std::list<uint64_t>::iterator lruIt;
    };
    DiskReader& reader_;
    uint64_t partOff_ = 0;
    uint64_t maxPartBlocks_ = 0;
    const F2fsSbExtended& sbExt_;
    const F2fsCheckpointInfo& ckpt_;
    std::list<uint64_t> lru_;
    std::unordered_map<uint64_t, Slot> map_;
};

struct F2fsDentry {
    uint32_t ino = 0;
    uint8_t fileType = 0; // 1=REG, 2=DIR
    std::string name;
};

bool isSafeName(const std::string& s) {
    if (s.empty() || s == "." || s == "..") return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c == '/' || c == '\\') return false;
    }
    return true;
}

void parseDentrySlots(const uint8_t* bitmap, size_t bitmapBytes,
                      const uint8_t* entries, const uint8_t* names,
                      size_t maxSlots, std::vector<F2fsDentry>& out) {
    size_t slot = 0;
    while (slot < maxSlots) {
        const size_t bIdx = slot / 8;
        if (bIdx >= bitmapBytes) break;
        if ((bitmap[bIdx] & (1u << (slot % 8))) == 0) {
            ++slot;
            continue;
        }
        const uint8_t* ent = entries + slot * 11;
        const uint32_t ino = rdLe32(ent + 4);
        const uint16_t nameLen = rdLe16(ent + 8);
        const uint8_t ftype = ent[10];
        const size_t slotsUsed = std::max<size_t>(1, (nameLen + 7u) / 8u);
        if (ino != 0 && nameLen > 0 && nameLen <= 255 && slot + slotsUsed <= maxSlots) {
            std::string nm(reinterpret_cast<const char*>(names + slot * 8), nameLen);
            if (isSafeName(nm)) {
                out.push_back({ino, ftype, std::move(nm)});
            }
        }
        slot += slotsUsed;
    }
}

// Traverse direct i_addr[], direct nodes i_nid[0..1], single-indirect nodes
// i_nid[2..3], and double-indirect node i_nid[4], invoking onBlock(blkAddr)
// or onSparseRun(blockCount) in logical file block order.
template <typename OnBlock, typename OnSparse>
void walkInodeBlocks(DiskReader& reader, uint64_t partOff, uint64_t maxPartBlocks,
                     NatCache& natCache, const uint8_t inodeBlk[kF2fsBlockSize],
                     uint64_t maxBlocks, OnBlock&& onBlock, OnSparse&& onSparse) {
    if (maxBlocks == 0) return;
    const uint8_t inlineFlags = inodeBlk[2];
    const size_t extraBytes = ((inlineFlags & kExtraAttr) != 0) ? rdLe16(inodeBlk + 360) : 0u;
    const size_t addrBase = 360u + std::min<size_t>(extraBytes, 256u);
    const size_t directCount = (addrBase < 4052u) ? (4052u - addrBase) / 4u : 0u;
    uint64_t collected = 0;

    auto emitOne = [&](uint32_t ba) {
        if (collected >= maxBlocks) return;
        if (ba == kNullAddr || ba == kNewAddr || ba == kComprAddr || ba >= maxPartBlocks) {
            onSparse(1ull);
        } else {
            onBlock(ba);
        }
        ++collected;
    };

    auto skipSparse = [&](uint64_t count) {
        if (collected >= maxBlocks || count == 0) return;
        const uint64_t take = std::min<uint64_t>(count, maxBlocks - collected);
        onSparse(take);
        collected += take;
    };

    auto readNodeBlock = [&](uint32_t nid, uint8_t outBlk[kF2fsBlockSize]) -> bool {
        NatEntry ne{};
        if (!natCache.lookup(nid, ne)) return false;
        const uint64_t off = partOff + static_cast<uint64_t>(ne.blkAddr) * kF2fsBlockSize;
        return readComplete(reader.readBytes(off, kF2fsBlockSize, outBlk), kF2fsBlockSize);
    };

    auto walkDirectNode = [&](uint32_t nid) {
        if (collected >= maxBlocks) return;
        if (nid == 0) {
            skipSparse(kAddrsPerBlock);
            return;
        }
        uint8_t dnode[kF2fsBlockSize]{};
        if (!readNodeBlock(nid, dnode)) {
            skipSparse(kAddrsPerBlock);
            return;
        }
        for (size_t j = 0; j < kAddrsPerBlock && collected < maxBlocks; ++j) {
            emitOne(rdLe32(dnode + j * 4));
        }
    };

    auto walkSingleIndirect = [&](uint32_t nid) {
        if (collected >= maxBlocks) return;
        constexpr uint64_t kSingleSpan = static_cast<uint64_t>(kNidsPerBlock) * kAddrsPerBlock;
        if (nid == 0) {
            skipSparse(kSingleSpan);
            return;
        }
        uint8_t ind[kF2fsBlockSize]{};
        if (!readNodeBlock(nid, ind)) {
            skipSparse(kSingleSpan);
            return;
        }
        for (size_t j = 0; j < kNidsPerBlock && collected < maxBlocks; ++j) {
            walkDirectNode(rdLe32(ind + j * 4));
        }
    };

    auto walkDoubleIndirect = [&](uint32_t nid) {
        if (collected >= maxBlocks) return;
        constexpr uint64_t kDoubleSpan =
            static_cast<uint64_t>(kNidsPerBlock) * kNidsPerBlock * kAddrsPerBlock;
        if (nid == 0) {
            skipSparse(kDoubleSpan);
            return;
        }
        uint8_t dind[kF2fsBlockSize]{};
        if (!readNodeBlock(nid, dind)) {
            skipSparse(kDoubleSpan);
            return;
        }
        for (size_t j = 0; j < kNidsPerBlock && collected < maxBlocks; ++j) {
            walkSingleIndirect(rdLe32(dind + j * 4));
        }
    };

    // 1. Direct addresses inside f2fs_inode::i_addr[]
    for (size_t i = 0; i < directCount && collected < maxBlocks; ++i) {
        emitOne(rdLe32(inodeBlk + addrBase + i * 4));
    }
    // 2. Direct node blocks i_nid[0..1]
    for (int d = 0; d < 2 && collected < maxBlocks; ++d) {
        walkDirectNode(rdLe32(inodeBlk + 4052u + static_cast<size_t>(d) * 4u));
    }
    // 3. Single-indirect node blocks i_nid[2..3]
    for (int s = 2; s < 4 && collected < maxBlocks; ++s) {
        walkSingleIndirect(rdLe32(inodeBlk + 4052u + static_cast<size_t>(s) * 4u));
    }
    // 4. Double-indirect node block i_nid[4]
    if (collected < maxBlocks) {
        walkDoubleIndirect(rdLe32(inodeBlk + 4052u + 16u));
    }
}

void extractInodeRuns(DiskReader& reader, uint64_t partOff, uint64_t partSize, uint32_t sectorSize,
                      NatCache& natCache, const uint8_t inodeBlk[kF2fsBlockSize], uint64_t fileSize,
                      std::vector<FileRecord::DataRun>& runsOut,
                      std::vector<uint8_t>& residentOut) {
    const uint8_t inlineFlags = inodeBlk[2];
    const size_t extraBytes = ((inlineFlags & kExtraAttr) != 0) ? rdLe16(inodeBlk + 360) : 0u;
    const size_t addrBase = 360u + std::min<size_t>(extraBytes, 256u);

    if ((inlineFlags & kInlineData) != 0 && fileSize > 0 && addrBase + 4 < 4052) {
        const size_t avail = 4052u - (addrBase + 4);
        const size_t take = static_cast<size_t>(std::min<uint64_t>(fileSize, avail));
        residentOut.assign(inodeBlk + addrBase + 4, inodeBlk + addrBase + 4 + take);
        return;
    }

    if (fileSize == 0) return;
    const uint64_t maxBlocks = (fileSize + kF2fsBlockSize - 1) / kF2fsBlockSize;
    const uint64_t maxPartBlocks = partSize / kF2fsBlockSize;
    const uint64_t secsPerBlk = kF2fsBlockSize / sectorSize;

    auto pushPhys = [&](uint32_t blkAddr) {
        const uint64_t physOff = partOff + static_cast<uint64_t>(blkAddr) * kF2fsBlockSize;
        const uint64_t startSec = physOff / sectorSize;
        if (!runsOut.empty() && runsOut.back().startSector != UINT64_MAX &&
            runsOut.back().startSector + runsOut.back().sectorCount == startSec) {
            runsOut.back().sectorCount += secsPerBlk;
        } else {
            FileRecord::DataRun r;
            r.startSector = startSec;
            r.sectorCount = secsPerBlk;
            runsOut.push_back(r);
        }
    };

    auto pushSparse = [&](uint64_t blockCount) {
        const uint64_t secCount = blockCount * secsPerBlk;
        if (secCount == 0) return;
        if (!runsOut.empty() && runsOut.back().startSector == UINT64_MAX) {
            runsOut.back().sectorCount += secCount;
        } else {
            FileRecord::DataRun r;
            r.startSector = UINT64_MAX;
            r.sectorCount = secCount;
            runsOut.push_back(r);
        }
    };

    walkInodeBlocks(reader, partOff, maxPartBlocks, natCache, inodeBlk, maxBlocks,
                    pushPhys, pushSparse);
}

void setSectorBoundsFromRuns(FileRecord& fr) {
    uint64_t firstPhys = 0;
    uint64_t lastEnd = 0;
    bool havePhys = false;
    for (const auto& r : fr.runs) {
        if (r.startSector == UINT64_MAX) continue;
        if (!havePhys) {
            firstPhys = r.startSector;
            havePhys = true;
        }
        lastEnd = r.startSector + r.sectorCount;
    }
    fr.startSector = firstPhys;
    fr.endSector = lastEnd;
}

bool hasAnyPhysicalRun(const std::vector<FileRecord::DataRun>& runs) {
    for (const auto& r : runs) {
        if (r.startSector != UINT64_MAX) return true;
    }
    return false;
}

} // namespace

bool probeF2fsSuperblock(DiskReader& reader, uint64_t partitionOffsetBytes, F2fsSuperblock& out) {
    uint8_t buf[1024]{};
    F2fsSbExtended ext;
    if (reader.readBytes(partitionOffsetBytes + 1024, sizeof(buf), buf).success &&
        parseSuperblockBuf(buf, sizeof(buf), ext)) {
        out = ext.sb;
        return true;
    }
    if (reader.readBytes(partitionOffsetBytes + 5120, sizeof(buf), buf).success &&
        parseSuperblockBuf(buf, sizeof(buf), ext)) {
        out = ext.sb;
        return true;
    }
    return false;
}

bool scanF2fsAt(DiskReader& reader,
                std::function<void(const FileRecord&)> callback,
                std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes,
                uint64_t partitionSizeBytes) {
    if (!callback) return false;
    uint8_t sbBuf[1024]{};
    F2fsSbExtended sbExt;
    bool haveSb = false;
    if (reader.readBytes(partitionOffsetBytes + 1024, sizeof(sbBuf), sbBuf).success &&
        parseSuperblockBuf(sbBuf, sizeof(sbBuf), sbExt)) {
        haveSb = true;
    } else if (reader.readBytes(partitionOffsetBytes + 5120, sizeof(sbBuf), sbBuf).success &&
               parseSuperblockBuf(sbBuf, sizeof(sbBuf), sbExt)) {
        haveSb = true;
    }
    if (!haveSb) return false;
    const F2fsSuperblock& sb = sbExt.sb;

    if (partitionSizeBytes == 0) {
        partitionSizeBytes = reader.getDiskSize() > partitionOffsetBytes
                                 ? reader.getDiskSize() - partitionOffsetBytes
                                 : 0;
    }
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    const uint64_t maxPartBlocks = partitionSizeBytes / kF2fsBlockSize;

    // Emit volume sentinel
    {
        FileRecord vol;
        vol.id = -1;
        vol.name = sb.volumeName.empty() ? "F2FS_Volume" : sb.volumeName;
        vol.path = "/";
        vol.sizeBytes = partitionSizeBytes;
        vol.startSector = partitionOffsetBytes / sectorSize;
        vol.endSector = (partitionOffsetBytes + partitionSizeBytes + sectorSize - 1) / sectorSize;
        vol.status = 1;
        vol.confidence = 90;
        vol.category = "System";
        vol.source = "f2fs_volume";
        callback(vol);
    }

    // Parse checkpoint packs (cp_pack_1 / cp_pack_2) with CRC-32 validation to
    // load ping-pong nat_bitmap and curseg nat_journal overrides. Falls back
    // gracefully to flat NAT on minimal legacy images without a checkpoint.
    const F2fsCheckpointInfo ckpt = loadBestCheckpoint(reader, partitionOffsetBytes, maxPartBlocks, sbExt);
    NatCache natCache(reader, partitionOffsetBytes, maxPartBlocks, sbExt, ckpt);

    std::unordered_set<uint32_t> visitedInos;
    int64_t fileIdx = 0;

    auto readInodeBlock = [&](uint32_t ino, uint8_t outBlk[kF2fsBlockSize]) -> bool {
        NatEntry ne{};
        if (!natCache.lookup(ino, ne)) return false;
        const uint64_t off = partitionOffsetBytes + static_cast<uint64_t>(ne.blkAddr) * kF2fsBlockSize;
        return readComplete(reader.readBytes(off, kF2fsBlockSize, outBlk), kF2fsBlockSize);
    };

    // Walk live directory tree starting at sb.rootIno
    struct DirFrame {
        uint32_t ino;
        std::string path;
    };
    std::vector<DirFrame> stack;
    stack.push_back({sb.rootIno, "/"});
    visitedInos.insert(sb.rootIno);

    while (!stack.empty()) {
        if (isRunning && !isRunning->load()) break;
        const DirFrame cur = std::move(stack.back());
        stack.pop_back();

        uint8_t dirIno[kF2fsBlockSize]{};
        if (!readInodeBlock(cur.ino, dirIno)) continue;
        const uint8_t inlineFlags = dirIno[2];
        const size_t extraBytes = ((inlineFlags & kExtraAttr) != 0) ? rdLe16(dirIno + 360) : 0u;
        const size_t addrBase = 360u + std::min<size_t>(extraBytes, 256u);

        std::vector<F2fsDentry> dentries;
        if ((inlineFlags & kInlineDentry) != 0 && addrBase + 4 < 4052) {
            // Inline dentry block inside i_addr[1..]: bitmap(27) + resv(3) + entries(N*11) + names(N*8)
            const uint8_t* idb = dirIno + addrBase + 4;
            const size_t avail = 4052u - (addrBase + 4);
            const size_t maxInlineSlots = (avail > 30) ? std::min<size_t>(182u, (avail - 30) / 19u) : 0u;
            const size_t bmBytes = (maxInlineSlots + 7) / 8;
            if (maxInlineSlots > 0 && bmBytes + maxInlineSlots * 19u <= avail) {
                parseDentrySlots(idb, bmBytes, idb + bmBytes, idb + bmBytes + maxInlineSlots * 11u,
                                 maxInlineSlots, dentries);
            }
        } else {
            // Traverse all directory data blocks (direct + indirect), removing the old 64-block cap.
            const uint64_t dirSize = rdLe64(dirIno + 16);
            const uint64_t directCap = (addrBase < 4052u) ? (4052u - addrBase) / 4u : 0u;
            const uint64_t dirBlocks = (dirSize > 0)
                                           ? std::min<uint64_t>((dirSize + kF2fsBlockSize - 1) / kF2fsBlockSize, 65536ull)
                                           : directCap;
            uint8_t dblk[kF2fsBlockSize]{};
            walkInodeBlocks(
                reader, partitionOffsetBytes, maxPartBlocks, natCache, dirIno, dirBlocks,
                [&](uint32_t ba) {
                    const uint64_t off = partitionOffsetBytes + static_cast<uint64_t>(ba) * kF2fsBlockSize;
                    if (!readComplete(reader.readBytes(off, kF2fsBlockSize, dblk), kF2fsBlockSize)) return;
                    parseDentrySlots(dblk, 27, dblk + 30, dblk + 2384, 214, dentries);
                },
                [](uint64_t) {});
        }

        for (const auto& de : dentries) {
            if (!visitedInos.insert(de.ino).second) continue;
            uint8_t childBlk[kF2fsBlockSize]{};
            if (!readInodeBlock(de.ino, childBlk)) continue;
            const uint16_t mode = rdLe16(childBlk + 0);
            const bool isDir = ((mode & 0xF000u) == 0x4000u) || (de.fileType == 2);
            const bool isReg = ((mode & 0xF000u) == 0x8000u) || (de.fileType == 1);
            const std::string fullPath = (cur.path == "/") ? ("/" + de.name) : (cur.path + "/" + de.name);
            if (isDir) {
                if (stack.size() < 4096) stack.push_back({de.ino, fullPath});
            } else if (isReg) {
                const uint64_t sz = rdLe64(childBlk + 16);
                FileRecord fr;
                fr.id = ++fileIdx;
                fr.name = de.name;
                fr.path = fullPath;
                fr.sizeBytes = sz;
                fr.mftRef = static_cast<int64_t>(de.ino);
                fr.modifiedAt = static_cast<int64_t>(rdLe64(childBlk + 40));
                fr.createdAt = static_cast<int64_t>(rdLe64(childBlk + 48));
                fr.status = 1;
                fr.confidence = 90;
                fr.category = "File";
                fr.source = "f2fs";
                extractInodeRuns(reader, partitionOffsetBytes, partitionSizeBytes, sectorSize,
                                 natCache, childBlk, sz, fr.runs, fr.residentData);
                setSectorBoundsFromRuns(fr);
                callback(fr);
            }
        }
    }

    // Deleted / unreferenced regular inode sweep across nat_journal and all NAT blocks.
    auto tryEmitDeletedInode = [&](uint32_t nid, const NatEntry& ne) {
        if (nid < 4 || nid != ne.ino || visitedInos.count(nid)) return;
        if (ne.blkAddr == 0 || ne.blkAddr >= maxPartBlocks) return;
        uint8_t inoBlk[kF2fsBlockSize]{};
        const uint64_t off = partitionOffsetBytes + static_cast<uint64_t>(ne.blkAddr) * kF2fsBlockSize;
        if (!readComplete(reader.readBytes(off, kF2fsBlockSize, inoBlk), kF2fsBlockSize)) return;
        const uint16_t mode = rdLe16(inoBlk + 0);
        if ((mode & 0xF000u) != 0x8000u) return; // regular files only
        const uint64_t sz = rdLe64(inoBlk + 16);
        if (sz == 0 || sz > partitionSizeBytes) return;
        const uint32_t nameLen = std::min<uint32_t>(rdLe32(inoBlk + 92), 255u);
        std::string nm;
        if (nameLen > 0) nm.assign(reinterpret_cast<const char*>(inoBlk + 96), nameLen);
        if (!isSafeName(nm)) nm = "f2fs_deleted_" + std::to_string(nid) + ".bin";

        FileRecord fr;
        fr.id = ++fileIdx;
        fr.name = nm;
        fr.path = "/[Deleted]/" + nm;
        fr.sizeBytes = sz;
        fr.mftRef = static_cast<int64_t>(nid);
        fr.modifiedAt = static_cast<int64_t>(rdLe64(inoBlk + 40));
        fr.createdAt = static_cast<int64_t>(rdLe64(inoBlk + 48));
        fr.status = 0;
        fr.confidence = 60;
        fr.category = "File";
        fr.source = "f2fs_deleted";
        extractInodeRuns(reader, partitionOffsetBytes, partitionSizeBytes, sectorSize,
                         natCache, inoBlk, sz, fr.runs, fr.residentData);
        if (!hasAnyPhysicalRun(fr.runs) && fr.residentData.empty()) return;
        setSectorBoundsFromRuns(fr);
        visitedInos.insert(nid);
        callback(fr);
    };

    for (const auto& kv : natCache.journal()) {
        if (isRunning && !isRunning->load()) break;
        tryEmitDeletedInode(kv.first, kv.second);
    }

    const uint32_t logicalNatSegs = natCache.hasCheckpoint()
                                        ? std::max<uint32_t>(1u, sb.segmentCountNat / 2u)
                                        : sb.segmentCountNat;
    uint64_t totalLogicalNatBlocks = static_cast<uint64_t>(logicalNatSegs) * sbExt.blocksPerSeg;
    if (natCache.hasCheckpoint() && natCache.natBitmapBits() > 0) {
        totalLogicalNatBlocks = std::min<uint64_t>(totalLogicalNatBlocks, natCache.natBitmapBits());
    }
    if (sb.mainBlkAddr > sb.natBlkAddr) {
        const uint64_t natAreaBlks = sb.mainBlkAddr - sb.natBlkAddr;
        const uint64_t maxLogicalByArea = natCache.hasCheckpoint()
                                              ? std::max<uint64_t>(1ull, natAreaBlks / 2ull)
                                              : natAreaBlks;
        totalLogicalNatBlocks = std::min<uint64_t>(totalLogicalNatBlocks, maxLogicalByArea);
    }

    for (uint64_t nb = 0; nb < totalLogicalNatBlocks; ++nb) {
        if (isRunning && !isRunning->load()) break;
        const uint64_t physBlk = natCache.currentNatBlockAddr(static_cast<uint32_t>(nb));
        if (physBlk >= maxPartBlocks) {
            if (!natCache.hasCheckpoint()) break;
            continue;
        }
        const auto* blk = natCache.getPhysicalBlock(physBlk);
        if (!blk) continue;
        for (uint32_t e = 0; e < kNatEntriesPerBlock; ++e) {
            const uint32_t nid = static_cast<uint32_t>(nb * kNatEntriesPerBlock + e);
            if (nid < 4 || visitedInos.count(nid) || natCache.hasJournalOverride(nid)) continue;
            const uint8_t* p = blk->data() + static_cast<size_t>(e) * 9u;
            const uint32_t ino = rdLe32(p + 1);
            const uint32_t ba = rdLe32(p + 5);
            if (ino != nid || ba == 0 || ba >= maxPartBlocks) continue;
            tryEmitDeletedInode(nid, NatEntry{ino, ba});
        }
    }

    return true;
}

} // namespace f2fs
} // namespace byteback
