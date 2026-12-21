// Btrfs parser — deleted-file and live-tree recovery.
//
// On-disk layouts are from include/uapi/linux/btrfs_tree.h (kernel source),
// NOT assumptions:
//   - superblock at partition+64KiB, magic "_BHRfS_M" @+0x40, backups at
//     +64MiB and +256GiB (fallback when primary is unread).
//   - btrfs_header is 101 bytes; item data offset is relative to the END of
//     the header (data at node + 101 + item.offset).
//   - fs tree items: INODE_ITEM(1), INODE_REF(12) key.oid=child/off=parent,
//     DIR_ITEM(84) key.oid=parent dir, EXTENT_DATA(108) key.offset=file pos.
//   - EXTENT_DATA.disk_bytenr is a LOGICAL address: it is translated through
//     the chunk map (sys_chunk_array bootstrap + chunk tree CHUNK_ITEMs).
//   - Deleted entries: BTRFS_NUM_BACKUP_ROOTS=4 in the superblock point at
//     older-generation roots; walking them surfaces recently-deleted inodes
//     (CoW keeps old leaves alive until reclaimed). Every node read checks
//     node.bytenr == expected logical — a mismatch means the block was
//     relocated and must not be trusted.
//
// Scope honesty: single-device translation (num_stripes==1 chunks: SINGLE,
// DUP, RAID1 first stripe). Multi-device stripes mark chunkMapIncomplete
// and yield an honesty record rather than wrong physical addresses.

#include "byteback_fs.h"
#include "fs/virtual_raid.h"
#include "io/volume_mapper_win.h"
#include "zlib.h"
#include "zstd.h"
#include "lzokay.hpp"
#include <algorithm>
#include <cstring>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace byteback {
namespace {

constexpr uint64_t kBtrfsMagic = 0x4D5F53665248425Full; // "_BHRfS_M"
constexpr uint64_t kSbOffset = 64ull * 1024;
constexpr uint64_t kSbBackup1 = 64ull * 1024 * 1024;
constexpr uint64_t kSbBackup2 = 256ull * 1024 * 1024 * 1024;
constexpr uint32_t kHeaderSize = 101; // sizeof(struct btrfs_header)
constexpr uint32_t kItemSize = 25;    // sizeof(struct btrfs_item)
constexpr uint32_t kKeyPtrSize = 33;  // sizeof(struct btrfs_key_ptr)
constexpr uint8_t kKeyInodeItem = 1;
constexpr uint8_t kKeyInodeRef = 12;
constexpr uint8_t kKeyDirItem = 84;
constexpr uint8_t kKeyExtentData = 108;
constexpr uint8_t kKeyRootItem = 132;
constexpr uint8_t kKeyChunkItem = 228;
constexpr uint8_t kExtentInline = 0;
constexpr uint8_t kExtentReg = 1;
constexpr uint8_t kExtentPrealloc = 2;
constexpr uint64_t kFsTreeObjectId = 5;
constexpr uint64_t kRootDirObjectId = 6;
constexpr int kMaxLevel = 8;

uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}
uint16_t le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }

// ---------------------------------------------------------------
// Chunk map: logical -> physical translation
// ---------------------------------------------------------------
struct ChunkStripe { uint64_t devid = 0, offset = 0; };
struct ChunkEntry {
    uint64_t logical = 0, length = 0;
    uint64_t type = 0, stripeLen = 0;
    std::vector<ChunkStripe> stripes;
};

struct ChunkMap {
    std::vector<ChunkEntry> entries; // sorted by logical

    void add(ChunkEntry e) {
        entries.push_back(std::move(e));
    }
    void sort() {
        std::sort(entries.begin(), entries.end(),
                  [](const ChunkEntry& a, const ChunkEntry& b) { return a.logical < b.logical; });
    }
    // btrfs block-group profile bits (BTRFS_BLOCK_GROUP_* in btrfs_tree.h).
    static constexpr uint64_t kTypeRaid0 = 1ull << 3;
    static constexpr uint64_t kTypeRaid1 = 1ull << 4;
    static constexpr uint64_t kTypeDup = 1ull << 5;
    static constexpr uint64_t kTypeRaid5 = 1ull << 6;
    static constexpr uint64_t kTypeRaid6 = 1ull << 7;
    static constexpr uint64_t kTypeRaid10 = 1ull << 8;
    static constexpr uint64_t kTypeRaid1C3 = 1ull << 9;
    static constexpr uint64_t kTypeRaid1C4 = 1ull << 10;

    const ChunkEntry* findChunk(uint64_t logical) const {
        size_t lo = 0, hi = entries.size();
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (entries[mid].logical <= logical) lo = mid + 1; else hi = mid;
        }
        if (lo == 0) return nullptr;
        const ChunkEntry& e = entries[lo - 1];
        if (logical >= e.logical + e.length) return nullptr;
        return &e;
    }

    // Reverse translation: given a member (devid, device-relative phys), map
    // back to the Btrfs logical byte address so degraded recovery reads can
    // fail over to mirrors or reconstruct RAID5/6 parity via readLogicalSpan.
    bool reverseTranslate(uint64_t devid, uint64_t phys, uint64_t& logical,
                          uint64_t* bytesLeftInStripe = nullptr) const {
        for (const ChunkEntry& e : entries) {
            const size_t n = e.stripes.size();
            if (n == 0 || e.length == 0) continue;
            const bool isMirrored =
                (n == 1) || ((e.type & (kTypeRaid1 | kTypeDup | kTypeRaid1C3 | kTypeRaid1C4)) != 0);
            const bool isR5 = (e.type & kTypeRaid5) != 0;
            const bool isR6 = (e.type & kTypeRaid6) != 0;
            const bool isR10 = (e.type & kTypeRaid10) != 0;
            const uint64_t sl = e.stripeLen ? e.stripeLen : e.length;
            if (!isMirrored && sl == 0) continue;

            for (size_t sIdx = 0; sIdx < n; ++sIdx) {
                if (e.stripes[sIdx].devid != devid) continue;
                if (phys < e.stripes[sIdx].offset) continue;
                const uint64_t rel = phys - e.stripes[sIdx].offset;

                if (isMirrored) {
                    if (rel < e.length) {
                        logical = e.logical + rel;
                        if (bytesLeftInStripe) *bytesLeftInStripe = e.length - rel;
                        return true;
                    }
                    continue;
                }

                const uint64_t row = rel / sl;
                const uint64_t withinStripe = rel % sl;
                uint64_t stripeNr = 0;
                if (isR5 || isR6) {
                    const size_t nparity = isR6 ? 2u : 1u;
                    if (n <= nparity) continue;
                    const size_t ndata = n - nparity;
                    const size_t col = (sIdx + n - static_cast<size_t>(row % n)) % n;
                    if (col >= ndata) continue; // parity stripe, not data
                    if (row > UINT64_MAX / ndata) continue;
                    stripeNr = row * ndata + col;
                } else if (isR10) {
                    const size_t sub = 2u;
                    const size_t factor = n / sub;
                    if (factor == 0) continue;
                    if (row > UINT64_MAX / factor) continue;
                    stripeNr = row * factor + (sIdx / sub);
                } else {
                    if (row > UINT64_MAX / n) continue;
                    stripeNr = row * n + sIdx;
                }
                if (stripeNr > (UINT64_MAX - withinStripe) / sl) continue;
                const uint64_t within = stripeNr * sl + withinStripe;
                if (within < e.length) {
                    logical = e.logical + within;
                    if (bytesLeftInStripe) {
                        *bytesLeftInStripe = std::min<uint64_t>(sl - withinStripe, e.length - within);
                    }
                    return true;
                }
            }
        }
        return false;
    }

    // Device-aware translation: logical -> (devid, device-relative physical).
    // Stripe math per kernel btrfs_map_block (fs/btrfs/volumes.c):
    //   raid0 : stripe_index = stripe_nr % n; stripe_nr /= n
    //   raid10: stripe_index = (stripe_nr % (n/sub)) * sub (+mirror for copies)
    //   raid56: data = n - nparity; di = stripe_nr % data; row = stripe_nr / data;
    //           physical stripe = (row + di) % n   (parity rotation)
    //   raid1/dup/1c3/1c4: every stripe is a full copy — the first stripe serves.
    bool translateDevice(uint64_t logical, uint64_t& devid, uint64_t& phys,
                         uint64_t* bytesLeftInStripe = nullptr) const {
        size_t lo = 0, hi = entries.size();
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (entries[mid].logical <= logical) lo = mid + 1; else hi = mid;
        }
        if (lo == 0) return false;
        const ChunkEntry& e = entries[lo - 1];
        if (logical >= e.logical + e.length) return false;
        const uint64_t within = logical - e.logical;
        if (e.stripes.empty()) return false;
        const size_t n = e.stripes.size();

        if (n == 1 || (e.type & (kTypeRaid1 | kTypeDup | kTypeRaid1C3 | kTypeRaid1C4)) != 0) {
            devid = e.stripes[0].devid;
            phys = e.stripes[0].offset + within;
            if (bytesLeftInStripe) *bytesLeftInStripe = e.length - within;
            return true;
        }
        const uint64_t sl = e.stripeLen ? e.stripeLen : e.length;
        if (sl == 0 || sl > (UINT64_MAX / n)) return false;
        uint64_t stripeNr = within / sl;
        const uint64_t withinStripe = within % sl;
        size_t stripeIdx = 0;
        if ((e.type & (kTypeRaid5 | kTypeRaid6)) != 0) {
            const size_t nparity = (e.type & kTypeRaid6) ? 2 : 1;
            const size_t data = n - nparity;
            if (data == 0) return false;
            const uint64_t di = stripeNr % data;
            const uint64_t row = stripeNr / data;
            stripeIdx = static_cast<size_t>((row + di) % n);
            stripeNr = row;
        } else if ((e.type & kTypeRaid10) != 0) {
            const size_t sub = 2; // BTRFS raid10 is fixed 2-way mirror groups
            const size_t factor = n / sub;
            if (factor == 0) return false;
            stripeIdx = static_cast<size_t>(stripeNr % factor) * sub;
            stripeNr /= factor;
        } else {
            // raid0 and the legacy single-device fallback share the interleave
            stripeIdx = static_cast<size_t>(stripeNr % n);
            stripeNr /= n;
        }
        if (stripeIdx >= n || stripeNr > (UINT64_MAX - withinStripe) / sl) return false;
        devid = e.stripes[stripeIdx].devid;
        phys = e.stripes[stripeIdx].offset + stripeNr * sl + withinStripe;
        if (bytesLeftInStripe) *bytesLeftInStripe = sl - withinStripe;
        return true;
    }

    // Mirrored profiles only: physical position of copy mirrorIdx (0-based).
    // Returns false for non-mirrored chunks or out-of-range indexes.
    bool translateMirror(uint64_t logical, size_t mirrorIdx, uint64_t& devid, uint64_t& phys) const {
        size_t lo = 0, hi = entries.size();
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (entries[mid].logical <= logical) lo = mid + 1; else hi = mid;
        }
        if (lo == 0) return false;
        const ChunkEntry& e = entries[lo - 1];
        if (logical >= e.logical + e.length) return false;
        if ((e.type & (kTypeRaid1 | kTypeDup | kTypeRaid1C3 | kTypeRaid1C4)) == 0) return false;
        if (mirrorIdx >= e.stripes.size()) return false;
        const uint64_t within = logical - e.logical;
        devid = e.stripes[mirrorIdx].devid;
        phys = e.stripes[mirrorIdx].offset + within;
        return true;
    }

    // Legacy single-device view: physical offset only. Multi-device stripes
    // are refused honestly — routing them to one reader would silently read
    // the wrong bytes. The multi-device scan path uses translateDevice.
    bool translate(uint64_t logical, uint64_t& phys) const {
        size_t lo = 0, hi = entries.size();
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (entries[mid].logical <= logical) lo = mid + 1; else hi = mid;
        }
        if (lo == 0) return false;
        const ChunkEntry& e = entries[lo - 1];
        const uint64_t dev = e.stripes.empty() ? 0 : e.stripes[0].devid;
        for (const auto& s : e.stripes) if (s.devid != dev) return false;
        uint64_t devid = 0;
        if (!translateDevice(logical, devid, phys)) return false;
        return true;
    }
};

// Parse one {disk_key + btrfs_chunk} at p; returns consumed bytes or 0.
size_t parseChunkRecord(const uint8_t* p, size_t avail, uint64_t& keyOid, uint64_t& keyOff,
                        ChunkEntry& out) {
    if (avail < 17) return 0;
    keyOid = le64(p);
    const uint8_t ktype = p[8];
    keyOff = le64(p + 9);
    if (ktype != kKeyChunkItem) return 0;
    const uint8_t* c = p + 17;
    if (avail < 17 + 48) return 0;
    out.length = le64(c + 0);
    out.stripeLen = le64(c + 16);
    out.type = le64(c + 24);
    const uint16_t numStripes = le16(c + 44);
    if (numStripes == 0 || numStripes > 64) return 0;
    // btrfs_chunk: 48B fixed + num_stripes stripes (first stripe inline at +48).
    if (avail < 17 + 48 + static_cast<size_t>(numStripes) * 32) return 0;
    out.stripes.clear();
    for (uint16_t i = 0; i < numStripes; ++i) {
        const uint8_t* s = c + 48 + i * 32;
        out.stripes.push_back({le64(s), le64(s + 8)});
    }
    out.logical = keyOff; // chunk item key.offset = logical start
    return 17 + 48 + static_cast<size_t>(numStripes) * 32;
}

// ---------------------------------------------------------------
// Per-tree accumulation
// ---------------------------------------------------------------
struct InodeAcc {
    bool hasInode = false;
    uint64_t size = 0;
    uint32_t mode = 0;
    uint64_t parent = 0;
    std::string name;
    int64_t atime = 0, mtime = 0, ctime = 0, otime = 0;
    bool compressed = false;
    std::vector<uint8_t> inlineData;
    // logical file offset -> {phys byte off in partition, len}
    std::vector<std::pair<uint64_t, FileRecord::DataRun>> runs;
};

struct NodeKey {
    uint64_t bytenr = 0;
    uint64_t gen = 0;
    bool operator==(const NodeKey& o) const { return bytenr == o.bytenr && gen == o.gen; }
};
struct NodeKeyHash {
    size_t operator()(const NodeKey& k) const {
        return std::hash<uint64_t>{}(k.bytenr) ^
               (std::hash<uint64_t>{}(k.gen) * static_cast<size_t>(0x9e3779b97f4a7c15ull));
    }
};

constexpr uint32_t kMaxTreeNodes = 1000000u;

struct WalkCtx {
    DiskReader& reader;
    uint64_t partOff;
    uint32_t sectorSize;
    uint32_t nodesize;
    const ChunkMap& map;
    uint8_t fsid[16];
    uint64_t generationCut; // nodes with generation > this are ignored
    std::unordered_set<uint64_t> visited;
    uint32_t hops = 0;
    bool unread = false;
    std::atomic<bool>* isRunning;
    // Multi-device routing: when devices is non-empty, reads resolve through
    // translateDevice and the matching member reader instead of the legacy
    // single reader. flatBase[devid] is the flattened-virtual base used for
    // run emission so recovery can re-route through one synthetic volume.
    const std::unordered_map<uint64_t, DiskReader*>* devices = nullptr;
    const std::unordered_map<uint64_t, uint64_t>* devicePartOff = nullptr;
    const std::unordered_map<uint64_t, uint64_t>* flatBase = nullptr;
    // Cross-snapshot CoW node deduplication by (bytenr, generation).
    std::unordered_set<NodeKey, NodeKeyHash>* sharedVisited = nullptr;
};

// Shared multi-device logical read supporting RAID1/DUP/1C3/1C4 mirror
// failover, RAID10 mirror-pair failover, RAID5 XOR parity reconstruction,
// and RAID6 GF(2^8) P+Q single/dual erasure reconstruction. Used by both
// metadata tree walks (with header validation) and BtrfsFlatVolume recovery.
bool readLogicalSpan(const ChunkMap& map,
                     const std::unordered_map<uint64_t, DiskReader*>& devices,
                     const std::unordered_map<uint64_t, uint64_t>* devicePartOff,
                     uint64_t logical, size_t length, uint8_t* dst,
                     const std::function<bool(const uint8_t*, size_t)>& validate = {}) {
    if (length == 0) return true;
    auto readMember = [&](uint64_t devid, uint64_t phys, size_t len, uint8_t* out) -> bool {
        auto it = devices.find(devid);
        if (it == devices.end() || !it->second) return false;
        const uint64_t partOff = (devicePartOff && devicePartOff->count(devid))
                                     ? devicePartOff->at(devid)
                                     : 0;
        auto res = it->second->readBytes(partOff + phys, static_cast<uint32_t>(len), out);
        return readComplete(res, len);
    };

    size_t done = 0;
    while (done < length) {
        const uint64_t cur = logical + done;
        const ChunkEntry* e = map.findChunk(cur);
        if (!e || e->stripes.empty()) return false;
        const uint64_t within = cur - e->logical;
        const size_t n = e->stripes.size();
        const bool isMirrored =
            (n == 1) || ((e->type & (ChunkMap::kTypeRaid1 | ChunkMap::kTypeDup |
                                     ChunkMap::kTypeRaid1C3 | ChunkMap::kTypeRaid1C4)) != 0);
        const bool isR5 = (e->type & ChunkMap::kTypeRaid5) != 0;
        const bool isR6 = (e->type & ChunkMap::kTypeRaid6) != 0;
        const bool isR10 = (e->type & ChunkMap::kTypeRaid10) != 0;

        if (isMirrored) {
            const size_t take = static_cast<size_t>(std::min<uint64_t>(length - done, e->length - within));
            bool ok = false;
            for (size_t m = 0; m < n; ++m) {
                if (!readMember(e->stripes[m].devid, e->stripes[m].offset + within, take, dst + done))
                    continue;
                if (validate && done == 0 && take == length && !validate(dst, length))
                    continue;
                ok = true;
                break;
            }
            if (!ok) return false;
            done += take;
            continue;
        }

        const uint64_t sl = e->stripeLen ? e->stripeLen : e->length;
        if (sl == 0) return false;
        const uint64_t stripeNr = within / sl;
        const uint64_t withinStripe = within % sl;
        const size_t take = static_cast<size_t>(std::min<uint64_t>(
            length - done, std::min<uint64_t>(sl - withinStripe, e->length - within)));

        if (isR10 && n >= 2) {
            const size_t sub = 2u;
            const size_t factor = n / sub;
            if (factor == 0) return false;
            const size_t pairBase = static_cast<size_t>(stripeNr % factor) * sub;
            const uint64_t row = stripeNr / factor;
            bool ok = false;
            for (size_t m = 0; m < sub && pairBase + m < n; ++m) {
                const size_t slot = pairBase + m;
                if (!readMember(e->stripes[slot].devid,
                                e->stripes[slot].offset + row * sl + withinStripe,
                                take, dst + done)) {
                    continue;
                }
                if (validate && done == 0 && take == length && !validate(dst, length))
                    continue;
                ok = true;
                break;
            }
            if (!ok) return false;
            done += take;
            continue;
        }

        if ((isR5 || isR6) && n >= (isR6 ? 4u : 3u)) {
            const size_t nparity = isR6 ? 2u : 1u;
            const size_t ndata = n - nparity;
            const uint64_t row = stripeNr / ndata;
            const size_t targetDi = static_cast<size_t>(stripeNr % ndata);
            const size_t targetSlot = static_cast<size_t>((row + targetDi) % n);

            // Fast path: target data stripe reads cleanly and passes validation.
            if (readMember(e->stripes[targetSlot].devid,
                           e->stripes[targetSlot].offset + row * sl + withinStripe,
                           take, dst + done) &&
                (!validate || done != 0 || take != length || validate(dst, length))) {
                done += take;
                continue;
            }

            // Degraded reconstruction from surviving stripes in this row.
            std::vector<std::vector<uint8_t>> cols(n);
            std::vector<bool> colOk(n, false);
            std::vector<size_t> missingData;
            for (size_t j = 0; j < n; ++j) {
                if (j == targetDi) {
                    missingData.push_back(j);
                    continue;
                }
                const size_t physSlot = static_cast<size_t>((row + j) % n);
                cols[j].assign(take, 0);
                if (readMember(e->stripes[physSlot].devid,
                               e->stripes[physSlot].offset + row * sl + withinStripe,
                               take, cols[j].data())) {
                    colOk[j] = true;
                } else if (j < ndata) {
                    missingData.push_back(j);
                }
            }

            bool rebuilt = false;
            if (missingData.size() == 1 && colOk[ndata]) {
                const size_t x = missingData[0];
                cols[x].assign(take, 0);
                for (size_t b = 0; b < take; ++b) {
                    uint8_t acc = cols[ndata][b];
                    for (size_t j = 0; j < ndata; ++j) if (j != x) acc ^= cols[j][b];
                    cols[x][b] = acc;
                }
                colOk[x] = true;
                rebuilt = true;
            } else if (isR6 && missingData.size() == 1 && !colOk[ndata] && colOk[ndata + 1]) {
                const size_t x = missingData[0];
                cols[x].assign(take, 0);
                const uint8_t gx = raid6_math::gfPow(static_cast<int>(x));
                for (size_t b = 0; b < take; ++b) {
                    uint8_t qAcc = cols[ndata + 1][b];
                    for (size_t j = 0; j < ndata; ++j) {
                        if (j != x)
                            qAcc ^= raid6_math::gfMul(cols[j][b], raid6_math::gfPow(static_cast<int>(j)));
                    }
                    cols[x][b] = raid6_math::gfDiv(qAcc, gx);
                }
                colOk[x] = true;
                rebuilt = true;
            } else if (isR6 && missingData.size() == 2 && colOk[ndata] && colOk[ndata + 1]) {
                const size_t x = missingData[0], y = missingData[1];
                const uint8_t gx = raid6_math::gfPow(static_cast<int>(x));
                const uint8_t gy = raid6_math::gfPow(static_cast<int>(y));
                const uint8_t denom = static_cast<uint8_t>(gx ^ gy);
                if (denom != 0) {
                    cols[x].assign(take, 0);
                    cols[y].assign(take, 0);
                    for (size_t b = 0; b < take; ++b) {
                        uint8_t pAcc = cols[ndata][b];
                        uint8_t qAcc = cols[ndata + 1][b];
                        for (size_t j = 0; j < ndata; ++j) {
                            if (j == x || j == y) continue;
                            pAcc ^= cols[j][b];
                            qAcc ^= raid6_math::gfMul(cols[j][b], raid6_math::gfPow(static_cast<int>(j)));
                        }
                        const uint8_t ox = raid6_math::gfDiv(
                            static_cast<uint8_t>(raid6_math::gfMul(gy, pAcc) ^ qAcc), denom);
                        cols[x][b] = ox;
                        cols[y][b] = static_cast<uint8_t>(pAcc ^ ox);
                    }
                    colOk[x] = colOk[y] = true;
                    rebuilt = true;
                }
            }
            if (!rebuilt || !colOk[targetDi]) return false;
            std::memcpy(dst + done, cols[targetDi].data(), take);
            if (validate && done == 0 && take == length && !validate(dst, length)) return false;
            done += take;
            continue;
        }

        // RAID0 / fallback single stripe
        const size_t slot = static_cast<size_t>(stripeNr % n);
        const uint64_t row = stripeNr / n;
        if (!readMember(e->stripes[slot].devid,
                        e->stripes[slot].offset + row * sl + withinStripe,
                        take, dst + done)) {
            return false;
        }
        if (validate && done == 0 && take == length && !validate(dst, length)) return false;
        done += take;
    }

    if (validate && !validate(dst, length)) return false;
    return true;
}

bool readLogical(WalkCtx& ctx, uint64_t logical, std::vector<uint8_t>& node) {
    auto validateNode = [&](const uint8_t* p, size_t len) -> bool {
        if (len < kHeaderSize) return false;
        if (le64(p + 0x30) != logical) return false;
        if (std::memcmp(p + 0x20, ctx.fsid, 16) != 0) return false;
        return true;
    };
    if (ctx.devices && !ctx.devices->empty()) {
        node.assign(ctx.nodesize, 0);
        if (readLogicalSpan(ctx.map, *ctx.devices, ctx.devicePartOff,
                            logical, ctx.nodesize, node.data(), validateNode)) {
            return true;
        }
        ctx.unread = true;
        return false;
    }
    uint64_t phys = 0;
    if (!ctx.map.translate(logical, phys)) return false;
    node.assign(ctx.nodesize, 0);
    auto res = ctx.reader.readSectors(ctx.partOff + phys, ctx.nodesize, node.data());
    if (!res.success || res.bytesRead < ctx.nodesize) { ctx.unread = true; return false; }
    if (!validateNode(node.data(), node.size())) return false;
    return true;
}

// Leaf callback: (key objectid, key type, key offset, item data, item size).
template <typename F>
void collectTreeItems(WalkCtx& ctx, uint64_t logicalRoot, F&& onItem) {
    struct Frame { uint64_t logical; };
    std::vector<Frame> stack{{logicalRoot}};
    while (!stack.empty()) {
        if (ctx.isRunning && !(*ctx.isRunning)) return;
        if (++ctx.hops > kMaxTreeNodes) {
            ctx.unread = true;
            return;
        }
        const uint64_t logical = stack.back().logical;
        stack.pop_back();
        if (!ctx.visited.insert(logical).second) continue;
        std::vector<uint8_t> node;
        if (!readLogical(ctx, logical, node)) continue;
        const uint64_t gen = le64(node.data() + 0x50);
        if (ctx.generationCut && gen > ctx.generationCut) continue;
        if (ctx.sharedVisited && !ctx.sharedVisited->insert(NodeKey{logical, gen}).second) continue;
        const uint32_t nritems = le32(node.data() + 0x60);
        const uint8_t level = node[0x64];
        if (level > kMaxLevel) continue;
        if (level == 0) {
            if (kHeaderSize + static_cast<size_t>(nritems) * kItemSize > ctx.nodesize) continue;
            for (uint32_t i = 0; i < nritems; ++i) {
                const uint8_t* it = node.data() + kHeaderSize + i * kItemSize;
                const uint64_t oid = le64(it);
                const uint8_t type = it[8];
                const uint64_t koff = le64(it + 9);
                const uint32_t doff = le32(it + 17);
                const uint32_t dsz = le32(it + 21);
                if (kHeaderSize + static_cast<size_t>(doff) + dsz > ctx.nodesize) continue;
                onItem(oid, type, koff, node.data() + kHeaderSize + doff, dsz);
            }
        } else {
            if (kHeaderSize + static_cast<size_t>(nritems) * kKeyPtrSize > ctx.nodesize) continue;
            for (uint32_t i = 0; i < nritems; ++i) {
                const uint8_t* kp = node.data() + kHeaderSize + i * kKeyPtrSize;
                const uint64_t child = le64(kp + 17);
                if (child != 0) stack.push_back({child});
            }
        }
    }
}

// Compute deterministic virtual flat bases for any chunk devid missing from
// the caller's member list (or passed as nullptr / zero-sized) so degraded
// multi-device scans and BtrfsFlatVolume address missing stripes identically
// without colliding at base 0.
void appendMissingDeviceBases(const ChunkMap& map,
                              const std::unordered_map<uint64_t, DiskReader*>& devices,
                              std::unordered_map<uint64_t, uint64_t>& bases,
                              uint64_t& flatEnd) {
    auto isPresent = [&](uint64_t devid) -> bool {
        auto dit = devices.find(devid);
        return dit != devices.end() && dit->second != nullptr &&
               dit->second->getDiskSize() > 0 &&
               (dit->second->isOpen() || dit->second->hasRaidBackend() ||
                dit->second->hasMemoryVolume());
    };
    // Remove zero-size/null placeholder entries so they don't alias a real member's base.
    for (auto it = bases.begin(); it != bases.end();) {
        if (!isPresent(it->first)) it = bases.erase(it);
        else ++it;
    }

    std::unordered_map<uint64_t, uint64_t> missingSpan;
    for (const ChunkEntry& e : map.entries) {
        for (const ChunkStripe& s : e.stripes) {
            if (isPresent(s.devid) && bases.count(s.devid)) continue;
            const uint64_t end = (s.offset <= UINT64_MAX - e.length) ? (s.offset + e.length) : UINT64_MAX;
            auto& cur = missingSpan[s.devid];
            if (end > cur) cur = end;
        }
    }
    std::vector<uint64_t> missingIds;
    missingIds.reserve(missingSpan.size());
    for (const auto& kv : missingSpan) {
        if (!bases.count(kv.first)) missingIds.push_back(kv.first);
    }
    std::sort(missingIds.begin(), missingIds.end());
    for (uint64_t did : missingIds) {
        bases[did] = flatEnd;
        const uint64_t span = (missingSpan[did] + 511ull) & ~uint64_t(511);
        if (flatEnd <= UINT64_MAX - span) flatEnd += span;
    }
}

// Shared superblock probe across one or more member devices, plus chunk-tree load.
bool loadBtrfsSuperAndChunkMap(DiskReader* primaryReader, uint64_t primaryPartOff,
                               uint64_t partitionSizeBytes,
                               const std::unordered_map<uint64_t, DiskReader*>* devices,
                               const std::unordered_map<uint64_t, uint64_t>* devicePartOff,
                               std::vector<uint8_t>& sbOut, ChunkMap& mapOut,
                               uint32_t& nodesizeOut, uint8_t fsidOut[16],
                               std::atomic<bool>* isRunning = nullptr) {
    sbOut.assign(4096, 0);
    bool haveSb = false;

    auto tryReadSb = [&](DiskReader* r, uint64_t pOff, uint64_t pSize) -> bool {
        if (!r || (!r->isOpen() && !r->hasRaidBackend())) return false;
        for (uint64_t off : {kSbOffset, kSbBackup1, kSbBackup2}) {
            if (off > UINT64_MAX - 4096 || pOff > UINT64_MAX - (off + 4096)) continue;
            if (pSize && off + 4096 > pSize) continue;
            auto res = r->readSectors(pOff + off, 4096, sbOut.data());
            if (!res.success || res.bytesRead < 4096 || res.paddedZeros) continue;
            if (le64(sbOut.data() + 0x40) == kBtrfsMagic) return true;
        }
        return false;
    };

    if (tryReadSb(primaryReader, primaryPartOff, partitionSizeBytes)) {
        haveSb = true;
    } else if (devices) {
        for (const auto& kv : *devices) {
            if (!kv.second || kv.second == primaryReader) continue;
            const uint64_t pOff = (devicePartOff && devicePartOff->count(kv.first))
                                      ? devicePartOff->at(kv.first)
                                      : 0;
            if (tryReadSb(kv.second, pOff, 0)) {
                haveSb = true;
                break;
            }
        }
    }
    if (!haveSb) return false;

    const uint32_t nodesize = le32(sbOut.data() + 0x94);
    const uint64_t chunkRoot = le64(sbOut.data() + 0x58);
    const uint32_t sysArraySize = le32(sbOut.data() + 0xA0);
    if (nodesize < 4096 || nodesize > (1u << 20) || (nodesize & (nodesize - 1)) != 0) return false;
    nodesizeOut = nodesize;
    std::memcpy(fsidOut, sbOut.data() + 0x20, 16);

    mapOut.entries.clear();
    {
        const uint8_t* p = sbOut.data() + 0x32B;
        size_t remain = std::min<size_t>(sysArraySize, 2048), off = 0;
        while (remain > 0) {
            ChunkEntry e; uint64_t oid, koff;
            size_t used = parseChunkRecord(p + off, remain, oid, koff, e);
            if (used == 0) break;
            mapOut.add(std::move(e));
            off += used; remain -= used;
        }
        mapOut.sort();
    }

    if (chunkRoot != 0) {
        DiskReader* dummyReader = primaryReader;
        if (!dummyReader && devices) {
            for (const auto& kv : *devices) {
                if (kv.second) { dummyReader = kv.second; break; }
            }
        }
        if (dummyReader) {
            const uint32_t ss = dummyReader->getSectorSize() ? dummyReader->getSectorSize() : 512u;
            WalkCtx chunkCtx{*dummyReader, primaryPartOff, ss, nodesize, mapOut,
                             {}, 0, {}, 0, false, isRunning, devices, devicePartOff, nullptr, nullptr};
            std::memcpy(chunkCtx.fsid, fsidOut, 16);
            collectTreeItems(chunkCtx, chunkRoot, [&](uint64_t /*oid*/, uint8_t type, uint64_t koff,
                                                      const uint8_t* d, uint32_t dsz) {
                if (type != kKeyChunkItem || dsz < 48) return;
                ChunkEntry e;
                e.length = le64(d + 0);
                e.stripeLen = le64(d + 16);
                e.type = le64(d + 24);
                const uint16_t ns = le16(d + 44);
                if (ns == 0 || ns > 64 || dsz < 48 + static_cast<uint32_t>(ns) * 32) return;
                for (uint16_t i = 0; i < ns; ++i) {
                    const uint8_t* s = d + 48 + i * 32;
                    e.stripes.push_back({le64(s), le64(s + 8)});
                }
                e.logical = koff;
                mapOut.add(std::move(e));
            });
            mapOut.sort();
        }
    }
    return true;
}

void collectFsTree(WalkCtx& ctx, uint64_t fsRoot,
                   std::unordered_map<uint64_t, InodeAcc>& inodes) {
    collectTreeItems(ctx, fsRoot, [&](uint64_t oid, uint8_t type, uint64_t koff,
                                      const uint8_t* d, uint32_t dsz) {
        switch (type) {
        case kKeyInodeItem: {
            // Real struct btrfs_inode_item (160 B, linux/btrfs_tree.h):
            // size@16, nlink@40(u32), mode@52(u32),
            // atime@112, ctime@124, mtime@136, otime@148 (timespec sec@+0 i64).
            if (dsz < 160) break;
            InodeAcc& a = inodes[oid];
            a.hasInode = true;
            a.size = le64(d + 16);
            a.mode = le32(d + 52);
            a.atime = static_cast<int64_t>(le64(d + 112));
            a.ctime = static_cast<int64_t>(le64(d + 124));
            a.mtime = static_cast<int64_t>(le64(d + 136));
            a.otime = static_cast<int64_t>(le64(d + 148));
            break;
        }
        case kKeyInodeRef: {
            // key.oid = child ino, key.off = parent ino; val: index@0,
            // name_len u16@8, name@10.
            if (dsz < 10) break;
            const uint16_t nl = le16(d + 8);
            if (nl == 0 || 10ull + nl > dsz) break;
            InodeAcc& a = inodes[oid];
            a.parent = koff;
            a.name.assign(reinterpret_cast<const char*>(d + 10), nl);
            break;
        }
        case kKeyDirItem: {
            // key.oid = parent dir; val location{oid@0,type@8,off@9},
            // transid@17, name_len u16@27, type u8@29, name@30.
            if (dsz < 30) break;
            const uint16_t nl = le16(d + 27);
            if (nl == 0 || 30ull + nl > dsz) break;
            const uint64_t child = le64(d);
            const uint8_t dtype = d[8];
            if (dtype != kKeyInodeItem && dtype != kKeyRootItem) break; // files/dirs only
            InodeAcc& a = inodes[child];
            if (a.name.empty()) { // INODE_REF is authoritative; this is fallback
                a.parent = oid;
                a.name.assign(reinterpret_cast<const char*>(d + 30), nl);
            }
            break;
        }
        case kKeyExtentData: {
            // btrfs_file_extent_item: ram_bytes@8, compression@16, type@20.
            if (dsz < 21) break;
            const uint8_t etype = d[20];
            const uint8_t compr = d[16];
            if (etype == kExtentInline) {
                InodeAcc& a = inodes[oid];
                if (compr != 0) {
                    a.compressed = true;
                    if (koff == 0 && dsz > 21 &&
                        compr >= btrfs::kCompressZlib && compr <= btrfs::kCompressZstd) {
                        const uint64_t ramBytes = le64(d + 8);
                        const size_t avail = dsz - 21;
                        if (ramBytes > 0 && ramBytes <= 65536ull) {
                            std::vector<uint8_t> inflated;
                            if (btrfs::btrfsInflateExtent(compr, d + 21, avail, inflated,
                                                          static_cast<size_t>(ramBytes))) {
                                a.inlineData = std::move(inflated);
                            }
                        }
                    }
                } else if (koff == 0 && dsz > 21) {
                    const uint64_t ramBytes = le64(d + 8);
                    const size_t avail = dsz - 21;
                    const size_t take = static_cast<size_t>(std::min<uint64_t>(
                        ramBytes ? ramBytes : static_cast<uint64_t>(avail),
                        std::min<uint64_t>(static_cast<uint64_t>(avail), 65536ull)));
                    a.inlineData.assign(d + 21, d + 21 + take);
                }
                break;
            }
            // Regular / prealloc: disk_bytenr@21, disk_num_bytes@29, offset@37, num_bytes@45.
            if (dsz < 53) break;
            if (etype != kExtentReg && etype != kExtentPrealloc) break;
            const uint64_t diskBytenr = le64(d + 21);
            const uint64_t diskNumBytes = le64(d + 29);
            const uint64_t dataOff = le64(d + 37);
            const uint64_t numBytes = le64(d + 45);
            if (numBytes == 0) break;
            InodeAcc& a = inodes[oid];
            if (diskBytenr == 0 || etype == kExtentPrealloc) {
                FileRecord::DataRun zrun;
                zrun.startSector = UINT64_MAX;
                zrun.sectorCount = (numBytes + ctx.sectorSize - 1) / ctx.sectorSize;
                a.runs.push_back({koff, zrun});
                break;
            }
            if (diskBytenr > UINT64_MAX - dataOff) break;
            if (compr != 0) a.compressed = true;
            // Extents are contiguous in the chunk's LOGICAL space but interleave
            // across stripes physically — split at stripe boundaries so every
            // run names one contiguous device span. Compressed extents decode
            // atomically, so they are only emitted when the compressed span
            // fits inside a single stripe (compressed output is a fraction of
            // the 128 KiB compression batch, so real volumes virtually never
            // cross); a crossing compressed extent is honestly dropped.
            const uint64_t logicalLen = (compr != 0 && diskNumBytes > 0) ? diskNumBytes : numBytes;
            const uint64_t logicalStart = diskBytenr + (compr != 0 ? 0 : dataOff);
            uint64_t cur = logicalStart;
            uint64_t remaining = logicalLen;
            bool crossesStripe = false;
            std::vector<FileRecord::DataRun> pieces;
            while (remaining > 0) {
                uint64_t devid = 0, phys = 0, leftInStripe = 0;
                if (!ctx.map.translateDevice(cur, devid, phys, &leftInStripe)) { pieces.clear(); break; }
                if (leftInStripe == 0) { pieces.clear(); break; }
                const uint64_t take = std::min<uint64_t>(remaining, leftInStripe);
                if (take < remaining && pieces.empty() && compr != 0) crossesStripe = true;
                uint64_t base = ctx.partOff;
                if (ctx.flatBase && ctx.flatBase->count(devid)) {
                    base = ctx.flatBase->at(devid);
                    if (ctx.devicePartOff && ctx.devicePartOff->count(devid))
                        base += ctx.devicePartOff->at(devid);
                }
                FileRecord::DataRun run;
                run.startSector = (base + phys) / ctx.sectorSize;
                run.sectorCount = (take + ctx.sectorSize - 1) / ctx.sectorSize;
                pieces.push_back(run);
                cur += take;
                remaining -= take;
            }
            if (pieces.empty() || (compr != 0 && crossesStripe)) break;
            if (compr >= btrfs::kCompressZlib && compr <= btrfs::kCompressZstd) {
                pieces[0].btrfsCompression = compr;
                pieces[0].byteCount = numBytes; // logical bytes; span stays compressed
                pieces[0].byteOffset = dataOff; // CoW compressed sub-extent offset
            }
            uint64_t pieceKoff = koff;
            for (const auto& piece : pieces) {
                a.runs.push_back({pieceKoff, piece});
                const uint64_t pBytes = piece.byteCount > 0 ? piece.byteCount : piece.sectorCount * static_cast<uint64_t>(ctx.sectorSize);
                pieceKoff += pBytes;
            }
            break;
        }
        default: break;
        }
    });
}

std::string inodePath(uint64_t ino, const std::unordered_map<uint64_t, InodeAcc>& inodes,
                      std::unordered_map<uint64_t, std::string>& memo,
                      const std::unordered_map<uint64_t, std::pair<uint64_t, std::string>>* sharedDirs = nullptr) {
    if (auto it = memo.find(ino); it != memo.end()) return it->second;
    const InodeAcc* a = nullptr;
    if (auto it = inodes.find(ino); it != inodes.end()) a = &it->second;
    if (!a || a->name.empty()) return memo[ino] = "/";
    if (a->parent == 0 || a->parent == ino || a->parent == kRootDirObjectId)
        return memo[ino] = "/" + a->name;
    std::unordered_set<uint64_t> chain;
    uint64_t p = a->parent;
    std::string suffix;
    while (p != 0 && p != kRootDirObjectId && chain.insert(p).second) {
        auto it = inodes.find(p);
        if (it != inodes.end() && !it->second.name.empty()) {
            const InodeAcc& d = it->second;
            suffix = "/" + d.name + suffix;
            p = d.parent;
            continue;
        }
        if (sharedDirs) {
            auto sit = sharedDirs->find(p);
            if (sit != sharedDirs->end() && !sit->second.second.empty()) {
                suffix = "/" + sit->second.second + suffix;
                p = sit->second.first;
                continue;
            }
        }
        break;
    }
    return memo[ino] = suffix + "/" + a->name;
}

} // namespace

namespace btrfs {

bool btrfsInflateExtent(uint8_t codec, const uint8_t* in, size_t inSize,
                        std::vector<uint8_t>& out, size_t outLogical) {
    if (!in || inSize == 0 || outLogical == 0) return false;
    out.assign(outLogical, 0);
    if (codec == kCompressZlib) {
        uLongf dstlen = static_cast<uLongf>(outLogical);
        if (::uncompress(out.data(), &dstlen, in, static_cast<uLong>(inSize)) != Z_OK)
            return false;
        out.resize(static_cast<size_t>(dstlen));
        return dstlen == outLogical;
    }
    if (codec == kCompressZstd) {
        const size_t got = ZSTD_decompress(out.data(), outLogical, in, inSize);
        if (ZSTD_isError(got)) return false;
        out.resize(got);
        return got == outLogical;
    }
    if (codec == kCompressLzo) {
        // Linux fs/btrfs/lzo.c: u32le totalLen (includes this 4B header), then per-page u32le len + LZO1X.
        if (inSize < 4) return false;
        auto le32 = [](const uint8_t* p) -> uint32_t {
            return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                   (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        };
        const uint32_t totalLen = le32(in);
        if (totalLen < 4 || totalLen > inSize) return false;
        size_t ip = 4;
        const size_t payloadEnd = static_cast<size_t>(totalLen);
        size_t op = 0;
        while (ip + 4 <= payloadEnd && op < outLogical) {
            const uint32_t pageLen = le32(in + ip);
            ip += 4;
            if (pageLen == 0 || ip + pageLen > payloadEnd) return false;
            const size_t pageOut = std::min<size_t>(4096, outLogical - op);
            size_t produced = 0;
            const lzokay::EResult r = lzokay::decompress(in + ip, pageLen, out.data() + op,
                                                         pageOut, produced);
            if (r < lzokay::EResult::Success) return false;
            ip += pageLen;
            op += produced;
            // Real btrfs aligns next segment length past a 4K boundary when <4B remain in the page.
            const size_t remInPage = 4096 - (ip % 4096);
            if (remInPage < 4 && ip + remInPage <= payloadEnd) ip += remInPage;
        }
        out.resize(op);
        return op == outLogical;
    }
    return false;
}

} // namespace btrfs

BtrfsParser::BtrfsParser() = default;
BtrfsParser::~BtrfsParser() = default;

bool BtrfsParser::scan(DiskReader& reader, FileRecordCallback callback,
                       std::atomic<bool>* isRunning) {
    return scanAt(reader, std::move(callback), isRunning, 0);
}

namespace {

bool scanImpl(DiskReader& reader, FileSystemParser::FileRecordCallback& callback,
              std::atomic<bool>* isRunning, uint64_t partitionOffsetBytes,
              uint64_t partitionSizeBytes,
              const std::unordered_map<uint64_t, DiskReader*>* devices,
              const std::unordered_map<uint64_t, uint64_t>* devicePartOff,
              const std::unordered_map<uint64_t, uint64_t>* flatBase) {
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;

    std::vector<uint8_t> sb;
    ChunkMap map;
    uint32_t nodesize = 0;
    uint8_t fsid[16]{};
    if (!loadBtrfsSuperAndChunkMap(&reader, partitionOffsetBytes, partitionSizeBytes,
                                   devices, devicePartOff, sb, map, nodesize, fsid, isRunning)) {
        return false;
    }

    const uint64_t totalBytes = le64(sb.data() + 0x70);
    const uint64_t generation = le64(sb.data() + 0x48);
    const uint64_t rootTree = le64(sb.data() + 0x50);

    // If any chunk stripe references a missing device in multi-device degraded
    // mode, assign the exact same deterministic virtual flat bases that
    // BtrfsFlatVolume assigns so recovery reads route through readLogicalSpan.
    std::unordered_map<uint64_t, uint64_t> extendedFlatBase;
    const std::unordered_map<uint64_t, uint64_t>* activeFlatBase = flatBase;
    if (devices && flatBase) {
        extendedFlatBase = *flatBase;
        uint64_t flatEnd = 0;
        for (const auto& kv : *devices) {
            const uint64_t sz = kv.second ? kv.second->getDiskSize() : 0;
            const uint64_t b = extendedFlatBase.count(kv.first) ? extendedFlatBase[kv.first] : 0;
            const uint64_t end = b + ((sz + 511ull) & ~uint64_t(511));
            if (end > flatEnd) flatEnd = end;
        }
        appendMissingDeviceBases(map, *devices, extendedFlatBase, flatEnd);
        activeFlatBase = &extendedFlatBase;
    }

    WalkCtx ctx{reader, partitionOffsetBytes, sectorSize, nodesize, map,
                {}, 0, {}, 0, false, isRunning, devices, devicePartOff, activeFlatBase, nullptr};
    std::memcpy(ctx.fsid, fsid, 16);

    // --- volume record -------------------------------------------------------
    {
        FileRecord vol;
        vol.id = -1;
        vol.name = "Btrfs_Volume";
        vol.path = "/";
        vol.sizeBytes = totalBytes;
        vol.startSector = partitionOffsetBytes / sectorSize;
        vol.endSector = (partitionOffsetBytes + totalBytes + sectorSize - 1) / sectorSize;
        vol.status = 1;
        vol.confidence = 95;
        vol.category = "System";
        vol.source = "btrfs_volume";
        callback(vol);
    }

    // --- root tree -> subvolume fs roots ------------------------------------
    std::vector<std::pair<uint64_t, uint64_t>> fsRoots; // {tree oid, logical bytenr}
    // child subvolume oid -> mount name, from BTRFS_ROOT_REF_KEY items:
    // key.offset = child oid; data = dirid u64 + sequence u64 + name_len u16 + name.
    std::unordered_map<uint64_t, std::string> subvolNames;
    collectTreeItems(ctx, rootTree, [&](uint64_t oid, uint8_t type, uint64_t koff,
                                        const uint8_t* d, uint32_t dsz) {
        if (type == 156 && dsz >= 18) {
            const uint16_t nl = le16(d + 16);
            if (nl > 0 && 18ull + nl <= dsz)
                subvolNames[koff].assign(reinterpret_cast<const char*>(d + 18), nl);
            return;
        }
        if (type != kKeyRootItem || dsz < 239) return;
        // Real struct btrfs_root_item (linux/btrfs_tree.h):
        // inode (160B) + generation (8B) + root_dirid (8B) -> bytenr @ +176, level @ +238.
        const uint64_t bytenr = le64(d + 176);
        if (bytenr != 0) fsRoots.push_back({oid, bytenr});
    });
    ctx.visited.clear();
    ctx.hops = 0;

    // Walk default FS tree (oid 5) first so shared CoW nodes across snapshots
    // attribute unchanged files to the primary subvolume rather than duplicates.
    std::stable_sort(fsRoots.begin(), fsRoots.end(),
                     [](const auto& a, const auto& b) {
                         if (a.first == kFsTreeObjectId && b.first != kFsTreeObjectId) return true;
                         if (b.first == kFsTreeObjectId && a.first != kFsTreeObjectId) return false;
                         return a.first < b.first;
                     });

    // --- live trees (deduplicated across snapshots by (bytenr, generation)) --
    std::unordered_set<NodeKey, NodeKeyHash> globalVisitedNodes;
    ctx.sharedVisited = &globalVisitedNodes;

    struct TreeAccum {
        uint64_t treeOid;
        std::unordered_map<uint64_t, InodeAcc> inodes;
    };
    std::vector<TreeAccum> liveTrees;
    std::unordered_map<uint64_t, std::pair<uint64_t, std::string>> sharedDirInfo;
    for (const auto& fr : fsRoots) {
        TreeAccum ta{fr.first, {}};
        ctx.visited.clear();
        ctx.hops = 0;
        ctx.generationCut = 0;
        collectFsTree(ctx, fr.second, ta.inodes);
        for (const auto& kv : ta.inodes) {
            if (!kv.second.name.empty() &&
                ((kv.second.mode & 0xF000u) == 0x4000u || !kv.second.hasInode)) {
                sharedDirInfo.emplace(kv.first, std::make_pair(kv.second.parent, kv.second.name));
            }
        }
        liveTrees.push_back(std::move(ta));
    }

    int fileIndex = 0;
    std::unordered_set<uint64_t> liveInos;
    for (const auto& ta : liveTrees) {
        std::unordered_map<uint64_t, std::string> memo;
        // Real subvolume/snapshot names come from ROOT_REF; anonymous trees
        // (no ref — e.g. orphaned or never-mounted) fall back to their oid.
        std::string subvolTag;
        if (ta.treeOid != kFsTreeObjectId) {
            auto nm = subvolNames.find(ta.treeOid);
            subvolTag = (nm != subvolNames.end() && !nm->second.empty())
                            ? nm->second
                            : "subvol" + std::to_string(ta.treeOid);
        }
        for (const auto& kv : ta.inodes) {
            const InodeAcc& a = kv.second;
            if (!a.hasInode || a.name.empty()) continue;
            const uint32_t fmt = a.mode & 0xF000u;
            const bool isDir = (fmt == 0x4000);
            FileRecord fr;
            fr.id = static_cast<int64_t>(++fileIndex);
            fr.name = subvolTag.empty() ? a.name : subvolTag + "/" + a.name;
            fr.path = subvolTag.empty()
                          ? inodePath(kv.first, ta.inodes, memo, &sharedDirInfo)
                          : "/" + subvolTag + inodePath(kv.first, ta.inodes, memo, &sharedDirInfo);
            fr.sizeBytes = isDir ? 0 : a.size;
            if (!a.runs.empty()) {
                auto sorted = a.runs;
                std::stable_sort(sorted.begin(), sorted.end(),
                                 [](const auto& x, const auto& y) { return x.first < y.first; });
                uint64_t nextLog = 0;
                for (const auto& p : sorted) {
                    if (p.first > nextLog) {
                        const uint64_t holeBytes = p.first - nextLog;
                        const uint64_t holeSecs = (holeBytes + sectorSize - 1) / sectorSize;
                        if (holeSecs > 0) {
                            FileRecord::DataRun hole;
                            hole.startSector = UINT64_MAX;
                            hole.sectorCount = holeSecs;
                            hole.byteCount = holeBytes;
                            fr.runs.push_back(hole);
                        }
                    }
                    fr.runs.push_back(p.second);
                    const uint64_t pBytes = p.second.byteCount > 0
                        ? p.second.byteCount
                        : p.second.sectorCount * static_cast<uint64_t>(sectorSize);
                    nextLog = p.first + pBytes;
                }
                fr.startSector = (fr.runs.front().startSector == UINT64_MAX) ? 0 : fr.runs.front().startSector;
                fr.endSector = (fr.runs.back().startSector == UINT64_MAX)
                    ? fr.startSector
                    : fr.runs.back().startSector + fr.runs.back().sectorCount;
            } else if (!a.inlineData.empty() && !isDir) {
                fr.residentData = a.inlineData;
                if (fr.sizeBytes == 0) fr.sizeBytes = fr.residentData.size();
            }
            fr.status = 1;
            fr.confidence = a.compressed ? 60 : 90;
            fr.category = isDir ? "Directory" : "File";
            fr.source = a.compressed ? "btrfs_extent_compressed" : "btrfs_file";
            fr.createdAt = a.otime;
            fr.modifiedAt = a.mtime;
            callback(fr);
            liveInos.insert(kv.first);
        }
    }

    // --- deleted: backup roots (older-generation trees) ----------------------
    // super_roots[i] @0xB2B + i*168: fs_root @+48 (within the 168-byte
    // btrfs_root_backup). Walk each older-generation fs tree; inodes absent
    // from the live set are deletion candidates.
    bool sawStale = false;
    const uint8_t* backupBase = sb.data() + 0xB2B;
    for (int i = 0; i < 4; ++i) {
        if (isRunning && !(*isRunning)) break;
        const uint8_t* br = backupBase + static_cast<size_t>(i) * 168;
        const uint64_t staleFsRoot = le64(br + 48);
        const uint64_t staleGen = le64(br + 56);
        if (staleFsRoot == 0 || staleFsRoot == rootTree) continue;
        if (staleGen >= generation) continue; // only strictly older states
        std::unordered_map<uint64_t, InodeAcc> stale;
        ctx.visited.clear();
        ctx.hops = 0;
        collectFsTree(ctx, staleFsRoot, stale);
        for (const auto& kv : stale) {
            const InodeAcc& a = kv.second;
            if (!a.hasInode || a.name.empty()) continue;
            bool alive = false;
            for (const auto& t : liveTrees) {
                auto it = t.inodes.find(kv.first);
                if (it != t.inodes.end() && it->second.hasInode) { alive = true; break; }
            }
            if (alive) continue;
            FileRecord fr;
            fr.id = static_cast<int64_t>(++fileIndex);
            fr.name = a.name;
            std::unordered_map<uint64_t, std::string> memo;
            fr.path = inodePath(kv.first, stale, memo, &sharedDirInfo);
            fr.sizeBytes = (a.mode & 0xF000u) == 0x4000 ? 0 : a.size;
            if (!a.runs.empty()) {
                auto sorted = a.runs;
                std::stable_sort(sorted.begin(), sorted.end(),
                                 [](const auto& x, const auto& y) { return x.first < y.first; });
                uint64_t nextLog = 0;
                for (const auto& p : sorted) {
                    if (p.first > nextLog) {
                        const uint64_t holeBytes = p.first - nextLog;
                        const uint64_t holeSecs = (holeBytes + sectorSize - 1) / sectorSize;
                        if (holeSecs > 0) {
                            FileRecord::DataRun hole;
                            hole.startSector = UINT64_MAX;
                            hole.sectorCount = holeSecs;
                            hole.byteCount = holeBytes;
                            fr.runs.push_back(hole);
                        }
                    }
                    fr.runs.push_back(p.second);
                    const uint64_t pBytes = p.second.byteCount > 0
                        ? p.second.byteCount
                        : p.second.sectorCount * static_cast<uint64_t>(sectorSize);
                    nextLog = p.first + pBytes;
                }
                fr.startSector = (fr.runs.front().startSector == UINT64_MAX) ? 0 : fr.runs.front().startSector;
                fr.endSector = (fr.runs.back().startSector == UINT64_MAX)
                    ? fr.startSector
                    : fr.runs.back().startSector + fr.runs.back().sectorCount;
            } else if (!a.inlineData.empty() && (a.mode & 0xF000u) != 0x4000) {
                fr.residentData = a.inlineData;
                if (fr.sizeBytes == 0) fr.sizeBytes = fr.residentData.size();
            }
            fr.status = 0;
            fr.confidence = a.compressed ? 35 : 55;
            fr.category = ((a.mode & 0xF000u) == 0x4000) ? "Directory" : "File";
            fr.source = "btrfs_stale_root";
            fr.createdAt = a.otime;
            fr.modifiedAt = a.mtime;
            callback(fr);
            sawStale = true;
        }
    }

    // --- honesty sentinels ---------------------------------------------------
    if (ctx.unread) {
        FileRecord u;
        u.id = -1;
        u.name = "Btrfs_UnreadNodes";
        u.path = "/";
        u.status = 1;
        u.confidence = 5;
        u.category = "System";
        u.source = "btrfs_unread";
        callback(u);
    }
    (void)sawStale;
    return true;
}

} // namespace

bool BtrfsParser::scanAt(DiskReader& reader, FileRecordCallback callback,
                         std::atomic<bool>* isRunning, uint64_t partitionOffsetBytes,
                         uint64_t partitionSizeBytes) {
    return scanImpl(reader, callback, isRunning, partitionOffsetBytes, partitionSizeBytes,
                    nullptr, nullptr, nullptr);
}

namespace btrfs {

std::unordered_map<uint64_t, uint64_t> btrfsComputeFlatBases(
    const std::vector<std::pair<uint64_t, DiskReader*>>& devices) {
    std::unordered_map<uint64_t, uint64_t> out;
    uint64_t base = 0;
    for (const auto& kv : devices) {
        out[kv.first] = base;
        const uint64_t sz = kv.second ? kv.second->getDiskSize() : 0;
        // keep every member's base sector-aligned so flattened run sectors
        // stay exact for any power-of-two sector size in use.
        base += (sz + 511) & ~uint64_t(511);
    }
    return out;
}

} // namespace btrfs

bool BtrfsParser::scanMultiAt(const std::vector<std::pair<uint64_t, DiskReader*>>& devices,
                              FileRecordCallback callback, std::atomic<bool>* isRunning,
                              const std::unordered_map<uint64_t, uint64_t>& partOffs) {
    if (devices.empty()) return false;
    std::unordered_map<uint64_t, DiskReader*> byDev;
    DiskReader* first = nullptr;
    uint64_t firstOff = 0;
    for (const auto& kv : devices) {
        byDev[kv.first] = kv.second;
        if (!first && kv.second) {
            first = kv.second;
            firstOff = partOffs.count(kv.first) ? partOffs.at(kv.first) : 0;
        }
    }
    if (!first) return false;
    std::unordered_map<uint64_t, uint64_t> flat = btrfs::btrfsComputeFlatBases(devices);
    return scanImpl(*first, callback, isRunning, firstOff, 0, &byDev, &partOffs, &flat);
}

namespace btrfs {

// Flattened multi-device volume for recovery: run sectors emitted by a
// multi-device scan name bytes in this synthetic space. Healthy reads route
// directly to the owning member; degraded/failed/missing member reads reverse-
// translate (devid, phys) -> Btrfs logical address and recover through
// readLogicalSpan (RAID1/1C3/1C4/10 mirror failover & RAID5/6 parity rebuild).
class BtrfsFlatVolume : public VirtualVolume {
public:
    BtrfsFlatVolume(std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>> members,
                    std::unordered_map<uint64_t, uint64_t> bases,
                    std::unordered_map<uint64_t, uint64_t> partOffs)
        : members_(std::move(members)), bases_(std::move(bases)), partOffs_(std::move(partOffs)) {
        for (const auto& kv : members_) {
            byDev_[kv.first] = kv.second.get();
        }
        for (const auto& kv : bases_) total_ = std::max<uint64_t>(total_, kv.second);
        for (const auto& kv : members_) {
            const uint64_t sz = kv.second ? kv.second->getDiskSize() : 0;
            const uint64_t b = bases_.count(kv.first) ? bases_[kv.first] : 0;
            total_ = std::max<uint64_t>(total_, b + ((sz + 511ull) & ~uint64_t(511)));
        }

        // Load chunk map from any healthy member so degraded reads can reconstruct
        // even when member 0's superblock or chunk tree is unreadable.
        for (const auto& kv : members_) {
            if (!kv.second) continue;
            const uint64_t off = partOffs_.count(kv.first) ? partOffs_.at(kv.first) : 0;
            std::vector<uint8_t> sb;
            ChunkMap candidateMap;
            uint32_t ns = 0;
            uint8_t fsid[16]{};
            if (loadBtrfsSuperAndChunkMap(kv.second.get(), off, 0, &byDev_, &partOffs_,
                                          sb, candidateMap, ns, fsid, nullptr)) {
                chunkMap_ = std::move(candidateMap);
                hasChunkMap_ = true;
                uint64_t flatEnd = total_;
                appendMissingDeviceBases(chunkMap_, byDev_, bases_, flatEnd);
                total_ = flatEnd;
                break;
            }
        }
    }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        std::vector<uint8_t> out(length, 0);
        size_t done = 0;
        while (done < length) {
            const uint64_t pos = static_cast<uint64_t>(offset) + done;
            // Owning member (or missing virtual member): the greatest base <= pos
            uint64_t bestDev = 0, bestBase = 0;
            bool found = false;
            for (const auto& kv : bases_) {
                if (kv.second <= pos && (!found || kv.second > bestBase)) {
                    bestBase = kv.second;
                    bestDev = kv.first;
                    found = true;
                }
            }
            if (!found) {
                out.resize(done);
                return out;
            }
            auto dit = byDev_.find(bestDev);
            DiskReader* child = (dit != byDev_.end()) ? dit->second : nullptr;
            const uint64_t partOff = partOffs_.count(bestDev) ? partOffs_.at(bestDev) : 0;
            const uint64_t withinFlat = pos - bestBase;
            const uint64_t phys = (withinFlat >= partOff) ? (withinFlat - partOff) : withinFlat;

            // Fast path: direct read from healthy member.
            if (child && withinFlat < child->getDiskSize()) {
                const size_t directChunk = static_cast<size_t>(
                    std::min<uint64_t>(length - done, child->getDiskSize() - withinFlat));
                auto res = child->readBytes(partOff + phys, static_cast<uint32_t>(directChunk),
                                            out.data() + done);
                if (readComplete(res, directChunk)) {
                    done += directChunk;
                    continue;
                }
            }

            // Degraded path: reverse-translate (devid, phys) -> Btrfs logical address
            // and reconstruct through mirror failover or RAID5/6 parity.
            uint64_t logical = 0;
            uint64_t leftInStripe = 0;
            if (!hasChunkMap_ ||
                !chunkMap_.reverseTranslate(bestDev, phys, logical, &leftInStripe) ||
                leftInStripe == 0) {
                out.resize(done);
                return out;
            }
            const size_t rebuildChunk = static_cast<size_t>(
                std::min<uint64_t>(length - done, leftInStripe));
            if (!readLogicalSpan(chunkMap_, byDev_, &partOffs_,
                                 logical, rebuildChunk, out.data() + done)) {
                out.resize(done);
                return out;
            }
            done += rebuildChunk;
        }
        return out;
    }

    uint64_t capacity() const override { return total_; }
    std::string resumeKey() const override { return "btrfsmulti"; }

    // Scan-side access: the coordinator downcasts on the resume key and
    // reuses these members for scanMultiAt so metadata reads route to real
    // devices instead of the flattened recovery view.
    const std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>>& members() const {
        return members_;
    }
    const std::unordered_map<uint64_t, uint64_t>& partOffs() const { return partOffs_; }

private:
    std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>> members_;
    std::unordered_map<uint64_t, DiskReader*> byDev_;
    std::unordered_map<uint64_t, uint64_t> bases_;
    std::unordered_map<uint64_t, uint64_t> partOffs_;
    ChunkMap chunkMap_;
    bool hasChunkMap_ = false;
    uint64_t total_ = 0;
};

std::shared_ptr<VirtualVolume> assembleBtrfsFlatVolume(
    const std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>>& devices,
    const std::unordered_map<uint64_t, uint64_t>& partOffs) {
    std::vector<std::pair<uint64_t, DiskReader*>> raw;
    for (const auto& kv : devices) raw.push_back({kv.first, kv.second.get()});
    auto bases = btrfsComputeFlatBases(raw);
    return std::make_shared<BtrfsFlatVolume>(devices, std::move(bases), partOffs);
}

// Evidence-path assembly for btrfs:URI scans. Member order in the input
// list fixes the flattened layout; each member's devid is read from its own
// superblock copy (btrfs writes dev_item into every member), so users never
// need to know device ids.
std::shared_ptr<VirtualVolume> assembleBtrfsFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err,
    std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>>* membersOut) {
    if (paths.size() < 2 || paths.size() > 16) {
        err = "a btrfs set needs 2 to 16 member images";
        return nullptr;
    }
    std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>> members;
    for (const std::string& path : paths) {
        if (path.size() > 4096 || !isEvidenceImagePath(path)) {
            err = "btrfs members must be local image files: " + path;
            return nullptr;
        }
        auto reader = std::make_shared<DiskReader>();
        std::string openErr;
        if (!reader->attachEvidenceImage(path, &openErr)) {
            err = "cannot open btrfs member: " + path;
            return nullptr;
        }
        // devid: superblock @64KiB, dev_item.devid @+0xC9 (packed uapi layout).
        std::vector<uint8_t> sb(4096);
        auto res = reader->readSectors(64ull * 1024, 4096, sb.data());
        if (!res.success || res.bytesRead < 4096 ||
            le64(sb.data() + 0x40) != kBtrfsMagic) {
            err = "not a btrfs member image: " + path;
            return nullptr;
        }
        const uint64_t devid = le64(sb.data() + 0xC9);
        for (const auto& m : members) {
            if (m.first == devid) {
                err = "two members report the same btrfs devid — wrong image set";
                return nullptr;
            }
        }
        members.push_back({devid, std::move(reader)});
    }
    std::unordered_map<uint64_t, uint64_t> partOffs; // whole-device images
    if (membersOut) *membersOut = members;
    return assembleBtrfsFlatVolume(members, partOffs);
}

} // namespace btrfs

bool BtrfsParser::scanAuto(DiskReader& reader, FileRecordCallback callback,
                           std::atomic<bool>* isRunning, uint64_t partitionOffsetBytes,
                           uint64_t partitionSizeBytes) {
    auto backend = reader.raidBackend();
    if (backend && backend->resumeKey() == "btrfsmulti") {
        const auto* flat = dynamic_cast<const btrfs::BtrfsFlatVolume*>(backend.get());
        if (flat) {
            std::vector<std::pair<uint64_t, DiskReader*>> devs;
            for (const auto& kv : flat->members()) devs.push_back({kv.first, kv.second.get()});
            return scanMultiAt(devs, std::move(callback), isRunning, flat->partOffs());
        }
    }
    return scanAt(reader, std::move(callback), isRunning, partitionOffsetBytes, partitionSizeBytes);
}

} // namespace byteback
