#include "fs/vss_raw.h"

#include <algorithm>
#include <cstring>
#include <unordered_set>

namespace byteback {

namespace {

// {3808876b-ad0e-4db2-9b19-28b407d2f0e9} in mixed-endian Microsoft GUID wire order.
constexpr uint8_t kVssSignature[16] = {
    0x6B, 0x87, 0x08, 0x38, 0x0E, 0xAD, 0xB2, 0x4D,
    0x9B, 0x19, 0x28, 0xB4, 0x07, 0xD2, 0xF0, 0xE9
};

constexpr uint64_t kVssHeaderOffset = 0x1E00ull;
constexpr uint32_t kVssBlockSize = 16384u; // 16 KiB catalog / store block size

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rdLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

int64_t filetimeToUnix(uint64_t ft) {
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (ft <= kEpochDiff) return 0;
    return static_cast<int64_t>((ft - kEpochDiff) / 10000000ULL);
}

std::string guidToHex(const uint8_t g[16]) {
    static const char* kHex = "0123456789abcdef";
    std::string out(32, '0');
    for (int i = 0; i < 16; ++i) {
        out[static_cast<size_t>(i * 2)] = kHex[g[i] >> 4];
        out[static_cast<size_t>(i * 2 + 1)] = kHex[g[i] & 0xF];
    }
    return out;
}

bool hasVssHeader(const uint8_t* blk, size_t len, uint32_t expectedType) {
    if (!blk || len < 128) return false;
    if (std::memcmp(blk, kVssSignature, 16) != 0) return false;
    const uint32_t ver = rdLe32(blk + 16);
    const uint32_t recType = rdLe32(blk + 20);
    return ver == 1u && recType == expectedType;
}

struct SnapshotLayer {
    std::map<uint64_t, uint64_t> direct;     // origOff -> storeOff
    std::map<uint64_t, uint64_t> forwarders; // origOff -> target origOff (flags & 0x01 IS_FORWARDER)
};

void parseStoreBlockList(DiskReader& reader, uint64_t volumeOffsetBytes,
                         uint64_t startListOff, SnapshotLayer& layerOut) {
    const uint64_t diskSize = reader.getDiskSize();
    std::unordered_set<uint64_t> visited;
    uint64_t curOff = startListOff;
    std::vector<uint8_t> blk(kVssBlockSize);

    // Follow linked list of 16 KiB Store Block List blocks (recordType == 3).
    for (int guard = 0; guard < 4096 && curOff != 0; ++guard) {
        if (!visited.insert(curOff).second) break;
        if (curOff > UINT64_MAX - volumeOffsetBytes) break;
        const uint64_t absOff = volumeOffsetBytes + curOff;
        if (kVssBlockSize > diskSize || absOff > diskSize - kVssBlockSize) break;
        const auto rr = reader.readBytes(absOff, kVssBlockSize, blk.data());
        if (!rr.success || rr.bytesRead < kVssBlockSize) break;
        if (!hasVssHeader(blk.data(), blk.size(), 3u)) break;

        const uint64_t nextOff = rdLe64(blk.data() + 40);
        // Real libvshadow Store Block List layout: 128-byte block header followed by
        // 32-byte store block descriptors (508 descriptors per 16 KiB block).
        for (size_t pos = 128; pos + 32 <= kVssBlockSize; pos += 32) {
            const uint8_t* e = blk.data() + pos;
            const uint64_t origOff = rdLe64(e + 0);
            const uint64_t relStoreOff = rdLe64(e + 8);
            const uint64_t storeOff = rdLe64(e + 16);
            const uint32_t flags = rdLe32(e + 24);
            if (origOff == 0 && relStoreOff == 0 && storeOff == 0 && flags == 0) continue;
            // Per libvshadow: bit 0x01 = IS_FORWARDER (storeOff == 0, relStoreOff = target origOff),
            // bit 0x02 = overlay/in-store, bit 0x04 = NOT_USED / ignored.
            if ((flags & 0x04u) != 0) continue;
            if ((origOff % kVssBlockSize) != 0) continue;

            if ((flags & 0x01u) != 0) {
                if ((relStoreOff % kVssBlockSize) != 0 || relStoreOff == origOff) continue;
                if (relStoreOff > UINT64_MAX - volumeOffsetBytes) continue;
                const uint64_t absTarget = volumeOffsetBytes + relStoreOff;
                if (kVssBlockSize > diskSize || absTarget > diskSize - kVssBlockSize) continue;
                layerOut.direct.erase(origOff);
                layerOut.forwarders[origOff] = relStoreOff;
            } else {
                if (storeOff == 0) continue;
                if (storeOff > UINT64_MAX - volumeOffsetBytes) continue;
                const uint64_t absStoreOff = volumeOffsetBytes + storeOff;
                if (kVssBlockSize > diskSize || absStoreOff > diskSize - kVssBlockSize) continue;
                layerOut.forwarders.erase(origOff);
                layerOut.direct[origOff] = storeOff;
            }
        }
        curOff = nextOff;
    }
}

// Resolve an original block offset through the layered snapshot chain starting at
// `startIdx` (oldest -> newer), following IS_FORWARDER chains with cycle protection.
bool resolveBlockLayered(const std::vector<SnapshotLayer>& layers, size_t startIdx,
                         uint64_t origOff, uint64_t volumeOffsetBytes, uint64_t diskSize,
                         uint64_t& resolvedStoreOff) {
    uint64_t curOff = origOff;
    size_t curLayer = startIdx;
    bool forwarded = false;
    std::unordered_set<uint64_t> seen;
    seen.insert(origOff);

    for (int hop = 0; hop < 32; ++hop) {
        bool didForward = false;
        for (size_t k = curLayer; k < layers.size(); ++k) {
            auto dit = layers[k].direct.find(curOff);
            if (dit != layers[k].direct.end()) {
                resolvedStoreOff = dit->second;
                return true;
            }
            auto fit = layers[k].forwarders.find(curOff);
            if (fit != layers[k].forwarders.end()) {
                const uint64_t nextOff = fit->second;
                if (!seen.insert(nextOff).second) return false; // cycle guard
                curOff = nextOff;
                curLayer = k;
                forwarded = true;
                didForward = true;
                break;
            }
        }
        if (!didForward) {
            if (forwarded) {
                if (curOff > UINT64_MAX - volumeOffsetBytes) return false;
                if (kVssBlockSize > diskSize || volumeOffsetBytes + curOff > diskSize - kVssBlockSize) {
                    return false;
                }
                resolvedStoreOff = curOff;
                return true;
            }
            return false;
        }
    }
    return false;
}

} // namespace

std::vector<RawVssSnapshot> discoverRawVssSnapshots(DiskReader& reader,
                                                    uint64_t volumeOffsetBytes) {
    std::vector<RawVssSnapshot> snapshots;
    const uint64_t diskSize = reader.getDiskSize();
    if (volumeOffsetBytes > diskSize || diskSize - volumeOffsetBytes < kVssHeaderOffset + 128) {
        return snapshots;
    }

    uint8_t hdr[128]{};
    const auto hr = reader.readBytes(volumeOffsetBytes + kVssHeaderOffset, sizeof(hdr), hdr);
    if (!hr.success || hr.bytesRead < sizeof(hdr)) return snapshots;
    if (!hasVssHeader(hdr, sizeof(hdr), 1u)) return snapshots; // recordType 1 = Volume Header

    const uint64_t catalogOff = rdLe64(hdr + 48);
    if (catalogOff == 0 || catalogOff > UINT64_MAX - volumeOffsetBytes) return snapshots;

    struct StoreMeta {
        uint64_t volumeSize = 0;
        uint32_t seq = 0;
        int64_t createdUnix = 0;
        uint64_t blockListOff = 0;
        uint64_t storeHdrOff = 0;
    };
    std::map<std::string, StoreMeta> byGuid;
    std::unordered_set<uint64_t> visitedCat;
    std::vector<uint8_t> catBlk(kVssBlockSize);

    uint64_t curCat = catalogOff;
    for (int guard = 0; guard < 1024 && curCat != 0; ++guard) {
        if (!visitedCat.insert(curCat).second) break;
        if (curCat > UINT64_MAX - volumeOffsetBytes) break;
        const uint64_t absOff = volumeOffsetBytes + curCat;
        if (kVssBlockSize > diskSize || absOff > diskSize - kVssBlockSize) break;
        const auto cr = reader.readBytes(absOff, kVssBlockSize, catBlk.data());
        if (!cr.success || cr.bytesRead < kVssBlockSize) break;
        if (!hasVssHeader(catBlk.data(), catBlk.size(), 2u)) break; // recordType 2 = Catalog

        const uint64_t nextCat = rdLe64(catBlk.data() + 40);
        for (size_t pos = 128; pos + 128 <= kVssBlockSize; pos += 128) {
            const uint8_t* e = catBlk.data() + pos;
            const uint64_t entryType = rdLe64(e + 0);
            if (entryType == 0) continue;
            if (entryType == 2u) {
                // Real libvshadow Catalog Entry Type 0x02 (Store Descriptor):
                //   +0 entryType(u64), +8 volumeSize(u64), +16 storeGuid(16B),
                //   +32 sequenceNumber(u64), +40 flags(u64), +48 creationTime(FILETIME)
                const std::string guid = guidToHex(e + 16);
                auto& sm = byGuid[guid];
                sm.volumeSize = rdLe64(e + 8);
                sm.seq = rdLe32(e + 32);
                sm.createdUnix = filetimeToUnix(rdLe64(e + 48));
            } else if (entryType == 3u) {
                // Real libvshadow Catalog Entry Type 0x03 (Store Block List Info):
                //   +0 entryType(u64), +8 blockListOffset(u64), +16 storeGuid(16B),
                //   +32 storeHeaderOffset(u64), +40 blockRangeListOffset(u64), +48 storeBitmapOffset(u64)
                const std::string guid = guidToHex(e + 16);
                auto& sm = byGuid[guid];
                sm.blockListOff = rdLe64(e + 8);
                sm.storeHdrOff = rdLe64(e + 32);
            }
        }
        curCat = nextCat;
    }

    struct SnapAndLayer {
        RawVssSnapshot snap;
        SnapshotLayer layer;
    };
    std::vector<SnapAndLayer> items;
    items.reserve(byGuid.size());
    for (const auto& kv : byGuid) {
        const auto& sm = kv.second;
        if (sm.blockListOff == 0) continue;
        SnapAndLayer item;
        item.snap.storeGuidHex = kv.first;
        item.snap.sequenceNumber = sm.seq;
        item.snap.volumeSizeBytes = sm.volumeSize;
        item.snap.creationTimeUnix = sm.createdUnix;
        item.snap.storeBlockListOffset = sm.blockListOff;
        item.snap.storeHeaderOffset = sm.storeHdrOff;
        parseStoreBlockList(reader, volumeOffsetBytes, sm.blockListOff, item.layer);
        items.push_back(std::move(item));
    }

    std::sort(items.begin(), items.end(), [](const SnapAndLayer& a, const SnapAndLayer& b) {
        return a.snap.sequenceNumber < b.snap.sequenceNumber;
    });

    std::vector<SnapshotLayer> layers;
    layers.reserve(items.size());
    snapshots.reserve(items.size());
    for (auto& item : items) {
        snapshots.push_back(std::move(item.snap));
        layers.push_back(std::move(item.layer));
    }

    // Layered bottom-up resolution (newest -> oldest):
    //   1) Apply this snapshot's own direct overlay blocks.
    //   2) Resolve this snapshot's IS_FORWARDER entries via layered lookup across
    //      [i .. N-1] (preserving forwarder precedence over newer snapshot writes).
    //   3) Linear-time sorted merge from ONLY immediate parent snapshot (i + 1),
    //      replacing the previous O(S^2 * B) triple-nested map copy loop.
    for (size_t i = snapshots.size(); i-- > 0;) {
        auto& dst = snapshots[i].blockOverlay;
        dst = layers[i].direct;
        for (const auto& fkv : layers[i].forwarders) {
            uint64_t resolved = 0;
            if (resolveBlockLayered(layers, i, fkv.first, volumeOffsetBytes, diskSize, resolved)) {
                dst[fkv.first] = resolved;
            }
        }
        if (i + 1 < snapshots.size()) {
            const auto& parent = snapshots[i + 1].blockOverlay;
            auto it = dst.begin();
            for (const auto& kv : parent) {
                while (it != dst.end() && it->first < kv.first) ++it;
                if (it == dst.end() || it->first != kv.first) {
                    dst.emplace_hint(it, kv.first, kv.second);
                }
            }
        }
    }
    return snapshots;
}

VssRawSnapshotVolume::VssRawSnapshotVolume(std::shared_ptr<DiskReader> baseReader,
                                           uint64_t volumeOffsetBytes,
                                           uint64_t volumeSizeBytes,
                                           std::map<uint64_t, uint64_t> overlayBlocks)
    : baseReader_(std::move(baseReader)),
      volumeOffsetBytes_(volumeOffsetBytes),
      volumeSizeBytes_(volumeSizeBytes),
      overlayBlocks_(std::move(overlayBlocks)) {}

std::vector<uint8_t> VssRawSnapshotVolume::read(size_t offset, size_t len) const {
    std::vector<uint8_t> out;
    if (!baseReader_ || len == 0 || offset >= volumeSizeBytes_) return out;
    const size_t avail = static_cast<size_t>(std::min<uint64_t>(len, volumeSizeBytes_ - offset));
    out.resize(avail, 0);

    size_t done = 0;
    while (done < avail) {
        const uint64_t cur = static_cast<uint64_t>(offset) + done;
        const uint64_t blkBase = (cur / kVssBlockSize) * kVssBlockSize;
        const uint64_t inBlk = cur - blkBase;
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(avail - done, kVssBlockSize - inBlk));

        uint64_t srcVolOff = cur;
        auto it = overlayBlocks_.find(blkBase);
        if (it != overlayBlocks_.end()) {
            srcVolOff = it->second + inBlk;
        }
        const auto rr = baseReader_->readBytes(volumeOffsetBytes_ + srcVolOff,
                                               static_cast<uint32_t>(chunk),
                                               out.data() + done);
        if (!rr.success || rr.bytesRead == 0) {
            out.resize(done);
            break;
        }
        done += rr.bytesRead;
        if (rr.bytesRead < chunk) {
            out.resize(done);
            break;
        }
    }
    return out;
}

} // namespace byteback
