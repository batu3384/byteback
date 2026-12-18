// RAID geometry autodetection — parity-consistency scoring.
// See include/fs/raid_detect.h for the contract.
//
// ponytail: candidate set (stripe sizes {64KiB..1MiB}, data offsets
// {0, 1MiB}) is the common hardware-controller set, extendable — add
// entries to kStripeSizes / kDataOffsetSectors when a real controller
// shows up with something else.
#include "fs/raid_detect.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <numeric>
#include <string>
#include <vector>

#include "byteback_io.h"
#include "fs/lvm_parser.h"
#include "fs/raid6_math.h"
#include "fs/raid_layout.h"
#include "io/volume_mapper_win.h"
#include "math/entropy_calculator.h"

namespace byteback {
namespace {

constexpr size_t kMaxSamples = 64;  // deterministic spread across the span
constexpr size_t kMinSamples = 8;   // below this only a perfect score passes
constexpr size_t kTinySamples = 3;  // absolute floor for tiny images
constexpr double kRaid1Floor = 0.95;
constexpr double kParityFloor = 0.90;
constexpr double kMinSampleEntropy = 0.5; // bits/byte floor to reject sparse/zero false positives
constexpr size_t kRaid1Chunk = 64 * 1024;
constexpr uint64_t kSector = 512;

// Common controller & software stripe sizes, largest first.
const size_t kStripeSizes[] = {
    1 * 1024 * 1024, 512 * 1024, 256 * 1024, 128 * 1024, 64 * 1024,
    32 * 1024, 16 * 1024, 8 * 1024, 4 * 1024,
};
// Per-member start reservations: 0, 1 MiB (2048 sectors), and mdadm 1.2 128 MiB (262144 sectors).
const uint64_t kDataOffsetSectors[] = {0, 2048, 262144};

bool readBlock(DiskReader* r, uint64_t offset, uint32_t len, std::vector<uint8_t>& buf) {
    buf.resize(len);
    const ReadResult res = r->readSectors(offset, len, buf.data());
    return res.success && res.bytesRead == len;
}

bool isAllZeroBytes(const uint8_t* p, size_t n) {
    if (!p || n == 0) return true;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t w = 0;
        std::memcpy(&w, p + i, 8);
        if (w != 0) return false;
    }
    for (; i < n; ++i) {
        if (p[i] != 0) return false;
    }
    return true;
}

bool blockHasEntropy(const uint8_t* p, size_t n) {
    if (!p || n == 0 || isAllZeroBytes(p, n)) return false;
    return math::calculateEntropy(p, n) > kMinSampleEntropy;
}

// Samples below kMinSamples come from tiny images — no slack, require a
// perfect score. Above it the level's floor applies.
bool passesConfidence(double conf, size_t samples, double floorLevel) {
    if (samples < kTinySamples) return false;
    return conf >= (samples < kMinSamples ? 1.0 : floorLevel);
}

// SIMD-accelerated XOR identity check across all members (B_0 ^ ... ^ B_{N-1} == 0).
// Invariant under any member permutation and RAID-5 layout; checks in 4 KiB
// slices so mismatches reject almost instantly with zero heap allocations.
bool xorAllZero(const std::vector<std::vector<uint8_t>>& blocks) {
    if (blocks.size() < 2 || blocks[0].empty()) return false;
    const size_t len = blocks[0].size();
    const size_t n = blocks.size();
    constexpr size_t kSlice = 4096;
    static thread_local std::vector<uint8_t> acc;
    if (acc.size() < kSlice) acc.resize(kSlice);

    for (size_t off = 0; off < len; off += kSlice) {
        const size_t chunk = std::min<size_t>(kSlice, len - off);
        std::memcpy(acc.data(), blocks[0].data() + off, chunk);
        for (size_t i = 1; i < n; ++i) {
            raid6_math::xorRegion(acc.data(), blocks[i].data() + off, chunk);
        }
        if (!isAllZeroBytes(acc.data(), chunk)) return false;
    }
    return true;
}

// SIMD-accelerated RAID-6 P+Q syndrome check for a given permutation `perm`
// (logical slot s -> physical member index perm[s]).
// Verifies BOTH P-syndrome (XOR over all N-1 disks EXCLUDING qDisk == 0)
// and Q-syndrome (GF(2^8) linear combination == blocks[qPhys]).
// Hoists GF(2^8) coefficients outside all inner byte loops and early-rejects
// on the first 512 bytes.
bool raid6QConsistentPerm(uint64_t si, const std::vector<size_t>& perm,
                          const std::vector<std::vector<uint8_t>>& blocks,
                          raid_layout::Raid5Algorithm algo) {
    const uint32_t n = static_cast<uint32_t>(perm.size());
    if (n < 4 || n > 64 || blocks.size() != n || blocks[0].empty()) return false;
    const auto pq = raid_layout::raid6Disks(si, n, algo);
    const size_t pPhys = perm[pq.pDisk];
    const size_t qPhys = perm[pq.qDisk];
    size_t dataPhys[64];
    uint8_t coeffs[64];
    size_t nd = 0;
    for (uint32_t slot = 0; slot < n; ++slot) {
        if (slot == pq.pDisk || slot == pq.qDisk) continue;
        dataPhys[nd] = perm[slot];
        coeffs[nd] = raid6_math::gfPow(static_cast<int>(
            raid_layout::raid6QSlot(si, slot, n, algo)));
        ++nd;
    }
    if (nd == 0) return false;

    const size_t len = blocks[0].size();
    constexpr size_t kSlice = 4096;
    static thread_local std::vector<uint8_t> pAcc;
    static thread_local std::vector<uint8_t> qAcc;
    if (pAcc.size() < kSlice) pAcc.resize(kSlice);
    if (qAcc.size() < kSlice) qAcc.resize(kSlice);

    // Early-reject on first 512 bytes before scanning the full stripe.
    size_t off = 0;
    size_t chunk = std::min<size_t>(512, len);
    while (off < len) {
        // 1. P-syndrome: D_0 ^ ... ^ D_{N-3} == P (Q is NOT part of P!)
        std::memcpy(pAcc.data(), blocks[dataPhys[0]].data() + off, chunk);
        for (size_t k = 1; k < nd; ++k) {
            raid6_math::xorRegion(pAcc.data(), blocks[dataPhys[k]].data() + off, chunk);
        }
        if (std::memcmp(pAcc.data(), blocks[pPhys].data() + off, chunk) != 0) return false;

        // 2. Q-syndrome: sum_k (g^slot_k * D_k) == Q
        raid6_math::gfMulRegion(qAcc.data(), blocks[dataPhys[0]].data() + off, coeffs[0], chunk);
        for (size_t k = 1; k < nd; ++k) {
            raid6_math::gfMulXorRegion(qAcc.data(), blocks[dataPhys[k]].data() + off, coeffs[k], chunk);
        }
        if (std::memcmp(qAcc.data(), blocks[qPhys].data() + off, chunk) != 0) return false;
        off += chunk;
        chunk = std::min<size_t>(kSlice, len - off);
    }
    return true;
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint16_t readBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

uint64_t readBe64(const uint8_t* p) {
    return (static_cast<uint64_t>(readBe32(p)) << 32) | readBe32(p + 4);
}

uint32_t crc32Ieee(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k)
            crc = (crc & 1u) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
    }
    return crc ^ 0xFFFFFFFFu;
}

bool ddfCrcOk(const uint8_t* buf, size_t len = 512) {
    if (!buf || len < 512 || len > 16384) return false;
    std::vector<uint8_t> tmp(buf, buf + len);
    tmp[4] = tmp[5] = tmp[6] = tmp[7] = 0xFF;
    return crc32Ieee(tmp.data(), len) == readBe32(buf + 4);
}

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint64_t readLe64(const uint8_t* p) {
    return static_cast<uint64_t>(readLe32(p)) | (static_cast<uint64_t>(readLe32(p + 4)) << 32);
}

constexpr uint32_t kMdadmMagic = 0xA92B4EFCu;
constexpr size_t kSb1Size = 256;

struct RaidPartitionExtent {
    uint64_t startSector = 0;
    uint64_t sizeSectors = 0;
    uint32_t partitionIndex = 0;
};

bool readDeviceSector(DiskReader& reader, uint64_t sector, uint32_t sectorSize, std::vector<uint8_t>& out) {
    out.assign(sectorSize, 0);
    if (sectorSize == 0 || sector > UINT64_MAX / sectorSize) return false;
    const uint64_t off = sector * sectorSize;
    if (off >= reader.getDiskSize() || sectorSize > reader.getDiskSize() - off) return false;
    const ReadResult res = reader.readSectors(off, sectorSize, out.data());
    return res.success && !res.paddedZeros && res.bytesRead >= sectorSize;
}

bool validPartitionExtent(uint64_t start, uint64_t size, uint64_t diskSectors) {
    return size != 0 && start < diskSectors && size <= diskSectors - start;
}

void addMbrPartitionIfRaid(const uint8_t* entry, uint64_t baseSector, uint32_t partitionIndex,
                           uint64_t diskSectors, std::vector<RaidPartitionExtent>& out) {
    if (entry[4] != 0xFD) return;
    const uint64_t rel = readLe32(entry + 8);
    const uint64_t size = readLe32(entry + 12);
    if (rel > UINT64_MAX - baseSector) return;
    const uint64_t start = baseSector + rel;
    if (!validPartitionExtent(start, size, diskSectors)) return;
    out.push_back({start, size, partitionIndex});
}

bool isExtendedMbrType(uint8_t type) {
    return type == 0x05 || type == 0x0F || type == 0x85;
}

std::vector<RaidPartitionExtent> collectMbrRaidPartitions(DiskReader& reader, uint32_t sectorSize) {
    std::vector<RaidPartitionExtent> out;
    std::vector<uint8_t> sec;
    if (!readDeviceSector(reader, 0, sectorSize, sec)) return out;
    if (sec[510] != 0x55 || sec[511] != 0xAA) return out;
    const uint64_t diskSectors = reader.getDiskSize() / sectorSize;

    uint64_t extendedBase = 0;
    uint64_t extendedSize = 0;
    for (uint32_t i = 0; i < 4; ++i) {
        const uint8_t* entry = sec.data() + 446 + i * 16;
        addMbrPartitionIfRaid(entry, 0, i + 1, diskSectors, out);
        if (extendedBase == 0 && isExtendedMbrType(entry[4])) {
            extendedBase = readLe32(entry + 8);
            extendedSize = readLe32(entry + 12);
        }
    }
    if (!validPartitionExtent(extendedBase, extendedSize, diskSectors)) return out;

    uint64_t ebr = extendedBase;
    for (uint32_t depth = 0; depth < 128; ++depth) {
        if (!readDeviceSector(reader, ebr, sectorSize, sec) ||
            sec[510] != 0x55 || sec[511] != 0xAA)
            break;
        addMbrPartitionIfRaid(sec.data() + 446, ebr, 5 + depth, diskSectors, out);

        uint64_t next = 0;
        for (uint32_t i = 1; i < 4; ++i) {
            const uint8_t* entry = sec.data() + 446 + i * 16;
            if (!isExtendedMbrType(entry[4])) continue;
            const uint64_t rel = readLe32(entry + 8);
            const uint64_t size = readLe32(entry + 12);
            if (rel == 0 || rel >= extendedSize || size == 0) continue;
            if (rel <= UINT64_MAX - extendedBase) next = extendedBase + rel;
            break;
        }
        if (next <= ebr || next >= extendedBase + extendedSize) break;
        ebr = next;
    }
    return out;
}

bool collectGptRaidPartitions(DiskReader& reader, uint32_t sectorSize,
                              std::vector<RaidPartitionExtent>& out) {
    out.clear();
    std::vector<uint8_t> hdr;
    if (!readDeviceSector(reader, 1, sectorSize, hdr)) return false;
    if (std::memcmp(hdr.data(), "EFI PART", 8) != 0) return false;

    const uint64_t entryLba = readLe64(hdr.data() + 72);
    uint32_t count = readLe32(hdr.data() + 80);
    const uint32_t entrySize = readLe32(hdr.data() + 84);
    if (entrySize < 128 || entrySize > 4096) return true;
    if (count > 4096) count = 4096;
    if (count == 0) return true;
    if (count > (16u * 1024u * 1024u) / entrySize) return true;
    const uint64_t tableBytes = static_cast<uint64_t>(count) * entrySize;
    if (entryLba > UINT64_MAX / sectorSize) return true;
    const uint64_t tableOff = entryLba * sectorSize;
    if (tableOff >= reader.getDiskSize() || tableBytes > reader.getDiskSize() - tableOff ||
        tableBytes > UINT32_MAX)
        return true;

    std::vector<uint8_t> table(static_cast<size_t>(tableBytes), 0);
    const ReadResult res = reader.readBytes(tableOff, static_cast<uint32_t>(tableBytes), table.data());
    if (!res.success || res.bytesRead < tableBytes) return true;

    // A19D880F-05FC-4D3B-A006-743F0F84911E (Linux RAID), stored in GPT's
    // mixed-endian wire form.
    static const uint8_t kLinuxRaidGuid[16] = {
        0x0F, 0x88, 0x9D, 0xA1, 0xFC, 0x05, 0x3B, 0x4D,
        0xA0, 0x06, 0x74, 0x3F, 0x0F, 0x84, 0x91, 0x1E,
    };
    const uint64_t diskSectors = reader.getDiskSize() / sectorSize;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t* entry = table.data() + static_cast<size_t>(i) * entrySize;
        if (std::memcmp(entry, kLinuxRaidGuid, 16) != 0) continue;
        const uint64_t first = readLe64(entry + 32);
        const uint64_t last = readLe64(entry + 40);
        if (last < first) continue;
        const uint64_t size = last - first + 1;
        if (!validPartitionExtent(first, size, diskSectors)) continue;
        out.push_back({first, size, i + 1});
    }
    return true;
}

std::vector<RaidPartitionExtent> collectRaidPartitionExtents(DiskReader& reader, uint32_t sectorSize) {
    std::vector<RaidPartitionExtent> gpt;
    if (collectGptRaidPartitions(reader, sectorSize, gpt)) return gpt;
    return collectMbrRaidPartitions(reader, sectorSize);
}

// A partition is just a bounded linear extent. Reusing the one-member JBOD
// backend keeps the ownership and alignment rules identical to every other
// assembled volume instead of adding a second extent-reader implementation.
std::shared_ptr<DiskReader> makeExtentReader(std::shared_ptr<DiskReader> parent,
                                             uint64_t offsetBytes, uint64_t lengthBytes) {
    if (!parent || !parent->isOpen() || lengthBytes == 0 || offsetBytes >= parent->getDiskSize() ||
        lengthBytes > parent->getDiskSize() - offsetBytes)
        return nullptr;
    try {
        std::vector<std::shared_ptr<DiskReader>> members{parent};
        std::vector<uint64_t> offsets{offsetBytes};
        std::vector<uint64_t> lengths{lengthBytes};
        auto extent = std::make_shared<VirtualRaid>(RaidLevel::JBOD, std::move(members), 0, 0,
                                                    raid_layout::Raid5Algorithm::LeftAsymmetric,
                                                    std::move(offsets), std::move(lengths));
        auto out = std::make_shared<DiskReader>();
        out->setRaidBackend(std::move(extent));
        return out;
    } catch (...) {
        return nullptr;
    }
}

uint32_t mdadmSb1Csum(const uint8_t* sb, size_t n, uint32_t maxDev) {
    const size_t bytes = kSb1Size + static_cast<size_t>(maxDev) * 2;
    if (n < bytes) return 0;
    uint64_t sum = 0;
    int size = static_cast<int>(bytes);
    const uint8_t* p = sb;
    for (; size >= 4; size -= 4, p += 4) {
        if (p == sb + 216) continue; // field zeroed in kernel calc
        sum += readLe32(p);
    }
    if (size == 2) sum += readLe16(p);
    return static_cast<uint32_t>(sum) + static_cast<uint32_t>(sum >> 32);
}

int superblockHits(const std::vector<uint8_t>& sec) {
    if (sec.size() < 512) return 0;
    int s = 0;
    if (std::memcmp(sec.data(), "XFSB", 4) == 0) return 6;
    if (std::memcmp(sec.data() + 32, "NXSB", 4) == 0) return 6;
    if (std::memcmp(sec.data() + 3, "EXFAT   ", 8) == 0) return 6;
    if (sec[510] != 0x55 || sec[511] != 0xAA) return 0;
    s = 2;
    const uint16_t bps = static_cast<uint16_t>(sec[11] | (static_cast<uint16_t>(sec[12]) << 8));
    if (bps != 512) return s;
    if (std::memcmp(sec.data() + 3, "NTFS", 4) == 0) s += 4;
    if (std::memcmp(sec.data() + 0x36, "FAT", 3) == 0) s += 4;
    if (std::memcmp(sec.data() + 0x52, "FAT", 3) == 0) s += 4;
    return s;
}

// Assemble a few sectors with the candidate geometry and score boot/superblock
// magics, including MBR/GPT partition start LBAs. Breaks RAID5 stripe-size ties
// that XOR identity cannot (aligned multiples stay parity-perfect).
int fsSignatureScore(const std::vector<DiskReader*>& members, const RaidGeometry& g) {
    if (g.blockSize == 0) return 0;
    if (g.level != RaidLevel::RAID5 && g.level != RaidLevel::RAID6 && g.level != RaidLevel::RAID10 &&
        g.level != RaidLevel::RAID1E)
        return 0;
    std::vector<std::shared_ptr<DiskReader>> wrap;
    wrap.reserve(members.size());
    for (DiskReader* m : members)
        wrap.emplace_back(m, [](DiskReader*) {});
    try {
        VirtualRaid raid(g.level, wrap, g.blockSize, g.dataOffsetSectors * kSector, g.raid5Algorithm);
        auto scoreVolumeAt = [&](uint64_t baseOff) -> int {
            if (baseOff + 512 > raid.capacity()) return 0;
            int sc = superblockHits(raid.read(baseOff, 512));
            if (baseOff + 1024 + 512 <= raid.capacity()) {
                auto ext = raid.read(baseOff + 1024, 512);
                if (ext.size() == 512) {
                    if (ext[0x38] == 0x53 && ext[0x39] == 0xEF) sc += 6; // ext2/3/4
                    if (ext[0] == 0x48 && (ext[1] == 0x2B || ext[1] == 0x58)) sc += 6; // HFS+
                }
            }
            if (baseOff + 65536 + 512 <= raid.capacity()) {
                auto btr = raid.read(baseOff + 65536, 512);
                if (btr.size() == 512 && std::memcmp(btr.data() + 0x40, "_BHRfS_M", 8) == 0) sc += 6;
            }
            return sc;
        };

        auto boot = raid.read(0, 512);
        int s = scoreVolumeAt(0);
        // GPT header at LBA 1
        if (raid.capacity() >= 1024) {
            auto gpt = raid.read(512, 512);
            if (gpt.size() == 512 && std::memcmp(gpt.data(), "EFI PART", 8) == 0) {
                s += 6;
                uint64_t entryLba = 0;
                std::memcpy(&entryLba, gpt.data() + 72, 8);
                const uint32_t entryCount = std::min<uint32_t>(readLe32(gpt.data() + 80), 8u);
                const uint32_t entrySize = readLe32(gpt.data() + 84);
                if (entrySize >= 128 && entrySize <= 512 && entryLba >= 2 &&
                    entryLba <= UINT64_MAX / kSector &&
                    entryLba * kSector <= raid.capacity() &&
                    static_cast<uint64_t>(entryCount) * entrySize <= raid.capacity() - entryLba * kSector) {
                    auto ents = raid.read(entryLba * kSector, entryCount * entrySize);
                    for (uint32_t i = 0; i < entryCount && (i + 1) * entrySize <= ents.size(); ++i) {
                        const uint8_t* e = ents.data() + i * entrySize;
                        bool empty = true;
                        for (int k = 0; k < 16; ++k) if (e[k] != 0) { empty = false; break; }
                        if (empty) continue;
                        uint64_t startLba = 0;
                        std::memcpy(&startLba, e + 32, 8);
                        if (startLba > 0 && startLba <= UINT64_MAX / kSector) {
                            s += scoreVolumeAt(startLba * kSector);
                        }
                    }
                }
            }
        }
        if (boot.size() == 512 && boot[510] == 0x55 && boot[511] == 0xAA) {
            // Volume boot (FAT/NTFS/exFAT superfloppy) is not an MBR; walking
            // bytes 446.. as partitions inflates wrong RAID5 rotations.
            const bool volumeBoot =
                std::memcmp(boot.data() + 3, "NTFS", 4) == 0 ||
                std::memcmp(boot.data() + 3, "EXFAT   ", 8) == 0 ||
                std::memcmp(boot.data() + 0x36, "FAT", 3) == 0 ||
                std::memcmp(boot.data() + 0x52, "FAT", 3) == 0;
            if (!volumeBoot) {
                for (int p = 0; p < 4; ++p) {
                    const uint8_t* pe = boot.data() + 446 + p * 16;
                    if (pe[4] == 0 || pe[4] == 0xEE) continue;
                    const uint32_t start = readLe32(pe + 8);
                    if (start == 0) continue;
                    const uint64_t off = static_cast<uint64_t>(start) * kSector;
                    s += scoreVolumeAt(off);
                }
            }
        }
        return s;
    } catch (...) {
        return 0;
    }
}

// Second discriminator for candidates a parity syndrome cannot separate:
// symmetric vs asymmetric of the same rotation keep identical P (and Q)
// positions but permute data-block order, so a file signature that straddles
// a stripe-chunk boundary only continues correctly under the true layout.
// Votes on well-structured magics (JPEG/PNG/ELF/PDF/ZIP); non-crossing hits
// validate identically under every candidate and are ignored.
int signatureContinuityScore(const std::vector<DiskReader*>& members, const RaidGeometry& g) {
    if (g.blockSize == 0) return 0;
    if (g.level != RaidLevel::RAID5 && g.level != RaidLevel::RAID6) return 0;
    std::vector<std::shared_ptr<DiskReader>> wrap;
    wrap.reserve(members.size());
    for (DiskReader* m : members)
        wrap.emplace_back(m, [](DiskReader*) {});
    try {
        VirtualRaid raid(g.level, wrap, g.blockSize, g.dataOffsetSectors * kSector, g.raid5Algorithm);
        const size_t sb = g.blockSize;
        const size_t window = sb * 4;
        const uint64_t span = raid.capacity();
        if (span < window) return 0;
        int pass = 0, fail = 0;
        // magic, sigLen, then the continuation bytes required right after it.
        const struct { uint8_t sig[8]; uint8_t sigLen; uint8_t cont[8]; uint8_t contLen; } kSigs[] = {
            {{0xFF, 0xD8}, 2, {0xFF}, 1},                                          // JPEG SOI -> marker
            {{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, 8,
             {0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'}, 8},                     // PNG -> len+IHDR
            {{0x7F, 'E', 'L', 'F'}, 4, {0x01}, 1},                                 // ELF32 (02=ELF64 loose)
            {{'%', 'P', 'D', 'F'}, 4, {'-'}, 1},                                   // PDF header
            {{'P', 'K', 0x03, 0x04}, 4, {0x0A}, 1},                                // ZIP local hdr (0x14 loose)
        };
        const uint64_t regions = 8;
        for (uint64_t r = 0; r < regions; ++r) {
            const uint64_t off = (regions > 1) ? (span - window) * r / (regions - 1) : 0;
            const uint64_t base = off - (off % sb);
            auto buf = raid.read(base, static_cast<uint32_t>(std::min<uint64_t>(window, span - base)));
            if (buf.size() < sb) continue;
            // Only the last 16 bytes of a chunk can hold a signature whose
            // continuation crosses the boundary — scan just that zone.
            for (size_t ce = sb; ce <= buf.size(); ce += sb) {
                const size_t lo = ce > 16 ? ce - 16 : 0;
                for (size_t p = lo; p + 2 <= std::min(ce, buf.size()); ++p) {
                    for (const auto& k : kSigs) {
                        if (p + k.sigLen > buf.size() ||
                            std::memcmp(buf.data() + p, k.sig, k.sigLen) != 0)
                            continue;
                        const size_t need = p + k.sigLen + k.contLen;
                        if (need <= ce || need > buf.size()) continue; // not crossing / no data
                        bool ok = true;
                    for (uint8_t b = 0; b < k.contLen; ++b) {
                        const uint8_t want = k.cont[b];
                        const uint8_t got = buf[p + k.sigLen + b];
                        if (b == 0 && k.sigLen == 4 && k.sig[0] == 0x7F) {
                            if (got != 0x01 && got != 0x02) { ok = false; break; }
                        } else if (b == 0 && k.sig[0] == 'P' && k.sig[1] == 'K') {
                            if (got != 0x0A && got != 0x14) { ok = false; break; }
                        } else if (got != want) { ok = false; break; }
                    }
                    if (ok) ++pass; else ++fail;
                    break;
                }
                }
            }
        }
        return pass - fail;
    } catch (...) {
        return 0;
    }
}

bool scoreRaid1eCopies(const std::vector<DiskReader*>& members, uint64_t memberSize, size_t sb,
                       uint64_t offBytes, double& conf) {
    conf = 0;
    const uint32_t n = static_cast<uint32_t>(members.size());
    if (n < 3 || (n % 2) == 0) return false;
    if (sb == 0 || offBytes + sb > memberSize) return false;
    const uint64_t payload = memberSize - offBytes;
    const uint64_t rows = payload / sb;
    const uint64_t nData = (rows * n) / 2;
    if (nData == 0) return false;
    const size_t nSamples = static_cast<size_t>(std::min<uint64_t>(kMaxSamples, nData));
    std::vector<uint8_t> a, b;
    size_t hits = 0, total = 0;
    for (size_t k = 0; k < nSamples; ++k) {
        const uint64_t di = (nSamples > 1) ? (nData - 1) * k / (nSamples - 1) : 0;
        const auto l0 = raid_layout::raid1eCopy(di, 0, n);
        const auto l1 = raid_layout::raid1eCopy(di, 1, n);
        if (l0.disk >= n || l1.disk >= n) continue;
        const uint64_t o0 = offBytes + l0.row * sb;
        const uint64_t o1 = offBytes + l1.row * sb;
        if (o0 + sb > memberSize || o1 + sb > memberSize) continue;
        if (!readBlock(members[l0.disk], o0, static_cast<uint32_t>(sb), a)) continue;
        if (!readBlock(members[l1.disk], o1, static_cast<uint32_t>(sb), b)) continue;
        const bool zA = isAllZeroBytes(a.data(), sb);
        const bool zB = isAllZeroBytes(b.data(), sb);
        if (zA && zB) continue; // ignore all-zero copy pairs
        if (std::memcmp(a.data(), b.data(), sb) == 0) {
            if (!blockHasEntropy(a.data(), sb)) continue; // filter low-entropy false matches
            ++total;
            ++hits;
        } else {
            ++total;
        }
    }
    if (total == 0) return false;
    conf = static_cast<double>(hits) / static_cast<double>(total);
    return passesConfidence(conf, total, kRaid1Floor);
}

// Score whether disk `r` starts with recognizable boot/superblock metadata at
// `offBytes` (used to prune RAID-5 logical block 0 permutations cleanly).
int diskHeadSuperblockScore(DiskReader* r, uint64_t offBytes, uint64_t memberSize) {
    if (!r || offBytes + 512 > memberSize) return 0;
    std::vector<uint8_t> sec;
    if (!readBlock(r, offBytes, 512, sec)) return 0;
    int sc = superblockHits(sec);
    if (offBytes + 1024 <= memberSize && readBlock(r, offBytes + 512, 512, sec) &&
        std::memcmp(sec.data(), "EFI PART", 8) == 0) {
        sc += 6;
    }
    if (offBytes + 1536 <= memberSize && readBlock(r, offBytes + 1024, 512, sec)) {
        if (sec[0x38] == 0x53 && sec[0x39] == 0xEF) sc += 6; // ext2/3/4
        if (sec[0] == 0x48 && (sec[1] == 0x2B || sec[1] == 0x58)) sc += 6; // HFS+
    }
    if (offBytes + 65536 + 512 <= memberSize && readBlock(r, offBytes + 65536, 512, sec) &&
        std::memcmp(sec.data() + 0x40, "_BHRfS_M", 8) == 0) {
        sc += 6; // Btrfs
    }
    return sc;
}

std::vector<size_t> identityOrder(size_t n) {
    std::vector<size_t> o(n);
    std::iota(o.begin(), o.end(), size_t{0});
    return o;
}

std::vector<DiskReader*> applyOrder(const std::vector<DiskReader*>& members,
                                    const std::vector<size_t>& order) {
    std::vector<DiskReader*> perm(order.size());
    for (size_t i = 0; i < order.size(); ++i) perm[i] = members[order[i]];
    return perm;
}

// Match N even members into N/2 mirror pairs using cached, entropy-filtered chunks.
// Works even when mirror members are scrambled / non-adjacent.
bool findMirrorPairs(const std::vector<DiskReader*>& members, uint64_t memberSize,
                     std::vector<std::pair<size_t, size_t>>& pairsOut, double& minConfOut) {
    pairsOut.clear();
    minConfOut = 0.0;
    const size_t n = members.size();
    if (n < 4 || (n % 2) != 0 || memberSize < kSector) return false;

    const uint32_t chunk =
        static_cast<uint32_t>(std::min<uint64_t>(kRaid1Chunk, (memberSize / kSector) * kSector));
    const size_t regions = static_cast<size_t>(memberSize / chunk);
    const size_t nSamples = std::min<size_t>(kMaxSamples, std::max<size_t>(regions, 1u));

    std::vector<std::vector<std::vector<uint8_t>>> cache(nSamples, std::vector<std::vector<uint8_t>>(n));
    std::vector<std::vector<uint8_t>> okRead(nSamples, std::vector<uint8_t>(n, 0));
    std::vector<std::vector<uint8_t>> isZero(nSamples, std::vector<uint8_t>(n, 1));
    std::vector<std::vector<uint8_t>> highEnt(nSamples, std::vector<uint8_t>(n, 0));

    for (size_t k = 0; k < nSamples; ++k) {
        const uint64_t off = (nSamples > 1)
            ? static_cast<uint64_t>(chunk) * ((regions - 1) * k / (nSamples - 1))
            : 0;
        for (size_t m = 0; m < n; ++m) {
            if (!readBlock(members[m], off, chunk, cache[k][m])) continue;
            okRead[k][m] = 1;
            isZero[k][m] = isAllZeroBytes(cache[k][m].data(), chunk) ? 1 : 0;
            if (!isZero[k][m]) {
                highEnt[k][m] = (math::calculateEntropy(cache[k][m].data(), chunk) > kMinSampleEntropy) ? 1 : 0;
            }
        }
    }

    auto scorePair = [&](size_t a, size_t b, double& conf) -> bool {
        size_t consistent = 0, total = 0;
        for (size_t k = 0; k < nSamples; ++k) {
            if (!okRead[k][a] || !okRead[k][b]) continue;
            if (isZero[k][a] && isZero[k][b]) continue;
            if (std::memcmp(cache[k][a].data(), cache[k][b].data(), chunk) == 0) {
                if (!highEnt[k][a]) continue;
                ++total;
                ++consistent;
            } else {
                ++total;
            }
        }
        if (total == 0) return false;
        conf = static_cast<double>(consistent) / static_cast<double>(total);
        return passesConfidence(conf, total, kRaid1Floor);
    };

    // Prefer already-adjacent pairs (0,1), (2,3), ... first when they all match.
    bool allAdj = true;
    double adjMin = 1.0;
    for (size_t p = 0; p < n; p += 2) {
        double c = 0.0;
        if (!scorePair(p, p + 1, c)) {
            allAdj = false;
            break;
        }
        adjMin = std::min(adjMin, c);
    }
    if (allAdj) {
        for (size_t p = 0; p < n; p += 2) pairsOut.push_back({p, p + 1});
        minConfOut = adjMin;
        return true;
    }

    // Otherwise compute full N x N mirror pair matrix and greedily match.
    struct CandPair {
        size_t a, b;
        double conf;
    };
    std::vector<CandPair> edges;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            double c = 0.0;
            if (scorePair(i, j, c)) edges.push_back({i, j, c});
        }
    }
    std::sort(edges.begin(), edges.end(), [](const CandPair& x, const CandPair& y) {
        return x.conf > y.conf;
    });
    std::vector<uint8_t> used(n, 0);
    double minC = 1.0;
    for (const auto& e : edges) {
        if (used[e.a] || used[e.b]) continue;
        used[e.a] = used[e.b] = 1;
        pairsOut.push_back({e.a, e.b});
        minC = std::min(minC, e.conf);
    }
    if (pairsOut.size() != n / 2) {
        pairsOut.clear();
        return false;
    }
    minConfOut = minC;
    return true;
}

} // namespace

bool tryMdadmGeometry(const std::vector<DiskReader*>& members, RaidGeometry& out);
bool tryImsmGeometry(const std::vector<DiskReader*>& members, RaidGeometry& out);
bool tryDdfGeometry(const std::vector<DiskReader*>& members, RaidGeometry& out);

bool detectRaidGeometry(const std::vector<DiskReader*>& members, RaidGeometry& out) {
    out = RaidGeometry{};
    const size_t n = members.size();
    if (n < 2 || n > 64) return false;
    for (const DiskReader* m : members) {
        if (!m) return false;
    }

    if (tryMdadmGeometry(members, out)) return true;
    if (tryImsmGeometry(members, out)) return true;
    if (tryDdfGeometry(members, out)) return true;

    uint64_t memberSize = UINT64_MAX;
    for (const DiskReader* m : members) memberSize = std::min<uint64_t>(memberSize, m->getDiskSize());
    if (memberSize == UINT64_MAX || memberSize < kSector) return false;

    // --- 1. RAID-1: all members byte-identical across informative samples ---
    {
        const uint32_t chunk =
            static_cast<uint32_t>(std::min<uint64_t>(kRaid1Chunk, (memberSize / kSector) * kSector));
        const size_t regions = static_cast<size_t>(memberSize / chunk);
        const size_t nSamples = std::min<size_t>(kMaxSamples, std::max<size_t>(regions, 1u));
        std::vector<std::vector<uint8_t>> bufs(n);
        size_t consistent = 0, total = 0, mismatches = 0;
        for (size_t k = 0; k < nSamples; ++k) {
            const uint64_t off = (nSamples > 1)
                ? static_cast<uint64_t>(chunk) * ((regions - 1) * k / (nSamples - 1))
                : 0;
            bool ok = true;
            for (size_t m = 0; m < n && ok; ++m) ok = readBlock(members[m], off, chunk, bufs[m]);
            if (!ok) continue;
            bool anyNonZero = false;
            for (size_t m = 0; m < n; ++m) {
                if (!isAllZeroBytes(bufs[m].data(), chunk)) {
                    anyNonZero = true;
                    break;
                }
            }
            if (!anyNonZero) continue; // skip all-zero chunks
            bool eq = true;
            for (size_t m = 1; m < n && eq; ++m) {
                eq = std::memcmp(bufs[0].data(), bufs[m].data(), chunk) == 0;
            }
            if (eq) {
                if (!blockHasEntropy(bufs[0].data(), chunk)) continue;
                ++total;
                ++consistent;
            } else {
                ++total;
                ++mismatches;
            }
        }
        if (total > 0) {
            const double conf = static_cast<double>(consistent) / static_cast<double>(total);
            if (passesConfidence(conf, total, kRaid1Floor)) {
                out = RaidGeometry{RaidLevel::RAID1, 0, 0, conf};
                out.memberOrder = identityOrder(n);
                return true;
            }
        }
        // Freshly formatted sparse mirror (e.g. FAT16 with 99% zero data clusters):
        // if zero mismatches occurred across the whole disk AND sector 0 is identical
        // across all members with entropy > 0.5 and a real filesystem boot signature,
        // accept as RAID-1 (all-zero disks and sparse RAID-0/JBOD still fail cleanly).
        if (mismatches == 0 && total < kTinySamples) {
            std::vector<std::vector<uint8_t>> sec0(n);
            bool ok = true;
            for (size_t m = 0; m < n && ok; ++m) ok = readBlock(members[m], 0, 512, sec0[m]);
            if (ok) {
                bool eq = true;
                for (size_t m = 1; m < n && eq; ++m) {
                    eq = std::memcmp(sec0[0].data(), sec0[m].data(), 512) == 0;
                }
                if (eq && blockHasEntropy(sec0[0].data(), 512) && superblockHits(sec0[0]) >= 4) {
                    out = RaidGeometry{RaidLevel::RAID1, 0, 0, 1.0, true};
                    out.memberOrder = identityOrder(n);
                    return true;
                }
            }
        }
    }

    // --- 2. RAID-10: analytical mirror-pair grouping + pair-order refinement ---
    // XOR of A,A,B,B is vacuously RAID-5 consistent, so when members partition
    // into mirror pairs, RAID-10 either confirms via FS signatures or returns false.
    {
        std::vector<std::pair<size_t, size_t>> pairs;
        double pairConf = 0.0;
        if (findMirrorPairs(members, memberSize, pairs, pairConf)) {
            const size_t numPairs = pairs.size();
            auto buildPairOrder = [&](const std::vector<size_t>& pOrd) {
                std::vector<size_t> order;
                order.reserve(n);
                for (size_t p : pOrd) {
                    order.push_back(pairs[p].first);
                    order.push_back(pairs[p].second);
                }
                return order;
            };

            bool have10 = false;
            RaidGeometry best10;
            int bestFs10 = 0;

            auto evalPairPerm = [&](const std::vector<size_t>& pOrd) {
                const auto order = buildPairOrder(pOrd);
                const auto perm = applyOrder(members, order);
                for (size_t sb : kStripeSizes) {
                    for (uint64_t offSectors : kDataOffsetSectors) {
                        const uint64_t offBytes = offSectors * kSector;
                        if (offBytes + sb > memberSize) continue;
                        RaidGeometry cand{RaidLevel::RAID10, sb, offSectors, pairConf};
                        const int fs = fsSignatureScore(perm, cand);
                        if (fs <= 0) continue;
                        cand.fsConfirmed = true;
                        cand.memberOrder = order;
                        if (!have10 || fs > bestFs10 ||
                            (fs == bestFs10 && (cand.blockSize < best10.blockSize ||
                             (cand.blockSize == best10.blockSize &&
                              cand.dataOffsetSectors < best10.dataOffsetSectors)))) {
                            best10 = std::move(cand);
                            bestFs10 = fs;
                            have10 = true;
                        }
                    }
                }
            };

            std::vector<size_t> pOrd = identityOrder(numPairs);
            if (numPairs <= 6) {
                do {
                    evalPairPerm(pOrd);
                } while (std::next_permutation(pOrd.begin(), pOrd.end()));
            } else {
                // Rotations + reverse + pairwise swap refinement for >12 disks.
                evalPairPerm(pOrd);
                for (size_t r = 1; r < numPairs; ++r) {
                    std::vector<size_t> rot(numPairs);
                    for (size_t i = 0; i < numPairs; ++i) rot[i] = (i + r) % numPairs;
                    evalPairPerm(rot);
                }
                std::vector<size_t> rev = pOrd;
                std::reverse(rev.begin(), rev.end());
                evalPairPerm(rev);
                if (have10) {
                    // Pairwise swap hill-climb on best pair order
                    std::vector<size_t> cur(numPairs);
                    for (size_t i = 0; i < numPairs; ++i) {
                        for (size_t j = 0; j < numPairs; ++j) {
                            if (pairs[j].first == best10.memberOrder[2 * i]) cur[i] = j;
                        }
                    }
                    bool improved = true;
                    while (improved) {
                        improved = false;
                        for (size_t i = 0; i < numPairs; ++i) {
                            for (size_t j = i + 1; j < numPairs; ++j) {
                                const int before = bestFs10;
                                std::swap(cur[i], cur[j]);
                                evalPairPerm(cur);
                                if (bestFs10 > before) {
                                    improved = true;
                                } else {
                                    std::swap(cur[i], cur[j]);
                                }
                            }
                        }
                    }
                }
            }
            if (have10) {
                out = std::move(best10);
                return true;
            }
            return false; // mirror pairs without FS: never misclassify as RAID-5
        }
    }

    // --- 3. RAID-1E (odd N >= 3, 2-copy near) ---
    {
        bool have1e = false;
        RaidGeometry best1e;
        int bestFs1e = 0;
        if (n >= 3 && (n % 2) == 1) {
            auto eval1ePerm = [&](const std::vector<size_t>& order) {
                const auto perm = applyOrder(members, order);
                for (size_t sb : kStripeSizes) {
                    for (uint64_t offSectors : kDataOffsetSectors) {
                        const uint64_t offBytes = offSectors * kSector;
                        double conf = 0.0;
                        if (!scoreRaid1eCopies(perm, memberSize, sb, offBytes, conf)) continue;
                        RaidGeometry cand{RaidLevel::RAID1E, sb, offSectors, conf};
                        const int fs = fsSignatureScore(perm, cand);
                        if (fs <= 0) continue;
                        cand.fsConfirmed = true;
                        cand.memberOrder = order;
                        if (!have1e || fs > bestFs1e ||
                            (fs == bestFs1e && (cand.blockSize < best1e.blockSize ||
                             (cand.blockSize == best1e.blockSize &&
                              cand.dataOffsetSectors < best1e.dataOffsetSectors)))) {
                            best1e = std::move(cand);
                            bestFs1e = fs;
                            have1e = true;
                        }
                    }
                }
            };
            auto ord = identityOrder(n);
            if (n <= 5) {
                do {
                    eval1ePerm(ord);
                } while (std::next_permutation(ord.begin(), ord.end()));
            } else {
                eval1ePerm(ord);
                for (size_t r = 1; r < n; ++r) {
                    std::vector<size_t> rot(n);
                    for (size_t i = 0; i < n; ++i) rot[i] = (i + r) % n;
                    eval1ePerm(rot);
                }
            }
            if (have1e) {
                out = std::move(best1e);
                return true;
            }
        }
    }

    // --- 4. Cached-stripe RAID-5 & RAID-6 parity scoring + permutation search ---
    struct Raid5SizeCand {
        size_t blockSize = 0;
        uint64_t dataOffsetSectors = 0;
        double confidence = 0.0;
    };
    struct Raid6Cand {
        size_t blockSize = 0;
        uint64_t dataOffsetSectors = 0;
        double confidence = 0.0;
        raid_layout::Raid5Algorithm algo = raid_layout::Raid5Algorithm::LeftSymmetric;
        std::vector<size_t> memberOrder;
    };
    struct CachedStripe {
        uint64_t si = 0;
        std::vector<std::vector<uint8_t>> blocks;
        bool xorZero = false;
    };

    std::vector<Raid5SizeCand> raid5Sizes;
    std::vector<Raid6Cand> raid6Cands;

    if (n >= 3) {
        for (size_t sb : kStripeSizes) {
            for (uint64_t offSectors : kDataOffsetSectors) {
                const uint64_t offBytes = offSectors * kSector;
                if (offBytes + sb > memberSize) continue;
                const uint64_t nStripes = (memberSize - offBytes) / sb;
                const size_t nSamples = static_cast<size_t>(std::min<uint64_t>(kMaxSamples, nStripes));
                if (nSamples < kTinySamples) continue;

                std::vector<CachedStripe> stripes;
                stripes.reserve(nSamples);
                size_t r5Hits = 0;
                size_t r5Total = 0;
                size_t r6Total = 0;

                for (size_t k = 0; k < nSamples; ++k) {
                    const uint64_t si = k * nStripes / nSamples;
                    const uint64_t off = offBytes + si * sb;
                    std::vector<std::vector<uint8_t>> blocks(n);
                    bool ok = true;
                    for (size_t m = 0; m < n && ok; ++m) {
                        ok = readBlock(members[m], off, static_cast<uint32_t>(sb), blocks[m]);
                    }
                    if (!ok) continue;

                    bool anyNonZero = false;
                    for (size_t m = 0; m < n; ++m) {
                        if (!isAllZeroBytes(blocks[m].data(), sb)) {
                            anyNonZero = true;
                            break;
                        }
                    }
                    if (!anyNonZero) continue; // filter all-zero stripes

                    const bool xZero = xorAllZero(blocks);
                    bool anyHighEnt = false;
                    for (size_t m = 0; m < n; ++m) {
                        if (blockHasEntropy(blocks[m].data(), sb)) {
                            anyHighEnt = true;
                            break;
                        }
                    }

                    // RAID-5: skip low-entropy positive XOR matches; count mismatches.
                    if (!xZero || anyHighEnt) {
                        ++r5Total;
                        if (xZero) ++r5Hits;
                    }

                    // RAID-6: Q != 0 breaks all-N XOR, so cache ALL non-zero stripes
                    // independently (low-entropy stripes are still cached when !anyHighEnt
                    // only as mismatches if needed, or skipped if low-entropy).
                    if (n >= 4 && anyHighEnt) {
                        ++r6Total;
                        stripes.push_back({si, std::move(blocks), xZero});
                    }
                }

                if (r5Total > 0) {
                    const double r5Conf = static_cast<double>(r5Hits) / static_cast<double>(r5Total);
                    if (passesConfidence(r5Conf, r5Total, kParityFloor)) {
                        raid5Sizes.push_back({sb, offSectors, r5Conf});
                    }
                }

                // Evaluate RAID-6 P+Q syndromes purely in-RAM on `stripes` across
                // full permutations (N <= 6) or rotations + pairwise swaps (N > 6).
                if (n >= 4 && r6Total >= kTinySamples && !stripes.empty()) {
                    const size_t minRequired = (r6Total < kMinSamples)
                        ? r6Total
                        : static_cast<size_t>(std::ceil(kParityFloor * static_cast<double>(r6Total) - 1e-12));
                    const size_t maxMisses = r6Total - minRequired;

                    auto scoreQDir = [&](const std::vector<size_t>& perm,
                                         raid_layout::Raid5Algorithm algo,
                                         bool earlyAbort) -> size_t {
                        size_t qHits = 0;
                        size_t misses = 0;
                        for (const auto& st : stripes) {
                            if (raid6QConsistentPerm(st.si, perm, st.blocks, algo)) {
                                ++qHits;
                            } else {
                                ++misses;
                                if (earlyAbort && misses > maxMisses) return 0;
                            }
                        }
                        return qHits;
                    };

                    static const raid_layout::Raid5Algorithm kQDirs[2] = {
                        raid_layout::Raid5Algorithm::LeftSymmetric,
                        raid_layout::Raid5Algorithm::RightSymmetric,
                    };

                    auto recordIfPassing = [&](const std::vector<size_t>& perm,
                                               raid_layout::Raid5Algorithm dirAlgo,
                                               size_t qHits) {
                        if (qHits == 0) return;
                        const double qConf = static_cast<double>(qHits) / static_cast<double>(r6Total);
                        if (!passesConfidence(qConf, r6Total, kParityFloor)) return;
                        raid6Cands.push_back({sb, offSectors, qConf, dirAlgo, perm});
                    };

                    if (n <= 6) {
                        std::vector<size_t> perm = identityOrder(n);
                        do {
                            for (auto dirAlgo : kQDirs) {
                                const size_t qHits = scoreQDir(perm, dirAlgo, true);
                                recordIfPassing(perm, dirAlgo, qHits);
                            }
                        } while (std::next_permutation(perm.begin(), perm.end()));
                    } else {
                        // Analytical rotation + reverse + greedy pairwise swap refinement for N > 6.
                        std::vector<std::vector<size_t>> seeds;
                        seeds.push_back(identityOrder(n));
                        for (size_t r = 1; r < n; ++r) {
                            std::vector<size_t> rot(n);
                            for (size_t i = 0; i < n; ++i) rot[i] = (i + r) % n;
                            seeds.push_back(std::move(rot));
                        }
                        {
                            auto rev = identityOrder(n);
                            std::reverse(rev.begin(), rev.end());
                            seeds.push_back(std::move(rev));
                        }
                        for (auto dirAlgo : kQDirs) {
                            std::vector<size_t> bestPerm = seeds[0];
                            size_t bestHits = 0;
                            for (const auto& seed : seeds) {
                                const size_t h = scoreQDir(seed, dirAlgo, false);
                                if (h > bestHits) {
                                    bestHits = h;
                                    bestPerm = seed;
                                }
                                recordIfPassing(seed, dirAlgo, h);
                            }
                            if (bestHits < minRequired) {
                                bool improved = true;
                                while (improved && bestHits < r6Total) {
                                    improved = false;
                                    for (size_t i = 0; i < n && !improved; ++i) {
                                        for (size_t j = i + 1; j < n; ++j) {
                                            std::swap(bestPerm[i], bestPerm[j]);
                                            const size_t h = scoreQDir(bestPerm, dirAlgo, false);
                                            if (h > bestHits) {
                                                bestHits = h;
                                                improved = true;
                                                break;
                                            }
                                            std::swap(bestPerm[i], bestPerm[j]);
                                        }
                                    }
                                }
                                recordIfPassing(bestPerm, dirAlgo, bestHits);
                            }
                        }
                    }
                }
            }
        }
    }

    // --- 5. Select winning RAID-6 geometry if Q-syndrome matched ---
    if (!raid6Cands.empty()) {
        RaidGeometry best;
        int bestFs = -1;
        int bestSig = -1000000;
        bool have = false;

        for (const auto& c : raid6Cands) {
            const auto perm = applyOrder(members, c.memberOrder);
            const bool isRight = (c.algo == raid_layout::Raid5Algorithm::RightSymmetric ||
                                  c.algo == raid_layout::Raid5Algorithm::RightAsymmetric);
            const raid_layout::Raid5Algorithm pairAlgos[2] = {
                isRight ? raid_layout::Raid5Algorithm::RightSymmetric
                        : raid_layout::Raid5Algorithm::LeftSymmetric,
                isRight ? raid_layout::Raid5Algorithm::RightAsymmetric
                        : raid_layout::Raid5Algorithm::LeftAsymmetric,
            };
            for (auto algo : pairAlgos) {
                RaidGeometry cand{RaidLevel::RAID6, c.blockSize, c.dataOffsetSectors, c.confidence};
                cand.raid5Algorithm = algo;
                cand.memberOrder = c.memberOrder;
                const int fs = fsSignatureScore(perm, cand);
                cand.fsConfirmed = fs > 0;
                const int sig = (fs == 0) ? signatureContinuityScore(perm, cand) : 0;

                bool better = false;
                if (!have) {
                    better = true;
                } else if (fs > bestFs) {
                    better = true;
                } else if (fs == bestFs) {
                    if (fs == 0 && sig > bestSig) {
                        better = true;
                    } else if (fs > 0 || sig == bestSig) {
                        if (cand.confidence > best.confidence) {
                            better = true;
                        } else if (cand.confidence == best.confidence) {
                            if (cand.blockSize > best.blockSize) {
                                better = true;
                            } else if (cand.blockSize == best.blockSize &&
                                       cand.dataOffsetSectors < best.dataOffsetSectors) {
                                better = true;
                            }
                        }
                    }
                }
                if (better) {
                    best = std::move(cand);
                    bestFs = fs;
                    bestSig = sig;
                    have = true;
                }
            }
        }
        if (have) {
            for (const auto& c : raid6Cands) {
                auto& sizes = best.parityStripeCandidates;
                if (std::find(sizes.begin(), sizes.end(), c.blockSize) == sizes.end()) {
                    sizes.push_back(c.blockSize);
                }
            }
            out = std::move(best);
            return true;
        }
    }

    // --- 6. Select winning RAID-5 geometry + permutation/algorithm refinement ---
    if (!raid5Sizes.empty()) {
        static const raid_layout::Raid5Algorithm kAllAlgos[4] = {
            raid_layout::Raid5Algorithm::LeftSymmetric,
            raid_layout::Raid5Algorithm::RightSymmetric,
            raid_layout::Raid5Algorithm::LeftAsymmetric,
            raid_layout::Raid5Algorithm::RightAsymmetric,
        };
        static const raid_layout::Raid5Algorithm kLeftAlgos[2] = {
            raid_layout::Raid5Algorithm::LeftSymmetric,
            raid_layout::Raid5Algorithm::LeftAsymmetric,
        };
        static const raid_layout::Raid5Algorithm kRightAlgos[2] = {
            raid_layout::Raid5Algorithm::RightSymmetric,
            raid_layout::Raid5Algorithm::RightAsymmetric,
        };

        RaidGeometry best;
        int bestFs = 0;
        bool haveFs = false;

        auto isIdentity = [](const std::vector<size_t>& ord) {
            for (size_t i = 0; i < ord.size(); ++i)
                if (ord[i] != i) return false;
            return true;
        };
        auto algoTieRank = [](raid_layout::Raid5Algorithm a) -> int {
            switch (a) {
            case raid_layout::Raid5Algorithm::LeftSymmetric: return 3;
            case raid_layout::Raid5Algorithm::LeftAsymmetric: return 2;
            case raid_layout::Raid5Algorithm::RightSymmetric: return 1;
            case raid_layout::Raid5Algorithm::RightAsymmetric: return 0;
            }
            return 0;
        };

        auto considerFs = [&](const RaidGeometry& cand, int fs) {
            if (fs <= 0) return;
            bool better = false;
            if (!haveFs || fs > bestFs) {
                better = true;
            } else if (fs == bestFs) {
                if (cand.blockSize > best.blockSize) {
                    better = true;
                } else if (cand.blockSize == best.blockSize) {
                    if (cand.dataOffsetSectors < best.dataOffsetSectors) {
                        better = true;
                    } else if (cand.dataOffsetSectors == best.dataOffsetSectors) {
                        const bool candId = isIdentity(cand.memberOrder);
                        const bool bestId = isIdentity(best.memberOrder);
                        if (candId != bestId) {
                            better = candId;
                        } else if (!candId && algoTieRank(cand.raid5Algorithm) > algoTieRank(best.raid5Algorithm)) {
                            better = true;
                        }
                    }
                }
            }
            if (better) {
                best = cand;
                best.fsConfirmed = true;
                bestFs = fs;
                haveFs = true;
            }
        };

        // Pre-compute disk-head superblock scores per distinct dataOffsetSectors.
        for (const auto& r5 : raid5Sizes) {
            const uint64_t offBytes = r5.dataOffsetSectors * kSector;
            std::vector<int> headScore(n, 0);
            bool anyHead = false;
            for (size_t d = 0; d < n; ++d) {
                headScore[d] = diskHeadSuperblockScore(members[d], offBytes, memberSize);
                if (headScore[d] > 0) anyHead = true;
            }

            if (n <= 6) {
                // Full permutation search (N! <= 720); prune to permutations that place
                // a superblock-bearing disk at logical block 0 (slot 0 for Left*, slot 1 for Right*).
                if (anyHead) {
                    std::vector<size_t> perm = identityOrder(n);
                    do {
                        const bool tryLeft = (n <= 4) || (headScore[perm[0]] > 0);
                        const bool tryRight = (n <= 4) || (headScore[perm[1]] > 0);
                        if (!tryLeft && !tryRight) continue;
                        const auto ordered = applyOrder(members, perm);
                        if (tryLeft) {
                            for (auto algo : kLeftAlgos) {
                                RaidGeometry cand{RaidLevel::RAID5, r5.blockSize, r5.dataOffsetSectors, r5.confidence};
                                cand.raid5Algorithm = algo;
                                cand.memberOrder = perm;
                                considerFs(cand, fsSignatureScore(ordered, cand));
                            }
                        }
                        if (tryRight) {
                            for (auto algo : kRightAlgos) {
                                RaidGeometry cand{RaidLevel::RAID5, r5.blockSize, r5.dataOffsetSectors, r5.confidence};
                                cand.raid5Algorithm = algo;
                                cand.memberOrder = perm;
                                considerFs(cand, fsSignatureScore(ordered, cand));
                            }
                        }
                    } while (std::next_permutation(perm.begin(), perm.end()));
                } else if (n <= 4) {
                    // Small N without head hit: still check FS on identity/rotations in case
                    // MBR/GPT/partition lives in a later stripe.
                    std::vector<size_t> perm = identityOrder(n);
                    do {
                        const auto ordered = applyOrder(members, perm);
                        for (auto algo : kAllAlgos) {
                            RaidGeometry cand{RaidLevel::RAID5, r5.blockSize, r5.dataOffsetSectors, r5.confidence};
                            cand.raid5Algorithm = algo;
                            cand.memberOrder = perm;
                            considerFs(cand, fsSignatureScore(ordered, cand));
                        }
                    } while (std::next_permutation(perm.begin(), perm.end()));
                }
            } else {
                // Analytical seed + greedy pairwise swap refinement for N > 6.
                std::vector<std::vector<size_t>> seeds;
                seeds.push_back(identityOrder(n));
                for (size_t r = 1; r < n; ++r) {
                    std::vector<size_t> rot(n);
                    for (size_t i = 0; i < n; ++i) rot[i] = (i + r) % n;
                    seeds.push_back(std::move(rot));
                }
                {
                    auto rev = identityOrder(n);
                    std::reverse(rev.begin(), rev.end());
                    seeds.push_back(std::move(rev));
                }
                for (auto algo : kAllAlgos) {
                    std::vector<size_t> localBest = seeds[0];
                    int localFs = -1;
                    for (const auto& seed : seeds) {
                        RaidGeometry cand{RaidLevel::RAID5, r5.blockSize, r5.dataOffsetSectors, r5.confidence};
                        cand.raid5Algorithm = algo;
                        cand.memberOrder = seed;
                        const int fs = fsSignatureScore(applyOrder(members, seed), cand);
                        considerFs(cand, fs);
                        if (fs > localFs) {
                            localFs = fs;
                            localBest = seed;
                        }
                    }
                    bool improved = true;
                    while (improved) {
                        improved = false;
                        for (size_t i = 0; i < n && !improved; ++i) {
                            for (size_t j = i + 1; j < n; ++j) {
                                std::swap(localBest[i], localBest[j]);
                                RaidGeometry cand{RaidLevel::RAID5, r5.blockSize, r5.dataOffsetSectors, r5.confidence};
                                cand.raid5Algorithm = algo;
                                cand.memberOrder = localBest;
                                const int fs = fsSignatureScore(applyOrder(members, localBest), cand);
                                considerFs(cand, fs);
                                if (fs > localFs) {
                                    localFs = fs;
                                    improved = true;
                                    break;
                                }
                                std::swap(localBest[i], localBest[j]);
                            }
                        }
                    }
                }
            }
        }

        if (!haveFs) {
            // No filesystem signature landed: pick highest confidence, then largest
            // stripe size, then smallest offset (mdadm default LeftSymmetric).
            const Raid5SizeCand* top = &raid5Sizes[0];
            for (const auto& c : raid5Sizes) {
                if (c.confidence > top->confidence ||
                    (c.confidence == top->confidence &&
                     (c.blockSize > top->blockSize ||
                      (c.blockSize == top->blockSize && c.dataOffsetSectors < top->dataOffsetSectors)))) {
                    top = &c;
                }
            }
            best = RaidGeometry{RaidLevel::RAID5, top->blockSize, top->dataOffsetSectors, top->confidence};
            best.raid5Algorithm = raid_layout::Raid5Algorithm::LeftSymmetric;
            best.memberOrder = identityOrder(n);
            best.fsConfirmed = false;

            // Vote on file-magic continuity across chunk boundaries on identity order first,
            // so identity ties keep identity order + LeftSymmetric convention.
            int bestSig = signatureContinuityScore(members, best);
            for (auto algo : kAllAlgos) {
                if (algo == best.raid5Algorithm) continue;
                RaidGeometry t = best;
                t.raid5Algorithm = algo;
                const int sc = signatureContinuityScore(members, t);
                if (sc > bestSig) {
                    bestSig = sc;
                    best.raid5Algorithm = algo;
                }
            }
            if (bestSig <= 0 && n <= 4) {
                std::vector<size_t> perm = identityOrder(n);
                while (std::next_permutation(perm.begin(), perm.end())) {
                    const auto ordered = applyOrder(members, perm);
                    for (auto algo : kAllAlgos) {
                        RaidGeometry t = best;
                        t.raid5Algorithm = algo;
                        t.memberOrder = perm;
                        const int sc = signatureContinuityScore(ordered, t);
                        if (sc > bestSig) {
                            bestSig = sc;
                            best = std::move(t);
                        }
                    }
                }
            }
        }

        for (const auto& c : raid5Sizes) {
            auto& sizes = best.parityStripeCandidates;
            if (std::find(sizes.begin(), sizes.end(), c.blockSize) == sizes.end()) {
                sizes.push_back(c.blockSize);
            }
        }
        out = std::move(best);
        return true;
    }

    return false;
}

bool detectRaidFromEvidencePaths(const std::vector<std::string>& paths, RaidGeometry& out) {
    out = RaidGeometry{};
    if (paths.size() < 2 || paths.size() > 16) return false;
    std::vector<std::shared_ptr<DiskReader>> holders;
    std::vector<DiskReader*> raw;
    holders.reserve(paths.size());
    raw.reserve(paths.size());
    for (const auto& p : paths) {
        if (!isEvidenceImagePath(p)) return false;
        auto r = std::make_shared<DiskReader>();
        if (!r->attachEvidenceImage(p)) return false;
        raw.push_back(r.get());
        holders.push_back(std::move(r));
    }
    return detectRaidGeometry(raw, out);
}

bool parseMdadmSuper1(const uint8_t* buf, size_t n, MdadmSuper1& out) {
    out = MdadmSuper1{};
    if (!buf || n < kSb1Size) return false;
    if (readLe32(buf) != kMdadmMagic) return false;
    if (readLe32(buf + 4) != 1) return false;
    const uint32_t maxDev = readLe32(buf + 220);
    if (maxDev == 0 || maxDev > 256) return false;
    const size_t need = kSb1Size + static_cast<size_t>(maxDev) * 2;
    if (n < need) return false;
    if (readLe32(buf + 216) != mdadmSb1Csum(buf, n, maxDev)) return false;

    const uint32_t raidDisks = readLe32(buf + 92);
    const uint32_t chunkSectors = readLe32(buf + 88);
    if (raidDisks < 1 || raidDisks > 16) return false;
    const int32_t level = static_cast<int32_t>(readLe32(buf + 72));
    const bool linear = level == -1;
    const bool mirrored = level == 1;
    if (linear || mirrored) {
        if (chunkSectors != 0 &&
            (chunkSectors > 2048 || (chunkSectors & (chunkSectors - 1)) != 0))
            return false;
    } else if (chunkSectors == 0 || chunkSectors > 2048 ||
               (chunkSectors & (chunkSectors - 1)) != 0) {
        return false;
    }

    out.level = level;
    out.kernelLayout = readLe32(buf + 76);
    out.chunkSectors = chunkSectors;
    out.raidDisks = raidDisks;
    out.sizeSectors = readLe64(buf + 80);
    out.dataOffsetSectors = readLe64(buf + 128);
    out.dataSizeSectors = readLe64(buf + 136);
    out.superOffsetSectors = readLe64(buf + 144);
    out.events = readLe64(buf + 200);
    out.featureMap = readLe32(buf + 8);
    out.devNumber = readLe32(buf + 160);
    std::memcpy(out.setUuid, buf + 16, 16);
    if (out.devNumber < maxDev) out.role = readLe16(buf + kSb1Size + out.devNumber * 2);
    return true;
}

bool readMdadmSuper1(DiskReader& reader, MdadmSuper1& out) {
    out = MdadmSuper1{};
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512;
    const uint64_t disk = reader.getDiskSize();
    auto tryAt = [&](uint64_t byteOff) -> bool {
        if (byteOff + 4096 > disk) return false;
        if ((byteOff % ss) != 0) return false;
        std::vector<uint8_t> buf(4096);
        const ReadResult res = reader.readSectors(byteOff, 4096, buf.data());
        if (!res.success || res.bytesRead < kSb1Size) return false;
        return parseMdadmSuper1(buf.data(), static_cast<size_t>(res.bytesRead), out);
    };
    if (tryAt(4096)) return true; // super-1.2
    if (tryAt(0)) return true;    // super-1.1
    // super-1.0: 8 KiB from end, 4 KiB aligned (mdadm super1.c case 0).
    const uint64_t dsize = disk / 512;
    if (dsize > 16) {
        const uint64_t offSec = (dsize - 16) & ~uint64_t{7};
        if (tryAt(offSec * 512)) return true;
    }
    return false;
}

std::vector<MdadmPartitionMember> detectMdArraysFromPartitions(DiskReader& reader) {
    std::vector<MdadmPartitionMember> out;
    if (!reader.isOpen()) return out;
    uint32_t ss = reader.getSectorSize();
    if (ss == 0) ss = 512;
    if (ss < 512) return out;
    const auto parts = collectRaidPartitionExtents(reader, ss);
    std::shared_ptr<DiskReader> parent(&reader, [](DiskReader*) {});
    for (const auto& part : parts) {
        if (part.startSector > UINT64_MAX / ss || part.sizeSectors > UINT64_MAX / ss) continue;
        const uint64_t off = part.startSector * ss;
        const uint64_t len = part.sizeSectors * ss;
        auto view = makeExtentReader(parent, off, len);
        if (!view) continue;
        MdadmSuper1 sb;
        if (!readMdadmSuper1(*view, sb)) continue;
        out.push_back({off, len, part.partitionIndex, sb});
    }
    return out;
}

namespace {

bool raidLevelFromMdadm(int32_t mdLevel, RaidLevel& out) {
    switch (mdLevel) {
    case -1: out = RaidLevel::JBOD; return true;
    case 0: out = RaidLevel::RAID0; return true;
    case 1: out = RaidLevel::RAID1; return true;
    case 5: out = RaidLevel::RAID5; return true;
    case 6: out = RaidLevel::RAID6; return true;
    case 10: out = RaidLevel::RAID10; return true;
    default: return false;
    }
}

struct ShrCandidate {
    size_t diskIndex = 0;
    MdadmPartitionMember part;
    std::shared_ptr<DiskReader> reader;
};

bool mdMemberDataLength(const MdadmPartitionMember& part, uint64_t& out) {
    out = 0;
    const MdadmSuper1& sb = part.super;
    if (sb.sizeSectors == 0 || sb.sizeSectors > UINT64_MAX / kSector ||
        sb.dataOffsetSectors > UINT64_MAX / kSector)
        return false;
    const uint64_t partitionSectors = part.partitionSizeBytes / kSector;
    if (sb.dataOffsetSectors >= partitionSectors) return false;
    if (sb.dataSizeSectors != 0 && sb.sizeSectors > sb.dataSizeSectors) return false;
    if (sb.sizeSectors > partitionSectors - sb.dataOffsetSectors) return false;
    out = sb.sizeSectors * kSector;
    return out != 0;
}

bool degradedSlotsTolerated(RaidLevel level, const std::vector<bool>& missing) {
    size_t missingCount = 0;
    for (bool m : missing) {
        if (m) ++missingCount;
    }
    switch (level) {
    case RaidLevel::RAID1:
        return missingCount < missing.size();
    case RaidLevel::RAID5:
        return missingCount <= 1;
    case RaidLevel::RAID6:
        return missingCount <= 2;
    case RaidLevel::RAID10:
        if ((missing.size() % 2) != 0) return false;
        for (size_t i = 0; i + 1 < missing.size(); i += 2) {
            if (missing[i] && missing[i + 1]) return false;
        }
        return true;
    case RaidLevel::RAID0:
    case RaidLevel::JBOD:
    case RaidLevel::RAID1E:
        return missingCount == 0;
    }
    return false;
}

} // namespace

std::vector<ShrMdArray> assembleShrMdArrays(const std::vector<DiskReader*>& disks) {
    std::vector<ShrMdArray> arrays;
    if (disks.empty() || disks.size() > 16) return arrays;

    std::vector<std::shared_ptr<DiskReader>> clones(disks.size());
    std::vector<ShrCandidate> candidates;
    for (size_t diskIndex = 0; diskIndex < disks.size(); ++diskIndex) {
        DiskReader* disk = disks[diskIndex];
        if (!disk || !disk->isOpen()) continue;
        const auto parts = detectMdArraysFromPartitions(*disk);
        if (parts.empty()) continue;
        auto clone = disk->clone();
        if (!clone) continue;
        clones[diskIndex] = std::shared_ptr<DiskReader>(std::move(clone));
        for (const auto& part : parts) {
            auto view = makeExtentReader(clones[diskIndex], part.partitionOffsetBytes,
                                         part.partitionSizeBytes);
            if (!view) continue;
            candidates.push_back({diskIndex, part, std::move(view)});
        }
    }
    if (candidates.empty()) return arrays;

    std::vector<std::vector<size_t>> groups;
    for (size_t i = 0; i < candidates.size(); ++i) {
        size_t group = groups.size();
        for (size_t g = 0; g < groups.size(); ++g) {
            const ShrCandidate& first = candidates[groups[g].front()];
            if (std::memcmp(first.part.super.setUuid, candidates[i].part.super.setUuid, 16) == 0) {
                group = g;
                break;
            }
        }
        if (group == groups.size()) groups.emplace_back();
        groups[group].push_back(i);
    }

    for (const auto& group : groups) {
        const MdadmSuper1& base = candidates[group.front()].part.super;
        RaidLevel level;
        if (!raidLevelFromMdadm(base.level, level)) continue;
        if ((base.featureMap & 4u) != 0) continue; // reshape in progress: geometry is transitional
        if (base.raidDisks < 1 || base.raidDisks > 16) continue;
        if (level != RaidLevel::RAID1 && level != RaidLevel::JBOD && base.raidDisks < 2) continue;
        if ((level == RaidLevel::RAID5 || level == RaidLevel::RAID6) && base.kernelLayout > 3) continue;
        if (level == RaidLevel::RAID5 && base.raidDisks < 3) continue;
        if (level == RaidLevel::RAID6 && base.raidDisks < 4) continue;
        if (level == RaidLevel::RAID10 && (base.raidDisks < 4 || (base.raidDisks % 2) != 0)) continue;
        if (level == RaidLevel::RAID10 && base.kernelLayout != 0) {
            const uint32_t nearCopies = base.kernelLayout & 0xFFu;
            const uint32_t farCopies = (base.kernelLayout >> 8) & 0xFFu;
            if (nearCopies != 2 || farCopies > 1) continue;
        }

        bool consistent = true;
        for (size_t index : group) {
            const MdadmSuper1& sb = candidates[index].part.super;
            if (sb.level != base.level || sb.kernelLayout != base.kernelLayout ||
                sb.chunkSectors != base.chunkSectors || sb.raidDisks != base.raidDisks ||
                sb.sizeSectors != base.sizeSectors) {
                consistent = false;
                break;
            }
        }
        if (!consistent) continue;

        std::vector<std::vector<size_t>> slotCandidates(base.raidDisks);
        bool badRole = false;
        for (size_t index : group) {
            const uint16_t role = candidates[index].part.super.role;
            if (role == 0xffffu || role == 0xfffeu) continue; // spare/faulty slots carry no data role
            if (role >= base.raidDisks) {
                badRole = true;
                break;
            }
            slotCandidates[role].push_back(index);
        }
        if (badRole) continue;

        std::vector<int> slots(base.raidDisks, -1);
        bool ambiguous = false;
        for (size_t slot = 0; slot < slotCandidates.size(); ++slot) {
            const auto& choices = slotCandidates[slot];
            if (choices.empty()) continue;
            size_t best = choices.front();
            bool tied = false;
            for (size_t index : choices) {
                const uint64_t events = candidates[index].part.super.events;
                const uint64_t bestEvents = candidates[best].part.super.events;
                if (events > bestEvents) {
                    best = index;
                    tied = false;
                } else if (events == bestEvents && index != best) {
                    tied = true;
                }
            }
            if (tied) {
                ambiguous = true;
                break;
            }
            slots[slot] = static_cast<int>(best);
        }
        if (ambiguous) continue;

        std::vector<bool> missing(base.raidDisks, false);
        std::vector<uint64_t> offsets(base.raidDisks, 0);
        std::vector<uint64_t> lengths(base.raidDisks, 0);
        bool offsetsDiffer = false;
        bool haveOffset = false;
        uint64_t firstOffset = 0;
        bool badExtent = false;
        for (size_t slot = 0; slot < slots.size(); ++slot) {
            missing[slot] = slots[slot] < 0;
            if (missing[slot]) continue;
            const ShrCandidate& candidate = candidates[static_cast<size_t>(slots[slot])];
            uint64_t length = 0;
            if (!mdMemberDataLength(candidate.part, length)) {
                badExtent = true;
                break;
            }
            const uint64_t offset = candidate.part.super.dataOffsetSectors * kSector;
            offsets[slot] = offset;
            lengths[slot] = length;
            if (!haveOffset) {
                firstOffset = offset;
                haveOffset = true;
            } else if (offset != firstOffset) {
                offsetsDiffer = true;
            }
        }
        if (badExtent) continue;
        const size_t missingCount = static_cast<size_t>(
            std::count(missing.begin(), missing.end(), true));
        if (missingCount == base.raidDisks || !degradedSlotsTolerated(level, missing)) continue;
        if (missingCount != 0 && offsetsDiffer) continue;

        if (missingCount != 0) {
            const uint64_t length = base.sizeSectors * kSector;
            if (firstOffset > UINT64_MAX - length) continue;
            for (size_t slot = 0; slot < slots.size(); ++slot) {
                if (!missing[slot]) continue;
                offsets[slot] = firstOffset;
                lengths[slot] = length;
            }
        }

        std::vector<std::shared_ptr<DiskReader>> readers(base.raidDisks);
        std::vector<ShrMdMember> outMembers(base.raidDisks);
        for (size_t slot = 0; slot < slots.size(); ++slot) {
            if (slots[slot] >= 0) {
                const ShrCandidate& candidate = candidates[static_cast<size_t>(slots[slot])];
                readers[slot] = candidate.reader;
                outMembers[slot].diskIndex = candidate.diskIndex;
                outMembers[slot].partition = candidate.part;
            } else {
                auto zero = std::make_shared<DiskReader>();
                zero->attachZeroVolume(offsets[slot] + lengths[slot], 512);
                readers[slot] = std::move(zero);
                outMembers[slot].diskIndex = static_cast<size_t>(-1);
                outMembers[slot].missing = true;
            }
        }

        const size_t stripe = static_cast<size_t>(base.chunkSectors) * static_cast<size_t>(kSector);
        const size_t blockSize = (level == RaidLevel::RAID1 || level == RaidLevel::JBOD) ? 0 : stripe;
        // A one-member RAID1 is byte-identical to a one-member concatenation;
        // VirtualRaid only permits singleton JBOD members.
        const RaidLevel backendLevel =
            (level == RaidLevel::RAID1 && base.raidDisks == 1) ? RaidLevel::JBOD : level;
        try {
            auto volume = std::make_shared<VirtualRaid>(
                backendLevel, std::move(readers), blockSize, 0, raid5AlgoFromMdadmLayout(base.kernelLayout),
                std::move(offsets), std::move(lengths));
            for (size_t slot = 0; slot < missing.size(); ++slot) {
                if (missing[slot]) volume->fail_disk(slot);
            }
            auto assembled = std::make_shared<DiskReader>();
            assembled->setRaidBackend(std::move(volume));

            ShrMdArray array;
            array.geometry.level = level;
            array.geometry.blockSize = blockSize;
            array.geometry.dataOffsetSectors = base.dataOffsetSectors;
            array.geometry.confidence = 1.0;
            if (level == RaidLevel::RAID5 || level == RaidLevel::RAID6)
                array.geometry.raid5Algorithm = raid5AlgoFromMdadmLayout(base.kernelLayout);
            array.members = std::move(outMembers);
            array.reader = std::move(assembled);
            arrays.push_back(std::move(array));
        } catch (...) {
            continue;
        }
    }
    return arrays;
}

std::shared_ptr<VirtualRaid> assembleShrFromOpenDisks(const std::vector<DiskReader*>& disks) {
    const auto arrays = assembleShrMdArrays(disks);
    if (arrays.empty()) return nullptr;

    struct MetadataSource {
        std::vector<Lvm2LinearLv> lvs;
    };
    std::vector<Lvm2PvDevice> pvs;
    std::vector<MetadataSource> metadata;
    for (const auto& array : arrays) {
        if (!array.reader || !array.reader->isOpen()) continue;
        Lvm2Pv pv;
        if (!readLvm2Pv(*array.reader, 0, pv)) continue;
        pvs.push_back({array.reader, 0});
        MetadataSource source;
        if (listLvm2LinearLvs(*array.reader, 0, source.lvs) && !source.lvs.empty())
            metadata.push_back(std::move(source));
    }
    if (pvs.empty()) return nullptr;

    for (const auto& source : metadata) {
        for (const auto& lv : source.lvs) {
            if (lv.name == "syno_vg_reserved_area") continue; // DSM pool metadata, not a user volume
            if (lv.linearSegments.empty()) continue;
            auto volume = assembleLvmLinearLv(pvs, lv);
            if (volume) return volume;
        }
    }
    return nullptr;
}

std::shared_ptr<VirtualRaid> assembleShrFromEvidencePaths(const std::vector<std::string>& paths) {
    if (paths.empty() || paths.size() > 16) return nullptr;
    std::vector<std::shared_ptr<DiskReader>> owned;
    std::vector<DiskReader*> raw;
    owned.reserve(paths.size());
    raw.reserve(paths.size());
    for (const auto& path : paths) {
        if (path.size() > 4096 || !isEvidenceImagePath(path)) return nullptr;
        auto reader = std::make_shared<DiskReader>();
        std::string err;
        if (!reader->attachEvidenceImage(path, &err)) return nullptr;
        raw.push_back(reader.get());
        owned.push_back(std::move(reader));
    }
    return assembleShrFromOpenDisks(raw);
}

raid_layout::Raid5Algorithm raid5AlgoFromMdadmLayout(uint32_t kernelLayout) {
    // drivers/md/raid5.c ALGORITHM_* — not our Raid5Algorithm numbering.
    switch (kernelLayout) {
    case 0: return raid_layout::Raid5Algorithm::LeftAsymmetric;
    case 1: return raid_layout::Raid5Algorithm::RightAsymmetric;
    case 2: return raid_layout::Raid5Algorithm::LeftSymmetric;
    case 3: return raid_layout::Raid5Algorithm::RightSymmetric;
    default: return raid_layout::Raid5Algorithm::LeftAsymmetric;
    }
}

bool tryMdadmGeometry(const std::vector<DiskReader*>& members, RaidGeometry& out) {
    out = RaidGeometry{};
    if (members.size() < 2 || members.size() > 16) return false;
    std::vector<MdadmSuper1> sbs;
    sbs.reserve(members.size());
    for (DiskReader* m : members) {
        if (!m) return false;
        MdadmSuper1 sb;
        if (!readMdadmSuper1(*m, sb)) return false;
        sbs.push_back(sb);
    }
    const MdadmSuper1& a = sbs[0];
    if (a.raidDisks != members.size()) return false;
    for (const auto& s : sbs) {
        if (s.level != a.level || s.kernelLayout != a.kernelLayout ||
            s.chunkSectors != a.chunkSectors || s.raidDisks != a.raidDisks ||
            s.dataOffsetSectors != a.dataOffsetSectors ||
            std::memcmp(s.setUuid, a.setUuid, 16) != 0)
            return false;
    }
    RaidLevel level;
    if (!raidLevelFromMdadm(a.level, level)) return false;
    if ((level == RaidLevel::RAID5 || level == RaidLevel::RAID6) && a.kernelLayout > 3) return false;
    if (level == RaidLevel::RAID5 && members.size() < 3) return false;
    if (level == RaidLevel::RAID6 && members.size() < 4) return false;
    if (level == RaidLevel::RAID10 && (members.size() < 4 || (members.size() % 2) != 0))
        return false;
    // VirtualRaid::read_raid10 implements near-2 (n2); refuse far/offset or !=2 copies.
    if (level == RaidLevel::RAID10 && a.kernelLayout != 0) {
        const uint32_t nearCopies = a.kernelLayout & 0xFFu;
        const uint32_t farCopies = (a.kernelLayout >> 8) & 0xFFu;
        if (nearCopies != 2 || farCopies > 1) return false;
    }

    std::vector<size_t> order(members.size(), static_cast<size_t>(-1));
    std::vector<uint8_t> used(members.size(), 0);
    for (size_t i = 0; i < sbs.size(); ++i) {
        const uint16_t role = sbs[i].role;
        if (role >= members.size() || used[role]) return false;
        used[role] = 1;
        order[role] = i;
    }
    for (size_t slot : order)
        if (slot == static_cast<size_t>(-1)) return false;

    const uint64_t offBytes = a.dataOffsetSectors * kSector;
    for (DiskReader* m : members) {
        if (!m || m->getDiskSize() <= offBytes) return false;
    }
    const size_t stripe = static_cast<size_t>(a.chunkSectors) * static_cast<size_t>(kSector);
    if (level != RaidLevel::RAID1 && level != RaidLevel::JBOD) {
        const uint64_t memberSize = members[0]->getDiskSize();
        if (stripe == 0 || offBytes + stripe > memberSize) return false;
    }

    out.level = level;
    out.blockSize = (level == RaidLevel::RAID1 || level == RaidLevel::JBOD) ? 0 : stripe;
    out.dataOffsetSectors = a.dataOffsetSectors;
    out.confidence = 1.0;
    if (level == RaidLevel::RAID5 || level == RaidLevel::RAID6)
        out.raid5Algorithm = raid5AlgoFromMdadmLayout(a.kernelLayout);
    out.memberOrder = std::move(order);
    return true;
}

bool parseImsmSuper(const uint8_t* buf, size_t n, ImsmSuper& out) {
    out = ImsmSuper{};
    if (!buf || n < 264) return false;
    if (std::memcmp(buf, "Intel Raid ISM Cfg Sig. ", 24) != 0) return false;
    const uint32_t mpbSize = readLe32(buf + 36);
    if (mpbSize < 264 || mpbSize > n || (mpbSize % 4) != 0 || mpbSize > 4096) return false;
    uint32_t sum = 0;
    for (uint32_t i = 0; i < mpbSize; i += 4) {
        if (i == 32) continue;
        sum += readLe32(buf + i);
    }
    if (sum != readLe32(buf + 32)) return false;

    const uint8_t numDisks = buf[56];
    const uint8_t numDevs = buf[57];
    if (numDisks < 2 || numDisks > 16 || numDevs == 0) return false;
    const size_t disksEnd = 216 + static_cast<size_t>(numDisks) * 48;
    const size_t mapOff = disksEnd + 112;
    if (mpbSize < mapOff + 52) return false;
    if (buf[disksEnd + 88] != 0) return false; // migr_state: skip in-flight reshape
    const uint8_t nmem = buf[mapOff + 16];
    if (nmem < 2 || nmem > numDisks) return false;
    const size_t mapBytes = 52 + 4 * (static_cast<size_t>(nmem) - 1);
    if (mpbSize < mapOff + mapBytes) return false;

    const uint8_t level = buf[mapOff + 15];
    if (level != 0 && level != 1 && level != 5 && level != 10) return false;
    const uint16_t strip = readLe16(buf + mapOff + 12);
    if (strip == 0 || strip > 2048 || (strip & (strip - 1)) != 0) return false;

    out.familyNum = readLe32(buf + 40);
    out.numDisks = numDisks;
    out.numRaidDevs = numDevs;
    out.level = level;
    if (level == 1 && nmem != 2) out.level = 10; // mdadm get_imsm_raid_level
    out.chunkSectors = strip;
    out.dataOffsetSectors = readLe32(buf + mapOff) |
                            (static_cast<uint64_t>(readLe32(buf + mapOff + 20)) << 32);
    out.numMembers = nmem;
    out.diskOrd.resize(nmem);
    for (uint8_t s = 0; s < nmem; ++s)
        out.diskOrd[s] = readLe32(buf + mapOff + 48 + static_cast<size_t>(s) * 4) & 0x00FFFFFFu;
    return true;
}

bool readImsmSuper(DiskReader& reader, ImsmSuper& out) {
    out = ImsmSuper{};
    const uint64_t disk = reader.getDiskSize();
    if (disk < 2048) return false;
    std::vector<uint8_t> buf(4096, 0);
    const ReadResult res = reader.readBytes(disk - 1024, 512, buf.data());
    if (!res.success || res.bytesRead < 512) return false;
    if (std::memcmp(buf.data(), "Intel Raid ISM Cfg Sig. ", 24) != 0) return false;
    const uint32_t mpbSize = readLe32(buf.data() + 36);
    if (mpbSize > 4096 || mpbSize < 264) return false;
    if (mpbSize > 512) {
        const uint32_t totalSec = (mpbSize + 511) / 512;
        const uint32_t extra = totalSec - 1;
        const uint64_t extOff = disk - 512ull * (2 + extra);
        const uint32_t extraBytes = extra * 512;
        if (extOff + extraBytes > disk || extraBytes + 512 > buf.size()) return false;
        const ReadResult r2 = reader.readBytes(extOff, extraBytes, buf.data() + 512);
        if (!r2.success || r2.bytesRead < extraBytes) return false;
    }
    return parseImsmSuper(buf.data(), buf.size(), out);
}

bool tryImsmGeometry(const std::vector<DiskReader*>& members, RaidGeometry& out) {
    out = RaidGeometry{};
    if (members.size() < 2 || members.size() > 16) return false;
    std::vector<ImsmSuper> sbs;
    sbs.reserve(members.size());
    for (DiskReader* m : members) {
        if (!m) return false;
        ImsmSuper sb;
        if (!readImsmSuper(*m, sb)) return false;
        sbs.push_back(std::move(sb));
    }
    const ImsmSuper& a = sbs[0];
    if (a.numMembers != members.size()) return false;
    for (const auto& s : sbs) {
        if (s.familyNum != a.familyNum || s.level != a.level ||
            s.chunkSectors != a.chunkSectors || s.numMembers != a.numMembers ||
            s.dataOffsetSectors != a.dataOffsetSectors)
            return false;
    }
    RaidLevel level;
    switch (a.level) {
    case 0: level = RaidLevel::RAID0; break;
    case 1: level = RaidLevel::RAID1; break;
    case 5: level = RaidLevel::RAID5; break;
    case 10: level = RaidLevel::RAID10; break;
    default: return false;
    }
    if (level == RaidLevel::RAID5 && members.size() < 3) return false;
    if (level == RaidLevel::RAID10 && (members.size() < 4 || (members.size() % 2) != 0))
        return false;

    const uint64_t memberSize = members[0]->getDiskSize();
    const uint64_t offBytes = a.dataOffsetSectors * kSector;
    const size_t stripe = static_cast<size_t>(a.chunkSectors) * static_cast<size_t>(kSector);
    if (level != RaidLevel::RAID1) {
        if (stripe == 0 || offBytes + stripe > memberSize) return false;
    }

    out.level = level;
    out.blockSize = (level == RaidLevel::RAID1) ? 0 : stripe;
    out.dataOffsetSectors = a.dataOffsetSectors;
    out.confidence = 1.0;
    if (level == RaidLevel::RAID5)
        out.raid5Algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric;
    if (a.diskOrd.size() != members.size()) return false;
    std::vector<size_t> order(members.size());
    std::vector<uint8_t> seen(members.size(), 0);
    for (size_t i = 0; i < members.size(); ++i) {
        const uint32_t d = a.diskOrd[i];
        if (d >= members.size() || seen[d]) return false;
        seen[d] = 1;
        order[i] = static_cast<size_t>(d);
    }
    out.memberOrder = std::move(order);
    return true;
}

bool parseDdfHeader(const uint8_t* buf, size_t n, DdfHeader& out) {
    out = DdfHeader{};
    if (!buf || n < 512) return false;
    if (readBe32(buf) != 0xDE11DE11u) return false;
    if (!ddfCrcOk(buf, 512)) return false;
    out.primaryLba = readBe64(buf + 96);
    out.configSectionOffset = readBe32(buf + 188);
    out.configSectionLength = readBe32(buf + 192);
    out.type = buf[112];
    std::memcpy(out.guid, buf + 8, 24);
    return true;
}

bool parseDdfVd(const uint8_t* buf, size_t n, DdfSuper& out) {
    out = DdfSuper{};
    if (!buf || n < 512) return false;
    if (readBe32(buf) != 0xEEEEEEEEu) return false;
    if (!ddfCrcOk(buf, n)) return false;
    const uint16_t nmem = readBe16(buf + 64);
    const uint8_t chunkShift = buf[66];
    const uint8_t prl = buf[67];
    if (nmem < 2 || nmem > 16 || chunkShift > 12) return false;
    switch (prl) {
    case 0: out.level = 0; break;
    case 1: out.level = 1; break;
    case 5: out.level = 5; break;
    case 6: out.level = 6; break;
    case 0x11: out.level = 10; break;
    default: return false;
    }
    out.rlq = buf[68];
    out.chunkSectors = 1u << chunkShift;
    out.numMembers = nmem;
    std::memcpy(out.guid, buf + 8, 24);
    return true;
}

namespace {

struct DdfMemberInfo {
    DdfSuper super;
    uint32_t selfPdRef = 0xFFFFFFFFu;
    std::vector<uint32_t> vdPhysRefs;   // phys_refnum[0..numMembers-1] (0xFFFFFFFF if unset)
    std::vector<uint64_t> vdLbaOffsets; // lba_offset[0..numMembers-1] (UINT64_MAX if unset)
};

bool readDdfMemberInfo(DiskReader& reader, DdfMemberInfo& out) {
    out = DdfMemberInfo{};
    const uint64_t disk = reader.getDiskSize();
    if (disk < 4 * kSector || (disk % kSector) != 0) return false;
    std::vector<uint8_t> primBuf(512, 0);
    const ReadResult anchorRes = reader.readBytes(disk - kSector, 512, primBuf.data());
    if (!anchorRes.success || anchorRes.bytesRead < 512) return false;
    DdfHeader anchor;
    if (!parseDdfHeader(primBuf.data(), 512, anchor)) return false;
    const uint64_t lastLba = disk / kSector - 1;
    DdfHeader primary = anchor;
    if (anchor.type != 1) {
        if (anchor.primaryLba > lastLba || anchor.primaryLba == lastLba) return false;
        const ReadResult pRes = reader.readBytes(anchor.primaryLba * kSector, 512, primBuf.data());
        if (!pRes.success || pRes.bytesRead < 512) return false;
        if (!parseDdfHeader(primBuf.data(), 512, primary)) return false;
    }
    if (primary.type != 1 && primary.type != 2) return false;
    if (primary.configSectionLength == 0 || primary.configSectionLength > 1024) return false;

    // Configuration_Record_Length (@122) and Max_Primary_Element_Entries (@124) per SNIA DDF 2.0.
    uint16_t cfgRecLen = readBe16(primBuf.data() + 122);
    if (cfgRecLen == 0 || cfgRecLen == 0xFFFFu) cfgRecLen = 1;
    if (cfgRecLen > 16) return false;
    uint16_t mppe = readBe16(primBuf.data() + 124);
    if (mppe == 0 || mppe == 0xFFFFu) mppe = (cfgRecLen == 1) ? 8u : 0u;

    const uint64_t cfgLba = primary.primaryLba + primary.configSectionOffset;
    if (cfgLba > lastLba || static_cast<uint64_t>(cfgRecLen) > lastLba - cfgLba + 1) return false;
    const size_t vdBytes = static_cast<size_t>(cfgRecLen) * static_cast<size_t>(kSector);
    std::vector<uint8_t> vdBuf(vdBytes, 0);
    const ReadResult cRes = reader.readBytes(cfgLba * kSector, static_cast<uint32_t>(vdBytes), vdBuf.data());
    if (!cRes.success || cRes.bytesRead < vdBytes) return false;
    if (!parseDdfVd(vdBuf.data(), vdBytes, out.super)) return false;

    // Extract Physical_Disk_Sequence (offset 384, 4B BE each) and Starting_LBA
    // (offset 384 + 4*mppe, 8B BE each) per SNIA DDF 2.0 / mdadm super-ddf.c.
    if (mppe >= out.super.numMembers &&
        384u + static_cast<size_t>(mppe) * 12u <= vdBytes) {
        const size_t refBase = 384u;
        const size_t lbaBase = refBase + static_cast<size_t>(mppe) * 4u;
        out.vdPhysRefs.resize(out.super.numMembers, 0xFFFFFFFFu);
        out.vdLbaOffsets.resize(out.super.numMembers, UINT64_MAX);
        for (uint32_t i = 0; i < out.super.numMembers; ++i) {
            out.vdPhysRefs[i] = readBe32(vdBuf.data() + refBase + static_cast<size_t>(i) * 4u);
            out.vdLbaOffsets[i] = readBe64(vdBuf.data() + lbaBase + static_cast<size_t>(i) * 8u);
        }
    }

    // Physical Disk Data (PDD, signature 0x33333333) at primaryLba + pdd_section (@196).
    const uint32_t pddOff = readBe32(primBuf.data() + 196);
    const uint32_t pddLen = readBe32(primBuf.data() + 200);
    if (pddOff != 0xFFFFFFFFu && pddLen > 0 && pddLen != 0xFFFFFFFFu && pddLen <= 1024) {
        if (primary.primaryLba <= lastLba && pddOff <= lastLba - primary.primaryLba) {
            uint8_t pddBuf[512]{};
            const ReadResult dRes = reader.readBytes((primary.primaryLba + pddOff) * kSector, 512, pddBuf);
            if (dRes.success && dRes.bytesRead >= 512 &&
                readBe32(pddBuf) == 0x33333333u && ddfCrcOk(pddBuf, 512)) {
                out.selfPdRef = readBe32(pddBuf + 32);
            }
        }
    }
    return true;
}

} // namespace

bool readDdfSuper(DiskReader& reader, DdfSuper& out) {
    DdfMemberInfo info;
    if (!readDdfMemberInfo(reader, info)) {
        out = DdfSuper{};
        return false;
    }
    out = info.super;
    return true;
}

bool tryDdfGeometry(const std::vector<DiskReader*>& members, RaidGeometry& out) {
    out = RaidGeometry{};
    if (members.size() < 2 || members.size() > 16) return false;
    std::vector<DdfMemberInfo> infos;
    infos.reserve(members.size());
    for (DiskReader* m : members) {
        if (!m) return false;
        DdfMemberInfo info;
        if (!readDdfMemberInfo(*m, info)) return false;
        infos.push_back(std::move(info));
    }
    const DdfSuper& a = infos[0].super;
    if (a.numMembers != members.size()) return false;
    for (const auto& info : infos) {
        const DdfSuper& s = info.super;
        if (s.level != a.level || s.rlq != a.rlq || s.chunkSectors != a.chunkSectors ||
            s.numMembers != a.numMembers || std::memcmp(s.guid, a.guid, 24) != 0)
            return false;
    }
    RaidLevel level;
    switch (a.level) {
    case 0: level = RaidLevel::RAID0; break;
    case 1: level = RaidLevel::RAID1; break;
    case 5: level = RaidLevel::RAID5; break;
    case 6: level = RaidLevel::RAID6; break;
    case 10: level = RaidLevel::RAID10; break;
    default: return false;
    }
    if (level == RaidLevel::RAID5 && members.size() < 3) return false;
    if (level == RaidLevel::RAID6 && members.size() < 4) return false;
    if (level == RaidLevel::RAID10 && (members.size() < 4 || (members.size() % 2) != 0))
        return false;

    // Honor SNIA DDF RLQ algorithm for both RAID-5 and RAID-6.
    raid_layout::Raid5Algorithm r5 = raid_layout::Raid5Algorithm::LeftAsymmetric;
    if (level == RaidLevel::RAID5) {
        uint32_t kernelLayout = 0xFFFFFFFFu;
        switch (a.rlq) {
        case 0: kernelLayout = 1; break; // DDF_RAID5_0_RESTART -> RIGHT_ASYM
        case 2: kernelLayout = 0; break; // DDF_RAID5_N_RESTART -> LEFT_ASYM
        case 3: kernelLayout = 2; break; // DDF_RAID5_N_CONTINUE -> LEFT_SYM
        default: return false;
        }
        r5 = raid5AlgoFromMdadmLayout(kernelLayout);
    } else if (level == RaidLevel::RAID6) {
        uint32_t kernelLayout = 0xFFFFFFFFu;
        switch (a.rlq) {
        case 0:
        case 1: kernelLayout = 1; break; // DDF_RAID6_0_RESTART -> RIGHT_ASYM
        case 2: kernelLayout = 0; break; // DDF_RAID6_N_RESTART -> LEFT_ASYM
        case 3: kernelLayout = 2; break; // DDF_RAID6_N_CONTINUE -> LEFT_SYM
        default: return false;
        }
        r5 = raid5AlgoFromMdadmLayout(kernelLayout);
    }

    // Honor VD member ordering when Physical_Disk_Sequence and per-disk PDD references exist.
    std::vector<size_t> order(members.size());
    bool haveVdRefs = (infos[0].vdPhysRefs.size() == members.size());
    if (haveVdRefs) {
        for (uint32_t ref : infos[0].vdPhysRefs) {
            if (ref == 0xFFFFFFFFu) {
                haveVdRefs = false;
                break;
            }
        }
    }
    bool allHaveSelfRef = true;
    for (const auto& info : infos) {
        if (info.selfPdRef == 0xFFFFFFFFu) {
            allHaveSelfRef = false;
            break;
        }
    }
    if (haveVdRefs && allHaveSelfRef) {
        std::vector<uint8_t> used(members.size(), 0);
        for (size_t slot = 0; slot < members.size(); ++slot) {
            const uint32_t wantRef = infos[0].vdPhysRefs[slot];
            size_t found = members.size();
            for (size_t m = 0; m < members.size(); ++m) {
                if (infos[m].selfPdRef == wantRef) {
                    found = m;
                    break;
                }
            }
            if (found >= members.size() || used[found]) return false;
            used[found] = 1;
            order[slot] = found;
        }
    } else {
        for (size_t i = 0; i < members.size(); ++i) order[i] = i;
    }

    // Honor Starting_LBA from VDCR lba_offset[] when populated (!= UINT64_MAX).
    uint64_t startingLba = 0;
    if (infos[0].vdLbaOffsets.size() == members.size()) {
        bool haveLba = false;
        for (size_t slot = 0; slot < members.size(); ++slot) {
            const uint64_t lba = infos[0].vdLbaOffsets[slot];
            if (lba == UINT64_MAX) continue;
            if (!haveLba) {
                startingLba = lba;
                haveLba = true;
            } else if (lba != startingLba) {
                return false;
            }
        }
    }

    if (startingLba > UINT64_MAX / kSector) return false;
    const uint64_t offBytes = startingLba * kSector;
    uint64_t minMemberSize = UINT64_MAX;
    for (DiskReader* m : members) {
        minMemberSize = std::min<uint64_t>(minMemberSize, m->getDiskSize());
    }
    const size_t stripe = static_cast<size_t>(a.chunkSectors) * static_cast<size_t>(kSector);
    if (offBytes >= minMemberSize) return false;
    if (level != RaidLevel::RAID1) {
        if (stripe == 0 || stripe > minMemberSize - offBytes) return false;
    }

    out.level = level;
    out.blockSize = (level == RaidLevel::RAID1) ? 0 : stripe;
    out.dataOffsetSectors = startingLba;
    out.confidence = 1.0;
    if (level == RaidLevel::RAID5 || level == RaidLevel::RAID6) out.raid5Algorithm = r5;
    out.memberOrder = std::move(order);
    return true;
}

} // namespace byteback
