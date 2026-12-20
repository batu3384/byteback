#include "fs/volume_identity.h"
#include "fs/partition_scanner.h"
#include "fs/zfs_parser.h"
#include <algorithm>
#include <cstring>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace byteback {

namespace {

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t readBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}

uint64_t fnv1a64(const uint8_t* data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h == 0 ? 1ULL : h;
}

// Fold a 16-byte on-disk UUID/GUID into a deterministic non-zero 64-bit
// VolumeIdentity::serial. All-zero UUIDs return 0 (no identity).
uint64_t hashUuid16(const uint8_t* uuid) {
    bool anyNonZero = false;
    for (int i = 0; i < 16; ++i) {
        if (uuid[i] != 0) {
            anyNonZero = true;
            break;
        }
    }
    if (!anyNonZero) return 0;
    return fnv1a64(uuid, 16);
}

uint64_t extractRefsSupbIdentity(DiskReader& reader, uint64_t offsetBytes, uint64_t diskBytes,
                                 const std::vector<uint8_t>& boot) {
    if (boot.size() < 42) return 0;
    if (std::memcmp(boot.data() + 3, "ReFS\x00\x00\x00\x00", 8) != 0 ||
        std::memcmp(boot.data() + 16, "FSRS", 4) != 0) {
        return 0;
    }
    const uint32_t bps = readLe32(boot.data() + 32);
    const uint32_t spc = readLe32(boot.data() + 36);
    if (bps < 512 || bps > 4096 || spc == 0 || spc > 256) return 0;
    const uint64_t clusterBytes = static_cast<uint64_t>(bps) * spc;
    if (clusterBytes < 512 || clusterBytes > 65536) return 0;
    const uint64_t supbOff = offsetBytes + 30ull * clusterBytes;
    if (supbOff > diskBytes || diskBytes - supbOff < clusterBytes) return 0;

    std::vector<uint8_t> supb(static_cast<size_t>(clusterBytes));
    if (!readComplete(reader.readBytes(supbOff, static_cast<uint32_t>(clusterBytes), supb.data()),
                      clusterBytes)) {
        return 0;
    }
    if (supb.size() < 96 || std::memcmp(supb.data(), "SUPB", 4) != 0) return 0;
    const int majorVer = boot[40];
    const size_t metaHeaderSize = (majorVer == 1) ? 48u : 80u;
    if (metaHeaderSize + 16u <= supb.size()) {
        if (uint64_t h = hashUuid16(supb.data() + metaHeaderSize)) return h;
    }
    if (majorVer != 1 && supb.size() >= 40) {
        // ReFS v3 metadata block header carries a 16-byte volume identifier at +24.
        if (uint64_t h = hashUuid16(supb.data() + 24)) return h;
    }
    return 0;
}

uint64_t extractZfsIdentity(DiskReader& reader, uint64_t offsetBytes, uint64_t diskBytes) {
    // 1. Primary: OpenZFS vdev label L0 XDR nvlist at +16 KiB ("pool_guid").
    constexpr uint64_t kNvlistOff = 16ull * 1024ull;
    if (offsetBytes + kNvlistOff + 32ull <= diskBytes) {
        const uint32_t nvReadLen = static_cast<uint32_t>(
            std::min<uint64_t>(64ull * 1024ull, diskBytes - (offsetBytes + kNvlistOff)));
        std::vector<uint8_t> nvBuf(nvReadLen);
        auto nvRes = reader.readBytes(offsetBytes + kNvlistOff, nvReadLen, nvBuf.data());
        if (nvRes.success && nvRes.bytesRead >= 32 && readBe32(nvBuf.data()) == 1u) {
            std::vector<std::pair<std::string, zfs::NvValue>> pairs;
            std::string err;
            if (zfs::parseNvlist(nvBuf.data(), static_cast<size_t>(nvRes.bytesRead), pairs, err)) {
                for (const auto& kv : pairs) {
                    if (kv.first == "pool_guid" && kv.second.kind == zfs::NvValue::kU64 &&
                        kv.second.u64 != 0) {
                        return kv.second.u64;
                    }
                }
            }
        }
    }

    // 2. Fallback: scan all 128 uberblock slots (128 KiB at +128 KiB inside label L0).
    // Prefer ub_guid_sum (@+24) from the highest-txg valid uberblock; if zero,
    // hash the uberblock header/rootbp bytes via FNV-1a.
    constexpr uint64_t kRingOff = 128ull * 1024ull;
    constexpr uint64_t kRingBytes = 128ull * 1024ull;
    if (offsetBytes + kRingOff + 1024ull > diskBytes) return 0;
    const uint32_t ringLen = static_cast<uint32_t>(
        std::min<uint64_t>(kRingBytes, diskBytes - (offsetBytes + kRingOff)));
    std::vector<uint8_t> ring(ringLen);
    auto uRes = reader.readBytes(offsetBytes + kRingOff, ringLen, ring.data());
    if (!uRes.success || uRes.bytesRead < 1024) return 0;

    const size_t scanned = std::min<size_t>(ring.size(), static_cast<size_t>(uRes.bytesRead));
    bool found = false;
    uint64_t bestTxg = 0;
    uint64_t bestId = 0;
    for (size_t slot = 0; slot + 168 <= scanned; slot += 1024) {
        const uint8_t* p = ring.data() + slot;
        const uint32_t le32 = readLe32(p);
        const bool isLe = (le32 == 0x00BAB10Cu);
        const bool isBe32 = (le32 == 0x0CB1BA00u);
        const bool isBe64 = (p[0] == 0x00 && p[1] == 0x00 && p[2] == 0x00 && p[3] == 0x00 &&
                             p[4] == 0x00 && p[5] == 0xBA && p[6] == 0xB1 && p[7] == 0x0C);
        if (!isLe && !isBe32 && !isBe64) continue;

        const bool swapped = !isLe;
        const uint64_t txg = swapped ? readBe64(p + 16) : readLe64(p + 16);
        if (txg > (1ULL << 60)) continue;
        const uint64_t guidSum = swapped ? readBe64(p + 24) : readLe64(p + 24);
        const uint64_t candId = (guidSum != 0) ? guidSum : fnv1a64(p, 168);
        if (!found || txg > bestTxg) {
            found = true;
            bestTxg = txg;
            bestId = candId;
        }
    }
    return found ? bestId : 0;
}

uint64_t extractExtendedVolumeIdentity(DiskReader& reader, uint64_t offsetBytes,
                                       uint64_t diskBytes, const std::vector<uint8_t>& boot) {
    // ReFS SUPB fallback when FSRS boot serial @+0x38 is 0.
    if (uint64_t refsId = extractRefsSupbIdentity(reader, offsetBytes, diskBytes, boot)) {
        return refsId;
    }

    // ext4 superblock at +1024: s_magic @+0x38 (0xEF53), s_uuid[16] @+104 (0x68).
    if (offsetBytes + 2048ull <= diskBytes) {
        uint8_t sb[1024];
        if (readComplete(reader.readBytes(offsetBytes + 1024ull, sizeof(sb), sb), sizeof(sb))) {
            if (readLe16(sb + 0x38) == 0xEF53u) {
                if (uint64_t h = hashUuid16(sb + 104)) return h;
            }
        }
    }

    // Btrfs superblock at +65536 (64 KiB): magic "_BHRfS_M" @+0x40, fsid[16] @+32 (0x20).
    if (offsetBytes + 65536ull + 4096ull <= diskBytes) {
        uint8_t bsb[128];
        if (readComplete(reader.readBytes(offsetBytes + 65536ull, sizeof(bsb), bsb), sizeof(bsb))) {
            if (std::memcmp(bsb + 0x40, "_BHRfS_M", 8) == 0) {
                if (uint64_t h = hashUuid16(bsb + 32)) return h;
            }
        }
    }

    // ZFS vdev label L0 ("pool_guid" in XDR nvlist @+16 KiB, or uberblock @+128 KiB).
    if (uint64_t zfsId = extractZfsIdentity(reader, offsetBytes, diskBytes)) {
        return zfsId;
    }

    return 0;
}

} // namespace

uint64_t parseVolumeSerial(const uint8_t* boot, size_t n) {
    if (!boot || n < 512) return 0;
    if (std::memcmp(boot + 3, "NTFS    ", 8) == 0) return readLe64(boot + 0x48);
    if (std::memcmp(boot + 3, "EXFAT   ", 8) == 0) return readLe32(boot + 0x64);
    if (std::memcmp(boot + 3, "ReFS\x00\x00\x00\x00", 8) == 0 &&
        std::memcmp(boot + 16, "FSRS", 4) == 0) {
        return readLe64(boot + 0x38);
    }
    if (n >= 0x56 && std::memcmp(boot + 0x52, "FAT32", 5) == 0) return readLe32(boot + 0x43);
    if (n >= 0x3B && std::memcmp(boot + 0x36, "FAT", 3) == 0) return readLe32(boot + 0x27);
    if (n >= 48 && std::memcmp(boot, "XFSB", 4) == 0) return hashUuid16(boot + 32);
    if (n >= 88 && std::memcmp(boot + 32, "NXSB", 4) == 0) return hashUuid16(boot + 72);
    return 0;
}

std::unordered_set<uint64_t> collectVolumeSerials(DiskReader& reader) {
    std::unordered_set<uint64_t> out;
    for (const auto& id : collectVolumeIdentities(reader)) {
        if (id.serial != 0) out.insert(id.serial);
    }
    return out;
}

std::vector<VolumeIdentity> collectVolumeIdentities(DiskReader& reader) {
    std::vector<VolumeIdentity> out;
    if (!reader.isOpen() && !reader.hasRaidBackend()) return out;

    uint32_t ss = reader.getSectorSize();
    if (ss == 0) ss = 512;
    const uint64_t diskBytes = reader.getDiskSize();
    const uint64_t diskSectors = diskBytes / ss;

    auto addAt = [&](uint64_t offsetBytes, uint64_t sizeBytes, bool allowExtended) -> bool {
        std::vector<uint8_t> boot(ss);
        if (!readComplete(reader.readSectors(offsetBytes, ss, boot.data()), ss)) return false;
        uint64_t s = parseVolumeSerial(boot.data(), boot.size());
        if (s == 0 && allowExtended) {
            s = extractExtendedVolumeIdentity(reader, offsetBytes, diskBytes, boot);
        }
        if (s == 0) return false;
        VolumeIdentity id;
        id.serial = s;
        id.sizeBytes = sizeBytes;
        id.offsetBytes = offsetBytes;
        out.push_back(id);
        return true;
    };

    // Optical discs (ISO9660 / UDF): derive a stable non-zero FNV-1a identity
    // from the Primary Volume Descriptor at byte offset 32768 (sector 16 * 2048).
    if (diskBytes >= 34816ull) {
        std::vector<uint8_t> pvd(2048, 0);
        if (reader.readBytes(32768ull, 2048u, pvd.data()).success) {
            const bool isIso = (pvd[0] == 0x01 && std::memcmp(pvd.data() + 1, "CD001", 5) == 0);
            const bool isUdf = (std::memcmp(pvd.data() + 1, "BEA01", 5) == 0 ||
                                std::memcmp(pvd.data() + 1, "NSR02", 5) == 0 ||
                                std::memcmp(pvd.data() + 1, "NSR03", 5) == 0);
            if (isIso || isUdf) {
                VolumeIdentity id;
                id.serial = fnv1a64(pvd.data(), pvd.size());
                id.sizeBytes = diskBytes;
                id.offsetBytes = 32768ull;
                out.push_back(id);
            }
        }
    }

    // Check GPT and APM first — GPT is authoritative over its protective MBR
    // (0xEE), which must NEVER be treated as a data partition.
    PartitionScanner parts(&reader);
    auto gpt = parts.parseGPT();
    if (!gpt.empty()) {
        for (const auto& p : gpt) {
            if (p.type == "GPT Protective" || p.sizeInSectors == 0) continue;
            const uint64_t off = p.startSector * static_cast<uint64_t>(ss);
            const uint64_t sz = p.sizeInSectors * static_cast<uint64_t>(ss);
            addAt(off, sz, true);
        }
        return out;
    }

    auto apm = parts.parseAPM();
    if (!apm.empty()) {
        for (const auto& p : apm) {
            if (p.sizeInSectors == 0) continue;
            const uint64_t off = p.startSector * static_cast<uint64_t>(ss);
            const uint64_t sz = p.sizeInSectors * static_cast<uint64_t>(ss);
            addAt(off, sz, true);
        }
        return out;
    }

    // If LBA 0 itself is a boot-sector filesystem (raw volume handle or
    // superfloppy: NTFS, exFAT, FAT, ReFS, XFS, APFS), record it directly
    // without misinterpreting its bootstrap code as an MBR partition table.
    if (addAt(0, diskBytes, false)) {
        return out;
    }

    // Legacy MBR disk: skip protective MBR (0xEE) entries and out-of-bounds slots.
    auto mbr = parts.parseMBR();
    bool sawMbrDataPart = false;
    bool sawProtectiveMbr = false;
    for (const auto& p : mbr) {
        if (p.type == "GPT Protective") {
            sawProtectiveMbr = true;
            continue;
        }
        if (p.startSector == 0 || p.sizeInSectors == 0 || p.startSector >= diskSectors) continue;
        sawMbrDataPart = true;
        const uint64_t off = p.startSector * static_cast<uint64_t>(ss);
        const uint64_t sz = p.sizeInSectors * static_cast<uint64_t>(ss);
        addAt(off, sz, true);
    }

    // Unpartitioned raw superfloppy (ext4, Btrfs, ZFS, ReFS SUPB): probe LBA 0.
    // Skip when the disk only had a protective MBR (wiped GPT) so LBA 1 is not
    // misread as a volume.
    if (!sawMbrDataPart && !sawProtectiveMbr) {
        addAt(0, diskBytes, true);
    }

    return out;
}

bool volumeIdentityMatches(const VolumeIdentity& evidence, uint64_t snapSerial, uint64_t snapSizeBytes) {
    if (evidence.serial == 0 || snapSerial == 0 || evidence.serial != snapSerial) return false;
    if (evidence.sizeBytes > 0 && snapSizeBytes > 0 && evidence.sizeBytes != snapSizeBytes) return false;
    return true;
}

} // namespace byteback
