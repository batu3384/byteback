#include "fs/partition_scanner.h"
#include "fs/ufs_parser.h"
#include "fs/f2fs_parser.h"
#include "fs/luks.h"
#include "fs/ldm_parser.h"
#include <algorithm>
#include <climits>
#include <cstring>
#include <iostream>

namespace byteback {

namespace {

bool looksLikeLvm2Label(const uint8_t* s, size_t n) {
    return n >= 32 && std::memcmp(s, "LABELONE", 8) == 0 &&
           std::memcmp(s + 24, "LVM2 001", 8) == 0;
}

} // namespace

VolumeFsKind probeVolumeAt(DiskReader& reader, uint64_t partitionOffsetBytes, uint32_t sectorSize) {
    if (!reader.isOpen() && !reader.hasRaidBackend()) return VolumeFsKind::Unknown;
    if (sectorSize == 0) sectorSize = 512;

    std::vector<uint8_t> boot(sectorSize);
    if (!readComplete(reader.readSectors(partitionOffsetBytes, sectorSize, boot.data()), sectorSize)) {
        return VolumeFsKind::Unread;
    }

    if (looksLikeLuks1(boot.data(), boot.size()) || looksLikeLuks2(boot.data(), boot.size()))
        return VolumeFsKind::Luks;
    if (looksLikeSpacedb(boot.data(), boot.size())) return VolumeFsKind::Spaces;

    if (boot.size() >= 40 && std::memcmp(boot.data() + 3, "ReFS\x00\x00\x00\x00", 8) == 0 &&
        std::memcmp(boot.data() + 16, "FSRS", 4) == 0) {
        return VolumeFsKind::Refs;
    }
    if (boot.size() >= 512 && std::memcmp(boot.data() + 3, "NTFS    ", 8) == 0 &&
        boot[510] == 0x55 && boot[511] == 0xAA) {
        return VolumeFsKind::Ntfs;
    }
    if (boot.size() >= 512 && std::memcmp(boot.data() + 3, "EXFAT   ", 8) == 0 &&
        boot[510] == 0x55 && boot[511] == 0xAA) {
        return VolumeFsKind::ExFat;
    }
    if (boot.size() >= 512 && std::memcmp(boot.data() + 82, "FAT32   ", 8) == 0 &&
        boot[510] == 0x55 && boot[511] == 0xAA) {
        return VolumeFsKind::Fat;
    }
    if (boot.size() >= 512 && std::memcmp(boot.data() + 54, "FAT16   ", 8) == 0 &&
        boot[510] == 0x55 && boot[511] == 0xAA) {
        return VolumeFsKind::Fat;
    }
    if (boot.size() >= 62 && std::memcmp(boot.data() + 54, "FAT12   ", 8) == 0) {
        return VolumeFsKind::Fat;
    }

    if (boot.size() >= 36 && std::memcmp(boot.data() + 32, "NXSB", 4) == 0) {
        return VolumeFsKind::Apfs;
    }

    // XFS superblock starts at byte 0 of the partition ("XFSB", xfs_dsb).
    if (boot.size() >= 4 && std::memcmp(boot.data(), "XFSB", 4) == 0) {
        return VolumeFsKind::Xfs;
    }

    // Btrfs: first 64 KiB is reserved/zero; superblock at +64KiB carries
    // magic "_BHRfS_M" at +0x40 (btrfs_super_block.magic).
    {
        std::vector<uint8_t> bsb(4096);
        auto bres = reader.readSectors(partitionOffsetBytes + 64 * 1024, 4096, bsb.data());
        if (bres.success && bres.bytesRead >= 4096 &&
            std::memcmp(bsb.data() + 0x40, "_BHRfS_M", 8) == 0) {
            return VolumeFsKind::Btrfs;
        }
    }

    // ZFS: the uberblock ring of vdev label L0 starts at +128 KiB; any live
    // slot carries magic 0x00bab10c in its first four bytes (little-endian).
    {
        std::vector<uint8_t> ring(16 * 1024);
        auto ures = reader.readSectors(partitionOffsetBytes + 128 * 1024, 16 * 1024, ring.data());
        if (ures.success && ures.bytesRead >= 4096) {
            for (size_t slot = 0; slot + 4 <= ring.size(); slot += 1024) {
                if (ring[slot] == 0x0C && ring[slot + 1] == 0xB1 && ring[slot + 2] == 0xBA &&
                    ring[slot + 3] == 0x00) {
                    return VolumeFsKind::Zfs;
                }
            }
        }
    }

    // VMFS: VOLINFO magic at +1 MiB, confirmed by FSINFO/VMFS-L magic at
    // +2 MiB (the same two-stage probe as util-linux libblkid superblocks/vmfs.c).
    {
        uint8_t vi[4] = {};
        auto vres = reader.readBytes(partitionOffsetBytes + 0x100000, sizeof(vi), vi);
        if (readComplete(vres, sizeof(vi)) &&
            vi[0] == 0x0D && vi[1] == 0xD0 && vi[2] == 0x01 && vi[3] == 0xC0) {
            uint8_t fs[4] = {};
            auto fres = reader.readBytes(partitionOffsetBytes + 0x200000, sizeof(fs), fs);
            if (!readComplete(fres, sizeof(fs))) return VolumeFsKind::Unread;
            const uint32_t magic = static_cast<uint32_t>(fs[0]) |
                                   (static_cast<uint32_t>(fs[1]) << 8) |
                                   (static_cast<uint32_t>(fs[2]) << 16) |
                                   (static_cast<uint32_t>(fs[3]) << 24);
            if (magic == 0x2FABF15E || magic == 0x2FABF15F) return VolumeFsKind::Vmfs;
        }
    }

    // BSD UFS1 (0x00011954) / UFS2 (0x19540119) superblock at +8 KiB / +64 KiB / +256 KiB.
    {
        ufs::UfsSuperblock ufsSb;
        if (ufs::probeUfsSuperblock(reader, partitionOffsetBytes, ufsSb)) {
            return VolumeFsKind::Ufs;
        }
        f2fs::F2fsSuperblock f2fsSb;
        if (f2fs::probeF2fsSuperblock(reader, partitionOffsetBytes, f2fsSb)) {
            return VolumeFsKind::F2fs;
        }
    }

    uint32_t hfsRead = ((1024 + 2 + sectorSize - 1) / sectorSize) * sectorSize;
    std::vector<uint8_t> hfsBuf(hfsRead);
    if (!readComplete(reader.readSectors(partitionOffsetBytes, hfsRead, hfsBuf.data()), hfsRead)) {
        return VolumeFsKind::Unread;
    }
    if (hfsBuf.size() >= 1026) {
        if (hfsBuf[1024] == 0x48 && (hfsBuf[1025] == 0x2B || hfsBuf[1025] == 0x58)) {
            return VolumeFsKind::Hfs;
        }
    }

    uint32_t sbRead = ((2048 + sectorSize - 1) / sectorSize) * sectorSize;
    std::vector<uint8_t> extBuf(sbRead);
    if (!readComplete(reader.readSectors(partitionOffsetBytes, sbRead, extBuf.data()), sbRead)) {
        return VolumeFsKind::Unread;
    }
    if (extBuf.size() >= 1024 + 0x3A) {
        const uint16_t magic = static_cast<uint16_t>(
            extBuf[1024 + 0x38] | (static_cast<uint16_t>(extBuf[1024 + 0x39]) << 8));
        if (magic == 0xEF53) return VolumeFsKind::Ext4;
    }

    // LVM2 PV: label in one of the first 4 × 512-byte sectors, default offset 512.
    if (extBuf.size() >= 512 + 32 && looksLikeLvm2Label(extBuf.data() + 512, extBuf.size() - 512)) {
        return VolumeFsKind::Lvm;
    }

    // ISO 9660 PVD lives at logical sector 16 (2048-byte CD sectors), not LBA 0.
    // Earlier boot reads already succeeded — a short image is Unknown, not Unread.
    // UDF VRS (ECMA-167): type-0 BEA01 then NSR02/NSR03 in the same window.
    // Hybrid ISO+UDF with a type-1 CD001 PVD stays Iso9660 (ISO wins).
    constexpr uint32_t kIsoSec = 2048;
    uint8_t isoBuf[kIsoSec];
    bool udfBea = false;
    bool udfNsr = false;
    for (uint32_t s = 16; s < 32; ++s) {
        const uint64_t off = partitionOffsetBytes + static_cast<uint64_t>(s) * kIsoSec;
        if (!readComplete(reader.readSectors(off, kIsoSec, isoBuf), kIsoSec)) continue;
        if (isoBuf[0] == 255 && std::memcmp(isoBuf + 1, "CD001", 5) == 0) break;
        if (isoBuf[0] == 1 && std::memcmp(isoBuf + 1, "CD001", 5) == 0 && isoBuf[6] == 1) {
            return VolumeFsKind::Iso9660;
        }
        if (isoBuf[0] == 0 && isoBuf[6] == 1) {
            if (std::memcmp(isoBuf + 1, "BEA01", 5) == 0) udfBea = true;
            if (std::memcmp(isoBuf + 1, "NSR02", 5) == 0 || std::memcmp(isoBuf + 1, "NSR03", 5) == 0)
                udfNsr = true;
            if (std::memcmp(isoBuf + 1, "TEA01", 5) == 0) break;
        }
    }
    if (udfBea && udfNsr) return VolumeFsKind::Udf;

    return VolumeFsKind::Unknown;
}

#pragma pack(push, 1)
struct MBRPartitionEntry {
    uint8_t bootIndicator;
    uint8_t startCHS[3];
    uint8_t sysId;
    uint8_t endCHS[3];
    uint32_t startLBA;
    uint32_t sizeLBA;
};

struct GPTPartitionEntry {
    uint8_t typeGUID[16];
    uint8_t uniqueGUID[16];
    uint64_t startingLBA;
    uint64_t endingLBA;
    uint64_t attributes;
    char16_t partitionName[36];
};
#pragma pack(pop)

PartitionScanner::PartitionScanner(DiskReader* reader) : reader_(reader) {}

std::vector<PartitionInfo> PartitionScanner::parseMBR() {
    std::vector<PartitionInfo> partitions;
    if (!reader_ || !reader_->isOpen()) return partitions;

    uint32_t sectorSize = reader_->getSectorSize();
    if (sectorSize < 512) return partitions;

    std::vector<uint8_t> buffer(sectorSize);
    auto res = reader_->readSectors(0, sectorSize, buffer.data());
    if (!readComplete(res, sectorSize)) {
        tableUnread_ = true;
        return partitions;
    }

    if (buffer[510] != 0x55 || buffer[511] != 0xAA) return partitions;

    auto mbrTypeName = [](uint8_t sysId) -> std::string {
        switch (sysId) {
            case 0x07: return "NTFS/exFAT";
            case 0x0B:
            case 0x0C: return "FAT32";
            case 0x06:
            case 0x0E: return "FAT16";
            case 0x83: return "EXT";
            case 0x8E: return "Linux LVM";
            case 0xFD: return "Linux RAID";
            case 0xEE: return "GPT Protective";
            case 0x42: return "LDM";
            case 0xFB: return "VMFS";
            default: return "Unknown (0x" + std::to_string(sysId) + ")";
        }
    };

    for (int i = 0; i < 4; ++i) {
        MBRPartitionEntry* entry = reinterpret_cast<MBRPartitionEntry*>(buffer.data() + 0x1BE + i * 16);
        if (entry->sysId == 0) continue;

        if (entry->sysId == 0x05 || entry->sysId == 0x0F || entry->sysId == 0x85) {
            // Walk Extended Boot Record (EBR) chain for MBR logical partitions.
            const uint64_t extBase = entry->startLBA;
            uint64_t ebrLba = extBase;
            std::vector<uint8_t> ebr(sectorSize);
            std::vector<uint64_t> seenEbr;
            for (int depth = 0; depth < 128 && ebrLba > 0; ++depth) {
                if (std::find(seenEbr.begin(), seenEbr.end(), ebrLba) != seenEbr.end()) break;
                seenEbr.push_back(ebrLba);
                if (ebrLba > UINT64_MAX / sectorSize) break;
                if (!readComplete(reader_->readSectors(ebrLba * sectorSize, sectorSize, ebr.data()), sectorSize)) {
                    break;
                }
                if (ebr[510] != 0x55 || ebr[511] != 0xAA) break;
                const auto* logEnt = reinterpret_cast<const MBRPartitionEntry*>(ebr.data() + 0x1BE);
                const auto* nextEnt = reinterpret_cast<const MBRPartitionEntry*>(ebr.data() + 0x1CE);
                if (logEnt->sysId != 0 && logEnt->sizeLBA > 0) {
                    PartitionInfo linfo;
                    linfo.startSector = ebrLba + logEnt->startLBA;
                    linfo.sizeInSectors = logEnt->sizeLBA;
                    linfo.isActive = (logEnt->bootIndicator == 0x80);
                    linfo.type = mbrTypeName(logEnt->sysId);
                    partitions.push_back(linfo);
                }
                if (nextEnt->sysId == 0 || nextEnt->startLBA == 0) break;
                ebrLba = extBase + nextEnt->startLBA;
            }
            continue;
        }

        PartitionInfo info;
        info.startSector = entry->startLBA;
        info.sizeInSectors = entry->sizeLBA;
        info.isActive = (entry->bootIndicator == 0x80);
        info.type = mbrTypeName(entry->sysId);
        partitions.push_back(info);
    }

    return partitions;
}

std::vector<PartitionInfo> PartitionScanner::parseAPM() {
    std::vector<PartitionInfo> partitions;
    if (!reader_ || !reader_->isOpen()) return partitions;

    uint32_t sectorSize = reader_->getSectorSize();
    if (sectorSize < 512) return partitions;

    std::vector<uint8_t> buffer(sectorSize);
    auto res = reader_->readSectors(0, sectorSize, buffer.data());
    if (!readComplete(res, sectorSize)) {
        tableUnread_ = true;
        return partitions;
    }
    if (buffer[0] != 'E' || buffer[1] != 'R') return partitions;
    const uint16_t blk = static_cast<uint16_t>((buffer[2] << 8) | buffer[3]);
    if ((blk != 512 && blk != 2048) || (blk % sectorSize) != 0) return partitions;
    const uint32_t scale = blk / sectorSize;

    auto res1 = reader_->readSectors(blk, sectorSize, buffer.data());
    if (!readComplete(res1, sectorSize)) {
        tableUnread_ = true;
        return partitions;
    }
    if (buffer[0] != 'P' || buffer[1] != 'M') return partitions;
    const uint32_t mapCnt = (static_cast<uint32_t>(buffer[4]) << 24) |
                            (static_cast<uint32_t>(buffer[5]) << 16) |
                            (static_cast<uint32_t>(buffer[6]) << 8) |
                            static_cast<uint32_t>(buffer[7]);
    if (mapCnt < 2 || mapCnt > 64) return partitions;

    auto skipType = [](const char* t) {
        if (std::strcmp(t, "Apple_partition_map") == 0) return true;
        if (std::strcmp(t, "Apple_Free") == 0) return true;
        if (std::strcmp(t, "Apple_Void") == 0) return true;
        return std::strncmp(t, "Apple_Driver", 12) == 0;
    };

    for (uint32_t i = 0; i < mapCnt; ++i) {
        if (i > 0) {
            auto r = reader_->readSectors(static_cast<uint64_t>(i + 1) * blk, sectorSize,
                                          buffer.data());
            if (!readComplete(r, sectorSize)) {
                tableUnread_ = true;
                return partitions;
            }
            if (buffer[0] != 'P' || buffer[1] != 'M') continue;
        }
        const uint32_t start = (static_cast<uint32_t>(buffer[8]) << 24) |
                               (static_cast<uint32_t>(buffer[9]) << 16) |
                               (static_cast<uint32_t>(buffer[10]) << 8) |
                               static_cast<uint32_t>(buffer[11]);
        const uint32_t cnt = (static_cast<uint32_t>(buffer[12]) << 24) |
                             (static_cast<uint32_t>(buffer[13]) << 16) |
                             (static_cast<uint32_t>(buffer[14]) << 8) |
                             static_cast<uint32_t>(buffer[15]);
        char type[33];
        std::memcpy(type, buffer.data() + 48, 32);
        type[32] = 0;
        if (start == 0 || cnt == 0 || skipType(type)) continue;
        PartitionInfo info;
        info.startSector = static_cast<uint64_t>(start) * scale;
        info.sizeInSectors = static_cast<uint64_t>(cnt) * scale;
        info.type = type;
        info.isActive = false;
        char name[33];
        std::memcpy(name, buffer.data() + 16, 32);
        name[32] = 0;
        info.label = name;
        partitions.push_back(info);
    }
    return partitions;
}

std::vector<PartitionInfo> PartitionScanner::parseGPT() {
    std::vector<PartitionInfo> partitions;
    if (!reader_ || !reader_->isOpen()) return partitions;

    uint32_t sectorSize = reader_->getSectorSize();
    if (sectorSize < 512) return partitions;
    std::vector<uint8_t> buffer(sectorSize);

    auto tryHeader = [&](uint64_t lba) -> bool {
        auto res = reader_->readSectors(lba * sectorSize, sectorSize, buffer.data());
        if (!readComplete(res, sectorSize)) {
            tableUnread_ = true;
            return false;
        }
        return std::memcmp(buffer.data(), "EFI PART", 8) == 0;
    };

    // Primary at LBA 1; UEFI AlternateLBA (typically last sector) if wiped.
    bool haveHeader = tryHeader(1);
    if (!haveHeader) {
        const uint64_t totalSectors = reader_->getDiskSize() / sectorSize;
        if (totalSectors >= 2) haveHeader = tryHeader(totalSectors - 1);
        if (!haveHeader) return partitions;
    }

    uint64_t partitionEntryLBA = *reinterpret_cast<uint64_t*>(buffer.data() + 72);
    uint32_t numPartitionEntries = *reinterpret_cast<uint32_t*>(buffer.data() + 80);
    uint32_t partitionEntrySize = *reinterpret_cast<uint32_t*>(buffer.data() + 84);
    ReadResult res{};

    if (partitionEntrySize < sizeof(GPTPartitionEntry) || partitionEntrySize > 4096) return partitions;
    if (numPartitionEntries == 0) return partitions;
    if (numPartitionEntries > 4096) numPartitionEntries = 4096;

    auto consumeEntry = [&](const uint8_t* raw) {
        const GPTPartitionEntry* entry = reinterpret_cast<const GPTPartitionEntry*>(raw);
        bool isEmpty = true;
        for (int j = 0; j < 16; ++j) {
            if (entry->typeGUID[j] != 0) {
                isEmpty = false;
                break;
            }
        }
        if (isEmpty) return;
        if (entry->endingLBA < entry->startingLBA) return;

        PartitionInfo info;
        info.startSector = entry->startingLBA;
        info.sizeInSectors = entry->endingLBA - entry->startingLBA + 1;
        info.isActive = false;

        uint32_t guid1 = *reinterpret_cast<const uint32_t*>(entry->typeGUID);
        if (guid1 == 0xEBD0A0A2) info.type = "Windows Basic Data";
        else if (guid1 == 0x0FC63DAF) info.type = "Linux Data";
        else if (guid1 == 0xE6D6D379) info.type = "Linux LVM";
        else if (guid1 == 0xC12A7328) info.type = "EFI System";
        else if (guid1 == 0xAF9B60A0) info.type = "LDM Data";
        else if (guid1 == 0x5808C8AA) info.type = "LDM Metadata";
        else if (guid1 == 0xE75CAF8F) info.type = "Storage Spaces";
        else if (guid1 == 0xAA31E02A) info.type = "VMFS";
        else info.type = "Unknown GUID";

        std::string label;
        for (int j = 0; j < 36; ++j) {
            if (entry->partitionName[j] == 0) break;
            label += static_cast<char>(entry->partitionName[j]);
        }
        info.label = label;
        partitions.push_back(info);
    };

    uint32_t entriesPerSector = sectorSize / partitionEntrySize;
    if (entriesPerSector == 0) {
        const uint64_t bytes = static_cast<uint64_t>(numPartitionEntries) * partitionEntrySize;
        const uint64_t aligned = ((bytes + sectorSize - 1) / sectorSize) * sectorSize;
        if (aligned > (16ULL << 20)) {
            tableUnread_ = true;
            return partitions;
        }
        std::vector<uint8_t> entryBuffer(static_cast<size_t>(aligned));
        res = reader_->readSectors(partitionEntryLBA * sectorSize,
                                   static_cast<uint32_t>(aligned), entryBuffer.data());
        if (!readComplete(res, aligned)) {
            tableUnread_ = true;
            const uint64_t walk = res.success ? std::min<uint64_t>(res.bytesRead, aligned) : 0;
            uint32_t n = static_cast<uint32_t>(walk / partitionEntrySize);
            if (n > numPartitionEntries) n = numPartitionEntries;
            for (uint32_t i = 0; i < n; ++i) {
                consumeEntry(entryBuffer.data() + i * partitionEntrySize);
            }
            return partitions;
        }
        for (uint32_t i = 0; i < numPartitionEntries; ++i) {
            consumeEntry(entryBuffer.data() + i * partitionEntrySize);
        }
        return partitions;
    }

    // Sector-at-a-time: a faulted later LBA must not drop already-read entries
    // as “empty GUID / no partitions”.
    const uint32_t sectorsToRead = (numPartitionEntries + entriesPerSector - 1) / entriesPerSector;
    std::vector<uint8_t> sector(sectorSize);
    uint32_t parsed = 0;
    for (uint32_t s = 0; s < sectorsToRead && parsed < numPartitionEntries; ++s) {
        res = reader_->readSectors((partitionEntryLBA + s) * sectorSize, sectorSize, sector.data());
        if (!readComplete(res, sectorSize)) {
            tableUnread_ = true;
            parsed += entriesPerSector;
            continue;
        }
        for (uint32_t e = 0; e < entriesPerSector && parsed < numPartitionEntries; ++e, ++parsed) {
            consumeEntry(sector.data() + e * partitionEntrySize);
        }
    }

    return partitions;
}

std::vector<PartitionInfo> PartitionScanner::parseTables() {
    auto gpt = parseGPT();
    if (!gpt.empty()) return gpt;
    auto mbr = parseMBR();
    if (!mbr.empty()) return mbr;
    return parseAPM();
}

std::vector<PartitionInfo> PartitionScanner::scanForPartitions(uint32_t stepSectors, ProgressCallback progressCallback) {
    std::vector<PartitionInfo> partitions;
    scanUnread_ = false;
    if (!reader_ || !reader_->isOpen()) return partitions;

    uint32_t sectorSize = reader_->getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    if (stepSectors == 0) stepSectors = 1;
    uint64_t totalSectors = reader_->getDiskSize() / sectorSize;

    std::vector<uint8_t> buffer(sectorSize);
    std::vector<uint8_t> extBuffer(2048); // For reading 2 sectors for EXT/HFS superblock

    auto rd16 = [](const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); };
    auto rd32 = [](const uint8_t* p) {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    };
    auto rd64 = [](const uint8_t* p) {
        uint64_t v = 0;
        std::memcpy(&v, p, 8);
        return v;
    };
    auto be32 = [](const uint8_t* p) {
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    };
    auto be64 = [](const uint8_t* p) {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
        return v;
    };

    auto probeSector = [&](uint64_t sector, PartitionInfo& info) -> bool {
        auto res = reader_->readSectors(sector * sectorSize, sectorSize, buffer.data());
        if (!readComplete(res, sectorSize)) {
            scanUnread_ = true;
            return false;
        }
        info.startSector = sector;
        info.sizeInSectors = 0;
        info.isActive = false;

        // NTFS: 'NTFS' at +3, 0x55AA at +510; total sectors @+0x28
        if (std::memcmp(buffer.data() + 3, "NTFS    ", 8) == 0 &&
            buffer[510] == 0x55 && buffer[511] == 0xAA) {
            info.type = "NTFS";
            info.sizeInSectors = rd64(buffer.data() + 0x28);
            return true;
        }
        // exFAT: 'EXFAT' at +3; volume length in sectors @+72
        if (std::memcmp(buffer.data() + 3, "EXFAT   ", 8) == 0) {
            info.type = "exFAT";
            info.sizeInSectors = rd64(buffer.data() + 72);
            return true;
        }
        // FAT32: 'FAT32' at +82; FAT16: 'FAT16' at +54 — total sectors
        // u16 @+19 (0 → u32 @+32). ReFS: 'ReFS' at +3.
        if (std::memcmp(buffer.data() + 82, "FAT32   ", 8) == 0 &&
            buffer[510] == 0x55 && buffer[511] == 0xAA) {
            info.type = "FAT32";
        } else if (buffer[510] == 0x55 && buffer[511] == 0xAA &&
                   (std::memcmp(buffer.data() + 54, "FAT16   ", 8) == 0 ||
                    std::memcmp(buffer.data() + 54, "FAT12   ", 8) == 0)) {
            info.type = buffer[54 + 3] == '1' && buffer[54 + 4] == '2' ? "FAT12" : "FAT16";
        } else if (std::memcmp(buffer.data() + 3, "ReFS\x00\x00\x00\x00", 8) == 0) {
            info.type = "ReFS";
            return true;
        } else if (std::memcmp(buffer.data(), "XFSB", 4) == 0) {
            info.type = "XFS";
            const uint32_t blkSz = be32(buffer.data() + 4);
            const uint64_t dblocks = be64(buffer.data() + 8);
            if (blkSz >= sectorSize && (blkSz % sectorSize) == 0)
                info.sizeInSectors = dblocks * (blkSz / sectorSize);
            return true;
        } else if (std::memcmp(buffer.data() + 32, "NXSB", 4) == 0) {
            info.type = "APFS";
            const uint32_t blkSz = rd32(buffer.data() + 36);
            const uint64_t blocks = rd64(buffer.data() + 48);
            if (blkSz >= sectorSize && (blkSz % sectorSize) == 0)
                info.sizeInSectors = blocks * (blkSz / sectorSize);
            return true;
        } else if (looksLikeLvm2Label(buffer.data(), buffer.size())) {
            uint64_t labSec = 0;
            std::memcpy(&labSec, buffer.data() + 8, 8);
            info.startSector = (sector >= labSec) ? sector - labSec : sector;
            info.type = "LVM2 PV";
            return true;
        } else if (looksLikeSpacedb(buffer.data(), buffer.size())) {
            info.type = "Storage Spaces";
            return true;
        } else {
            // Btrfs: partition lead 64 KiB is reserved/zero — an all-zero
            // probe sector is the signature, so read the superblock at +64K.
            if (std::all_of(buffer.begin(), buffer.end(), [](uint8_t b) { return b == 0; })) {
                std::vector<uint8_t> bsb(4096);
                auto bres = reader_->readSectors(sector * sectorSize + 64 * 1024, 4096, bsb.data());
                if (bres.success && bres.bytesRead >= 4096 &&
                    std::memcmp(bsb.data() + 0x40, "_BHRfS_M", 8) == 0) {
                    info.type = "Btrfs";
                    const uint64_t total = rd64(bsb.data() + 0x70);
                    info.sizeInSectors = (total + sectorSize - 1) / sectorSize;
                    return true;
                }

                // VMFS partitions normally begin with a zero/reserved first
                // sector; VOLINFO is at +1 MiB and FSINFO confirms at +2 MiB.
                uint8_t vi[4] = {};
                auto vres = reader_->readBytes(sector * sectorSize + 0x100000, sizeof(vi), vi);
                if (readComplete(vres, sizeof(vi)) && rd32(vi) == 0xC001D00D) {
                    uint8_t fsig[4] = {};
                    auto fres = reader_->readBytes(sector * sectorSize + 0x200000, sizeof(fsig), fsig);
                    if (!readComplete(fres, sizeof(fsig))) {
                        scanUnread_ = true;
                    } else if (rd32(fsig) == 0x2FABF15E || rd32(fsig) == 0x2FABF15F) {
                        info.type = "VMFS";
                        uint8_t lvmSize[8] = {};
                        auto lres = reader_->readBytes(sector * sectorSize + 0x100200,
                                                       sizeof(lvmSize), lvmSize);
                        if (readComplete(lres, sizeof(lvmSize))) {
                            const uint64_t bytes = rd64(lvmSize);
                            info.sizeInSectors = (bytes + sectorSize - 1) / sectorSize;
                        }
                        return true;
                    }
                }
            }
            // EXT superblock + HFS+ volume header both sit at +1024 — one
            // 2048-byte read covers either (4Kn sector already spans it).
            const uint8_t* sb = nullptr;
            if (sectorSize >= 2048) {
                sb = buffer.data();
            } else {
                auto extRes = reader_->readSectors(sector * sectorSize, 2048, extBuffer.data());
                if (!readComplete(extRes, 2048)) scanUnread_ = true;
                else sb = extBuffer.data();
            }
            if (sb) {
                if (sb[1024 + 0x38] == 0x53 && sb[1024 + 0x39] == 0xEF) {
                    info.type = "EXT";
                    const uint32_t blocks = rd32(sb + 1024 + 4);
                    const uint32_t logBlk = rd32(sb + 1024 + 24);
                    const uint64_t blkSz = (logBlk <= 6) ? (1024ull << logBlk) : 0;
                    info.sizeInSectors = blkSz >= sectorSize
                        ? (uint64_t)blocks * (blkSz / sectorSize) : 0;
                    return true;
                }
                const uint16_t hfsMagic = static_cast<uint16_t>((sb[1024] << 8) | sb[1025]);
                if (hfsMagic == 0x482B || hfsMagic == 0x4858) {
                    info.type = "HFS+";
                    // HFSPlusVolumeHeader: blockSize @40, totalBlocks @44
                    // (+36 is folderCount — reading it as blockSize yields
                    // garbage sizes).
                    const uint32_t blkSz = be32(sb + 1024 + 40);
                    const uint32_t totalBlocks = be32(sb + 1024 + 44);
                    info.sizeInSectors = blkSz >= sectorSize
                        ? (uint64_t)totalBlocks * (blkSz / sectorSize) : 0;
                    return true;
                }
            }
            return false;
        }
        // FAT16/FAT32 shared tail: total sectors u16 @+19 else u32 @+32.
        info.sizeInSectors = rd16(buffer.data() + 19);
        if (info.sizeInSectors == 0) info.sizeInSectors = rd32(buffer.data() + 32);
        return true;
    };

    // Step in BYTES capped at 1 MiB — 512-sector steps skip real partition
    // starts on 4Kn disks (512 × 4096 = 2 MiB alignment error).
    const uint64_t maxStep = std::max<uint64_t>(1, (1024 * 1024) / sectorSize);
    const uint64_t step = std::min<uint64_t>(stepSectors, maxStep);
    for (uint64_t sector = 0; sector < totalSectors; sector += step) {
        if (progressCallback) progressCallback(sector, totalSectors);
        PartitionInfo info;
        if (probeSector(sector, info)) partitions.push_back(info);
    }
    // Legacy CHS alignment (sector 63, 2048-strided) — pre-Vista MBR disks.
    if (partitions.empty()) {
        for (uint64_t sector = 63; sector < totalSectors; sector += step) {
            PartitionInfo info;
            if (probeSector(sector, info)) partitions.push_back(info);
        }
    }

    if (progressCallback) {
        progressCallback(totalSectors, totalSectors);
    }

    return partitions;
}

} // namespace byteback
