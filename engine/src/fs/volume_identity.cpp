#include "fs/volume_identity.h"
#include "fs/partition_scanner.h"
#include <cstring>
#include <unordered_set>

namespace byteback {

namespace {

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

} // namespace

uint64_t parseVolumeSerial(const uint8_t* boot, size_t n) {
    if (!boot || n < 512) return 0;
    if (std::memcmp(boot + 3, "NTFS    ", 8) == 0) return readLe64(boot + 0x48);
    if (std::memcmp(boot + 3, "EXFAT   ", 8) == 0) return readLe32(boot + 0x64);
    if (n >= 0x56 && std::memcmp(boot + 0x52, "FAT32", 5) == 0) return readLe32(boot + 0x43);
    if (n >= 0x3B && std::memcmp(boot + 0x36, "FAT", 3) == 0) return readLe32(boot + 0x27);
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
    uint64_t diskBytes = reader.getDiskSize();

    auto addAt = [&](uint64_t offsetBytes, uint64_t sizeBytes) {
        std::vector<uint8_t> boot(ss);
        if (!reader.readSectors(offsetBytes, ss, boot.data()).success) return;
        uint64_t s = parseVolumeSerial(boot.data(), boot.size());
        if (s == 0) return;
        VolumeIdentity id;
        id.serial = s;
        id.sizeBytes = sizeBytes;
        id.offsetBytes = offsetBytes;
        out.push_back(id);
    };

    addAt(0, diskBytes);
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
                uint64_t h = 14695981039346656037ULL;
                for (size_t i = 0; i < pvd.size(); ++i) {
                    h ^= pvd[i];
                    h *= 1099511628211ULL;
                }
                if (h == 0) h = 1;
                VolumeIdentity id;
                id.serial = h;
                id.sizeBytes = diskBytes;
                id.offsetBytes = 32768ull;
                out.push_back(id);
            }
        }
    }
    PartitionScanner parts(&reader);
    auto all = parts.parseMBR();
    auto gpt = parts.parseGPT();
    all.insert(all.end(), gpt.begin(), gpt.end());
    auto apm = parts.parseAPM();
    all.insert(all.end(), apm.begin(), apm.end());
    for (const auto& p : all) {
        uint64_t off = p.startSector * static_cast<uint64_t>(ss);
        uint64_t sz = p.sizeInSectors * static_cast<uint64_t>(ss);
        addAt(off, sz);
    }
    return out;
}

bool volumeIdentityMatches(const VolumeIdentity& evidence, uint64_t snapSerial, uint64_t snapSizeBytes) {
    if (evidence.serial == 0 || snapSerial == 0 || evidence.serial != snapSerial) return false;
    if (evidence.sizeBytes > 0 && snapSizeBytes > 0 && evidence.sizeBytes != snapSizeBytes) return false;
    return true;
}

} // namespace byteback
