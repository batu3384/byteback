#pragma once

// LVM2 PV label + LV map. Linear (`stripe_count=1`), striped (2..8
// `type=striped`), `type=mirror`, and modern `type=raid`
// (`raid1`/`raid0`/`raid5`/`raid5_ls|la|ra|rs`/`raid6*`/`raid10*`) via VirtualRaid.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "fs/raid_layout.h"

namespace byteback {

class DiskReader;
class VirtualRaid;
class VirtualVolume;

// Linux dm-thin metadata superblock (drivers/md/dm-thin-metadata.c, magic 27022010).
struct Lvm2ThinSuperblock {
    uint64_t magic = 0;
    uint32_t version = 0;
    uint64_t transId = 0;
    uint64_t dataMappingRoot = 0;
    uint64_t deviceDetailsRoot = 0;
    uint32_t dataBlockSizeSectors = 0;     // in 512-byte sectors (e.g. 128 = 64 KiB)
    uint32_t metadataBlockSizeSectors = 8; // 4096 bytes
};

// Parse a 4096-byte dm-thin metadata superblock at block 0 of a _tmeta volume.
bool parseLvm2ThinSuperblock(const uint8_t* block, size_t len, Lvm2ThinSuperblock& out);

// Assemble a read-only virtual volume for a dm-thin logical volume (`deviceId`)
// backed by separate metadata (`metaReader`, _tmeta) and data (`dataReader`, _tdata)
// readers. Walks the 2-level dm-thin B-tree (dev_id -> block map -> phys_block).
std::shared_ptr<VirtualVolume> assembleLvmThinVolume(
    std::shared_ptr<DiskReader> metaReader,
    std::shared_ptr<DiskReader> dataReader,
    uint64_t deviceId, uint64_t virtualSizeBytes, std::string& errOut);

struct Lvm2Pv {
    uint64_t labelSector = 1;
    uint64_t peStartBytes = 0;
    uint64_t metaOffsetBytes = 0;
    uint64_t metaSizeBytes = 0;
    uint8_t uuid[32]{};
};

struct Lvm2StripeCol {
    std::string pvName;
    uint64_t startPe = 0;
    uint8_t pvUuid[32]{};
};

struct Lvm2LinearSegment {
    uint64_t startExtent = 0;
    uint64_t extentCount = 0;
    Lvm2StripeCol stripe;
};

struct Lvm2LinearLv {
    std::string name;
    bool mirror = false;
    bool raid5 = false;
    bool raid6 = false;
    bool raid10 = false;
    raid_layout::Raid5Algorithm raid5Algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric;
    uint32_t stripeCount = 1;
    uint64_t stripeSizeSectors = 0;
    uint64_t extentSizeSectors = 0;
    uint64_t dataStartBytes = 0;
    uint64_t sizeBytes = 0;
    std::vector<Lvm2StripeCol> stripes;
    // Ordered linear segment map when the backing PV UUID can be resolved.
    // dataStartBytes remains the legacy single-segment fast path.
    std::vector<Lvm2LinearSegment> linearSegments;
};

bool parseLvm2PvLabel(const uint8_t* sector, size_t n, uint64_t expectedSector, Lvm2Pv& out);
bool readLvm2Pv(DiskReader& reader, uint64_t pvOffsetBytes, Lvm2Pv& out);
bool parseLvm2LinearLvs(const char* text, size_t n, const Lvm2Pv& pv, std::vector<Lvm2LinearLv>& out);
bool listLvm2LinearLvs(DiskReader& reader, uint64_t pvOffsetBytes, std::vector<Lvm2LinearLv>& out);

struct Lvm2PvExtent {
    DiskReader* disk = nullptr;
    uint64_t offsetBytes = 0;
};

struct Lvm2PvDevice {
    std::shared_ptr<DiskReader> disk;
    uint64_t offsetBytes = 0;
};

// Concatenate the ordered linear segments of a multi-segment LV. Shared
// ownership is required because backing devices may themselves be assembled
// RAID readers with otherwise unclonable backend chains.
std::shared_ptr<VirtualRaid> assembleLvmLinearLv(const std::vector<Lvm2PvDevice>& pvs,
                                                 const Lvm2LinearLv& lv);

std::shared_ptr<VirtualRaid> assembleLvmStripedLv(DiskReader& disk, const std::vector<uint64_t>& pvOffsets,
                                                 const Lvm2LinearLv& lv);
std::shared_ptr<VirtualRaid> assembleLvmStripedLv(const std::vector<Lvm2PvExtent>& pvs, const Lvm2LinearLv& lv);
std::shared_ptr<VirtualRaid> assembleLvmFromOpenDisks(const std::vector<DiskReader*>& disks);
std::shared_ptr<VirtualRaid> assembleLvmFromEvidencePaths(const std::vector<std::string>& paths);

} // namespace byteback
