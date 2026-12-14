#pragma once

#include "byteback_io.h"
#include "fs/virtual_raid.h"
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

// Offline raw Windows Volume Shadow Copy (VSS) parser per the on-disk
// {3808876b-ad0e-4db2-9b19-28b407d2f0e9} specification (libvshadow).
// Parses shadow copies directly from unmounted NTFS disks, .img, .E01,
// VHD/VHDX/VMDK images without requiring the live Windows VSS service.

struct RawVssBlockMapping {
    uint64_t originalOffset = 0; // byte offset inside original NTFS volume (16 KiB aligned)
    uint64_t storeOffset = 0;    // byte offset inside volume where pre-modification block lives
    uint32_t flags = 0;
};

struct RawVssSnapshot {
    uint32_t sequenceNumber = 0;
    uint64_t volumeSizeBytes = 0;
    int64_t creationTimeUnix = 0;
    std::string storeGuidHex;
    uint64_t storeBlockListOffset = 0;
    uint64_t storeHeaderOffset = 0;
    // Sorted map: 16 KiB-aligned original volume offset -> store byte offset
    std::map<uint64_t, uint64_t> blockOverlay;
};

// Probe an NTFS volume at `volumeOffsetBytes` for on-disk VSS structures
// (identifier header at +0x1E00, catalog blocks, store block lists).
// Returns empty vector if the volume has no raw VSS store.
std::vector<RawVssSnapshot> discoverRawVssSnapshots(DiskReader& reader,
                                                    uint64_t volumeOffsetBytes = 0);

// Virtual read-only volume representing an offline VSS snapshot: reads
// modified 16 KiB blocks from the snapshot's overlay store and falls back
// to the base volume for unmodified blocks.
class VssRawSnapshotVolume final : public VirtualVolume {
public:
    VssRawSnapshotVolume(std::shared_ptr<DiskReader> baseReader,
                         uint64_t volumeOffsetBytes,
                         uint64_t volumeSizeBytes,
                         std::map<uint64_t, uint64_t> overlayBlocks);

    uint64_t capacity() const override { return volumeSizeBytes_; }
    std::vector<uint8_t> read(size_t offset, size_t len) const override;
    std::string resumeKey() const override { return "rawvss:" + std::to_string(volumeOffsetBytes_); }

private:
    std::shared_ptr<DiskReader> baseReader_;
    uint64_t volumeOffsetBytes_ = 0;
    uint64_t volumeSizeBytes_ = 0;
    std::map<uint64_t, uint64_t> overlayBlocks_;
};

} // namespace byteback
