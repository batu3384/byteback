#pragma once

// Windows Storage Spaces pool assembly (read-only).
//
// On-disk format reverse-engineered from public research (the format is not
// documented by Microsoft). Wire facts used here:
//  - every member's Storage Spaces partition starts with a 512-byte big-endian
//    drive header "SPACEDB " (versions 2/3), CRC-32 over the header with the
//    CRC field zeroed; pool GUID at 0x20, drive GUID at 0x30.
//  - at partition +0x1000: the 512-byte store header "SDBC    " of the pool
//    metadata database, slot size 64 bytes; slots 0..7 are the header.
//  - records are assembled from slot fragments (slot sig "SDBB", first-slot,
//    fragment index/count) and decode by type/version tables of untagged
//    fields (varint, fixed big-endian ints, GUID, UTF-16BE string, bytes,
//    log2 byte).
//  - data area starts at partition +512 MiB; extents are placed in units of
//    256 MiB (virtual unit -> drive unit per extent record).
//  - simple/mirror/parity geometry: groups of dataCols*colExtent bytes,
//    interleave pieces striped/rotated across columns; dual parity uses
//    GF(16) nibbles (poly 0x13) bit-sliced over 512-byte chunks, coefficients
//    c_j = (j+1)/t with t the lowest-weight candidate.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

class DiskReader;
class VirtualVolume;

namespace sspaces {

constexpr uint8_t kPartitionTypeGuid[16] = {
    // E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D as stored in GPT entries
    // (first three fields little-endian on disk).
    0x8f, 0xaf, 0x5c, 0xe7, 0x80, 0xf6, 0xee, 0x4c,
    0xaf, 0xa3, 0xb0, 0x01, 0xe5, 0x6e, 0xfc, 0x2d,
};

constexpr uint64_t kStoreOffset = 0x1000;
constexpr uint32_t kSlotSize = 64;
constexpr uint32_t kSlotData = 48;
constexpr uint32_t kStoreSlots = 8; // slots 0..7 are the store header
constexpr uint64_t kDataArea = 512ULL << 20;
constexpr uint64_t kUnit = 256ULL << 20;

struct DriveHeader {
    uint16_t version = 0;
    uint16_t flags = 0;
    uint8_t poolGuid[16]{};
    uint8_t driveGuid[16]{};
};

struct Record {
    uint8_t type = 0;
    uint8_t version = 0;
    uint32_t firstSlot = 0;
    std::vector<uint8_t> body; // without the 8-byte record header
};

struct Database {
    bool headerOk = false;
    uint64_t seq = 0;
    uint64_t time = 0;
    std::vector<Record> records;
};

// Decoded field: integer value, or byte span for GUID/string/bytes fields.
struct Field {
    uint64_t v = 0;
    const uint8_t* p = nullptr; // points into the record body copy
    uint32_t len = 0;
};

struct PoolRec {
    uint64_t id = 0;
    uint8_t guid[16]{};
    std::string name;
    uint32_t version = 0;
    uint64_t logicalSector = 0;
    uint64_t physicalSector = 0;
    uint64_t unit = 0;
};

struct DriveRec {
    uint64_t id = 0;
    uint8_t guid[16]{};
    std::string name;
    uint64_t size = 0;
    uint64_t dataSize = 0;
    uint32_t flags = 0;
};

enum class Resiliency : uint32_t { Simple = 1, Mirror = 2, Parity = 3 };

struct SpaceRec {
    uint64_t id = 0;
    uint8_t guid[16]{};
    std::string name;
    uint32_t kind = 0;
    uint64_t size = 0;
    bool thin = false;
    uint64_t colExtent = 0;
    Resiliency resiliency = Resiliency::Simple;
    uint32_t redundancy = 0;
    uint32_t copies = 1;
    uint32_t columns = 1;
    uint32_t parityGroups = 1;
    uint64_t interleave = 0;
    uint64_t storeIndex = 0;
    uint64_t parentId = 0;
};

struct ExtentRec {
    uint64_t ownerId = 0;
    uint64_t vunit = 0;
    uint32_t column = 0;
    uint32_t copy = 0;
    uint64_t driveId = 0;
    uint64_t dunit = 0;
};

struct Pool {
    uint8_t guid[16]{};
    std::string name;
    std::vector<PoolRec> pools;
    std::vector<DriveRec> drives;
    std::vector<SpaceRec> spaces;
    std::vector<ExtentRec> extents;
};

// Parse the 512-byte drive header; false when signature/CRC/version/fields
// do not validate.
bool parseDriveHeader(const uint8_t* buf, size_t n, DriveHeader& out);

// Read one member's database copy (store header + slots + records). The copy
// is refused on any structural damage. False when absent or invalid.
bool readDatabase(DiskReader& reader, uint64_t partitionStart, uint64_t partitionSize,
                  const uint8_t poolGuid[16], Database& out, std::string& err);

// Decode all records of a database into the pool model. False when a record
// type/version is unknown or values fall outside the facts.
bool buildPool(const Database& db, Pool& out, std::string& err);

// Locate the Storage Spaces partition on a member disk: GPT scan for the
// type GUID, falling back to a bare "SPACEDB " probe at offset 0 (an image of
// the partition itself). False when no partition is found.
bool findPartition(DiskReader& reader, uint64_t& startOut, uint64_t& sizeOut);

struct JournalOverlayEntry {
    uint64_t virtualOffset = 0;
    uint64_t seq = 0;
    std::vector<uint8_t> data;
};

// Parse committed dirty-stripe journal records ("SJRN") from a Storage Spaces
// journal slab or buffer. Each record is CRC-32 verified; higher `seq` wins.
bool parseParityJournalRecords(const uint8_t* buf, size_t len,
                               std::vector<JournalOverlayEntry>& out);

} // namespace sspaces

// Scan member disks, assemble the pool, and return the user data space as a
// read-only volume. Simple, mirror (any live copy; copies compared when both
// present) and parity (single/dual, GF(16) reconstruction) layouts.
// Journal/cache overlay replay of dirty parity spaces is not implemented:
// cleanly detached pools assemble exactly.
// Returns nullptr with err set when the pool is damaged, incomplete beyond
// redundancy, or uses a layout outside the implemented facts.
std::shared_ptr<VirtualVolume> assembleStorageSpaces(
    const std::vector<std::pair<std::shared_ptr<DiskReader>, uint64_t>>& members,
    std::string& err);

// Convenience: open evidence-image paths as members. Same refusal rules as
// the RAID/LVM assembly (local image files only).
std::shared_ptr<VirtualVolume> assembleStorageSpacesFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err);

} // namespace byteback
