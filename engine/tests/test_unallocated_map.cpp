#include "fs/unallocated_map.h"
#include "scan_coordinator.h"
#include "scan_progress.h"
#include "fixtures/volume_fixtures.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <utility>
#include <vector>

using namespace byteback;

namespace {

bool rangeCovers(const std::vector<SectorRange>& ranges, uint64_t sector) {
    for (const auto& r : ranges) {
        if (sector >= r.start && sector < r.start + r.count) return true;
    }
    return false;
}

} // namespace

TEST(UnallocatedMap, FatExcludesAllocatedCluster) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(fatVol));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Fat, 0, reader.getDiskSize());
    ASSERT_FALSE(ranges.empty());

    // buildFat16Volume: dataStart sector = 34, cluster 2 holds TEST.TXT (allocated).
    const uint64_t cluster2Sector = 34;
    EXPECT_FALSE(rangeCovers(ranges, cluster2Sector));
    EXPECT_TRUE(rangeCovers(ranges, cluster2Sector + 1)); // cluster 3 is free
}

TEST(UnallocatedMap, CarveUnallocatedOnlySkipsAllocatedPng) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    const uint8_t pngSig[] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    const uint8_t iend[] = {0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
                              0xAE, 0x42, 0x60, 0x82};

    // PNG in allocated cluster 2 — unallocated carve must not find it.
    std::memcpy(fatVol.data() + 34 * 512, pngSig, sizeof(pngSig));
    std::memcpy(fatVol.data() + 34 * 512 + 512 - sizeof(iend), iend, sizeof(iend));

    DiskReader readerAlloc;
    readerAlloc.attachMemoryVolume(fatVol);

    std::vector<std::string> sourcesAlloc;
    std::atomic<bool> running{true};
    runCarveScan(readerAlloc, [&](const FileRecord& fr) {
        if (fr.id != -1 && !fr.source.empty()) sourcesAlloc.push_back(fr.source);
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, {}, true);

    bool carvedAlloc = false;
    for (const auto& s : sourcesAlloc) {
        if (s == "carver" || s == "carver_bgc") carvedAlloc = true;
    }
    EXPECT_FALSE(carvedAlloc);

    // Same PNG in free cluster 3 — unallocated carve should find it.
    auto fatVol2 = byteback::testfix::buildFat16Volume();
    std::memcpy(fatVol2.data() + 35 * 512, pngSig, sizeof(pngSig));
    std::memcpy(fatVol2.data() + 35 * 512 + 512 - sizeof(iend), iend, sizeof(iend));

    DiskReader readerFree;
    readerFree.attachMemoryVolume(std::move(fatVol2));

    std::vector<std::string> sourcesFree;
    runCarveScan(readerFree, [&](const FileRecord& fr) {
        if (fr.id != -1 && !fr.source.empty()) sourcesFree.push_back(fr.source);
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, {}, true);

    bool carvedFree = false;
    for (const auto& s : sourcesFree) {
        if (s == "carver" || s == "carver_bgc") carvedFree = true;
    }
    EXPECT_TRUE(carvedFree);
}

TEST(UnallocatedMap, UnknownFsUnallocatedOnlyFallsBackToWholeDisk) {
    // CA-022: an unknown/unsupported filesystem used to produce an empty
    // unallocated range set — deep scan carved zero sectors and still reported
    // 100% complete. The empty map now falls back to whole-partition carving,
    // so a real footer-complete PNG is found even here.
    std::vector<uint8_t> disk(512 * 64, 0);
    const auto png = byteback::testfix::buildMinimalValidPng();
    std::memcpy(disk.data() + 10 * 512, png.data(), png.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    std::atomic<bool> running{true};
    size_t carved = 0;
    runCarveScan(reader, [&](const FileRecord& fr) {
        if (fr.source == "carver" || fr.source == "carver_bgc") ++carved;
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, {}, true);

    EXPECT_GE(carved, 1u);
}

TEST(UnallocatedMap, FullCarveFindsPngOnRawDisk) {
    // Unknown FS + unallocatedOnly=false scans the whole partition (see UnknownFsUnallocatedOnlySkipsCarve).
    std::vector<uint8_t> disk(512 * 128, 0);
    const auto png = byteback::testfix::buildMinimalValidPng();
    std::memcpy(disk.data() + 64 * 512, png.data(), png.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    runCarveScan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && !fr.source.empty()) sources.push_back(fr.source);
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, {}, false);

    bool carved = false;
    for (const auto& s : sources) {
        if (s == "carver" || s == "carver_bgc") carved = true;
    }
    EXPECT_TRUE(carved);
}

TEST(UnallocatedMap, ExFatExcludesAllocatedCluster) {
    auto exVol = byteback::testfix::buildExFatUnallocatedVolume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(exVol));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::ExFat, 0, reader.getDiskSize());
    ASSERT_FALSE(ranges.empty());

    // heapOff=25: cluster 3 data at sector 26 (allocated), cluster 4 at sector 27 (free).
    const uint64_t allocatedSector = 26;
    const uint64_t freeSector = 27;
    EXPECT_FALSE(rangeCovers(ranges, allocatedSector));
    EXPECT_TRUE(rangeCovers(ranges, freeSector));
}

TEST(UnallocatedMap, ExFatUnallocatedCarveFindsPngInFreeCluster) {
    auto exVol = byteback::testfix::buildExFatUnallocatedVolume();
    const uint8_t pngSig[] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    const uint8_t iend[] = {0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
                              0xAE, 0x42, 0x60, 0x82};
    std::memcpy(exVol.data() + 27 * 512, pngSig, sizeof(pngSig));
    std::memcpy(exVol.data() + 27 * 512 + 512 - sizeof(iend), iend, sizeof(iend));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(exVol));

    std::atomic<bool> running{true};
    size_t carved = 0;
    runCarveScan(reader, [&](const FileRecord& fr) {
        if (fr.source == "carver" || fr.source == "carver_bgc") ++carved;
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, {}, true);

    EXPECT_GE(carved, 1u);
}

TEST(UnallocatedMap, Ext4ExcludesAllocatedBlock) {
    auto extVol = byteback::testfix::buildExt4CarveVolume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(extVol));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Ext4, 0, reader.getDiskSize());
    ASSERT_FALSE(ranges.empty());

    const uint64_t allocatedSector = 7 * 2; // block 7 @ 1KiB blocks, 512 B sectors
    const uint64_t freeSector = 8 * 2;
    EXPECT_FALSE(rangeCovers(ranges, allocatedSector));
    EXPECT_TRUE(rangeCovers(ranges, freeSector));
}

TEST(UnallocatedMap, Ext4UnallocatedCarveFindsPngInFreeBlock) {
    auto extVol = byteback::testfix::buildExt4CarveVolume();
    const uint8_t pngSig[] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    const uint8_t iend[] = {0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
                              0xAE, 0x42, 0x60, 0x82};
    const size_t freeOff = 8 * 1024;
    std::memcpy(extVol.data() + freeOff, pngSig, sizeof(pngSig));
    std::memcpy(extVol.data() + freeOff + 1024 - sizeof(iend), iend, sizeof(iend));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(extVol));

    std::atomic<bool> running{true};
    size_t carved = 0;
    runCarveScan(reader, [&](const FileRecord& fr) {
        if (fr.source == "carver" || fr.source == "carver_bgc") ++carved;
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, {}, true);

    EXPECT_GE(carved, 1u);
}

namespace {

// Minimal FAT12 superfloppy: bps 512, spc 1, reserved 1, one FAT,
// 16 root entries (1 root sector). countOfClusters stays < 4085 so the
// volume classifies as FAT12.
std::vector<uint8_t> buildFat12Volume(uint32_t totalSectors, uint32_t fatSectors) {
    constexpr uint32_t ss = 512;
    std::vector<uint8_t> img(totalSectors * ss, 0);
    byteback::testfix::TestFatBpb bpb{};
    bpb.jmp[0] = 0xEB; bpb.jmp[1] = 0x3C; bpb.jmp[2] = 0x90;
    std::memcpy(bpb.oem, "MSWIN4.1", 8);
    bpb.bytesPerSector = static_cast<uint16_t>(ss);
    bpb.sectorsPerCluster = 1;
    bpb.reservedSectors = 1;
    bpb.numFats = 1;
    bpb.rootEntryCount = 16;
    bpb.media = 0xF8;
    bpb.fatSize16 = static_cast<uint16_t>(fatSectors);
    bpb.totalSectors32 = totalSectors;
    bpb.bootSig = 0x29;
    std::memcpy(bpb.fsType, "FAT12   ", 8);
    std::memcpy(img.data(), &bpb, sizeof(bpb));
    img[510] = 0x55; img[511] = 0xAA;
    return img;
}

// Exact FAT12 nibble arithmetic (odd entries use bits 4..15 of the byte
// pair) so marked entries cannot silently allocate their neighbours.
void setFat12Entry(std::vector<uint8_t>& img, uint16_t entry, uint16_t value) {
    constexpr size_t kFatByteOff = 512; // reservedSectors = 1
    value &= 0x0FFF;
    const size_t off = kFatByteOff + (entry * 3) / 2;
    ASSERT_LT(off + 1, img.size());
    if (entry & 1) {
        img[off] = static_cast<uint8_t>((img[off] & 0x0F) | ((value & 0x0F) << 4));
        img[off + 1] = static_cast<uint8_t>(value >> 4);
    } else {
        img[off] = static_cast<uint8_t>(value);
        img[off + 1] = static_cast<uint8_t>((img[off + 1] & 0xF0) | (value >> 8));
    }
}

bool rangeEquals(const std::vector<SectorRange>& ranges, size_t i, uint64_t start, uint64_t count) {
    return i < ranges.size() && ranges[i].start == start && ranges[i].count == count;
}

} // namespace

// CA-030: a BPB whose FAT/reserved span over-declares totalSectors used to
// wrap the u32 subtraction to ~4G dataSectors — the cluster loop then spun
// for hundreds of millions of iterations with a 512B read each (a hang).
// The volume must be refused (empty map) instead.
TEST(UnallocatedMap, HostileFatBpbOverdeclaredFatReturnsEmpty) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    // offsetof(TestFatBpb, fatSize16) == 22; 2 * 0xFFF0 + 2 > 4120 total.
    byteback::testfix::writeLe16(fatVol, 22, 0xFFF0);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(fatVol));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Fat, 0, reader.getDiskSize());
    EXPECT_TRUE(ranges.empty());
}

// CA-030: sectorsPerCluster = 0 divided by zero right after the wrap.
TEST(UnallocatedMap, HostileFatBpbZeroSectorsPerClusterReturnsEmpty) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    byteback::testfix::writeLe16(fatVol, 11, 512); // keep bps sane
    fatVol[13] = 0;                                // offsetof(sectorsPerCluster) == 13

    DiskReader reader;
    reader.attachMemoryVolume(std::move(fatVol));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Fat, 0, reader.getDiskSize());
    EXPECT_TRUE(ranges.empty());
}

// CA-030: bulk FAT read must produce the same cluster map the per-cluster
// walk did — including FAT12 entries whose bytes straddle FAT sector
// boundaries (entry 341 here spans FAT bytes 511|512, i.e. sectors 1|2).
TEST(UnallocatedMap, Fat12BulkReadMatchesExpectedClusterMap) {
    // meta = 1 reserved + 3 FAT + 1 root = 5; 1019 data sectors = clusters
    // 2..1020. The 3-sector FAT (1536 bytes) covers every entry, including
    // entry 341 whose bytes straddle the FAT sector 1|2 boundary.
    auto img = buildFat12Volume(1024, 3);
    for (uint16_t c : {2, 5, 30, 31, 32, 341}) setFat12Entry(img, c, 0xFFF);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Fat, 0, reader.getDiskSize());
    // dataStart = 5; free runs 3-4, 6-29, 33-340, 342-1020 ->
    // sectors {6,2}, {9,24}, {36,308}, {345,679}.
    ASSERT_EQ(ranges.size(), 4u);
    EXPECT_TRUE(rangeEquals(ranges, 0, 6, 2));
    EXPECT_TRUE(rangeEquals(ranges, 1, 9, 24));
    EXPECT_TRUE(rangeEquals(ranges, 2, 36, 308));
    EXPECT_TRUE(rangeEquals(ranges, 3, 345, 679));
}

// CA-030: entries reaching past the declared FAT end are allocated, not
// free — and the read is bounds-checked (the old per-cluster path overread
// the heap by one byte on straddling entries at the table tail).
TEST(UnallocatedMap, Fat12EntryPastTableEndIsNotFree) {
    // FAT = 1 sector = 512 bytes -> entries through index 341 fit; entry
    // 341's second byte lies at the table end and 342+ are past it.
    auto img = buildFat12Volume(800, 1);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Fat, 0, reader.getDiskSize());
    // dataStart = 3; clusters 2..340 free = 339 sectors, everything from
    // cluster 341 on is (conservatively) allocated.
    ASSERT_EQ(ranges.size(), 1u);
    EXPECT_TRUE(rangeEquals(ranges, 0, 3, 339));
}

// A FAT window that past-EOF zero-pads (success+paddedZeros) used to look like
// a fully unused table — every unread cluster became a free run, so unallocated
// carve would walk allocated data. Unreadable FAT => empty map (CA-022 fallback).
TEST(UnallocatedMap, PaddedFatTableIsNotAllFree) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    fatVol.resize(8 * 512);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(fatVol));
    g_unallocatedMapUnread.store(false, std::memory_order_relaxed);

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Fat, 0, reader.getDiskSize());
    EXPECT_TRUE(ranges.empty());
    EXPECT_TRUE(g_unallocatedMapUnread.load(std::memory_order_relaxed));
}

// Same lie on ext4: a padded block-bitmap is all-zero bits = "every block free".
// Truncate at the bitmap LBA so the bitmap read zero-pads; allocated block 7
// must not enter the unallocated map.
TEST(UnallocatedMap, PaddedExt4BitmapIsNotAllFree) {
    auto extVol = byteback::testfix::buildExt4CarveVolume();
    extVol.resize(4 * 1024);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(extVol));
    g_unallocatedMapUnread.store(false, std::memory_order_relaxed);

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Ext4, 0, reader.getDiskSize());
    const uint64_t allocatedSector = 7 * 2;
    EXPECT_FALSE(rangeCovers(ranges, allocatedSector));
    EXPECT_TRUE(ranges.empty());
    EXPECT_TRUE(g_unallocatedMapUnread.load(std::memory_order_relaxed));
}

TEST(UnallocatedMap, UnreadExt4GroupKeepsSiblingMapAndMarksUnread) {
    auto extVol = byteback::testfix::buildExt4CarveVolume();
    constexpr uint32_t bs = 1024;
    extVol.resize(128 * bs, 0);
    byteback::testfix::writeLe32(extVol, bs + 4, 128); // s_blocks_count_lo: two groups
    byteback::testfix::writeLe32(extVol, 2 * bs + 32, 68); // group 1 bitmap at block 68

    DiskReader reader;
    reader.attachMemoryVolume(std::move(extVol));
    reader.setMemoryFaultRange(68 * 2, 2);
    g_unallocatedMapUnread.store(false, std::memory_order_relaxed);

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Ext4, 0, reader.getDiskSize());
    EXPECT_TRUE(g_unallocatedMapUnread.load(std::memory_order_relaxed));
    EXPECT_FALSE(rangeCovers(ranges, 7 * 2));  // group 0 allocated block 7
    EXPECT_TRUE(rangeCovers(ranges, 8 * 2));   // group 0 free block 8
    EXPECT_FALSE(rangeCovers(ranges, 65 * 2)); // unread group 1 (starts at 1+64=65) is not all-free

    auto collected = collectUnallocatedForScan(reader, 0, reader.getDiskSize() / 512);
    EXPECT_TRUE(g_unallocatedMapUnread.load(std::memory_order_relaxed));
    EXPECT_FALSE(g_unallocatedUsedFallback.load(std::memory_order_relaxed));
    EXPECT_FALSE(rangeCovers(collected, 7 * 2));
    EXPECT_TRUE(rangeCovers(collected, 8 * 2));
}

TEST(UnallocatedMap, UnreadBitmapEmitsDiscoverySentinel) {
    auto extVol = byteback::testfix::buildExt4CarveVolume();
    constexpr uint32_t bs = 1024;
    extVol.resize(128 * bs, 0);
    byteback::testfix::writeLe32(extVol, bs + 4, 128);
    byteback::testfix::writeLe32(extVol, 2 * bs + 32, 68);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(extVol));
    reader.setMemoryFaultRange(68 * 2, 2);

    std::atomic<bool> running{true};
    std::vector<std::string> sources;
    runCarveScan(reader, [&](const FileRecord& fr) {
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, {}, true);

    bool sawUnread = false;
    for (const auto& s : sources) {
        if (s == kUnallocMapUnreadSource) sawUnread = true;
    }
    EXPECT_TRUE(sawUnread);
    EXPECT_STREQ(g_scanPhase.load(std::memory_order_relaxed), "carve_bitmap_unread");
}

TEST(UnallocatedMap, NtfsBitmapFollowsMftDataRuns) {
    using byteback::testfix::writeLe16;
    using byteback::testfix::writeLe32;
    using byteback::testfix::writeLe64;
    constexpr size_t ss = 512;
    constexpr uint32_t spc = 8;
    constexpr size_t clusterBytes = ss * spc;
    std::vector<uint8_t> img(32 * clusterBytes, 0);
    std::memcpy(img.data() + 3, "NTFS    ", 8);
    writeLe16(img, 0x0B, 512);
    img[0x0D] = static_cast<uint8_t>(spc);
    writeLe64(img, 0x30, 1);
    img[0x40] = 0xF6;
    img[510] = 0x55;
    img[511] = 0xAA;

    const size_t rec0 = clusterBytes;
    std::memcpy(img.data() + rec0, "FILE", 4);
    writeLe16(img, rec0 + 0x14, 0x38);
    writeLe16(img, rec0 + 0x16, 0x01);
    writeLe32(img, rec0 + 0x18, 256);
    writeLe32(img, rec0 + 0x1C, 1024);
    size_t attr = rec0 + 0x38;
    writeLe32(img, attr + 0, 0x80);
    writeLe32(img, attr + 4, 72);
    img[attr + 8] = 1;
    writeLe16(img, attr + 0x20, 0x40);
    writeLe64(img, attr + 0x28, clusterBytes * 2);
    writeLe64(img, attr + 0x30, 8 * 1024);
    img[attr + 0x40] = 0x11;
    img[attr + 0x41] = 0x02;
    img[attr + 0x42] = 0x02;
    writeLe32(img, attr + 72, 0xFFFFFFFF);

    const size_t rec6 = 2 * clusterBytes + 6 * 1024;
    std::memcpy(img.data() + rec6, "FILE", 4);
    writeLe16(img, rec6 + 0x14, 0x38);
    writeLe16(img, rec6 + 0x16, 0x01);
    writeLe32(img, rec6 + 0x18, 80);
    writeLe32(img, rec6 + 0x1C, 1024);
    attr = rec6 + 0x38;
    writeLe32(img, attr + 0, 0x80);
    writeLe32(img, attr + 4, 32);
    img[attr + 8] = 0;
    writeLe32(img, attr + 16, 4);
    writeLe16(img, attr + 20, 24);
    img[attr + 24] = 0xFF;
    img[attr + 25] = 0xFB;
    img[attr + 26] = 0xFF;
    img[attr + 27] = 0xFF;
    writeLe32(img, attr + 32, 0xFFFFFFFF);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Ntfs, 0, reader.getDiskSize());
    ASSERT_FALSE(ranges.empty()) << "$Bitmap rec6 lives in $MFT data runs, not boot LCN+6";
    const uint64_t freeSec = 10ull * spc;
    EXPECT_TRUE(rangeCovers(ranges, freeSec));
    EXPECT_FALSE(rangeCovers(ranges, 0));
}

namespace {

void writeGptDiskHeaderAndEntries(std::vector<uint8_t>& disk,
                                  const std::vector<std::pair<uint64_t, uint64_t>>& parts,
                                  uint32_t ss = 512) {
    // Protective MBR (0xEE) at LBA 0.
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk[0x1BE + 4] = 0xEE;
    byteback::testfix::writeLe32(disk, 0x1BE + 8, 1);
    byteback::testfix::writeLe32(disk, 0x1BE + 12,
                                 static_cast<uint32_t>(disk.size() / ss - 1));

    // Primary GPT header at LBA 1.
    uint8_t* h = disk.data() + ss;
    std::memcpy(h, "EFI PART", 8);
    byteback::testfix::writeLe64(disk, ss + 24, 1);    // MyLBA
    byteback::testfix::writeLe64(disk, ss + 72, 2);    // PartitionEntryLBA
    byteback::testfix::writeLe32(disk, ss + 80, 128);  // NumberOfPartitionEntries
    byteback::testfix::writeLe32(disk, ss + 84, 128);  // SizeOfPartitionEntry

    for (size_t i = 0; i < parts.size(); ++i) {
        const size_t eOff = 2 * ss + i * 128;
        const uint32_t typeGuid1 = (i == 0) ? 0xC12A7328u : 0x0FC63DAFu;
        byteback::testfix::writeLe32(disk, eOff + 0, typeGuid1);
        disk[eOff + 4] = 1;
        disk[eOff + 16] = static_cast<uint8_t>(i + 1); // unique GUID non-zero
        byteback::testfix::writeLe64(disk, eOff + 32, parts[i].first);
        byteback::testfix::writeLe64(disk, eOff + 40, parts[i].first + parts[i].second - 1);
    }
}

// Spec-compliant FAT32 (countOfClusters >= 65525 per Microsoft fatgen103):
// reserved=32, numFats=2, fatSize32=528 -> meta=1088, total=67000 -> 65912 clusters.
// Marks clusters 2..65900 allocated and leaves 65901..65913 free so carving stays fast.
constexpr uint32_t kTestFat32TotalSectors = 67000;
constexpr uint32_t kTestFat32DataRelSector = 32 + 2 * 528; // 1088
constexpr uint32_t kTestFat32FirstFreeCluster = 65901;

void writeMinimalFat32At(std::vector<uint8_t>& disk, uint64_t startSector) {
    constexpr uint32_t ss = 512;
    const size_t base = static_cast<size_t>(startSector * ss);
    disk[base + 0] = 0xEB;
    disk[base + 1] = 0x58;
    disk[base + 2] = 0x90;
    std::memcpy(disk.data() + base + 3, "MSDOS5.0", 8);
    byteback::testfix::writeLe16(disk, base + 11, ss);
    disk[base + 13] = 1;  // spc = 1
    byteback::testfix::writeLe16(disk, base + 14, 32); // reserved
    disk[base + 16] = 2;  // numFats
    byteback::testfix::writeLe16(disk, base + 17, 0);  // rootEntryCount = 0 (FAT32)
    disk[base + 21] = 0xF8;
    byteback::testfix::writeLe32(disk, base + 32, kTestFat32TotalSectors);
    byteback::testfix::writeLe32(disk, base + 36, 528); // fatSize32 (>= 65914*4/512)
    byteback::testfix::writeLe32(disk, base + 44, 2);   // rootCluster = 2
    disk[base + 66] = 0x29;
    byteback::testfix::writeLe32(disk, base + 67, 0x11223344u);
    std::memcpy(disk.data() + base + 82, "FAT32   ", 8);
    disk[base + 510] = 0x55;
    disk[base + 511] = 0xAA;

    // FAT1 at startSector + 32: clusters 2..65900 allocated, 65901..65913 free.
    const size_t fat1 = static_cast<size_t>((startSector + 32) * ss);
    byteback::testfix::writeLe32(disk, fat1 + 0, 0x0FFFFFF8u);
    byteback::testfix::writeLe32(disk, fat1 + 4, 0x0FFFFFFFu);
    for (uint32_t c = 2; c < kTestFat32FirstFreeCluster; ++c) {
        byteback::testfix::writeLe32(disk, fat1 + static_cast<size_t>(c) * 4u, 0x0FFFFFFFu);
    }
}

} // namespace

// Regression: mixed GPT disk (Partition 1 = FAT32 EFI + Partition 2 = XFS)
// must NOT drop Partition 2 just because Partition 1 yielded non-empty ranges.
// Also verifies >1 MiB unpartitioned gaps between and after partitions are included.
TEST(UnallocatedMap, MixedGptFat32EfiAndXfsIncludesPartition2AndGaps) {
    constexpr uint32_t ss = 512;
    constexpr uint64_t kP1Start = 2048;
    constexpr uint64_t kP1Sectors = kTestFat32TotalSectors;
    // Gap 1 between P1 and P2: 4096 sectors = 2 MiB (> 1 MiB)
    constexpr uint64_t kP2Start = kP1Start + kP1Sectors + 4096;
    constexpr uint64_t kP2Sectors = 2048; // 1 MiB XFS
    // Tail gap after P2: 4096 sectors = 2 MiB (> 1 MiB)
    constexpr uint64_t kDiskSectors = kP2Start + kP2Sectors + 4096;

    std::vector<uint8_t> disk(static_cast<size_t>(kDiskSectors * ss), 0);
    writeGptDiskHeaderAndEntries(disk, {{kP1Start, kP1Sectors}, {kP2Start, kP2Sectors}}, ss);
    writeMinimalFat32At(disk, kP1Start);

    // Partition 2: XFS superblock ("XFSB") + recoverable PNG inside Partition 2.
    const size_t xfsOff = static_cast<size_t>(kP2Start * ss);
    std::memcpy(disk.data() + xfsOff, "XFSB", 4);
    byteback::testfix::writeBe32(disk, xfsOff + 4, 4096); // sb_blocksize
    const auto png = byteback::testfix::buildMinimalValidPng();
    std::memcpy(disk.data() + static_cast<size_t>((kP2Start + 64) * ss), png.data(), png.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    auto ranges = collectUnallocatedForScan(reader);
    EXPECT_TRUE(g_unallocatedUsedFallback.load(std::memory_order_relaxed));

    // Partition 1 FAT32: cluster 2 allocated, cluster kTestFat32FirstFreeCluster free.
    EXPECT_FALSE(rangeCovers(ranges, kP1Start + kTestFat32DataRelSector));
    EXPECT_TRUE(rangeCovers(ranges, kP1Start + kTestFat32DataRelSector +
                                        (kTestFat32FirstFreeCluster - 2)));

    // Partition 2 XFS: entire partition must be covered!
    EXPECT_TRUE(rangeCovers(ranges, kP2Start));
    EXPECT_TRUE(rangeCovers(ranges, kP2Start + 64));
    EXPECT_TRUE(rangeCovers(ranges, kP2Start + kP2Sectors - 1));

    // Unpartitioned gaps (> 1 MiB) between P1-P2 and after P2 must be covered!
    EXPECT_TRUE(rangeCovers(ranges, kP1Start + kP1Sectors));
    EXPECT_TRUE(rangeCovers(ranges, kP2Start + kP2Sectors));

    // End-to-end carve on unallocatedOnly=true must carve the PNG inside Partition 2 (XFS).
    std::atomic<bool> running{true};
    size_t carved = 0;
    runCarveScan(reader, [&](const FileRecord& fr) {
        if (fr.source == "carver" || fr.source == "carver_bgc") ++carved;
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, {}, true);
    EXPECT_GE(carved, 1u);
}

// Regression: mixed GPT disk (Partition 1 = FAT32 EFI + Partition 2 = APFS)
// includes Partition 2 APFS while preserving Partition 1 FAT32 exclusions.
TEST(UnallocatedMap, MixedGptFat32EfiAndApfsIncludesApfsPartition) {
    constexpr uint32_t ss = 512;
    constexpr uint64_t kP1Start = 2048;
    constexpr uint64_t kP1Sectors = kTestFat32TotalSectors;
    constexpr uint64_t kP2Start = kP1Start + kP1Sectors;
    constexpr uint64_t kP2Sectors = 2048;
    constexpr uint64_t kDiskSectors = kP2Start + kP2Sectors;

    std::vector<uint8_t> disk(static_cast<size_t>(kDiskSectors * ss), 0);
    writeGptDiskHeaderAndEntries(disk, {{kP1Start, kP1Sectors}, {kP2Start, kP2Sectors}}, ss);
    writeMinimalFat32At(disk, kP1Start);

    const size_t apfsOff = static_cast<size_t>(kP2Start * ss);
    std::memcpy(disk.data() + apfsOff + 32, "NXSB", 4);
    byteback::testfix::writeLe32(disk, apfsOff + 36, 4096);
    byteback::testfix::writeLe64(disk, apfsOff + 40, 256);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    auto ranges = collectUnallocatedForScan(reader);
    EXPECT_TRUE(g_unallocatedUsedFallback.load(std::memory_order_relaxed));
    EXPECT_FALSE(rangeCovers(ranges, kP1Start + kTestFat32DataRelSector));
    EXPECT_TRUE(rangeCovers(ranges, kP1Start + kTestFat32DataRelSector +
                                        (kTestFat32FirstFreeCluster - 2)));
    EXPECT_TRUE(rangeCovers(ranges, kP2Start));
    EXPECT_TRUE(rangeCovers(ranges, kP2Start + kP2Sectors - 1));
}

// Regression: ext4 EXT4_BG_BLOCK_UNINIT (0x0002 per Linux fs/ext4/ext4.h) emits
// the entire block group as unallocated without reading the uninitialized garbage
// bitmap sector, while EXT4_BG_INODE_ZEROED (0x0004) still honors the bitmap.
TEST(UnallocatedMap, Ext4BgBlockUninitIgnoresGarbageBitmapAndDoesNotTriggerOnInodeZeroed) {
    auto extVol = byteback::testfix::buildExt4CarveVolume();
    constexpr uint32_t bs = 1024;
    extVol.resize(128 * bs, 0);
    byteback::testfix::writeLe32(extVol, bs + 4, 128); // 2 groups of 64 blocks

    // Group 0: EXT4_BG_INODE_ZEROED (0x0004) ONLY — bitmap at block 4 is live!
    byteback::testfix::writeLe16(extVol, 2 * bs + 18, 0x0004u);

    // Group 1: EXT4_BG_BLOCK_UNINIT (0x0002) with garbage 0xFF at bitmap block 68.
    byteback::testfix::writeLe32(extVol, 2 * bs + 32 + 0, 68);
    byteback::testfix::writeLe16(extVol, 2 * bs + 32 + 18, 0x0002u);
    std::memset(extVol.data() + 68 * bs, 0xFF, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(extVol));
    // Fault block 68 too — EXT4_BG_BLOCK_UNINIT must NOT read the uninit bitmap!
    reader.setMemoryFaultRange(68 * 2, 2);
    g_unallocatedMapUnread.store(false, std::memory_order_relaxed);

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Ext4, 0, reader.getDiskSize());
    EXPECT_FALSE(g_unallocatedMapUnread.load(std::memory_order_relaxed));

    // Group 0 (0x0004 INODE_ZEROED): allocated block 7 excluded, free block 8 included.
    EXPECT_FALSE(rangeCovers(ranges, 7 * 2));
    EXPECT_TRUE(rangeCovers(ranges, 8 * 2));

    // Group 1 (0x0002 BLOCK_UNINIT, blocks 65..127): 100% unallocated despite 0xFF bitmap!
    for (uint64_t blk = 65; blk < 128; ++blk) {
        EXPECT_TRUE(rangeCovers(ranges, blk * 2)) << "group 1 block " << blk << " missing";
    }
}

// Regression: ext4 EXT4_FEATURE_INCOMPAT_META_BG (0x0010) reads GDT blocks at
// blkIdx >= s_first_meta_bg from group (blkIdx * descsPerBlock).
TEST(UnallocatedMap, Ext4MetaBgReadsDescriptorsFromMetaBlockGroup) {
    constexpr uint32_t bs = 1024;
    constexpr uint32_t blocksPerGroup = 8;
    constexpr uint32_t numGroups = 33; // descsPerBlock = 1024/32 = 32 -> group 32 is blkIdx 1
    constexpr uint32_t totalBlocks = 1 + numGroups * blocksPerGroup; // 265 blocks
    std::vector<uint8_t> img(totalBlocks * bs, 0);

    byteback::testfix::writeLe32(img, bs + 0x04, totalBlocks);
    byteback::testfix::writeLe32(img, bs + 0x14, 1);              // s_first_data_block = 1
    byteback::testfix::writeLe32(img, bs + 0x18, 0);              // s_log_block_size = 0 (1024B)
    byteback::testfix::writeLe32(img, bs + 0x20, blocksPerGroup); // s_blocks_per_group = 8
    byteback::testfix::writeLe16(img, bs + 0x38, 0xEF53u);        // s_magic
    byteback::testfix::writeLe32(img, bs + 0x60, 0x0010u);        // EXT4_FEATURE_INCOMPAT_META_BG
    byteback::testfix::writeLe32(img, bs + 0x64, 0x0001u);        // EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER
    byteback::testfix::writeLe32(img, bs + 0x104, 1u);            // s_first_meta_bg = 1

    // Groups 0..31 live in traditional GDT block 2: mark all as allocated (bitmap block 4 = 0xFF).
    std::memset(img.data() + 4 * bs, 0xFF, bs);
    for (uint32_t g = 0; g < 32; ++g) {
        byteback::testfix::writeLe32(img, 2 * bs + g * 32, 4u);
    }

    // Group 32 (blkIdx = 1 >= s_first_meta_bg): group 32 is not a sparse-super power of 3/5/7,
    // so its META_BG GDT block is at s_first_data_block(1) + 32*8 = block 257.
    constexpr uint32_t kGroup32Start = 1 + 32 * blocksPerGroup; // 257
    constexpr uint32_t kGroup32BitmapBlk = kGroup32Start + 1;   // 258
    byteback::testfix::writeLe32(img, kGroup32Start * bs + 0, kGroup32BitmapBlk);
    // Blocks 257 (GDT) and 258 (bitmap) allocated (bits 0..1); blocks 259..264 free!
    img[kGroup32BitmapBlk * bs] = 0x03u;

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Ext4, 0, reader.getDiskSize());
    EXPECT_FALSE(rangeCovers(ranges, kGroup32Start * 2));
    EXPECT_FALSE(rangeCovers(ranges, (kGroup32Start + 1) * 2));
    EXPECT_TRUE(rangeCovers(ranges, (kGroup32Start + 2) * 2));
    EXPECT_TRUE(rangeCovers(ranges, (kGroup32Start + 7) * 2));
}

// Regression: exFAT 0x81 Allocation Bitmap streams in 4 MiB windows with uint64_t
// offsets/lengths and NO 64 MiB cap — never falling back to FAT scan on >64 MiB
// bitmaps (where NoFatChain live files have FAT[c] == 0).
TEST(UnallocatedMap, ExFatStreamedBitmapOver64MiBPreservesNoFatChain) {
    constexpr uint32_t ss = 512;
    constexpr uint32_t fatOff = 24;
    constexpr uint32_t heapOff = 32;
    // 540,000,000 clusters -> 67,500,000 bitmap bytes (~64.37 MiB > old 64 MiB cap!).
    constexpr uint32_t kClusterCount = 540000000u;
    constexpr uint64_t kNeedBytes = (static_cast<uint64_t>(kClusterCount) + 7ull) / 8ull;
    constexpr uint32_t kBmCluster = 3; // root dir at cluster 2, bitmap starts at cluster 3
    const uint64_t bmBaseOff = static_cast<uint64_t>(heapOff + (kBmCluster - 2)) * ss;
    const uint64_t totalImgBytes = ((bmBaseOff + kNeedBytes + ss - 1) / ss) * ss;

    std::vector<uint8_t> img(static_cast<size_t>(totalImgBytes), 0);
    std::memcpy(img.data() + 3, "EXFAT   ", 8);
    img[510] = 0x55;
    img[511] = 0xAA;
    img[108] = 9; // bytesPerSectorShift = 9 (512)
    img[109] = 0; // sectorsPerClusterShift = 0 (1 sector/cluster)
    img[110] = 1; // numFats = 1
    byteback::testfix::writeLe32(img, 80, fatOff);
    byteback::testfix::writeLe32(img, 84, 8);
    byteback::testfix::writeLe32(img, 88, heapOff);
    byteback::testfix::writeLe32(img, 92, kClusterCount);
    byteback::testfix::writeLe32(img, 96, 2); // rootDirectoryCluster = 2

    // Root directory entry 0x81 (Allocation Bitmap): FAT left all-zero (NoFatChain!).
    const size_t rootOff = static_cast<size_t>(heapOff * ss);
    img[rootOff] = 0x81;
    img[rootOff + 1] = 0x00;
    byteback::testfix::writeLe32(img, rootOff + 20, kBmCluster);
    byteback::testfix::writeLe64(img, rootOff + 24, kNeedBytes);

    // Mark every cluster allocated (0xFF), then clear 3 clusters across multiple
    // 4 MiB streaming windows (including past the old 64 MiB cap!).
    std::memset(img.data() + static_cast<size_t>(bmBaseOff), 0xFF, static_cast<size_t>(kNeedBytes));
    auto clearClusterBit = [&](uint64_t idx) {
        img[static_cast<size_t>(bmBaseOff + (idx / 8ull))] &=
            static_cast<uint8_t>(~(1u << (idx % 8ull)));
    };
    const uint64_t freeIdx0 = 5ull;            // window 0
    const uint64_t freeIdx1 = 40000000ull;     // byte 5,000,000 (past first 4 MiB window)
    const uint64_t freeIdx2 = 539999999ull;    // last bit (past 64 MiB cap)
    clearClusterBit(freeIdx0);
    clearClusterBit(freeIdx1);
    clearClusterBit(freeIdx2);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::ExFat, 0, reader.getDiskSize());
    ASSERT_EQ(ranges.size(), 3u);
    EXPECT_EQ(ranges[0].start, heapOff + freeIdx0);
    EXPECT_EQ(ranges[0].count, 1u);
    EXPECT_EQ(ranges[1].start, heapOff + freeIdx1);
    EXPECT_EQ(ranges[1].count, 1u);
    EXPECT_EQ(ranges[2].start, heapOff + freeIdx2);
    EXPECT_EQ(ranges[2].count, 1u);
    // NoFatChain live clusters (FAT == 0, bitmap bit == 1) must stay excluded.
    EXPECT_FALSE(rangeCovers(ranges, heapOff + 10));
    EXPECT_FALSE(rangeCovers(ranges, heapOff + 539999998ull));
}

// Regression: unreadable 0x81 Allocation Bitmap must NOT fall back to FAT scan
// (which would mark contiguous NoFatChain live files as unallocated).
TEST(UnallocatedMap, ExFatUnreadAllocationBitmapDoesNotFallBackToFat) {
    constexpr uint32_t ss = 512;
    constexpr uint32_t fatOff = 24;
    constexpr uint32_t heapOff = 32;
    std::vector<uint8_t> img(64 * ss, 0);
    std::memcpy(img.data() + 3, "EXFAT   ", 8);
    img[510] = 0x55;
    img[511] = 0xAA;
    img[108] = 9;
    img[109] = 0;
    img[110] = 1;
    byteback::testfix::writeLe32(img, 80, fatOff);
    byteback::testfix::writeLe32(img, 84, 1);
    byteback::testfix::writeLe32(img, 88, heapOff);
    byteback::testfix::writeLe32(img, 92, 16);
    byteback::testfix::writeLe32(img, 96, 2);

    const size_t rootOff = heapOff * ss;
    img[rootOff] = 0x81;
    byteback::testfix::writeLe32(img, rootOff + 20, 3);
    byteback::testfix::writeLe64(img, rootOff + 24, 2);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(heapOff + 1, 1); // fault bitmap cluster 3
    g_unallocatedMapUnread.store(false, std::memory_order_relaxed);

    auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::ExFat, 0, reader.getDiskSize());
    EXPECT_TRUE(ranges.empty());
    EXPECT_TRUE(g_unallocatedMapUnread.load(std::memory_order_relaxed));
}

// Regression: NTFS 4Kn spc normalization ((bps * spc) / reader.getSectorSize())
// for both 4Kn disks (sectorSize=4096, bps=512, spc=8 -> 1) and 512B-imaged 4Kn
// volumes (sectorSize=512, bps=4096, spc=1 -> 8), with non-resident streamed $Bitmap.
TEST(UnallocatedMap, Ntfs4KnSpcNormalizationAndStreamedBitmap) {
    using byteback::testfix::writeLe16;
    using byteback::testfix::writeLe32;
    using byteback::testfix::writeLe64;

    auto buildNtfsWithNonResBitmap = [](uint16_t bpbBps, uint8_t bpbSpc) {
        const size_t clusterBytes = static_cast<size_t>(bpbBps) * bpbSpc; // 4096
        std::vector<uint8_t> img(64 * clusterBytes, 0);
        std::memcpy(img.data() + 3, "NTFS    ", 8);
        writeLe16(img, 0x0B, bpbBps);
        img[0x0D] = bpbSpc;
        writeLe64(img, 0x30, 1); // $MFT at cluster 1
        img[0x40] = 0xF6;        // 1024-byte MFT records
        img[510] = 0x55;
        img[511] = 0xAA;

        // $MFT record 0 at cluster 1: non-resident $DATA spanning clusters 1..2.
        const size_t rec0 = 1 * clusterBytes;
        std::memcpy(img.data() + rec0, "FILE", 4);
        writeLe16(img, rec0 + 0x14, 0x38);
        writeLe16(img, rec0 + 0x16, 0x01);
        writeLe32(img, rec0 + 0x18, 256);
        writeLe32(img, rec0 + 0x1C, 1024);
        size_t attr = rec0 + 0x38;
        writeLe32(img, attr + 0, 0x80);
        writeLe32(img, attr + 4, 72);
        img[attr + 8] = 1;
        writeLe16(img, attr + 0x20, 0x40);
        writeLe64(img, attr + 0x28, clusterBytes * 2);
        writeLe64(img, attr + 0x30, 8 * 1024);
        img[attr + 0x40] = 0x11;
        img[attr + 0x41] = 0x02; // len = 2 clusters
        img[attr + 0x42] = 0x01; // LCN = 1
        writeLe32(img, attr + 72, 0xFFFFFFFF);

        // $Bitmap record 6 at cluster 1 + 6*1024 (= cluster 2 + 2048):
        // non-resident $DATA at cluster 4 (1 cluster = 4096 bytes).
        const size_t rec6 = 1 * clusterBytes + 6 * 1024;
        std::memcpy(img.data() + rec6, "FILE", 4);
        writeLe16(img, rec6 + 0x14, 0x38);
        writeLe16(img, rec6 + 0x16, 0x01);
        writeLe32(img, rec6 + 0x18, 256);
        writeLe32(img, rec6 + 0x1C, 1024);
        attr = rec6 + 0x38;
        writeLe32(img, attr + 0, 0x80);
        writeLe32(img, attr + 4, 72);
        img[attr + 8] = 1;
        writeLe16(img, attr + 0x20, 0x40);
        writeLe64(img, attr + 0x28, clusterBytes);
        writeLe64(img, attr + 0x30, 8);
        img[attr + 0x40] = 0x11;
        img[attr + 0x41] = 0x01; // len = 1 cluster
        img[attr + 0x42] = 0x04; // LCN = 4
        writeLe32(img, attr + 72, 0xFFFFFFFF);

        // Bitmap at cluster 4: all 64 clusters allocated except cluster 12 and 45.
        const size_t bmOff = 4 * clusterBytes;
        std::memset(img.data() + bmOff, 0xFF, 8);
        img[bmOff + (12 / 8)] &= static_cast<uint8_t>(~(1u << (12 % 8)));
        img[bmOff + (45 / 8)] &= static_cast<uint8_t>(~(1u << (45 % 8)));
        return img;
    };

    // Case A: 4Kn physical disk (sectorSize=4096) with BPB bps=512, spc=8 -> readerSpc=1.
    {
        DiskReader reader4k;
        reader4k.attachMemoryVolume(buildNtfsWithNonResBitmap(512, 8), 4096);
        auto ranges = buildUnallocatedRanges(reader4k, VolumeFsKind::Ntfs, 0, reader4k.getDiskSize());
        ASSERT_EQ(ranges.size(), 2u);
        EXPECT_EQ(ranges[0].start, 12u);
        EXPECT_EQ(ranges[0].count, 1u);
        EXPECT_EQ(ranges[1].start, 45u);
        EXPECT_EQ(ranges[1].count, 1u);
    }

    // Case B: 512B image (sectorSize=512) of 4Kn NTFS (BPB bps=4096, spc=1) -> readerSpc=8.
    {
        DiskReader reader512;
        reader512.attachMemoryVolume(buildNtfsWithNonResBitmap(4096, 1), 512);
        auto ranges = buildUnallocatedRanges(reader512, VolumeFsKind::Ntfs, 0, reader512.getDiskSize());
        ASSERT_EQ(ranges.size(), 2u);
        EXPECT_EQ(ranges[0].start, 12u * 8u);
        EXPECT_EQ(ranges[0].count, 8u);
        EXPECT_EQ(ranges[1].start, 45u * 8u);
        EXPECT_EQ(ranges[1].count, 8u);
    }
}
