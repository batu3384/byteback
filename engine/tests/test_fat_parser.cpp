#include "byteback_fs.h"
#include "byteback_io.h"
#include "byteback_recovery.h"
#include "test_temp_path.h"
#include "fixtures/volume_fixtures.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace byteback;

TEST(FatParser, ListsRootFileOnFat16Superfloppy) {
    auto img = byteback::testfix::buildFat16Volume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<std::string> names;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
    }, &running));

    bool found = false;
    for (const auto& n : names) {
        if (n.find("TEST") != std::string::npos) found = true;
    }
    EXPECT_TRUE(found) << "expected TEST.TXT in FAT16 root";
}

TEST(FatParser, VolumeLabelDirentIsDiscoveryNotFile) {
    auto img = byteback::testfix::buildFat16Volume();
    constexpr uint32_t ss = 512;
    const uint32_t rootStart = 1 + 2 * 16;
    const size_t de = static_cast<size_t>(rootStart) * ss + 32;
    std::memcpy(img.data() + de, "MY VOLUME  ", 11);
    img[de + 11] = 0x08;

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawLabel = false;
    bool sawAsFatFile = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "fat_vol_label" && fr.name == "MY VOLUME") sawLabel = true;
        if (fr.source == "fat" && fr.name == "MY VOLUME") sawAsFatFile = true;
    }, &running));
    EXPECT_TRUE(sawLabel) << "ATTR_VOLUME 0x08 must emit fat_vol_label";
    EXPECT_FALSE(sawAsFatFile) << "volume label must not look like a recoverable fat file";
}

TEST(FatParser, DirentDatesSetModifiedAt) {
    auto img = byteback::testfix::buildFat16Volume();
    constexpr uint32_t ss = 512;
    const uint32_t rootStart = 1 + 2 * 16;
    const size_t de = static_cast<size_t>(rootStart) * ss;
    testfix::writeLe16(img, de + 14, 0);
    testfix::writeLe16(img, de + 16, 0x5022);
    testfix::writeLe16(img, de + 22, 0);
    testfix::writeLe16(img, de + 24, 0x5022);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    int64_t got = 0;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "fat" && fr.name.find("TEST") != std::string::npos) got = fr.modifiedAt;
    }, &running));
    EXPECT_EQ(got, 1577923200) << "FAT dirent wrtDate 2020-01-02 must set modifiedAt";
}

TEST(FatParser, BackupBootUsedWhenPrimaryBpbWiped) {
    constexpr uint32_t ss = 512;
    constexpr uint32_t reserved = 32;
    constexpr uint32_t fatSectors = 16;
    constexpr uint32_t totalSectors = 4200;
    std::vector<uint8_t> img(static_cast<size_t>(totalSectors) * ss, 0);
    img[0] = 0xEB; img[1] = 0x3C; img[2] = 0x90;
    testfix::writeLe16(img, 0x0B, static_cast<uint16_t>(ss));
    img[0x0D] = 1;
    testfix::writeLe16(img, 0x0E, static_cast<uint16_t>(reserved));
    img[0x10] = 2;
    testfix::writeLe16(img, 0x11, 16);
    img[0x15] = 0xF8;
    testfix::writeLe16(img, 0x16, static_cast<uint16_t>(fatSectors));
    testfix::writeLe32(img, 0x20, totalSectors);
    img[0x42] = 0x29;
    std::memcpy(img.data() + 0x36, "FAT16   ", 8);
    testfix::writeLe16(img, 0x32, 6);
    img[510] = 0x55;
    img[511] = 0xAA;

    const uint32_t fatStart = reserved;
    const uint32_t rootStart = fatStart + 2 * fatSectors;
    const uint32_t dataStart = rootStart + 1;
    testfix::writeLe16(img, fatStart * ss + 4, 0xFFFF);
    const size_t de = static_cast<size_t>(rootStart) * ss;
    std::memcpy(img.data() + de, "TEST    TXT", 11);
    img[de + 11] = 0x20;
    testfix::writeLe16(img, de + 26, 2);
    testfix::writeLe32(img, de + 28, 11);
    const char payload[] = "Hello FAT16";
    std::memcpy(img.data() + static_cast<size_t>(dataStart) * ss, payload, sizeof(payload) - 1);

    std::memcpy(img.data() + 6 * ss, img.data(), ss);
    img[0x0B] = 0;
    img[0x0C] = 0;
    img[0x0D] = 0;

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::vector<std::string> names;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
    }, &running));
    bool found = false;
    for (const auto& n : names) {
        if (n.find("TEST") != std::string::npos) found = true;
    }
    EXPECT_TRUE(found) << "FAT backup boot at reserved sector 6 must restore root";
}

TEST(FatParser, ScanAtPartitionOffset) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    std::vector<std::string> names;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
    }, &running, 2048ull * 512));

    EXPECT_FALSE(names.empty());
}

TEST(FatParser, UnreadRootIsSentinelNotEmptyDirectory) {
    auto img = byteback::testfix::buildFat16Volume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // reserved=1, 2 FATs × 16 sectors → root at sector 33.
    reader.setMemoryFaultRange(33, 1);

    std::vector<std::string> names;
    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, &running));

    bool sawTest = false;
    bool sawUnread = false;
    for (const auto& n : names) {
        if (n.find("TEST") != std::string::npos) sawTest = true;
    }
    for (const auto& s : sources) {
        if (s == "fat_dir_unread") sawUnread = true;
    }
    EXPECT_FALSE(sawTest) << "unread FAT root must not parse 0x00 as an empty directory of TEST.TXT";
    EXPECT_TRUE(sawUnread);
}

TEST(FatParser, UnreadFatTableIsChainSentinelNotCompleteFile) {
    auto img = byteback::testfix::buildFat16Volume();
    // Stretch TEST.TXT across clusters 2->3 (600 bytes) so a FAT unread after
    // the first hop is distinguishable from a genuine one-cluster EOC.
    byteback::testfix::writeLe16(img, 512 + 4, 3);       // FAT[2] = 3
    byteback::testfix::writeLe16(img, 512 + 6, 0xFFFF);  // FAT[3] = EOC
    byteback::testfix::writeLe32(img, 33 * 512 + 28, 600);
    std::memset(img.data() + 34 * 512, 'A', 512);
    std::memset(img.data() + 35 * 512, 'B', 88);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(1, 1); // FAT starts at reserved=1

    std::vector<FileRecord> files;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        files.push_back(fr);
    }, &running));

    const FileRecord* test = nullptr;
    bool sawChain = false;
    for (const auto& fr : files) {
        if (fr.name.find("TEST") != std::string::npos) test = &fr;
        if (fr.source == "fat_chain_unread") sawChain = true;
    }
    ASSERT_NE(test, nullptr);
    EXPECT_EQ(test->runs.size(), 1u) << "unread FAT must not invent the rest of the chain";
    EXPECT_LE(test->confidence, 35);
    EXPECT_TRUE(sawChain);
}

namespace {

void writeLe16(std::vector<uint8_t>& img, size_t off, uint16_t v) {
    if (off + 2 > img.size()) img.resize(off + 2, 0);
    img[off] = static_cast<uint8_t>(v & 0xFF);
    img[off + 1] = static_cast<uint8_t>(v >> 8);
}

void writeLe32(std::vector<uint8_t>& img, size_t off, uint32_t v) {
    if (off + 4 > img.size()) img.resize(off + 4, 0);
    img[off] = static_cast<uint8_t>(v);
    img[off + 1] = static_cast<uint8_t>(v >> 8);
    img[off + 2] = static_cast<uint8_t>(v >> 16);
    img[off + 3] = static_cast<uint8_t>(v >> 24);
}

void writeLe64(std::vector<uint8_t>& img, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        if (off + static_cast<size_t>(i) >= img.size()) img.resize(off + 8, 0);
        img[off + i] = static_cast<uint8_t>(v >> (8 * i));
    }
}

std::vector<uint8_t> buildExFatWithGappedDeletedSet() {
    constexpr uint32_t ss = 512;
    constexpr uint32_t fatOff = 24;
    constexpr uint32_t heapOff = 25;
    constexpr uint32_t totalSectors = 64;
    std::vector<uint8_t> img(totalSectors * ss, 0);

    std::memcpy(img.data() + 3, "EXFAT   ", 8);
    img[510] = 0x55;
    img[511] = 0xAA;
    img[108] = 9;  // bytesPerSectorShift
    img[109] = 0;  // sectorsPerClusterShift
    img[110] = 1;  // numFats
    writeLe32(img, 80, fatOff);
    writeLe32(img, 84, 1);
    writeLe32(img, 88, heapOff);
    writeLe32(img, 92, 8);
    writeLe32(img, 96, 2); // root cluster

    writeLe32(img, fatOff * ss + 8, 0xFFFFFFFF);
    writeLe32(img, fatOff * ss + 12, 0xFFFFFFFF);

    const uint16_t chk = 0xBEEF;
    size_t de = heapOff * ss;
    img[de] = 0x85; // file in use
    img[de + 1] = 2; // stream + 1 name
    writeLe16(img, de + 2, chk);
    img[de + 4] = 0x00; // not directory

    de += 32;
    img[de] = 0x05; // unrelated deleted file set starter
    img[de + 1] = 1;
    writeLe16(img, de + 2, 0x0001);

    de += 32;
    img[de] = 0xC0; // stream (spec entry type; secondaries carry no checksum)
    img[de + 3] = 8; // name length (LOST.DAT)
    writeLe32(img, de + 20, 3); // first cluster
    writeLe64(img, de + 24, 17); // data length (spec offset 24)

    de += 32;
    img[de] = 0xC1; // name
    static const uint8_t lostName[] = {'L',0,'O',0,'S',0,'T',0,'.',0,'D',0,'A',0,'T',0};
    std::memcpy(img.data() + de + 2, lostName, sizeof(lostName)); // chars start at byte 2

    const char payload[] = "recovered!";
    std::memcpy(img.data() + (heapOff + 1) * ss, payload, sizeof(payload) - 1);
    return img;
}

std::vector<uint8_t> buildExFatPartialDeletedChain() {
    constexpr uint32_t ss = 512;
    constexpr uint32_t fatOff = 24;
    constexpr uint32_t heapOff = 25;
    constexpr uint32_t totalSectors = 64;
    std::vector<uint8_t> img(totalSectors * ss, 0);

    std::memcpy(img.data() + 3, "EXFAT   ", 8);
    img[510] = 0x55;
    img[511] = 0xAA;
    img[108] = 9;
    img[109] = 0;
    img[110] = 1;
    writeLe32(img, 80, fatOff);
    writeLe32(img, 84, 1);
    writeLe32(img, 88, heapOff);
    writeLe32(img, 92, 8);
    writeLe32(img, 96, 2);

    writeLe32(img, fatOff * ss + 8, 0xFFFFFFFF);
    writeLe32(img, fatOff * ss + 12, 0xFFFFFFFF);
    writeLe32(img, fatOff * ss + 3 * 4, 0xFFFFFFFF); // cluster 3 EOC — single cluster chain

    const uint16_t chk = 0xCAFE;
    size_t de = heapOff * ss;
    img[de] = 0x05; // deleted file set
    img[de + 1] = 2;
    writeLe16(img, de + 2, chk);

    de += 32;
    img[de] = 0x40; // deleted stream (0xC0 minus the in-use bit)
    writeLe32(img, de + 20, 3);
    writeLe64(img, de + 24, 50000); // logical size >> one cluster (spec offset 24)

    de += 32;
    img[de] = 0xC1;
    static const uint8_t name[] = {'B',0,'I',0,'G',0,'.',0,'D',0,'A',0,'T',0};
    std::memcpy(img.data() + de + 2, name, sizeof(name));
    return img;
}

uint8_t fatLfnChecksum(const uint8_t n[11]) {
    uint8_t sum = 0;
    for (int i = 0; i < 11; ++i)
        sum = static_cast<uint8_t>(((sum & 1) << 7) + (sum >> 1) + n[i]);
    return sum;
}

void writeFatLfnEntry(std::vector<uint8_t>& img, size_t off, uint8_t ord, uint8_t chk,
                      const uint16_t chars[13], bool deleted) {
    img[off] = deleted ? 0xE5 : ord;
    for (int i = 0; i < 5; ++i) writeLe16(img, off + 1 + static_cast<size_t>(i) * 2, chars[i]);
    img[off + 11] = 0x0F;
    img[off + 12] = 0;
    img[off + 13] = chk;
    for (int i = 0; i < 6; ++i) writeLe16(img, off + 14 + static_cast<size_t>(i) * 2, chars[5 + i]);
    img[off + 26] = 0;
    img[off + 27] = 0;
    for (int i = 0; i < 2; ++i) writeLe16(img, off + 28 + static_cast<size_t>(i) * 2, chars[11 + i]);
}

std::vector<uint8_t> buildFat16Utf8LfnVolume(bool deleted) {
    auto img = byteback::testfix::buildFat16Volume();
    const uint8_t shortName[11] = {'G', 'U', 'N', 'E', 'S', ' ', ' ', ' ', 'J', 'P', 'G'};
    const uint8_t chk = fatLfnChecksum(shortName);
    const uint16_t lfn[13] = {
        'G', 0x00FC, 'n', 'e', 0x015F, '.', 'j', 'p', 'g', 0, 0xFFFF, 0xFFFF, 0xFFFF
    };
    const size_t root = 33 * 512;
    writeFatLfnEntry(img, root, 0x41, chk, lfn, deleted);
    std::memcpy(img.data() + root + 32, shortName, 11);
    img[root + 32 + 11] = 0x20;
    if (deleted) img[root + 32] = 0xE5;
    writeLe16(img, root + 32 + 26, 2);
    writeLe32(img, root + 32 + 28, 11);
    return img;
}

} // namespace

TEST(FatParser, ExFatToleratesGappedEntrySet) {
    auto img = buildExFatWithGappedDeletedSet();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "LOST.DAT") found = true;
    }, &running));
    EXPECT_TRUE(found);
}

TEST(FatParser, ExFatVolumeLabelIsDiscoveryNotFile) {
    auto img = buildExFatWithGappedDeletedSet();
    constexpr uint32_t ss = 512;
    constexpr uint32_t heapOff = 25;
    uint8_t* heap = img.data() + heapOff * ss;
    std::memmove(heap + 32, heap, 128);
    std::memset(heap, 0, 32);
    heap[0] = 0x83;
    heap[1] = 8;
    const char* lab = "BYTEBACK";
    for (int i = 0; i < 8; ++i) {
        heap[2 + i * 2] = static_cast<uint8_t>(lab[i]);
        heap[3 + i * 2] = 0;
    }

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawLabel = false;
    bool sawAsFatFile = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "exfat_vol_label" && fr.name == "BYTEBACK") sawLabel = true;
        if (fr.source == "fat" && fr.name == "BYTEBACK") sawAsFatFile = true;
    }, &running));
    EXPECT_TRUE(sawLabel) << "exFAT Volume Label 0x83 must emit exfat_vol_label";
    EXPECT_FALSE(sawAsFatFile);
}

TEST(FatParser, ExFatBackupBootUsedWhenPrimaryOemWiped) {
    auto img = buildExFatWithGappedDeletedSet();
    constexpr uint32_t ss = 512;
    std::memcpy(img.data() + 12 * ss, img.data(), ss);
    std::memset(img.data() + 3, 0, 8);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "LOST.DAT") found = true;
    }, &running));
    EXPECT_TRUE(found) << "exFAT backup boot at sector 12 must restore directory";
}

TEST(FatParser, ExFatPartialDeletedChainCapsConfidence) {
    auto img = buildExFatPartialDeletedChain();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord hit{};
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "BIG.DAT") hit = fr;
    }, &running));
    EXPECT_EQ(hit.status, 0);
    EXPECT_LE(hit.confidence, 35);
    EXPECT_GT(hit.sizeBytes, hit.runs.size() ? hit.runs[0].sectorCount * 512 : 0u);
}

TEST(FatParser, ExFatSpecStreamEntryYieldsRealSize) {
    // Regression: the stream dentry must be recognized by its spec type
    // (0xC0) with FileNameLength at byte 3 and DataLength at 24..31.
    auto img = buildExFatWithGappedDeletedSet();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord hit{};
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "LOST.DAT") hit = fr;
    }, &running));
    ASSERT_FALSE(hit.runs.empty());
    EXPECT_EQ(hit.sizeBytes, 17u);
    EXPECT_EQ(hit.runs[0].startSector, 25u + 1u); // cluster 3 in heap starting at sector 25
}

TEST(FatParser, Utf8LfnSurvivesTurkish) {
    auto img = buildFat16Utf8LfnVolume(false);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::string name;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find(".jpg") != std::string::npos || fr.name.find(".JPG") != std::string::npos)
            name = fr.name;
    }, &running));
    const unsigned char expected[] = {'G', 0xC3, 0xBC, 'n', 'e', 0xC5, 0x9F, '.', 'j', 'p', 'g'};
    ASSERT_EQ(name.size(), sizeof(expected));
    for (size_t i = 0; i < sizeof(expected); ++i) {
        EXPECT_EQ(static_cast<unsigned char>(name[i]), expected[i]) << "i=" << i;
    }
}

TEST(FatParser, DeletedLfnRestoresLongName) {
    auto img = buildFat16Utf8LfnVolume(true);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::string name;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.status == 0 && fr.source == "fat") name = fr.name;
    }, &running));
    const unsigned char expected[] = {'G', 0xC3, 0xBC, 'n', 'e', 0xC5, 0x9F, '.', 'j', 'p', 'g'};
    ASSERT_EQ(name.size(), sizeof(expected)) << "name=" << name;
    for (size_t i = 0; i < sizeof(expected); ++i) {
        EXPECT_EQ(static_cast<unsigned char>(name[i]), expected[i]) << "i=" << i;
    }
}

TEST(FatParser, ZeroSectorsPerClusterReturnsCleanly) {
    // Regression: sectorsPerCluster == 0 used to divide by zero.
    auto img = byteback::testfix::buildFat16Volume();
    img[0x0D] = 0; // BPB_SecPerClus = 0
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::atomic<bool> running{true};
    FATParser fat;
    EXPECT_TRUE(fat.scan(reader, [](const FileRecord&) {}, &running));
}

namespace {

// FAT32 with a cyclic directory chain: FAT[2] = 3 and FAT[3] = 2.
std::vector<uint8_t> buildFat32CyclicRootChainVolume() {
    constexpr uint32_t ss = 512;
    constexpr uint32_t reserved = 1;
    constexpr uint32_t fatSectors = 2;
    constexpr uint32_t numFats = 1;
    // countOfClusters >= 65525 => FAT32. spc=1 keeps the image at ~32 MB.
    const uint32_t dataSectors = 65530;
    const uint32_t totalSectors = reserved + numFats * fatSectors + dataSectors;

    std::vector<uint8_t> img(static_cast<size_t>(totalSectors) * ss, 0);
    const uint32_t fatStart = reserved;
    const uint32_t dataStart = fatStart + numFats * fatSectors;

    img[0] = 0xEB; img[1] = 0x3C; img[2] = 0x90;
    writeLe16(img, 0x0B, static_cast<uint16_t>(ss));
    img[0x0D] = 1;               // sectors per cluster
    writeLe16(img, 0x0E, static_cast<uint16_t>(reserved));
    img[0x10] = static_cast<uint8_t>(numFats);
    writeLe16(img, 0x11, 0);     // rootEntryCount (FAT32: 0)
    writeLe16(img, 0x16, static_cast<uint16_t>(fatSectors)); // FAT size 16 (0 => 32)
    writeLe32(img, 0x20, totalSectors);
    writeLe32(img, 0x24, fatSectors);  // FAT size 32
    writeLe32(img, 0x2C, 2);           // root cluster
    std::memcpy(img.data() + 0x52, "FAT32   ", 8);

    // Cyclic chain: cluster 2 -> 3 -> 2.
    writeLe32(img, static_cast<size_t>(fatStart) * ss + 2 * 4, 3);
    writeLe32(img, static_cast<size_t>(fatStart) * ss + 3 * 4, 2);
    (void)dataStart;
    return img;
}

} // namespace

TEST(FatParser, CyclicFat32RootChainTerminates) {
    // Regression: a cyclic FAT chain used to spin the FAT32 directory walk
    // forever; the scan must return.
    auto img = buildFat32CyclicRootChainVolume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::atomic<bool> running{true};
    FATParser fat;
    EXPECT_TRUE(fat.scan(reader, [](const FileRecord&) {}, &running));
}

// ---- Wave 3 Track D regression tests ---------------------------------------

namespace {

uint16_t calcExfatSetChecksum(const uint8_t* entries, size_t byteLen) {
    uint16_t sum = 0;
    for (size_t i = 0; i < byteLen; ++i) {
        if (i == 2 || i == 3) continue;
        sum = static_cast<uint16_t>(((sum & 1u) ? 0x8000u : 0u) + (sum >> 1) + entries[i]);
    }
    return sum;
}

void writeExfatSet(std::vector<uint8_t>& img, size_t off, const std::string& asciiName,
                   uint32_t firstCluster, uint64_t dataLen, bool inUse, bool noFatChain,
                   bool corruptChecksum = false) {
    uint8_t set[96]{};
    set[0] = 0x85;
    set[1] = 2; // stream + 1 name entry (<= 15 chars)
    set[4] = 0x20; // archive attribute
    set[32 + 0] = 0xC0;
    set[32 + 1] = noFatChain ? 0x03 : 0x01; // AllocationPossible | optional NoFatChain
    set[32 + 3] = static_cast<uint8_t>(asciiName.size());
    for (int i = 0; i < 8; ++i) set[32 + 8 + i] = static_cast<uint8_t>((dataLen >> (8 * i)) & 0xFF);
    for (int i = 0; i < 4; ++i) set[32 + 20 + i] = static_cast<uint8_t>((firstCluster >> (8 * i)) & 0xFF);
    for (int i = 0; i < 8; ++i) set[32 + 24 + i] = static_cast<uint8_t>((dataLen >> (8 * i)) & 0xFF);
    set[64 + 0] = 0xC1;
    for (size_t i = 0; i < asciiName.size() && i < 15; ++i) {
        set[64 + 2 + i * 2] = static_cast<uint8_t>(asciiName[i]);
        set[64 + 3 + i * 2] = 0;
    }
    uint16_t chk = calcExfatSetChecksum(set, sizeof(set));
    if (corruptChecksum) chk ^= 0x55AAu;
    set[2] = static_cast<uint8_t>(chk & 0xFF);
    set[3] = static_cast<uint8_t>(chk >> 8);
    if (!inUse) {
        set[0] &= 0x7Fu;
        set[32] &= 0x7Fu;
        set[64] &= 0x7Fu;
    }
    if (off + sizeof(set) > img.size()) img.resize(off + sizeof(set), 0);
    std::memcpy(img.data() + off, set, sizeof(set));
}

} // namespace

TEST(FatParser, FourKnReaderWith512BpsFat16RecoversByteExact) {
    // 512B-BPS FAT16 volume placed at partition offset 8 * 4096 inside a 4Kn disk.
    auto fatVol = byteback::testfix::buildFat16Volume();
    constexpr uint32_t kReaderSec = 4096;
    constexpr uint64_t kPartOff = 8ull * kReaderSec;
    const size_t totalBytes = ((kPartOff + fatVol.size() + kReaderSec - 1) / kReaderSec) * kReaderSec;
    std::vector<uint8_t> disk(totalBytes, 0);
    std::memcpy(disk.data() + kPartOff, fatVol.data(), fatVol.size());

    // Overwrite TEST.TXT payload at cluster 2 (dataStart = 34 * 512 inside fatVol)
    const std::string want = "4KN_FAT16_OFFSET_OK!";
    const size_t rootOff = kPartOff + 33ull * 512;
    writeLe32(disk, rootOff + 28, static_cast<uint32_t>(want.size()));
    std::memcpy(disk.data() + kPartOff + 34ull * 512, want.data(), want.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk), kReaderSec);

    FileRecord hit{};
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.source == "fat" && fr.name.find("TEST") != std::string::npos) hit = fr;
    }, &running, kPartOff));
    ASSERT_FALSE(hit.name.empty()) << "512B FAT16 on 4Kn disk must not suffer 8x offset shift";
    ASSERT_FALSE(hit.runs.empty());

    const auto dir = bytebackTestTemp("bb_fat16_4kn_dir");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    RecoveryEngine engine;
    auto res = engine.recoverFile(reader, hit, dir.string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(got, want);
    std::filesystem::remove_all(dir);
}

TEST(FatParser, FourKBpsExFatOn512ReaderRecoversByteExact) {
    constexpr uint32_t kBps = 4096;
    constexpr uint32_t kPartOff = 2048 * 512; // 1 MiB partition offset on 512B reader
    constexpr uint32_t kFatOff = 24;
    constexpr uint32_t kHeapOff = 32;
    std::vector<uint8_t> disk(kPartOff + 48 * kBps, 0);

    const size_t bpb = kPartOff;
    std::memcpy(disk.data() + bpb + 3, "EXFAT   ", 8);
    disk[bpb + 510] = 0x55;
    disk[bpb + 511] = 0xAA;
    writeLe32(disk, bpb + 80, kFatOff);
    writeLe32(disk, bpb + 84, 4);
    writeLe32(disk, bpb + 88, kHeapOff);
    writeLe32(disk, bpb + 92, 16);
    writeLe32(disk, bpb + 96, 2); // root cluster = 2
    disk[bpb + 108] = 12; // 4096 bytes/sector
    disk[bpb + 109] = 0;  // 1 sector/cluster
    disk[bpb + 110] = 1;

    writeLe32(disk, bpb + kFatOff * kBps + 2 * 4, 0xFFFFFFFFu);
    writeLe32(disk, bpb + kFatOff * kBps + 3 * 4, 0xFFFFFFFFu);

    const std::string want = "4K_EXFAT_ON_512E_OK!";
    writeExfatSet(disk, bpb + kHeapOff * kBps, "FOURK.TXT", 3, want.size(), true, false);
    std::memcpy(disk.data() + bpb + (kHeapOff + 1) * kBps, want.data(), want.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk), 512);
    FileRecord hit{};
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name == "FOURK.TXT") hit = fr;
    }, &running, kPartOff));
    ASSERT_FALSE(hit.runs.empty());
    EXPECT_EQ(hit.runs[0].startSector, (kPartOff + (kHeapOff + 1) * kBps) / 512u);

    const auto dir = bytebackTestTemp("bb_exfat_4k_on_512_dir");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    RecoveryEngine engine;
    auto res = engine.recoverFile(reader, hit, dir.string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(got, want);
    std::filesystem::remove_all(dir);
}

TEST(FatParser, ExFatSetChecksumAndDeletedNoFatChainBitmapGuard) {
    constexpr uint32_t ss = 512;
    constexpr uint32_t fatOff = 24;
    constexpr uint32_t heapOff = 26;
    std::vector<uint8_t> img(64 * ss, 0);

    std::memcpy(img.data() + 3, "EXFAT   ", 8);
    img[510] = 0x55;
    img[511] = 0xAA;
    img[108] = 9; // 512B/sec
    img[109] = 0; // 1 sec/cluster
    img[110] = 1;
    writeLe32(img, 80, fatOff);
    writeLe32(img, 84, 2);
    writeLe32(img, 88, heapOff);
    writeLe32(img, 92, 16);
    writeLe32(img, 96, 2); // root = cluster 2
    writeLe32(img, fatOff * ss + 2 * 4, 0xFFFFFFFFu);
    writeLe32(img, fatOff * ss + 3 * 4, 0xFFFFFFFFu); // bitmap cluster

    // Root dir: 0x81 Allocation Bitmap at cluster 3 (2 bytes)
    size_t de = heapOff * ss;
    img[de + 0] = 0x81;
    writeLe32(img, de + 20, 3);
    writeLe64(img, de + 24, 2);
    // Bitmap at cluster 3: clusters 2 (root), 3 (bitmap), 4 (GOOD.TXT), 6 (LIVE overlap!) allocated.
    // Cluster 5 is FREE (bit 3 = 0), cluster 6 is LIVE (bit 4 = 1), cluster 7 is FREE (bit 5 = 0).
    img[(heapOff + 1) * ss] = static_cast<uint8_t>((1u << 0) | (1u << 1) | (1u << 2) | (1u << 4));

    // Entry 1: valid SetChecksum live file at cluster 4
    writeExfatSet(img, de + 32, "GOOD.TXT", 4, 100, true, true, false);
    // Entry 2: corrupt SetChecksum live file at cluster 6
    writeExfatSet(img, de + 128, "BADCHK.TXT", 6, 100, true, true, true);
    // Entry 3: deleted 3-cluster NoFatChain file starting at cluster 5 (1500 bytes -> clusters 5,6,7).
    // Because cluster 6 is LIVE in the Allocation Bitmap, it must stop after cluster 5 (1 cluster)!
    writeExfatSet(img, de + 224, "DELNFC.BIN", 5, 1500, false, true, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord good{}, badChk{}, delNfc{};
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "GOOD.TXT") good = fr;
        if (fr.name == "BADCHK.TXT") badChk = fr;
        if (fr.name == "DELNFC.BIN") delNfc = fr;
    }, &running));

    EXPECT_EQ(good.confidence, 100);
    EXPECT_LE(badChk.confidence, 55) << "corrupt exFAT SetChecksum must reduce confidence";
    ASSERT_EQ(delNfc.name, "DELNFC.BIN");
    EXPECT_EQ(delNfc.status, 0);
    ASSERT_EQ(delNfc.runs.size(), 1u);
    EXPECT_EQ(delNfc.runs[0].startSector, heapOff + (5u - 2u));
    EXPECT_EQ(delNfc.runs[0].sectorCount, 1u) << "deleted NoFatChain must stop before live bitmap cluster 6";
    EXPECT_LE(delNfc.confidence, 35);
}

TEST(FatParser, ExFatBackupFatUsesFull32BitEntries) {
    constexpr uint32_t ss = 512;
    constexpr uint32_t fatOff = 24;
    constexpr uint32_t fatLen = 2;
    constexpr uint32_t heapOff = 28;
    std::vector<uint8_t> img(64 * ss, 0);

    std::memcpy(img.data() + 3, "EXFAT   ", 8);
    img[510] = 0x55;
    img[511] = 0xAA;
    img[108] = 9;
    img[109] = 0;
    img[110] = 2; // 2 FATs!
    writeLe32(img, 80, fatOff);
    writeLe32(img, 84, fatLen);
    writeLe32(img, 88, heapOff);
    writeLe32(img, 92, 16);
    writeLe32(img, 96, 2);

    // Primary FAT1: root=EOC, deleted file cluster 3 cleared to 0
    writeLe32(img, fatOff * ss + 2 * 4, 0xFFFFFFFFu);
    writeLe32(img, fatOff * ss + 3 * 4, 0);
    // Backup FAT2: full 32-bit exFAT chain 3 -> 5 -> 0xFFFFFFF8
    const size_t fat2 = (fatOff + fatLen) * ss;
    writeLe32(img, fat2 + 2 * 4, 0xFFFFFFFFu);
    writeLe32(img, fat2 + 3 * 4, 5);
    writeLe32(img, fat2 + 5 * 4, 0xFFFFFFF8u);

    writeExfatSet(img, heapOff * ss, "CHAIN.BIN", 3, 900, false, false, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord hit{};
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "CHAIN.BIN") hit = fr;
    }, &running));
    ASSERT_EQ(hit.runs.size(), 2u) << "backup exFAT FAT2 chain 3->5 must restore both clusters";
    EXPECT_EQ(hit.runs[0].startSector, heapOff + (3u - 2u));
    EXPECT_EQ(hit.runs[1].startSector, heapOff + (5u - 2u));
}

TEST(FatParser, QuickFormatFat32CarvesOrphanSubdir) {
    constexpr uint32_t ss = 512;
    constexpr uint32_t reserved = 1;
    constexpr uint32_t fatSectors = 2;
    constexpr uint32_t dataSectors = 65530;
    const uint32_t totalSectors = reserved + fatSectors + dataSectors;
    std::vector<uint8_t> img(static_cast<size_t>(totalSectors) * ss, 0);

    const uint32_t fatStart = reserved;
    const uint32_t dataStart = fatStart + fatSectors;
    img[0] = 0xEB; img[1] = 0x3C; img[2] = 0x90;
    writeLe16(img, 0x0B, static_cast<uint16_t>(ss));
    img[0x0D] = 1;
    writeLe16(img, 0x0E, static_cast<uint16_t>(reserved));
    img[0x10] = 1;
    writeLe16(img, 0x11, 0);
    writeLe32(img, 0x20, totalSectors);
    writeLe32(img, 0x24, fatSectors);
    writeLe32(img, 0x2C, 2); // root cluster = 2 (empty after quick format)
    std::memcpy(img.data() + 0x52, "FAT32   ", 8);

    // Quick format: only root cluster 2 is EOC; cluster 5 (orphan subdir) & cluster 8 (file) are 0!
    writeLe32(img, fatStart * ss + 2 * 4, 0x0FFFFFFFu);

    // Unallocated orphan subdirectory at cluster 5
    const size_t dirOff = static_cast<size_t>(dataStart + (5 - 2)) * ss;
    std::memcpy(img.data() + dirOff, ".          ", 11);
    img[dirOff + 11] = 0x10;
    writeLe16(img, dirOff + 26, 5);
    std::memcpy(img.data() + dirOff + 32, "..         ", 11);
    img[dirOff + 32 + 11] = 0x10;
    writeLe16(img, dirOff + 32 + 26, 0);

    // LFN + 8.3 entry for "Report.txt" pointing to cluster 8
    const uint8_t sn[11] = {'R','E','P','O','R','T',' ',' ','T','X','T'};
    const uint16_t lfnChars[13] = {'R','e','p','o','r','t','.','t','x','t', 0, 0xFFFF, 0xFFFF};
    writeFatLfnEntry(img, dirOff + 64, 0x41, fatLfnChecksum(sn), lfnChars, false);
    std::memcpy(img.data() + dirOff + 96, sn, 11);
    img[dirOff + 96 + 11] = 0x20;
    writeLe16(img, dirOff + 96 + 26, 8);
    writeLe32(img, dirOff + 96 + 28, 128);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord hit{};
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "fat_orphan_dir" && fr.name == "Report.txt") hit = fr;
    }, &running));
    ASSERT_EQ(hit.name, "Report.txt");
    EXPECT_EQ(hit.path, "/OrphanDir_5/Report.txt");
    EXPECT_EQ(hit.status, 0);
    ASSERT_FALSE(hit.runs.empty());
    EXPECT_EQ(hit.runs[0].startSector, dataStart + (8u - 2u));
}

TEST(FatParser, QuickFormatExFatCarvesValidOrphanDirAndRejectsCorruptChecksum) {
    constexpr uint32_t ss = 512;
    constexpr uint32_t fatOff = 24;
    constexpr uint32_t heapOff = 26;
    std::vector<uint8_t> img(64 * ss, 0);

    std::memcpy(img.data() + 3, "EXFAT   ", 8);
    img[510] = 0x55;
    img[511] = 0xAA;
    img[108] = 9;
    img[109] = 0;
    img[110] = 1;
    writeLe32(img, 80, fatOff);
    writeLe32(img, 84, 2);
    writeLe32(img, 88, heapOff);
    writeLe32(img, 92, 16);
    writeLe32(img, 96, 2);
    writeLe32(img, fatOff * ss + 2 * 4, 0xFFFFFFFFu);
    writeLe32(img, fatOff * ss + 3 * 4, 0xFFFFFFFFu);

    // Quick-formatted root dir with only Allocation Bitmap (clusters 2 & 3 allocated)
    img[heapOff * ss + 0] = 0x81;
    writeLe32(img, heapOff * ss + 20, 3);
    writeLe64(img, heapOff * ss + 24, 2);
    img[(heapOff + 1) * ss] = 0x03; // clusters 2 & 3 allocated; clusters 6,7,9 free

    // Cluster 6: valid SetChecksum orphan directory -> MUST be carved
    writeExfatSet(img, (heapOff + (6 - 2)) * ss, "Archive.zip", 9, 256, true, true, false);
    // Cluster 7: CORRUPT SetChecksum fake directory -> MUST be rejected
    writeExfatSet(img, (heapOff + (7 - 2)) * ss, "Fake.bin", 10, 256, true, true, true);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord carved{};
    bool sawFake = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "exfat_orphan_dir" && fr.name == "Archive.zip") carved = fr;
        if (fr.name == "Fake.bin") sawFake = true;
    }, &running));

    ASSERT_EQ(carved.name, "Archive.zip");
    EXPECT_EQ(carved.path, "/OrphanDir_6/Archive.zip");
    EXPECT_EQ(carved.status, 0);
    ASSERT_FALSE(carved.runs.empty());
    EXPECT_EQ(carved.runs[0].startSector, heapOff + (9u - 2u));
    EXPECT_FALSE(sawFake) << "orphan exFAT directory with invalid SetChecksum must be rejected";
}
