#include "fs/partition_scanner.h"
#include "fs/volume_identity.h"
#include "fixtures/volume_fixtures.h"
#include "byteback_io.h"
#include <gtest/gtest.h>
#include <cstring>
#include <vector>

using namespace byteback;

static std::vector<uint8_t> makeImage(size_t sectors, uint32_t sectorSize = 512) {
    return std::vector<uint8_t>(sectors * sectorSize, 0);
}

static void writeNtfsBoot(std::vector<uint8_t>& img, size_t sector = 0, uint32_t ss = 512) {
    std::memcpy(img.data() + sector * ss + 3, "NTFS    ", 8);
    img[sector * ss + 510] = 0x55; img[sector * ss + 511] = 0xAA;
}

static void writeFat32Boot(std::vector<uint8_t>& img, size_t sector = 0, uint32_t ss = 512) {
    std::memcpy(img.data() + sector * ss + 82, "FAT32   ", 8);
    img[sector * ss + 510] = 0x55; img[sector * ss + 511] = 0xAA;
}

static void writeExFatBoot(std::vector<uint8_t>& img, size_t sector = 0, uint32_t ss = 512) {
    std::memcpy(img.data() + sector * ss + 3, "EXFAT   ", 8);
    img[sector * ss + 510] = 0x55; img[sector * ss + 511] = 0xAA;
}

static void writeExt4Superblock(std::vector<uint8_t>& img, size_t partitionSector = 0, uint32_t ss = 512) {
    size_t off = partitionSector * ss + 1024 + 0x38;
    img[off] = 0x53;
    img[off + 1] = 0xEF;
}

TEST(PartitionProbe, NtfsAtOffset) {
    auto img = makeImage(64);
    writeNtfsBoot(img, 10);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 10 * 512, 512), VolumeFsKind::Ntfs);
}

TEST(PartitionProbe, Fat32AtOffset) {
    auto img = makeImage(64);
    writeFat32Boot(img, 5);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 5 * 512, 512), VolumeFsKind::Fat);
}

TEST(PartitionProbe, ExFatRequiresBootSignature) {
    auto img = makeImage(64);
    std::memcpy(img.data() + 3, "EXFAT   ", 8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Unknown);

    auto img2 = makeImage(64);
    writeExFatBoot(img2, 0);
    DiskReader reader2;
    reader2.attachMemoryVolume(std::move(img2));
    EXPECT_EQ(probeVolumeAt(reader2, 0, 512), VolumeFsKind::ExFat);
}

TEST(PartitionProbe, Ext4Magic) {
    auto img = makeImage(128);
    writeExt4Superblock(img, 0);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Ext4);
}

TEST(PartitionProbe, ApfsNxsbMagic) {
    auto img = makeImage(16);
    std::memcpy(img.data() + 32, "NXSB", 4);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Apfs);
}

TEST(PartitionProbe, HfsPlusMagic) {
    auto img = makeImage(16);
    img[1024] = 0x48;
    img[1025] = 0x2B;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Hfs);
}

static void writeRefsBoot(std::vector<uint8_t>& img, size_t sector = 0, uint32_t ss = 512) {
    std::memcpy(img.data() + sector * ss + 3, "ReFS\x00\x00\x00\x00", 8);
    std::memcpy(img.data() + sector * ss + 16, "FSRS", 4);
    img[sector * ss + 32] = 0x00; img[sector * ss + 33] = 0x02; // 512
    img[sector * ss + 36] = 8; // sectors per cluster
}

TEST(PartitionProbe, RefsAtOffset) {
    auto img = makeImage(64);
    writeRefsBoot(img, 2);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 2 * 512, 512), VolumeFsKind::Refs);
}

TEST(PartitionProbe, UnknownOnEmpty) {
    auto img = makeImage(8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Unknown);
}

TEST(PartitionProbe, Lvm2LabelAtPvStart) {
    auto img = makeImage(16);
    uint8_t* lab = img.data() + 512;
    std::memcpy(lab, "LABELONE", 8);
    uint64_t labSec = 1;
    std::memcpy(lab + 8, &labSec, 8);
    std::memcpy(lab + 24, "LVM2 001", 8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Lvm);
}

TEST(PartitionProbe, FaultedBootIsUnreadNotUnknown) {
    auto img = makeImage(8);
    writeNtfsBoot(img, 0);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(0, 1);
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Unread);
}

TEST(PartitionProbe, PaddedBootIsUnreadNotUnknown) {
    // Past-EOF zero-pad used to look like a complete empty boot (Unknown).
    std::vector<uint8_t> img(256, 0);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Unread);
}

static void writeMbrNtfsEntry(std::vector<uint8_t>& img, uint32_t startLba, uint32_t sizeLba) {
    img[510] = 0x55;
    img[511] = 0xAA;
    img[0x1BE + 4] = 0x07;
    std::memcpy(img.data() + 0x1BE + 8, &startLba, 4);
    std::memcpy(img.data() + 0x1BE + 12, &sizeLba, 4);
}

TEST(PartitionScan, MbrZerosAreEmptyNotUnread) {
    auto img = makeImage(8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    EXPECT_TRUE(scanner.parseMBR().empty());
    EXPECT_FALSE(scanner.tableUnread());
}

TEST(PartitionScan, MbrFaultIsUnreadNotMissingTable) {
    auto img = makeImage(64);
    writeMbrNtfsEntry(img, 2048, 100);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(0, 1);
    PartitionScanner scanner(&reader);
    EXPECT_TRUE(scanner.parseMBR().empty());
    EXPECT_TRUE(scanner.tableUnread());
}

static void writeGptHeader(std::vector<uint8_t>& img, uint32_t ss = 512) {
    uint8_t* h = img.data() + ss;
    std::memcpy(h, "EFI PART", 8);
    uint64_t entryLba = 2;
    uint32_t num = 128;
    uint32_t esize = 128;
    std::memcpy(h + 72, &entryLba, 8);
    std::memcpy(h + 80, &num, 4);
    std::memcpy(h + 84, &esize, 4);
}

static void writeGptDataEntry(std::vector<uint8_t>& img, uint32_t ss = 512) {
    uint8_t* e = img.data() + 2 * ss;
    uint32_t guid1 = 0xEBD0A0A2;
    std::memcpy(e, &guid1, 4);
    e[4] = 1;
    uint64_t start = 2048, end = 4095;
    std::memcpy(e + 32, &start, 8);
    std::memcpy(e + 40, &end, 8);
}

TEST(PartitionScan, GptZerosAreEmptyNotUnread) {
    auto img = makeImage(64);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    EXPECT_TRUE(scanner.parseGPT().empty());
    EXPECT_FALSE(scanner.tableUnread());
}

TEST(PartitionScan, GptHeaderFaultIsUnreadNotMissingTable) {
    auto img = makeImage(64);
    writeGptHeader(img);
    writeGptDataEntry(img);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(1, 1);
    PartitionScanner scanner(&reader);
    EXPECT_TRUE(scanner.parseGPT().empty());
    EXPECT_TRUE(scanner.tableUnread());
}

TEST(PartitionScan, GptEntryPadIsUnreadNotEmptyGuids) {
    // Header fits; 128 GPT entries need 32 sectors from LBA 2 — 8-sector image pads.
    auto img = makeImage(8);
    writeGptHeader(img);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    EXPECT_TRUE(scanner.parseGPT().empty());
    EXPECT_TRUE(scanner.tableUnread());
}

TEST(PartitionScan, GptEntryFaultKeepsCompletePrefixAndFlagsUnread) {
    auto img = makeImage(64);
    writeGptHeader(img);
    writeGptDataEntry(img);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(3, 1); // first entry sector (LBA 2) still readable
    PartitionScanner scanner(&reader);
    auto gpt = scanner.parseGPT();
    ASSERT_EQ(gpt.size(), 1u);
    EXPECT_EQ(gpt[0].startSector, 2048u);
    EXPECT_TRUE(scanner.tableUnread());
}

static void writeGptHeaderAt(std::vector<uint8_t>& img, uint64_t headerLba, uint64_t entryLba,
                             uint32_t num, uint32_t esize, uint32_t ss = 512) {
    uint8_t* h = img.data() + headerLba * ss;
    std::memcpy(h, "EFI PART", 8);
    std::memcpy(h + 24, &headerLba, 8); // MyLBA
    std::memcpy(h + 72, &entryLba, 8);
    std::memcpy(h + 80, &num, 4);
    std::memcpy(h + 84, &esize, 4);
}

TEST(PartitionScan, BackupGptUsedWhenPrimaryWiped) {
    // UEFI: backup header at last LBA; array immediately before it.
    // Primary LBA 1 stays zeros — TestDisk/R-Studio still list the volume.
    constexpr uint32_t ss = 512;
    auto img = makeImage(96);
    writeGptHeaderAt(img, 95, 94, 1, 128, ss);
    uint8_t* e = img.data() + 94 * ss;
    uint32_t guid1 = 0xEBD0A0A2;
    std::memcpy(e, &guid1, 4);
    e[4] = 1;
    uint64_t start = 40, end = 50;
    std::memcpy(e + 32, &start, 8);
    std::memcpy(e + 40, &end, 8);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    auto gpt = scanner.parseGPT();
    ASSERT_EQ(gpt.size(), 1u);
    EXPECT_EQ(gpt[0].startSector, 40u);
    EXPECT_EQ(gpt[0].sizeInSectors, 11u);
    EXPECT_FALSE(scanner.tableUnread());
}

TEST(PartitionScan, BackupGptUsedWhenPrimaryUnread) {
    constexpr uint32_t ss = 512;
    auto img = makeImage(96);
    writeGptHeaderAt(img, 95, 94, 1, 128, ss);
    uint8_t* e = img.data() + 94 * ss;
    uint32_t guid1 = 0xEBD0A0A2;
    std::memcpy(e, &guid1, 4);
    e[4] = 1;
    uint64_t start = 40, end = 50;
    std::memcpy(e + 32, &start, 8);
    std::memcpy(e + 40, &end, 8);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(1, 1); // primary LBA 1
    PartitionScanner scanner(&reader);
    auto gpt = scanner.parseGPT();
    ASSERT_EQ(gpt.size(), 1u);
    EXPECT_EQ(gpt[0].startSector, 40u);
    EXPECT_TRUE(scanner.tableUnread());
}

TEST(PartitionScan, FindsLvm2LabelOne) {
    auto img = makeImage(32);
    uint8_t* lab = img.data() + 9 * 512;
    std::memcpy(lab, "LABELONE", 8);
    uint64_t labSec = 1;
    std::memcpy(lab + 8, &labSec, 8);
    std::memcpy(lab + 24, "LVM2 001", 8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    auto lost = scanner.scanForPartitions(1);
    bool hit = false;
    for (const auto& p : lost) {
        if (p.type == "LVM2 PV" && p.startSector == 8) hit = true;
    }
    EXPECT_TRUE(hit);
}

TEST(PartitionScan, GptLinuxLvmGuid) {
    auto img = makeImage(64);
    writeGptHeader(img);
    uint8_t* e = img.data() + 2 * 512;
    uint32_t guid1 = 0xE6D6D379; // Linux LVM GPT type (LE first dword)
    std::memcpy(e, &guid1, 4);
    e[4] = 1;
    uint64_t start = 2048, end = 4095;
    std::memcpy(e + 32, &start, 8);
    std::memcpy(e + 40, &end, 8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    auto gpt = scanner.parseGPT();
    ASSERT_EQ(gpt.size(), 1u);
    EXPECT_EQ(gpt[0].type, "Linux LVM");
    EXPECT_EQ(gpt[0].startSector, 2048u);
}

TEST(VolumeIdentity, SerialSizeMismatchRejected) {
    VolumeIdentity ev;
    ev.serial = 0xAABBCCDD;
    ev.sizeBytes = 1000;
    EXPECT_TRUE(volumeIdentityMatches(ev, 0xAABBCCDD, 1000));
    EXPECT_TRUE(volumeIdentityMatches(ev, 0xAABBCCDD, 0));
    EXPECT_FALSE(volumeIdentityMatches(ev, 0xAABBCCDD, 2000));
    EXPECT_FALSE(volumeIdentityMatches(ev, 0x1, 1000));
}

// P0-2: the lost-partition whole-disk search must find a volume whose boot
// sector sits at an arbitrary aligned offset (TestDisk-style search).
TEST(PartitionScan, FindsVolumeAtOddAlignedOffset) {
    constexpr uint64_t kOffsetSector = 2048; // 1 MiB
    auto fat = byteback::testfix::buildFat16Volume();
    std::vector<uint8_t> disk((kOffsetSector + fat.size() / 512 + 64) * 512, 0);
    std::memcpy(disk.data() + kOffsetSector * 512, fat.data(), fat.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    PartitionScanner scanner(&reader);
    auto found = scanner.scanForPartitions(64); // 32 KiB steps for test speed
    ASSERT_FALSE(found.empty());
    bool hit = false;
    for (const auto& p : found) {
        if (p.startSector == kOffsetSector) hit = true;
    }
    EXPECT_TRUE(hit);
    EXPECT_FALSE(scanner.scanUnread());
}

TEST(PartitionScan, UnreadStepIsNotCleanEmptySearch) {
    constexpr uint64_t kOffsetSector = 2048;
    auto fat = byteback::testfix::buildFat16Volume();
    std::vector<uint8_t> disk((kOffsetSector + fat.size() / 512 + 64) * 512, 0);
    std::memcpy(disk.data() + kOffsetSector * 512, fat.data(), fat.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    reader.setMemoryFaultRange(0, 1); // first step unread; volume at 2048 stays readable
    PartitionScanner scanner(&reader);
    auto found = scanner.scanForPartitions(64);
    bool hit = false;
    for (const auto& p : found) {
        if (p.startSector == kOffsetSector) hit = true;
    }
    EXPECT_TRUE(hit) << "unread step 0 must not hide a readable FAT boot at 2048";
    EXPECT_TRUE(scanner.scanUnread());
}

TEST(PartitionScan, UnreadBootIsNotNoLostPartitions) {
    constexpr uint64_t kOffsetSector = 2048;
    auto fat = byteback::testfix::buildFat16Volume();
    std::vector<uint8_t> disk((kOffsetSector + fat.size() / 512 + 64) * 512, 0);
    std::memcpy(disk.data() + kOffsetSector * 512, fat.data(), fat.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    reader.setMemoryFaultRange(kOffsetSector, 1);
    PartitionScanner scanner(&reader);
    auto found = scanner.scanForPartitions(64);
    bool hit = false;
    for (const auto& p : found) {
        if (p.startSector == kOffsetSector) hit = true;
    }
    EXPECT_FALSE(hit) << "unread FAT boot must not parse zeros as a volume";
    EXPECT_TRUE(scanner.scanUnread())
        << "empty lost-partition list after unread I/O is not “no partitions”";
}

// Y8: found partitions must carry their real size from the boot sector
// (NTFS @+0x28), and filesystems without a 0x55AA boot marker (XFS, APFS)
// must still be identified by their own signatures.
TEST(PartitionScan, LostPartitionCarriesSizeAndCoversMoreFilesystems) {
    constexpr uint64_t kOff = 2048;
    auto img = makeImage(kOff + 64);
    uint8_t* b = img.data() + kOff * 512;
    std::memcpy(b + 3, "NTFS    ", 8);
    b[510] = 0x55; b[511] = 0xAA;
    const uint64_t total = 123456;
    std::memcpy(b + 0x28, &total, 8);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    auto found = scanner.scanForPartitions(64);
    const PartitionInfo* ntfs = nullptr;
    for (const auto& p : found) if (p.type == "NTFS") ntfs = &p;
    ASSERT_TRUE(ntfs != nullptr);
    EXPECT_EQ(ntfs->sizeInSectors, total);

    auto img2 = makeImage(64);
    std::memcpy(img2.data(), "XFSB", 4);
    img2[4] = 0; img2[5] = 0; img2[6] = 0x10; img2[7] = 0; // blocksize 4096
    const uint64_t dblocks = 1000;
    for (int i = 0; i < 8; ++i) img2[8 + i] = static_cast<uint8_t>(dblocks >> (8 * (7 - i)));
    DiskReader reader2;
    reader2.attachMemoryVolume(std::move(img2));
    PartitionScanner scanner2(&reader2);
    auto found2 = scanner2.scanForPartitions(1);
    ASSERT_EQ(found2.size(), 1u);
    EXPECT_EQ(found2[0].type, "XFS");
    EXPECT_EQ(found2[0].sizeInSectors, dblocks * 8); // 4096-byte blocks
}

TEST(PartitionScan, UnreadExtSuperblockIsNotSilentSkip) {
    auto img = makeImage(128);
    writeExt4Superblock(img, 0);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(2, 1); // EXT magic at +1024; 512-byte step 0 still reads
    PartitionScanner scanner(&reader);
    auto found = scanner.scanForPartitions(64);
    bool hitExt = false;
    for (const auto& p : found) {
        if (p.type == "EXT") hitExt = true;
    }
    EXPECT_FALSE(hitExt) << "unread EXT superblock must not parse as no-EXT";
    EXPECT_TRUE(scanner.scanUnread());
}

TEST(SelectedPartition, PrefersGptAndRejectsOob) {
    PartitionInfo mbr{};
    mbr.startSector = 63;
    mbr.sizeInSectors = 100;
    PartitionInfo gpt0{};
    gpt0.startSector = 2048;
    gpt0.sizeInSectors = 4096;
    PartitionInfo gpt1{};
    gpt1.startSector = 8192;
    gpt1.sizeInSectors = 1024;
    const std::vector<PartitionInfo> m{mbr};
    const std::vector<PartitionInfo> g{gpt0, gpt1};
    const PartitionInfo* p = selectedPartition(m, g, 1);
    ASSERT_NE(p, nullptr);
    EXPECT_EQ(p->startSector, 8192u);
    EXPECT_EQ(p->sizeInSectors, 1024u);
    EXPECT_EQ(selectedPartition(m, g, 2), nullptr);
    EXPECT_EQ(selectedPartition(m, g, -1), nullptr);
    const PartitionInfo* mbrHit = selectedPartition(m, {}, 0);
    ASSERT_NE(mbrHit, nullptr);
    EXPECT_EQ(mbrHit->startSector, 63u);
    EXPECT_EQ(selectedPartition({}, {}, 0), nullptr);
}

TEST(PartitionProbe, ParseApmReadsHfsStart) {
    auto fatVol = testfix::buildFat16Volume();
    auto disk = testfix::buildApmDiskWithFatPartition(fatVol, 64);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    PartitionScanner scanner(&reader);
    EXPECT_TRUE(scanner.parseMBR().empty());
    EXPECT_TRUE(scanner.parseGPT().empty());
    auto apm = scanner.parseAPM();
    ASSERT_EQ(apm.size(), 1u);
    EXPECT_EQ(apm[0].startSector, 64u);
    EXPECT_EQ(apm[0].type, "Apple_HFS");
    EXPECT_EQ(probeVolumeAt(reader, 64ull * 512, 512), VolumeFsKind::Fat);
}

TEST(PartitionProbe, ParseApm2048ReadsHfsStart) {
    auto fatVol = testfix::buildFat16Volume();
    auto disk = testfix::buildApmDiskWithFatPartition(fatVol, 64, 2048);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    PartitionScanner scanner(&reader);
    auto apm = scanner.parseAPM();
    ASSERT_EQ(apm.size(), 1u);
    EXPECT_EQ(apm[0].startSector, 64u);
    EXPECT_EQ(apm[0].type, "Apple_HFS");
    EXPECT_EQ(probeVolumeAt(reader, 64ull * 512, 512), VolumeFsKind::Fat);
}

// Regression: ZFS probe must scan the entire 128 KiB uberblock ring (all 128 slots,
// not just the first 16 KiB) and accept both little-endian and big-endian magic.
TEST(PartitionProbe, ZfsUberblockSlot100AndBigEndianMagic) {
    // Little-endian 0x00BAB10C at slot 100 (offset 128 KiB + 100 * 1024, past 16 KiB).
    {
        auto img = makeImage(512); // 256 KiB
        const size_t off = 128u * 1024u + 100u * 1024u;
        img[off + 0] = 0x0C;
        img[off + 1] = 0xB1;
        img[off + 2] = 0xBA;
        img[off + 3] = 0x00;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Zfs);
    }

    // Big-endian 32-bit magic (00 BA B1 0C -> 0x0CB1BA00 LE) at last slot 127.
    {
        auto img = makeImage(512);
        const size_t off = 128u * 1024u + 127u * 1024u;
        img[off + 0] = 0x00;
        img[off + 1] = 0xBA;
        img[off + 2] = 0xB1;
        img[off + 3] = 0x0C;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Zfs);
    }

    // Real 64-bit big-endian OpenZFS ub_magic (00 00 00 00 00 BA B1 0C) at slot 80.
    {
        auto img = makeImage(512);
        const size_t off = 128u * 1024u + 80u * 1024u;
        img[off + 4] = 0x00;
        img[off + 5] = 0xBA;
        img[off + 6] = 0xB1;
        img[off + 7] = 0x0C;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Zfs);
    }

    // Negative: all-zero ring stays Unknown.
    {
        auto img = makeImage(512);
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Unknown);
    }
}

// Regression: spec-valid FAT12/16/32 BPB must be detected even when the optional
// ASCII filSysType label ("FAT32   "/"FAT16   "/"FAT12   ") is blank or spaces,
// while invalid BPBs and NTFS/exFAT/ReFS must never false-match.
TEST(PartitionProbe, BlankLabelFatBpbDetectionAndNegatives) {
    auto buildBlankFat32 = []() {
        auto img = makeImage(64);
        img[0] = 0xEB; img[1] = 0x58; img[2] = 0x90;
        std::memcpy(img.data() + 3, "MSDOS5.0", 8);
        testfix::writeLe16(img, 11, 512);     // bps
        img[13] = 8;                          // spc (power of 2)
        testfix::writeLe16(img, 14, 32);      // reservedSectors > 0
        img[16] = 2;                          // numFats
        testfix::writeLe16(img, 17, 0);       // rootEntryCount = 0 (FAT32)
        img[21] = 0xF8;                       // media descriptor
        testfix::writeLe32(img, 32, 131072);  // totalSectors32
        testfix::writeLe32(img, 36, 128);     // fatSize32
        testfix::writeLe32(img, 44, 2);       // rootCluster >= 2
        std::memset(img.data() + 82, ' ', 8); // blank FAT32 ASCII label
        img[510] = 0x55; img[511] = 0xAA;
        return img;
    };

    // Valid blank-label FAT32
    {
        auto img = buildBlankFat32();
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Fat);
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(64);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "FAT32");
        EXPECT_EQ(found[0].sizeInSectors, 131072u);
    }

    // Valid blank-label FAT16 (all-zero label at +54)
    {
        auto img = makeImage(64);
        img[0] = 0xE9; img[1] = 0x00; img[2] = 0x00;
        testfix::writeLe16(img, 11, 512);
        img[13] = 1;
        testfix::writeLe16(img, 14, 1);
        img[16] = 2;
        testfix::writeLe16(img, 17, 512);
        img[21] = 0xF8;
        testfix::writeLe16(img, 22, 32);
        testfix::writeLe32(img, 32, 8192);
        img[510] = 0x55; img[511] = 0xAA;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Fat);
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(64);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "FAT16");
        EXPECT_EQ(found[0].sizeInSectors, 8192u);
    }

    // Valid blank-label FAT12 (floppy media 0xF0, < 4085 clusters)
    {
        auto img = makeImage(64);
        img[0] = 0xEB; img[1] = 0x3C; img[2] = 0x90;
        testfix::writeLe16(img, 11, 512);
        img[13] = 1;
        testfix::writeLe16(img, 14, 1);
        img[16] = 2;
        testfix::writeLe16(img, 17, 224);
        testfix::writeLe16(img, 19, 2880);
        img[21] = 0xF0;
        testfix::writeLe16(img, 22, 9);
        img[510] = 0x55; img[511] = 0xAA;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Fat);
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(64);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "FAT12");
        EXPECT_EQ(found[0].sizeInSectors, 2880u);
    }

    // Negatives: invalid media descriptor, non-power-of-2 spc, numFats=0, reserved=0.
    {
        auto badMedia = buildBlankFat32();
        badMedia[21] = 0x12;
        DiskReader r1; r1.attachMemoryVolume(std::move(badMedia));
        EXPECT_EQ(probeVolumeAt(r1, 0, 512), VolumeFsKind::Unknown);

        auto badSpc = buildBlankFat32();
        badSpc[13] = 3;
        DiskReader r2; r2.attachMemoryVolume(std::move(badSpc));
        EXPECT_EQ(probeVolumeAt(r2, 0, 512), VolumeFsKind::Unknown);

        auto badReserved = buildBlankFat32();
        testfix::writeLe16(badReserved, 14, 0);
        DiskReader r3; r3.attachMemoryVolume(std::move(badReserved));
        EXPECT_EQ(probeVolumeAt(r3, 0, 512), VolumeFsKind::Unknown);

        auto badFats = buildBlankFat32();
        badFats[16] = 3;
        DiskReader r4; r4.attachMemoryVolume(std::move(badFats));
        EXPECT_EQ(probeVolumeAt(r4, 0, 512), VolumeFsKind::Unknown);
    }
}

// Regression: APFS lost-partition scanner must read nx_block_count at offset +40,
// NOT nx_features at offset +48.
TEST(PartitionScan, ApfsReadsBlockCountAtOffset40NotFeaturesAt48) {
    constexpr uint64_t kOff = 2048;
    auto img = makeImage(kOff + 64);
    uint8_t* nx = img.data() + kOff * 512;
    std::memcpy(nx + 32, "NXSB", 4);
    const uint32_t blkSz = 4096;
    const uint64_t blockCount = 12345;
    const uint64_t features = 2; // distinct non-zero nx_features @+48
    std::memcpy(nx + 36, &blkSz, 4);
    std::memcpy(nx + 40, &blockCount, 8);
    std::memcpy(nx + 48, &features, 8);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    auto found = scanner.scanForPartitions(64);
    const PartitionInfo* apfs = nullptr;
    for (const auto& p : found) {
        if (p.type == "APFS" && p.startSector == kOff) apfs = &p;
    }
    ASSERT_NE(apfs, nullptr);
    EXPECT_EQ(apfs->sizeInSectors, blockCount * (blkSz / 512));
}

// Regression: scanForPartitions must explicitly probe macOS/UEFI GPT start LBA 40
// even when stepSectors (e.g. 512) does not divide 40.
TEST(PartitionScan, FindsMacOsPartitionAtLba40WithDefaultStep) {
    constexpr uint64_t kMacEfiLba = 40;
    auto img = makeImage(1024);
    uint8_t* b = img.data() + kMacEfiLba * 512;
    std::memcpy(b + 32, "NXSB", 4);
    const uint32_t blkSz = 4096;
    const uint64_t blockCount = 500;
    std::memcpy(b + 36, &blkSz, 4);
    std::memcpy(b + 40, &blockCount, 8);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    PartitionScanner scanner(&reader);
    auto found = scanner.scanForPartitions(512);
    const PartitionInfo* hit = nullptr;
    for (const auto& p : found) {
        if (p.startSector == kMacEfiLba) hit = &p;
    }
    ASSERT_NE(hit, nullptr);
    EXPECT_EQ(hit->type, "APFS");
    EXPECT_EQ(hit->sizeInSectors, blockCount * 8);
}

// Regression: scanForPartitions recognizes ZFS, UFS1, UFS2, F2FS, LUKS1, LUKS2,
// ISO9660, and UDF lost partitions.
TEST(PartitionScan, RecognizesZfsUfsF2fsLuksIso9660UdfSignatures) {
    // ZFS (uberblock at slot 100, aligned at 1 MiB = sector 2048)
    {
        auto img = makeImage(2048 + 512);
        const size_t ubOff = 2048u * 512u + 128u * 1024u + 100u * 1024u;
        img[ubOff + 0] = 0x0C; img[ubOff + 1] = 0xB1; img[ubOff + 2] = 0xBA; img[ubOff + 3] = 0x00;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(512);
        bool hit = false;
        for (const auto& p : found) if (p.type == "ZFS" && p.startSector == 2048) hit = true;
        EXPECT_TRUE(hit);
    }

    // UFS2 (superblock at +64 KiB)
    {
        auto img = makeImage(256); // 128 KiB
        const size_t sb = 65536;
        testfix::writeLe32(img, sb + 8, 16);        // sblkno
        testfix::writeLe32(img, sb + 12, 24);       // cblkno
        testfix::writeLe32(img, sb + 16, 32);       // iblkno
        testfix::writeLe32(img, sb + 44, 1);        // ncg
        testfix::writeLe32(img, sb + 48, 8192);     // bsize
        testfix::writeLe32(img, sb + 52, 1024);     // fsize
        testfix::writeLe32(img, sb + 56, 8);        // frag = bsize/fsize
        testfix::writeLe32(img, sb + 184, 64);      // ipg
        testfix::writeLe32(img, sb + 188, 128);     // fpg
        testfix::writeLe64(img, sb + 1088, 256);    // totalFrags (UFS2)
        testfix::writeLe32(img, sb + 0x55C, 0x19540119u); // FS_UFS2_MAGIC
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(512);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "UFS2");
        EXPECT_EQ(found[0].sizeInSectors, 512u); // 256 frags * 1024 / 512
    }

    // UFS1 (superblock at +8 KiB)
    {
        auto img = makeImage(64); // 32 KiB
        const size_t sb = 8192;
        testfix::writeLe32(img, sb + 8, 16);
        testfix::writeLe32(img, sb + 12, 24);
        testfix::writeLe32(img, sb + 16, 32);
        testfix::writeLe32(img, sb + 36, 128);      // totalFrags (UFS1)
        testfix::writeLe32(img, sb + 44, 1);
        testfix::writeLe32(img, sb + 48, 4096);
        testfix::writeLe32(img, sb + 52, 512);
        testfix::writeLe32(img, sb + 56, 8);
        testfix::writeLe32(img, sb + 184, 64);
        testfix::writeLe32(img, sb + 188, 128);
        testfix::writeLe32(img, sb + 0x55C, 0x00011954u); // FS_UFS1_MAGIC
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(512);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "UFS1");
        EXPECT_EQ(found[0].sizeInSectors, 128u);
    }

    // F2FS (superblock at +1024)
    {
        auto img = makeImage(32);
        const size_t sb = 1024;
        testfix::writeLe32(img, sb + 0, 0xF2F52010u);
        testfix::writeLe32(img, sb + 16, 12u); // 4096B blocks
        testfix::writeLe32(img, sb + 36, 16u); // 16 segments
        testfix::writeLe32(img, sb + 48, 1u);  // 1 NAT segment
        testfix::writeLe32(img, sb + 80, 512u);
        testfix::writeLe32(img, sb + 88, 1024u);
        testfix::writeLe32(img, sb + 92, 3u);  // root_ino
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(512);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "F2FS");
        EXPECT_EQ(found[0].sizeInSectors, 16ull * 512ull * 8ull);
    }

    // LUKS1 and LUKS2
    {
        auto img = makeImage(64);
        static const uint8_t kLuksMagic[6] = {'L', 'U', 'K', 'S', 0xBA, 0xBE};
        std::memcpy(img.data(), kLuksMagic, 6);
        img[6] = 0x00; img[7] = 0x01; // version 1 BE
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(512);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "LUKS1");
    }
    {
        auto img = makeImage(64);
        static const uint8_t kLuksMagic[6] = {'L', 'U', 'K', 'S', 0xBA, 0xBE};
        std::memcpy(img.data(), kLuksMagic, 6);
        img[6] = 0x00; img[7] = 0x02; // version 2 BE
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(512);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "LUKS2");
    }

    // ISO9660 (PVD at sector 16 * 2048 = 32768)
    {
        auto img = makeImage(128); // 64 KiB
        const size_t pvd = 16u * 2048u;
        img[pvd + 0] = 1;
        std::memcpy(img.data() + pvd + 1, "CD001", 5);
        img[pvd + 6] = 1;
        testfix::writeLe32(img, pvd + 80, 1000);  // Volume Space Size (blocks)
        testfix::writeLe16(img, pvd + 128, 2048); // Logical Block Size
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(512);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "ISO9660");
        EXPECT_EQ(found[0].sizeInSectors, 4000u);
    }

    // UDF (VRS BEA01 + NSR02 at 32768 / 34816)
    {
        auto img = makeImage(128);
        const size_t vrs0 = 16u * 2048u;
        const size_t vrs1 = 17u * 2048u;
        img[vrs0 + 0] = 0; std::memcpy(img.data() + vrs0 + 1, "BEA01", 5); img[vrs0 + 6] = 1;
        img[vrs1 + 0] = 0; std::memcpy(img.data() + vrs1 + 1, "NSR02", 5); img[vrs1 + 6] = 1;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        PartitionScanner scanner(&reader);
        auto found = scanner.scanForPartitions(512);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0].type, "UDF");
    }
}

// Regression: protective MBR (0xEE) must NEVER be treated as a data partition
// on GPT disks (or wiped-GPT disks).
TEST(VolumeIdentity, ProtectiveMbrNotTreatedAsDataPartition) {
    // 1. Valid GPT disk with protective MBR 0xEE + 1 NTFS partition at LBA 2048.
    {
        auto img = makeImage(2100);
        img[510] = 0x55; img[511] = 0xAA;
        img[0x1BE + 4] = 0xEE;
        testfix::writeLe32(img, 0x1BE + 8, 1);
        testfix::writeLe32(img, 0x1BE + 12, 2099);

        writeGptHeader(img);
        writeGptDataEntry(img); // starts at LBA 2048, ends 4095
        uint8_t* ntfs = img.data() + 2048 * 512;
        std::memcpy(ntfs + 3, "NTFS    ", 8);
        testfix::writeLe64(img, 2048 * 512 + 0x48, 0xCAFEBABE11223344ULL);
        ntfs[510] = 0x55; ntfs[511] = 0xAA;

        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        auto ids = collectVolumeIdentities(reader);
        ASSERT_EQ(ids.size(), 1u);
        EXPECT_EQ(ids[0].offsetBytes, 2048ull * 512ull);
        EXPECT_EQ(ids[0].serial, 0xCAFEBABE11223344ULL);
    }

    // 2. Wiped GPT with ONLY protective MBR 0xEE: even if LBA 1 carries boot magic,
    // 0xEE must NOT be probed as a data partition.
    {
        auto img = makeImage(64);
        img[510] = 0x55; img[511] = 0xAA;
        img[0x1BE + 4] = 0xEE;
        testfix::writeLe32(img, 0x1BE + 8, 1);
        testfix::writeLe32(img, 0x1BE + 12, 63);
        std::memcpy(img.data() + 512 + 3, "NTFS    ", 8);
        testfix::writeLe64(img, 512 + 0x48, 0xDEADBEEFULL);

        DiskReader reader;
        reader.attachMemoryVolume(std::move(img));
        auto ids = collectVolumeIdentities(reader);
        EXPECT_TRUE(ids.empty());
    }
}

// Regression: extract real volume UUIDs/serials for ext4, XFS, Btrfs, APFS,
// ZFS (XDR nvlist pool_guid & uberblock fallback), and ReFS (FSRS & SUPB).
TEST(VolumeIdentity, ExtractsRealUuidsForExt4XfsBtrfsApfsZfsAndRefs) {
    const uint8_t uuidA[16] = {
        0x10, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01
    };
    const uint8_t uuidB[16] = {
        0x10, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02
    };

    // ext4 (s_uuid @1024+104)
    {
        auto img1 = makeImage(16);
        writeExt4Superblock(img1, 0);
        std::memcpy(img1.data() + 1024 + 104, uuidA, 16);
        DiskReader r1; r1.attachMemoryVolume(std::move(img1));
        auto ids1 = collectVolumeIdentities(r1);
        ASSERT_EQ(ids1.size(), 1u);
        EXPECT_NE(ids1[0].serial, 0u);

        auto img2 = makeImage(16);
        writeExt4Superblock(img2, 0);
        std::memcpy(img2.data() + 1024 + 104, uuidB, 16);
        DiskReader r2; r2.attachMemoryVolume(std::move(img2));
        auto ids2 = collectVolumeIdentities(r2);
        ASSERT_EQ(ids2.size(), 1u);
        EXPECT_NE(ids1[0].serial, ids2[0].serial);

        // All-zero UUID yields no identity
        auto imgZero = makeImage(16);
        writeExt4Superblock(imgZero, 0);
        DiskReader rZero; rZero.attachMemoryVolume(std::move(imgZero));
        EXPECT_TRUE(collectVolumeIdentities(rZero).empty());
    }

    // XFS (sb_uuid @+32)
    {
        auto img1 = makeImage(16);
        std::memcpy(img1.data(), "XFSB", 4);
        std::memcpy(img1.data() + 32, uuidA, 16);
        DiskReader r1; r1.attachMemoryVolume(std::move(img1));
        auto ids1 = collectVolumeIdentities(r1);
        ASSERT_EQ(ids1.size(), 1u);
        EXPECT_NE(ids1[0].serial, 0u);

        auto img2 = makeImage(16);
        std::memcpy(img2.data(), "XFSB", 4);
        std::memcpy(img2.data() + 32, uuidB, 16);
        DiskReader r2; r2.attachMemoryVolume(std::move(img2));
        auto ids2 = collectVolumeIdentities(r2);
        ASSERT_EQ(ids2.size(), 1u);
        EXPECT_NE(ids1[0].serial, ids2[0].serial);
    }

    // Btrfs (fsid @65536+32)
    {
        auto img = makeImage(256); // 128 KiB
        std::memcpy(img.data() + 65536 + 0x40, "_BHRfS_M", 8);
        std::memcpy(img.data() + 65536 + 32, uuidA, 16);
        DiskReader reader; reader.attachMemoryVolume(std::move(img));
        auto ids = collectVolumeIdentities(reader);
        ASSERT_EQ(ids.size(), 1u);
        EXPECT_NE(ids[0].serial, 0u);
    }

    // APFS (nx_uuid @+72)
    {
        auto img = makeImage(16);
        std::memcpy(img.data() + 32, "NXSB", 4);
        std::memcpy(img.data() + 72, uuidA, 16);
        DiskReader reader; reader.attachMemoryVolume(std::move(img));
        auto ids = collectVolumeIdentities(reader);
        ASSERT_EQ(ids.size(), 1u);
        EXPECT_NE(ids[0].serial, 0u);
    }

    // ZFS: 1) XDR nvlist "pool_guid" @+16 KiB
    {
        auto img = makeImage(512); // 256 KiB
        const size_t nv = 16u * 1024u;
        testfix::writeBe32(img, nv + 0, 1u); // XDR encoding = 1
        testfix::writeBe32(img, nv + 4, 1u); // endian = 1
        // Single nvpair: name "pool_guid\0" (10 bytes -> padded to 12), type UINT64 (8), nelem 1, val 8B
        // Total encSize = 8 (enc/dec) + 4 (nameLen) + 12 (name) + 8 (type/nelem) + 8 (val) = 40
        const size_t p = nv + 16;
        testfix::writeBe32(img, p + 0, 40u);
        testfix::writeBe32(img, p + 4, 40u);
        testfix::writeBe32(img, p + 8, 10u); // strlen("pool_guid") + 1
        std::memcpy(img.data() + p + 12, "pool_guid\0", 10);
        testfix::writeBe32(img, p + 24, 8u); // DATA_TYPE_UINT64
        testfix::writeBe32(img, p + 28, 1u); // nelem = 1
        testfix::writeBe32(img, p + 32, 0x11223344u);
        testfix::writeBe32(img, p + 36, 0x55667788u);

        DiskReader reader; reader.attachMemoryVolume(std::move(img));
        auto ids = collectVolumeIdentities(reader);
        ASSERT_EQ(ids.size(), 1u);
        EXPECT_EQ(ids[0].serial, 0x1122334455667788ULL);
    }

    // ZFS: 2) Uberblock fallback @slot 100 with ub_guid_sum @+24
    {
        auto img = makeImage(512);
        const size_t ub = 128u * 1024u + 100u * 1024u;
        testfix::writeLe64(img, ub + 0, 0x00BAB10CULL);
        testfix::writeLe64(img, ub + 16, 42ULL); // ub_txg
        testfix::writeLe64(img, ub + 24, 0xAABBCCDDEEFF0011ULL); // ub_guid_sum

        DiskReader reader; reader.attachMemoryVolume(std::move(img));
        auto ids = collectVolumeIdentities(reader);
        ASSERT_EQ(ids.size(), 1u);
        EXPECT_EQ(ids[0].serial, 0xAABBCCDDEEFF0011ULL);
    }

    // ReFS: 1) FSRS boot serial @+0x38
    {
        auto img = makeImage(64);
        writeRefsBoot(img, 0);
        testfix::writeLe64(img, 0x38, 0x0123456789ABCDEFULL);
        DiskReader reader; reader.attachMemoryVolume(std::move(img));
        auto ids = collectVolumeIdentities(reader);
        ASSERT_EQ(ids.size(), 1u);
        EXPECT_EQ(ids[0].serial, 0x0123456789ABCDEFULL);
    }

    // ReFS: 2) SUPB GUID fallback at cluster 30 when boot serial @+0x38 is 0
    {
        constexpr uint32_t kCluster = 4096;
        auto img = makeImage(32 * (kCluster / 512));
        writeRefsBoot(img, 0);
        img[40] = 3; // ReFS v3 -> metaHeaderSize = 80
        const size_t supb = 30u * kCluster;
        std::memcpy(img.data() + supb, "SUPB", 4);
        std::memcpy(img.data() + supb + 80, uuidA, 16);
        DiskReader reader; reader.attachMemoryVolume(std::move(img));
        auto ids = collectVolumeIdentities(reader);
        ASSERT_EQ(ids.size(), 1u);
        EXPECT_NE(ids[0].serial, 0u);
    }
}
