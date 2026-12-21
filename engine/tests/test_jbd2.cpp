#include "byteback_fs.h"
#include "byteback_io.h"
#include "fixtures/volume_fixtures.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <string>
#include <vector>

using namespace byteback;

TEST(Jbd2, JournalNameNotInLiveDirent) {
    auto img = testfix::buildExt4JournalVolume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    bool sawNote = false;
    bool sawGone = false;
    std::string goneSource;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "note.txt") sawNote = true;
        if (fr.name == "gone.txt") {
            sawGone = true;
            goneSource = fr.source;
        }
    }, &running));
    EXPECT_TRUE(sawNote);
    EXPECT_TRUE(sawGone);
    EXPECT_EQ(goneSource, "ext4_journal");
}

TEST(Jbd2, UnreadJournalDoesNotInventGoneTxt) {
    auto img = testfix::buildExt4JournalVolume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Journal data at blocks 8-10, 1024 B, 512 B sectors → sectors 16-21.
    reader.setMemoryFaultRange(16, 6);

    bool sawGone = false;
    bool sawUnread = false;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "gone.txt") sawGone = true;
        if (fr.source == "ext4_journal_unread") sawUnread = true;
    }, &running));
    EXPECT_FALSE(sawGone) << "unread journal zeros must not parse as gone.txt";
    EXPECT_TRUE(sawUnread);
}

TEST(Jbd2, ReplayCommittedFileHasRunsAndPayload) {
    auto img = testfix::buildExt4JournalReplayVolume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord gone;
    bool sawPhantom = false;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "gone.dat") gone = fr;
        if (fr.name == "phantom.bin") sawPhantom = true;
    }, &running));
    EXPECT_EQ(gone.source, "ext4_journal_replay");
    ASSERT_FALSE(gone.runs.empty());
    EXPECT_EQ(gone.sizeBytes, 8u);
    EXPECT_EQ(gone.status, 0);
    uint32_t ss = reader.getSectorSize();
    if (ss == 0) ss = 512;
    std::vector<uint8_t> buf(8, 0);
    auto res = reader.readBytes(gone.runs[0].startSector * static_cast<uint64_t>(ss), 8, buf.data());
    ASSERT_TRUE(readComplete(res, 8));
    EXPECT_EQ(std::string(buf.begin(), buf.end()), "JBD2DATA");
    EXPECT_FALSE(sawPhantom) << "uncommitted descriptor must not emit phantom.bin";
}

TEST(Jbd2, DataOrderedExtentRecoveryFromDisk) {
    // Real Linux ext4 default mount mode (data=ordered): JBD2 commits metadata
    // (directory block + inode table block with 0xF30A extent tree), while file
    // data lives ONLY on the filesystem disk block (NOT copied into the journal).
    auto img = testfix::buildExt4Volume();
    constexpr uint32_t bs = 1024;
    testfix::writeLe32(img, bs + 0xE0, 8); // s_journal_inum = 8

    // Journal inode 8 spans FS blocks 8..15 (8 blocks).
    {
        const size_t off = 5 * bs + 7 * 128;
        testfix::writeLe16(img, off + 0x00, 0x8000);
        testfix::writeLe16(img, off + 0x1A, 1);
        testfix::writeLe32(img, off + 0x04, 8 * bs);
        for (int i = 0; i < 8; ++i) testfix::writeLe32(img, off + 0x28 + i * 4, static_cast<uint32_t>(8 + i));
    }

    constexpr uint32_t kJbd2Magic = 0xC03B3998;
    constexpr uint32_t kSameUuid = 2;
    constexpr uint32_t kLastTag = 8;

    // Journal superblock at FS block 8 (journal block 0)
    testfix::writeBe32(img, 8 * bs + 0, kJbd2Magic);
    testfix::writeBe32(img, 8 * bs + 4, 4);   // superblock v2
    testfix::writeBe32(img, 8 * bs + 8, 1);
    testfix::writeBe32(img, 8 * bs + 12, bs); // s_blocksize
    testfix::writeBe32(img, 8 * bs + 16, 8);  // s_maxlen
    testfix::writeBe32(img, 8 * bs + 20, 1);  // s_first
    testfix::writeBe32(img, 8 * bs + 24, 1);  // s_sequence
    testfix::writeBe32(img, 8 * bs + 28, 1);  // s_start

    // Descriptor seq 5 @ journal block 1 (FS 9): ONLY metadata tags (dir FS 30, itable FS 6) — NO data block 24!
    testfix::writeBe32(img, 9 * bs + 0, kJbd2Magic);
    testfix::writeBe32(img, 9 * bs + 4, 1);
    testfix::writeBe32(img, 9 * bs + 8, 5);
    testfix::writeBe32(img, 9 * bs + 12, 30);
    testfix::writeBe32(img, 9 * bs + 16, kSameUuid);
    testfix::writeBe32(img, 9 * bs + 20, 6);
    testfix::writeBe32(img, 9 * bs + 24, kSameUuid | kLastTag);

    // Data 0 (FS 10): directory entry "ordered.bin" -> inode 15
    const size_t de = 10 * bs;
    testfix::writeLe32(img, de + 0x00, 15);
    testfix::writeLe16(img, de + 0x04, 20);
    img[de + 0x06] = 11;
    img[de + 0x07] = 1;
    std::memcpy(img.data() + de + 8, "ordered.bin", 11);

    // Data 1 (FS 11): inode table block 6 copy (inodes 9..16); pre-deletion inode 15 with EXT4_EXTENTS_FL
    const size_t i15 = 11 * bs + (15 - 9) * 128;
    testfix::writeLe16(img, i15 + 0x00, 0x81A4);
    testfix::writeLe32(img, i15 + 0x04, 17);       // size = 17
    testfix::writeLe16(img, i15 + 0x1A, 1);        // links = 1 (pre-deletion snapshot)
    testfix::writeLe32(img, i15 + 0x20, 0x80000);  // EXT4_EXTENTS_FL
    // Ext4_ExtentHeader at i_block (offset 0x28): magic=0xF30A, entries=1, max=4, depth=0
    testfix::writeLe16(img, i15 + 0x28, 0xF30A);
    testfix::writeLe16(img, i15 + 0x2A, 1);
    testfix::writeLe16(img, i15 + 0x2C, 4);
    testfix::writeLe16(img, i15 + 0x2E, 0);
    // Ext4_Extent[0] at +0x34: ee_block=0, ee_len=1, ee_start_hi=0, ee_start_lo=24
    testfix::writeLe32(img, i15 + 0x34, 0);
    testfix::writeLe16(img, i15 + 0x38, 1);
    testfix::writeLe16(img, i15 + 0x3A, 0);
    testfix::writeLe32(img, i15 + 0x3C, 24);

    // Commit seq 5 @ journal block 4 (FS 12)
    testfix::writeBe32(img, 12 * bs + 0, kJbd2Magic);
    testfix::writeBe32(img, 12 * bs + 4, 2);
    testfix::writeBe32(img, 12 * bs + 8, 5);

    // Payload sits ONLY on filesystem disk block 24 (NOT in the journal!).
    const std::string payload = "ORDERED_EXT4_DATA";
    std::memcpy(img.data() + 24 * bs, payload.data(), payload.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    bool found = false;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "ordered.bin") {
            rec = fr;
            found = true;
        }
    }, &running));

    ASSERT_TRUE(found) << "data=ordered JBD2 deleted file must recover from filesystem disk extents";
    EXPECT_EQ(rec.source, "ext4_journal_replay");
    EXPECT_EQ(rec.sizeBytes, payload.size());
    ASSERT_FALSE(rec.runs.empty());
    EXPECT_EQ(rec.runs[0].startSector, (24u * bs) / 512u);

    std::vector<uint8_t> got(payload.size(), 0);
    ASSERT_TRUE(readComplete(reader.readBytes(rec.runs[0].startSector * 512u,
                                              static_cast<uint32_t>(payload.size()), got.data()),
                             payload.size()));
    EXPECT_EQ(std::string(got.begin(), got.end()), payload);
}

TEST(Jbd2, CircularWraparoundWhenSStartZeroAndCsumV3Tags) {
    // Cleanly unmounted journal (s_start == 0) using JBD2 CSUM_V3 + 64BIT
    // (16-byte journal_block_tag3_t) where the committed transaction wraps
    // from the end of the ring (block 6) back to s_first (blocks 1..2).
    auto img = testfix::buildExt4Volume();
    constexpr uint32_t bs = 1024;
    testfix::writeLe32(img, bs + 0xE0, 8);

    {
        const size_t off = 5 * bs + 7 * 128;
        testfix::writeLe16(img, off + 0x00, 0x8000);
        testfix::writeLe16(img, off + 0x1A, 1);
        testfix::writeLe32(img, off + 0x04, 8 * bs);
        for (int i = 0; i < 8; ++i) testfix::writeLe32(img, off + 0x28 + i * 4, static_cast<uint32_t>(8 + i));
    }

    constexpr uint32_t kJbd2Magic = 0xC03B3998;
    constexpr uint32_t kSameUuid = 2;
    constexpr uint32_t kLastTag = 8;

    // Journal superblock @ journal block 0 (FS 8): s_start = 0, incompat = 0x12 (CSUM_V3 | 64BIT)
    testfix::writeBe32(img, 8 * bs + 0, kJbd2Magic);
    testfix::writeBe32(img, 8 * bs + 4, 4);
    testfix::writeBe32(img, 8 * bs + 12, bs);
    testfix::writeBe32(img, 8 * bs + 16, 8);    // s_maxlen = 8 (ring slots 1..7)
    testfix::writeBe32(img, 8 * bs + 20, 1);    // s_first = 1
    testfix::writeBe32(img, 8 * bs + 28, 0);    // s_start = 0 (cleanly unmounted!)
    testfix::writeBe32(img, 8 * bs + 40, 0x12); // CSUM_V3 | 64BIT

    // Descriptor seq 42 @ journal block 6 (FS 14) -> wraps across slot 7 -> slot 1 -> commit at slot 2!
    const size_t descOff = 14 * bs;
    testfix::writeBe32(img, descOff + 0, kJbd2Magic);
    testfix::writeBe32(img, descOff + 4, 1);
    testfix::writeBe32(img, descOff + 8, 42);
    // Tag 0 (16-byte tag3 @ +12): fsBlock = 30 (dir), flags = kSameUuid, high = 0
    testfix::writeBe32(img, descOff + 12, 30);
    testfix::writeBe32(img, descOff + 16, kSameUuid);
    testfix::writeBe32(img, descOff + 20, 0);
    testfix::writeBe32(img, descOff + 24, 0);
    // Tag 1 (16-byte tag3 @ +28): fsBlock = 6 (itable), flags = kSameUuid | kLastTag, high = 0
    testfix::writeBe32(img, descOff + 28, 6);
    testfix::writeBe32(img, descOff + 32, kSameUuid | kLastTag);
    testfix::writeBe32(img, descOff + 36, 0);
    testfix::writeBe32(img, descOff + 40, 0);

    // Data 0 @ journal block 7 (FS 15): dirent "wrap.bin" -> inode 16
    const size_t de = 15 * bs;
    testfix::writeLe32(img, de + 0x00, 16);
    testfix::writeLe16(img, de + 0x04, 16);
    img[de + 0x06] = 8;
    img[de + 0x07] = 1;
    std::memcpy(img.data() + de + 8, "wrap.bin", 8);

    // Data 1 wrapped to journal block 1 (FS 9): itable block 6 copy; inode 16 with extent -> FS block 28
    const size_t i16 = 9 * bs + (16 - 9) * 128;
    testfix::writeLe16(img, i16 + 0x00, 0x81A4);
    testfix::writeLe32(img, i16 + 0x04, 12);
    testfix::writeLe16(img, i16 + 0x1A, 1);
    testfix::writeLe32(img, i16 + 0x20, 0x80000);
    testfix::writeLe16(img, i16 + 0x28, 0xF30A);
    testfix::writeLe16(img, i16 + 0x2A, 1);
    testfix::writeLe16(img, i16 + 0x2C, 4);
    testfix::writeLe16(img, i16 + 0x2E, 0);
    testfix::writeLe32(img, i16 + 0x34, 0);
    testfix::writeLe16(img, i16 + 0x38, 1);
    testfix::writeLe16(img, i16 + 0x3A, 0);
    testfix::writeLe32(img, i16 + 0x3C, 28);

    // Commit seq 42 wrapped to journal block 2 (FS 10)
    testfix::writeBe32(img, 10 * bs + 0, kJbd2Magic);
    testfix::writeBe32(img, 10 * bs + 4, 2);
    testfix::writeBe32(img, 10 * bs + 8, 42);

    const std::string payload = "WRAPPED_JBD2";
    std::memcpy(img.data() + 28 * bs, payload.data(), payload.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    bool found = false;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "wrap.bin") {
            rec = fr;
            found = true;
        }
    }, &running));

    ASSERT_TRUE(found) << "wrapped CSUM_V3 journal transaction with s_start==0 must recover";
    EXPECT_EQ(rec.source, "ext4_journal_replay");
    ASSERT_FALSE(rec.runs.empty());
    EXPECT_EQ(rec.runs[0].startSector, (28u * bs) / 512u);

    std::vector<uint8_t> got(payload.size(), 0);
    ASSERT_TRUE(readComplete(reader.readBytes(rec.runs[0].startSector * 512u,
                                              static_cast<uint32_t>(payload.size()), got.data()),
                             payload.size()));
    EXPECT_EQ(std::string(got.begin(), got.end()), payload);
}
