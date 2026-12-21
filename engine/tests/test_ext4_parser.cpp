#include "byteback_fs.h"
#include "byteback_io.h"
#include "fixtures/volume_fixtures.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <string>
#include <vector>

using namespace byteback;

TEST(Ext4Parser, FindsNoteTxt) {
    auto img = byteback::testfix::buildExt4Volume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<std::string> names;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
    }, &running));

    bool found = false;
    for (const auto& n : names) {
        if (n == "note.txt") found = true;
    }
    EXPECT_TRUE(found);
}

TEST(Ext4Parser, VolumeNameFromSuperblock) {
    auto img = byteback::testfix::buildExt4Volume();
    std::memcpy(img.data() + 1024 + 120, "BYTEBACK", 8);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool found = false;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "ext4_vol_name" && fr.name == "BYTEBACK") found = true;
    }, &running));
    EXPECT_TRUE(found) << "ext4 s_volume_name at super+120 must emit ext4_vol_name";
}

TEST(Ext4Parser, BackupSuperblockOutside4MibSpray) {
    auto img = byteback::testfix::buildExt4Volume();
    constexpr size_t kBackup = 4u * 1024u * 1024u;
    img.resize(kBackup + 2048, 0);
    std::memcpy(img.data() + kBackup, img.data() + 1024, 256);
    img[1024 + 56] = 0;
    img[1024 + 57] = 0;

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::vector<std::string> names;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
    }, &running)) << "ext4 group backup super past 4 MiB spray must still mount";
    bool found = false;
    for (const auto& n : names) {
        if (n == "note.txt") found = true;
    }
    EXPECT_TRUE(found);
}

TEST(Ext4Parser, BackupGdtUsedWhenPrimaryWiped) {
    auto img = byteback::testfix::buildExt4Volume();
    constexpr uint32_t bs = 1024;
    constexpr uint32_t bpg = 8;
    const size_t primaryGdt = 2 * bs;
    const size_t backupGdt = (1 + bpg + 1) * bs;
    if (img.size() < backupGdt + bs) img.resize(backupGdt + bs, 0);
    std::memcpy(img.data() + backupGdt, img.data() + primaryGdt, 32);
    std::memset(img.data() + primaryGdt, 0, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::vector<std::string> names;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
    }, &running)) << "ext4 backup GDT after group-1 super must list files when primary GDT is wiped";
    bool found = false;
    for (const auto& n : names) {
        if (n == "note.txt") found = true;
    }
    EXPECT_TRUE(found);
}

namespace {

void writeLe32Local(std::vector<uint8_t>& img, size_t off, uint32_t v) {
    img[off] = static_cast<uint8_t>(v & 0xFF);
    img[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    img[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    img[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

void writeLe16Local(std::vector<uint8_t>& img, size_t off, uint16_t v) {
    img[off] = static_cast<uint8_t>(v & 0xFF);
    img[off + 1] = static_cast<uint8_t>(v >> 8);
}

} // namespace

TEST(Ext4Parser, HugeExtentEntryCountIsClamped) {
    // Regression: eh_entries was trusted as-is; a crafted header read past the
    // inode (root) / block buffer (children). Must clamp, not crash.
    auto img = byteback::testfix::buildExt4Volume();
    constexpr uint32_t bs = 1024;
    const size_t ino13 = 5 * bs + 12 * 128; // inode table block 5, inode 13
    writeLe32Local(img, ino13 + 0x20, 0x80000);      // EXT4_EXTENTS_FL
    writeLe16Local(img, ino13 + 0x28, 0xF30A);       // eh_magic
    writeLe16Local(img, ino13 + 0x2A, 0xFFFF);       // eh_entries: absurd
    writeLe16Local(img, ino13 + 0x2C, 4);            // eh_max
    writeLe16Local(img, ino13 + 0x2E, 0);            // eh_depth = leaf

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::vector<std::string> names;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    EXPECT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
    }, &running));
    bool found = false;
    for (const auto& n : names) if (n == "note.txt") found = true;
    EXPECT_TRUE(found);
}

TEST(Ext4Parser, BogusLogBlockSizeRejected) {
    // s_log_block_size > 6 is invalid (shift UB / absurd block size).
    auto img = byteback::testfix::buildExt4Volume();
    constexpr uint32_t bs = 1024;
    writeLe32Local(img, bs + 0x18, 99); // s_log_block_size
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    EXPECT_FALSE(ext4.scan(reader, [](const FileRecord&) {}, &running));
}

TEST(Ext4Parser, UnreadDirIsSentinelNotEmptyDirectory) {
    auto img = byteback::testfix::buildExt4Volume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Directory lives at block 3, 1 KiB, 512-byte sectors → sectors 6-7
    // (inode table is blocks 5-6; do not fault that range or the walk never starts).
    reader.setMemoryFaultRange(6, 2);

    std::vector<std::string> names;
    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, &running));

    bool sawNote = false;
    bool sawUnread = false;
    for (const auto& n : names) {
        if (n == "note.txt") sawNote = true;
    }
    for (const auto& s : sources) {
        if (s == "ext4_dir_unread") sawUnread = true;
    }
    EXPECT_FALSE(sawNote) << "unread ext4 dir must not parse zeros as an empty directory of note.txt";
    EXPECT_TRUE(sawUnread);
}

TEST(Ext4Parser, UnreadInodeTableIsSentinelNotEmptyVolume) {
    auto img = byteback::testfix::buildExt4Volume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Inode table starts at block 5, 2 KiB → sectors 10-13.
    reader.setMemoryFaultRange(10, 4);

    std::vector<std::string> names;
    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, &running));

    bool sawNote = false;
    bool sawUnread = false;
    for (const auto& n : names) {
        if (n == "note.txt") sawNote = true;
    }
    for (const auto& s : sources) {
        if (s == "ext4_dir_unread") sawUnread = true;
    }
    EXPECT_FALSE(sawNote) << "unread inode table must not look like an empty ext4 volume";
    EXPECT_TRUE(sawUnread);
}

TEST(Ext4Parser, UnreadGdtIsSentinelNotEmptyVolume) {
    auto img = byteback::testfix::buildExt4Volume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // GDT lives at block 2 (1 KiB blocks) → sector 4.
    reader.setMemoryFaultRange(4, 1);

    std::vector<std::string> names;
    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, &running));

    bool sawNote = false;
    bool sawUnread = false;
    for (const auto& n : names) {
        if (n == "note.txt") sawNote = true;
    }
    for (const auto& s : sources) {
        if (s == "ext4_dir_unread") sawUnread = true;
    }
    EXPECT_FALSE(sawNote) << "unread GDT must not look like an empty ext4 volume";
    EXPECT_TRUE(sawUnread);
}

TEST(Ext4Parser, PaddedGdtIsSentinelNotEmptyVolume) {
    auto img = byteback::testfix::buildExt4Volume();
    img.resize(2048); // superblock fits; GDT at byte 2048 past EOF zero-pads
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<std::string> names;
    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, &running));

    bool sawNote = false;
    bool sawUnread = false;
    for (const auto& n : names) {
        if (n == "note.txt") sawNote = true;
    }
    for (const auto& s : sources) {
        if (s == "ext4_dir_unread") sawUnread = true;
    }
    EXPECT_FALSE(sawNote) << "padded GDT must not look like an empty ext4 volume";
    EXPECT_TRUE(sawUnread);
}

TEST(Ext4Parser, UnreadExtentChildIsSentinelNotEmptyDirectory) {
    auto img = byteback::testfix::buildExt4Volume();
    constexpr uint32_t bs = 1024;
    const size_t ino12 = 5 * bs + 11 * 128; // directory inode 12
    writeLe32Local(img, ino12 + 0x20, 0x80000); // EXT4_EXTENTS_FL
    writeLe16Local(img, ino12 + 0x28, 0xF30A);  // eh_magic
    writeLe16Local(img, ino12 + 0x2A, 1);       // eh_entries
    writeLe16Local(img, ino12 + 0x2C, 4);       // eh_max
    writeLe16Local(img, ino12 + 0x2E, 1);       // eh_depth = internal
    writeLe32Local(img, ino12 + 0x34, 0);       // ei_block
    writeLe32Local(img, ino12 + 0x38, 8);       // ei_leaf_lo → block 8
    // Leaf at block 8: one extent covering directory block 3.
    const size_t leaf = 8 * bs;
    writeLe16Local(img, leaf + 0x00, 0xF30A);
    writeLe16Local(img, leaf + 0x02, 1);
    writeLe16Local(img, leaf + 0x04, 4);
    writeLe16Local(img, leaf + 0x06, 0); // depth leaf
    writeLe32Local(img, leaf + 0x0C, 0); // ee_block
    writeLe16Local(img, leaf + 0x10, 1); // ee_len
    writeLe16Local(img, leaf + 0x12, 0); // ee_start_hi
    writeLe32Local(img, leaf + 0x14, 3); // ee_start_lo

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Extent child at block 8 → sectors 16–17. Superblock, GDT, inode table stay readable.
    reader.setMemoryFaultRange(16, 2);

    std::vector<std::string> names;
    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, &running));

    bool sawNote = false;
    bool sawUnread = false;
    for (const auto& n : names) {
        if (n == "note.txt") sawNote = true;
    }
    for (const auto& s : sources) {
        if (s == "ext4_dir_unread") sawUnread = true;
    }
    EXPECT_FALSE(sawNote) << "unread extent child must not parse as an empty successful directory";
    EXPECT_TRUE(sawUnread);
}

TEST(Ext4Parser, SlackDirentAndPathsPreserved) {
    auto img = byteback::testfix::buildExt4SlackPathVolume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> recs;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.category == "File") recs.push_back(fr);
    }, &running));

    auto find = [&](const char* name, const char* path) -> const FileRecord* {
        for (const auto& r : recs) {
            if (r.name == name && r.path == path) return &r;
        }
        return nullptr;
    };

    // Deleted dirent must surface from the live entry's slack tail.
    const FileRecord* old = find("old.dat", "/subdir/old.dat");
    ASSERT_NE(old, nullptr) << "deleted dirent must be recovered from slack";
    EXPECT_EQ(old->status, 0);
    EXPECT_EQ(old->source, std::string("ext4_slack"));

    // Real directory path, not the old "/" placeholder.
    const FileRecord* photo = find("photo.jpg", "/subdir/photo.jpg");
    ASSERT_NE(photo, nullptr);
    EXPECT_EQ(photo->parentId, 14);

    // Same name in two dirs must not dedup away: live /dup.txt and
    // deleted /subdir/dup.txt both survive.
    bool sawLiveRootDup = false;
    bool sawDeletedSubdirDup = false;
    for (const auto& r : recs) {
        if (r.name != "dup.txt") continue;
        if (r.path == "/dup.txt" && r.status == 1) sawLiveRootDup = true;
        if (r.path == "/subdir/dup.txt" && r.status == 0) sawDeletedSubdirDup = true;
    }
    EXPECT_TRUE(sawLiveRootDup);
    EXPECT_TRUE(sawDeletedSubdirDup);
}

TEST(Ext4Parser, RejectsInodeSizeBelow128Bytes) {
    auto img = byteback::testfix::buildExt4SlackPathVolume();
    // s_inode_size sits at superblock offset 88 (volume offset 1024 + 88).
    const uint16_t tinyInode = 64;
    std::memcpy(img.data() + 1024 + 88, &tinyInode, sizeof(tinyInode));
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::atomic<bool> running{true};
    Ext4Parser ext4;
    EXPECT_FALSE(ext4.scan(reader, [](const FileRecord&) {}, &running));
}

TEST(Ext4Parser, ZeroedEhEntriesRecoversSurvivingExtentLeaves) {
    auto img = byteback::testfix::buildExt4Volume();
    constexpr uint32_t bs = 1024;
    // Deleted inode 14: links=0, dtime!=0, eh_magic=0xF30A, eh_entries=0 (zeroed on unlink),
    // yet surviving Ext4_Extent[0] in i_block[3..5] still points to block 20!
    const size_t ino14 = 5 * bs + 13 * 128;
    writeLe16Local(img, ino14 + 0x00, 0x81A4);       // S_IFREG
    writeLe32Local(img, ino14 + 0x04, 16);           // size = 16
    writeLe32Local(img, ino14 + 0x14, 1700000100u);  // i_dtime != 0
    writeLe16Local(img, ino14 + 0x1A, 0);            // i_links_count = 0
    writeLe32Local(img, ino14 + 0x20, 0x80000);      // EXT4_EXTENTS_FL
    writeLe16Local(img, ino14 + 0x28, 0xF30A);       // eh_magic
    writeLe16Local(img, ino14 + 0x2A, 0);            // eh_entries = 0 (truncated header!)
    writeLe16Local(img, ino14 + 0x2C, 4);            // eh_max
    writeLe16Local(img, ino14 + 0x2E, 0);            // eh_depth = 0
    // Surviving extent leaf at +0x34: ee_block=0, ee_len=1, ee_start_hi=0, ee_start_lo=20
    writeLe32Local(img, ino14 + 0x34, 0);
    writeLe16Local(img, ino14 + 0x38, 1);
    writeLe16Local(img, ino14 + 0x3A, 0);
    writeLe32Local(img, ino14 + 0x3C, 20);

    // Negative check: deleted inode 15 has eh_entries=0 and out-of-bounds physBlock=999999 -> must NOT emit runs.
    const size_t ino15 = 5 * bs + 14 * 128;
    writeLe16Local(img, ino15 + 0x00, 0x81A4);
    writeLe32Local(img, ino15 + 0x04, 16);
    writeLe32Local(img, ino15 + 0x14, 1700000100u);
    writeLe16Local(img, ino15 + 0x1A, 0);
    writeLe32Local(img, ino15 + 0x20, 0x80000);
    writeLe16Local(img, ino15 + 0x28, 0xF30A);
    writeLe16Local(img, ino15 + 0x2A, 0);
    writeLe16Local(img, ino15 + 0x2C, 4);
    writeLe16Local(img, ino15 + 0x2E, 0);
    writeLe32Local(img, ino15 + 0x34, 0);
    writeLe16Local(img, ino15 + 0x38, 1);
    writeLe16Local(img, ino15 + 0x3A, 0);
    writeLe32Local(img, ino15 + 0x3C, 999999);

    std::memcpy(img.data() + 20 * bs, "SURVIVING_EXTENT", 16);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord orphan14;
    bool found14 = false;
    bool found15 = false;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.path == "/Lost/inode_14") {
            orphan14 = fr;
            found14 = true;
        }
        if (fr.path == "/Lost/inode_15") found15 = true;
    }, &running));

    ASSERT_TRUE(found14) << "orphan deleted inode with zeroed eh_entries and valid surviving leaf must emit under /Lost/inode_14";
    EXPECT_EQ(orphan14.status, 0);
    EXPECT_EQ(orphan14.source, "ext4_orphan");
    EXPECT_EQ(orphan14.sizeBytes, 16u);
    ASSERT_FALSE(orphan14.runs.empty());
    EXPECT_EQ(orphan14.runs[0].startSector, (20u * bs) / 512u);
    EXPECT_FALSE(found15) << "out-of-bounds physBlock in zeroed eh_entries must be rejected";
}

TEST(Ext4Parser, MetaBgLoadsGroupDescriptorFromMetaGroup) {
    // 1 KiB blocks, 32-byte descriptors -> 32 descriptors per GDT block.
    // Enable EXT4_FEATURE_INCOMPAT_META_BG (0x10) with s_first_meta_bg = 1
    // and SPARSE_SUPER (0x01) over 33 block groups (group 32 is the start of
    // meta-BG 1, whose descriptor block lives at block 1 + 32*8 = 257).
    auto img = byteback::testfix::buildExt4Volume();
    constexpr uint32_t bs = 1024;
    constexpr uint32_t bpg = 8;
    constexpr uint32_t ipg = 16;
    constexpr uint32_t totalGroups = 33;
    constexpr uint32_t totalBlocks = 1 + totalGroups * bpg + 16; // 281 blocks
    img.resize(totalBlocks * bs, 0);

    // Update superblock at +1024:
    writeLe32Local(img, bs + 0x00, totalGroups * ipg); // s_inodes_count
    writeLe32Local(img, bs + 0x04, totalBlocks);       // s_blocks_count_lo
    writeLe32Local(img, bs + 0x60, 0x0010u);           // s_feature_incompat = META_BG
    writeLe32Local(img, bs + 0x64, 0x0001u);           // s_feature_ro_compat = SPARSE_SUPER
    writeLe32Local(img, bs + 0x104, 1u);               // s_first_meta_bg = 1

    // Group 32 is NOT a power of 3/5/7 so under SPARSE_SUPER it has NO backup
    // superblock; its meta-BG descriptor block is at grpFirstBlk = 1 + 32*8 = 257.
    const uint32_t metaGdtBlk = 1 + 32 * bpg; // 257
    const uint32_t grp32ItableBlk = 260;
    const uint32_t grp32DataBlk = 264;
    writeLe32Local(img, metaGdtBlk * bs + 8, grp32ItableBlk); // gd[32].bg_inode_table_lo

    // Place deleted orphan regular file at inode (32 * 16 + 1) = 513 in group 32!
    const size_t ino513 = grp32ItableBlk * bs + 0 * 128;
    writeLe16Local(img, ino513 + 0x00, 0x81A4);
    writeLe32Local(img, ino513 + 0x04, 14);
    writeLe32Local(img, ino513 + 0x14, 1700000200u); // deleted
    writeLe16Local(img, ino513 + 0x1A, 0);
    writeLe32Local(img, ino513 + 0x28, grp32DataBlk);
    std::memcpy(img.data() + grp32DataBlk * bs, "META_BG_GRP_32", 14);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord hit;
    bool found = false;
    std::atomic<bool> running{true};
    Ext4Parser ext4;
    ASSERT_TRUE(ext4.scan(reader, [&](const FileRecord& fr) {
        if (fr.path == "/Lost/inode_513") {
            hit = fr;
            found = true;
        }
    }, &running));

    ASSERT_TRUE(found) << "META_BG descriptor in block group 32 must be loaded";
    ASSERT_FALSE(hit.runs.empty());
    EXPECT_EQ(hit.runs[0].startSector, (grp32DataBlk * bs) / 512u);
}
