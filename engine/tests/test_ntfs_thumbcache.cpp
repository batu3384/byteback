#include "fs/ntfs_thumbcache.h"
#include <gtest/gtest.h>
#include <vector>

using namespace byteback;
using namespace byteback::ntfs;

TEST(ThumbcacheUtil, RecognizesThumbcacheDbName) {
    EXPECT_TRUE(isThumbcacheDbName("thumbcache_256.db"));
    EXPECT_TRUE(isThumbcacheDbName("Thumbcache_idx.db"));
    EXPECT_FALSE(isThumbcacheDbName("thumbs.db"));
    EXPECT_FALSE(isThumbcacheDbName("index.db"));
}

TEST(ThumbcacheUtil, EmitsEmbeddedJpegBlobs) {
    const uint8_t prefix[] = {'V', 'e', 'r', '5', 'F', 'i', 'l'};
    const uint8_t jpeg[] = {
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0xFF, 0xD9,
    };
    std::vector<uint8_t> buf;
    buf.insert(buf.end(), prefix, prefix + sizeof(prefix));
    buf.insert(buf.end(), jpeg, jpeg + sizeof(jpeg));

    FileRecord parent{};
    parent.id = 42;
    parent.name = "thumbcache_32.db";
    parent.path = "C:\\Users\\x\\Explorer";

    int64_t nextId = 1;
    std::vector<FileRecord> found;
    emitEmbeddedJpegs(buf.data(), buf.size(), parent, nextId, [&](const FileRecord& fr) {
        found.push_back(fr);
    });

    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0].source, "ntfs_thumbcache");
    EXPECT_EQ(found[0].category, "Image");
    EXPECT_EQ(found[0].extension, ".jpg");
    EXPECT_EQ(found[0].sizeBytes, sizeof(jpeg));
    ASSERT_EQ(found[0].residentData.size(), sizeof(jpeg));
    EXPECT_EQ(found[0].residentData[0], 0xFF);
    EXPECT_EQ(found[0].residentData[1], 0xD8);
    EXPECT_FALSE(found[0].path.empty());
}

TEST(ThumbcacheUtil, SkipsJpegWithoutEoi) {
    const uint8_t soi[] = {0xFF, 0xD8, 0xFF, 0xE0};
    std::vector<uint8_t> buf(soi, soi + sizeof(soi));
    buf.insert(buf.end(), 64, 0x00);
    FileRecord parent{};
    parent.name = "thumbcache_32.db";
    int64_t nextId = 1;
    std::vector<FileRecord> found;
    emitEmbeddedJpegs(buf.data(), buf.size(), parent, nextId, [&](const FileRecord& fr) {
        found.push_back(fr);
    });
    EXPECT_TRUE(found.empty());
}

TEST(ThumbcacheUtil, CapsEmbeddedJpegCount) {
    std::vector<uint8_t> buf;
    const uint8_t jpeg[] = {0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0xFF, 0xD9};
    for (int n = 0; n < 40; ++n) {
        buf.insert(buf.end(), jpeg, jpeg + sizeof(jpeg));
    }
    FileRecord parent{};
    parent.name = "thumbcache_32.db";
    int64_t nextId = 1;
    std::vector<FileRecord> found;
    emitEmbeddedJpegs(buf.data(), buf.size(), parent, nextId, [&](const FileRecord& fr) {
        found.push_back(fr);
    }, 24);
    EXPECT_EQ(found.size(), 24u);
}

TEST(ThumbcacheUtil, ParsesLiveWindowsCmmmThumbcacheWithoutDuplicatingParent) {
    auto push32 = [](std::vector<uint8_t>& v, uint32_t x) {
        for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xFF));
    };
    auto push64 = [](std::vector<uint8_t>& v, uint64_t x) {
        for (int i = 0; i < 8; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xFF));
    };

    const uint8_t jpeg[] = {0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0xFF, 0xD9};
    const uint8_t png[] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x00};

    std::vector<uint8_t> db;
    // 24-byte CMMM v32 file header
    db.insert(db.end(), {'C', 'M', 'M', 'M'});
    push32(db, 32u); // Windows 10/11 v32
    push32(db, 4u);  // cacheType = 256
    push32(db, 24u); // firstEntryOffset
    push32(db, 0u);
    push32(db, 2u);

    auto appendEntry = [&](uint64_t hash, const uint8_t* payload, size_t plen) {
        const uint32_t idLen = 8u;
        const uint32_t padLen = 4u;
        const uint32_t entrySz = static_cast<uint32_t>(56u + idLen + padLen + plen);
        db.insert(db.end(), {'C', 'M', 'M', 'M'});
        push32(db, entrySz);
        push64(db, hash);
        push32(db, idLen);
        push32(db, padLen);
        push32(db, static_cast<uint32_t>(plen));
        push32(db, 256u); // width
        push32(db, 256u); // height
        push32(db, 0u);
        push64(db, 0u);   // dataCrc
        push64(db, 0u);   // hdrCrc
        db.insert(db.end(), idLen + padLen, 0u);
        db.insert(db.end(), payload, payload + plen);
    };

    appendEntry(0x1122334455667788ULL, jpeg, sizeof(jpeg));
    appendEntry(0x99AABBCCDDEEFF00ULL, png, sizeof(png));

    FileRecord parent{};
    parent.id = 77;
    parent.name = "thumbcache_256.db";
    parent.path = "/Users/alice/AppData/Local/Microsoft/Windows/Explorer";
    parent.status = 1; // LIVE Windows thumbcache DB!
    parent.residentData = db;
    parent.sizeBytes = db.size();

    DiskReader dummy;
    int64_t nextId = 100;
    std::atomic<bool> running{true};
    std::vector<FileRecord> found;
    emitThumbcacheThumbnails(dummy, parent, nextId, [&](const FileRecord& fr) {
        found.push_back(fr);
    }, &running);

    ASSERT_EQ(found.size(), 2u);
    EXPECT_EQ(found[0].source, "ntfs_thumbcache");
    EXPECT_EQ(found[0].status, 0);
    EXPECT_EQ(found[0].extension, ".jpg");
    EXPECT_EQ(found[0].residentData.size(), sizeof(jpeg));
    EXPECT_EQ(found[1].source, "ntfs_thumbcache");
    EXPECT_EQ(found[1].status, 0);
    EXPECT_EQ(found[1].extension, ".png");
    EXPECT_EQ(found[1].residentData.size(), sizeof(png));
}

TEST(ThumbcacheUtil, TruncatedCmmmEntryFailsSafely) {
    std::vector<uint8_t> db(40, 0);
    db[0] = 'C'; db[1] = 'M'; db[2] = 'M'; db[3] = 'M';
    db[4] = 32;  // version 32
    db[12] = 24; // firstEntryOffset = 24 (only 16 bytes remain < 56B header)
    db[24] = 'C'; db[25] = 'M'; db[26] = 'M'; db[27] = 'M';
    db[28] = 0xFF; // oversized entrySize

    FileRecord parent{};
    parent.name = "thumbcache_96.db";
    parent.status = 1;
    int64_t nextId = 1;
    std::vector<FileRecord> found;
    EXPECT_EQ(emitCmmmThumbnails(db.data(), db.size(), parent, nextId, [&](const FileRecord& fr) {
        found.push_back(fr);
    }), 0u);
    EXPECT_TRUE(found.empty());
}
