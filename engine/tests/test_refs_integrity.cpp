#include "fs/refs_integrity.h"
#include <gtest/gtest.h>
#include <cstring>
#include <vector>

using namespace byteback;

TEST(RefsIntegrity, Crc32cKnownVector) {
    const uint8_t s[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    EXPECT_EQ(refsCrc32c(s, sizeof(s)), 0xE3069283u);
    EXPECT_EQ(refsCrc32c(nullptr, 0), 0u);
}

TEST(RefsIntegrity, Crc32cSkip4MatchesConcatenated) {
    // XFS v5 (xfs_cksum.h): CRC-32C skips the 4-byte checksum field.
    const uint8_t s[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    const uint32_t want = 0xE3069283u;
    uint8_t buf[13];
    std::memcpy(buf, s, 3);
    buf[3] = buf[4] = buf[5] = buf[6] = 0xAA;
    std::memcpy(buf + 7, s + 3, 6);
    EXPECT_EQ(refsCrc32cSkip4(buf, sizeof(buf), 3), want);
    buf[3] = static_cast<uint8_t>(want);
    buf[4] = static_cast<uint8_t>(want >> 8);
    buf[5] = static_cast<uint8_t>(want >> 16);
    buf[6] = static_cast<uint8_t>(want >> 24);
    EXPECT_TRUE(refsCrc32cSkip4MatchesLe(buf, sizeof(buf), 3));
    buf[0] ^= 1;
    EXPECT_FALSE(refsCrc32cSkip4MatchesLe(buf, sizeof(buf), 3));
}

TEST(RefsIntegrity, Crc64EcmaKnownVector) {
    const uint8_t s[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    EXPECT_EQ(refsCrc64Ecma(s, sizeof(s)), 0x6C40DF5F0B497347ULL);
    EXPECT_EQ(refsCrc64Ecma(nullptr, 0), 0ULL);
}

TEST(RefsIntegrity, VerifyRangeExplicit) {
    const uint8_t s[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    EXPECT_TRUE(verifyRefsChecksum(RefsChecksumType::Crc64Ecma, s, sizeof(s), 0, sizeof(s),
                                   refsCrc64Ecma(s, sizeof(s))));
    EXPECT_FALSE(verifyRefsChecksum(RefsChecksumType::Crc64Ecma, s, sizeof(s), 0, sizeof(s), 1));
}

TEST(RefsIntegrity, MetadataPageSelfCheckSlot) {
    // Real ReFS v3 4 KiB SUPB page with 80-byte metadata block header (blk[2] non-zero at +48!)
    // and self-reference metadata_block_reference at +200 with CRC64-ECMA (type 2).
    std::vector<uint8_t> page(4096, 0);
    auto wr16 = [&](size_t off, uint16_t v) {
        page[off] = static_cast<uint8_t>(v & 0xFF);
        page[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    };
    auto wr32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) page[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    };
    auto wr64 = [&](size_t off, uint64_t v) {
        for (int i = 0; i < 8; ++i) page[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    };

    std::memcpy(page.data(), "SUPB", 4);
    wr64(32, 30); // blk[0]
    wr64(48, 99); // blk[2] — must NOT be mistaken for a checksum!
    // Without selfRefOff/selfRefSize, tryVerifyRefsMetadataPage returns false.
    int conf = 0;
    EXPECT_FALSE(tryVerifyRefsMetadataPage(page.data(), page.size(), conf));

    // Populate SUPB selfRefOffset @ +80+40 = +120, selfRefSize @ +80+44 = +124.
    constexpr size_t kSelfRefOff = 200;
    wr32(80 + 40, kSelfRefOff);
    wr32(80 + 44, 48);
    wr64(kSelfRefOff + 0, 30); // blk[0]
    // RefsPageChecksum descriptor at selfRef + 32: type=2 (CRC64), dataOff=8, dataSize=8
    page[kSelfRefOff + 32 + 2] = static_cast<uint8_t>(RefsChecksumType::Crc64Ecma);
    page[kSelfRefOff + 32 + 3] = 8;
    wr16(kSelfRefOff + 32 + 4, 8);
    page[1024] = 0x5A; // body byte beyond offset 48 must also be covered!

    // Compute CRC64-ECMA over entire 4 KiB page with checksum field zeroed.
    const uint64_t csum = refsCrc64Ecma(page.data(), page.size());
    wr64(kSelfRefOff + 40, csum);

    ASSERT_TRUE(tryVerifyRefsMetadataPage(page.data(), page.size(), conf));
    EXPECT_EQ(conf, 95);

    // Corrupting a byte deep in the page (offset 1024) must lower confidence to 35.
    page[1024] ^= 0xFF;
    ASSERT_TRUE(tryVerifyRefsMetadataPage(page.data(), page.size(), conf));
    EXPECT_EQ(conf, 35);
}

TEST(RefsIntegrity, MetadataPageChkpCrc32cVerification) {
    // Real ReFS v3 4 KiB CHKP page using CRC32C (type 1, 4 bytes).
    std::vector<uint8_t> page(4096, 0);
    auto wr16 = [&](size_t off, uint16_t v) {
        page[off] = static_cast<uint8_t>(v & 0xFF);
        page[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    };
    auto wr32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) page[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    };

    std::memcpy(page.data(), "CHKP", 4);
    constexpr size_t kSelfRefOff = 256;
    wr32(80 + 8, kSelfRefOff);  // CHKP selfRefOffset
    wr32(80 + 12, 48);          // CHKP selfRefSize
    page[kSelfRefOff + 32 + 2] = static_cast<uint8_t>(RefsChecksumType::Crc32C);
    page[kSelfRefOff + 32 + 3] = 8;
    wr16(kSelfRefOff + 32 + 4, 4);
    page[2048] = 0xC3;

    const uint32_t crc = refsCrc32c(page.data(), page.size());
    wr32(kSelfRefOff + 40, crc);

    int conf = 0;
    ASSERT_TRUE(tryVerifyRefsMetadataPage(page.data(), page.size(), conf));
    EXPECT_EQ(conf, 95);

    page[2048] ^= 0x01;
    ASSERT_TRUE(tryVerifyRefsMetadataPage(page.data(), page.size(), conf));
    EXPECT_EQ(conf, 35);
}
