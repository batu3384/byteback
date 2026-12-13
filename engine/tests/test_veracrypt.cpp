#include "crypto/byteback_blake2s.h"
#include "fs/veracrypt.h"
#include "byteback_fs.h"
#include "byteback_io.h"
#include "fixtures/volume_fixtures.h"
#include <gtest/gtest.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <atomic>
#include <cstring>
#include <string>
#include <vector>

using namespace byteback;

namespace {

std::string toHex(const uint8_t* p, size_t n) {
    static const char* kHex = "0123456789abcdef";
    std::string s(n * 2, '0');
    for (size_t i = 0; i < n; ++i) {
        s[i * 2] = kHex[p[i] >> 4];
        s[i * 2 + 1] = kHex[p[i] & 0x0f];
    }
    return s;
}

bool scanFatForTestTxt(DiskReader& reader, uint64_t offsetBytes) {
    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    if (!fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, offsetBytes)) return false;
    return found;
}

const std::vector<uint8_t>& normalSha512Image() {
    static const std::vector<uint8_t> img =
        wrapVeraCrypt(testfix::buildFat16Volume(), "secret", VeraCryptPrf::Sha512, false);
    return img;
}

} // namespace

TEST(Blake2s, HashVectors) {
    uint8_t out[32];
    crypto::blake2s256(nullptr, 0, out);
    EXPECT_EQ(toHex(out, 32), "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
    const char abc[] = "abc";
    crypto::blake2s256(reinterpret_cast<const uint8_t*>(abc), 3, out);
    EXPECT_EQ(toHex(out, 32), "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
}

TEST(Blake2s, HmacVector) {
    uint8_t key[20];
    std::memset(key, 0x0b, sizeof(key));
    const char data[] = "Hi There";
    uint8_t out[32];
    crypto::hmacBlake2s256(key, sizeof(key), reinterpret_cast<const uint8_t*>(data), 8, out);
    EXPECT_EQ(toHex(out, 32), "65a8b7c5cc9136d424e82c37e2707e74e913c0655b99c75f40edf387453a3260");
}

TEST(Blake2s, Pbkdf2VeraCryptVector) {
    const char pass[] = "password";
    const uint8_t salt[] = {0x12, 0x34, 0x56, 0x78};
    uint8_t out[48];
    crypto::pbkdf2HmacBlake2s256(reinterpret_cast<const uint8_t*>(pass), 8,
                                 salt, sizeof(salt), 5, out, sizeof(out));
    EXPECT_EQ(toHex(out, sizeof(out)),
              "8d51fa3146253767a3296b3c6bc15db2eee16c280026ea08659c12f107de0db9"
              "9b4f39fac68026b18f8e4889852d242d");
}

TEST(VeraCryptKdf, Pbkdf2Sha512Vector) {
    const char pass[] = "password";
    const uint8_t salt[] = {0x12, 0x34, 0x56, 0x78};
    uint8_t out[4] = {};
    ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA512,
                                            reinterpret_cast<const uint8_t*>(pass), 8,
                                            salt, sizeof(salt), 5, sizeof(out), out), 0);
    EXPECT_EQ(toHex(out, sizeof(out)), "1364aef8");
}

TEST(VeraCrypt, WrongPasswordDoesNotUnlock) {
    const auto& img = normalSha512Image();
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(img);
    auto unlocked = unlockVeraCryptWithPassword(reader, "wrong");
    EXPECT_FALSE(unlocked.success);
    EXPECT_FALSE(unlocked.error.empty());
}

TEST(VeraCrypt, Sha512NormalVolumeListsFat16TestTxt) {
    const auto& img = normalSha512Image();
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(img);
    auto unlocked = unlockVeraCryptWithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_FALSE(unlocked.hidden);
    EXPECT_EQ(unlocked.masterKey.size(), 64u);
    EXPECT_EQ(unlocked.payloadOffsetBytes, 131072u);
    ASSERT_TRUE(applyVeraCryptMasterKey(reader, unlocked));
    EXPECT_TRUE(scanFatForTestTxt(reader, unlocked.payloadOffsetBytes))
        << "VeraCrypt payload must expose FAT16 TEST.TXT";
}

TEST(VeraCrypt, Sha256NormalVolumeUnlocks) {
    auto img = wrapVeraCrypt(testfix::buildFat16Volume(), "secret", VeraCryptPrf::Sha256, false);
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockVeraCryptWithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.masterKey.size(), 64u);
}

TEST(VeraCrypt, Blake2sNormalVolumeUnlocks) {
    auto img = wrapVeraCrypt(testfix::buildFat16Volume(), "secret", VeraCryptPrf::Blake2s, false);
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockVeraCryptWithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.masterKey.size(), 64u);
}

TEST(VeraCrypt, HiddenVolumeHeaderAt64KiBListsFat16TestTxt) {
    auto img = wrapVeraCrypt(testfix::buildFat16Volume(), "secret", VeraCryptPrf::Sha512, true);
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockVeraCryptWithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_TRUE(unlocked.hidden);
    EXPECT_EQ(unlocked.payloadOffsetBytes % 512u, 0u);
    ASSERT_TRUE(applyVeraCryptMasterKey(reader, unlocked));
    EXPECT_TRUE(scanFatForTestTxt(reader, unlocked.payloadOffsetBytes))
        << "hidden VeraCrypt payload must expose FAT16 TEST.TXT";
}
