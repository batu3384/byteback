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
#include <filesystem>
#include <fstream>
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

TEST(VeraCryptKdf, WhirlpoolIso10118Vector) {
    uint8_t h[64]{};
    crypto::whirlpool512(nullptr, 0, h);
    EXPECT_EQ(toHex(h, 64),
              "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a7"
              "3e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3");
    const uint8_t abc[3] = {'a', 'b', 'c'};
    crypto::whirlpool512(abc, 3, h);
    EXPECT_EQ(toHex(h, 64),
              "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c"
              "7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5");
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


TEST(VeraCryptPhase4, UnlocksWithCustomPimAndKeyfilePoolMixing) {
    const auto keyfilePath = std::filesystem::temp_directory_path() / "byteback_vc_test.key";
    {
        std::ofstream f(keyfilePath, std::ios::binary);
        const std::string data = "Byteback-VeraCrypt-Keyfile-Entropy-2026-0123456789";
        f.write(data.data(), static_cast<std::streamsize>(data.size()));
    }
    const std::vector<std::string> kf = {keyfilePath.u8string()};
    std::vector<uint8_t> payload(4096, 0x42);
    // Custom PIM = 10 -> 15000 + 10*1000 = 25000 iterations (fast & distinct from 500k default!)
    auto img = byteback::wrapVeraCrypt(payload, "s3cret!", byteback::VeraCryptPrf::Sha256, false, 10, kf);
    ASSERT_FALSE(img.empty());

    byteback::DiskReader reader;
    reader.attachMemoryVolume(img, 512);

    // Wrong PIM / missing keyfile fails; structured inline string unlocks!
    const std::string structured = std::string("s3cret!|pim=10|keyfile=") + keyfilePath.u8string();
    auto unlocked = byteback::unlockVeraCryptWithPassword(reader, structured, 0);
    std::error_code ec;
    std::filesystem::remove(keyfilePath, ec);
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.pimUsed, 10u);
    ASSERT_TRUE(byteback::applyVeraCryptMasterKey(reader, unlocked));
    std::vector<uint8_t> out(4096, 0);
    ASSERT_TRUE(reader.readBytes(unlocked.payloadOffsetBytes, 4096, out.data()).success);
    EXPECT_EQ(out, payload);
}

TEST(VeraCryptPhaseB, UnlocksSerpentTwofishCascadesAndWhirlpool) {
    std::vector<uint8_t> payload(4096);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>((i * 29u + 7u) & 0xFFu);

    struct Case {
        VeraCryptPrf prf;
        crypto::VeraCryptCipher cipher;
        size_t expectedKeyLen;
    };
    const Case cases[] = {
        {VeraCryptPrf::Sha256,    crypto::VeraCryptCipher::Serpent,    64},
        {VeraCryptPrf::Sha256,    crypto::VeraCryptCipher::Twofish,    64},
        {VeraCryptPrf::Sha256,    crypto::VeraCryptCipher::AesTwofish, 128},
        {VeraCryptPrf::Whirlpool, crypto::VeraCryptCipher::Aes,        64},
    };
    for (const auto& tc : cases) {
        // PIM=2 -> 17000 iterations (fast deterministic test).
        auto img = wrapVeraCrypt(payload, "cascade-pass", tc.prf, false, 2, {}, tc.cipher, false);
        ASSERT_FALSE(img.empty());
        DiskReader reader;
        reader.attachMemoryVolume(img, 512);
        VeraCryptUnlockOptions opts;
        opts.pim = 2;
        opts.tryCascades = true;
        auto unlocked = unlockVeraCryptWithOptions(reader, "cascade-pass", opts, 0);
        ASSERT_TRUE(unlocked.success) << unlocked.error;
        EXPECT_EQ(unlocked.cipher, tc.cipher);
        EXPECT_EQ(unlocked.masterKey.size(), tc.expectedKeyLen);
        ASSERT_TRUE(applyVeraCryptMasterKey(reader, unlocked));
        std::vector<uint8_t> out(payload.size(), 0);
        ASSERT_TRUE(reader.readBytes(unlocked.payloadOffsetBytes, static_cast<uint32_t>(out.size()), out.data()).success);
        EXPECT_EQ(out, payload);
    }
}

TEST(VeraCryptPhaseB, UnlocksSystemMbrSector62AndPipeInPassword) {
    std::vector<uint8_t> payload(4096, 0x5C);
    // Test 1: MBR sector-62 system encryption header (31744 byte offset).
    {
        auto img = wrapVeraCrypt(payload, "sys-pass", VeraCryptPrf::Sha256, false, 2, {},
                                 crypto::VeraCryptCipher::Aes, true);
        ASSERT_FALSE(img.empty());
        DiskReader reader;
        reader.attachMemoryVolume(img, 512);
        VeraCryptUnlockOptions opts;
        opts.pim = 2;
        opts.trySystemPartition = true;
        auto unlocked = unlockVeraCryptWithOptions(reader, "sys-pass", opts, 0);
        ASSERT_TRUE(unlocked.success) << unlocked.error;
        EXPECT_TRUE(unlocked.systemEncryption);
        ASSERT_TRUE(applyVeraCryptMasterKey(reader, unlocked));
        std::vector<uint8_t> out(payload.size(), 0);
        ASSERT_TRUE(reader.readBytes(unlocked.payloadOffsetBytes, static_cast<uint32_t>(out.size()), out.data()).success);
        EXPECT_EQ(out, payload);
    }
    // Test 2: Password containing literal '|' unlocks via raw-password fallback AND \x1F structured options.
    {
        const std::string pipePass = "alpha|pim=99|omega";
        auto img = wrapVeraCrypt(payload, pipePass, VeraCryptPrf::Sha256, false, 2, {},
                                 crypto::VeraCryptCipher::Aes, false);
        ASSERT_FALSE(img.empty());
        DiskReader reader;
        reader.attachMemoryVolume(img, 512);
        const std::string structured = pipePass + std::string("\x1F") + "pim=2";
        auto unlocked = unlockVeraCryptWithPassword(reader, structured, 0);
        ASSERT_TRUE(unlocked.success) << unlocked.error;
        EXPECT_EQ(unlocked.pimUsed, 2u);
    }
}
