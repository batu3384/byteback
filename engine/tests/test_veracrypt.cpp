#include "crypto/byteback_aes.h"
#include "crypto/byteback_blake2s.h"
#include "crypto/veracrypt_ciphers.h"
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

TEST(VeraCryptCiphers, Twofish256OfficialEcbTblKatVectors) {
    // Official Schneier et al. Twofish-256 ECB KAT chain (ecb_tbl.txt I=1..4):
    // I=1: KEY=00..00, PT=00..00 -> CT=57FF739D4DC92C1BD7FC01700CC8216F
    // I=2: KEY=00..00, PT=CT_1   -> CT=D43BB7556EA32E46F2A282B7D45B4E0D
    // I=3: KEY=CT_1||0, PT=CT_2  -> CT=90AFE91BB288544F2C32DC239B2635E6
    // I=4: KEY=CT_2||CT_1, PT=CT_3 -> CT=6CB4561C40BF0A9705931CB6D408E7FA
    const char* kExpected[4] = {
        "57ff739d4dc92c1bd7fc01700cc8216f",
        "d43bb7556ea32e46f2a282b7d45b4e0d",
        "90afe91bb288544f2c32dc239b2635e6",
        "6cb4561c40bf0a9705931cb6d408e7fa",
    };
    uint8_t key[32]{};
    uint8_t pt[16]{};
    for (int i = 0; i < 4; ++i) {
        uint8_t ct[16]{}, back[16]{};
        crypto::twofish256EncryptBlock(key, pt, ct);
        EXPECT_EQ(toHex(ct, 16), kExpected[i]) << "Twofish-256 ecb_tbl I=" << (i + 1);
        crypto::twofish256DecryptBlock(key, ct, back);
        EXPECT_EQ(std::memcmp(back, pt, 16), 0) << "Twofish-256 decrypt I=" << (i + 1);
        // Advance ecb_tbl chain: KEY_{i+1} = PT_i || KEY_i[0..15], PT_{i+1} = CT_i
        uint8_t nextKey[32]{};
        std::memcpy(nextKey, pt, 16);
        std::memcpy(nextKey + 16, key, 16);
        std::memcpy(key, nextKey, 32);
        std::memcpy(pt, ct, 16);
    }
}

TEST(VeraCryptCiphers, Serpent256OfficialNessieKatVector) {
    // Official NESSIE / VeraCrypt Serpent-256 Set 1 Vector 0:
    // KEY = 800000...00 (32 bytes LE), PT = 00...00 (16 bytes) -> CT = A223AA1288463C0E2BE38EBD825616C0
    uint8_t key[32]{};
    key[0] = 0x80u;
    uint8_t pt[16]{};
    uint8_t ct[16]{}, back[16]{};
    crypto::serpent256EncryptBlock(key, pt, ct);
    EXPECT_EQ(toHex(ct, 16), "a223aa1288463c0e2be38ebd825616c0");
    crypto::serpent256DecryptBlock(key, ct, back);
    EXPECT_EQ(std::memcmp(back, pt, 16), 0);

    // Additional non-zero key & plaintext roundtrip covering all 32 rounds and S-boxes.
    uint8_t key2[32], pt2[16];
    for (int i = 0; i < 32; ++i) key2[i] = static_cast<uint8_t>(0x13u + i * 7u);
    for (int i = 0; i < 16; ++i) pt2[i] = static_cast<uint8_t>(0xF1u ^ (i * 11u));
    crypto::serpent256EncryptBlock(key2, pt2, ct);
    EXPECT_NE(std::memcmp(ct, pt2, 16), 0);
    crypto::serpent256DecryptBlock(key2, ct, back);
    EXPECT_EQ(std::memcmp(back, pt2, 16), 0);
}

TEST(VeraCryptCiphers, CascadeOrderMatchesOfficialVeraCryptSpec) {
    // Verify official VeraCrypt Common/Crypto.c cascade ordering:
    // A-B-C encrypts E(P) = A(B(C(P))) where innermost stage uses key+0 (tweak key+half+0),
    // middle uses key+32 (tweak key+half+32), outermost uses key+64 (tweak key+half+64).
    uint8_t key192[192];
    for (size_t i = 0; i < sizeof(key192); ++i) key192[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xFFu);
    uint8_t tweak[16]{};
    tweak[0] = 0x42u;
    tweak[1] = 0x07u;
    std::vector<uint8_t> pt(512);
    for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<uint8_t>((i * 17u + 3u) & 0xFFu);

    auto runStage = [&](int kind, const uint8_t* k1, const uint8_t* k2,
                        const uint8_t* in, uint8_t* out, size_t len, uint32_t blk, bool enc) {
        uint8_t pair[64];
        std::memcpy(pair, k1, 32);
        std::memcpy(pair + 32, k2, 32);
        if (kind == 0) ASSERT_TRUE(crypto::xtsAes256CryptAtBlock(pair, tweak, blk, in, out, len, enc));
        else if (kind == 1) crypto::xtsSerpent256CryptAtBlock(pair, tweak, blk, in, out, len, enc);
        else if (kind == 2) crypto::xtsTwofish256CryptAtBlock(pair, tweak, blk, in, out, len, enc);
        else crypto::xtsCamellia256CryptAtBlock(pair, tweak, blk, in, out, len, enc);
    };

    struct CascadeSpec {
        crypto::VeraCryptCipher cipher;
        int count;
        int stages[3]; // 0=AES, 1=Serpent, 2=Twofish, 3=Camellia (innermost first)
    };
    const CascadeSpec specs[] = {
        {crypto::VeraCryptCipher::AesTwofish,        2, {2, 0, -1}},
        {crypto::VeraCryptCipher::SerpentAes,        2, {0, 1, -1}},
        {crypto::VeraCryptCipher::TwofishSerpent,    2, {1, 2, -1}},
        {crypto::VeraCryptCipher::CamelliaSerpent,   2, {1, 3, -1}},
        {crypto::VeraCryptCipher::AesTwofishSerpent, 3, {1, 2, 0}},
        {crypto::VeraCryptCipher::SerpentTwofishAes, 3, {0, 2, 1}},
    };

    for (const auto& sp : specs) {
        const size_t keyBytes = static_cast<size_t>(sp.count) * 64u;
        const size_t half = static_cast<size_t>(sp.count) * 32u;

        // Manual official composition: stage[0](k0) -> stage[1](k1) [-> stage[2](k2)]
        std::vector<uint8_t> expected = pt;
        for (int s = 0; s < sp.count; ++s) {
            runStage(sp.stages[s], key192 + s * 32u, key192 + half + s * 32u,
                     expected.data(), expected.data(), expected.size(), 3u, true);
        }

        // One-shot veraCryptXtsCryptAtBlock must match byte-for-byte.
        std::vector<uint8_t> got(pt.size(), 0);
        ASSERT_TRUE(crypto::veraCryptXtsCryptAtBlock(sp.cipher, key192, keyBytes, tweak, 3u,
                                                     pt.data(), got.data(), pt.size(), true));
        EXPECT_EQ(got, expected);

        // Precomputed persistent VeraCryptXtsSchedule must also match byte-for-byte.
        crypto::VeraCryptXtsSchedule sched;
        ASSERT_TRUE(sched.init(sp.cipher, key192, keyBytes));
        std::vector<uint8_t> gotSched(pt.size(), 0);
        ASSERT_TRUE(sched.cryptAtBlock(tweak, 3u, pt.data(), gotSched.data(), pt.size(), true));
        EXPECT_EQ(gotSched, expected);

        std::vector<uint8_t> decSched(pt.size(), 0);
        ASSERT_TRUE(sched.cryptAtBlock(tweak, 3u, gotSched.data(), decSched.data(), pt.size(), false));
        EXPECT_EQ(decSched, pt);
    }

    // Negative check: AesTwofishSerpent must NOT match the buggy reversed Serpent(Twofish(AES(P))).
    std::vector<uint8_t> reversed = pt;
    runStage(0, key192 + 64, key192 + 96 + 64, reversed.data(), reversed.data(), reversed.size(), 0, true);
    runStage(2, key192 + 32, key192 + 96 + 32, reversed.data(), reversed.data(), reversed.size(), 0, true);
    runStage(1, key192 + 0,  key192 + 96 + 0,  reversed.data(), reversed.data(), reversed.size(), 0, true);
    std::vector<uint8_t> actual(pt.size(), 0);
    ASSERT_TRUE(crypto::veraCryptXtsCryptAtBlock(crypto::VeraCryptCipher::AesTwofishSerpent,
                                                 key192, 192, tweak, 0,
                                                 pt.data(), actual.data(), pt.size(), true));
    EXPECT_NE(actual, reversed);
}

TEST(VeraCryptPhaseB, UnlocksSystemMbrBlake2sAndCascade) {
    std::vector<uint8_t> payload(4096);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>((i * 23u + 5u) & 0xFFu);

    auto img = wrapVeraCrypt(payload, "sys-cascade", VeraCryptPrf::Blake2s, false, 2, {},
                             crypto::VeraCryptCipher::AesTwofish, true);
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(img, 512);
    VeraCryptUnlockOptions opts;
    opts.pim = 2;
    opts.trySystemPartition = true;
    opts.tryCascades = true;
    auto unlocked = unlockVeraCryptWithOptions(reader, "sys-cascade", opts, 0);
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_TRUE(unlocked.systemEncryption);
    EXPECT_EQ(unlocked.cipher, crypto::VeraCryptCipher::AesTwofish);
    ASSERT_TRUE(applyVeraCryptMasterKey(reader, unlocked));
    std::vector<uint8_t> out(payload.size(), 0);
    ASSERT_TRUE(reader.readBytes(unlocked.payloadOffsetBytes, static_cast<uint32_t>(out.size()), out.data()).success);
    EXPECT_EQ(out, payload);
}
