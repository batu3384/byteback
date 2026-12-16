#include "fs/volume_identity.h"
#include "crypto/byteback_aes.h"
#include "crypto/byteback_aes_ccm.h"
#include "crypto/byteback_sha256.h"
#include "fs/bitlocker_fve.h"
#include "fs/bitlocker_unlock.h"
#include "byteback_api.h"
#include "byteback_io.h"
#include <gtest/gtest.h>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

using namespace byteback;

TEST(VolumeIdentity, ParsesNtfsSerialAt0x48) {
    std::vector<uint8_t> boot(512, 0);
    std::memcpy(boot.data() + 3, "NTFS    ", 8);
    boot[0x48] = 0xEF;
    boot[0x49] = 0xBE;
    boot[0x4A] = 0xAD;
    boot[0x4B] = 0xDE;
    EXPECT_EQ(parseVolumeSerial(boot.data(), boot.size()), 0xDEADBEEFull);
}

TEST(VolumeIdentity, CollectsSerialFromMemoryNtfs) {
    std::vector<uint8_t> img(512 * 8, 0);
    std::memcpy(img.data() + 3, "NTFS    ", 8);
    img[0x48] = 0x11;
    img[0x49] = 0x22;
    img[0x4A] = 0x33;
    img[0x4B] = 0x44;
    img[510] = 0x55;
    img[511] = 0xAA;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto serials = collectVolumeSerials(reader);
    EXPECT_TRUE(serials.count(0x44332211ull) == 1);
}

TEST(Aes128, Fips197EcbOneBlock) {
    // FIPS-197 C.1 AES-128: key 000102...0f, pt 001122...ff
    uint8_t key[16], pt[16], ct[16];
    for (int i = 0; i < 16; ++i) {
        key[i] = static_cast<uint8_t>(i);
        pt[i] = static_cast<uint8_t>(i * 0x11);
    }
    byteback::crypto::aes128EncryptBlock(key, pt, ct);
    const uint8_t expect[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    EXPECT_EQ(std::memcmp(ct, expect, 16), 0);
}

TEST(XtsAes128, Ieee1619ZeroKeyZeroTweak) {
    uint8_t key[32] = {};
    uint8_t tweak[16] = {};
    uint8_t pt[16] = {};
    uint8_t ct[16] = {};
    ASSERT_TRUE(byteback::crypto::xtsAes128Crypt(key, tweak, pt, ct, 16, true));
    const uint8_t expect[16] = {
        0x91,0x7c,0xf6,0x9e,0xbd,0x68,0xb2,0xec,0x9b,0x9f,0xe9,0xa3,0xea,0xdd,0xa6,0x92
    };
    EXPECT_EQ(std::memcmp(ct, expect, 16), 0);
}

TEST(XtsAes128, DecryptRoundTrip) {
    uint8_t key[32];
    for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i + 1);
    uint8_t tweak[16] = {1};
    uint8_t pt[32];
    for (int i = 0; i < 32; ++i) pt[i] = static_cast<uint8_t>(0xA0 + i);
    uint8_t ct[32], back[32];
    ASSERT_TRUE(byteback::crypto::xtsAes128Crypt(key, tweak, pt, ct, 32, true));
    ASSERT_TRUE(byteback::crypto::xtsAes128Crypt(key, tweak, ct, back, 32, false));
    EXPECT_EQ(std::memcmp(pt, back, 32), 0);
}

namespace {
std::vector<uint8_t> fipsHex(const char* hex) {
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        return static_cast<uint8_t>(c - 'A' + 10);
    };
    std::vector<uint8_t> out;
    for (const char* p = hex; *p && p[1]; p += 2) out.push_back(static_cast<uint8_t>(nibble(p[0]) * 16 + nibble(p[1])));
    return out;
}

// XTS per-block tweak advance (little-endian shift, 0x87 reduction) — an
// independent copy so the production loop is cross-checked, not trusted.
void gf128DoubleRef(uint8_t t[16]) {
    uint8_t carryIn = 0;
    for (int j = 0; j < 16; ++j) {
        uint8_t carryOut = static_cast<uint8_t>(t[j] >> 7);
        t[j] = static_cast<uint8_t>((t[j] << 1) | carryIn);
        carryIn = carryOut;
    }
    if (carryIn) t[0] ^= 0x87;
}
} // namespace

// AR2 vector gap: no FIPS-197 C.3 known answer existed for AES-256 (only the
// C.1 AES-128 vector), so a wrong key schedule could hide behind roundtrips.
TEST(Aes256, Fips197EcbOneBlock) {
    // FIPS-197 C.3 AES-256: key 603deb..., pt 6bc1bee2..., ct f3eed1bd...
    const auto key = fipsHex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    const auto pt = fipsHex("6bc1bee22e409f96e93d7e117393172a");
    const auto expect = fipsHex("f3eed1bdb5d2a03c064b5a7e3db181f8");
    uint8_t ct[16], back[16];
    byteback::crypto::aes256EncryptBlock(key.data(), pt.data(), ct);
    EXPECT_EQ(std::memcmp(ct, expect.data(), 16), 0);
    byteback::crypto::aes256DecryptBlock(key.data(), ct, back);
    EXPECT_EQ(std::memcmp(back, pt.data(), 16), 0);
}

// AR2 vector gap: multi-block tweak chaining (GF(2^128) successive doubling
// and the K1/K2 key-half split) was only self-roundtrip tested. Recompute the
// expected ciphertext block-by-block with an independent tweak-chain copy.
TEST(XtsAes128, MultiBlockMatchesIndependentGf128Composition) {
    uint8_t key[32];
    for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i + 1);
    uint8_t tweak[16] = {0x0F}; // nonzero data-unit tweak
    std::vector<uint8_t> pt(64);
    for (int i = 0; i < 64; ++i) pt[i] = static_cast<uint8_t>(0xC0 ^ i);
    std::vector<uint8_t> ct(64);
    ASSERT_TRUE(byteback::crypto::xtsAes128Crypt(key, tweak, pt.data(), ct.data(), 64, true));

    // Independent composition: t = AES_K2(tweak); block i uses t advanced by
    // i doublings; C_i = AES_K1(P_i ^ t_i) ^ t_i.
    uint8_t t[16];
    byteback::crypto::aes128EncryptBlock(key + 16, tweak, t);
    for (int blk = 0; blk < 4; ++blk) {
        uint8_t x[16], c[16];
        for (int i = 0; i < 16; ++i) x[i] = static_cast<uint8_t>(pt[blk * 16 + i] ^ t[i]);
        byteback::crypto::aes128EncryptBlock(key, x, c);
        for (int i = 0; i < 16; ++i) {
            EXPECT_EQ(ct[blk * 16 + i], static_cast<uint8_t>(c[i] ^ t[i]))
                << "block " << blk << " byte " << i;
        }
        gf128DoubleRef(t);
    }

    std::vector<uint8_t> back(64);
    ASSERT_TRUE(byteback::crypto::xtsAes128Crypt(key, tweak, ct.data(), back.data(), 64, false));
    EXPECT_EQ(back, pt);
}

TEST(DiskReaderXts, DecryptsMemorySectorWithFvek) {
    uint8_t key[32] = {};
    uint8_t tweak[16] = {};
    std::vector<uint8_t> pt(512, 0x3C);
    std::vector<uint8_t> ct(512);
    ASSERT_TRUE(byteback::crypto::xtsAes128Crypt(key, tweak, pt.data(), ct.data(), 512, true));
    DiskReader reader;
    reader.attachMemoryVolume(ct);
    ASSERT_TRUE(reader.setXtsFvek128(key, 32));
    std::vector<uint8_t> out(512);
    auto res = reader.readSectors(0, 512, out.data());
    ASSERT_TRUE(res.success);
    EXPECT_EQ(std::memcmp(out.data(), pt.data(), 512), 0);
}

TEST(DiskReaderXts, CopyFvekDecryptsOtherReader) {
    uint8_t key[32] = {};
    uint8_t tweak[16] = {};
    std::vector<uint8_t> pt(512, 0x3C);
    std::vector<uint8_t> ct(512);
    ASSERT_TRUE(byteback::crypto::xtsAes128Crypt(key, tweak, pt.data(), ct.data(), 512, true));
    DiskReader src;
    src.attachMemoryVolume(ct);
    ASSERT_TRUE(src.setXtsFvek128(key, 32));
    DiskReader dest;
    dest.attachMemoryVolume(std::vector<uint8_t>(ct));
    dest.copyXtsFvekFrom(src);
    std::vector<uint8_t> out(512);
    auto res = dest.readSectors(0, 512, out.data());
    ASSERT_TRUE(res.success);
    EXPECT_EQ(std::memcmp(out.data(), pt.data(), 512), 0);
}

TEST(XtsAes256, DecryptRoundTrip) {
    uint8_t key[64];
    for (int i = 0; i < 64; ++i) key[i] = static_cast<uint8_t>(i);
    uint8_t tweak[16] = {2};
    uint8_t pt[32];
    for (int i = 0; i < 32; ++i) pt[i] = static_cast<uint8_t>(0xA0 + i);
    uint8_t ct[32], back[32];
    ASSERT_TRUE(byteback::crypto::xtsAes256Crypt(key, tweak, pt, ct, 32, true));
    ASSERT_TRUE(byteback::crypto::xtsAes256Crypt(key, tweak, ct, back, 32, false));
    EXPECT_EQ(std::memcmp(pt, back, 32), 0);
}

// Key-half contract for the key64 path (BitLocker FVEK / IEEE 1619): first
// 32 bytes = data key, second 32 bytes (offset 32) = tweak key. Mirrors the
// AES-128 multi-block composition test using AES-256 primitives.
TEST(XtsAes256, MultiBlockMatchesIndependentGf128Composition) {
    uint8_t key[64];
    for (int i = 0; i < 64; ++i) key[i] = static_cast<uint8_t>(i + 3);
    uint8_t tweak[16] = {0x2A};
    std::vector<uint8_t> pt(64);
    for (int i = 0; i < 64; ++i) pt[i] = static_cast<uint8_t>(0xC0 ^ i);
    std::vector<uint8_t> ct(64);
    ASSERT_TRUE(byteback::crypto::xtsAes256Crypt(key, tweak, pt.data(), ct.data(), 64, true));

    // Independent composition: t = AES_K2(tweak) with K2 = key[32..63];
    // block i uses t advanced by i doublings; C_i = AES_K1(P_i ^ t_i) ^ t_i.
    uint8_t t[16];
    byteback::crypto::aes256EncryptBlock(key + 32, tweak, t);
    for (int blk = 0; blk < 4; ++blk) {
        uint8_t x[16], c[16];
        for (int i = 0; i < 16; ++i) x[i] = static_cast<uint8_t>(pt[blk * 16 + i] ^ t[i]);
        byteback::crypto::aes256EncryptBlock(key, x, c);
        for (int i = 0; i < 16; ++i) {
            EXPECT_EQ(ct[blk * 16 + i], static_cast<uint8_t>(c[i] ^ t[i]))
                << "block " << blk << " byte " << i;
        }
        gf128DoubleRef(t);
    }

    std::vector<uint8_t> back(64);
    ASSERT_TRUE(byteback::crypto::xtsAes256Crypt(key, tweak, ct.data(), back.data(), 64, false));
    EXPECT_EQ(back, pt);
}

// XTS operates on whole 16-byte blocks only; a length that is not a multiple
// of 16 (and specifically a decrypt tail) must be rejected, not half-decrypted.
TEST(XtsLength, RejectsLengthNotMultipleOf16) {
    uint8_t key32[32] = {};
    uint8_t key64[64] = {};
    uint8_t tweak[16] = {};
    uint8_t in[33] = {};
    uint8_t out[33] = {};
    for (size_t len : {size_t(1), size_t(15), size_t(17), size_t(31), size_t(33)}) {
        EXPECT_FALSE(byteback::crypto::xtsAes128Crypt(key32, tweak, in, out, len, true)) << len;
        EXPECT_FALSE(byteback::crypto::xtsAes128Crypt(key32, tweak, in, out, len, false)) << len;
        EXPECT_FALSE(byteback::crypto::xtsAes256Crypt(key64, tweak, in, out, len, true)) << len;
        EXPECT_FALSE(byteback::crypto::xtsAes256Crypt(key64, tweak, in, out, len, false)) << len;
    }
    // len == 0 is a no-op success.
    EXPECT_TRUE(byteback::crypto::xtsAes128Crypt(key32, tweak, in, out, 0, true));
    EXPECT_TRUE(byteback::crypto::xtsAes256Crypt(key64, tweak, in, out, 0, false));
}

TEST(DiskReaderXts, Aes256FvekDecryptsSector) {
    uint8_t key[64] = {};
    uint8_t tweak[16] = {};
    std::vector<uint8_t> pt(512, 0x5A);
    std::vector<uint8_t> ct(512);
    ASSERT_TRUE(byteback::crypto::xtsAes256Crypt(key, tweak, pt.data(), ct.data(), 512, true));
    DiskReader reader;
    reader.attachMemoryVolume(ct);
    ASSERT_TRUE(reader.setXtsFvek(key, 64));
    std::vector<uint8_t> out(512);
    auto res = reader.readSectors(0, 512, out.data());
    ASSERT_TRUE(res.success);
    EXPECT_EQ(std::memcmp(out.data(), pt.data(), 512), 0);
}

TEST(BitLockerFve, ParsesMetadataMethodAndGuid) {
    std::vector<uint8_t> boot(512, 0);
    std::memcpy(boot.data() + 3, "-FVE-FS-", 8);
    boot[0xA0] = 0x00;
    boot[0xA1] = 0x10; // metadata at 0x1000

    std::vector<uint8_t> meta(128, 0);
    std::memcpy(meta.data(), "-FVE-FS-", 8);
    meta[64 + 0x10] = 0xAB;
    meta[64 + 0x24] = 6; // AES-256-XTS

    BitLockerFveInfo info;
    ASSERT_TRUE(parseBitLockerFve(boot.data(), boot.size(), meta.data(), meta.size(), info));
    EXPECT_TRUE(info.detected);
    EXPECT_EQ(info.metadataOffset, 0x1000u);
    EXPECT_EQ(info.encryptionMethod, 6u);
    EXPECT_EQ(info.encryptionName, "AES-256-XTS");
    EXPECT_EQ(info.volumeGuidHex.substr(0, 2), "ab");
}

TEST(BitLockerPassword, StretchKeyOpenwallVector) {
    const uint8_t salt[16] = {
        0x13, 0x4b, 0xd2, 0x63, 0x4b, 0xa5, 0x80, 0xad,
        0xc3, 0x75, 0x8c, 0xa5, 0xa8, 0x4d, 0x86, 0x66,
    };
    uint8_t key[32] = {};
    deriveBitLockerPasswordKey("openwall@123", salt, key);
    const uint8_t expect[32] = {
        0xa7, 0x02, 0xf4, 0x1c, 0xf1, 0x1b, 0x0b, 0x3e,
        0xb7, 0x3d, 0x52, 0xc0, 0x82, 0x4d, 0x12, 0x79,
        0xe1, 0x52, 0x61, 0x32, 0x26, 0x55, 0x13, 0xd8,
        0x03, 0xd6, 0x00, 0x4a, 0x96, 0xa8, 0x55, 0x8a,
    };
    EXPECT_EQ(std::memcmp(key, expect, 32), 0);
}

namespace {

// Reference stretch: SHA-256 over UTF-16LE digits, then 0x100000 rounds total.
void referenceStretch(const std::string& digits, uint8_t out[32]) {
    std::vector<uint8_t> wide;
    wide.reserve(digits.size() * 2);
    for (char c : digits) { wide.push_back(static_cast<uint8_t>(c)); wide.push_back(0); }
    crypto::sha256(wide.data(), wide.size(), out);
    for (uint64_t i = 1; i < 0x100000; ++i) crypto::sha256(out, 32, out);
}

} // namespace

TEST(BitLockerRecovery, StretchMatchesSpecIterationCount) {
    // Regression: the stretch loop ran 1'000'000 rounds instead of the
    // MS-BITLOCKER/libbde 0x100000; a real recovery key could never derive.
    const std::string digits = "123456234567345678456789567890678901789012890123";
    ASSERT_EQ(digits.size(), 48u);
    uint8_t got[32] = {}, expect[32] = {};
    stretchBitLockerRecoveryKey(digits, got);
    referenceStretch(digits, expect);
    EXPECT_EQ(std::memcmp(got, expect, 32), 0);
}

TEST(BitLockerRecovery, NormalizationStripsGroupSeparators) {
    const std::string grouped = "123456-234567 345678-456789 567890-678901 789012-890123";
    EXPECT_EQ(normalizeBitLockerRecoveryPassword(grouped).size(), 48u);
    uint8_t a[32] = {}, b[32] = {};
    stretchBitLockerRecoveryKey(normalizeBitLockerRecoveryPassword(grouped), a);
    stretchBitLockerRecoveryKey("123456234567345678456789567890678901789012890123", b);
    EXPECT_EQ(std::memcmp(a, b, 32), 0);
}

TEST(BitLockerRecovery, UnlockRejectsNon48DigitPasswordBeforeMetadata) {
    std::vector<uint8_t> img(512 * 64, 0); // no FVE metadata anywhere
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    auto shortResult = unlockBitLockerWithRecoveryPassword(reader, "1234");
    EXPECT_FALSE(shortResult.success);
    EXPECT_EQ(shortResult.error, "recovery password must be 48 digits");

    auto longResult = unlockBitLockerWithRecoveryPassword(reader,
        "123456-234567-345678-456789-567890-678901-789012-890123-123456");
    EXPECT_FALSE(longResult.success);
    EXPECT_EQ(longResult.error, "recovery password must be 48 digits");
}

TEST(BitLockerRecovery, DerivesSaltedBase11KeyAndRejectsBadChecksum) {
    // Valid 48-digit BitLocker recovery password: 8 groups, each group % 11 == 0 and group / 11 <= 65535.
    // 000000 -> 0, 000011 -> 1, 000022 -> 2, ..., 000077 -> 7.
    const std::string valid = "000000-000011-000022-000033-000044-000055-000066-000077";
    const uint8_t salt[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    uint8_t keyA[32] = {}, keyB[32] = {};
    ASSERT_TRUE(deriveBitLockerRecoveryKey(valid, salt, keyA));

    // Independent check: decode 16B LE key (0..7), SHA-256 -> initial hash -> PasswordKeyData stretch 0x100000 rounds.
    uint8_t rawKey[16] = {};
    for (int i = 0; i < 8; ++i) { rawKey[i * 2] = static_cast<uint8_t>(i); rawKey[i * 2 + 1] = 0; }
    uint8_t initHash[32] = {};
    crypto::sha256(rawKey, sizeof(rawKey), initHash);
    struct StretchBlock {
        uint8_t updatedHash[32];
        uint8_t passwordHash[32];
        uint8_t salt[16];
        uint64_t iteration;
    } blk{};
    std::memcpy(blk.passwordHash, initHash, 32);
    std::memcpy(blk.salt, salt, 16);
    for (uint64_t it = 0; it < 0x100000; ++it) {
        blk.iteration = it;
        crypto::sha256(reinterpret_cast<const uint8_t*>(&blk), sizeof(blk), blk.updatedHash);
    }
    std::memcpy(keyB, blk.updatedHash, 32);
    EXPECT_EQ(std::memcmp(keyA, keyB, 32), 0);

    // Bad checksum group (000001 % 11 != 0) must be rejected.
    const std::string badChecksum = "000001-000011-000022-000033-000044-000055-000066-000077";
    EXPECT_FALSE(deriveBitLockerRecoveryKey(badChecksum, salt, keyA));
}


TEST(BitLockerCbcElephant, SectorRoundTripAndDiskReaderTransparentDecrypt) {
    // 64-byte FVEK: 32-byte AES-256 key + 32-byte Elephant tweak key.
    uint8_t fvek[64];
    for (size_t i = 0; i < 64; ++i) fvek[i] = static_cast<uint8_t>(0x31u + i * 7u);

    std::vector<uint8_t> plain(2048);
    for (size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<uint8_t>((i * 13u + 5u) & 0xFFu);

    for (bool elephant : {false, true}) {
        for (size_t aesKeyLen : {size_t{16}, size_t{32}}) {
            std::vector<uint8_t> cipher(plain.size());
            for (uint64_t off = 0; off < plain.size(); off += 512) {
                ASSERT_TRUE(crypto::bitlockerCbcSectorCrypt(
                    fvek, sizeof(fvek), aesKeyLen, elephant, off,
                    plain.data() + off, cipher.data() + off, 512, true));
            }
            // Ciphertext must differ from plaintext and adjacent identical blocks must differ by IV.
            EXPECT_NE(cipher, plain);

            // Verify DiskReader transparent decryption matches plaintext byte-for-byte.
            DiskReader reader;
            reader.attachMemoryVolume(cipher, 512);
            BitLockerUnlockResult unlocked;
            unlocked.success = true;
            unlocked.fvek.assign(fvek, fvek + sizeof(fvek));
            if (elephant) unlocked.encryptionMethod = (aesKeyLen == 16) ? 0x8000u : 0x8001u;
            else          unlocked.encryptionMethod = (aesKeyLen == 16) ? 0x8002u : 0x8003u;
            ASSERT_TRUE(applyBitLockerFvek(reader, unlocked, 0));

            std::vector<uint8_t> dec(plain.size(), 0);
            auto res = reader.readSectors(0, static_cast<uint32_t>(dec.size()), dec.data());
            ASSERT_TRUE(res.success);
            EXPECT_EQ(dec, plain);

            // Verify clone() preserves CBC / Elephant cipher mode.
            auto cloned = reader.clone();
            ASSERT_NE(cloned, nullptr);
            std::vector<uint8_t> decClone(plain.size(), 0);
            ASSERT_TRUE(cloned->readSectors(0, static_cast<uint32_t>(decClone.size()), decClone.data()).success);
            EXPECT_EQ(decClone, plain);
        }
    }
}

TEST(BitLockerBekAndClearKey, UnlocksCbcElephantVolumeViaBekAndClearKey) {
    // Build a synthetic FVE metadata block (AES-256-CBC-Elephant 0x8001) with:
    //  1) Startup key protector (0x0200) wrapped by a 32-byte external .BEK key
    //  2) Clear-key protector (0x0000) holding the same VMK unencrypted
    //  3) FVEK entry (0x0003) wrapped by VMK via AES-CCM
    uint8_t bekKey[32], vmk[32], fvek[64], nonce1[12], nonce2[12];
    for (int i = 0; i < 32; ++i) { bekKey[i] = static_cast<uint8_t>(0x10 + i); vmk[i] = static_cast<uint8_t>(0x50 + i); }
    for (int i = 0; i < 64; ++i) fvek[i] = static_cast<uint8_t>(0xA0 + i);
    for (int i = 0; i < 12; ++i) { nonce1[i] = static_cast<uint8_t>(0x01 + i); nonce2[i] = static_cast<uint8_t>(0x21 + i); }

    auto putLe16 = [](std::vector<uint8_t>& b, uint16_t v) {
        b.push_back(static_cast<uint8_t>(v & 0xFF));
        b.push_back(static_cast<uint8_t>(v >> 8));
    };
    auto putLe32 = [](std::vector<uint8_t>& b, uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };

    // Build FVE_DATUM_KEY payloads
    auto makeKeyDatum = [&](const uint8_t* k, size_t klen, uint32_t method) {
        std::vector<uint8_t> d;
        putLe16(d, static_cast<uint16_t>(12 + klen));
        putLe16(d, 0); // entry type
        putLe16(d, 0x0001); // kValueKey
        putLe16(d, 0);
        putLe32(d, method);
        d.insert(d.end(), k, k + klen);
        return d;
    };

    auto vmkDatum = makeKeyDatum(vmk, 32, 0x0000);
    auto fvekDatum = makeKeyDatum(fvek, 64, 0x8001);

    auto makeCcmEntry = [&](const uint8_t key[32], const uint8_t nonce[12], const std::vector<uint8_t>& pt,
                            uint16_t etype, uint16_t vtype) {
        std::vector<uint8_t> ctAndTag(pt.size() + 16);
        EXPECT_TRUE(crypto::aesCcmEncrypt(key, nonce, pt.data(), pt.size(), ctAndTag.data(), ctAndTag.size()));
        // Detached BitLocker layout: [nonce:12][tag:16][ct:pt.size()]
        std::vector<uint8_t> entry;
        const uint16_t total = static_cast<uint16_t>(8 + 12 + 16 + pt.size());
        putLe16(entry, total);
        putLe16(entry, etype);
        putLe16(entry, vtype);
        putLe16(entry, 0);
        entry.insert(entry.end(), nonce, nonce + 12);
        entry.insert(entry.end(), ctAndTag.begin() + static_cast<ptrdiff_t>(pt.size()), ctAndTag.end());
        entry.insert(entry.end(), ctAndTag.begin(), ctAndTag.begin() + static_cast<ptrdiff_t>(pt.size()));
        return entry;
    };

    // Build Startup VMK entry (vtype=0x0008, protectType=0x0200)
    auto vmkCcmNested = makeCcmEntry(bekKey, nonce1, vmkDatum, 0, 0x0005);
    std::vector<uint8_t> startupEntry;
    putLe16(startupEntry, static_cast<uint16_t>(8 + 28 + vmkCcmNested.size()));
    putLe16(startupEntry, 0x0002); // VMK entry
    putLe16(startupEntry, 0x0008); // kValueVmk
    putLe16(startupEntry, 0);
    startupEntry.insert(startupEntry.end(), 26, 0);
    putLe16(startupEntry, 0x0200); // kProtectStartup
    startupEntry.insert(startupEntry.end(), vmkCcmNested.begin(), vmkCcmNested.end());

    // Build Clear-Key VMK entry (vtype=0x0008, protectType=0x0000, nested kValueKey 0x0001)
    std::vector<uint8_t> clearEntry;
    putLe16(clearEntry, static_cast<uint16_t>(8 + 28 + vmkDatum.size()));
    putLe16(clearEntry, 0x0002);
    putLe16(clearEntry, 0x0008);
    putLe16(clearEntry, 0);
    clearEntry.insert(clearEntry.end(), 26, 0);
    putLe16(clearEntry, 0x0000); // kProtectClearKey
    clearEntry.insert(clearEntry.end(), vmkDatum.begin(), vmkDatum.end());

    // Build FVEK entry (etype=0x0003, vtype=0x0005)
    auto fvekEntry = makeCcmEntry(vmk, nonce2, fvekDatum, 0x0003, 0x0005);

    // Assemble 128 KiB disk with BitLocker boot sector at 0 and FVE metadata at 64 KiB
    std::vector<uint8_t> disk(128 * 1024, 0);
    std::memcpy(disk.data() + 3, "-FVE-FS-", 8);
    const uint64_t metaOff = 65536;
    for (int i = 0; i < 8; ++i) disk[0xB0 + i] = static_cast<uint8_t>((metaOff >> (8 * i)) & 0xFF);
    uint8_t* m = disk.data() + metaOff;
    std::memcpy(m, "-FVE-FS-", 8);
    // FVE metadata header at +64 (headerSize = 48 at +64+8, method = 0x8001 at +64+0x24)
    m[64 + 8] = 48;
    m[64 + 0x24] = 0x01; m[64 + 0x25] = 0x80;
    size_t pos = 64 + 48;
    std::memcpy(m + pos, startupEntry.data(), startupEntry.size()); pos += startupEntry.size();
    std::memcpy(m + pos, clearEntry.data(), clearEntry.size()); pos += clearEntry.size();
    std::memcpy(m + pos, fvekEntry.data(), fvekEntry.size());

    // Write a real 48-byte-header .BEK file to temp dir
    std::vector<uint8_t> bekBuf;
    const uint32_t bekTotal = static_cast<uint32_t>(48 + vmkDatum.size());
    putLe32(bekBuf, bekTotal);
    putLe32(bekBuf, 1);  // version 1
    putLe32(bekBuf, 48); // header size
    putLe32(bekBuf, bekTotal);
    bekBuf.insert(bekBuf.end(), 32, 0x22); // GUID + metadata
    auto extKeyDatum = makeKeyDatum(bekKey, 32, 0);
    bekBuf.insert(bekBuf.end(), extKeyDatum.begin(), extKeyDatum.end());

    const auto bekPath = std::filesystem::temp_directory_path() / "byteback_test_startup.bek";
    {
        std::ofstream out(bekPath, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bekBuf.data()), static_cast<std::streamsize>(bekBuf.size()));
    }

    DiskReader reader;
    reader.attachMemoryVolume(disk, 512);

    auto bekRes = unlockBitLockerWithBekFile(reader, bekPath.u8string(), 0);
    std::error_code ec;
    std::filesystem::remove(bekPath, ec);
    ASSERT_TRUE(bekRes.success) << bekRes.error;
    EXPECT_EQ(bekRes.encryptionMethod, 0x8001u);
    ASSERT_EQ(bekRes.fvek.size(), 64u);
    EXPECT_EQ(std::memcmp(bekRes.fvek.data(), fvek, 64), 0);

    auto clearRes = unlockBitLockerWithClearKey(reader, 0);
    ASSERT_TRUE(clearRes.success) << clearRes.error;
    EXPECT_EQ(clearRes.encryptionMethod, 0x8001u);
    ASSERT_EQ(clearRes.fvek.size(), 64u);
    EXPECT_EQ(std::memcmp(clearRes.fvek.data(), fvek, 64), 0);
}

TEST(BitLockerVolumeHeaderOverlay, DecryptsEntry0x0007AndServesNtfsBootSector) {
    uint8_t vmk[32], fvek[64], nonce[12];
    for (int i = 0; i < 32; ++i) vmk[i] = static_cast<uint8_t>(0x30 + i);
    for (int i = 0; i < 64; ++i) fvek[i] = static_cast<uint8_t>(0x70 + i);
    for (int i = 0; i < 12; ++i) nonce[i] = static_cast<uint8_t>(0x11 + i);

    auto putLe16 = [](std::vector<uint8_t>& b, uint16_t v) {
        b.push_back(static_cast<uint8_t>(v & 0xFF));
        b.push_back(static_cast<uint8_t>(v >> 8));
    };
    auto putLe32 = [](std::vector<uint8_t>& b, uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    auto putLe64 = [](std::vector<uint8_t>& b, uint64_t v) {
        for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    auto makeKeyDatum = [&](const uint8_t* k, size_t klen, uint32_t method) {
        std::vector<uint8_t> d;
        putLe16(d, static_cast<uint16_t>(12 + klen));
        putLe16(d, 0);
        putLe16(d, 0x0001);
        putLe16(d, 0);
        putLe32(d, method);
        d.insert(d.end(), k, k + klen);
        return d;
    };

    auto vmkDatum = makeKeyDatum(vmk, 32, 0x0000);
    auto fvekDatum = makeKeyDatum(fvek, 64, 0x8000); // AES-128-CBC + Elephant

    std::vector<uint8_t> clearEntry;
    putLe16(clearEntry, static_cast<uint16_t>(8 + 28 + vmkDatum.size()));
    putLe16(clearEntry, 0x0002);
    putLe16(clearEntry, 0x0008);
    putLe16(clearEntry, 0);
    clearEntry.insert(clearEntry.end(), 26, 0);
    putLe16(clearEntry, 0x0000);
    clearEntry.insert(clearEntry.end(), vmkDatum.begin(), vmkDatum.end());

    std::vector<uint8_t> ctAndTag(fvekDatum.size() + 16);
    ASSERT_TRUE(crypto::aesCcmEncrypt(vmk, nonce, fvekDatum.data(), fvekDatum.size(),
                                      ctAndTag.data(), ctAndTag.size()));
    std::vector<uint8_t> fvekEntry;
    putLe16(fvekEntry, static_cast<uint16_t>(8 + 12 + 16 + fvekDatum.size()));
    putLe16(fvekEntry, 0x0003);
    putLe16(fvekEntry, 0x0005);
    putLe16(fvekEntry, 0);
    fvekEntry.insert(fvekEntry.end(), nonce, nonce + 12);
    fvekEntry.insert(fvekEntry.end(), ctAndTag.begin() + static_cast<ptrdiff_t>(fvekDatum.size()), ctAndTag.end());
    fvekEntry.insert(fvekEntry.end(), ctAndTag.begin(), ctAndTag.begin() + static_cast<ptrdiff_t>(fvekDatum.size()));

    // FVE_ENTRY_VOLUME_HEADER_BLOCK (0x0007) pointing to 96 KiB, size 4096 bytes.
    const uint64_t hdrOff = 96 * 1024;
    const uint64_t hdrSize = 4096;
    std::vector<uint8_t> hdrEntry;
    putLe16(hdrEntry, static_cast<uint16_t>(8 + 16));
    putLe16(hdrEntry, 0x0007);
    putLe16(hdrEntry, 0x0006);
    putLe16(hdrEntry, 0);
    putLe64(hdrEntry, hdrOff);
    putLe64(hdrEntry, hdrSize);

    std::vector<uint8_t> disk(128 * 1024, 0);
    std::memcpy(disk.data() + 3, "-FVE-FS-", 8);
    const uint64_t metaOff = 65536;
    for (int i = 0; i < 8; ++i) disk[0xB0 + i] = static_cast<uint8_t>((metaOff >> (8 * i)) & 0xFF);
    uint8_t* m = disk.data() + metaOff;
    std::memcpy(m, "-FVE-FS-", 8);
    m[64 + 8] = 48;
    m[64 + 0x24] = 0x00; m[64 + 0x25] = 0x80; // 0x8000
    size_t pos = 64 + 48;
    std::memcpy(m + pos, clearEntry.data(), clearEntry.size()); pos += clearEntry.size();
    std::memcpy(m + pos, fvekEntry.data(), fvekEntry.size()); pos += fvekEntry.size();
    std::memcpy(m + pos, hdrEntry.data(), hdrEntry.size());

    // Original NTFS boot sectors encrypted at hdrOff using 0x8000 AES-128-CBC+Elephant.
    std::vector<uint8_t> origNtfsBoot(static_cast<size_t>(hdrSize), 0x2A);
    origNtfsBoot[0] = 0xEB; origNtfsBoot[1] = 0x52; origNtfsBoot[2] = 0x90;
    std::memcpy(origNtfsBoot.data() + 3, "NTFS    ", 8);
    origNtfsBoot[510] = 0x55; origNtfsBoot[511] = 0xAA;
    for (uint64_t off = 0; off < hdrSize; off += 512) {
        ASSERT_TRUE(crypto::bitlockerCbcSectorCrypt(
            fvek, sizeof(fvek), 16, true, hdrOff + off,
            origNtfsBoot.data() + off, disk.data() + hdrOff + off, 512, true));
    }

    DiskReader reader;
    reader.attachMemoryVolume(disk, 512);
    auto unlocked = unlockBitLockerWithClearKey(reader, 0);
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    ASSERT_EQ(unlocked.volumeHeaderOverlay.size(), hdrSize);
    EXPECT_EQ(unlocked.volumeHeaderOverlay, origNtfsBoot);

    ASSERT_TRUE(applyBitLockerFvek(reader, unlocked, 0));
    std::vector<uint8_t> bootOut(512, 0);
    ASSERT_TRUE(reader.readSectors(0, 512, bootOut.data()).success);
    EXPECT_EQ(std::memcmp(bootOut.data() + 3, "NTFS    ", 8), 0);

    // Cloned reader must also preserve the decrypted volume header overlay.
    auto cloned = reader.clone();
    ASSERT_NE(cloned, nullptr);
    std::vector<uint8_t> clonedBoot(512, 0);
    ASSERT_TRUE(cloned->readSectors(0, 512, clonedBoot.data()).success);
    EXPECT_EQ(std::memcmp(clonedBoot.data() + 3, "NTFS    ", 8), 0);
}

TEST(BitLockerRaidDetect, DetectsBitLockerInsideRaid0Source) {
    // Stripe a 128 KiB BitLocker volume across two 64 KiB RAID-0 member files (4 KiB stripe).
    std::vector<uint8_t> logical(128 * 1024, 0);
    std::memcpy(logical.data() + 3, "-FVE-FS-", 8);
    const uint64_t metaOff = 65536;
    for (int i = 0; i < 8; ++i) logical[0xB0 + i] = static_cast<uint8_t>((metaOff >> (8 * i)) & 0xFF);
    std::memcpy(logical.data() + metaOff, "-FVE-FS-", 8);
    logical[metaOff + 64 + 0x24] = 6; // AES-256-XTS

    constexpr size_t kStripe = 4096;
    std::vector<uint8_t> m0, m1;
    for (size_t off = 0; off < logical.size(); off += kStripe) {
        auto& dst = ((off / kStripe) % 2 == 0) ? m0 : m1;
        dst.insert(dst.end(), logical.begin() + static_cast<ptrdiff_t>(off),
                   logical.begin() + static_cast<ptrdiff_t>(off + kStripe));
    }

    const auto p0 = std::filesystem::temp_directory_path() / "byteback_raid_bl_m0.img";
    const auto p1 = std::filesystem::temp_directory_path() / "byteback_raid_bl_m1.img";
    {
        std::ofstream f0(p0, std::ios::binary);
        f0.write(reinterpret_cast<const char*>(m0.data()), static_cast<std::streamsize>(m0.size()));
        std::ofstream f1(p1, std::ios::binary);
        f1.write(reinterpret_cast<const char*>(m1.data()), static_cast<std::streamsize>(m1.size()));
    }

    const std::string raidSrc =
        "raid:level=0;stripe=4096;offset=0;algorithm=0;order=0,1|" + p0.u8string() + "|" + p1.u8string();
    const int kind = bb_detect_encryption(raidSrc.c_str());
    std::error_code ec;
    std::filesystem::remove(p0, ec);
    std::filesystem::remove(p1, ec);
    EXPECT_EQ(kind, BB_ENCRYPTION_BITLOCKER);
}

TEST(BitLockerCbcElephant, Ferguson0x80SectorKeyReferenceVector) {
    // Independently verify Niels Ferguson (2006) / dm-crypt crypt_iv_elephant / libbde / dislocker
    // sector-key derivation: e0 = LE64(byteOffset) || 0^64, e1 = e0 with e1[15] = 0x80.
    uint8_t fvek[64];
    for (size_t i = 0; i < 64; ++i) fvek[i] = static_cast<uint8_t>(0x10u + i * 3u);
    std::vector<uint8_t> plain(512);
    for (size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<uint8_t>(0xA5u ^ (i & 0xFFu));

    const uint64_t sectorOffset = 4096ull;
    std::vector<uint8_t> got(512, 0);
    ASSERT_TRUE(crypto::bitlockerCbcSectorCrypt(
        fvek, sizeof(fvek), 32, true, sectorOffset, plain.data(), got.data(), plain.size(), true));

    auto refEncrypt = [&](uint8_t e1Byte15) {
        uint8_t e0[16]{};
        for (int i = 0; i < 8; ++i) e0[i] = static_cast<uint8_t>(sectorOffset >> (8 * i));
        uint8_t e1[16]{};
        std::memcpy(e1, e0, 16);
        e1[15] = e1Byte15;

        uint8_t iv[16]{};
        crypto::aes256EncryptBlock(fvek, e0, iv);
        uint8_t ks[32]{};
        crypto::aes256EncryptBlock(fvek + 32, e0, ks);
        crypto::aes256EncryptBlock(fvek + 32, e1, ks + 16);

        std::vector<uint8_t> buf = plain;
        for (size_t i = 0; i < buf.size(); ++i) buf[i] ^= ks[i & 31u];
        crypto::bitlockerElephantDiffuse(buf.data(), buf.size(), true);
        EXPECT_TRUE(crypto::aesCbcCrypt(fvek, 32, iv, buf.data(), buf.data(), buf.size(), true));
        return buf;
    };

    const auto expected0x80 = refEncrypt(0x80u);
    const auto legacyBug0x1F = refEncrypt(0x1Fu);
    EXPECT_EQ(got, expected0x80);
    EXPECT_NE(got, legacyBug0x1F);

    std::vector<uint8_t> back(512, 0);
    ASSERT_TRUE(crypto::bitlockerCbcSectorCrypt(
        fvek, sizeof(fvek), 32, true, sectorOffset, got.data(), back.data(), got.size(), false));
    EXPECT_EQ(back, plain);
}

TEST(BitLockerPassword, PortableUtf8TurkishAndSurrogatePairKdf) {
    // Verify portable RFC 3629 UTF-8 -> UTF-16LE encoding across ASCII, 2-byte Turkish
    // diacritics (U+011F..U+00C7), 3-byte Euro sign (U+20AC), and 4-byte surrogate pair (U+1F510).
    const std::string utf8Pwd =
        "A"
        "\xC4\x9F\xC3\xBC\xC5\x9F\xC4\xB1\xC3\xB6\xC3\xA7"
        "\xC4\x9E\xC3\x9C\xC5\x9E\xC4\xB0\xC3\x96\xC3\x87"
        "\xE2\x82\xAC"
        "\xF0\x9F\x94\x90";
    const uint16_t expectedCodeUnits[] = {
        0x0041u,
        0x011Fu, 0x00FCu, 0x015Fu, 0x0131u, 0x00F6u, 0x00E7u,
        0x011Eu, 0x00DCu, 0x015Eu, 0x0130u, 0x00D6u, 0x00C7u,
        0x20ACu,
        0xD83Du, 0xDD10u,
    };
    std::vector<uint8_t> utf16le;
    for (uint16_t u : expectedCodeUnits) {
        utf16le.push_back(static_cast<uint8_t>(u & 0xFFu));
        utf16le.push_back(static_cast<uint8_t>((u >> 8) & 0xFFu));
    }

    const uint8_t salt[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    uint8_t got[32]{};
    deriveBitLockerPasswordKey(utf8Pwd, salt, got);

    uint8_t initHash[32]{};
    crypto::sha256(utf16le.data(), utf16le.size(), initHash);
    crypto::sha256(initHash, sizeof(initHash), initHash);
    struct StretchBlock {
        uint8_t lastSha256[32];
        uint8_t initialSha256[32];
        uint8_t salt[16];
        uint64_t count;
    } blk{};
    std::memcpy(blk.initialSha256, initHash, 32);
    std::memcpy(blk.salt, salt, 16);
    for (uint64_t it = 0; it < 0x100000ull; ++it) {
        blk.count = it;
        crypto::sha256(reinterpret_cast<const uint8_t*>(&blk), sizeof(blk), blk.lastSha256);
    }
    EXPECT_EQ(std::memcmp(got, blk.lastSha256, 32), 0);
}

TEST(BitLocker4Kn, RawImage512ReaderUnlocks4096ByteBpbVolume) {
    // Raw .dd image reports 512-byte sectors on DiskReader, while BitLocker boot BPB
    // declares 4096 bytes/sector (4Kn). Both entry 0x0007 and volume XTS units use 4096B.
    uint8_t vmk[32], fvek[64], nonce[12];
    for (int i = 0; i < 32; ++i) vmk[i] = static_cast<uint8_t>(0x41 + i);
    for (int i = 0; i < 64; ++i) fvek[i] = static_cast<uint8_t>(0x81 + i);
    for (int i = 0; i < 12; ++i) nonce[i] = static_cast<uint8_t>(0x09 + i);

    auto putLe16 = [](std::vector<uint8_t>& b, uint16_t v) {
        b.push_back(static_cast<uint8_t>(v & 0xFF));
        b.push_back(static_cast<uint8_t>(v >> 8));
    };
    auto putLe32 = [](std::vector<uint8_t>& b, uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    auto putLe64 = [](std::vector<uint8_t>& b, uint64_t v) {
        for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    auto makeKeyDatum = [&](const uint8_t* k, size_t klen, uint32_t method) {
        std::vector<uint8_t> d;
        putLe16(d, static_cast<uint16_t>(12 + klen));
        putLe16(d, 0);
        putLe16(d, 0x0001);
        putLe16(d, 0);
        putLe32(d, method);
        d.insert(d.end(), k, k + klen);
        return d;
    };

    auto vmkDatum = makeKeyDatum(vmk, 32, 0x0000);
    auto fvekDatum = makeKeyDatum(fvek, 64, 0x8005); // AES-256-XTS

    std::vector<uint8_t> clearEntry;
    putLe16(clearEntry, static_cast<uint16_t>(8 + 28 + vmkDatum.size()));
    putLe16(clearEntry, 0x0002);
    putLe16(clearEntry, 0x0008);
    putLe16(clearEntry, 0);
    clearEntry.insert(clearEntry.end(), 26, 0);
    putLe16(clearEntry, 0x0000);
    clearEntry.insert(clearEntry.end(), vmkDatum.begin(), vmkDatum.end());

    std::vector<uint8_t> ctAndTag(fvekDatum.size() + 16);
    ASSERT_TRUE(crypto::aesCcmEncrypt(vmk, nonce, fvekDatum.data(), fvekDatum.size(),
                                      ctAndTag.data(), ctAndTag.size()));
    std::vector<uint8_t> fvekEntry;
    putLe16(fvekEntry, static_cast<uint16_t>(8 + 12 + 16 + fvekDatum.size()));
    putLe16(fvekEntry, 0x0003);
    putLe16(fvekEntry, 0x0005);
    putLe16(fvekEntry, 0);
    fvekEntry.insert(fvekEntry.end(), nonce, nonce + 12);
    fvekEntry.insert(fvekEntry.end(), ctAndTag.begin() + static_cast<ptrdiff_t>(fvekDatum.size()), ctAndTag.end());
    fvekEntry.insert(fvekEntry.end(), ctAndTag.begin(), ctAndTag.begin() + static_cast<ptrdiff_t>(fvekDatum.size()));

    const uint64_t hdrOff = 96 * 1024;
    const uint64_t hdrSize = 8192; // two 4Kn sectors
    std::vector<uint8_t> hdrEntry;
    putLe16(hdrEntry, static_cast<uint16_t>(8 + 16));
    putLe16(hdrEntry, 0x0007);
    putLe16(hdrEntry, 0x0006);
    putLe16(hdrEntry, 0);
    putLe64(hdrEntry, hdrOff);
    putLe64(hdrEntry, hdrSize);

    std::vector<uint8_t> disk(160 * 1024, 0);
    std::memcpy(disk.data() + 3, "-FVE-FS-", 8);
    // BPB bytesPerSector = 4096 at offset 0x0B..0x0C
    disk[0x0B] = 0x00;
    disk[0x0C] = 0x10;
    const uint64_t metaOff = 65536;
    for (int i = 0; i < 8; ++i) disk[0xB0 + i] = static_cast<uint8_t>((metaOff >> (8 * i)) & 0xFF);
    uint8_t* m = disk.data() + metaOff;
    std::memcpy(m, "-FVE-FS-", 8);
    m[64 + 8] = 48;
    m[64 + 0x24] = 0x05; m[64 + 0x25] = 0x80; // 0x8005 AES-256-XTS
    size_t pos = 64 + 48;
    std::memcpy(m + pos, clearEntry.data(), clearEntry.size()); pos += clearEntry.size();
    std::memcpy(m + pos, fvekEntry.data(), fvekEntry.size()); pos += fvekEntry.size();
    std::memcpy(m + pos, hdrEntry.data(), hdrEntry.size());

    // Encrypt relocated NTFS boot sectors in 4096-byte XTS data units (tweak = relOff / 4096).
    std::vector<uint8_t> origBoot(static_cast<size_t>(hdrSize), 0x33);
    std::memcpy(origBoot.data() + 3, "NTFS    ", 8);
    origBoot[0x0B] = 0x00; origBoot[0x0C] = 0x10;
    for (uint64_t off = 0; off < hdrSize; off += 4096) {
        uint8_t tweak[16]{};
        const uint64_t unit = (hdrOff + off) / 4096;
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(unit >> (8 * i));
        ASSERT_TRUE(crypto::xtsAes256Crypt(fvek, tweak, origBoot.data() + off,
                                           disk.data() + hdrOff + off, 4096, true));
    }

    // Encrypt two 4Kn data sectors at 128 KiB.
    const uint64_t dataOff = 128 * 1024;
    std::vector<uint8_t> plainData(8192);
    for (size_t i = 0; i < plainData.size(); ++i) plainData[i] = static_cast<uint8_t>((i * 19u + 3u) & 0xFFu);
    for (uint64_t off = 0; off < plainData.size(); off += 4096) {
        uint8_t tweak[16]{};
        const uint64_t unit = (dataOff + off) / 4096;
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(unit >> (8 * i));
        ASSERT_TRUE(crypto::xtsAes256Crypt(fvek, tweak, plainData.data() + off,
                                           disk.data() + dataOff + off, 4096, true));
    }

    DiskReader reader;
    reader.attachMemoryVolume(disk, 512); // Raw image reports 512B sector size!
    auto unlocked = unlockBitLockerWithClearKey(reader, 0);
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.volumeHeaderOverlay, origBoot);

    ASSERT_TRUE(applyBitLockerFvek(reader, unlocked, 0));
    std::vector<uint8_t> out(plainData.size(), 0);
    ASSERT_TRUE(reader.readSectors(dataOff, static_cast<uint32_t>(out.size()), out.data()).success);
    EXPECT_EQ(out, plainData);

    // Sub-unit 512-byte read inside the second half of a 4Kn sector must also decrypt accurately.
    std::vector<uint8_t> subOut(512, 0);
    ASSERT_TRUE(reader.readSectors(dataOff + 1536, 512, subOut.data()).success);
    EXPECT_EQ(std::memcmp(subOut.data(), plainData.data() + 1536, 512), 0);
}

TEST(DiskReaderXts, UpperBoundIsolatesAdjacentUnencryptedPartition) {
    // Disk layout:
    //   [0..4096)      : unencrypted MBR/gap (pattern 0x11)
    //   [4096..12288)  : AES-256-XTS encrypted Partition 1 (plaintext pattern 0x55 + offset)
    //   [12288..20480) : unencrypted Partition 2 (pattern 0xCC, must NOT be decrypted!)
    uint8_t key[64];
    for (int i = 0; i < 64; ++i) key[i] = static_cast<uint8_t>(0x20 + i);

    std::vector<uint8_t> img(20480, 0x11);
    std::vector<uint8_t> part1Plain(8192);
    for (size_t i = 0; i < part1Plain.size(); ++i) part1Plain[i] = static_cast<uint8_t>(0x55u ^ (i & 0xFFu));
    for (uint64_t off = 0; off < part1Plain.size(); off += 512) {
        uint8_t tweak[16]{};
        const uint64_t unit = off / 512;
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(unit >> (8 * i));
        ASSERT_TRUE(crypto::xtsAes256Crypt(key, tweak, part1Plain.data() + off,
                                           img.data() + 4096 + off, 512, true));
    }
    std::fill(img.begin() + 12288, img.end(), static_cast<uint8_t>(0xCC));
    std::memcpy(img.data() + 12288 + 3, "NTFS    ", 8);

    DiskReader reader;
    reader.attachMemoryVolume(img, 512);
    ASSERT_TRUE(reader.setXtsFvek(key, sizeof(key)));
    reader.setXtsUnitBytes(512);
    reader.setXtsTweakUnitBytes(512);
    reader.setXtsBounds(4096, 12288);
    EXPECT_EQ(reader.xtsDecryptFromBytes(), 4096u);
    EXPECT_EQ(reader.xtsDecryptEndBytes(), 12288u);

    auto verifyReader = [&](DiskReader& r) {
        std::vector<uint8_t> full(20480, 0);
        ASSERT_TRUE(r.readSectors(0, static_cast<uint32_t>(full.size()), full.data()).success);
        for (size_t i = 0; i < 4096; ++i) EXPECT_EQ(full[i], 0x11u) << "pre-partition byte " << i;
        EXPECT_EQ(std::memcmp(full.data() + 4096, part1Plain.data(), part1Plain.size()), 0);
        EXPECT_EQ(std::memcmp(full.data() + 12288, img.data() + 12288, 8192), 0)
            << "adjacent unencrypted partition past xtsEndBytes_ must remain untouched";
    };

    verifyReader(reader);
    auto cloned = reader.clone();
    ASSERT_NE(cloned, nullptr);
    EXPECT_EQ(cloned->xtsDecryptEndBytes(), 12288u);
    verifyReader(*cloned);

    // Clearing the FVEK must invalidate cached context and return raw bytes.
    reader.clearXtsFvek();
    std::vector<uint8_t> raw(512, 0);
    ASSERT_TRUE(reader.readSectors(4096, 512, raw.data()).success);
    EXPECT_EQ(std::memcmp(raw.data(), img.data() + 4096, 512), 0);
}
