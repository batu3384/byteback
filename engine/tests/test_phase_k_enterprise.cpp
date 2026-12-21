#include "byteback_api.h"
#include "byteback_recovery.h"
#include "crypto/veracrypt_ciphers.h"
#include "fs/storage_spaces.h"
#include "fs/ufs_parser.h"
#include "fs/veracrypt.h"
#include "fs/zfs_parser.h"
#include "fs/partition_scanner.h"
#include "forensic/hex_templates.h"
#include "lz4.h"
#include "test_zfs_fixture.h"

#include <gtest/gtest.h>
#include <mbedtls/ccm.h>
#include <mbedtls/gcm.h>
#include <mbedtls/pkcs5.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

using namespace byteback;

namespace {

void wrLe16(uint8_t* p, uint16_t v) { p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF; }
void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
}

uint32_t testCrc32(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen) {
    uint32_t c = 0xFFFFFFFFu;
    auto feed = [&](const uint8_t* d, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            c ^= d[i];
            for (int k = 0; k < 8; ++k) c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
        }
    };
    feed(a, alen);
    feed(b, blen);
    return ~c;
}

std::string toHex(const uint8_t* data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s.push_back(kHex[(data[i] >> 4) & 0xFu]);
        s.push_back(kHex[data[i] & 0xFu]);
    }
    return s;
}

// Helper: build a 2-block (header + 1 leaf) 4 KiB fat-ZAP supporting arbitrary
// multi-chunk names and byte-array / uint64 values (e.g. MOS dsl_crypto_key ZAP).
struct FatZapKv {
    std::string name;
    uint8_t intLen = 1;
    std::vector<uint8_t> raw;
};

std::vector<std::vector<uint8_t>> buildFatZapRawBlocks(const std::vector<FatZapKv>& entries) {
    constexpr size_t kBs = 4096u;
    constexpr size_t kHashEntries = 128u; // 1 << (12 - 5)
    constexpr size_t kChunkBase = 48u + kHashEntries * 2u; // 304
    constexpr size_t kNumChunks = (kBs - kHashEntries * 2u) / 24u - 2u; // 158

    std::vector<uint8_t> hdr(kBs, 0);
    wrLe64(hdr.data() + 0, zfs::kZbtHeader);
    wrLe64(hdr.data() + 8, zfs::kZapMagic);
    wrLe64(hdr.data() + 16, 1ull);
    wrLe64(hdr.data() + 24, 1ull);
    wrLe64(hdr.data() + 32, 10ull);
    wrLe64(hdr.data() + 56, 2ull);
    wrLe64(hdr.data() + 64, 1ull);
    wrLe64(hdr.data() + 72, entries.size());

    std::vector<uint8_t> leaf(kBs, 0);
    wrLe64(leaf.data() + 0, zfs::kZbtLeaf);
    wrLe32(leaf.data() + 24, zfs::kZapLeafMagic);

    uint16_t ci = 0;
    auto writeChain = [&](const uint8_t* bytes, size_t n) -> uint16_t {
        const uint16_t first = ci;
        size_t pos = 0;
        while (pos < n) {
            EXPECT_LT(ci, kNumChunks);
            uint8_t* ac = leaf.data() + kChunkBase + static_cast<size_t>(ci) * 24u;
            ac[0] = 251u; // ZAP_CHUNK_ARRAY
            const size_t take = std::min<size_t>(21u, n - pos);
            std::memcpy(ac + 3, bytes + pos, take);
            pos += take;
            const uint16_t next = (pos < n) ? static_cast<uint16_t>(ci + 1u) : 0xFFFFu;
            wrLe16(ac + 1, next);
            ++ci;
        }
        return first;
    };

    for (const auto& kv : entries) {
        EXPECT_LT(ci, kNumChunks);
        const uint16_t entryIdx = ci++;
        std::vector<uint8_t> nameBuf(kv.name.begin(), kv.name.end());
        nameBuf.push_back(0);
        const uint16_t nameChunk = writeChain(nameBuf.data(), nameBuf.size());
        const uint16_t valChunk = writeChain(kv.raw.data(), kv.raw.size());

        uint8_t* ec = leaf.data() + kChunkBase + static_cast<size_t>(entryIdx) * 24u;
        ec[0] = 252u; // ZAP_CHUNK_ENTRY
        ec[1] = kv.intLen;
        wrLe16(ec + 2, 0xFFFFu);
        wrLe16(ec + 4, nameChunk);
        wrLe16(ec + 6, static_cast<uint16_t>(nameBuf.size()));
        wrLe16(ec + 8, valChunk);
        wrLe16(ec + 10, static_cast<uint16_t>(kv.raw.size() / kv.intLen));
    }
    wrLe16(leaf.data() + 28, static_cast<uint16_t>(kNumChunks - ci));
    wrLe16(leaf.data() + 30, static_cast<uint16_t>(entries.size()));
    return {std::move(hdr), std::move(leaf)};
}

} // namespace

TEST(PhaseKEnterprise, VeraCryptCamellia256Rfc3713VectorAndCascadeXts) {
    // RFC 3713 Appendix A: 256-bit key official test vector
    const uint8_t key[32] = {
        0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10,
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF
    };
    const uint8_t pt[16] = {
        0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10
    };
    const uint8_t expectedCt[16] = {
        0x9A,0xCC,0x23,0x7D,0xFF,0x16,0xD7,0x6C,0x20,0xEF,0x7C,0x91,0x9E,0x3A,0x75,0x09
    };
    uint8_t ct[16]{}, dec[16]{};
    crypto::camellia256EncryptBlock(key, pt, ct);
    EXPECT_EQ(std::memcmp(ct, expectedCt, 16), 0);
    crypto::camellia256DecryptBlock(key, ct, dec);
    EXPECT_EQ(std::memcmp(dec, pt, 16), 0);

    // XTS round-trip for Camellia and Camellia-Serpent cascade
    std::vector<uint8_t> k128(128);
    for (size_t i = 0; i < 128; ++i) k128[i] = static_cast<uint8_t>(i * 7 + 3);
    const uint8_t tweak[16] = {1,2,3,4,5,6,7,8,0,0,0,0,0,0,0,0};
    std::vector<uint8_t> sector(512), enc(512), out(512);
    for (size_t i = 0; i < 512; ++i) sector[i] = static_cast<uint8_t>(i & 0xFF);

    for (auto cipher : {crypto::VeraCryptCipher::Camellia, crypto::VeraCryptCipher::CamelliaSerpent}) {
        const size_t klen = crypto::veraCryptKeyBytes(cipher);
        ASSERT_TRUE(crypto::veraCryptXtsCryptAtBlock(cipher, k128.data(), klen, tweak, 0,
                                                     sector.data(), enc.data(), 512, true));
        EXPECT_NE(enc, sector);
        ASSERT_TRUE(crypto::veraCryptXtsCryptAtBlock(cipher, k128.data(), klen, tweak, 0,
                                                     enc.data(), out.data(), 512, false));
        EXPECT_EQ(out, sector);
    }
}

TEST(PhaseKEnterprise, ZfsHkdfSha512AndPbkdf2Sha256Vectors) {
    // 1. FIPS 180-4 SHA-512("abc")
    uint8_t d[64]{};
    ASSERT_TRUE(zfs::sha512(reinterpret_cast<const uint8_t*>("abc"), 3, d));
    EXPECT_EQ(toHex(d, 64),
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    // 2. RFC 4231 Test Case 1: HMAC-SHA-512(key=20x0x0b, data="Hi There")
    const std::vector<uint8_t> k20(20, 0x0bu);
    const char msg[] = "Hi There";
    uint8_t mac[64]{};
    ASSERT_TRUE(zfs::hmacSha512(k20.data(), k20.size(),
                                reinterpret_cast<const uint8_t*>(msg), 8, mac));
    EXPECT_EQ(toHex(mac, 64),
              "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
              "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");

    // 3. RFC 5869 HKDF-SHA512 multi-block expansion (>64 bytes) & domain separation
    const uint8_t ikm[32] = {
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
        0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20
    };
    const uint8_t saltA[8] = {1,2,3,4,5,6,7,8};
    const uint8_t saltB[8] = {1,2,3,4,5,6,7,9};
    const char info[] = "ZFS encryption key";
    uint8_t okm1[80]{}, okm2[80]{}, okm3[80]{};
    ASSERT_TRUE(zfs::hkdfSha512(ikm, 32, saltA, 8, reinterpret_cast<const uint8_t*>(info), 18, okm1, 80));
    ASSERT_TRUE(zfs::hkdfSha512(ikm, 32, saltA, 8, reinterpret_cast<const uint8_t*>(info), 18, okm2, 80));
    ASSERT_TRUE(zfs::hkdfSha512(ikm, 32, saltB, 8, reinterpret_cast<const uint8_t*>(info), 18, okm3, 80));
    EXPECT_EQ(std::memcmp(okm1, okm2, 80), 0);
    EXPECT_NE(std::memcmp(okm1, okm3, 32), 0);

    // 4. PBKDF2-HMAC-SHA256 wrapping-key derivation cross-checked against mbedTLS directly
    std::vector<uint8_t> derived;
    ASSERT_TRUE(zfs::deriveZfsPassphraseKey("zfs-pass-2026", saltA, 500u, 32u, derived));
    uint8_t expectedPbkdf[32]{};
    ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256,
                                            reinterpret_cast<const unsigned char*>("zfs-pass-2026"), 13,
                                            saltA, 8, 500u, 32u, expectedPbkdf), 0);
    EXPECT_EQ(std::memcmp(derived.data(), expectedPbkdf, 32), 0);
}

TEST(PhaseKEnterprise, ZfsMultiVdevAndNativeAesGcmCcmAndDnodeAadDecrypt) {
    // 1. Multi-vdev read: vdev 0 holds empty disk, vdev 1 holds encrypted block using
    //    real OpenZFS HKDF-SHA512 per-block key derivation + zc_word[0..3] / BP_GET_IV2 layout!
    const size_t vdevSz = static_cast<size_t>(zfs::kDataStart) + 65536;
    std::vector<uint8_t> img0(vdevSz, 0), img1(vdevSz, 0);
    const std::string payload = "Hello Multi-Vdev Real-Spec OpenZFS HKDF-SHA512 vdev #1!";
    std::vector<uint8_t> plainBlk(512, 0);
    std::memcpy(plainBlk.data(), payload.data(), payload.size());

    const uint8_t masterKey[32] = {
        0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,0xA8,0xA9,0xAA,0xAB,0xAC,0xAD,0xAE,0xAF,
        0xB0,0xB1,0xB2,0xB3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xBC,0xBD,0xBE,0xBF
    };
    const uint8_t blkSalt[8] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87};
    const uint8_t iv[12] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC};

    // Derive per-block key via HKDF-SHA512(masterKey, blkSalt, "ZFS encryption key")
    uint8_t perBlkKey[32]{};
    const char hkdfInfo[] = "ZFS encryption key";
    ASSERT_TRUE(zfs::hkdfSha512(masterKey, 32, blkSalt, 8,
                                reinterpret_cast<const uint8_t*>(hkdfInfo), 18, perBlkKey, 32));

    std::vector<uint8_t> cipherBlk(512, 0);
    uint8_t tag[16]{};
    {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        ASSERT_EQ(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, perBlkKey, 256), 0);
        ASSERT_EQ(mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, 512, iv, 12,
                                            nullptr, 0, plainBlk.data(), cipherBlk.data(), 16, tag), 0);
        mbedtls_gcm_free(&gcm);
    }

    std::memcpy(img1.data() + zfs::kDataStart + 4 * 512, cipherBlk.data(), 512);

    // Test BOTH OpenZFS blkptr_t crypto layouts (standard zc_word[0..1]+BP_GET_IV2 AND dva[2]+blk_pad[0])
    for (bool useDva2 : {false, true}) {
        uint8_t rawBp[128]{};
        const uint64_t dva0_w0 = (1ull << 32) | 1ull; // vdev=1, asize=512
        const uint64_t dva0_w1 = 4ull;                // offset=4 sectors
        wrLe64(rawBp + 0, dva0_w0);
        wrLe64(rawBp + 8, dva0_w1);
        const uint64_t prop = (0ull)                  // lsize = 512
                            | (0ull << 16)            // psize = 512
                            | (static_cast<uint64_t>(zfs::kCompOff) << 32)
                            | (1ull << 61);           // BP_IS_ENCRYPTED
        wrLe64(rawBp + 48, prop);
        zfs::encodeEncryptedBlkptrCryptoParams(rawBp, blkSalt, iv, tag, useDva2);

        zfs::Blkptr bp;
        zfs::decodeBlkptr(rawBp, bp);
        EXPECT_TRUE(bp.encrypted);
        EXPECT_EQ(bp.dvaVdev[0], 1u);
        EXPECT_EQ(std::memcmp(bp.cryptSalt, blkSalt, 8), 0);
        EXPECT_EQ(std::memcmp(bp.cryptIv, iv, 12), 0);
        EXPECT_EQ(std::memcmp(bp.cryptMac, tag, 16), 0);

        DiskReader r0, r1;
        r0.attachMemoryVolume(img0);
        r1.attachMemoryVolume(img1);

        zfs::ZfsCryptoKey ck(std::vector<uint8_t>(masterKey, masterKey + 32), false, true);
        zfs::ZfsObjects objs({{0, &r0, 0}, {1, &r1, 0}}, &ck);
        std::vector<uint8_t> out;
        bool sumOk = false;
        ASSERT_TRUE(objs.readBlock(bp, out, &sumOk));
        EXPECT_TRUE(sumOk);
        EXPECT_EQ(out, plainBlk);

        // Wrong master key MUST fail closed
        zfs::ZfsCryptoKey badKey(std::vector<uint8_t>(32, 0xFF), false, true);
        zfs::ZfsObjects badObjs({{0, &r0, 0}, {1, &r1, 0}}, &badKey);
        std::vector<uint8_t> badOut;
        EXPECT_FALSE(badObjs.readBlock(bp, badOut, &sumOk));

        // Tampered MAC byte MUST fail closed
        rawBp[115] ^= 0x80u;
        zfs::decodeBlkptr(rawBp, bp);
        EXPECT_FALSE(objs.readBlock(bp, badOut, &sumOk));
    }

    // 2. AES-128-CCM per-block HKDF-SHA512 decrypt check
    const std::vector<uint8_t> ccmMaster(16, 0x42);
    uint8_t ccmPerBlk[16]{};
    ASSERT_TRUE(zfs::hkdfSha512(ccmMaster.data(), 16, blkSalt, 8,
                                reinterpret_cast<const uint8_t*>(hkdfInfo), 18, ccmPerBlk, 16));
    std::vector<uint8_t> ccmCt(512, 0);
    uint8_t ccmTag[16]{};
    {
        mbedtls_ccm_context ccm;
        mbedtls_ccm_init(&ccm);
        ASSERT_EQ(mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, ccmPerBlk, 128), 0);
        ASSERT_EQ(mbedtls_ccm_encrypt_and_tag(&ccm, 512, iv, 12, nullptr, 0,
                                              plainBlk.data(), ccmCt.data(), ccmTag, 16), 0);
        mbedtls_ccm_free(&ccm);
    }
    uint8_t ccmBpRaw[128]{};
    wrLe64(ccmBpRaw + 48, (1ull << 61));
    zfs::encodeEncryptedBlkptrCryptoParams(ccmBpRaw, blkSalt, iv, ccmTag, false);
    zfs::Blkptr ccmBp;
    zfs::decodeBlkptr(ccmBpRaw, ccmBp);
    std::vector<uint8_t> ccmPlain;
    zfs::ZfsCryptoKey ccmKeyObj(ccmMaster, true, true);
    EXPECT_TRUE(zfs::zfsDecryptBlock(ccmBp, ccmKeyObj, ccmCt.data(), ccmCt.size(), ccmPlain));
    EXPECT_EQ(ccmPlain, plainBlk);

    // 3. Encrypted DMU_OT_DNODE block with AAD over unencrypted headers/blkptrs
    std::vector<uint8_t> dnodePlain(4096, 0);
    uint8_t fakeBp[1][128]{};
    wrLe64(fakeBp[0] + 0, 8ull);
    uint8_t bonusBuf[320]{};
    const uint16_t bonusLen = zfsfix::buildSaBonus(bonusBuf, 12345, 0100644, 1, 2, 1700000000, 1700000000);
    zfsfix::buildDnode(dnodePlain.data() + 512, 19 /*PLAIN_FILE*/, 1, 1, 17 /*ZNODE*/,
                       8, 17, 0, fakeBp, 1, bonusBuf, bonusLen);

    zfs::Blkptr dnBp;
    dnBp.encrypted = true;
    dnBp.type = 10; // DMU_OT_DNODE
    std::memcpy(dnBp.cryptSalt, blkSalt, 8);
    std::memcpy(dnBp.cryptIv, iv, 12);

    zfs::ZfsCryptoKey gcmKeyObj(std::vector<uint8_t>(masterKey, masterKey + 32), false, true);
    std::vector<uint8_t> dnodeEnc;
    uint8_t dnMac[16]{};
    ASSERT_TRUE(zfs::zfsEncryptDnodeBlock(dnBp, gcmKeyObj, dnodePlain.data(), dnodePlain.size(),
                                          dnodeEnc, dnMac));
    std::memcpy(dnBp.cryptMac, dnMac, 16);

    // Unencrypted header & blkptr stay verbatim in ciphertext; bonus bytes are encrypted!
    EXPECT_EQ(std::memcmp(dnodeEnc.data() + 512, dnodePlain.data() + 512, 192), 0);
    EXPECT_NE(std::memcmp(dnodeEnc.data() + 512 + 192, dnodePlain.data() + 512 + 192, bonusLen), 0);

    // Authentic decrypt succeeds
    std::vector<uint8_t> dnodeDec;
    ASSERT_TRUE(zfs::zfsDecryptDnodeBlock(dnBp, gcmKeyObj, dnodeEnc.data(), dnodeEnc.size(), dnodeDec));
    EXPECT_EQ(dnodeDec, dnodePlain);

    // Tampering 1 bit in unencrypted dnode AAD (dn_blkptr[0]) MUST FAIL authentication!
    auto badAad = dnodeEnc;
    badAad[512 + 64] ^= 0x01u;
    EXPECT_FALSE(zfs::zfsDecryptDnodeBlock(dnBp, gcmKeyObj, badAad.data(), badAad.size(), dnodeDec));

    // Tampering 1 bit in encrypted bonus MUST FAIL authentication!
    auto badBonus = dnodeEnc;
    badBonus[512 + 200] ^= 0x01u;
    EXPECT_FALSE(zfs::zfsDecryptDnodeBlock(dnBp, gcmKeyObj, badBonus.data(), badBonus.size(), dnodeDec));
}

TEST(PhaseKEnterprise, ZfsMosDslCryptoKeyUnwrapAndEndToEndEncryptedRecovery) {
    using namespace zfsfix;
    const std::string passphrase = "openzfs-enterprise-vault-key";
    const uint8_t dslSalt[8] = {0x5A, 0x46, 0x53, 0x53, 0x41, 0x4C, 0x54, 0x01};
    const uint32_t dslIters = 1000u;
    const uint8_t dslIv[12] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C};

    const uint8_t masterKey[32] = {
        0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3A,0x3B,0x3C,0x3D,0x3E,0x3F,0x40,
        0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4A,0x4B,0x4C,0x4D,0x4E,0x4F,0x50
    };
    std::vector<uint8_t> hmacKey(64);
    for (size_t i = 0; i < 64; ++i) hmacKey[i] = static_cast<uint8_t>(0x80 + i);

    // 1. Wrap (masterKey || hmacKey) using PBKDF2-HMAC-SHA256(passphrase, dslSalt, 1000) + AES-256-GCM
    std::vector<uint8_t> wrapKey;
    ASSERT_TRUE(zfs::deriveZfsPassphraseKey(passphrase, dslSalt, dslIters, 32u, wrapKey));
    std::vector<uint8_t> keyMaterialPlain(masterKey, masterKey + 32);
    keyMaterialPlain.insert(keyMaterialPlain.end(), hmacKey.begin(), hmacKey.end());
    std::vector<uint8_t> keyMaterialWrapped(keyMaterialPlain.size(), 0);
    uint8_t dslMac[16]{};
    {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        ASSERT_EQ(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, wrapKey.data(), 256), 0);
        ASSERT_EQ(mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, keyMaterialPlain.size(),
                                            dslIv, 12, nullptr, 0,
                                            keyMaterialPlain.data(), keyMaterialWrapped.data(),
                                            16, dslMac), 0);
        mbedtls_gcm_free(&gcm);
    }

    // Build complete OpenZFS pool image with MOS dsl_crypto_key + encrypted ZPL dnodes + encrypted 2-block file
    Image img(16 * 1024 * 1024);
    Alloc alloc;
    zfs::ZfsCryptoKey datasetKey(std::vector<uint8_t>(masterKey, masterKey + 32), false, true);

    auto encryptBlockAndBuildBp = [&](const std::vector<uint8_t>& rawOnDiskPlain,
                                      uint64_t lsize, uint8_t compress, uint8_t type,
                                      uint8_t saltSeed, uint8_t bpOut[128]) -> uint64_t {
        uint8_t salt[8]{}, iv[12]{};
        for (int i = 0; i < 8; ++i) salt[i] = static_cast<uint8_t>(saltSeed + i * 3);
        for (int i = 0; i < 12; ++i) iv[i] = static_cast<uint8_t>(0xA0 + saltSeed + i);
        uint8_t blkKey[32]{};
        const char info[] = "ZFS encryption key";
        EXPECT_TRUE(zfs::hkdfSha512(masterKey, 32, salt, 8,
                                    reinterpret_cast<const uint8_t*>(info), 18, blkKey, 32));
        std::vector<uint8_t> ct(rawOnDiskPlain.size(), 0);
        uint8_t mac[16]{};
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        EXPECT_EQ(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, blkKey, 256), 0);
        EXPECT_EQ(mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, rawOnDiskPlain.size(),
                                            iv, 12, nullptr, 0,
                                            rawOnDiskPlain.data(), ct.data(), 16, mac), 0);
        mbedtls_gcm_free(&gcm);

        const uint64_t phys = alloc.alloc(ct.size());
        img.put(phys, ct);
        const uint64_t offSec = (phys - zfs::kDataStart) >> 9;
        encodeBlkptr(bpOut, 0, offSec, ct.size(), lsize, ct.size(), compress, 0, type, 0);
        zfs::encodeEncryptedBlkptrCryptoParams(bpOut, salt, iv, mac, false);
        return phys;
    };

    // File plaintext: 6,000 bytes spanning two 4 KiB blocks (block 0 uncompressed, block 1 LZ4-compressed!)
    std::vector<uint8_t> secretFilePlain(6000);
    const std::string hdrBanner = "OPENZFS_NATIVE_ENCRYPTED_E2E_PLAINTEXT_VERIFIED::";
    std::memcpy(secretFilePlain.data(), hdrBanner.data(), hdrBanner.size());
    for (size_t i = hdrBanner.size(); i < secretFilePlain.size(); ++i) {
        secretFilePlain[i] = static_cast<uint8_t>('0' + ((i / 32) % 10));
    }

    // Block 0 (4096B uncompressed -> encrypted)
    std::vector<uint8_t> blk0Plain(4096, 0);
    std::memcpy(blk0Plain.data(), secretFilePlain.data(), 4096);
    uint8_t fileBps[2][128]{};
    encryptBlockAndBuildBp(blk0Plain, 4096, zfs::kCompOff, 19, 11, fileBps[0]);

    // Block 1 (remaining 1904B padded to 4096 -> LZ4 framed -> encrypted!)
    std::vector<uint8_t> blk1Plain(4096, 0);
    std::memcpy(blk1Plain.data(), secretFilePlain.data() + 4096, secretFilePlain.size() - 4096);
    const int lz4Bound = LZ4_compressBound(4096);
    std::vector<uint8_t> lz4Tmp(static_cast<size_t>(lz4Bound));
    const int lz4Len = LZ4_compress_default(reinterpret_cast<const char*>(blk1Plain.data()),
                                            reinterpret_cast<char*>(lz4Tmp.data()), 4096, lz4Bound);
    ASSERT_GT(lz4Len, 0);
    const size_t blk1Psize = (static_cast<size_t>(lz4Len) + 4u + 511u) & ~static_cast<size_t>(511u);
    std::vector<uint8_t> blk1Lz4(blk1Psize, 0);
    blk1Lz4[0] = static_cast<uint8_t>((lz4Len >> 24) & 0xFF);
    blk1Lz4[1] = static_cast<uint8_t>((lz4Len >> 16) & 0xFF);
    blk1Lz4[2] = static_cast<uint8_t>((lz4Len >> 8) & 0xFF);
    blk1Lz4[3] = static_cast<uint8_t>(lz4Len & 0xFF);
    std::memcpy(blk1Lz4.data() + 4, lz4Tmp.data(), static_cast<size_t>(lz4Len));
    encryptBlockAndBuildBp(blk1Lz4, 4096, zfs::kCompLz4, 19, 29, fileBps[1]);

    // Encrypted master ZAP + encrypted root directory ZAP
    uint8_t masterBp[1][128]{}, rootDirBp[1][128]{};
    encryptBlockAndBuildBp(buildMicroZap(4096, {{"ROOT", 2}}), 4096, zfs::kCompOff, 21, 41, masterBp[0]);
    encryptBlockAndBuildBp(buildMicroZap(4096, {{"classified.txt", 3}}), 4096, zfs::kCompOff, 20, 53, rootDirBp[0]);

    // Build Level-1 indirect block holding the 2 encrypted data block pointers (nlevels=2, nblkptr=1)
    std::vector<uint8_t> indBlk(4096, 0);
    std::memcpy(indBlk.data() + 0, fileBps[0], 128);
    std::memcpy(indBlk.data() + 128, fileBps[1], 128);
    const uint64_t indPhys = alloc.alloc(4096);
    img.put(indPhys, indBlk);
    uint8_t fileRootBp[1][128]{};
    encodeBlkptr(fileRootBp[0], 0, (indPhys - zfs::kDataStart) >> 9, 4096, 4096, 4096,
                 zfs::kCompOff, 0, 19 /*PLAIN_FILE*/, 1 /*level=1 indirect*/);

    // ZPL dnode array (4096B = 8 slots) encrypted via real OpenZFS DMU_OT_DNODE AAD helper!
    std::vector<uint8_t> zplArrayPlain(4096, 0);
    buildDnode(zplArrayPlain.data() + 512, 21, 1, 1, 0, 8, 17, 0, masterBp, 1, nullptr, 0);
    uint8_t dirBonus[320]{}, fileBonus[320]{};
    const uint16_t dirBonusLen = buildSaBonus(dirBonus, 0, 040755, 2, 2, 1700000000, 1700000000);
    const uint16_t fileBonusLen = buildSaBonus(fileBonus, secretFilePlain.size(), 0100644, 1, 2,
                                               1700000500, 1700000400);
    buildDnode(zplArrayPlain.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, rootDirBp, 1, dirBonus, dirBonusLen);
    buildDnode(zplArrayPlain.data() + 3 * 512, 19, 2 /*nlevels=2*/, 1 /*nblkptr=1*/, 17,
               8 /*4 KiB data blocks*/, 12 /*4 KiB indirect block*/, 1 /*maxblkid*/,
               fileRootBp, 1, fileBonus, fileBonusLen);

    uint8_t zplArrSalt[8] = {0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78};
    uint8_t zplArrIv[12] = {0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9A,0x9B,0x9C};
    zfs::Blkptr zplArrCryptBp;
    zplArrCryptBp.encrypted = true;
    zplArrCryptBp.type = 10;
    std::memcpy(zplArrCryptBp.cryptSalt, zplArrSalt, 8);
    std::memcpy(zplArrCryptBp.cryptIv, zplArrIv, 12);
    std::vector<uint8_t> zplArrayEnc;
    uint8_t zplArrMac[16]{};
    ASSERT_TRUE(zfs::zfsEncryptDnodeBlock(zplArrCryptBp, datasetKey,
                                          zplArrayPlain.data(), zplArrayPlain.size(),
                                          zplArrayEnc, zplArrMac));
    const uint64_t zplArrPhys = alloc.alloc(zplArrayEnc.size());
    img.put(zplArrPhys, zplArrayEnc);

    // ZPL objset block
    std::vector<uint8_t> zplObjset(2048, 0);
    uint8_t zplArrBp[1][128]{};
    encodeBlkptr(zplArrBp[0], 0, (zplArrPhys - zfs::kDataStart) >> 9, 4096, 4096, 4096,
                 zfs::kCompOff, 0, 10 /*DMU_OT_DNODE*/, 0);
    zfs::encodeEncryptedBlkptrCryptoParams(zplArrBp[0], zplArrSalt, zplArrIv, zplArrMac, false);
    buildDnode(zplObjset.data(), 10, 1, 1, 0, 8, 17, 0, zplArrBp, 1, nullptr, 0);
    const uint64_t zplObjsetPhys = alloc.alloc(zplObjset.size());
    img.put(zplObjsetPhys, zplObjset);

    // MOS object 4: dsl_crypto_key fat-ZAP with all OpenZFS DSL_CRYPTO_KEY_* entries!
    std::vector<uint8_t> suiteU64(8, 0), itersU64(8, 0);
    wrLe64(suiteU64.data(), zfs::kCryptAes256Gcm);
    wrLe64(itersU64.data(), dslIters);
    auto dslCryptoBlocks = buildFatZapRawBlocks({
        {"DSL_CRYPTO_KEY_CRYPT",      8, suiteU64},
        {"DSL_CRYPTO_KEY_ITERS",      8, itersU64},
        {"DSL_CRYPTO_KEY_SALT",       1, std::vector<uint8_t>(dslSalt, dslSalt + 8)},
        {"DSL_CRYPTO_KEY_IV",         1, std::vector<uint8_t>(dslIv, dslIv + 12)},
        {"DSL_CRYPTO_KEY_MAC",        1, std::vector<uint8_t>(dslMac, dslMac + 16)},
        {"DSL_CRYPTO_KEY_MASTER_KEY", 1, std::vector<uint8_t>(keyMaterialWrapped.begin(),
                                                              keyMaterialWrapped.begin() + 32)},
        {"DSL_CRYPTO_KEY_HMAC_KEY",   1, std::vector<uint8_t>(keyMaterialWrapped.begin() + 32,
                                                              keyMaterialWrapped.end())},
    });
    uint8_t cryptoZapBps[2][128]{};
    for (size_t i = 0; i < 2; ++i) {
        const uint64_t p = alloc.alloc(4096);
        img.put(p, dslCryptoBlocks[i]);
        encodeBlkptr(cryptoZapBps[i], 0, (p - zfs::kDataStart) >> 9, 4096, 4096, 4096, 0, 0, 21, 0);
    }

    // MOS dsl_dir ZAP carrying "com.datto:crypto_key_obj" -> 4
    const uint64_t dslDirZapPhys = alloc.alloc(4096);
    img.put(dslDirZapPhys, buildMicroZap(4096, {{"com.datto:crypto_key_obj", 4}}));
    uint8_t dslDirZapBp[1][128]{};
    encodeBlkptr(dslDirZapBp[0], 0, (dslDirZapPhys - zfs::kDataStart) >> 9, 4096, 4096, 4096, 0, 0, 12, 0);

    // MOS object directory ZAP ("root_dataset" -> 2)
    const uint64_t mosDirZapPhys = alloc.alloc(4096);
    img.put(mosDirZapPhys, buildMicroZap(4096, {{"root_dataset", 2}}));
    uint8_t mosDirBp[1][128]{};
    encodeBlkptr(mosDirBp[0], 0, (mosDirZapPhys - zfs::kDataStart) >> 9, 4096, 4096, 4096, 0, 0, 1, 0);

    // MOS object array (slots 0..4)
    std::vector<uint8_t> mosArray(5 * 512, 0);
    uint8_t zeroBps[1][128]{};
    buildDnode(mosArray.data() + 0 * 512, 1, 1, 1, 0, 8, 17, 0, mosDirBp, 1, nullptr, 0);
    uint8_t dslDirBonus[64]{};
    wrLe64(dslDirBonus + 8, 3ull); // dd_head_dataset_obj = 3
    buildDnode(mosArray.data() + 2 * 512, 12, 1, 1, 12, 8, 17, 0, dslDirZapBp, 1, dslDirBonus, 64);
    uint8_t dsBonus[272]{};
    uint8_t zplbpRaw[128]{};
    encodeBlkptr(zplbpRaw, 0, (zplObjsetPhys - zfs::kDataStart) >> 9, 2048, 2048, 2048, 0, 0, 11, 0);
    std::memcpy(dsBonus + 120, zplbpRaw, 128);
    buildDnode(mosArray.data() + 3 * 512, 16, 1, 1, 16, 8, 17, 0, zeroBps, 1, dsBonus, 272);
    buildDnode(mosArray.data() + 4 * 512, 21, 1, 2, 0, 8, 17, 1, cryptoZapBps, 2, nullptr, 0);

    const uint64_t mosArrPhys = alloc.alloc(4096);
    img.put(mosArrPhys, mosArray);

    std::vector<uint8_t> mosObjset(2048, 0);
    uint8_t mosArrBp[1][128]{};
    encodeBlkptr(mosArrBp[0], 0, (mosArrPhys - zfs::kDataStart) >> 9, 4096, 4096, 4096, 0, 0, 10, 0);
    buildDnode(mosObjset.data(), 10, 1, 1, 0, 8, 17, 0, mosArrBp, 1, nullptr, 0);
    const uint64_t mosObjsetPhys = alloc.alloc(2048);
    img.put(mosObjsetPhys, mosObjset);

    std::vector<uint8_t> ub(1024, 0);
    wrLe64(ub.data() + 0, zfs::kUberblockMagic);
    wrLe64(ub.data() + 8, 5000ull);
    wrLe64(ub.data() + 16, 7ull);
    wrLe64(ub.data() + 32, 1700001000ull);
    uint8_t mosBp[128]{};
    encodeBlkptr(mosBp, 0, (mosObjsetPhys - zfs::kDataStart) >> 9, 2048, 2048, 2048, 0, 0, 11, 0);
    std::memcpy(ub.data() + 40, mosBp, 128);
    img.put(zfs::kUberblockRingOff, ub);

    DiskReader reader;
    reader.attachMemoryVolume(img.bytes);

    // 2. Auto-detect encryption via MOS dsl_crypto_key
    EXPECT_TRUE(zfs::isZfsDatasetEncrypted(reader, 0, img.bytes.size()));

    // 3. Wrong passphrase MUST FAIL CLOSED
    reader.setZfsSecret("wrong-zfs-passphrase");
    std::vector<FileRecord> wrongHits;
    EXPECT_FALSE(zfs::scanZfsAt(reader, [&](const FileRecord& fr) { wrongHits.push_back(fr); },
                                nullptr, 0, img.bytes.size()));
    EXPECT_TRUE(wrongHits.empty());

    // 3b. Tampered DSL_CRYPTO_KEY_MAC MUST FAIL CLOSED even with the right passphrase
    {
        zfs::DslCryptoKeyInfo tamperedInfo;
        tamperedInfo.valid = true;
        tamperedInfo.cryptSuite = zfs::kCryptAes256Gcm;
        tamperedInfo.iterations = dslIters;
        std::memcpy(tamperedInfo.salt, dslSalt, 8);
        tamperedInfo.hasSalt = true;
        std::memcpy(tamperedInfo.iv, dslIv, 12);
        std::memcpy(tamperedInfo.mac, dslMac, 16);
        tamperedInfo.mac[0] ^= 0x01u;
        tamperedInfo.wrappedMasterKey.assign(keyMaterialWrapped.begin(), keyMaterialWrapped.begin() + 32);
        tamperedInfo.wrappedHmacKey.assign(keyMaterialWrapped.begin() + 32, keyMaterialWrapped.end());
        zfs::ZfsCryptoKey outBad;
        EXPECT_FALSE(zfs::unwrapDslCryptoKey(tamperedInfo, passphrase, outBad));
        EXPECT_TRUE(outBad.key.empty());
    }

    // 4. Correct passphrase unwraps MOS dsl_crypto_key -> decrypts AAD dnodes + LZ4+GCM file blocks
    //    and recovers byte-exact decrypted plaintext through RecoveryEngine!
    reader.setZfsSecret(passphrase);
    std::vector<FileRecord> hits;
    ASSERT_TRUE(zfs::scanZfsAt(reader, [&](const FileRecord& fr) {
        if (fr.source == "zfs") hits.push_back(fr);
    }, nullptr, 0, img.bytes.size()));

    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].path, "/classified.txt");
    EXPECT_EQ(hits[0].sizeBytes, secretFilePlain.size());
    EXPECT_EQ(hits[0].confidence, 90);
    ASSERT_EQ(hits[0].residentData.size(), secretFilePlain.size());

    namespace fs = std::filesystem;
    const fs::path outDir = fs::temp_directory_path() / "byteback_test_zfs_enc_recover";
    std::error_code ec;
    fs::remove_all(outDir, ec);
    fs::create_directories(outDir);

    RecoveryEngine engine;
    auto recRes = engine.recoverFile(reader, hits[0], outDir.u8string());
    ASSERT_TRUE(recRes.success) << recRes.error;
    std::vector<uint8_t> recovered;
    {
        std::ifstream in(recRes.destPath, std::ios::binary);
        recovered.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(recovered, secretFilePlain);

    // 5. Verify ZfsDecryptedVolume streaming reads across the 4 KiB block boundary
    zfs::Blkptr bp0, bp1;
    zfs::decodeBlkptr(fileBps[0], bp0);
    zfs::decodeBlkptr(fileBps[1], bp1);
    zfs::ZfsDecryptedVolume streamVol(
        {{0, &reader, 0}},
        zfs::ZfsCryptoKey(std::vector<uint8_t>(masterKey, masterKey + 32), false, true),
        {{0, bp0}, {4096, bp1}},
        secretFilePlain.size());
    const auto crossSlice = streamVol.read(4000, 200);
    ASSERT_EQ(crossSlice.size(), 200u);
    EXPECT_EQ(std::memcmp(crossSlice.data(), secretFilePlain.data() + 4000, 200), 0);

    fs::remove_all(outDir, ec);
}

TEST(PhaseKEnterprise, StorageSpacesParityJournalParsingAndSeqPrecedence) {
    // Build 2 committed SJRN records (seq=10 and seq=25) + 1 corrupted CRC record
    std::vector<uint8_t> slab(4096, 0);
    auto writeRec = [&](size_t off, uint64_t seq, uint64_t voff, const std::string& data, bool badCrc) {
        std::memcpy(slab.data() + off, "SJRN", 4);
        wrLe32(slab.data() + off + 4, 1);
        wrLe64(slab.data() + off + 8, seq);
        wrLe64(slab.data() + off + 16, voff);
        wrLe32(slab.data() + off + 24, static_cast<uint32_t>(data.size()));
        std::memcpy(slab.data() + off + 32, data.data(), data.size());
        uint32_t crc = testCrc32(slab.data() + off, 28,
                                 reinterpret_cast<const uint8_t*>(data.data()), data.size());
        if (badCrc) crc ^= 0x12345678u;
        wrLe32(slab.data() + off + 28, crc);
    };
    writeRec(0, 25, 4096, "NEWEST_DIRTY_STRIPE", false);
    writeRec(512, 10, 4096, "OLDER_DIRTY_STRIPE!", false);
    writeRec(1024, 99, 4096, "CORRUPTED_CRC_BAD!!", true);

    std::vector<sspaces::JournalOverlayEntry> entries;
    ASSERT_TRUE(sspaces::parseParityJournalRecords(slab.data(), slab.size(), entries));
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].seq, 10u);
    EXPECT_EQ(entries[1].seq, 25u);
    EXPECT_EQ(std::string(entries[1].data.begin(), entries[1].data.end()), "NEWEST_DIRTY_STRIPE");
}

TEST(PhaseKEnterprise, BsdUfs2LiveTreeDeletedInodeAndHexTemplate) {
    // Synthetic UFS2 image (256 KiB):
    // Superblock at +65536 (bsize=4096, fsize=512, frag=8, ncg=1, ipg=16, fpg=512, iblkno=160)
    // Inode table starts at frag 160 * 512 = 81920 (256 bytes/inode).
    // Root dir data block at frag 200 (102400), live file at frag 208 (106496), deleted file at frag 216 (110592).
    std::vector<uint8_t> img(256 * 1024, 0);
    const size_t sbOff = 65536;
    wrLe32(img.data() + sbOff + 8, 128);     // fs_sblkno
    wrLe32(img.data() + sbOff + 12, 144);    // fs_cblkno
    wrLe32(img.data() + sbOff + 16, 160);    // fs_iblkno
    wrLe32(img.data() + sbOff + 44, 1);      // fs_ncg
    wrLe32(img.data() + sbOff + 48, 4096);   // fs_bsize
    wrLe32(img.data() + sbOff + 52, 512);    // fs_fsize
    wrLe32(img.data() + sbOff + 56, 8);      // fs_frag
    wrLe32(img.data() + sbOff + 184, 16);    // fs_ipg
    wrLe32(img.data() + sbOff + 188, 512);   // fs_fpg
    std::memcpy(img.data() + sbOff + 680, "FreeBSD_Data", 12);
    wrLe64(img.data() + sbOff + 1088, 512);  // fs_size (512 frags = 256 KiB)
    wrLe32(img.data() + sbOff + 1372, ufs::kUfs2Magic);

    // Hex template auto-detection on UFS2 superblock
    const auto tmpl = detectHexTemplate(img.data() + sbOff, 1536);
    EXPECT_EQ(tmpl.templateName, "ufs_superblock");

    const size_t itbl = 160 * 512; // 81920
    auto writeUfs2Inode = [&](uint32_t ino, uint16_t mode, int16_t nlink, uint64_t sz, int64_t db0) {
        uint8_t* p = img.data() + itbl + ino * 256;
        wrLe16(p + 0, mode);
        wrLe16(p + 2, static_cast<uint16_t>(nlink));
        wrLe64(p + 16, sz);
        wrLe64(p + 40, 1700000000ull);
        wrLe64(p + 112, static_cast<uint64_t>(db0));
    };

    // Inode 2: root directory
    writeUfs2Inode(2, 0x41ED, 2, 512, 200);
    // Inode 3: live file "freebsd.txt"
    const std::string liveText = "UFS2 live file payload";
    writeUfs2Inode(3, 0x81A4, 1, liveText.size(), 208);
    std::memcpy(img.data() + 208 * 512, liveText.data(), liveText.size());
    // Inode 4: unreferenced deleted file
    const std::string delText = "UFS2 deleted file payload";
    writeUfs2Inode(4, 0x81A4, 0, delText.size(), 216);
    std::memcpy(img.data() + 216 * 512, delText.data(), delText.size());

    // Directory block at frag 200: entry for inode 3 ("freebsd.txt")
    uint8_t* dir = img.data() + 200 * 512;
    wrLe32(dir + 0, 3);
    wrLe16(dir + 4, 512);
    dir[6] = 8; // DT_REG
    dir[7] = 11;
    std::memcpy(dir + 8, "freebsd.txt", 11);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Ufs);

    std::vector<FileRecord> recs;
    ASSERT_TRUE(ufs::scanUfsAt(reader, [&](const FileRecord& fr) { recs.push_back(fr); },
                               nullptr, 0, reader.getDiskSize()));

    bool foundLive = false, foundDel = false;
    for (const auto& fr : recs) {
        if (fr.path == "/freebsd.txt" && fr.status == 1 && fr.sizeBytes == static_cast<int64_t>(liveText.size())) {
            foundLive = true;
            ASSERT_FALSE(fr.runs.empty());
            EXPECT_EQ(fr.runs[0].startSector, 208u);
        }
        if (fr.mftRef == 4 && fr.status == 0 && fr.sizeBytes == static_cast<int64_t>(delText.size())) {
            foundDel = true;
            ASSERT_FALSE(fr.runs.empty());
            EXPECT_EQ(fr.runs[0].startSector, 216u);
        }
    }
    EXPECT_TRUE(foundLive);
    EXPECT_TRUE(foundDel);
}

TEST(PhaseKEnterprise, UndoBackedHexSectorPatcherAndGuardrails) {
    namespace fs = std::filesystem;
    const fs::path tmpDir = fs::temp_directory_path() / "byteback_test_hex_patch";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir);

    const fs::path rawImg = tmpDir / "disk.raw";
    const fs::path undoFile = tmpDir / "patch.hxundo";
    const fs::path fakeE01 = tmpDir / "readonly.e01";

    std::vector<uint8_t> orig(4096);
    for (size_t i = 0; i < orig.size(); ++i) orig[i] = static_cast<uint8_t>(i & 0xFF);
    {
        std::ofstream f(rawImg, std::ios::binary);
        f.write(reinterpret_cast<const char*>(orig.data()), static_cast<std::streamsize>(orig.size()));
    }
    {
        std::ofstream f(fakeE01, std::ios::binary);
        f.write(reinterpret_cast<const char*>(orig.data()), static_cast<std::streamsize>(orig.size()));
    }

    const std::string imgUtf8 = rawImg.u8string();
    const std::string undoUtf8 = undoFile.u8string();
    const std::string e01Utf8 = fakeE01.u8string();

    // 1. Refuse container image (.e01)
    const uint8_t patchBytes[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x55, 0xAA};
    EXPECT_NE(bb_apply_sector_patch(e01Utf8.c_str(), 510, patchBytes, 6, undoUtf8.c_str()), 0);

    // 2. Refuse out-of-bounds offset
    EXPECT_NE(bb_apply_sector_patch(imgUtf8.c_str(), 4094, patchBytes, 6, undoUtf8.c_str()), 0);

    // 3. Apply valid cross-sector patch at offset 510 (spans sector 0 and sector 1)
    ASSERT_EQ(bb_apply_sector_patch(imgUtf8.c_str(), 510, patchBytes, 6, undoUtf8.c_str()), 0)
        << bb_last_error();
    ASSERT_TRUE(fs::exists(undoFile));

    auto readImg = [&]() {
        std::vector<uint8_t> buf(4096);
        std::ifstream f(rawImg, std::ios::binary);
        f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        return buf;
    };
    const auto afterPatch = readImg();
    EXPECT_EQ(std::memcmp(afterPatch.data() + 510, patchBytes, 6), 0);
    EXPECT_EQ(afterPatch[509], orig[509]);
    EXPECT_EQ(afterPatch[516], orig[516]);

    // 4. Tampered undo backup CRC MUST be rejected
    const fs::path badUndo = tmpDir / "bad.hxundo";
    fs::copy_file(undoFile, badUndo, fs::copy_options::overwrite_existing);
    {
        std::fstream bf(badUndo, std::ios::binary | std::ios::in | std::ios::out);
        bf.seekp(40, std::ios::beg);
        char flipped = static_cast<char>(orig[510] ^ 0xFF);
        bf.write(&flipped, 1);
    }
    EXPECT_NE(bb_restore_sector_patch_undo(imgUtf8.c_str(), badUndo.u8string().c_str()), 0);

    // 5. Valid undo restores exact original bytes
    ASSERT_EQ(bb_restore_sector_patch_undo(imgUtf8.c_str(), undoUtf8.c_str()), 0)
        << bb_last_error();
    EXPECT_EQ(readImg(), orig);

    fs::remove_all(tmpDir, ec);
}
