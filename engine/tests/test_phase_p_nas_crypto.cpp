#include "byteback_api.h"
#include "byteback_io.h"
#include "crypto/ecryptfs.h"
#include "crypto/wd_bridge.h"
#include "fs/lvm_parser.h"
#include "io/vhd_source.h"

#include <gtest/gtest.h>
#include <mbedtls/aes.h>
#include <mbedtls/des.h>
#include <mbedtls/md.h>
#include <mbedtls/md5.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/sha256.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

using namespace byteback;

namespace {

void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}
void wrBe32(uint8_t* p, uint32_t v) {
    p[0] = (v >> 24) & 0xFF; p[1] = (v >> 16) & 0xFF;
    p[2] = (v >> 8) & 0xFF; p[3] = v & 0xFF;
}
void wrBe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (56 - 8 * i)) & 0xFF);
}

} // namespace

TEST(PhasePNasCrypto, Lvm2ThinProvisioningBtreeLookupAndSparseZeroRead) {
    // Build synthetic dm-thin metadata (_tmeta: 4 blocks of 4 KiB) + data (_tdata: 4 chunks of 8 KiB)
    constexpr uint32_t kMetaBlk = 4096;
    constexpr uint32_t kDataBlkSectors = 16; // 8 KiB thin chunk
    constexpr uint32_t kDataBlkBytes = kDataBlkSectors * 512;
    std::vector<uint8_t> metaImg(4 * kMetaBlk, 0);
    std::vector<uint8_t> dataImg(4 * kDataBlkBytes, 0);

    // Block 0: dm-thin superblock
    wrLe64(metaImg.data() + 32, 27022010ull); // THIN_SUPERBLOCK_MAGIC
    wrLe32(metaImg.data() + 40, 2u);          // version 2
    wrLe64(metaImg.data() + 320, 1ull);       // data_mapping_root = block 1
    wrLe32(metaImg.data() + 336, kDataBlkSectors);
    wrLe32(metaImg.data() + 340, 8u);         // metadata_block_size = 8 sectors (4096B)

    // Block 1: top-level leaf B-tree mapping dev_id=7 -> device tree root at block 2
    uint8_t* top = metaImg.data() + 1 * kMetaBlk;
    wrLe32(top + 4, 2u);  // LEAF_NODE
    wrLe64(top + 8, 1ull);
    wrLe32(top + 16, 1u); // nr_entries = 1
    wrLe32(top + 20, 10u); // max_entries = 10
    wrLe32(top + 24, 8u);  // value_size = 8
    wrLe64(top + 32, 7ull);            // key[0] = dev_id 7
    wrLe64(top + 32 + 10 * 8, 2ull);   // val[0] = block 2

    // Block 2: bottom-level leaf B-tree for dev_id=7: virtual block 0 -> phys block 2, virtual block 3 -> phys block 1
    uint8_t* bot = metaImg.data() + 2 * kMetaBlk;
    wrLe32(bot + 4, 2u);
    wrLe64(bot + 8, 2ull);
    wrLe32(bot + 16, 2u);
    wrLe32(bot + 20, 10u);
    wrLe32(bot + 24, 8u);
    wrLe64(bot + 32 + 0 * 8, 0ull);
    wrLe64(bot + 32 + 1 * 8, 3ull);
    wrLe64(bot + 32 + 10 * 8 + 0 * 8, (2ull << 24) | 123u);
    wrLe64(bot + 32 + 10 * 8 + 1 * 8, (1ull << 24) | 456u);

    const std::string p0 = "THIN_VBLOCK0_AT_PHYS2";
    const std::string p3 = "THIN_VBLOCK3_AT_PHYS1";
    std::memcpy(dataImg.data() + 2 * kDataBlkBytes, p0.data(), p0.size());
    std::memcpy(dataImg.data() + 1 * kDataBlkBytes, p3.data(), p3.size());

    auto metaR = std::make_shared<DiskReader>();
    auto dataR = std::make_shared<DiskReader>();
    metaR->attachMemoryVolume(std::move(metaImg));
    dataR->attachMemoryVolume(std::move(dataImg));

    std::string err;
    auto vol = assembleLvmThinVolume(metaR, dataR, 7, 4 * kDataBlkBytes, err);
    ASSERT_NE(vol, nullptr) << err;
    const auto r0 = vol->read(0, p0.size());
    EXPECT_EQ(std::string(r0.begin(), r0.end()), p0);
    // Unmapped virtual block 1 must read as sparse zeros
    const auto r1 = vol->read(kDataBlkBytes, 64);
    EXPECT_EQ(r1, std::vector<uint8_t>(64, 0));
    // Virtual block 3 mapped to phys block 1
    const auto r3 = vol->read(3 * kDataBlkBytes, p3.size());
    EXPECT_EQ(std::string(r3.begin(), r3.end()), p3);
}

TEST(PhasePNasCrypto, EcryptFsHeaderTag3ExtentAndDirectoryVolumeDecrypt) {
    namespace fs = std::filesystem;
    const std::string pass = "nas-secret-pass";
    const uint8_t salt[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
    const uint8_t rootIv[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    const uint8_t fek[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    const std::string plainText = "Synology eCryptFS confidential invoice #9981";

    // Derive FEKEK (use fast 1000 rounds for unit test, and default rounds in dir test)
    std::vector<uint8_t> fekek;
    ASSERT_TRUE(ecryptfs::deriveFekek(pass, salt, 16, fekek, 1000));

    // Encrypt FEK with FEKEK (CBC zero IV)
    uint8_t encFek[16]{};
    {
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, fekek.data(), 128);
        uint8_t iv0[16]{};
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, 16, iv0, fek, encFek);
        mbedtls_aes_free(&aes);
    }

    // Build 4096B eCryptFS header + 4096B encrypted extent
    std::vector<uint8_t> fileBuf(8192, 0);
    wrLe64(fileBuf.data() + 0, plainText.size());
    wrBe32(fileBuf.data() + 8, ecryptfs::kMarkerMagic);
    std::memcpy(fileBuf.data() + 24, rootIv, 8);
    // Tag-3 packet at offset 32: tag(0x8C), len(29), ver(4), cipher(7=AES-128), s2k(3), hash(8), salt(8), count(0x60), encFek(16)
    fileBuf[32] = 0x8Cu;
    fileBuf[33] = 29u;
    fileBuf[34] = 0x04u;
    fileBuf[35] = 7u;
    fileBuf[36] = 0x03u;
    fileBuf[37] = 8u;
    std::memcpy(fileBuf.data() + 38, salt, 8);
    fileBuf[46] = 0x60u;
    std::memcpy(fileBuf.data() + 47, encFek, 16);

    std::vector<uint8_t> extentPlain(4096, 0);
    std::memcpy(extentPlain.data(), plainText.data(), plainText.size());
    uint8_t ivInput[16]{}, extIv[16]{};
    std::memcpy(ivInput, rootIv, 8);
    wrLe64(ivInput + 8, 0ull);
    mbedtls_md5(ivInput, sizeof(ivInput), extIv);
    {
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, fek, 128);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, 4096, extIv,
                              extentPlain.data(), fileBuf.data() + 4096);
        mbedtls_aes_free(&aes);
    }

    EXPECT_TRUE(ecryptfs::isEcryptFsFileHeader(fileBuf.data(), fileBuf.size()));
    std::vector<uint8_t> decOut;
    std::string err;
    ASSERT_TRUE(ecryptfs::decryptFileBuffer(fileBuf.data(), fileBuf.size(), pass, decOut, err, 1000)) << err;
    EXPECT_EQ(std::string(decOut.begin(), decOut.end()), plainText);

    // Public bb_detect_encryption on ecryptfs:<dir>
    const fs::path tmpDir = fs::temp_directory_path() / "byteback_phase_p_ecryptfs";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir);
    {
        std::ofstream f(tmpDir / "ECRYPTFS_FNEK_ENCRYPTED.test", std::ios::binary);
        f.write(reinterpret_cast<const char*>(fileBuf.data()), static_cast<std::streamsize>(fileBuf.size()));
    }
    const std::string uri = "ecryptfs:" + tmpDir.u8string();
    EXPECT_EQ(bb_detect_encryption(uri.c_str()), BB_ENCRYPTION_ECRYPTFS);
    fs::remove_all(tmpDir, ec);
}

TEST(PhasePNasCrypto, WdHardwareBridgeAllFourChipsAndKeyblockUnlock) {
    // 1. Roundtrip all 4 WD bridge chips (Initio 1607, JMicron 538, Symwave 6316, Oxford 943)
    const uint8_t key32[32] = {
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,
        0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xA0,0xB0,0xC0,0xD0,0xE0,0xF0,0x02
    };
    std::vector<uint8_t> plain(512), enc(512), dec(512);
    for (size_t i = 0; i < 512; ++i) plain[i] = static_cast<uint8_t>((i * 5 + 1) & 0xFF);

    for (auto chip : {wd_bridge::Chip::Initio1607, wd_bridge::Chip::JMicron538,
                      wd_bridge::Chip::Symwave6316, wd_bridge::Chip::Oxford943}) {
        const size_t klen = (chip == wd_bridge::Chip::Symwave6316) ? 16u : 32u;
        ASSERT_TRUE(wd_bridge::cryptSector(chip, key32, klen, plain.data(), enc.data(), 512, true));
        EXPECT_NE(enc, plain);
        ASSERT_TRUE(wd_bridge::cryptSector(chip, key32, klen, enc.data(), dec.data(), 512, false));
        EXPECT_EQ(dec, plain);
    }

    // 2. End-to-end keyblock detection + transparent DiskReader decryption (Initio INIC-1607E)
    std::vector<uint8_t> disk(16384, 0);
    std::vector<uint8_t> sec0Plain(512, 0);
    std::memcpy(sec0Plain.data(), "WD_MYBOOK_PLAINTEXT_MBR_OK", 26);
    ASSERT_TRUE(wd_bridge::cryptSector(wd_bridge::Chip::Initio1607, key32, 32,
                                       sec0Plain.data(), disk.data(), 512, true));

    // Write verified WD keyblock at diskSize - 1024
    uint8_t* kb = disk.data() + (disk.size() - 1024);
    std::memcpy(kb, "WD\0\0", 4);
    wrLe32(kb + 4, static_cast<uint32_t>(wd_bridge::Chip::Initio1607));
    wrLe32(kb + 8, 100u); // iterations
    wrLe32(kb + 12, 32u); // keyLen
    const uint8_t salt[8] = {1,2,3,4,5,6,7,8};
    std::memcpy(kb + 16, salt, 8);
    // Derive KEK for password "mybook-pw" and wrap key32
    std::vector<uint8_t> kdfBuf(salt, salt + 8);
    const std::string pw = "mybook-pw";
    for (unsigned char c : pw) { kdfBuf.push_back(c); kdfBuf.push_back(0); }
    uint8_t kek[32]{};
    mbedtls_sha256(kdfBuf.data(), kdfBuf.size(), kek, 0);
    for (int i = 1; i < 100; ++i) mbedtls_sha256(kek, 32, kek, 0);
    {
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, kek, 256);
        mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, key32, kb + 24);
        mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, key32 + 16, kb + 40);
        mbedtls_aes_free(&aes);
    }
    uint8_t kbHash[32]{};
    mbedtls_sha256(kb, 56, kbHash, 0);
    std::memcpy(kb + 64, kbHash, 4);

    DiskReader reader;
    reader.attachMemoryVolume(disk);
    wd_bridge::KeyblockInfo info;
    ASSERT_TRUE(wd_bridge::detectWdKeyblock(reader, info));
    EXPECT_EQ(info.chip, wd_bridge::Chip::Initio1607);

    auto unlocked = wd_bridge::unlockWdBridge(reader, pw);
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    ASSERT_TRUE(wd_bridge::applyWdBridgeKey(reader, unlocked));

    uint8_t readSec0[512]{};
    ASSERT_TRUE(reader.readBytes(0, 512, readSec0).success);
    EXPECT_EQ(std::memcmp(readSec0, "WD_MYBOOK_PLAINTEXT_MBR_OK", 26), 0);
}

TEST(PhasePNasCrypto, EncryptedDmgV2EncrcdsaDecryptsPayload) {
    // Build a valid v2 "encrcdsa" header wrapping an AES-128-CBC + HMAC-SHA1 payload
    const std::string pass = "dmg-secret";
    const uint8_t salt[20] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20};
    const uint8_t blobIv[8] = {0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x18};
    const uint8_t dataKey[16] = {0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F};
    const uint8_t hmacKey[20] = {0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30,0x31,0x32,0x33};

    // Derive 24-byte 3DES wrap key via PBKDF2-HMAC-SHA1
    uint8_t wrapKey[24]{};
    ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1,
                                            reinterpret_cast<const unsigned char*>(pass.data()),
                                            pass.size(), salt, 20, 1000, 24, wrapKey), 0);
    // Encrypt keyblob (40 bytes = 16 dataKey + 20 hmacKey + 4 pad) with 3DES-EDE-CBC
    uint8_t plainBlob[40]{}, encBlob[40]{};
    std::memcpy(plainBlob, dataKey, 16);
    std::memcpy(plainBlob + 16, hmacKey, 20);
    std::memset(plainBlob + 36, 4, 4);
    {
        mbedtls_des3_context des3;
        mbedtls_des3_init(&des3);
        uint8_t iv[8];
        std::memcpy(iv, blobIv, 8);
        mbedtls_des3_set3key_enc(&des3, wrapKey);
        mbedtls_des3_crypt_cbc(&des3, MBEDTLS_DES_ENCRYPT, 40, iv, plainBlob, encBlob);
        mbedtls_des3_free(&des3);
    }

    // Encrypt 4096-byte plaintext chunk 0
    std::vector<uint8_t> plainChunk(4096, 0);
    const std::string msg = "APPLE_ENCRYPTED_DMG_V2_PAYLOAD_OK";
    std::memcpy(plainChunk.data(), msg.data(), msg.size());
    std::vector<uint8_t> encChunk(4096, 0);
    {
        uint8_t cBe[4] = {0, 0, 0, 0};
        uint8_t hOut[20]{};
        mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), hmacKey, 20, cBe, 4, hOut);
        uint8_t iv[16];
        std::memcpy(iv, hOut, 16);
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, dataKey, 128);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, 4096, iv, plainChunk.data(), encChunk.data());
        mbedtls_aes_free(&aes);
    }

    std::vector<uint8_t> dmg(512 + 4096, 0);
    std::memcpy(dmg.data(), "encrcdsa", 8);
    wrBe32(dmg.data() + 8, 2u);
    wrBe32(dmg.data() + 28, 128u);  // keyBits
    wrBe32(dmg.data() + 40, 4096u); // blockSize
    wrBe64(dmg.data() + 48, 4096ull); // dataSize
    wrBe64(dmg.data() + 56, 512ull);  // dataOffset
    wrBe32(dmg.data() + 88, 1000u);   // kdfIters
    wrBe32(dmg.data() + 92, 20u);     // saltLen
    std::memcpy(dmg.data() + 96, salt, 20);
    wrBe32(dmg.data() + 128, 8u);     // blobIvLen
    std::memcpy(dmg.data() + 132, blobIv, 8);
    wrBe32(dmg.data() + 164, 192u);   // 3DES 192-bit
    wrBe32(dmg.data() + 168, 17u);    // 3DES algo
    wrBe32(dmg.data() + 172, 40u);    // blobLen
    std::memcpy(dmg.data() + 176, encBlob, 40);
    std::memcpy(dmg.data() + 512, encChunk.data(), 4096);

    EXPECT_TRUE(isEncryptedDmg(dmg.data(), dmg.size()));
    std::vector<uint8_t> out;
    std::string err;
    ASSERT_TRUE(extractEncryptedDmgPayload(dmg.data(), dmg.size(), pass, out, err)) << err;
    ASSERT_EQ(out.size(), 4096u);
    EXPECT_EQ(std::memcmp(out.data(), msg.data(), msg.size()), 0);
}
