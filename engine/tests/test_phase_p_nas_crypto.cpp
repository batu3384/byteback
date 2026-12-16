#include "byteback_api.h"
#include "byteback_io.h"
#include "byteback_recovery.h"
#include "crypto/ecryptfs.h"
#include "crypto/wd_bridge.h"
#include "fs/iso9660_parser.h"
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
#include <map>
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
void wrBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}
void wrBe32(uint8_t* p, uint32_t v) {
    p[0] = (v >> 24) & 0xFF; p[1] = (v >> 16) & 0xFF;
    p[2] = (v >> 8) & 0xFF; p[3] = v & 0xFF;
}
void wrBe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (56 - 8 * i)) & 0xFF);
}

// Helper: construct an authentic Linux kernel fs/ecryptfs encrypted file buffer
// with BE64 plaintext size, XOR marker, kernel v3 flags/extent metadata, Tag-11 + Tag-3
// RFC 2440 packets, root_iv = MD5(FEK)[0..7], and multi-extent AES-CBC payload.
std::vector<uint8_t> buildRealEcryptFsFile(const std::vector<uint8_t>& plaintext,
                                           const std::string& passphrase,
                                           const uint8_t salt[8],
                                           const uint8_t* fek, size_t fekLen,
                                           uint32_t kdfRounds,
                                           uint16_t numHeaderExtents = 1u,
                                           bool includeTag11 = true,
                                           bool useCbcTag3 = false) {
    const uint8_t cipherCode = (fekLen == 32u) ? ecryptfs::kCipherAes256
                             : (fekLen == 24u) ? ecryptfs::kCipherAes192
                                               : ecryptfs::kCipherAes128;
    const size_t headerBytes = static_cast<size_t>(numHeaderExtents) * ecryptfs::kExtentSize;
    const size_t bodyExtents = std::max<size_t>(
        1u, (plaintext.size() + ecryptfs::kExtentSize - 1u) / ecryptfs::kExtentSize);
    const size_t bodyBytes = bodyExtents * ecryptfs::kExtentSize;

    std::vector<uint8_t> fileBuf(headerBytes + bodyBytes, 0);

    // 1. Offset 0..7: big-endian plaintext size
    wrBe64(fileBuf.data() + 0, plaintext.size());

    // 2. Offset 8..15: real Linux kernel XOR marker: (m1 ^ m2) == 0x3C81B7F5
    const uint32_t m1 = 0x91A2B3C4u;
    const uint32_t m2 = m1 ^ ecryptfs::kMarkerMagic;
    wrBe32(fileBuf.data() + 8, m1);
    wrBe32(fileBuf.data() + 12, m2);

    // 3. Offset 16..19: flags (version 0x03 in MSB | ECRYPTFS_ENCRYPTED | ECRYPTFS_ENABLE_HMAC)
    const uint32_t flags = (static_cast<uint32_t>(ecryptfs::kFileVersion) << 24) |
                           ecryptfs::kFlagEncrypted | ecryptfs::kFlagEnableHmac;
    wrBe32(fileBuf.data() + 16, flags);

    // 4. Offset 20..25: kernel v3 header_metadata (be32 extent_size, be16 num_header_extents)
    wrBe32(fileBuf.data() + 20, static_cast<uint32_t>(ecryptfs::kExtentSize));
    wrBe16(fileBuf.data() + 24, numHeaderExtents);

    std::vector<uint8_t> fekek;
    EXPECT_TRUE(ecryptfs::deriveFekek(passphrase, salt, fekLen, fekek, kdfRounds));

    size_t pos = 26u;

    // 5. Optional Tag-11 (0xED) Literal Data Packet carrying 8-byte key signature
    if (includeTag11) {
        uint8_t sig[8]{};
        ecryptfs::computeKeySignature(fekek.data(), fekek.size(), sig);
        const char litName[] = "_CONSOLE";
        const size_t bodyLen = 1u + 1u + 8u + 4u + 8u; // fmt + len + "_CONSOLE" + ts + sig
        fileBuf[pos++] = ecryptfs::kTag11Packet;
        fileBuf[pos++] = static_cast<uint8_t>(bodyLen);
        fileBuf[pos++] = 'b';
        fileBuf[pos++] = 8u;
        std::memcpy(fileBuf.data() + pos, litName, 8);
        pos += 8u;
        pos += 4u; // zero timestamp
        std::memcpy(fileBuf.data() + pos, sig, 8);
        pos += 8u;
    }

    // 6. Tag-3 (0x8C) Symmetric-Key Encrypted Session Key Packet
    uint16_t fekSum = 0;
    for (size_t i = 0; i < fekLen; ++i) fekSum = static_cast<uint16_t>(fekSum + fek[i]);

    std::vector<uint8_t> encSessionKey;
    if (useCbcTag3) {
        const size_t cbcLen = ((1u + fekLen + 15u) / 16u) * 16u;
        std::vector<uint8_t> pt(cbcLen, 0);
        pt[0] = cipherCode;
        std::memcpy(pt.data() + 1, fek, fekLen);
        wrBe16(pt.data() + 1 + fekLen, fekSum);
        encSessionKey.resize(cbcLen, 0);
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, fekek.data(), static_cast<unsigned int>(fekek.size() * 8u));
        uint8_t iv[16]{};
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, cbcLen, iv, pt.data(), encSessionKey.data());
        mbedtls_aes_free(&aes);
    } else {
        // RFC 2440 §5.3 AES-CFB-128 encrypted [cipherCode || FEK || 2B BE checksum]
        std::vector<uint8_t> pt(1u + fekLen + 2u, 0);
        pt[0] = cipherCode;
        std::memcpy(pt.data() + 1, fek, fekLen);
        wrBe16(pt.data() + 1 + fekLen, fekSum);
        encSessionKey.resize(pt.size(), 0);
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, fekek.data(), static_cast<unsigned int>(fekek.size() * 8u));
        uint8_t iv[16]{};
        size_t ivOff = 0;
        mbedtls_aes_crypt_cfb128(&aes, MBEDTLS_AES_ENCRYPT, pt.size(), &ivOff,
                                 iv, pt.data(), encSessionKey.data());
        mbedtls_aes_free(&aes);
    }

    const size_t tag3BodyLen = 13u + encSessionKey.size();
    fileBuf[pos++] = ecryptfs::kTag3Packet;
    fileBuf[pos++] = static_cast<uint8_t>(tag3BodyLen);
    fileBuf[pos++] = 0x04u; // version
    fileBuf[pos++] = cipherCode;
    fileBuf[pos++] = 0x03u; // iterated+salted S2K
    fileBuf[pos++] = 10u;   // SHA-512
    std::memcpy(fileBuf.data() + pos, salt, 8);
    pos += 8u;
    fileBuf[pos++] = 0x60u; // S2K count octet
    std::memcpy(fileBuf.data() + pos, encSessionKey.data(), encSessionKey.size());
    pos += encSessionKey.size();

    // 7. Encrypt extents using root_iv = MD5(FEK)[0..7] and extent_iv = MD5(root_iv || le64(idx))
    uint8_t rootIv[8]{};
    ecryptfs::deriveRootIv(fek, fekLen, rootIv);

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, fek, static_cast<unsigned int>(fekLen * 8u));
    for (size_t e = 0; e < bodyExtents; ++e) {
        std::vector<uint8_t> extPlain(ecryptfs::kExtentSize, 0);
        const size_t off = e * ecryptfs::kExtentSize;
        if (off < plaintext.size()) {
            const size_t copyN = std::min<size_t>(ecryptfs::kExtentSize, plaintext.size() - off);
            std::memcpy(extPlain.data(), plaintext.data() + off, copyN);
        }
        uint8_t ivInput[16]{}, extIv[16]{};
        std::memcpy(ivInput, rootIv, 8);
        wrLe64(ivInput + 8, static_cast<uint64_t>(e));
        mbedtls_md5(ivInput, sizeof(ivInput), extIv);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, ecryptfs::kExtentSize, extIv,
                              extPlain.data(), fileBuf.data() + headerBytes + off);
    }
    mbedtls_aes_free(&aes);
    return fileBuf;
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

TEST(PhasePNasCrypto, EcryptFsRealSpecHeaderTag3Tag11Tag70AndStreamingMultiDirVolume) {
    namespace fs = std::filesystem;
    const std::string pass = "nas-secret-pass-2026";
    const uint8_t salt[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
    const uint8_t fek16[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    const uint8_t fek32[32] = {
        0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
        0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3A,0x3B,0x3C,0x3D,0x3E,0x3F,0x40
    };

    // 1. Multi-extent (10,000 B across 3 extents) AES-256 file with 8 KiB header + Tag-11 + Tag-3 CFB
    std::vector<uint8_t> bigPlain(10000);
    for (size_t i = 0; i < bigPlain.size(); ++i) {
        bigPlain[i] = static_cast<uint8_t>('A' + (i % 26));
    }
    const auto fileBuf256 = buildRealEcryptFsFile(bigPlain, pass, salt, fek32, 32u,
                                                  /*kdfRounds=*/500u, /*numHeaderExtents=*/2u,
                                                  /*includeTag11=*/true, /*useCbcTag3=*/false);

    EXPECT_TRUE(ecryptfs::isEcryptFsFileHeader(fileBuf256.data(), fileBuf256.size()));
    ecryptfs::FileHeader parsed;
    ASSERT_TRUE(ecryptfs::parseFileHeader(fileBuf256.data(), fileBuf256.size(), parsed));
    EXPECT_EQ(parsed.plaintextSize, bigPlain.size());
    EXPECT_EQ(parsed.headerSize, 8192u);
    EXPECT_EQ(parsed.cipherCode, ecryptfs::kCipherAes256);
    EXPECT_TRUE(parsed.hasTag3);
    EXPECT_TRUE(parsed.hasTag11);

    std::vector<uint8_t> decOut;
    std::string err;
    ASSERT_TRUE(ecryptfs::decryptFileBuffer(fileBuf256.data(), fileBuf256.size(),
                                            pass, decOut, err, 500u)) << err;
    EXPECT_EQ(decOut, bigPlain);

    // 2. Wrong password MUST FAIL CLOSED (both with Tag-11 and without Tag-11 via Tag-3 check!)
    std::vector<uint8_t> badOut;
    EXPECT_FALSE(ecryptfs::decryptFileBuffer(fileBuf256.data(), fileBuf256.size(),
                                             "wrong-passphrase", badOut, err, 500u));
    EXPECT_TRUE(badOut.empty());

    const std::string smallStr = "Synology eCryptFS CBC Tag-3 confidential invoice #9981";
    const std::vector<uint8_t> smallPlain(smallStr.begin(), smallStr.end());
    const auto fileBufNoTag11 = buildRealEcryptFsFile(smallPlain, pass, salt, fek16, 16u,
                                                      /*kdfRounds=*/500u, /*numHeaderExtents=*/1u,
                                                      /*includeTag11=*/false, /*useCbcTag3=*/true);
    ASSERT_TRUE(ecryptfs::decryptFileBuffer(fileBufNoTag11.data(), fileBufNoTag11.size(),
                                            pass, decOut, err, 500u)) << err;
    EXPECT_EQ(decOut, smallPlain);
    EXPECT_FALSE(ecryptfs::decryptFileBuffer(fileBufNoTag11.data(), fileBufNoTag11.size(),
                                             "wrong-passphrase-no-tag11", badOut, err, 500u));
    EXPECT_TRUE(badOut.empty());

    // 3. Negative header validation: corrupted XOR marker & missing ECRYPTFS_ENCRYPTED flag
    auto badMarker = fileBufNoTag11;
    badMarker[12] ^= 0x01u;
    EXPECT_FALSE(ecryptfs::isEcryptFsFileHeader(badMarker.data(), badMarker.size()));
    auto badFlags = fileBufNoTag11;
    wrBe32(badFlags.data() + 16, 0x03000000u); // ECRYPTFS_ENCRYPTED bit cleared
    EXPECT_FALSE(ecryptfs::isEcryptFsFileHeader(badFlags.data(), badFlags.size()));

    // 4. Tag-1 (0x85) packet parsing and fail-closed when only Tag-1 is present
    std::vector<uint8_t> tag1Only(8192, 0);
    wrBe64(tag1Only.data(), 16ull);
    wrBe32(tag1Only.data() + 8, 0x11223344u);
    wrBe32(tag1Only.data() + 12, 0x11223344u ^ ecryptfs::kMarkerMagic);
    wrBe32(tag1Only.data() + 16, (0x03u << 24) | ecryptfs::kFlagEncrypted);
    wrBe32(tag1Only.data() + 20, 4096u);
    wrBe16(tag1Only.data() + 24, 1u);
    tag1Only[26] = ecryptfs::kTag1Packet;
    tag1Only[27] = 18u; // ver(1) + sig(8) + pkAlgo(1) + 8B MPI
    tag1Only[28] = 0x03u;
    tag1Only[37] = 1u; // RSA
    ecryptfs::FileHeader t1Hdr;
    ASSERT_TRUE(ecryptfs::parseFileHeader(tag1Only.data(), tag1Only.size(), t1Hdr));
    EXPECT_TRUE(t1Hdr.hasTag1);
    EXPECT_FALSE(t1Hdr.hasTag3);
    EXPECT_FALSE(ecryptfs::decryptFileBuffer(tag1Only.data(), tag1Only.size(), pass, badOut, err, 500u));

    // 5. Real Tag-70 filename encryption/decryption (portable Base64 + AES-CBC zero IV + sig check)
    const uint8_t defaultSalt[8] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    std::vector<uint8_t> fnek;
    ASSERT_TRUE(ecryptfs::deriveFekek(pass, defaultSalt, 16u, fnek, 500u));
    std::string encDir1, encDir2, encFile1, encFile2;
    ASSERT_TRUE(ecryptfs::encodeTag70Filename("Finance_2026", fnek.data(), fnek.size(), encDir1));
    ASSERT_TRUE(ecryptfs::encodeTag70Filename("Audits", fnek.data(), fnek.size(), encDir2));
    ASSERT_TRUE(ecryptfs::encodeTag70Filename("Quarterly_Report.bin", fnek.data(), fnek.size(), encFile1));
    ASSERT_TRUE(ecryptfs::encodeTag70Filename("notes.txt", fnek.data(), fnek.size(), encFile2));

    std::string decName;
    ASSERT_TRUE(ecryptfs::decryptFilename(encFile1, fnek.data(), fnek.size(), decName));
    EXPECT_EQ(decName, "Quarterly_Report.bin");
    // Wrong FNEK MUST fail closed (signature mismatch)
    const std::vector<uint8_t> wrongFnek(16, 0xEE);
    EXPECT_FALSE(ecryptfs::decryptFilename(encFile1, wrongFnek.data(), wrongFnek.size(), decName));
    // Invalid non-portable-Base64 character '.' inside payload MUST fail closed
    EXPECT_FALSE(ecryptfs::decryptFilename(std::string(ecryptfs::kFnekPrefix) + "....",
                                           fnek.data(), fnek.size(), decName));
    // Tampered Tag-70 signature header AND tampered final ciphertext block MUST fail closed
    std::string tamperedSig = encFile1;
    tamperedSig[std::strlen(ecryptfs::kFnekPrefix) + 4] =
        (tamperedSig[std::strlen(ecryptfs::kFnekPrefix) + 4] == 'A') ? 'B' : 'A';
    EXPECT_FALSE(ecryptfs::decryptFilename(tamperedSig, fnek.data(), fnek.size(), decName));
    std::string tamperedName = encFile1;
    const size_t tailPos = tamperedName.size() - 4u;
    tamperedName[tailPos] = (tamperedName[tailPos] == 'A') ? 'B' : 'A';
    EXPECT_FALSE(ecryptfs::decryptFilename(tamperedName, fnek.data(), fnek.size(), decName));

    // 6. Streaming on-demand assembleEcryptFsVolume preserving full nested subdirectory hierarchy
    const fs::path tmpDir = fs::temp_directory_path() / "bb_ecfs_stream";
    auto longSafe = [](const fs::path& p) -> fs::path {
#ifdef _WIN32
        std::wstring ws = p.native();
        if (ws.size() >= 3 && ws[1] == L':' && ws.rfind(L"\\\\?\\", 0) != 0) {
            std::replace(ws.begin(), ws.end(), L'/', L'\\');
            return fs::path(L"\\\\?\\" + ws);
        }
#endif
        return p;
    };
    std::error_code ec;
    fs::remove_all(longSafe(tmpDir), ec);
    ec.clear();
    const fs::path nestedDir = tmpDir / encDir1 / encDir2;
    fs::create_directories(longSafe(nestedDir), ec);
    ASSERT_FALSE(ec) << ec.message();
    {
        std::ofstream f(longSafe(nestedDir / encFile1), std::ios::binary);
        ASSERT_TRUE(f.is_open());
        f.write(reinterpret_cast<const char*>(fileBuf256.data()),
                static_cast<std::streamsize>(fileBuf256.size()));
        ASSERT_TRUE(f.good());
    }
    {
        std::ofstream f(longSafe(tmpDir / encFile2), std::ios::binary);
        ASSERT_TRUE(f.is_open());
        f.write(reinterpret_cast<const char*>(fileBufNoTag11.data()),
                static_cast<std::streamsize>(fileBufNoTag11.size()));
        ASSERT_TRUE(f.good());
    }

    const std::string uri = "ecryptfs:" + tmpDir.u8string();
    EXPECT_EQ(bb_detect_encryption(uri.c_str()), BB_ENCRYPTION_ECRYPTFS);

    // Wrong password on directory assembly MUST fail closed
    EXPECT_EQ(ecryptfs::assembleEcryptFsVolume(tmpDir.u8string(), "totally-wrong", err, 500u), nullptr);

    // Correct password assembles streaming ISO-9660/Joliet virtual volume
    auto vol = ecryptfs::assembleEcryptFsVolume(tmpDir.u8string(), pass, err, 500u);
    ASSERT_NE(vol, nullptr) << err;

    DiskReader reader;
    reader.setRaidBackend(vol);
    std::map<std::string, FileRecord> scanned;
    Iso9660Parser iso;
    ASSERT_TRUE(iso.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "iso9660") scanned[fr.path] = fr;
    }, nullptr));

    ASSERT_EQ(scanned.count("/Finance_2026/Audits/Quarterly_Report.bin"), 1u);
    ASSERT_EQ(scanned.count("/notes.txt"), 1u);
    EXPECT_EQ(scanned["/Finance_2026/Audits/Quarterly_Report.bin"].sizeBytes, bigPlain.size());
    EXPECT_EQ(scanned["/notes.txt"].sizeBytes, smallPlain.size());

    // Recover multi-extent encrypted file through RecoveryEngine (streams 4 KiB extents on demand!)
    const fs::path outDir = tmpDir / "_recovered";
    RecoveryEngine recEngine;
    auto rec1 = recEngine.recoverFile(reader, scanned["/Finance_2026/Audits/Quarterly_Report.bin"],
                                      outDir.u8string());
    ASSERT_TRUE(rec1.success) << rec1.error;
    std::vector<uint8_t> recoveredBig;
    {
        std::ifstream in(rec1.destPath, std::ios::binary);
        recoveredBig.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(recoveredBig, bigPlain);

    auto rec2 = recEngine.recoverFile(reader, scanned["/notes.txt"], outDir.u8string());
    ASSERT_TRUE(rec2.success) << rec2.error;
    std::string recoveredSmall;
    {
        std::ifstream in(rec2.destPath, std::ios::binary);
        recoveredSmall.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(recoveredSmall, smallStr);

    fs::remove_all(tmpDir, ec);
}

TEST(PhasePNasCrypto, WdHardwareBridgeAllFourRealKeyblocksPasswordlessAndFailClosed) {
    const uint8_t key32[32] = {
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,
        0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xA0,0xB0,0xC0,0xD0,0xE0,0xF0,0x02
    };
    const uint8_t zeroSalt[8]{};
    const uint8_t customSalt[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44};

    // 1. Verify factory-default passwordless KDF matches exact SHA-256^1000(UTF-16LE("WDC."))
    {
        const uint8_t wdcUtf16[8] = {'W', 0, 'D', 0, 'C', 0, '.', 0};
        uint8_t expected[32]{};
        mbedtls_sha256(wdcUtf16, sizeof(wdcUtf16), expected, 0);
        for (int i = 1; i < 1000; ++i) mbedtls_sha256(expected, 32, expected, 0);
        uint8_t got[32]{};
        wd_bridge::deriveWdKek("", zeroSalt, 1000u, got);
        EXPECT_EQ(std::memcmp(got, expected, 32), 0);
    }

    // 2. Synthetic invented "WD\0\0" keyblock MUST be rejected now!
    {
        std::vector<uint8_t> bogusDisk(16384, 0);
        std::memcpy(bogusDisk.data() + bogusDisk.size() - 1024, "WD\0\0", 4);
        DiskReader r;
        r.attachMemoryVolume(std::move(bogusDisk));
        wd_bridge::KeyblockInfo kb;
        EXPECT_FALSE(wd_bridge::detectWdKeyblock(r, kb));
    }

    // 3. Test ALL 4 real hardware bridge chips:
    //    - JMicron JMS538S ("WDv1")
    //    - Symwave SW6316  ("SYMW")
    //    - Initio INIC-1607E ("WD\x01\x14")
    //    - Oxford OXUF943SE ("OXFD")
    struct Case {
        wd_bridge::Chip chip;
        uint8_t magic[4];
        size_t dekLen;
        std::string password;
        const uint8_t* salt;
    };
    const Case cases[] = {
        {wd_bridge::Chip::JMicron538,  {'W','D','v','1'},   32u, "",           zeroSalt},   // factory passwordless!
        {wd_bridge::Chip::JMicron538,  {'W','D','v','1'},   32u, "jms-pass-1", customSalt},
        {wd_bridge::Chip::Symwave6316, {'S','Y','M','W'},   16u, "symw-pass!", customSalt},
        {wd_bridge::Chip::Initio1607,  {'W','D',0x01,0x14}, 32u, "initio-pw!", customSalt},
        {wd_bridge::Chip::Initio1607,  {'W','D',0x01,0x14}, 16u, "",           zeroSalt},   // passwordless AES-128
        {wd_bridge::Chip::Oxford943,   {'O','X','F','D'},   32u, "oxford-pw!", customSalt},
    };

    for (const auto& tc : cases) {
        std::vector<uint8_t> disk(16384, 0);
        std::vector<uint8_t> sec0Plain(512, 0);
        const std::string marker = "WD_BRIDGE_REAL_SPEC_MBR_PLAINTEXT_OK";
        std::memcpy(sec0Plain.data(), marker.data(), marker.size());

        ASSERT_TRUE(wd_bridge::cryptSector(tc.chip, key32, tc.dekLen,
                                           sec0Plain.data(), disk.data(), 512, true));
        EXPECT_NE(std::memcmp(disk.data(), marker.data(), marker.size()), 0);

        uint8_t kbSec[512]{};
        ASSERT_TRUE(wd_bridge::buildWdKeyblock(tc.chip, tc.password, tc.salt,
                                               1000u, key32, tc.dekLen, kbSec));
        EXPECT_EQ(std::memcmp(kbSec, tc.magic, 4), 0);
        std::memcpy(disk.data() + (disk.size() - 512), kbSec, 512);

        DiskReader reader;
        reader.attachMemoryVolume(disk);

        wd_bridge::KeyblockInfo info;
        ASSERT_TRUE(wd_bridge::detectWdKeyblock(reader, info));
        EXPECT_EQ(info.chip, tc.chip);
        EXPECT_EQ(info.dekBytes, tc.dekLen);

        // Wrong password MUST ALWAYS fail closed with success == false and empty DEK!
        auto badUnlock = wd_bridge::unlockWdBridge(reader, tc.password + "_WRONG");
        EXPECT_FALSE(badUnlock.success);
        EXPECT_TRUE(badUnlock.dek.empty());

        // Correct password (including "" for factory-default passwordless drives) succeeds!
        auto okUnlock = wd_bridge::unlockWdBridge(reader, tc.password);
        ASSERT_TRUE(okUnlock.success) << okUnlock.error;
        EXPECT_EQ(okUnlock.chip, tc.chip);
        ASSERT_EQ(okUnlock.dek.size(), tc.dekLen);
        EXPECT_EQ(std::memcmp(okUnlock.dek.data(), key32, tc.dekLen), 0);

        // Transparent DiskReader decryption recovers exact plaintext sector 0
        ASSERT_TRUE(wd_bridge::applyWdBridgeKey(reader, okUnlock));
        uint8_t readSec0[512]{};
        ASSERT_TRUE(reader.readBytes(0, 512, readSec0).success);
        EXPECT_EQ(std::memcmp(readSec0, marker.data(), marker.size()), 0);

        // Tampered outer keyblock CRC32 MUST fail detection!
        auto badCrcDisk = disk;
        badCrcDisk[badCrcDisk.size() - 1] ^= 0xFFu;
        DiskReader badCrcReader;
        badCrcReader.attachMemoryVolume(std::move(badCrcDisk));
        wd_bridge::KeyblockInfo badInfo;
        EXPECT_FALSE(wd_bridge::detectWdKeyblock(badCrcReader, badInfo));

        // Tampered wrapped DEK ciphertext with recomputed valid outer CRC32 MUST fail inner DEK verification!
        auto badInnerDisk = disk;
        uint8_t* badKb = badInnerDisk.data() + (badInnerDisk.size() - 512);
        badKb[45] ^= 0x01u;
        uint32_t recomputedCrc = 0xFFFFFFFFu;
        for (size_t i = 0; i < 508u; ++i) {
            recomputedCrc ^= badKb[i];
            for (int b = 0; b < 8; ++b) {
                recomputedCrc = (recomputedCrc & 1u) ? ((recomputedCrc >> 1) ^ 0xEDB88320u) : (recomputedCrc >> 1);
            }
        }
        recomputedCrc = ~recomputedCrc;
        if (tc.chip == wd_bridge::Chip::Symwave6316 || tc.chip == wd_bridge::Chip::Oxford943) {
            wrBe32(badKb + 508, recomputedCrc);
        } else {
            wrLe32(badKb + 508, recomputedCrc);
        }
        DiskReader badInnerReader;
        badInnerReader.attachMemoryVolume(std::move(badInnerDisk));
        EXPECT_TRUE(wd_bridge::detectWdKeyblock(badInnerReader, badInfo));
        auto badInnerUnlock = wd_bridge::unlockWdBridge(badInnerReader, tc.password);
        EXPECT_FALSE(badInnerUnlock.success);
        EXPECT_TRUE(badInnerUnlock.dek.empty());
    }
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
