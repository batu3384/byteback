#include "byteback_api.h"
#include "crypto/veracrypt_ciphers.h"
#include "fs/storage_spaces.h"
#include "fs/ufs_parser.h"
#include "fs/veracrypt.h"
#include "fs/zfs_parser.h"
#include "fs/partition_scanner.h"
#include "forensic/hex_templates.h"

#include <gtest/gtest.h>
#include <mbedtls/ccm.h>
#include <mbedtls/gcm.h>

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

TEST(PhaseKEnterprise, ZfsMultiVdevAndNativeAesGcmCcmDecrypt) {
    // 1. Multi-vdev read: vdev 0 holds empty disk, vdev 1 holds the target block!
    const size_t vdevSz = static_cast<size_t>(zfs::kDataStart) + 65536;
    std::vector<uint8_t> img0(vdevSz, 0), img1(vdevSz, 0);
    const std::string payload = "Hello Multi-Vdev ZFS vdev #1!";
    std::vector<uint8_t> plainBlk(512, 0);
    std::memcpy(plainBlk.data(), payload.data(), payload.size());

    // Encrypt with AES-256-GCM using derived PBKDF2 passphrase key
    const uint8_t salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    std::vector<uint8_t> rawKey;
    ASSERT_TRUE(zfs::deriveZfsPassphraseKey("zfs-secret-pass", salt, 1000, 32, rawKey));
    ASSERT_EQ(rawKey.size(), 32u);

    const uint8_t iv[12] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC};
    std::vector<uint8_t> cipherBlk(512, 0);
    uint8_t tag[16]{};
    {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        ASSERT_EQ(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, rawKey.data(), 256), 0);
        ASSERT_EQ(mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, 512, iv, 12,
                                            nullptr, 0, plainBlk.data(), cipherBlk.data(), 16, tag), 0);
        mbedtls_gcm_free(&gcm);
    }

    // Place encrypted block at vdev 1, offset 4 sectors (2048 bytes into data area)
    std::memcpy(img1.data() + zfs::kDataStart + 4 * 512, cipherBlk.data(), 512);

    // Build raw 128-byte blkptr pointing to vdev 1 with BP_IS_ENCRYPTED (bit 61)
    uint8_t rawBp[128]{};
    const uint64_t dva0_w0 = (1ull << 32) | 1ull; // vdev=1, asize=1 sector (512B)
    const uint64_t dva0_w1 = 4ull;                // offset=4 sectors
    wrLe64(rawBp + 0, dva0_w0);
    wrLe64(rawBp + 8, dva0_w1);
    std::memcpy(rawBp + 32, iv, 12);              // IV in blk_dva[2]
    const uint64_t prop = (0ull)                  // lsize = 512
                        | (0ull << 16)            // psize = 512
                        | (static_cast<uint64_t>(zfs::kCompOff) << 32)
                        | (1ull << 61);           // BP_IS_ENCRYPTED
    wrLe64(rawBp + 48, prop);
    std::memcpy(rawBp + 56, salt, 8);
    std::memcpy(rawBp + 96, tag, 16);             // MAC in cksum[2..3]

    zfs::Blkptr bp;
    zfs::decodeBlkptr(rawBp, bp);
    EXPECT_TRUE(bp.encrypted);
    EXPECT_EQ(bp.dvaVdev[0], 1u);

    DiskReader r0, r1;
    r0.attachMemoryVolume(std::move(img0));
    r1.attachMemoryVolume(std::move(img1));

    zfs::ZfsCryptoKey ck{rawKey, false};
    zfs::ZfsObjects objs({{0, &r0, 0}, {1, &r1, 0}}, &ck);
    std::vector<uint8_t> out;
    bool sumOk = false;
    ASSERT_TRUE(objs.readBlock(bp, out, &sumOk));
    EXPECT_TRUE(sumOk);
    EXPECT_EQ(out, plainBlk);

    // Wrong key MUST fail authentication cleanly (fail-closed)
    zfs::ZfsCryptoKey badKey{std::vector<uint8_t>(32, 0xFF), false};
    zfs::ZfsObjects badObjs({{0, &r0, 0}, {1, &r1, 0}}, &badKey);
    std::vector<uint8_t> badOut;
    EXPECT_FALSE(badObjs.readBlock(bp, badOut, &sumOk));

    // AES-128-CCM direct decrypt check
    std::vector<uint8_t> ccmKey(16, 0x42);
    std::vector<uint8_t> ccmCt(512, 0);
    uint8_t ccmTag[16]{};
    {
        mbedtls_ccm_context ccm;
        mbedtls_ccm_init(&ccm);
        ASSERT_EQ(mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, ccmKey.data(), 128), 0);
        ASSERT_EQ(mbedtls_ccm_encrypt_and_tag(&ccm, 512, iv, 12, nullptr, 0,
                                              plainBlk.data(), ccmCt.data(), ccmTag, 16), 0);
        mbedtls_ccm_free(&ccm);
    }
    std::memcpy(rawBp + 96, ccmTag, 16);
    zfs::decodeBlkptr(rawBp, bp);
    std::vector<uint8_t> ccmPlain;
    EXPECT_TRUE(zfs::zfsDecryptBlock(bp, {ccmKey, true}, ccmCt.data(), ccmCt.size(), ccmPlain));
    EXPECT_EQ(ccmPlain, plainBlk);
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
