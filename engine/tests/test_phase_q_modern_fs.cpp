#include "byteback_api.h"
#include "forensic/hex_templates.h"
#include "fs/apfs_container.h"
#include "fs/f2fs_parser.h"
#include "fs/partition_scanner.h"

#include <gtest/gtest.h>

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
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}

} // namespace

TEST(PhaseQModernFs, F2fsLiveInlineDeletedAndHexTemplate) {
    // Build synthetic 128 KiB F2FS image (32 blocks of 4096B):
    //   Block 0: superblock at byte offset 1024
    //   Block 4: NAT block 0 (maps ino 3 -> blk 10, ino 4 -> blk 11, ino 5 -> blk 12, ino 6 -> blk 13)
    //   Block 10: root dir inode (ino=3) pointing to dentry block 14
    //   Block 11: live regular file "photo.jpg" (ino=4) pointing to data block 15
    //   Block 12: inline-data file "note.txt" (ino=5) with inline bytes inside i_addr
    //   Block 13: deleted/unreferenced inode (ino=6) "old_secret.txt" pointing to data block 16
    constexpr uint32_t kBlk = 4096;
    std::vector<uint8_t> img(32 * kBlk, 0);

    uint8_t* sb = img.data() + 1024;
    wrLe32(sb + 0, f2fs::kF2fsSuperMagic);
    wrLe16(sb + 4, 1);    // major
    wrLe16(sb + 6, 15);   // minor
    wrLe32(sb + 8, 9);    // log_sectorsize
    wrLe32(sb + 12, 3);   // log_sectors_per_block
    wrLe32(sb + 16, 12);  // log_blocksize (4096)
    wrLe32(sb + 20, 9);   // log_blocks_per_seg
    wrLe32(sb + 36, 4);   // segment_count
    wrLe32(sb + 48, 1);   // segment_count_nat
    wrLe32(sb + 72, 2);   // cp_blkaddr
    wrLe32(sb + 80, 4);   // nat_blkaddr
    wrLe32(sb + 88, 10);  // main_blkaddr
    wrLe32(sb + 92, 3);   // root_ino = 3

    // Verify Hex template auto-detection on F2FS superblock
    const auto tmpl = detectHexTemplate(sb, 1024);
    EXPECT_EQ(tmpl.templateName, "f2fs_superblock");

    // NAT block 0 at block 4: 9 bytes per entry (version[1], ino[4], blkaddr[4])
    auto setNat = [&](uint32_t nid, uint32_t ino, uint32_t blkAddr) {
        uint8_t* p = img.data() + 4 * kBlk + nid * 9;
        p[0] = 1;
        wrLe32(p + 1, ino);
        wrLe32(p + 5, blkAddr);
    };
    setNat(3, 3, 10);
    setNat(4, 4, 11);
    setNat(5, 5, 12);
    setNat(6, 6, 13);

    // Block 10: root dir inode (mode 0x41ED, direct dentry block 14)
    {
        uint8_t* ino = img.data() + 10 * kBlk;
        wrLe16(ino + 0, 0x41ED);
        wrLe32(ino + 8, 2);
        wrLe64(ino + 16, kBlk);
        wrLe32(ino + 360, 14);
    }

    // Block 14: dentry block with slot 0 = "photo.jpg" (ino 4, 2 slots), slot 2 = "note.txt" (ino 5, 1 slot)
    {
        uint8_t* db = img.data() + 14 * kBlk;
        db[0] = 0x05u; // bit 0 (slot 0) and bit 2 (slot 2)
        // slot 0: "photo.jpg" (9 bytes -> 2 slots)
        uint8_t* e0 = db + 30 + 0 * 11;
        wrLe32(e0 + 4, 4);
        wrLe16(e0 + 8, 9);
        e0[10] = 1; // F2FS_FT_REG_FILE
        std::memcpy(db + 2384 + 0 * 8, "photo.jpg", 9);
        // slot 2: "note.txt" (8 bytes -> 1 slot)
        uint8_t* e2 = db + 30 + 2 * 11;
        wrLe32(e2 + 4, 5);
        wrLe16(e2 + 8, 8);
        e2[10] = 1;
        std::memcpy(db + 2384 + 2 * 8, "note.txt", 8);
    }

    // Block 11: ino 4 ("photo.jpg") -> data block 15
    const std::string photoData = "F2FS_BLOCK_FILE_PAYLOAD";
    {
        uint8_t* ino = img.data() + 11 * kBlk;
        wrLe16(ino + 0, 0x81A4);
        wrLe32(ino + 8, 1);
        wrLe64(ino + 16, photoData.size());
        wrLe32(ino + 360, 15);
        std::memcpy(img.data() + 15 * kBlk, photoData.data(), photoData.size());
    }

    // Block 12: ino 5 ("note.txt") -> inline data inside i_addr
    const std::string inlineText = "F2FS inline resident text!";
    {
        uint8_t* ino = img.data() + 12 * kBlk;
        wrLe16(ino + 0, 0x81A4);
        ino[2] = f2fs::kInlineData;
        wrLe32(ino + 8, 1);
        wrLe64(ino + 16, inlineText.size());
        std::memcpy(ino + 364, inlineText.data(), inlineText.size());
    }

    // Block 13: ino 6 ("old_secret.txt") unreferenced in dir -> deleted inode sweep
    const std::string delText = "F2FS deleted file recovered!";
    {
        uint8_t* ino = img.data() + 13 * kBlk;
        wrLe16(ino + 0, 0x81A4);
        wrLe32(ino + 8, 0);
        wrLe64(ino + 16, delText.size());
        wrLe32(ino + 92, 14);
        std::memcpy(ino + 96, "old_secret.txt", 14);
        wrLe32(ino + 360, 16);
        std::memcpy(img.data() + 16 * kBlk, delText.data(), delText.size());
    }

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::F2fs);

    std::vector<FileRecord> recs;
    ASSERT_TRUE(f2fs::scanF2fsAt(reader, [&](const FileRecord& fr) { recs.push_back(fr); },
                                 nullptr, 0, reader.getDiskSize()));

    bool sawPhoto = false, sawInline = false, sawDeleted = false;
    for (const auto& fr : recs) {
        if (fr.path == "/photo.jpg" && fr.status == 1 && !fr.runs.empty()) {
            sawPhoto = true;
            EXPECT_EQ(fr.runs[0].startSector, (15u * kBlk) / 512u);
        }
        if (fr.path == "/note.txt" && fr.status == 1) {
            sawInline = true;
            EXPECT_EQ(std::string(fr.residentData.begin(), fr.residentData.end()), inlineText);
        }
        if (fr.name == "old_secret.txt" && fr.status == 0 && !fr.runs.empty()) {
            sawDeleted = true;
            EXPECT_EQ(fr.runs[0].startSector, (16u * kBlk) / 512u);
        }
    }
    EXPECT_TRUE(sawPhoto);
    EXPECT_TRUE(sawInline);
    EXPECT_TRUE(sawDeleted);
}

TEST(PhaseQModernFs, AppleFusionDriveTieredReadAndMiddleTreeRedirect) {
    namespace fs = std::filesystem;
    constexpr uint32_t kBlk = 4096;
    // Tier-0 SSD: 8 blocks (blocks 0..7); Tier-1 HDD: 8 blocks (logical blocks 8..15)
    std::vector<uint8_t> ssd(8 * kBlk, 0), hdd(8 * kBlk, 0);

    // Block 0 on Tier-0: NXSB superblock with blockSize=4096, totalBlocks=16, nx_fusion_mt_oid=2
    std::memcpy(ssd.data() + 32, "NXSB", 4);
    wrLe32(ssd.data() + 36, kBlk);
    wrLe64(ssd.data() + 40, 16ull);
    wrLe64(ssd.data() + 1376, 2ull); // nx_fusion_mt_oid = block 2

    // Block 2 on Tier-0: Fusion Middle Tree leaf redirecting logical block 10 (HDD) -> Tier-0 block 5!
    uint8_t* mt = ssd.data() + 2 * kBlk;
    wrLe16(mt + 32, 0x0006u); // BTNODE_LEAF (2) | BTNODE_FIXED_KV_SIZE (4)
    wrLe32(mt + 36, 1u);      // 1 entry
    wrLe16(mt + 40, 0u);      // tocOff = 0
    wrLe16(mt + 42, 4u);      // tocLen = 4
    // TOC entry 0 at +56: kOff=0, vOff=16
    wrLe16(mt + 56, 0u);
    wrLe16(mt + 58, 16u);
    // Key at 56 + 4 + 0 = 60: logical block 10
    wrLe64(mt + 60, 10ull);
    // Value at blockSize - 16: tier0Block = 5, count = 1
    wrLe64(mt + kBlk - 16, 5ull);
    wrLe32(mt + kBlk - 8, 1u);

    const std::string ssdMsg = "TIER0_HOT_CACHE_BLOCK_5";
    const std::string hddCold = "TIER1_COLD_HDD_BLOCK_9";
    const std::string hddStale = "STALE_HDD_BLOCK_10";
    std::memcpy(ssd.data() + 5 * kBlk, ssdMsg.data(), ssdMsg.size());
    std::memcpy(hdd.data() + 1 * kBlk, hddCold.data(), hddCold.size()); // logical block 9 = hdd block 1
    std::memcpy(hdd.data() + 2 * kBlk, hddStale.data(), hddStale.size()); // logical block 10 = hdd block 2 (stale!)

    const fs::path tmpDir = fs::temp_directory_path() / "byteback_phase_q_fusion";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir);
    const fs::path pSsd = tmpDir / "ssd.img";
    const fs::path pHdd = tmpDir / "hdd.img";
    {
        std::ofstream f(pSsd, std::ios::binary);
        f.write(reinterpret_cast<const char*>(ssd.data()), static_cast<std::streamsize>(ssd.size()));
    }
    {
        std::ofstream f(pHdd, std::ios::binary);
        f.write(reinterpret_cast<const char*>(hdd.data()), static_cast<std::streamsize>(hdd.size()));
    }

    std::string err;
    auto vol = assembleApfsFusionFromEvidencePaths(pSsd.u8string(), pHdd.u8string(), err);
    ASSERT_NE(vol, nullptr) << err;
    EXPECT_EQ(vol->capacity(), 16ull * kBlk);

    // Logical block 9 reads cold HDD block 1
    const auto r9 = vol->read(9 * kBlk, hddCold.size());
    EXPECT_EQ(std::string(r9.begin(), r9.end()), hddCold);
    // Logical block 10 MUST be redirected via Fusion Middle Tree to hot Tier-0 SSD block 5!
    const auto r10 = vol->read(10 * kBlk, ssdMsg.size());
    EXPECT_EQ(std::string(r10.begin(), r10.end()), ssdMsg);

    // Public C ABI "fusion:<ssd>|<hdd>" URI
    const std::string uri = "fusion:" + pSsd.u8string() + "|" + pHdd.u8string();
    EXPECT_EQ(bb_detect_encryption(uri.c_str()), BB_ENCRYPTION_NONE) << bb_last_error();

    fs::remove_all(tmpDir, ec);
}
