#include "byteback_api.h"
#include "forensic/hex_templates.h"
#include "fs/apfs_container.h"
#include "fs/f2fs_parser.h"
#include "fs/partition_scanner.h"
#include "fs/ufs_parser.h"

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

TEST(PhaseQModernFs, F2fsCheckpointPingPongNatJournalIndirectsAndSparse) {
    // Real Linux kernel <linux/f2fs_fs.h> layout:
    //   - 512 blocks/segment (log_blocks_per_seg = 9)
    //   - cp_pack_1 @512 (ver 10, half 0) vs cp_pack_2 @1024 (ver 25, half 1 + compact nat_journal)
    //   - NAT ping-pong segments @1536 (half 0) and @2048 (half 1)
    //   - Main area @2560 with:
    //       * /huge_12m.bin (ino 10, resolved via nat_journal override, >11.55 MiB via i_nid[2] single-indirect)
    //       * /double_ind.bin (ino 11, sparse file reaching i_nid[4] double-indirect node)
    //       * /compr_sparse.bin (ino 12, blkAddr==0 sparse hole + Android COMPR_ADDR=0xFFFFFFFE)
    constexpr uint32_t kBlk = 4096;
    constexpr uint32_t kBps = 512;
    std::vector<uint8_t> img(2700u * kBlk, 0);

    auto f2fsTestCrc32 = [](const uint8_t* data, size_t len) -> uint32_t {
        uint32_t crc = f2fs::kF2fsSuperMagic;
        for (size_t i = 0; i < len; ++i) {
            crc ^= data[i];
            for (int b = 0; b < 8; ++b) {
                crc = (crc >> 1) ^ ((crc & 1u) ? 0xEDB88320u : 0u);
            }
        }
        return crc;
    };

    // Real Linux kernel f2fs_super_block at byte offset 1024
    {
        uint8_t* sb = img.data() + 1024;
        wrLe32(sb + 0, f2fs::kF2fsSuperMagic);
        wrLe16(sb + 4, 1);
        wrLe16(sb + 6, 16);
        wrLe32(sb + 8, 9);      // log_sectorsize
        wrLe32(sb + 12, 3);     // log_sectors_per_block
        wrLe32(sb + 16, 12);    // log_blocksize (4096)
        wrLe32(sb + 20, 9);     // log_blocks_per_seg (512)
        wrLe64(sb + 36, 2700);  // block_count
        wrLe32(sb + 48, 6);     // segment_count
        wrLe32(sb + 52, 2);     // segment_count_ckpt
        wrLe32(sb + 56, 0);     // segment_count_sit
        wrLe32(sb + 60, 2);     // segment_count_nat (2 ping-pong segments)
        wrLe32(sb + 76, 512);   // cp_blkaddr
        wrLe32(sb + 84, 1536);  // nat_blkaddr
        wrLe32(sb + 92, 2560);  // main_blkaddr
        wrLe32(sb + 96, 3);     // root_ino
        wrLe32(sb + 100, 1);    // node_ino
        wrLe32(sb + 104, 2);    // meta_ino
    }

    auto writeCheckpointPack = [&](uint32_t packStartBlk, uint64_t ver, uint8_t natBm0,
                                   uint32_t jNid, uint32_t jIno, uint32_t jBlk, bool corruptCrc) {
        uint8_t* hdr1 = img.data() + static_cast<size_t>(packStartBlk) * kBlk;
        wrLe64(hdr1 + 0, ver);           // checkpoint_ver
        wrLe32(hdr1 + 132, 0x01u | 0x04u); // CP_UMOUNT_FLAG | CP_COMPACT_SUM_FLAG
        wrLe32(hdr1 + 136, 3u);          // cp_pack_total_block_count (hdr1 + sum + hdr2)
        wrLe32(hdr1 + 140, 1u);          // cp_pack_start_sum = +1
        wrLe32(hdr1 + 156, 8u);          // sit_ver_bitmap_bytesize = 8
        wrLe32(hdr1 + 160, 64u);         // nat_ver_bitmap_bytesize = 64
        wrLe32(hdr1 + 164, 4092u);       // checksum_offset = 4092
        // nat_bitmap starts at 192 + sit_ver_bitmap_bytesize(8) = 200
        hdr1[200] = natBm0;
        uint32_t crc = f2fsTestCrc32(hdr1, 4092u);
        if (corruptCrc) crc ^= 0x12345678u;
        wrLe32(hdr1 + 4092, crc);

        // Compact summary at packStartBlk + 1: nat_journal at offset 0
        if (jNid != 0) {
            uint8_t* sum = img.data() + static_cast<size_t>(packStartBlk + 1u) * kBlk;
            wrLe16(sum + 0, 1u); // n_nats = 1
            wrLe32(sum + 2, jNid);
            sum[6] = 1;          // version
            wrLe32(sum + 7, jIno);
            wrLe32(sum + 11, jBlk);
        }

        // Tail checkpoint header copy at packStartBlk + 2
        uint8_t* hdr2 = img.data() + static_cast<size_t>(packStartBlk + 2u) * kBlk;
        std::memcpy(hdr2, hdr1, kBlk);
    };

    // cp_pack_1 @512: older ver 10, nat_bitmap bit 0 = 0 (stale NAT half 0)
    writeCheckpointPack(512, 10, 0x00u, 0, 0, 0, false);
    // cp_pack_2 @1024 (512 + 512): newer ver 25, nat_bitmap bit 0 = 1 (0x80 MSB-first -> NAT half 1 @2048!)
    // plus curseg nat_journal overriding nid 10 -> block 2580!
    writeCheckpointPack(512 + kBps, 25, 0x80u, 10, 10, 2580, false);

    // Put a WRONG root_ino in NAT half 0 (@1536) to prove ping-pong half 1 (@2048) is actually selected!
    auto setNatAt = [&](uint32_t natBaseBlk, uint32_t nid, uint32_t ino, uint32_t blkAddr) {
        uint8_t* p = img.data() + static_cast<size_t>(natBaseBlk) * kBlk + static_cast<size_t>(nid) * 9u;
        p[0] = 1;
        wrLe32(p + 1, ino);
        wrLe32(p + 5, blkAddr);
    };
    setNatAt(1536, 3, 3, 2599); // stale half 0 (empty block 2599)

    // Active NAT half 1 (@2048):
    setNatAt(2048, 3, 3, 2560);   // root dir
    setNatAt(2048, 10, 10, 2599); // stale on-disk entry for nid 10 — MUST be overridden by nat_journal -> 2580!
    setNatAt(2048, 11, 11, 2583); // double_ind.bin
    setNatAt(2048, 12, 12, 2587); // compr_sparse.bin
    setNatAt(2048, 20, 10, 2581); // single-indirect node for huge_12m.bin
    setNatAt(2048, 21, 10, 2582); // direct node under single-indirect nid 20
    setNatAt(2048, 30, 11, 2584); // double-indirect L2 node for double_ind.bin
    setNatAt(2048, 31, 11, 2585); // single-indirect L1 node under nid 30
    setNatAt(2048, 32, 11, 2586); // direct node under nid 31

    // Root dir inode @2560 -> dentry block 2561
    {
        uint8_t* root = img.data() + 2560u * kBlk;
        wrLe16(root + 0, 0x41ED);
        wrLe32(root + 8, 2);
        wrLe64(root + 16, kBlk);
        wrLe32(root + 360, 2561);
    }
    // Root dentry block @2561: huge_12m.bin (ino 10, 2 slots), double_ind.bin (ino 11, 2 slots), compr_sparse.bin (ino 12, 2 slots)
    {
        uint8_t* db = img.data() + 2561u * kBlk;
        db[0] = 0x15u; // bits 0, 2, 4
        auto addDe = [&](size_t slot, uint32_t ino, const char* nm) {
            const size_t nlen = std::strlen(nm);
            uint8_t* e = db + 30 + slot * 11;
            wrLe32(e + 4, ino);
            wrLe16(e + 8, static_cast<uint16_t>(nlen));
            e[10] = 1;
            std::memcpy(db + 2384 + slot * 8, nm, nlen);
        };
        addDe(0, 10, "huge_12m.bin");
        addDe(2, 11, "double_ind.bin");
        addDe(4, 12, "compr_sparse.bin");
    }

    // 1. huge_12m.bin @2580: 3000 blocks (12.288 MiB > 11.55 MiB!), direct & i_nid[0..1] sparse,
    //    i_nid[2] (single-indirect @offset 4060) = nid 20 -> direct node nid 21 -> data block 2600 at logical block 2959!
    {
        uint8_t* ino = img.data() + 2580u * kBlk;
        wrLe16(ino + 0, 0x81A4);
        wrLe32(ino + 8, 1);
        wrLe64(ino + 16, 2960ull * kBlk); // blocks 0..2958 sparse, block 2959 via i_nid[2] -> 2600
        wrLe32(ino + 4052 + 8, 20u);      // i_nid[2] = single-indirect nid 20
        wrLe32(img.data() + 2581u * kBlk, 21u);   // nid 20 slot 0 -> direct node nid 21
        wrLe32(img.data() + 2582u * kBlk, 2600u); // nid 21 slot 0 -> data block 2600
    }

    // 2. double_ind.bin @2583: sparse up to i_nid[4] (offset 4068) = nid 30 -> nid 31 -> nid 32 -> block 2610!
    {
        uint8_t* ino = img.data() + 2583u * kBlk;
        wrLe16(ino + 0, 0x81A4);
        wrLe32(ino + 8, 1);
        const uint64_t blocksBeforeDind = 923ull + 2ull * 1018ull + 2ull * 1018ull * 1018ull;
        wrLe64(ino + 16, (blocksBeforeDind + 1ull) * kBlk);
        wrLe32(ino + 4052 + 16, 30u); // i_nid[4] = double-indirect nid 30
        wrLe32(img.data() + 2584u * kBlk, 31u);
        wrLe32(img.data() + 2585u * kBlk, 32u);
        wrLe32(img.data() + 2586u * kBlk, 2610u);
    }

    // 3. compr_sparse.bin @2587: [2620, 0 (sparse), 0xFFFFFFFE (COMPR_ADDR), 2621]
    {
        uint8_t* ino = img.data() + 2587u * kBlk;
        wrLe16(ino + 0, 0x81A4);
        wrLe32(ino + 8, 1);
        wrLe64(ino + 16, 4ull * kBlk);
        wrLe32(ino + 360 + 0, 2620u);
        wrLe32(ino + 360 + 4, 0u);          // NULL_ADDR sparse hole
        wrLe32(ino + 360 + 8, 0xFFFFFFFEu); // Android COMPR_ADDR sentinel
        wrLe32(ino + 360 + 12, 2621u);
    }

    // Positive run with valid cp_pack_2 (ver 25 > ver 10)
    {
        DiskReader reader;
        reader.attachMemoryVolume(img);
        std::vector<FileRecord> recs;
        ASSERT_TRUE(f2fs::scanF2fsAt(reader, [&](const FileRecord& fr) { recs.push_back(fr); },
                                     nullptr, 0, reader.getDiskSize()));

        const FileRecord* huge = nullptr;
        const FileRecord* dind = nullptr;
        const FileRecord* csparse = nullptr;
        for (const auto& r : recs) {
            if (r.path == "/huge_12m.bin") huge = &r;
            if (r.path == "/double_ind.bin") dind = &r;
            if (r.path == "/compr_sparse.bin") csparse = &r;
        }

        ASSERT_NE(huge, nullptr) << "checkpoint ping-pong half 1 + nat_journal override must resolve huge_12m.bin";
        ASSERT_EQ(huge->runs.size(), 2u);
        EXPECT_EQ(huge->runs[0].startSector, UINT64_MAX);
        EXPECT_EQ(huge->runs[0].sectorCount, 2959ull * 8ull);
        EXPECT_EQ(huge->runs[1].startSector, (2600ull * kBlk) / 512u);
        EXPECT_EQ(huge->runs[1].sectorCount, 8u);

        ASSERT_NE(dind, nullptr) << "i_nid[4] double-indirect file must resolve";
        ASSERT_EQ(dind->runs.size(), 2u);
        EXPECT_EQ(dind->runs[0].startSector, UINT64_MAX);
        EXPECT_EQ(dind->runs[1].startSector, (2610ull * kBlk) / 512u);

        ASSERT_NE(csparse, nullptr);
        ASSERT_EQ(csparse->runs.size(), 3u);
        EXPECT_EQ(csparse->runs[0].startSector, (2620ull * kBlk) / 512u);
        EXPECT_EQ(csparse->runs[1].startSector, UINT64_MAX);
        EXPECT_EQ(csparse->runs[1].sectorCount, 16u); // 0 + COMPR_ADDR safely non-physical
        EXPECT_EQ(csparse->runs[2].startSector, (2621ull * kBlk) / 512u);
    }

    // Negative check: corrupt CRC in cp_pack_2 -> must fall back to cp_pack_1 (half 0, where root is empty)
    {
        std::vector<uint8_t> badImg = img;
        badImg[(512 + kBps) * kBlk + 4092] ^= 0xFFu; // corrupt cp_pack_2 header 1 CRC
        DiskReader reader;
        reader.attachMemoryVolume(std::move(badImg));
        std::vector<FileRecord> recs;
        ASSERT_TRUE(f2fs::scanF2fsAt(reader, [&](const FileRecord& fr) { recs.push_back(fr); },
                                     nullptr, 0, reader.getDiskSize()));
        bool sawHuge = false;
        for (const auto& r : recs) {
            if (r.path == "/huge_12m.bin") sawHuge = true;
        }
        EXPECT_FALSE(sawHuge) << "corrupted CRC cp_pack_2 must be rejected in favor of valid cp_pack_1";
    }
}

TEST(PhaseQModernFs, Ufs2TripleIndirectAndSparseHole) {
    // Verify UFS2 sparse run preservation (fragAddr == 0 -> UINT64_MAX) AND
    // triple-indirect ib[2] traversal.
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
    wrLe64(img.data() + sbOff + 1088, 512);  // fs_size (512 frags)
    wrLe32(img.data() + sbOff + 1372, ufs::kUfs2Magic);

    const size_t itbl = 160 * 512;
    // Root dir inode 2 -> block at frag 200
    {
        uint8_t* p = img.data() + itbl + 2 * 256;
        wrLe16(p + 0, 0x41ED);
        wrLe16(p + 2, 2);
        wrLe64(p + 16, 512);
        wrLe64(p + 112, 200);
        uint8_t* dir = img.data() + 200 * 512;
        wrLe32(dir + 0, 3);
        wrLe16(dir + 4, 512);
        dir[6] = 8;
        dir[7] = 15;
        std::memcpy(dir + 8, "sparse_tind.bin", 15);
    }

    // Inode 3: db[0]=208, db[1]=0 (sparse), db[2]=216, db[3..11]=0,
    // ib[0]=0 (512 blocks sparse), ib[1]=0 (512*512 blocks sparse),
    // ib[2]=224 (triple-indirect) -> frag 232 -> frag 240 -> data frag 248!
    const uint64_t blocksBeforeTind = 12ull + 512ull + 512ull * 512ull;
    {
        uint8_t* p = img.data() + itbl + 3 * 256;
        wrLe16(p + 0, 0x81A4);
        wrLe16(p + 2, 1);
        wrLe64(p + 16, (blocksBeforeTind + 1ull) * 4096ull);
        wrLe64(p + 112 + 0 * 8, 208ull); // db[0]
        wrLe64(p + 112 + 1 * 8, 0ull);   // db[1] sparse
        wrLe64(p + 112 + 2 * 8, 216ull); // db[2]
        wrLe64(p + 208 + 2 * 8, 224ull); // ib[2] = triple indirect L3
        wrLe64(img.data() + 224 * 512, 232ull); // L3[0] -> L2
        wrLe64(img.data() + 232 * 512, 240ull); // L2[0] -> L1
        wrLe64(img.data() + 240 * 512, 248ull); // L1[0] -> data block
    }

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::vector<FileRecord> recs;
    ASSERT_TRUE(ufs::scanUfsAt(reader, [&](const FileRecord& fr) { recs.push_back(fr); },
                               nullptr, 0, reader.getDiskSize()));

    const FileRecord* f = nullptr;
    for (const auto& r : recs) {
        if (r.path == "/sparse_tind.bin") f = &r;
    }
    ASSERT_NE(f, nullptr);
    ASSERT_EQ(f->runs.size(), 5u);
    EXPECT_EQ(f->runs[0].startSector, 208u);
    EXPECT_EQ(f->runs[1].startSector, UINT64_MAX); // db[1] sparse hole
    EXPECT_EQ(f->runs[1].byteCount, 4096u);
    EXPECT_EQ(f->runs[2].startSector, 216u);
    EXPECT_EQ(f->runs[3].startSector, UINT64_MAX); // db[3..11] + ib[0] + ib[1] sparse
    EXPECT_EQ(f->runs[4].startSector, 248u) << "triple-indirect ib[2] block must resolve";
}
