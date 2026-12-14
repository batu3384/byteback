#include "byteback_api.h"
#include "fs/storage_spaces.h"
#include "fs/virtual_raid.h"
#include "fs/zfs_parser.h"

#include <gtest/gtest.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

using namespace byteback;

namespace {

void wrBe16(uint8_t* p, uint16_t v) { p[0] = (v >> 8) & 0xFF; p[1] = v & 0xFF; }
void wrBe32(uint8_t* p, uint32_t v) {
    p[0] = (v >> 24) & 0xFF; p[1] = (v >> 16) & 0xFF;
    p[2] = (v >> 8) & 0xFF; p[3] = v & 0xFF;
}
void wrBe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (56 - i * 8)) & 0xFF);
}
void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
}

} // namespace

TEST(PhaseORaidZfs, Raid4NormalDegradedAndReverseParity) {
    constexpr size_t kBlk = 512;
    constexpr size_t kStripes = 4;
    constexpr size_t kDiskBytes = kBlk * kStripes;
    // 4-disk RAID-4: disks 0,1,2 = data, disk 3 = dedicated parity
    std::vector<uint8_t> logical(kBlk * 3 * kStripes);
    for (size_t i = 0; i < logical.size(); ++i) logical[i] = static_cast<uint8_t>((i * 13 + 7) & 0xFF);

    std::vector<std::vector<uint8_t>> disks(4, std::vector<uint8_t>(kDiskBytes, 0));
    for (size_t s = 0; s < kStripes; ++s) {
        for (size_t d = 0; d < 3; ++d) {
            const uint8_t* src = logical.data() + (s * 3 + d) * kBlk;
            std::memcpy(disks[d].data() + s * kBlk, src, kBlk);
            for (size_t b = 0; b < kBlk; ++b) disks[3][s * kBlk + b] ^= src[b];
        }
    }

    auto raid = VirtualRaid::fromImages(RaidLevel::RAID4, disks, kBlk);
    EXPECT_EQ(raid.capacity(), logical.size());
    EXPECT_EQ(raid.read(0, logical.size()), logical);

    // Fail data disk 1 -> XOR rebuild from disks 0, 2, 3 must match byte-for-byte
    raid.fail_disk(1);
    EXPECT_EQ(raid.read(0, logical.size()), logical);

    // Reverse RAID-4: parity on disk 0, data blocks reversed within each stripe
    std::vector<std::vector<uint8_t>> revDisks(4, std::vector<uint8_t>(kDiskBytes, 0));
    for (size_t s = 0; s < kStripes; ++s) {
        for (size_t lb = 0; lb < 3; ++lb) {
            const size_t physDataSlot = 2 - lb; // reversed
            const size_t physDisk = 1 + physDataSlot; // disk 0 is parity
            const uint8_t* src = logical.data() + (s * 3 + lb) * kBlk;
            std::memcpy(revDisks[physDisk].data() + s * kBlk, src, kBlk);
            for (size_t b = 0; b < kBlk; ++b) revDisks[0][s * kBlk + b] ^= src[b];
        }
    }
    auto revRaid = VirtualRaid::fromImages(RaidLevel::RAID4, revDisks, kBlk);
    revRaid.setReverseLayout(true);
    EXPECT_EQ(revRaid.read(0, logical.size()), logical);
    revRaid.fail_disk(2);
    EXPECT_EQ(revRaid.read(0, logical.size()), logical);
}

TEST(PhaseORaidZfs, Raid5CustomParityDelayAndReverseUriAssembly) {
    namespace fs = std::filesystem;
    constexpr size_t kBlk = 512;
    constexpr size_t kStripes = 6; // 3 pairs with delay=2
    constexpr size_t kDiskBytes = kBlk * kStripes;
    std::vector<uint8_t> logical(kBlk * 2 * kStripes);
    for (size_t i = 0; i < logical.size(); ++i) logical[i] = static_cast<uint8_t>((i * 29 + 3) & 0xFF);

    // Build 3-disk RAID-5 with delay=2 and reverse=1
    std::vector<std::vector<uint8_t>> disks(3, std::vector<uint8_t>(kDiskBytes, 0));
    for (size_t s = 0; s < kStripes; ++s) {
        const size_t rot = s / 2;
        const size_t pDisk = raid_layout::raid5ParityDisk(rot, 3, raid_layout::Raid5Algorithm::LeftAsymmetric);
        for (size_t lb = 0; lb < 2; ++lb) {
            const size_t revSlot = 1 - lb;
            const size_t dDisk = raid_layout::raid5DataDisk(rot, static_cast<uint32_t>(revSlot), 3,
                                                            raid_layout::Raid5Algorithm::LeftAsymmetric);
            const uint8_t* src = logical.data() + (s * 2 + lb) * kBlk;
            std::memcpy(disks[dDisk].data() + s * kBlk, src, kBlk);
            for (size_t b = 0; b < kBlk; ++b) disks[pDisk][s * kBlk + b] ^= src[b];
        }
    }

    auto raid = VirtualRaid::fromImages(RaidLevel::RAID5, disks, kBlk);
    raid.setParityDelay(2);
    raid.setReverseLayout(true);
    EXPECT_EQ(raid.read(0, logical.size()), logical);
    raid.fail_disk(0);
    EXPECT_EQ(raid.read(0, logical.size()), logical);

    // End-to-end URI test with delay=2;reverse=1 via bb_detect_encryption (assembles RAID)
    const fs::path tmpDir = fs::temp_directory_path() / "byteback_phase_o_raid_uri";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir);
    std::string uri = "raid:level=2;stripe=512;offset=0;algorithm=0;delay=2;reverse=1;order=0,1,2";
    for (size_t i = 0; i < 3; ++i) {
        const fs::path p = tmpDir / ("d" + std::to_string(i) + ".img");
        std::ofstream f(p, std::ios::binary);
        f.write(reinterpret_cast<const char*>(disks[i].data()), static_cast<std::streamsize>(disks[i].size()));
        uri += "|" + p.u8string();
    }
    EXPECT_EQ(bb_detect_encryption(uri.c_str()), BB_ENCRYPTION_NONE) << bb_last_error();
    fs::remove_all(tmpDir, ec);
}

TEST(PhaseORaidZfs, ZfsMultiVdevPoolVolumeAndNativeEncryptionDetection) {
    namespace fs = std::filesystem;
    const fs::path tmpDir = fs::temp_directory_path() / "byteback_phase_o_zfs";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir);

    // Create 2 synthetic ZFS vdev images; vdev0 holds a valid uberblock with BP_IS_ENCRYPTED rootbp
    const size_t imgSz = static_cast<size_t>(zfs::kDataStart) + 65536;
    std::vector<uint8_t> img0(imgSz, 0), img1(imgSz, 0);
    const std::string tag1 = "VDEV1_PAYLOAD_MARKER";
    std::memcpy(img1.data() + zfs::kDataStart, tag1.data(), tag1.size());

    // Place a valid uberblock at L0 + 128 KiB (offset 131072) with magic 0x00BAB10C and encrypted rootbp
    uint8_t* ub = img0.data() + zfs::kUberblockRingOff;
    wrLe64(ub + 0, zfs::kUberblockMagic);
    wrLe64(ub + 8, 5000);   // version
    wrLe64(ub + 16, 42);    // txg
    wrLe64(ub + 32, 1700000000ull); // timestamp
    // rootbp @+40: set BP_IS_ENCRYPTED (bit 61 of blk_prop @+48)
    wrLe64(ub + 40 + 48, (1ull << 61));

    const fs::path p0 = tmpDir / "vdev0.img";
    const fs::path p1 = tmpDir / "vdev1.img";
    {
        std::ofstream f(p0, std::ios::binary);
        f.write(reinterpret_cast<const char*>(img0.data()), static_cast<std::streamsize>(img0.size()));
    }
    {
        std::ofstream f(p1, std::ios::binary);
        f.write(reinterpret_cast<const char*>(img1.data()), static_cast<std::streamsize>(img1.size()));
    }

    // 1. Multi-vdev assembly via assembleZfsPoolFromEvidencePaths
    std::string err;
    auto vol = zfs::assembleZfsPoolFromEvidencePaths({p0.u8string(), p1.u8string()}, err);
    ASSERT_NE(vol, nullptr) << err;
    auto poolVol = std::dynamic_pointer_cast<zfs::ZfsPoolVolume>(vol);
    ASSERT_NE(poolVol, nullptr);
    ASSERT_EQ(poolVol->vdevSources().size(), 2u);
    const uint64_t base1 = poolVol->vdevLinearBase(1);
    EXPECT_EQ(base1, imgSz);
    const auto readBack = poolVol->read(static_cast<size_t>(base1 + zfs::kDataStart), tag1.size());
    EXPECT_EQ(std::string(readBack.begin(), readBack.end()), tag1);

    // 2. Public C ABI bb_detect_encryption detects BB_ENCRYPTION_ZFS_NATIVE on both single-vdev and zfs: multi-vdev
    EXPECT_EQ(bb_detect_encryption(p0.u8string().c_str()), BB_ENCRYPTION_ZFS_NATIVE);
    const std::string zfsUri = "zfs:" + p0.u8string() + "|" + p1.u8string();
    EXPECT_EQ(bb_detect_encryption(zfsUri.c_str()), BB_ENCRYPTION_ZFS_NATIVE);

    // 3. ZFS secret parsing supports raw hex, ccm: prefix, and passphrase PBKDF2
    const uint8_t salt[8] = {1,2,3,4,5,6,7,8};
    zfs::ZfsCryptoKey kHex, kCcm, kPass;
    EXPECT_TRUE(zfs::parseZfsSecretToKey("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", salt, kHex));
    EXPECT_EQ(kHex.key.size(), 32u);
    EXPECT_FALSE(kHex.useCcm);
    EXPECT_TRUE(zfs::parseZfsSecretToKey("ccm:00112233445566778899aabbccddeeff", salt, kCcm));
    EXPECT_EQ(kCcm.key.size(), 16u);
    EXPECT_TRUE(kCcm.useCcm);
    EXPECT_TRUE(zfs::parseZfsSecretToKey("iters=1000:my-zfs-pass", salt, kPass));
    EXPECT_EQ(kPass.key.size(), 32u);

    fs::remove_all(tmpDir, ec);
}
