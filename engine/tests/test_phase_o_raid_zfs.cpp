#include "byteback_api.h"
#include "fs/storage_spaces.h"
#include "fs/virtual_raid.h"
#include "fs/zfs_parser.h"
#include "test_zfs_fixture.h"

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

TEST(PhaseORaidZfs, ZfsRaidz2AndRaidz3PartialLastRowExactOpenZfsHorner) {
    constexpr uint32_t kSec = 512;

    // 1) RAID-Z2 multi-row partial tail: dcols=5, nparity=2 (ndata=3), ashift=9, psize=2048
    //    => s=4 sectors, q=1 full row, r=1 partial tail sector on D0.
    //    OpenZFS zero-pads short columns D1 and D2 on row 1, so column di ALWAYS
    //    carries Q exponent (ndata - 1 - di): D0 -> 2^2 = 4, D1 -> 2^1 = 2, D2 -> 2^0 = 1.
    {
        std::vector<uint8_t> d0(1024), d1(512), d2(512);
        for (size_t i = 0; i < d0.size(); ++i) d0[i] = static_cast<uint8_t>((i * 11u + 0x21u) & 0xFFu);
        for (size_t i = 0; i < d1.size(); ++i) d1[i] = static_cast<uint8_t>((i * 17u + 0x55u) & 0xFFu);
        for (size_t i = 0; i < d2.size(); ++i) d2[i] = static_cast<uint8_t>((i * 23u + 0x99u) & 0xFFu);

        std::vector<uint8_t> P(1024, 0), Q(1024, 0);
        const uint8_t c0 = zfs::zfsGfPow2(2); // 4
        const uint8_t c1 = zfs::zfsGfPow2(1); // 2
        const uint8_t c2 = zfs::zfsGfPow2(0); // 1
        for (size_t i = 0; i < 512; ++i) {
            P[i] = static_cast<uint8_t>(d0[i] ^ d1[i] ^ d2[i]);
            Q[i] = static_cast<uint8_t>(zfs::zfsGfMul(c0, d0[i]) ^
                                        zfs::zfsGfMul(c1, d1[i]) ^
                                        zfs::zfsGfMul(c2, d2[i]));
        }
        for (size_t i = 512; i < 1024; ++i) {
            // Tail row: D1=0, D2=0 -> P = D0, Q = 2^(3-1-0)*D0 = 4*D0 (NOT 1*D0!)
            P[i] = d0[i];
            Q[i] = zfs::zfsGfMul(c0, d0[i]);
        }

        auto makeDisk = [&](const std::vector<uint8_t>& col) {
            std::vector<uint8_t> img(zfs::kDataStart + 65536, 0);
            std::memcpy(img.data() + zfs::kDataStart, col.data(), col.size());
            auto r = std::make_shared<DiskReader>();
            r->attachMemoryVolume(std::move(img), kSec);
            return r;
        };
        auto rP = makeDisk(P), rQ = makeDisk(Q), rD0 = makeDisk(d0), rD1 = makeDisk(d1), rD2 = makeDisk(d2);
        zfs::ZfsRaidzGeometry g;
        g.nparity = 2; g.dcols = 5; g.ashift = 9;
        const std::vector<uint64_t> starts(5, 0);
        std::vector<uint8_t> expected;
        expected.insert(expected.end(), d0.begin(), d0.end());
        expected.insert(expected.end(), d1.begin(), d1.end());
        expected.insert(expected.end(), d2.begin(), d2.end());

        // Case A: P + D0 lost -> Q alone rebuilds D0 across full row 0 and partial row 1!
        std::vector<uint8_t> rec;
        ASSERT_TRUE(zfs::raidzReadPhysical({nullptr, rQ.get(), nullptr, rD1.get(), rD2.get()},
                                           starts, g, 0, 2048, rec));
        EXPECT_EQ(rec, expected);

        // Case B: D0 (big column) + D2 (short column) both lost -> P+Q dual rebuild!
        rec.clear();
        ASSERT_TRUE(zfs::raidzReadPhysical({rP.get(), rQ.get(), nullptr, rD1.get(), nullptr},
                                           starts, g, 0, 2048, rec));
        EXPECT_EQ(rec, expected);
    }

    // 2) RAID-Z3 multi-row partial tail: dcols=6, nparity=3 (ndata=3), ashift=9, psize=2560
    //    => s=5 sectors, q=1 full row, r=2 partial tail sectors on D0 and D1 (D2 zero-padded).
    //    Q exponents: (4, 2, 1); R exponents: (16, 4, 1) on BOTH row 0 and row 1!
    {
        std::vector<uint8_t> d0(1024), d1(1024), d2(512);
        for (size_t i = 0; i < d0.size(); ++i) d0[i] = static_cast<uint8_t>((i * 7u + 0x13u) & 0xFFu);
        for (size_t i = 0; i < d1.size(); ++i) d1[i] = static_cast<uint8_t>((i * 19u + 0x42u) & 0xFFu);
        for (size_t i = 0; i < d2.size(); ++i) d2[i] = static_cast<uint8_t>((i * 29u + 0x87u) & 0xFFu);

        std::vector<uint8_t> P(1024, 0), Q(1024, 0), R(1024, 0);
        const uint8_t q0 = zfs::zfsGfPow2(2), q1 = zfs::zfsGfPow2(1), q2 = zfs::zfsGfPow2(0);
        const uint8_t r0 = zfs::zfsGfMul(q0, q0), r1 = zfs::zfsGfMul(q1, q1), r2 = zfs::zfsGfMul(q2, q2);
        for (size_t i = 0; i < 1024; ++i) {
            const uint8_t v0 = d0[i];
            const uint8_t v1 = d1[i];
            const uint8_t v2 = (i < 512) ? d2[i] : 0;
            P[i] = static_cast<uint8_t>(v0 ^ v1 ^ v2);
            Q[i] = static_cast<uint8_t>(zfs::zfsGfMul(q0, v0) ^ zfs::zfsGfMul(q1, v1) ^ zfs::zfsGfMul(q2, v2));
            R[i] = static_cast<uint8_t>(zfs::zfsGfMul(r0, v0) ^ zfs::zfsGfMul(r1, v1) ^ zfs::zfsGfMul(r2, v2));
        }

        auto makeDisk = [&](const std::vector<uint8_t>& col) {
            std::vector<uint8_t> img(zfs::kDataStart + 65536, 0);
            std::memcpy(img.data() + zfs::kDataStart, col.data(), col.size());
            auto r = std::make_shared<DiskReader>();
            r->attachMemoryVolume(std::move(img), kSec);
            return r;
        };
        auto mP = makeDisk(P), mQ = makeDisk(Q), mR = makeDisk(R);
        auto mD0 = makeDisk(d0), mD1 = makeDisk(d1), mD2 = makeDisk(d2);
        zfs::ZfsRaidzGeometry g;
        g.nparity = 3; g.dcols = 6; g.ashift = 9;
        const std::vector<uint64_t> starts(6, 0);
        std::vector<uint8_t> expected;
        expected.insert(expected.end(), d0.begin(), d0.end());
        expected.insert(expected.end(), d1.begin(), d1.end());
        expected.insert(expected.end(), d2.begin(), d2.end());

        // Case A: P + D0 + D1 lost -> Q + R dual erasure rebuild across both rows!
        std::vector<uint8_t> rec;
        ASSERT_TRUE(zfs::raidzReadPhysical({nullptr, mQ.get(), mR.get(), nullptr, nullptr, mD2.get()},
                                           starts, g, 0, 2560, rec));
        EXPECT_EQ(rec, expected);

        // Case B: All 3 data columns lost -> P + Q + R triple erasure rebuild!
        rec.clear();
        ASSERT_TRUE(zfs::raidzReadPhysical({mP.get(), mQ.get(), mR.get(), nullptr, nullptr, nullptr},
                                           starts, g, 0, 2560, rec));
        EXPECT_EQ(rec, expected);
    }
}

TEST(PhaseORaidZfs, ZfsRaidzAssemblyProbesGptAndOrdersByLabelGuid) {
    namespace fs = std::filesystem;
    const fs::path tmpDir = fs::temp_directory_path() / "byteback_phase_o_raidz_gpt_guid";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir);

    constexpr uint32_t kCols = 4;
    constexpr uint32_t kParity = 2;
    constexpr uint32_t kAshift = 9;
    constexpr uint64_t kPartLba = 2048; // 1 MiB GPT partition offset
    constexpr uint64_t kPartStart = kPartLba * 512ull;
    constexpr uint64_t kPartBytes = zfs::kDataStart + 65536ull;
    constexpr uint64_t kDiskBytes = kPartStart + kPartBytes;

    // Build 4 GPT disks with Solaris/Linux ZFS partition type GUID at LBA 2048.
    static const uint8_t kZfsGptGuid[16] = {
        0xC3, 0x8C, 0x89, 0x6A, 0xD2, 0x1D, 0xB2, 0x11,
        0x99, 0xA6, 0x08, 0x00, 0x20, 0x73, 0x66, 0x31,
    };
    const uint64_t leafGuids[kCols] = {0x1001ull, 0x2002ull, 0x3003ull, 0x4004ull};

    std::vector<std::vector<uint8_t>> imgs(kCols, std::vector<uint8_t>(static_cast<size_t>(kDiskBytes), 0));
    std::vector<uint8_t> payload(4096);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>((i * 41u + 9u) & 0xFFu);

    // Stripe payload at logical sector 0 inside the GPT partition (offset kPartStart).
    zfsfix::raidzStripeWrite(imgs, kParity, kCols, kAshift, kPartStart, 0, payload);

    // Build real OpenZFS vdev_tree (top-level raidz with leaf children GUIDs).
    std::vector<std::vector<uint8_t>> treeKids;
    for (uint32_t i = 0; i < kCols; ++i) {
        auto leaf = zfsfix::nvStart();
        zfsfix::nvAddStr(leaf, "type", "disk");
        zfsfix::nvAddU64(leaf, "id", i);
        zfsfix::nvAddU64(leaf, "guid", leafGuids[i]);
        zfsfix::nvFinish(leaf);
        treeKids.push_back(std::move(leaf));
    }
    auto raidzNv = zfsfix::nvStart();
    zfsfix::nvAddStr(raidzNv, "type", "raidz");
    zfsfix::nvAddU64(raidzNv, "nparity", kParity);
    zfsfix::nvAddU64(raidzNv, "id", 0);
    zfsfix::nvAddU64(raidzNv, "ashift", kAshift);
    zfsfix::nvAddArray(raidzNv, "children", treeKids);
    zfsfix::nvFinish(raidzNv);

    std::vector<std::string> paths(kCols);
    for (uint32_t i = 0; i < kCols; ++i) {
        auto& img = imgs[i];
        // Write GPT header at LBA 1 and partition entry 0 at LBA 2
        uint8_t* hdr = img.data() + 512;
        std::memcpy(hdr, "EFI PART", 8);
        wrLe64(hdr + 72, 2);
        const uint32_t nEnt = 128, eSz = 128;
        std::memcpy(hdr + 80, &nEnt, 4);
        std::memcpy(hdr + 84, &eSz, 4);
        uint8_t* ent = img.data() + 1024;
        std::memcpy(ent, kZfsGptGuid, 16);
        wrLe64(ent + 32, kPartLba);
        wrLe64(ent + 40, kPartLba + (kPartBytes / 512ull) - 1ull);

        // Write per-disk label nvlist with top-level `guid` at kPartStart + 16 KiB
        auto labelNv = zfsfix::nvStart();
        zfsfix::nvAddU64(labelNv, "pool_guid", 0xCAFEBABEull);
        zfsfix::nvAddU64(labelNv, "guid", leafGuids[i]);
        zfsfix::nvAddNvlist(labelNv, "vdev_tree", raidzNv);
        zfsfix::nvFinish(labelNv);
        std::memcpy(img.data() + kPartStart + 16 * 1024, labelNv.data(), labelNv.size());

        const fs::path p = tmpDir / ("disk" + std::to_string(i) + ".img");
        std::ofstream f(p, std::ios::binary);
        f.write(reinterpret_cast<const char*>(img.data()), static_cast<std::streamsize>(img.size()));
        paths[i] = p.u8string();
    }

    // 1) Shuffled order: {disk2, disk0, disk3, disk1} -> GUID ordering must restore {0, 1, 2, 3}
    std::string err;
    auto vol = zfs::assembleZfsRaidzFromEvidencePaths({paths[2], paths[0], paths[3], paths[1]}, err);
    ASSERT_NE(vol, nullptr) << err;
    const auto got = vol->read(static_cast<size_t>(zfs::kDataStart), payload.size());
    EXPECT_EQ(got, payload);

    // 2) Shuffled + degraded (2 disks absent, raidz2 tolerates 2 missing!)
    auto degVol = zfs::assembleZfsRaidzFromEvidencePaths({paths[3], paths[0]}, err);
    ASSERT_NE(degVol, nullptr) << err;
    const auto degGot = degVol->read(static_cast<size_t>(zfs::kDataStart), payload.size());
    EXPECT_EQ(degGot, payload);

    fs::remove_all(tmpDir, ec);
}
