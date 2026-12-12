// Synthetic RAID-Z1 three-child pool fixture: same MOS-chain shape as the
// single-vdev fixture but every block striped through raidzStripeWrite, so
// the scan path must translate stripes to reach anything at all.

#pragma once

#include "test_zfs_fixture.h"
#include "fs/zfs_parser.h"

#include <cstring>
#include <vector>

namespace byteback {
namespace zfsfix {

struct RaidzPool {
    std::vector<std::vector<uint8_t>> imgs; // 3 children, 8 MiB each
    std::string fileContent;
    uint64_t txg = 5;
};

inline RaidzPool buildRaidzPool() {
    RaidzPool rp;
    rp.imgs.assign(3, std::vector<uint8_t>(8 * 1024 * 1024, 0));
    rp.fileContent = "raidz content survives stripe translation";
    while (rp.fileContent.size() < 900) rp.fileContent += " x";

    constexpr uint32_t kParity = 1, kCols = 3, kAsh = 9;
    // logical raidz-space allocator in 512-byte sectors; blocks are 4 KiB.
    uint64_t nextSec = 0;
    auto allocSec = [&](uint64_t) {
        // Row-aligned stride: every block starts at b multiple of dcols
        // (f=0) and each 4K block then occupies disjoint 2048-byte
        // extents per child. Dense packing would physically overlap
        // because the raidz logical->physical mapping is not linear
        // across rows for mixed-size blocks.
        const uint64_t at = nextSec;
        nextSec += 12;
        return at;
    };
    auto writeBlock = [&](uint64_t logicalSec, const std::vector<uint8_t>& bytes) {
        raidzStripeWrite(rp.imgs, kParity, kCols, kAsh, 0, logicalSec, bytes);
    };
    auto writeZap = [&](uint64_t logicalSec, std::vector<uint8_t> zap) {
        writeBlock(logicalSec, zap);
    };

    // blkptr encoder: vdev id 0 is the raidz top-level vdev; offsets stay in
    // 512-byte units of the logical raidz space.
    auto bpOf = [&](uint64_t logicalSec, uint64_t lsize, uint8_t compress,
                    uint8_t type, uint8_t level, uint8_t out[128]) {
        encodeBlkptr(out, 0, logicalSec, lsize, lsize, lsize, compress, 0, type, level);
    };

    // ---- file payload: one 4K block, striped --------------------------------
    std::vector<uint8_t> fileBytes(4096, 0);
    std::memcpy(fileBytes.data(), rp.fileContent.data(), rp.fileContent.size());
    const uint64_t fileSec = allocSec(8);
    writeBlock(fileSec, fileBytes);

    // ---- ZPL object array: 1 master, 2 rootdir, 3 hello.txt -------------------
    std::vector<uint8_t> zplArray(8 * 512, 0); // full 4K block — psize must match the stripe write
    uint8_t bp[1][128];

    const uint64_t masterZapSec = allocSec(8);
    const uint64_t rootDirZapSec = allocSec(8);

    // obj 3: hello.txt — single blkptr so the SA bonus fits beside it
    // (64-byte core + 1 * 128 blkptr + 272 SA <= 512-byte dnode slot).
    {
        uint8_t fileBonus[320];
        buildSaBonus(fileBonus, rp.fileContent.size(), 0100644, 1, 2, 1700000000, 1700000000);
        uint8_t fbps[1][128];
        bpOf(fileSec, 4096, 0, 19, 0, fbps[0]);
        buildDnode(zplArray.data() + 3 * 512, 19, 1, 1, 17, 8, 17, 0, fbps, 1, fileBonus, 272);
    }
    // obj 2: rootdir zap dnode
    {
        bpOf(rootDirZapSec, 4096, 0, 20, 0, bp[0]);
        uint8_t dirBonus[320];
        buildSaBonus(dirBonus, 0, 040755, 2, 2, 1700000000, 1700000000);
        buildDnode(zplArray.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, dirBonus, 272);
    }
    // obj 1: master zap dnode
    bpOf(masterZapSec, 4096, 0, 20, 0, bp[0]);
    buildDnode(zplArray.data() + 1 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, nullptr, 0);

    const uint64_t zplArraySec = allocSec(8);
    writeBlock(zplArraySec, zplArray);

    writeZap(rootDirZapSec, buildMicroZap(4096, {{"hello.txt", 3}}));
    writeZap(masterZapSec, buildMicroZap(4096, {{"ROOT", 2}}));

    // ---- ZPL objset ------------------------------------------------------------
    std::vector<uint8_t> zplObjset(2048, 0);
    bpOf(zplArraySec, 4096, 0, 10, 0, bp[0]);
    buildDnode(zplObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    const uint64_t zplObjsetSec = allocSec(8);
    writeBlock(zplObjsetSec, zplObjset);

    // ---- MOS chain ---------------------------------------------------------------
    const uint64_t mosDirZapSec = allocSec(8);
    writeZap(mosDirZapSec, buildMicroZap(4096, {{"root_dataset", 2}}));

    std::vector<uint8_t> mosArray(8 * 512, 0);
    // obj 0: object directory zap — type 1 DMU_OT_OBJECT_DIRECTORY
    bpOf(mosDirZapSec, 4096, 0, 1, 0, bp[0]);
    buildDnode(mosArray.data(), 1, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    {
        uint8_t dirBonus[64] = {};
        le64w(dirBonus + 8, 3); // dd_head_dataset_obj = 3
        uint8_t zeroBps[1][128] = {};
        buildDnode(mosArray.data() + 2 * 512, 12, 1, 1, 12, 8, 17, 0, zeroBps, 1, dirBonus, 64);
    }
    {
        uint8_t dsBonus[272] = {};
        uint8_t zplbp[128];
        bpOf(zplObjsetSec, 2048, 0, 11, 0, zplbp);
        std::memcpy(dsBonus + 120, zplbp, 128);
        uint8_t zeroBps[1][128] = {};
        buildDnode(mosArray.data() + 3 * 512, 16, 1, 1, 16, 8, 17, 0, zeroBps, 1, dsBonus, 272);
    }
    const uint64_t mosArraySec = allocSec(8);
    writeBlock(mosArraySec, mosArray);

    std::vector<uint8_t> mosObjset(2048, 0);
    bpOf(mosArraySec, 4096, 0, 10, 0, bp[0]);
    buildDnode(mosObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    const uint64_t mosObjsetSec = allocSec(8);
    writeBlock(mosObjsetSec, mosObjset);

    // ---- vdev labels on every child ----------------------------------------------
    std::vector<std::vector<uint8_t>> treeKids;
    for (int i = 0; i < 3; ++i) {
        auto leaf = nvStart();
        nvAddStr(leaf, "type", "disk");
        nvAddU64(leaf, "id", static_cast<uint64_t>(i));
        nvAddU64(leaf, "guid", 100 + i);
        nvAddU64(leaf, "ashift", 9);
        nvFinish(leaf);
        treeKids.push_back(leaf);
    }
    auto raidzNv = nvStart();
    nvAddStr(raidzNv, "type", "raidz");
    nvAddU64(raidzNv, "nparity", 1);
    nvAddU64(raidzNv, "id", 0);
    nvAddArray(raidzNv, "children", treeKids);
    nvFinish(raidzNv);
    auto treeNv = nvStart();
    nvAddStr(treeNv, "type", "root");
    nvAddArray(treeNv, "children", {raidzNv});
    nvFinish(treeNv);
    auto labelNv = nvStart();
    nvAddU64(labelNv, "pool_guid", 0xAA55);
    nvAddNvlist(labelNv, "vdev_tree", treeNv);
    nvFinish(labelNv);

    uint8_t mosRootBp[128];
    bpOf(mosObjsetSec, 2048, 0, 11, 0, mosRootBp);

    for (int c = 0; c < 3; ++c) {
        auto& img = rp.imgs[c];
        std::memcpy(img.data() + 16 * 1024, labelNv.data(), labelNv.size());
        std::vector<uint8_t> ub(1024, 0);
        le64w(ub.data(), 0x00BAB10CULL);
        le64w(ub.data() + 8, 1); // version
        le64w(ub.data() + 16, rp.txg);
        le64w(ub.data() + 32, 1700000000);
        std::memcpy(ub.data() + 40, mosRootBp, 128);
        std::memcpy(img.data() + 128 * 1024, ub.data(), ub.size());
    }
    return rp;
}

} // namespace zfsfix
} // namespace byteback
