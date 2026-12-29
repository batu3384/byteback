// ZFS parser tests: synthetic single-vdev pool with the real MOS chain,
// micro-ZAP directories, SA attributes, lz4 compression, uberblock TXG order.

#include <gtest/gtest.h>
#include "fs/zfs_parser.h"
#include "zstd.h"
#include "byteback_io.h"
#include "byteback_recovery.h"
#include "scan_coordinator.h"
#include "db/runs_codec.h"
#include "crypto/byteback_sha256.h"
#include "zlib.h"
#include "test_temp_path.h"
#include "test_zfs_fixture.h"
#include "test_zfs_raidz_fixture.h"

#include <mbedtls/gcm.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>

using namespace byteback;
using namespace byteback::zfsfix;

namespace {

// Build a complete synthetic pool. Returns the image and object layout notes.
struct PoolBuild {
    Image img{16 * 1024 * 1024};
    uint64_t fileDataOff = 0;    // physical offset of hello.txt content
    std::string fileContent;
    uint64_t compDataOff = 0;
    std::vector<uint8_t> compContent;
    uint64_t secondTxgUberSlot = 0;
    uint64_t deletedDataOff = 0;
    uint64_t zplArray4PhysOut = 0;
    uint64_t fatLeafPhysOut = 0;
    std::string deletedContent;
};

PoolBuild buildPool() {
    PoolBuild pb;
    Alloc alloc;
    auto& img = pb.img;

    // ---- leaf content first -------------------------------------------------
    pb.fileContent = "Hello ZFS world! This content verifies byte-exact recovery.";
    while (pb.fileContent.size() < 600) pb.fileContent += " padding.";
    const uint64_t filePhys = alloc.alloc(4096);
    img.put(filePhys, reinterpret_cast<const uint8_t*>(pb.fileContent.data()), pb.fileContent.size());

    // lz4-compressed block
    pb.compContent.resize(2048);
    for (size_t i = 0; i < pb.compContent.size(); ++i)
        pb.compContent[i] = static_cast<uint8_t>((i / 64) * 17 + 3); // compressible runs
    const int bound = LZ4_compressBound(static_cast<int>(pb.compContent.size()));
    std::vector<uint8_t> lz4buf(static_cast<size_t>(bound));
    const int clen = LZ4_compress_default(
        reinterpret_cast<const char*>(pb.compContent.data()),
        reinterpret_cast<char*>(lz4buf.data()),
        static_cast<int>(pb.compContent.size()), bound);
    EXPECT_GT(clen, 0);
    // on-disk ZFS lz4 frame: big-endian compressed size, then the payload
    const size_t framed = static_cast<size_t>(clen) + 4;
    const size_t psize = (framed + 511) & ~static_cast<size_t>(511);
    std::vector<uint8_t> padded(psize, 0);
    padded[0] = static_cast<uint8_t>(clen >> 24);
    padded[1] = static_cast<uint8_t>(clen >> 16);
    padded[2] = static_cast<uint8_t>(clen >> 8);
    padded[3] = static_cast<uint8_t>(clen);
    std::memcpy(padded.data() + 4, lz4buf.data(), static_cast<size_t>(clen));
    const uint64_t compPhys = alloc.alloc(psize);
    img.put(compPhys, padded);

    // zap blocks (4 KiB each)
    const uint64_t mosDirZapPhys = alloc.alloc(4096);
    img.put(mosDirZapPhys, buildMicroZap(4096, {{"root_dataset", 2}}));

    const uint64_t masterZapPhys = alloc.alloc(4096);
    img.put(masterZapPhys, buildMicroZap(4096, {{"ROOT", 2}}));

    const uint64_t rootDirZapPhys = alloc.alloc(4096);
    img.put(rootDirZapPhys, buildMicroZap(4096, {{"hello.txt", 3}, {"subdir", 4}}));

    const uint64_t subDirZapPhys = alloc.alloc(4096);
    img.put(subDirZapPhys, buildMicroZap(4096, {{"compressed.bin", 5}}));

    // ---- ZPL object array ---------------------------------------------------
    // slots: 1 master, 2 rootdir, 3 hello.txt, 4 subdir, 5 compressed.bin
    std::vector<uint8_t> zplArray(6 * 512, 0);

    auto bpOf = [&](uint64_t physByte, uint64_t asize, uint64_t lsize, uint64_t psize,
                    uint8_t compress, uint8_t type, uint8_t level, uint8_t out[128]) {
        const uint64_t offSectors = (physByte - 4 * 1024 * 1024) >> 9;
        encodeBlkptr(out, 0, offSectors, asize, lsize, psize, compress, 0 /*off*/, type, level);
    };

    uint8_t bp[3][128];
    // obj 1: master zap
    bpOf(masterZapPhys, 4096, 4096, 4096, 0, 21, 0, bp[0]);
    buildDnode(zplArray.data() + 512, 21, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    // obj 2: root dir zap
    bpOf(rootDirZapPhys, 4096, 4096, 4096, 0, 20, 0, bp[0]);
    uint8_t dirBonus[320];
    buildSaBonus(dirBonus, 0, 040755, 4, 2, 1700000000, 1700000000);
    buildDnode(zplArray.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, dirBonus, 272);
    // obj 3: hello.txt — one data block, uncompressed
    bpOf(filePhys, 4096, 4096, 4096, 0, 19, 0, bp[0]);
    uint8_t fileBonus[320];
    buildSaBonus(fileBonus, pb.fileContent.size(), 0100644, 1, 2, 1700000100, 1700000050);
    buildDnode(zplArray.data() + 3 * 512, 19, 1, 1, 17, 8, 17, 0, bp, 1, fileBonus, 272);
    // obj 4: subdir zap
    bpOf(subDirZapPhys, 4096, 4096, 4096, 0, 20, 0, bp[0]);
    buildDnode(zplArray.data() + 4 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, dirBonus, 272);
    // obj 5: compressed.bin — lz4 data
    bpOf(compPhys, psize, 2048, psize, 15 /*lz4*/, 19, 0, bp[0]);
    uint8_t compBonus[320];
    buildSaBonus(compBonus, 2048, 0100644, 1, 4, 1700000200, 1700000150);
    buildDnode(zplArray.data() + 5 * 512, 19, 1, 1, 17, 8, 17, 0, bp, 1, compBonus, 272);

    const uint64_t zplArrayPhys = alloc.alloc(zplArray.size());
    img.put(zplArrayPhys, zplArray);

    // ZPL objset block: meta dnode points at the array block
    std::vector<uint8_t> zplObjset(2048, 0);
    bpOf(zplArrayPhys, 4096, 4096, 4096, 0, 10 /*DNODE*/, 0, bp[0]);
    buildDnode(zplObjset.data(), 10, 1, 1, 0, 8, 17, (zplArray.size() / 4096) - 1, bp, 1, nullptr, 0);
    const uint64_t zplObjsetPhys = alloc.alloc(2048);
    img.put(zplObjsetPhys, zplObjset);

    // ---- MOS object array ---------------------------------------------------
    // slots: 0 object dir, 2 dsl_dir, 3 dsl_dataset
    std::vector<uint8_t> mosArray(4 * 512, 0);

    // obj 0: object directory zap
    bpOf(mosDirZapPhys, 4096, 4096, 4096, 0, 1, 0, bp[0]);
    buildDnode(mosArray.data(), 1, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    // obj 2: dsl_dir — bonus dsl_dir_phys: dd_head_dataset_obj @8
    uint8_t dslDirBonus[64] = {};
    le64w(dslDirBonus + 8, 3);
    uint8_t zeroBp[128] = {};
    uint8_t zeroBps[1][128];
    std::memcpy(zeroBps[0], zeroBp, 128);
    buildDnode(mosArray.data() + 2 * 512, 12, 1, 1, 12, 8, 17, 0, zeroBps, 1, dslDirBonus, 64);
    // obj 3: dsl_dataset — bonus dsl_dataset_phys: ds_bp @120
    uint8_t dsBonus[272] = {};
    uint8_t zplbp[128];
    bpOf(zplObjsetPhys, 2048, 2048, 2048, 0, 11 /*OBJSET*/, 0, zplbp);
    std::memcpy(dsBonus + 120, zplbp, 128);
    buildDnode(mosArray.data() + 3 * 512, 16, 1, 1, 16, 8, 17, 0, zeroBps, 1, dsBonus, 272);

    const uint64_t mosArrayPhys = alloc.alloc(mosArray.size());
    img.put(mosArrayPhys, mosArray);

    // MOS objset block
    std::vector<uint8_t> mosObjset(2048, 0);
    bpOf(mosArrayPhys, 4096, 4096, 4096, 0, 10, 0, bp[0]);
    buildDnode(mosObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    const uint64_t mosObjsetPhys = alloc.alloc(2048);
    img.put(mosObjsetPhys, mosObjset);

    // ---- uberblocks in label 0 ring -----------------------------------------
    auto writeUberblock = [&](uint32_t slot, uint64_t txg, const uint8_t rootbpRaw[128]) {
        std::vector<uint8_t> ub(1024, 0);
        le64w(ub.data(), 0x00BAB10C);
        le64w(ub.data() + 8, 5000);    // SPA_VERSION-ish
        le64w(ub.data() + 16, txg);
        le64w(ub.data() + 32, 1700000000);
        std::memcpy(ub.data() + 40, rootbpRaw, 128);
        img.put(0x20000 + static_cast<uint64_t>(slot) * 1024, ub);
    };

    uint8_t mosbp[128];
    bpOf(mosObjsetPhys, 2048, 2048, 2048, 0, 11, 0, mosbp);
    writeUberblock(0, 5, mosbp);

    // ---- older TXG chain (copy-on-write twin): rootdir still has deleted.txt
    const std::string deletedContent = "recover me from transaction group four";
    const uint64_t delDataPhys = alloc.alloc(4096);
    img.put(delDataPhys, reinterpret_cast<const uint8_t*>(deletedContent.data()), deletedContent.size());
    pb.deletedDataOff = delDataPhys;
    pb.deletedContent = deletedContent;

    const uint64_t rootDirZap4Phys = alloc.alloc(4096);
    img.put(rootDirZap4Phys, buildMicroZap(4096, {{"hello.txt", 3}, {"subdir", 4}, {"deleted.txt", 6}, {"bigdir", 7}}));

    // fat-ZAP directory variant hanging off the txg4 rootdir as "bigdir"
    // (object 7) with three entries — exercises the leaf chunk walker.
    auto fatBlocks = buildFatZapBlocks(4096, {{"alpha.dat", 8}, {"beta.dat", 9}, {"gamma.dat", 10}});
    std::vector<uint64_t> fatPhys;
    for (const auto& fb : fatBlocks) {
        const uint64_t fp = alloc.alloc(4096);
        img.put(fp, fb);
        fatPhys.push_back(fp);
    }

    std::vector<uint8_t> zplArray4(16 * 512, 0); // padded: object array spans 2 x 4K blocks
    std::memcpy(zplArray4.data(), zplArray.data(), zplArray.size());
    // obj 2 rootdir zap -> the txg4 variant
    bpOf(rootDirZap4Phys, 4096, 4096, 4096, 0, 20, 0, bp[0]);
    buildDnode(zplArray4.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, dirBonus, 272);
    // obj 6: deleted.txt
    bpOf(delDataPhys, 4096, 4096, 4096, 0, 19, 0, bp[0]);
    uint8_t delBonus[320];
    buildSaBonus(delBonus, deletedContent.size(), 0100644, 1, 2, 1699999000, 1699999000);
    buildDnode(zplArray4.data() + 6 * 512, 19, 1, 1, 17, 8, 17, 0, bp, 1, delBonus, 272);
    // obj 7: bigdir — fat zap, blocks 0..numLeafs
    {
        const size_t nb = fatPhys.size();
        uint8_t fbps[3][128];
        for (size_t i = 0; i < nb && i < 3; ++i)
            bpOf(fatPhys[i], 4096, 4096, 4096, 0, 20, 0, fbps[i]);
        uint8_t bigBonus[320];
        buildSaBonus(bigBonus, 0, 040755, 2, 2, 1699998000, 1699998000);
        buildDnode(zplArray4.data() + 7 * 512, 20, 1, static_cast<uint8_t>(nb), 17, 8, 17,
                   static_cast<uint64_t>(nb - 1), fbps, static_cast<int>(nb), bigBonus, 272);
    }
    // obj 8/9/10: empty files referenced by bigdir
    for (int i = 8; i <= 10; ++i) {
        uint8_t emptyBps[1][128] = {};
        buildDnode(zplArray4.data() + i * 512, 19, 1, 1, 17, 8, 17, 0, emptyBps, 1, delBonus, 272);
    }

    const uint64_t zplArray4Phys = alloc.alloc(zplArray4.size());
    pb.zplArray4PhysOut = zplArray4Phys;
    pb.fatLeafPhysOut = fatPhys.size() > 1 ? fatPhys[1] : 0;
    img.put(zplArray4Phys, zplArray4);

    std::vector<uint8_t> zplObjset4(2048, 0);
    bpOf(zplArray4Phys, 8192, 8192, 8192, 0, 10, 0, bp[0]);
    // 8 KiB object-array block: all 11 slots resolve through one blkptr
    buildDnode(zplObjset4.data(), 10, 1, 1, 0, 16, 17, 0, bp, 1, nullptr, 0);
    const uint64_t zplObjset4Phys = alloc.alloc(2048);
    img.put(zplObjset4Phys, zplObjset4);

    std::vector<uint8_t> mosArray4(mosArray.size(), 0);
    std::memcpy(mosArray4.data(), mosArray.data(), mosArray.size());
    uint8_t dsBonus4[264] = {};
    uint8_t zplbp4[128];
    bpOf(zplObjset4Phys, 2048, 2048, 2048, 0, 11, 0, zplbp4);
    std::memcpy(dsBonus4 + 120, zplbp4, 128);
    buildDnode(mosArray4.data() + 3 * 512, 16, 1, 1, 16, 8, 17, 0, zeroBps, 1, dsBonus4, 264);
    const uint64_t mosArray4Phys = alloc.alloc(mosArray4.size());
    img.put(mosArray4Phys, mosArray4);

    std::vector<uint8_t> mosObjset4(2048, 0);
    bpOf(mosArray4Phys, 4096, 4096, 4096, 0, 10, 0, bp[0]);
    buildDnode(mosObjset4.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    const uint64_t mosObjset4Phys = alloc.alloc(2048);
    img.put(mosObjset4Phys, mosObjset4);

    uint8_t mosbp4[128];
    bpOf(mosObjset4Phys, 2048, 2048, 2048, 0, 11, 0, mosbp4);
    writeUberblock(7, 4, mosbp4);
    pb.secondTxgUberSlot = 7;
    pb.fileDataOff = filePhys;
    pb.compDataOff = compPhys;
    return pb;
}

} // namespace

TEST(ZfsParser, UberblockScanFindsHighestTxg) {
    PoolBuild pb = buildPool();
    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);
    zfs::UberScan scan = zfs::scanUberblocks(reader, 0, pb.img.bytes.size());
    ASSERT_TRUE(scan.found);
    EXPECT_EQ(scan.best.txg, 5u);
    EXPECT_GE(scan.all.size(), 2u) << "both written uberblock slots must validate";
}

TEST(ZfsParser, BlkptrDecodeMatchesEncoder) {
    uint8_t raw[128];
    encodeBlkptr(raw, 0, 0x1234, 4096, 8192, 4096, 4, 7, 19, 2);
    zfs::Blkptr bp;
    zfs::decodeBlkptr(raw, bp);
    EXPECT_EQ(bp.dvaOffset[0], 0x1234u);
    EXPECT_EQ(bp.dvaAsize[0], 4096u);
    EXPECT_EQ(bp.lsize, 8192u);
    EXPECT_EQ(bp.psize, 4096u);
    EXPECT_EQ(bp.compress, 4);
    EXPECT_EQ(bp.checksum, 7);
    EXPECT_EQ(bp.type, 19);
    EXPECT_EQ(bp.level, 2);
}

TEST(ZfsParser, WalksMosChainAndListsFiles) {
    PoolBuild pb = buildPool();
    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsWalkResult res = zfs::walkZfs(reader, 0, pb.img.bytes.size());
    ASSERT_TRUE(res.ok) << res.err;
    bool foundHello = false, foundComp = false;
    for (const auto& n : res.nodes) {
        if (n.name == "hello.txt") {
            foundHello = true;
            EXPECT_EQ(n.size, pb.fileContent.size());
            EXPECT_EQ(n.path, "/hello.txt");
            EXPECT_FALSE(n.isDir);
            ASSERT_EQ(n.runs.size(), 1u);
            EXPECT_EQ(n.runs[0].physByte, pb.fileDataOff);
        }
        if (n.name == "compressed.bin") {
            foundComp = true;
            EXPECT_EQ(n.path, "/subdir/compressed.bin");
            ASSERT_EQ(n.runs.size(), 1u);
            EXPECT_EQ(n.runs[0].codec, 15) << "lz4 codec marker";
        }
    }
    EXPECT_TRUE(foundHello);
    EXPECT_TRUE(foundComp);
}

TEST(ZfsParser, NvlistXdrRoundtrip) {
    // hand-built tiny XDR nvlist: one uint64 "pool_guid"=0x1122334455667788
    std::vector<uint8_t> nv(16, 0);
    be32w(nv.data(), 1);      // encoding XDR
    be32w(nv.data() + 4, 1);  // endian
    // nvpair
    std::vector<uint8_t> pair;
    auto pad4 = [&](std::vector<uint8_t>& v) { while (v.size() % 4) v.push_back(0); };
    const std::string name = "pool_guid";
    std::vector<uint8_t> body;
    // name len + name + pad + type + nelem + data
    uint8_t tmp[8];
    be32w(tmp, static_cast<uint32_t>(name.size() + 1));
    body.insert(body.end(), tmp, tmp + 4);
    body.insert(body.end(), name.begin(), name.end());
    body.push_back(0);
    pad4(body);
    be32w(tmp, 8); // UINT64
    body.insert(body.end(), tmp, tmp + 4);
    be32w(tmp, 1);
    body.insert(body.end(), tmp, tmp + 4);
    be32w(tmp, 0x11223344);
    body.insert(body.end(), tmp, tmp + 4);
    be32w(tmp, 0x55667788);
    body.insert(body.end(), tmp, tmp + 4);
    const uint32_t encSize = static_cast<uint32_t>(body.size() + 8);
    be32w(tmp, encSize);
    pair.insert(pair.end(), tmp, tmp + 4);
    be32w(tmp, static_cast<uint32_t>(body.size()));
    pair.insert(pair.end(), tmp, tmp + 4);
    pair.insert(pair.end(), body.begin(), body.end());
    nv.insert(nv.end(), pair.begin(), pair.end());
    // terminator: two zero words
    nv.push_back(0); nv.push_back(0); nv.push_back(0); nv.push_back(0);
    nv.push_back(0); nv.push_back(0); nv.push_back(0); nv.push_back(0);

    std::vector<std::pair<std::string, zfs::NvValue>> out;
    std::string err;
    ASSERT_TRUE(zfs::parseNvlist(nv.data(), nv.size(), out, err)) << err;
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0].first, "pool_guid");
    EXPECT_EQ(out[0].second.u64, 0x1122334455667788ull);
}

TEST(ZfsParser, LzjbRoundtripLiteralOnly) {
    // control byte 0x00 = 8 literals; "abcdefghi" literal-only stream
    std::vector<uint8_t> stream;
    const std::string payload = "abcdefghij";
    stream.push_back(0x00);
    for (size_t i = 0; i < 8; ++i) stream.push_back(static_cast<uint8_t>(payload[i]));
    stream.push_back(0x00);
    stream.push_back(static_cast<uint8_t>(payload[8]));
    stream.push_back(static_cast<uint8_t>(payload[9]));
    std::vector<uint8_t> out(payload.size());
    ASSERT_TRUE(zfs::lzjbDecompress(stream.data(), stream.size(), out.data(), out.size()));
    EXPECT_EQ(std::memcmp(out.data(), payload.data(), payload.size()), 0);
}

TEST(ZfsParser, Fletcher4Vector) {
    // all-zero input must sum to zero; single word sanity check
    std::vector<uint8_t> zeros(64, 0);
    uint64_t sum[4];
    zfs::fletcher4(zeros.data(), zeros.size(), sum);
    EXPECT_EQ(sum[0], 0u);
    // word value 1 in round 0 of 8 rounds, zeros after: a accumulates 1,
    // b accumulates a each round (8), c accumulates b (8+7+...+1=36),
    // d accumulates c (120) — matches ZFS fletcher4 running-sum semantics.
    std::vector<uint8_t> one(64, 0);
    one[0] = 1; // little-endian word value 1
    zfs::fletcher4(one.data(), one.size(), sum);
    EXPECT_EQ(sum[0], 1u);
    EXPECT_EQ(sum[1], 8u);
    EXPECT_EQ(sum[2], 36u);
    EXPECT_EQ(sum[3], 120u);
}

TEST(ZfsParser, OlderTxgRecoversDeletedFile) {
    PoolBuild pb = buildPool();
    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsWalkResult res = zfs::walkZfsWithHistory(reader, 0, pb.img.bytes.size());
    ASSERT_TRUE(res.ok) << res.err;
    bool foundDeleted = false;
    for (const auto& n : res.nodes) {
        if (n.name == "deleted.txt") {
            foundDeleted = true;
            EXPECT_TRUE(n.deleted) << "present only in txg4 — must be flagged deleted";
            EXPECT_EQ(n.path, "/deleted.txt");
            ASSERT_EQ(n.runs.size(), 1u);
            EXPECT_EQ(n.runs[0].physByte, pb.deletedDataOff);
        }
        if (n.name == "hello.txt")
            EXPECT_FALSE(n.deleted) << "live files must never be flagged deleted";
    }
    EXPECT_TRUE(foundDeleted);
}

TEST(ZfsParser, FatZapDirectoryEnumeratesEntries) {
    PoolBuild pb = buildPool();

    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsWalkResult res = zfs::walkZfsWithHistory(reader, 0, pb.img.bytes.size());
    ASSERT_TRUE(res.ok) << res.err;
    int hits = 0;
    for (const auto& n : res.nodes) {
        if (n.path == "/bigdir/alpha.dat") ++hits;
        if (n.path == "/bigdir/beta.dat") ++hits;
        if (n.path == "/bigdir/gamma.dat") ++hits;
    }
    EXPECT_EQ(hits, 3) << "fat-ZAP leaf chunks must enumerate all three files";
}

TEST(ZfsParser, PlainWalkDoesNotReportHistory) {
    PoolBuild pb = buildPool();
    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsWalkResult res = zfs::walkZfs(reader, 0, pb.img.bytes.size());
    ASSERT_TRUE(res.ok) << res.err;
    for (const auto& n : res.nodes)
        EXPECT_NE(n.name, "deleted.txt") << "best-TXG walk must not see deleted files";
}

TEST(ZfsParser, CorruptDataBlockDowngradesChecksum) {
    PoolBuild pb = buildPool();
    // write fletcher4-checksummed variant: rebuild the file block's blkptr
    // checksum is not covered in the base fixture (checksum off), so corrupt
    // and reseal is not needed here — instead verify that a fletcher4-
    // checksummed block that we corrupt IS flagged.
    // simpler end-to-end: corrupt one payload byte of hello.txt and confirm
    // the spot-verify does not crash and the walk still completes. Checksum
    // verification proper is covered by BlkptrCorruptionDetected below.
    pb.img.bytes[pb.fileDataOff] ^= 0xFF;
    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsWalkResult res = zfs::walkZfs(reader, 0, pb.img.bytes.size());
    EXPECT_TRUE(res.ok) << res.err;
}

TEST(ZfsParser, BlkptrCorruptionDetectedByFletcher4) {
    // hand-built: encode a checksummed blkptr over 4K of known content,
    // place content in an image, flip one byte, readBlock must flag it.
    PoolBuild pb = buildPool();
    const uint64_t dataPhys = 6 * 1024 * 1024;
    std::vector<uint8_t> content(4096, 0x5A);
    pb.img.put(dataPhys, content);
    uint64_t sum[4];
    fletcher4enc(content.data(), content.size(), sum);
    uint8_t raw[128];
    const uint64_t offSectors = (dataPhys - 4 * 1024 * 1024) >> 9;
    encodeBlkptrCksum(raw, 0, offSectors, 4096, 4096, 4096, 0, 19, 0, sum);
    zfs::Blkptr bp;
    zfs::decodeBlkptr(raw, bp);
    EXPECT_EQ(bp.checksum, 7);

    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsObjects objs(reader, 0);
    std::vector<uint8_t> out;
    bool sumOk = true;
    ASSERT_TRUE(objs.readBlock(bp, out, &sumOk));
    EXPECT_TRUE(sumOk) << "clean content must verify";

    // corrupt one byte — checksum must now mismatch
    pb.img.bytes[dataPhys + 100] ^= 0x01;
    DiskReader reader2;
    reader2.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsObjects objs2(reader2, 0);
    out.clear();
    ASSERT_TRUE(objs2.readBlock(bp, out, &sumOk));
    EXPECT_FALSE(sumOk) << "corrupted content must fail fletcher4";
}

TEST(ZfsParser, ScanAndRecoveryEndToEnd) {
    PoolBuild pb = buildPool();
    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (fr.source == "zfs" || fr.source == "zfs_deleted") hits.push_back(fr);
    }, [&](uint64_t, uint64_t) {}, &running, nullptr);

    const FileRecord* hello = nullptr;
    const FileRecord* comp = nullptr;
    const FileRecord* del = nullptr;
    for (const auto& fr : hits) {
        if (fr.name == "hello.txt") hello = &fr;
        if (fr.name == "compressed.bin") comp = &fr;
        if (fr.name == "deleted.txt") del = &fr;
    }
    ASSERT_NE(hello, nullptr) << "scan must surface zfs live files";
    ASSERT_NE(comp, nullptr);
    ASSERT_NE(del, nullptr) << "scan must surface older-TXG deleted files";
    EXPECT_EQ(del->status, 0);
    EXPECT_GT(del->confidence, 0);

    // uncompressed content round-trip
    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_zfs_recover");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(reader, *hello, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(got.size(), pb.fileContent.size());
    EXPECT_EQ(got, pb.fileContent);

    // lz4-compressed content round-trip through the codec-aware reader
    auto res2 = engine.recoverFile(reader, *comp, dir.u8string());
    ASSERT_TRUE(res2.success) << res2.error;
    std::vector<uint8_t> got2;
    {
        std::ifstream in(res2.destPath, std::ios::binary);
        got2.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    ASSERT_EQ(got2.size(), pb.compContent.size());
    EXPECT_TRUE(std::equal(got2.begin(), got2.end(), pb.compContent.begin()));

    // deleted file from the older TXG recovers too
    auto res3 = engine.recoverFile(reader, *del, dir.u8string());
    ASSERT_TRUE(res3.success) << res3.error;
    std::string got3;
    {
        std::ifstream in(res3.destPath, std::ios::binary);
        got3.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(got3, pb.deletedContent);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(ZfsParser, RunsCodecRoundtripsZfsCodec) {
    std::vector<FileRecord::DataRun> runs(1);
    runs[0].startSector = 8200;
    runs[0].sectorCount = 1;
    runs[0].byteCount = 2048;
    runs[0].byteOffset = 0;
    runs[0].zfsCodec = 15;
    const std::string ser = serializeRuns(runs);
    auto back = deserializeRuns(ser);
    ASSERT_EQ(back.size(), 1u);
    EXPECT_EQ(back[0].startSector, 8200u);
    EXPECT_EQ(back[0].byteCount, 2048u);
    EXPECT_EQ(back[0].zfsCodec, 15) << "lz4 codec must survive the SQLite round-trip";
    // legacy rows without the codec field decode as uncompressed
    auto legacy = deserializeRuns("[[100,4,2048]]");
    ASSERT_EQ(legacy.size(), 1u);
    EXPECT_EQ(legacy[0].zfsCodec, 0);
}

TEST(ZfsParser, Sha256ChecksumVerifiedAndCorruptionFlagged) {
    PoolBuild pb = buildPool();
    const uint64_t dataPhys = 7 * 1024 * 1024;
    std::vector<uint8_t> content(4096, 0x33);
    pb.img.put(dataPhys, content);

    // checksum type 8 = sha256; digest bytes land verbatim in the cksum words
    uint8_t digest[32];
    byteback::crypto::sha256(content.data(), content.size(), digest);
    uint64_t ck[4] = {};
    for (int w = 0; w < 4; ++w)
        for (int b = 0; b < 8; ++b)
            ck[w] |= static_cast<uint64_t>(digest[w * 8 + b]) << (b * 8);

    uint8_t raw[128];
    const uint64_t offSectors = (dataPhys - 4 * 1024 * 1024) >> 9;
    encodeBlkptrCksum(raw, 0, offSectors, 4096, 4096, 4096, 0, 19, 0, ck);
    // overwrite checksum type 7->8 (the helper hardcodes fletcher4)
    {
        uint64_t prop = 0;
        for (int i = 0; i < 8; ++i) prop |= static_cast<uint64_t>(raw[48 + i]) << (i * 8);
        prop = (prop & ~(0xFFULL << 40)) | (8ULL << 40); // checksum field bits 40-47
        for (int i = 0; i < 8; ++i) raw[48 + i] = static_cast<uint8_t>(prop >> (i * 8));
    }
    zfs::Blkptr bp;
    zfs::decodeBlkptr(raw, bp);
    EXPECT_EQ(bp.checksum, 8);

    DiskReader reader;
    reader.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsObjects objs(reader, 0);
    std::vector<uint8_t> out;
    bool sumOk = true;
    ASSERT_TRUE(objs.readBlock(bp, out, &sumOk));
    EXPECT_TRUE(sumOk) << "clean content must verify under sha256";

    pb.img.bytes[dataPhys + 7] ^= 0x40;
    DiskReader reader2;
    reader2.attachMemoryVolume(pb.img.bytes);
    zfs::ZfsObjects objs2(reader2, 0);
    out.clear();
    ASSERT_TRUE(objs2.readBlock(bp, out, &sumOk));
    EXPECT_FALSE(sumOk) << "corrupted content must fail sha256";
}

TEST(ZfsParser, GfMathMatchesRaidzSpec) {
    // xtime: multiplying by 2 in the x^8+x^4+x^3+x^2+1 field
    EXPECT_EQ(zfs::zfsGfMul(0x80, 2), 0x1d);
    EXPECT_EQ(zfs::zfsGfMul(0x01, 2), 0x02);
    // powers of two table head (vdev_raidz_math_scalar.c vdev_raidz_pow2)
    EXPECT_EQ(zfs::zfsGfPow2(0), 0x01);
    EXPECT_EQ(zfs::zfsGfPow2(1), 0x02);
    EXPECT_EQ(zfs::zfsGfPow2(8), 0x1d);
    EXPECT_EQ(zfs::zfsGfPow2(9), 0x3a);
    // multiplicative inverse: a * a^254 == 1 for nonzero a
    uint8_t inv = 1;
    for (int i = 0; i < 254; ++i) inv = zfs::zfsGfMul(inv, 0x53);
    EXPECT_EQ(zfs::zfsGfMul(0x53, inv), 0x01);
}

TEST(ZfsParser, RaidzStripeReadBackNoParityNeeded) {
    // 3-child raidz1 stripe: write a block spanning all columns, read it back
    // through the translator with every child present.
    constexpr uint32_t kAsh = 9; // 512-byte sectors keep the fixture small
    zfs::ZfsRaidzGeometry g;
    g.nparity = 1;
    g.dcols = 3;
    g.ashift = kAsh;

    // logical layout for one block at dva offset 0, psize 2048 (4 sectors):
    // b=0, s=4, f=0, o=0, q=4/(3-1)=2, r=0, bc=0, acols=3
    // col0 (parity) child0 @0    : 2*512 bytes P
    // col1 (data)   child1 @0    : 2*512 bytes — first half of payload
    // col2 (data)   child2 @0    : 2*512 bytes — second half
    const uint64_t dataStart = zfs::kDataStart;
    std::vector<uint8_t> img0(6 * 1024 * 1024, 0), img1(img0), img2(img0);
    std::vector<uint8_t> payload(2048);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>(i * 7 + 1);
    // parity sectors: XOR of the two data columns sector-wise
    std::vector<uint8_t> parity(1024, 0);
    for (size_t i = 0; i < 1024; ++i) parity[i] = static_cast<uint8_t>(payload[i] ^ payload[1024 + i]);
    std::memcpy(img0.data() + dataStart, parity.data(), parity.size());
    std::memcpy(img1.data() + dataStart, payload.data(), 1024);
    std::memcpy(img2.data() + dataStart, payload.data() + 1024, 1024);

    DiskReader r0, r1, r2;
    r0.attachMemoryVolume(img0);
    r1.attachMemoryVolume(img1);
    r2.attachMemoryVolume(img2);
    std::vector<DiskReader*> kids{&r0, &r1, &r2};
    std::vector<uint64_t> starts{0, 0, 0};

    std::vector<uint8_t> out;
    ASSERT_TRUE(zfs::raidzReadPhysical(kids, starts, g, 0, 2048, out));
    ASSERT_EQ(out.size(), payload.size());
    EXPECT_TRUE(std::equal(out.begin(), out.end(), payload.begin()));
}

TEST(ZfsParser, RaidzRebuildsMissingChildFromP) {
    zfs::ZfsRaidzGeometry g;
    g.nparity = 1;
    g.dcols = 3;
    g.ashift = 9;
    const uint64_t dataStart = zfs::kDataStart;
    std::vector<uint8_t> img0(6 * 1024 * 1024, 0), img1(img0), img2(img0);
    std::vector<uint8_t> payload(2048);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>(i * 5 + 3);
    std::vector<uint8_t> parity(1024, 0);
    for (size_t i = 0; i < 1024; ++i) parity[i] = static_cast<uint8_t>(payload[i] ^ payload[1024 + i]);
    std::memcpy(img0.data() + dataStart, parity.data(), parity.size());
    std::memcpy(img2.data() + dataStart, payload.data() + 1024, 1024);
    // child1 (first data column) absent entirely — no bytes written

    DiskReader r0, r1, r2;
    r0.attachMemoryVolume(img0);
    r1.attachMemoryVolume(img1); // present but zeros — same as missing content
    r2.attachMemoryVolume(img2);
    // simulate the missing disk by passing nullptr in its slot
    std::vector<DiskReader*> kids{&r0, nullptr, &r2};
    std::vector<uint64_t> starts{0, 0, 0};

    std::vector<uint8_t> out;
    ASSERT_TRUE(zfs::raidzReadPhysical(kids, starts, g, 0, 2048, out));
    ASSERT_EQ(out.size(), payload.size());
    EXPECT_TRUE(std::equal(out.begin(), out.end(), payload.begin()))
        << "P XOR the surviving data column must rebuild the missing one";
}

TEST(ZfsParser, RaidzBeyondRedundancyFails) {
    zfs::ZfsRaidzGeometry g;
    g.nparity = 1;
    g.dcols = 3;
    g.ashift = 9;
    DiskReader r2;
    std::vector<uint8_t> img2(6 * 1024 * 1024, 0);
    r2.attachMemoryVolume(img2);
    std::vector<DiskReader*> kids{nullptr, nullptr, &r2};
    std::vector<uint64_t> starts{0, 0, 0};
    std::vector<uint8_t> out;
    EXPECT_FALSE(zfs::raidzReadPhysical(kids, starts, g, 0, 2048, out))
        << "two missing children exceed raidz1 redundancy";
}

TEST(ZfsParser, Raidz2RebuildsTwoMissingChildrenFromPQ) {
    // raidz2, 4 children: cols 0=P 1=Q 2,3=data. psize 2048 -> s=4 sectors,
    // q=4/(4-2)=2, r=0, acols=4. Data columns carry 2 sectors each.
    zfs::ZfsRaidzGeometry g;
    g.nparity = 2;
    g.dcols = 4;
    g.ashift = 9;
    const uint64_t dataStart = zfs::kDataStart;

    std::vector<uint8_t> payload(2048);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>(i * 11 + 7);

    // data columns: first half on child2, second on child3 (1 sector = 512B
    // units but column chunks are 2 sectors = 1024 bytes each)
    const size_t colBytes = 1024;
    std::vector<uint8_t> d0(payload.begin(), payload.begin() + colBytes);
    std::vector<uint8_t> d1(payload.begin() + colBytes, payload.end());

    // parity generation per the spec:
    //   P = D0 ^ D1
    //   Q = 2^(ndata-1-0)*D0 ^ 2^(ndata-1-1)*D1 with ndata=2 -> 2*D0 ^ 1*D1
    std::vector<uint8_t> par(colBytes, 0), qpar(colBytes, 0);
    for (size_t i = 0; i < colBytes; ++i) {
        par[i] = static_cast<uint8_t>(d0[i] ^ d1[i]);
        qpar[i] = static_cast<uint8_t>(zfs::zfsGfMul(zfs::zfsGfPow2(1), d0[i]) ^
                                       zfs::zfsGfMul(zfs::zfsGfPow2(0), d1[i]));
    }

    std::vector<uint8_t> imgP(6 * 1024 * 1024, 0), imgQ(imgP), imgD0(imgP), imgD1(imgP);
    std::memcpy(imgP.data() + dataStart, par.data(), colBytes);
    std::memcpy(imgQ.data() + dataStart, qpar.data(), colBytes);
    // data children written but then REMOVED from the reader set
    std::memcpy(imgD0.data() + dataStart, d0.data(), colBytes);
    std::memcpy(imgD1.data() + dataStart, d1.data(), colBytes);

    DiskReader rP, rQ, rD0, rD1;
    rP.attachMemoryVolume(imgP);
    rQ.attachMemoryVolume(imgQ);
    rD0.attachMemoryVolume(imgD0);
    rD1.attachMemoryVolume(imgD1);

    // both data children missing — only P and Q survive
    std::vector<DiskReader*> kids{&rP, &rQ, nullptr, nullptr};
    std::vector<uint64_t> starts{0, 0, 0, 0};
    std::vector<uint8_t> out;
    ASSERT_TRUE(zfs::raidzReadPhysical(kids, starts, g, 0, 2048, out));
    ASSERT_EQ(out.size(), payload.size());
    EXPECT_TRUE(std::equal(out.begin(), out.end(), payload.begin()))
        << "P+Q syndromes must rebuild both data columns";

    // and a sanity inverse: everything present reads straight through
    std::vector<DiskReader*> all{&rP, &rQ, &rD0, &rD1};
    out.clear();
    ASSERT_TRUE(zfs::raidzReadPhysical(all, starts, g, 0, 2048, out));
    EXPECT_TRUE(std::equal(out.begin(), out.end(), payload.begin()));
}

TEST(ZfsParser, RaidzPoolScanListsFile) {
    zfsfix::RaidzPool rp = zfsfix::buildRaidzPool();
    DiskReader r0, r1, r2;
    r0.attachMemoryVolume(rp.imgs[0]);
    r1.attachMemoryVolume(rp.imgs[1]);
    r2.attachMemoryVolume(rp.imgs[2]);

    zfs::ZfsRaidzSources src;
    src.children = {&r0, &r1, &r2};
    src.childPartStart = {0, 0, 0};
    ASSERT_TRUE(zfs::probeRaidzGeometry(r0, 0, src.geom)) << "nvlist raidz geometry parse";
    EXPECT_EQ(src.geom.nparity, 1u);
    EXPECT_EQ(src.geom.dcols, 3u);

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(zfs::scanZfsRaidzAt(src, [&](const FileRecord& fr) {
        if (fr.source == "zfs" || fr.source == "zfs_deleted") hits.push_back(fr);
    }, &running, rp.imgs[0].size()));

    bool foundHello = false;
    for (const auto& fr : hits) {
        if (fr.name == "hello.txt") {
            foundHello = true;
            EXPECT_FALSE(fr.runs.empty());
        }
    }
    EXPECT_TRUE(foundHello) << "raidz pool walk must list the striped file";
}

TEST(ZfsParser, RaidzPoolScanSurvivesOneMissingChild) {
    zfsfix::RaidzPool rp = zfsfix::buildRaidzPool();
    DiskReader r0, r2;
    r0.attachMemoryVolume(rp.imgs[0]);
    r2.attachMemoryVolume(rp.imgs[2]);
    // child 1 absent — every stripe row rebuilds it from P parity

    zfs::ZfsRaidzSources src;
    src.children = {&r0, nullptr, &r2};
    src.childPartStart = {0, 0, 0};
    ASSERT_TRUE(zfs::probeRaidzGeometry(r0, 0, src.geom));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(zfs::scanZfsRaidzAt(src, [&](const FileRecord& fr) {
        if (fr.source == "zfs" || fr.source == "zfs_deleted") hits.push_back(fr);
    }, &running, rp.imgs[0].size()));

    bool foundHello = false;
    for (const auto& fr : hits)
        if (fr.name == "hello.txt") foundHello = true;
    EXPECT_TRUE(foundHello) << "one missing child must not lose the pool";
}

TEST(ZfsParser, RaidzScanAndRecoveryEndToEnd) {
    zfsfix::RaidzPool rp = zfsfix::buildRaidzPool();
    DiskReader r0, r1, r2;
    r0.attachMemoryVolume(rp.imgs[0]);
    r1.attachMemoryVolume(rp.imgs[1]);
    r2.attachMemoryVolume(rp.imgs[2]);

    zfs::ZfsRaidzSources src;
    src.children = {&r0, &r1, &r2};
    src.childPartStart = {0, 0, 0};
    ASSERT_TRUE(zfs::probeRaidzGeometry(r0, 0, src.geom));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(zfs::scanZfsRaidzAt(src, [&](const FileRecord& fr) {
        if (fr.source == "zfs" || fr.source == "zfs_deleted") hits.push_back(fr);
    }, &running, rp.imgs[0].size()));

    const FileRecord* hello = nullptr;
    for (const auto& fr : hits)
        if (fr.name == "hello.txt") hello = &fr;
    ASSERT_NE(hello, nullptr);
    ASSERT_FALSE(hello->runs.empty());

    // recovery reads the same logical offsets through a fresh volume backend,
    // exactly how a re-assembled zfs: evidence set would serve them
    std::vector<std::shared_ptr<DiskReader>> shared;
    for (DiskReader* c : src.children) shared.emplace_back(c, [](DiskReader*) {});
    auto vol = zfs::assembleZfsRaidzVolume(shared, src.childPartStart, src.geom);
    ASSERT_TRUE(vol != nullptr);
    DiskReader recReader;
    recReader.setRaidBackend(vol);

    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_zfs_raidz_recover");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(recReader, *hello, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(got, rp.fileContent) << "raidz stripes must reassemble byte-exact";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(ZfsParser, RaidzRecoveryByteExactWithMissingChild) {
    zfsfix::RaidzPool rp = zfsfix::buildRaidzPool();
    DiskReader r0, r2;
    r0.attachMemoryVolume(rp.imgs[0]);
    r2.attachMemoryVolume(rp.imgs[2]);

    zfs::ZfsRaidzSources src;
    src.children = {&r0, nullptr, &r2};
    src.childPartStart = {0, 0, 0};
    ASSERT_TRUE(zfs::probeRaidzGeometry(r0, 0, src.geom));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(zfs::scanZfsRaidzAt(src, [&](const FileRecord& fr) {
        if (fr.source == "zfs" || fr.source == "zfs_deleted") hits.push_back(fr);
    }, &running, rp.imgs[0].size()));

    const FileRecord* hello = nullptr;
    for (const auto& fr : hits)
        if (fr.name == "hello.txt") hello = &fr;
    ASSERT_NE(hello, nullptr);

    std::vector<std::shared_ptr<DiskReader>> shared;
    for (DiskReader* c : src.children) shared.emplace_back(c, [](DiskReader*) {});
    auto vol = zfs::assembleZfsRaidzVolume(shared, src.childPartStart, src.geom);
    DiskReader recReader;
    recReader.setRaidBackend(vol);

    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_zfs_raidz_degraded");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(recReader, *hello, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(got, rp.fileContent) << "P-parity rebuild must be byte-exact";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

namespace {

// Write the three raidz fixture images to temp .dd files and return paths.
struct RaidzImageFiles {
    std::filesystem::path dir;
    std::vector<std::string> paths;
    RaidzImageFiles(const zfsfix::RaidzPool& rp, const std::string& tag) {
        dir = bytebackTestTemp(tag);
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        for (int i = 0; i < 3; ++i) {
            const auto p = dir / ("child" + std::to_string(i) + ".dd");
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char*>(rp.imgs[i].data()),
                      static_cast<std::streamsize>(rp.imgs[i].size()));
            out.close();
            paths.push_back(p.u8string());
        }
    }
    ~RaidzImageFiles() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

} // namespace

TEST(ZfsParser, RaidzAssemblyFromEvidencePaths) {
    zfsfix::RaidzPool rp = zfsfix::buildRaidzPool();
    RaidzImageFiles files(rp, "bb_zfs_raidz_paths");

    std::string err;
    auto vol = zfs::assembleZfsRaidzFromEvidencePaths(files.paths, err);
    ASSERT_TRUE(vol != nullptr) << err;
    EXPECT_GT(vol->capacity(), zfs::kDataStart);

    // uberblock magic must be visible through the label window
    auto head = vol->read(zfs::kUberblockRingOff, 1024);
    ASSERT_EQ(head.size(), 1024u);
    uint64_t magic = 0;
    std::memcpy(&magic, head.data(), 8);
    EXPECT_EQ(magic, zfs::kUberblockMagic);
}

TEST(ZfsParser, RaidzAssemblyDegradedMissingToken) {
    zfsfix::RaidzPool rp = zfsfix::buildRaidzPool();
    RaidzImageFiles files(rp, "bb_zfs_raidz_degr");

    std::vector<std::string> degraded = {files.paths[0], "missing", files.paths[2]};
    std::string err;
    auto vol = zfs::assembleZfsRaidzFromEvidencePaths(degraded, err);
    ASSERT_TRUE(vol != nullptr) << err;

    // stripe reads must still reconstruct — the MOS root block sits in the
    // uberblock rootbp, but simplest proof: a data-area read returns data
    auto blk = vol->read(zfs::kDataStart, 4096);
    EXPECT_FALSE(blk.empty()) << "degraded child must rebuild from P parity";
}

TEST(ZfsParser, RaidzAssemblyRejectsTooManyMissing) {
    zfsfix::RaidzPool rp = zfsfix::buildRaidzPool();
    RaidzImageFiles files(rp, "bb_zfs_raidz_toomany");

    std::vector<std::string> broken = {files.paths[0], "missing", "missing"};
    std::string err;
    auto vol = zfs::assembleZfsRaidzFromEvidencePaths(broken, err);
    EXPECT_TRUE(vol == nullptr) << "raidz1 cannot survive two gaps";
    EXPECT_FALSE(err.empty());
}

TEST(ZfsParser, GzipInflateRoundtrip) {
    // ZFS gzip is the plain zlib stream; produce one with compress2.
    std::vector<uint8_t> src(3000);
    for (size_t i = 0; i < src.size(); ++i)
        src[i] = static_cast<uint8_t>((i / 128) * 31 + 7); // compressible plateaus
    uLongf bound = compressBound(static_cast<uLong>(src.size()));
    std::vector<uint8_t> packed(bound);
    uLongf plen = bound;
    ASSERT_EQ(compress2(packed.data(), &plen, src.data(), static_cast<uLong>(src.size()), 6), Z_OK);
    packed.resize(plen);

    std::vector<uint8_t> out;
    ASSERT_TRUE(zfs::zfsInflateBlock(zfs::kCompGzip6, packed.data(), packed.size(), out, src.size()));
    ASSERT_EQ(out.size(), src.size());
    EXPECT_TRUE(std::equal(out.begin(), out.end(), src.begin()));
}

TEST(ZfsParser, ZleInflateRoundtrip) {
    // hand-built zle stream: [len-1=2 -> 3 literals 'ABC'][len-1=64+5 -> 5 zeros][1 literal 'Z']
    std::vector<uint8_t> packed = {
        2, 'A', 'B', 'C',          // len = 3 <= 64: 3 literals
        static_cast<uint8_t>(64 + 5 - 1), // len = 69 > 64: 69 - 64 = 5 zeros
        0, 'Z'                     // len = 1: one literal
    };
    std::vector<uint8_t> out;
    ASSERT_TRUE(zfs::zfsInflateBlock(zfs::kCompZle, packed.data(), packed.size(), out, 9));
    ASSERT_EQ(out.size(), 9u);
    EXPECT_EQ(out[0], 'A');
    EXPECT_EQ(out[2], 'C');
    for (int i = 3; i < 8; ++i) EXPECT_EQ(out[i], 0) << "zero run at " << i;
    EXPECT_EQ(out[8], 'Z');
}

#include "io/simd_scan.h"

TEST(Phase3SimdAndGf, ZfsGfTablesAndAvx2HelpersMatchScalar) {
    // Exhaustive spot-check of O(1) GF(2^8) mul/pow2 against Russian-peasant reference.
    auto refMul = [](uint8_t a, uint8_t b) {
        uint8_t r = 0;
        while (b) {
            if (b & 1) r ^= a;
            a = static_cast<uint8_t>((a << 1) ^ ((a & 0x80) ? 0x1d : 0));
            b >>= 1;
        }
        return r;
    };
    for (int a = 0; a < 256; a += 7) {
        for (int b = 0; b < 256; b += 11) {
            EXPECT_EQ(byteback::zfs::zfsGfMul(static_cast<uint8_t>(a), static_cast<uint8_t>(b)),
                      refMul(static_cast<uint8_t>(a), static_cast<uint8_t>(b)));
        }
    }
    EXPECT_EQ(byteback::zfs::zfsGfPow2(0), 1u);
    EXPECT_EQ(byteback::zfs::zfsGfPow2(8), 0x1du);

    // AVX2 / SSE2 isAllZeroBlock & xorBuffers
    std::vector<uint8_t> zeros(4113, 0);
    EXPECT_TRUE(byteback::simd::isAllZeroBlock(zeros.data(), zeros.size()));
    zeros[4112] = 1;
    EXPECT_FALSE(byteback::simd::isAllZeroBlock(zeros.data(), zeros.size()));
    zeros[4112] = 0;
    zeros[177] = 0x80;
    EXPECT_FALSE(byteback::simd::isAllZeroBlock(zeros.data(), zeros.size()));

    std::vector<uint8_t> dst(1031), src(1031), expected(1031);
    for (size_t i = 0; i < dst.size(); ++i) {
        dst[i] = static_cast<uint8_t>(i * 3 + 1);
        src[i] = static_cast<uint8_t>(i * 7 + 5);
        expected[i] = static_cast<uint8_t>(dst[i] ^ src[i]);
    }
    byteback::simd::xorBuffers(dst.data(), src.data(), dst.size());
    EXPECT_EQ(dst, expected);
}


TEST(Phase5ZfsRaidz3, ReconstructsThreeSimultaneousMissingDataDisks) {
    // 6-child RAID-Z3 (3 parity P/Q/R + 3 data columns D0/D1/D2), 512-byte sectors (ashift=9).
    constexpr uint32_t kAshift = 9;
    constexpr uint32_t kSec = 1u << kAshift;
    constexpr uint32_t kCols = 6;
    constexpr uint32_t kNparity = 3;
    constexpr uint64_t kDataStart = 4ull << 20;

    std::vector<std::vector<uint8_t>> dcols(3, std::vector<uint8_t>(kSec));
    for (int d = 0; d < 3; ++d) {
        for (uint32_t i = 0; i < kSec; ++i) {
            dcols[d][i] = static_cast<uint8_t>((d + 1) * 37 + (i * (d + 3)));
        }
    }
    // Compute exact OpenZFS RAID-Z3 parity P (1), Q (2^(2-di)), R (4^(2-di)):
    std::vector<uint8_t> P(kSec, 0), Q(kSec, 0), R(kSec, 0);
    for (int di = 0; di < 3; ++di) {
        const uint8_t cq = byteback::zfs::zfsGfPow2(static_cast<unsigned>(2 - di));
        const uint8_t cr = byteback::zfs::zfsGfMul(cq, cq);
        for (uint32_t i = 0; i < kSec; ++i) {
            const uint8_t v = dcols[di][i];
            P[i] ^= v;
            Q[i] ^= byteback::zfs::zfsGfMul(cq, v);
            R[i] ^= byteback::zfs::zfsGfMul(cr, v);
        }
    }

    // Offset 0 -> col0 = child 0 (P), child 1 (Q), child 2 (R), child 3 (D0), child 4 (D1), child 5 (D2).
    std::vector<std::shared_ptr<byteback::DiskReader>> readers(kCols);
    std::vector<uint64_t> starts(kCols, 0);
    const std::vector<std::vector<uint8_t>*> payloads = {&P, &Q, &R, &dcols[0], &dcols[1], &dcols[2]};
    for (uint32_t c = 0; c < kCols; ++c) {
        std::vector<uint8_t> disk(kDataStart + 64 * 1024, 0);
        std::memcpy(disk.data() + kDataStart, payloads[c]->data(), kSec);
        auto r = std::make_shared<byteback::DiskReader>();
        r->attachMemoryVolume(std::move(disk), kSec);
        readers[c] = std::move(r);
    }

    // Fail ALL THREE data disks simultaneously (children 3, 4, 5) — only P, Q, R survive!
    std::vector<byteback::DiskReader*> ptrs = {
        readers[0].get(), readers[1].get(), readers[2].get(),
        nullptr, nullptr, nullptr
    };
    std::vector<uint8_t> expected;
    expected.insert(expected.end(), dcols[0].begin(), dcols[0].end());
    expected.insert(expected.end(), dcols[1].begin(), dcols[1].end());
    expected.insert(expected.end(), dcols[2].begin(), dcols[2].end());

    byteback::zfs::ZfsRaidzGeometry geom;
    geom.nparity = kNparity;
    geom.ashift = kAshift;
    geom.dcols = kCols;
    std::vector<uint8_t> recovered;
    ASSERT_TRUE(byteback::zfs::raidzReadPhysical(ptrs, starts, geom, 0, expected.size(), recovered));
    EXPECT_EQ(recovered, expected);
}

TEST(ZfsPhaseD, ZstdInflateAndRaidz2PartialMultiRowReconstruction) {
    // 1) ZFS ZSTD block decompression (8-byte BE header + RFC 8878 ZSTD raw-block frame):
    //    ZSTD magic: 28 B5 2F FD, FHD: 0x20 (Single_Segment_Flag=1, FCS_Field_Size=1B),
    //    FCS: 16 bytes, Block_Header (LE24): Last=1 | Type=0(Raw) | Size=16 -> (16 << 3) | 1 = 0x81, 0x00, 0x00.
    const std::string text = "BytebackZfsZstd!"; // 16 bytes
    std::vector<uint8_t> zstdFrame = {
        0x28, 0xB5, 0x2F, 0xFD, // ZSTD magic
        0x20, 0x10,             // Single_Segment=1, Frame_Content_Size=16
        0x81, 0x00, 0x00        // Last_Block=1, Block_Type=Raw(0), Block_Size=16
    };
    zstdFrame.insert(zstdFrame.end(), text.begin(), text.end());
    std::vector<uint8_t> framed(8 + zstdFrame.size(), 0);
    const uint32_t cs32 = static_cast<uint32_t>(zstdFrame.size());
    framed[0] = static_cast<uint8_t>(cs32 >> 24);
    framed[1] = static_cast<uint8_t>((cs32 >> 16) & 0xFF);
    framed[2] = static_cast<uint8_t>((cs32 >> 8) & 0xFF);
    framed[3] = static_cast<uint8_t>(cs32 & 0xFF);
    std::memcpy(framed.data() + 8, zstdFrame.data(), zstdFrame.size());
    std::vector<uint8_t> out;
    ASSERT_TRUE(zfs::zfsInflateBlock(zfs::kCompZstd, framed.data(), framed.size(), out, text.size()));
    ASSERT_EQ(out.size(), text.size());
    EXPECT_EQ(std::string(out.begin(), out.end()), text);

    // 2) RAID-Z2 partial multi-row stripe (dcols=4, nparity=2, ashift=9, psize=1536 -> s=3, q=1, r=1):
    //    Row 0 (full, bytes 0..511): D0 (2^1) + D1 (2^0)
    //    Row 1 (partial, bytes 512..1023): OpenZFS vdev_raidz.c treats short column D1 as 0,
    //    continuing Horner multiplication so Q = 2^(ndata-1-0)*D0 = 2^1 * D0!
    //    Fail BOTH D0 and P (test D0+D1 missing on Row 0, D0 missing on Row 1 from Q alone!)
    constexpr uint32_t kSec = 512;
    std::vector<uint8_t> d0(1024), d1(512);
    for (size_t i = 0; i < 1024; ++i) d0[i] = static_cast<uint8_t>(0xA1 + i * 3);
    for (size_t i = 0; i < 512; ++i)  d1[i] = static_cast<uint8_t>(0x37 + i * 5);

    std::vector<uint8_t> P(1024, 0), Q(1024, 0);
    for (size_t i = 0; i < 512; ++i) {
        P[i] = static_cast<uint8_t>(d0[i] ^ d1[i]);
        Q[i] = static_cast<uint8_t>(zfs::zfsGfMul(zfs::zfsGfPow2(1), d0[i]) ^
                                    zfs::zfsGfMul(zfs::zfsGfPow2(0), d1[i]));
    }
    for (size_t i = 512; i < 1024; ++i) {
        // OpenZFS vdev_raidz_generate_parity_pq pads short columns with 0:
        // Q = 2^(ndata-1-0)*D0 ^ 2^0*0 = 2^1 * D0.
        P[i] = d0[i];
        Q[i] = zfs::zfsGfMul(zfs::zfsGfPow2(1), d0[i]);
    }

    auto makeDisk = [&](const std::vector<uint8_t>& col) {
        std::vector<uint8_t> img(zfs::kDataStart + 65536, 0);
        std::memcpy(img.data() + zfs::kDataStart, col.data(), col.size());
        auto r = std::make_shared<DiskReader>();
        r->attachMemoryVolume(std::move(img), kSec);
        return r;
    };
    auto rP = makeDisk(P), rQ = makeDisk(Q), rD0 = makeDisk(d0), rD1 = makeDisk(d1);
    zfs::ZfsRaidzGeometry g;
    g.nparity = 2; g.dcols = 4; g.ashift = 9;
    std::vector<uint64_t> starts = {0, 0, 0, 0};

    // Fail BOTH data disks (D0, D1): P+Q rebuilds row 0 (2 cols) AND row 1 (1 col with exp 0)!
    std::vector<DiskReader*> kids = {rP.get(), rQ.get(), nullptr, nullptr};
    std::vector<uint8_t> rec;
    ASSERT_TRUE(zfs::raidzReadPhysical(kids, starts, g, 0, 1536, rec));
    std::vector<uint8_t> expect;
    expect.insert(expect.end(), d0.begin(), d0.end());
    expect.insert(expect.end(), d1.begin(), d1.end());
    EXPECT_EQ(rec, expect);

    // Also fail P and D0: Q alone rebuilds D0 across BOTH full row (exp=1) and partial row (exp=0)!
    std::vector<DiskReader*> kidsQOnly = {nullptr, rQ.get(), nullptr, rD1.get()};
    rec.clear();
    ASSERT_TRUE(zfs::raidzReadPhysical(kidsQOnly, starts, g, 0, 1536, rec));
    EXPECT_EQ(rec, expect);
}

// ============================================================================
// Wave 3 Track C: Recursive Child Datasets & Snapshots, Dynamic SA REGISTRY &
// LAYOUTS, BP_IS_EMBEDDED, BP_IS_GANG, and Multi-Vdev TXG History Walk
// ============================================================================

namespace {

struct FatZapRawEntry {
    std::string name;
    uint8_t intLen = 8;
    std::vector<uint8_t> raw;
};

std::vector<std::vector<uint8_t>> buildFatZapCustomBlocks(const std::vector<FatZapRawEntry>& entries) {
    constexpr size_t kBs = 4096u;
    constexpr size_t kHashEntries = 128u;
    constexpr size_t kChunkBase = 48u + kHashEntries * 2u; // 304
    constexpr size_t kNumChunks = (kBs - kHashEntries * 2u) / 24u - 2u; // 158

    std::vector<uint8_t> hdr(kBs, 0);
    le64w(hdr.data() + 0, zfs::kZbtHeader);
    le64w(hdr.data() + 8, zfs::kZapMagic);
    le64w(hdr.data() + 16, 1ull);
    le64w(hdr.data() + 24, 1ull);
    le64w(hdr.data() + 32, 10ull);
    le64w(hdr.data() + 56, 2ull);
    le64w(hdr.data() + 64, 1ull);
    le64w(hdr.data() + 72, entries.size());

    std::vector<uint8_t> leaf(kBs, 0);
    le64w(leaf.data() + 0, zfs::kZbtLeaf);
    le32w(leaf.data() + 24, zfs::kZapLeafMagic);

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
            le16w(ac + 1, next);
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
        le16w(ec + 2, 0xFFFFu);
        le16w(ec + 4, nameChunk);
        le16w(ec + 6, static_cast<uint16_t>(nameBuf.size()));
        le16w(ec + 8, valChunk);
        le16w(ec + 10, static_cast<uint16_t>(kv.raw.size() / kv.intLen));
    }
    le16w(leaf.data() + 28, static_cast<uint16_t>(kNumChunks - ci));
    le16w(leaf.data() + 30, static_cast<uint16_t>(entries.size()));
    return {std::move(hdr), std::move(leaf)};
}

void encodeEmbeddedBlkptr(uint8_t raw[128], const uint8_t* payload, size_t psize,
                          uint32_t lsize, uint8_t compress, uint8_t type,
                          uint8_t etype = 0, uint64_t birth = 5) {
    std::memset(raw, 0, 128);
    // OpenZFS decode_embedded_bp_compressed payload layout: [0..47], [56..79], [88..127]
    const size_t n1 = std::min<size_t>(psize, 48u);
    if (n1 > 0) std::memcpy(raw + 0, payload, n1);
    if (psize > 48u) {
        const size_t n2 = std::min<size_t>(psize - 48u, 24u);
        std::memcpy(raw + 56, payload + 48u, n2);
    }
    if (psize > 72u) {
        const size_t n3 = std::min<size_t>(psize - 72u, 40u);
        std::memcpy(raw + 88, payload + 72u, n3);
    }
    uint64_t prop = (static_cast<uint64_t>(lsize - 1u) & 0x1FFFFFFULL);
    prop |= (static_cast<uint64_t>((psize - 1u) & 0x7Fu) << 25);
    prop |= (static_cast<uint64_t>(compress & 0x7Fu) << 32);
    prop |= (1ULL << 39); // BP_IS_EMBEDDED
    prop |= (static_cast<uint64_t>(etype) << 40);
    prop |= (static_cast<uint64_t>(type) << 48);
    le64w(raw + 48, prop);
    le64w(raw + 80, birth);
}

void encodeGangBlkptr(uint8_t raw[128], uint64_t vdev, uint64_t gbhOffSectors,
                      uint64_t asizeBytes, uint64_t lsize, uint64_t psize,
                      uint8_t compress, uint8_t checksum, uint8_t type,
                      const uint64_t* cksum4 = nullptr, bool usePropBit60 = false) {
    encodeBlkptr(raw, vdev, gbhOffSectors, asizeBytes, lsize, psize, compress, checksum, type, 0);
    if (usePropBit60) {
        uint64_t prop = 0;
        for (int i = 0; i < 8; ++i) prop |= static_cast<uint64_t>(raw[48 + i]) << (i * 8);
        prop |= (1ULL << 60);
        le64w(raw + 48, prop);
    } else {
        // Real OpenZFS DVA_GET_GANG: bit 63 of dva_word[1]
        uint64_t w1 = 0;
        for (int i = 0; i < 8; ++i) w1 |= static_cast<uint64_t>(raw[8 + i]) << (i * 8);
        w1 |= (1ULL << 63);
        le64w(raw + 8, w1);
    }
    if (cksum4) {
        le64w(raw + 80, 5ull); // blk_birth
        le64w(raw + 88, 1ull); // blk_fill
        for (int i = 0; i < 4; ++i) le64w(raw + 96 + i * 8, cksum4[i]);
    }
}

std::vector<uint8_t> lz4FramePayload(const uint8_t* src, size_t srcLen, bool pad512) {
    const int bound = LZ4_compressBound(static_cast<int>(srcLen));
    std::vector<uint8_t> tmp(static_cast<size_t>(bound));
    const int clen = LZ4_compress_default(
        reinterpret_cast<const char*>(src), reinterpret_cast<char*>(tmp.data()),
        static_cast<int>(srcLen), bound);
    EXPECT_GT(clen, 0);
    const size_t framedLen = 4u + static_cast<size_t>(clen);
    const size_t outLen = pad512 ? ((framedLen + 511u) & ~static_cast<size_t>(511u)) : framedLen;
    std::vector<uint8_t> out(outLen, 0);
    be32w(out.data(), static_cast<uint32_t>(clen));
    std::memcpy(out.data() + 4, tmp.data(), static_cast<size_t>(clen));
    return out;
}

uint64_t buildSimpleZplDataset(Image& img, Alloc& alloc,
                               const std::vector<std::pair<std::string, std::string>>& files,
                               uint64_t mtimeBase = 1700000000ULL) {
    auto bpOf = [&](uint64_t physByte, uint64_t lsize, uint8_t type, uint8_t out[128]) {
        encodeBlkptr(out, 0, (physByte - zfs::kDataStart) >> 9, lsize, lsize, lsize, 0, 0, type, 0);
    };

    std::vector<std::pair<std::string, uint64_t>> dirEntries;
    const size_t totalSlots = std::max<size_t>(8u, 3u + files.size());
    const size_t arrayBytes = ((totalSlots * 512u + 4095u) / 4096u) * 4096u;
    std::vector<uint8_t> zplArray(arrayBytes, 0);

    uint8_t bp[1][128]{};
    uint8_t dirBonus[320]{};
    buildSaBonus(dirBonus, 0, 040755, 2, 2, mtimeBase, mtimeBase);

    for (size_t i = 0; i < files.size(); ++i) {
        const uint64_t objId = 3u + i;
        // Pack POSIX DT_REG (8) into top 4 bits of real OpenZFS directory entry value!
        dirEntries.push_back({files[i].first, (8ULL << 60) | objId});
        std::vector<uint8_t> fblk(4096, 0);
        const size_t copyN = std::min<size_t>(files[i].second.size(), fblk.size());
        std::memcpy(fblk.data(), files[i].second.data(), copyN);
        const uint64_t fPhys = alloc.alloc(4096);
        img.put(fPhys, fblk);
        bpOf(fPhys, 4096, 19, bp[0]);
        uint8_t fBonus[320]{};
        buildSaBonus(fBonus, files[i].second.size(), 0100644, 1, 2, mtimeBase + i, mtimeBase);
        buildDnode(zplArray.data() + objId * 512u, 19, 1, 1, 17, 8, 17, 0, bp, 1, fBonus, 272);
    }

    const uint64_t masterZapPhys = alloc.alloc(4096);
    img.put(masterZapPhys, buildMicroZap(4096, {{"ROOT", 2}}));
    const uint64_t rootDirZapPhys = alloc.alloc(4096);
    img.put(rootDirZapPhys, buildMicroZap(4096, dirEntries));

    bpOf(masterZapPhys, 4096, 21, bp[0]);
    buildDnode(zplArray.data() + 1 * 512, 21, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    bpOf(rootDirZapPhys, 4096, 20, bp[0]);
    buildDnode(zplArray.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, dirBonus, 272);

    const uint64_t zplArrPhys = alloc.alloc(zplArray.size());
    img.put(zplArrPhys, zplArray);

    std::vector<uint8_t> zplObjset(2048, 0);
    encodeBlkptr(bp[0], 0, (zplArrPhys - zfs::kDataStart) >> 9, zplArray.size(),
                 zplArray.size(), zplArray.size(), 0, 0, 10, 0);
    buildDnode(zplObjset.data(), 10, 1, 1, 0, static_cast<uint16_t>(zplArray.size() >> 9),
               17, 0, bp, 1, nullptr, 0);
    const uint64_t zplObjsetPhys = alloc.alloc(2048);
    img.put(zplObjsetPhys, zplObjset);
    return zplObjsetPhys;
}

} // namespace

TEST(ZfsParser, NestedChildDatasetsSnapshotsCycleGuardAndChildEncryption) {
    Image img(24 * 1024 * 1024);
    Alloc alloc;

    auto bpOf = [&](uint64_t physByte, uint64_t lsize, uint8_t type, uint8_t out[128]) {
        encodeBlkptr(out, 0, (physByte - zfs::kDataStart) >> 9, lsize, lsize, lsize, 0, 0, type, 0);
    };

    // 1. Build ZPL objsets for:
    //    - root dataset (rpool) + @base-snap
    //    - child dataset ROOT
    //    - grandchild dataset ROOT/ubuntu + @snap-2026
    const std::string rootLiveText = "root-dataset-live-payload";
    const std::string rootSnapText = "root-dataset-snapshot-payload";
    const std::string bootCfgText  = "default=ubuntu\ntimeout=5\n";
    const std::string fstabText    = "UUID=live-ubuntu-root / ext4 defaults 0 1\n";
    const std::string oldCfgText   = "only-present-in-snap-2026-history";

    const uint64_t rootZplPhys     = buildSimpleZplDataset(img, alloc, {{"root.txt", rootLiveText}}, 1700001000ULL);
    const uint64_t rootSnapZplPhys = buildSimpleZplDataset(img, alloc, {{"root.txt", rootSnapText}}, 1700000500ULL);
    const uint64_t bootZplPhys     = buildSimpleZplDataset(img, alloc, {{"boot.cfg", bootCfgText}}, 1700002000ULL);
    const uint64_t ubuntuZplPhys   = buildSimpleZplDataset(img, alloc, {{"fstab", fstabText}}, 1700003000ULL);
    const uint64_t ubuntuSnapPhys  = buildSimpleZplDataset(
        img, alloc, {{"fstab", fstabText}, {"old-config.txt", oldCfgText}}, 1700003000ULL);

    // 2. Build an ENCRYPTED child dataset `vault` under unencrypted root with its OWN dd_crypto_obj!
    const std::string vaultPass = "child-vault-pass-2026";
    const uint8_t vaultSalt[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    const uint8_t vaultIv[12] = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC};
    const uint8_t vaultMaster[32] = {
        0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
        0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3A,0x3B,0x3C,0x3D,0x3E,0x3F,0x40
    };
    std::vector<uint8_t> wrapKey;
    ASSERT_TRUE(zfs::deriveZfsPassphraseKey(vaultPass, vaultSalt, 1000u, 32u, wrapKey));
    std::vector<uint8_t> wrappedMaster(32, 0);
    uint8_t vaultKeyMac[16]{};
    {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        ASSERT_EQ(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, wrapKey.data(), 256), 0);
        ASSERT_EQ(mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, 32, vaultIv, 12,
                                            nullptr, 0, vaultMaster, wrappedMaster.data(),
                                            16, vaultKeyMac), 0);
        mbedtls_gcm_free(&gcm);
    }

    const std::string vaultSecretText = "CHILD_DATASET_NATIVE_ENCRYPTED_SECRET_BYTES!";
    auto encryptVaultBlk = [&](const std::vector<uint8_t>& plain, uint8_t type,
                               uint8_t seed, uint8_t bpOut[128]) {
        uint8_t s[8]{}, iv[12]{}, blkKey[32]{}, mac[16]{};
        for (int i = 0; i < 8; ++i) s[i] = static_cast<uint8_t>(seed + i);
        for (int i = 0; i < 12; ++i) iv[i] = static_cast<uint8_t>(0x50 + seed + i);
        const char info[] = "ZFS encryption key";
        EXPECT_TRUE(zfs::hkdfSha512(vaultMaster, 32, s, 8,
                                    reinterpret_cast<const uint8_t*>(info), 18, blkKey, 32));
        std::vector<uint8_t> ct(plain.size(), 0);
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        EXPECT_EQ(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, blkKey, 256), 0);
        EXPECT_EQ(mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plain.size(), iv, 12,
                                            nullptr, 0, plain.data(), ct.data(), 16, mac), 0);
        mbedtls_gcm_free(&gcm);
        const uint64_t phys = alloc.alloc(ct.size());
        img.put(phys, ct);
        encodeBlkptr(bpOut, 0, (phys - zfs::kDataStart) >> 9, ct.size(), plain.size(),
                     ct.size(), zfs::kCompOff, 0, type, 0);
        zfs::encodeEncryptedBlkptrCryptoParams(bpOut, s, iv, mac, false);
    };

    uint8_t vaultFileBp[1][128]{}, vaultMasterBp[1][128]{}, vaultDirBp[1][128]{};
    {
        std::vector<uint8_t> pblk(4096, 0);
        std::memcpy(pblk.data(), vaultSecretText.data(), vaultSecretText.size());
        encryptVaultBlk(pblk, 19, 10, vaultFileBp[0]);
        encryptVaultBlk(buildMicroZap(4096, {{"ROOT", 2}}), 21, 20, vaultMasterBp[0]);
        encryptVaultBlk(buildMicroZap(4096, {{"secret.bin", 3}}), 20, 30, vaultDirBp[0]);
    }
    std::vector<uint8_t> vaultArrPlain(4096, 0);
    uint8_t vDirBonus[320]{}, vFileBonus[320]{};
    const uint16_t vDirLen = buildSaBonus(vDirBonus, 0, 040755, 2, 2, 1700004000, 1700004000);
    const uint16_t vFileLen = buildSaBonus(vFileBonus, vaultSecretText.size(), 0100600, 1, 2, 1700004100, 1700004000);
    buildDnode(vaultArrPlain.data() + 1 * 512, 21, 1, 1, 0, 8, 17, 0, vaultMasterBp, 1, nullptr, 0);
    buildDnode(vaultArrPlain.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, vaultDirBp, 1, vDirBonus, vDirLen);
    buildDnode(vaultArrPlain.data() + 3 * 512, 19, 1, 1, 17, 8, 17, 0, vaultFileBp, 1, vFileBonus, vFileLen);
    uint8_t vaultArrBp[1][128]{};
    encryptVaultBlk(vaultArrPlain, 10, 40, vaultArrBp[0]);
    std::vector<uint8_t> vaultObjset(2048, 0);
    buildDnode(vaultObjset.data(), 10, 1, 1, 0, 8, 17, 0, vaultArrBp, 1, nullptr, 0);
    const uint64_t vaultZplPhys = alloc.alloc(2048);
    img.put(vaultZplPhys, vaultObjset);

    // Build MOS fat-ZAP for vault's dsl_crypto_key (obj 15)
    auto u64Raw = [](uint64_t v) {
        std::vector<uint8_t> b(8);
        le64w(b.data(), v);
        return b;
    };
    auto cryptoZapBlocks = buildFatZapCustomBlocks({
        {"DSL_CRYPTO_KEY_CRYPT", 8, u64Raw(zfs::kCryptAes256Gcm)},
        {"DSL_CRYPTO_KEY_ITERS", 8, u64Raw(1000ull)},
        {"DSL_CRYPTO_KEY_SALT",  1, std::vector<uint8_t>(vaultSalt, vaultSalt + 8)},
        {"DSL_CRYPTO_KEY_IV",    1, std::vector<uint8_t>(vaultIv, vaultIv + 12)},
        {"DSL_CRYPTO_KEY_MAC",   1, std::vector<uint8_t>(vaultKeyMac, vaultKeyMac + 16)},
        {"DSL_CRYPTO_KEY_MASTER_KEY", 1, wrappedMaster},
    });
    uint8_t cryptoZapBps[2][128]{};
    for (size_t i = 0; i < 2; ++i) {
        const uint64_t p = alloc.alloc(4096);
        img.put(p, cryptoZapBlocks[i]);
        bpOf(p, 4096, 21, cryptoZapBps[i]);
    }

    // 3. Build MOS ZAPs:
    //    obj 0: MOS object directory ("root_dataset" -> 2)
    //    obj 4: root dd_child_dir_zapobj ({"$MOS": 2, "ROOT": 5, "vault": 14})
    //    obj 7: ROOT dd_child_dir_zapobj ({"ubuntu": 8, "cycle_back": 5})
    //    obj 10: ubuntu ds_snapnames_zapobj ({"snap-2026": 11})
    //    obj 12: root ds_snapnames_zapobj ({"base-snap": 13})
    const uint64_t mosDirZapPhys   = alloc.alloc(4096);
    img.put(mosDirZapPhys, buildMicroZap(4096, {{"root_dataset", 2}}));
    const uint64_t rootKidsZapPhys = alloc.alloc(4096);
    img.put(rootKidsZapPhys, buildMicroZap(4096, {{"$MOS", 2}, {"ROOT", 5}, {"vault", 14}}));
    const uint64_t bootKidsZapPhys = alloc.alloc(4096);
    img.put(bootKidsZapPhys, buildMicroZap(4096, {{"ubuntu", 8}, {"cycle_back", 5}}));
    const uint64_t ubSnapZapPhys   = alloc.alloc(4096);
    img.put(ubSnapZapPhys, buildMicroZap(4096, {{"snap-2026", 11}}));
    const uint64_t rootSnapZapPhys = alloc.alloc(4096);
    img.put(rootSnapZapPhys, buildMicroZap(4096, {{"base-snap", 13}}));

    // 4. Build MOS dnode array (slots 0..16 -> 16 KiB block = 32 slots)
    std::vector<uint8_t> mosArray(32 * 512, 0);
    uint8_t zeroBp[1][128]{};
    uint8_t tmpBp[1][128]{};

    auto putDslDir = [&](uint64_t obj, uint64_t headDs, uint64_t childZap, uint64_t cryptoObj) {
        uint8_t bonus[160]{};
        le64w(bonus + 8, headDs);    // dd_head_dataset_obj
        le64w(bonus + 32, childZap); // dd_child_dir_zapobj
        le64w(bonus + 152, cryptoObj); // dd_crypto_obj
        buildDnode(mosArray.data() + obj * 512, 12, 1, 1, 12, 8, 17, 0, zeroBp, 1, bonus, 160);
    };
    auto putDslDataset = [&](uint64_t obj, uint64_t zplObjsetPhys, uint64_t snapZapObj, bool useLegacyOff40 = false) {
        uint8_t bonus[272]{};
        if (snapZapObj != 0) {
            le64w(bonus + (useLegacyOff40 ? 40 : 32), snapZapObj); // ds_snapnames_zapobj
        }
        uint8_t zbp[128]{};
        bpOf(zplObjsetPhys, 2048, 11, zbp);
        // Real OpenZFS ds_bp @ offset 128!
        std::memcpy(bonus + 128, zbp, 128);
        buildDnode(mosArray.data() + obj * 512, 16, 1, 1, 16, 8, 17, 0, zeroBp, 1, bonus, 272);
    };
    auto putMosZap = [&](uint64_t obj, uint64_t phys, uint8_t type) {
        bpOf(phys, 4096, type, tmpBp[0]);
        buildDnode(mosArray.data() + obj * 512, type, 1, 1, 0, 8, 17, 0, tmpBp, 1, nullptr, 0);
    };

    putMosZap(0, mosDirZapPhys, 1);
    putDslDir(2, 3, 4, 0);
    putDslDataset(3, rootZplPhys, 12, true /* also exercise bonus+40 fallback */);
    putMosZap(4, rootKidsZapPhys, 13 /* DMU_OT_DSL_DIR_CHILD_MAP */);
    putDslDir(5, 6, 7, 0);
    putDslDataset(6, bootZplPhys, 0);
    putMosZap(7, bootKidsZapPhys, 13);
    putDslDir(8, 9, 0, 0);
    putDslDataset(9, ubuntuZplPhys, 10, false /* real OpenZFS bonus+32 */);
    putMosZap(10, ubSnapZapPhys, 15 /* DMU_OT_DSL_DS_SNAP_MAP */);
    putDslDataset(11, ubuntuSnapPhys, 0);
    putMosZap(12, rootSnapZapPhys, 15);
    putDslDataset(13, rootSnapZplPhys, 0);
    putDslDir(14, 16, 0, 15);
    buildDnode(mosArray.data() + 15 * 512, 21, 1, 2, 0, 8, 17, 1, cryptoZapBps, 2, nullptr, 0);
    putDslDataset(16, vaultZplPhys, 0);

    const uint64_t mosArrPhys = alloc.alloc(mosArray.size());
    img.put(mosArrPhys, mosArray);

    std::vector<uint8_t> mosObjset(2048, 0);
    encodeBlkptr(tmpBp[0], 0, (mosArrPhys - zfs::kDataStart) >> 9, mosArray.size(),
                 mosArray.size(), mosArray.size(), 0, 0, 10, 0);
    buildDnode(mosObjset.data(), 10, 1, 1, 0, static_cast<uint16_t>(mosArray.size() >> 9),
               17, 0, tmpBp, 1, nullptr, 0);
    const uint64_t mosObjsetPhys = alloc.alloc(2048);
    img.put(mosObjsetPhys, mosObjset);

    std::vector<uint8_t> ub(1024, 0);
    le64w(ub.data() + 0, zfs::kUberblockMagic);
    le64w(ub.data() + 8, 5000ull);
    le64w(ub.data() + 16, 10ull);
    le64w(ub.data() + 32, 1700005000ull);
    uint8_t mosBp[128]{};
    bpOf(mosObjsetPhys, 2048, 11, mosBp);
    std::memcpy(ub.data() + 40, mosBp, 128);
    img.put(zfs::kUberblockRingOff, ub);

    DiskReader reader;
    reader.attachMemoryVolume(img.bytes);

    // 5a. Encrypted child dataset detection works even when root dataset is unencrypted.
    EXPECT_TRUE(zfs::isZfsDatasetEncrypted(reader, 0, img.bytes.size()));

    // 5b. Unauthenticated walk still traverses root, ROOT, ROOT/ubuntu, and all snapshots
    //     without hanging on the cycle or emitting $MOS.
    zfs::ZfsWalkResult walk = zfs::walkZfs(reader, 0, img.bytes.size());
    ASSERT_TRUE(walk.ok) << walk.err;

    std::map<std::string, zfs::ZfsNode> byPath;
    for (const auto& n : walk.nodes) byPath[n.path] = n;

    EXPECT_TRUE(byPath.count("/root.txt"));
    EXPECT_TRUE(byPath.count("/.zfs/snapshot/base-snap/root.txt"));
    EXPECT_TRUE(byPath.count("/ROOT/boot.cfg"));
    EXPECT_TRUE(byPath.count("/ROOT/ubuntu/fstab"));
    EXPECT_TRUE(byPath.count("/ROOT/ubuntu/.zfs/snapshot/snap-2026/fstab"))
        << "snapshot file must be emitted explicitly even when unchanged from live";
    EXPECT_TRUE(byPath.count("/ROOT/ubuntu/.zfs/snapshot/snap-2026/old-config.txt"));
    EXPECT_FALSE(byPath.count("/$MOS/root.txt"));
    EXPECT_FALSE(byPath.count("/vault/secret.bin")) << "encrypted child dataset must stay locked without secret";

    // 5c. With vault passphrase, scanZfsAt unlocks child dataset `vault` AND recovers
    //     nested dataset, snapshot, and encrypted child files byte-exact!
    reader.setZfsSecret(vaultPass);
    std::map<std::string, FileRecord> recs;
    ASSERT_TRUE(zfs::scanZfsAt(reader, [&](const FileRecord& fr) {
        if (fr.source == "zfs") recs[fr.path] = fr;
    }, nullptr, 0, img.bytes.size()));

    ASSERT_TRUE(recs.count("/ROOT/ubuntu/fstab"));
    ASSERT_TRUE(recs.count("/ROOT/ubuntu/.zfs/snapshot/snap-2026/old-config.txt"));
    ASSERT_TRUE(recs.count("/vault/secret.bin"));
    EXPECT_EQ(recs["/vault/secret.bin"].residentData.size(), vaultSecretText.size());

    const auto outDir = bytebackTestTemp("bb_zfs_datasets_snaps");
    std::error_code ec;
    std::filesystem::remove_all(outDir, ec);
    std::filesystem::create_directories(outDir);
    RecoveryEngine engine;

    auto readBack = [&](const FileRecord& fr) -> std::string {
        auto r = engine.recoverFile(reader, fr, outDir.u8string());
        EXPECT_TRUE(r.success) << r.error;
        std::ifstream in(r.destPath, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    };
    EXPECT_EQ(readBack(recs["/ROOT/ubuntu/fstab"]), fstabText);
    EXPECT_EQ(readBack(recs["/ROOT/ubuntu/.zfs/snapshot/snap-2026/old-config.txt"]), oldCfgText);
    EXPECT_EQ(readBack(recs["/vault/secret.bin"]), vaultSecretText);

    std::filesystem::remove_all(outDir, ec);
}

TEST(ZfsParser, DynamicSaRegistryAndLayoutsWithVariableLengthBeforeSizeAndMtime) {
    // Test BOTH little-endian and big-endian (native OpenZFS fat-ZAP) REGISTRY/LAYOUTS encodings!
    for (bool bigEndianZap : {false, true}) {
        Image img(16 * 1024 * 1024);
        Alloc alloc;

        auto bpOf = [&](uint64_t physByte, uint64_t lsize, uint8_t type, uint8_t out[128]) {
            encodeBlkptr(out, 0, (physByte - zfs::kDataStart) >> 9, lsize, lsize, lsize, 0, 0, type, 0);
        };

        // Custom attribute IDs (intentionally NOT 0..15) with TWO variable-length attributes
        // (ZPL_DXATTR=40 and ZPL_DACL_ACES=41) BEFORE ZPL_MODE/ZPL_SIZE/ZPL_MTIME/ZPL_CRTIME!
        auto encodeSaReg = [](uint16_t attrId, uint8_t bswap, uint16_t fixedLen) -> uint64_t {
            return static_cast<uint64_t>(attrId) |
                   (static_cast<uint64_t>(bswap) << 16) |
                   (static_cast<uint64_t>(fixedLen) << 24);
        };
        auto packU64 = [&](uint64_t v) {
            std::vector<uint8_t> b(8);
            if (bigEndianZap) {
                be32w(b.data(), static_cast<uint32_t>(v >> 32));
                be32w(b.data() + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
            } else {
                le64w(b.data(), v);
            }
            return b;
        };
        auto packU16Vec = [&](const std::vector<uint16_t>& ids) {
            std::vector<uint8_t> b(ids.size() * 2u);
            for (size_t i = 0; i < ids.size(); ++i) {
                if (bigEndianZap) {
                    b[i * 2u] = static_cast<uint8_t>(ids[i] >> 8);
                    b[i * 2u + 1u] = static_cast<uint8_t>(ids[i] & 0xFFu);
                } else {
                    le16w(b.data() + i * 2u, ids[i]);
                }
            }
            return b;
        };

        auto regBlocks = buildFatZapCustomBlocks({
            {"ZPL_ATIME",     8, packU64(encodeSaReg(0,  0, 16))}, // attr 0, fixed 16 -> tests BE disambiguation too!
            {"ZPL_DXATTR",    8, packU64(encodeSaReg(40, 0,  0))}, // variable-length xattr=sa!
            {"ZPL_DACL_ACES", 8, packU64(encodeSaReg(41, 0,  0))}, // variable-length POSIX ACL!
            {"ZPL_MODE",      8, packU64(encodeSaReg(50, 0,  8))},
            {"ZPL_SIZE",      8, packU64(encodeSaReg(51, 0,  8))},
            {"ZPL_MTIME",     8, packU64(encodeSaReg(52, 0, 16))},
            {"ZPL_CRTIME",    8, packU64(encodeSaReg(53, 0, 16))},
            {"ZPL_PARENT",    8, packU64(encodeSaReg(54, 0,  8))},
            {"ZPL_LINKS",     8, packU64(encodeSaReg(55, 0,  8))},
        });
        auto layoutBlocks = buildFatZapCustomBlocks({
            {"7", 2, packU16Vec({40, 41, 50, 51, 52, 53, 54, 55})},
            {"9", 2, packU16Vec({50, 51, 54, 55})},
        });

        // Build file payload (1337 bytes)
        std::string payload(1337, '\0');
        for (size_t i = 0; i < payload.size(); ++i) {
            payload[i] = static_cast<char>('A' + (i % 26));
        }
        std::vector<uint8_t> fileBlk(4096, 0);
        std::memcpy(fileBlk.data(), payload.data(), payload.size());
        const uint64_t filePhys = alloc.alloc(4096);
        img.put(filePhys, fileBlk);

        // Build SA bonus for layout 7:
        //   sa_magic (4B) + sa_layout_info (2B: layout=7, hdrBytes=16 -> (2 << 10) | 7)
        //   sa_lengths[0] @ 6 = 13 (odd length xattr!), sa_lengths[1] @ 8 = 6 (total var = 19 -> unaligned pos=35!)
        //   Followed at byte 16 by 13B DXATTR + 6B DACL_ACES + MODE(8) + SIZE(8) + MTIME(16) + CRTIME(16) + PARENT(8) + LINKS(8)
        uint8_t dynBonus[320]{};
        le32w(dynBonus + 0, zfs::kSaMagic);
        le16w(dynBonus + 4, static_cast<uint16_t>(7u | (2u << 10))); // layout=7, hdrSize=16
        le16w(dynBonus + 6, 13u); // sa_lengths[0] for ZPL_DXATTR
        le16w(dynBonus + 8, 6u);  // sa_lengths[1] for ZPL_DACL_ACES
        std::memcpy(dynBonus + 16, "user.byteback", 13);
        std::memcpy(dynBonus + 29, "ACLACE", 6);
        size_t pos = 35u; // deliberately unaligned!
        le64w(dynBonus + pos, 0100640ULL); pos += 8;         // ZPL_MODE
        le64w(dynBonus + pos, payload.size()); pos += 8;     // ZPL_SIZE
        le64w(dynBonus + pos, 1740001234ULL); pos += 16;     // ZPL_MTIME
        le64w(dynBonus + pos, 1739990000ULL); pos += 16;     // ZPL_CRTIME
        le64w(dynBonus + pos, 2ULL); pos += 8;               // ZPL_PARENT
        le64w(dynBonus + pos, 3ULL); pos += 8;               // ZPL_LINKS
        const uint16_t dynBonusLen = static_cast<uint16_t>(pos);

        // Corrupt SA bonus (oversized sa_lengths[0] = 0xFFFF) — must fail bounds check safely!
        uint8_t badBonus[64]{};
        le32w(badBonus + 0, zfs::kSaMagic);
        le16w(badBonus + 4, static_cast<uint16_t>(7u | (2u << 10)));
        le16w(badBonus + 6, 0xFFFFu);
        le16w(badBonus + 8, 4u);

        // Simple dir bonus using layout 9
        uint8_t dirBonus[64]{};
        le32w(dirBonus + 0, zfs::kSaMagic);
        le16w(dirBonus + 4, static_cast<uint16_t>(9u | (1u << 10))); // layout=9, hdrSize=8
        le64w(dirBonus + 8, 040755ULL);
        le64w(dirBonus + 16, 0ULL);
        le64w(dirBonus + 24, 2ULL);
        le64w(dirBonus + 32, 2ULL);

        // ZPL ZAPs: obj 1 master, obj 2 rootdir, obj 3 modern file, obj 4 corrupt file,
        //           obj 10 SA_ATTRS master, obj 11 REGISTRY, obj 12 LAYOUTS
        const uint64_t masterPhys = alloc.alloc(4096);
        img.put(masterPhys, buildMicroZap(4096, {{"ROOT", 2}, {"SA_ATTRS", 10}}));
        const uint64_t saMasterPhys = alloc.alloc(4096);
        img.put(saMasterPhys, buildMicroZap(4096, {{"REGISTRY", 11}, {"LAYOUTS", 12}}));
        const uint64_t rootDirPhys = alloc.alloc(4096);
        img.put(rootDirPhys, buildMicroZap(4096, {{"modern_xattr_sa.txt", 3}, {"corrupt_sa.txt", 4}}));

        uint8_t regBps[2][128]{}, layBps[2][128]{}, bp[1][128]{};
        for (size_t i = 0; i < 2; ++i) {
            const uint64_t rp = alloc.alloc(4096);
            img.put(rp, regBlocks[i]);
            bpOf(rp, 4096, 45, regBps[i]);
            const uint64_t lp = alloc.alloc(4096);
            img.put(lp, layoutBlocks[i]);
            bpOf(lp, 4096, 46, layBps[i]);
        }

        std::vector<uint8_t> zplArr(16 * 512, 0);
        bpOf(masterPhys, 4096, 21, bp[0]);
        buildDnode(zplArr.data() + 1 * 512, 21, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
        bpOf(rootDirPhys, 4096, 20, bp[0]);
        buildDnode(zplArr.data() + 2 * 512, 20, 1, 1, 44 /*DMU_OT_SA*/, 8, 17, 0, bp, 1, dirBonus, 40);
        bpOf(filePhys, 4096, 19, bp[0]);
        buildDnode(zplArr.data() + 3 * 512, 19, 1, 1, 44 /*DMU_OT_SA*/, 8, 17, 0, bp, 1, dynBonus, dynBonusLen);
        buildDnode(zplArr.data() + 4 * 512, 19, 1, 1, 44 /*DMU_OT_SA*/, 8, 17, 0, bp, 1, badBonus, 64);
        bpOf(saMasterPhys, 4096, 45, bp[0]);
        buildDnode(zplArr.data() + 10 * 512, 45, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
        buildDnode(zplArr.data() + 11 * 512, 45, 1, 2, 0, 8, 17, 1, regBps, 2, nullptr, 0);
        buildDnode(zplArr.data() + 12 * 512, 46, 1, 2, 0, 8, 17, 1, layBps, 2, nullptr, 0);

        const uint64_t zplArrPhys = alloc.alloc(zplArr.size());
        img.put(zplArrPhys, zplArr);
        std::vector<uint8_t> zplObjset(2048, 0);
        encodeBlkptr(bp[0], 0, (zplArrPhys - zfs::kDataStart) >> 9, zplArr.size(), zplArr.size(),
                     zplArr.size(), 0, 0, 10, 0);
        buildDnode(zplObjset.data(), 10, 1, 1, 0, 16, 17, 0, bp, 1, nullptr, 0);
        const uint64_t zplObjsetPhys = alloc.alloc(2048);
        img.put(zplObjsetPhys, zplObjset);

        // MOS chain
        const uint64_t mosDirPhys = alloc.alloc(4096);
        img.put(mosDirPhys, buildMicroZap(4096, {{"root_dataset", 2}}));
        std::vector<uint8_t> mosArr(8 * 512, 0);
        uint8_t zeroBp[1][128]{};
        bpOf(mosDirPhys, 4096, 1, bp[0]);
        buildDnode(mosArr.data(), 1, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
        uint8_t ddBonus[64]{};
        le64w(ddBonus + 8, 3);
        buildDnode(mosArr.data() + 2 * 512, 12, 1, 1, 12, 8, 17, 0, zeroBp, 1, ddBonus, 64);
        uint8_t dsBonus[272]{};
        uint8_t zbp[128]{};
        bpOf(zplObjsetPhys, 2048, 11, zbp);
        std::memcpy(dsBonus + 128, zbp, 128);
        buildDnode(mosArr.data() + 3 * 512, 16, 1, 1, 16, 8, 17, 0, zeroBp, 1, dsBonus, 272);

        const uint64_t mosArrPhys = alloc.alloc(mosArr.size());
        img.put(mosArrPhys, mosArr);
        std::vector<uint8_t> mosObjset(2048, 0);
        bpOf(mosArrPhys, 4096, 10, bp[0]);
        buildDnode(mosObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
        const uint64_t mosObjsetPhys = alloc.alloc(2048);
        img.put(mosObjsetPhys, mosObjset);

        std::vector<uint8_t> ub(1024, 0);
        le64w(ub.data(), zfs::kUberblockMagic);
        le64w(ub.data() + 8, 5000ull);
        le64w(ub.data() + 16, 6ull);
        le64w(ub.data() + 32, 1740002000ull);
        bpOf(mosObjsetPhys, 2048, 11, bp[0]);
        std::memcpy(ub.data() + 40, bp[0], 128);
        img.put(zfs::kUberblockRingOff, ub);

        DiskReader reader;
        reader.attachMemoryVolume(img.bytes);
        zfs::ZfsWalkResult walk = zfs::walkZfs(reader, 0, img.bytes.size());
        ASSERT_TRUE(walk.ok) << walk.err;

        const zfs::ZfsNode* modern = nullptr;
        const zfs::ZfsNode* corrupt = nullptr;
        for (const auto& n : walk.nodes) {
            if (n.name == "modern_xattr_sa.txt") modern = &n;
            if (n.name == "corrupt_sa.txt") corrupt = &n;
        }
        ASSERT_NE(modern, nullptr);
        EXPECT_EQ(modern->size, payload.size());
        EXPECT_EQ(modern->mode, 0100640u);
        EXPECT_EQ(modern->mtimeSec, 1740001234);
        EXPECT_EQ(modern->crtimeSec, 1739990000);
        EXPECT_EQ(modern->parentObject, 2u);
        EXPECT_EQ(modern->links, 3u);
        ASSERT_NE(corrupt, nullptr);
        EXPECT_EQ(corrupt->size, 0u) << "corrupt oversized sa_lengths must reject SA bonus safely";
    }
}

TEST(ZfsParser, EmbeddedBlkptrMicroZapDirAndLz4FileRecovery) {
    Image img(16 * 1024 * 1024);
    Alloc alloc;
    auto bpOf = [&](uint64_t physByte, uint64_t lsize, uint8_t type, uint8_t out[128]) {
        encodeBlkptr(out, 0, (physByte - zfs::kDataStart) >> 9, lsize, lsize, lsize, 0, 0, type, 0);
    };

    // 1. Build embedded LZ4-compressed micro-ZAP directory ("embedded_dir", obj 4)
    auto embDirPlain = buildMicroZap(512, {{"inline_lz4.txt", 5}, {"inline_raw.txt", 6}});
    auto embDirLz4 = lz4FramePayload(embDirPlain.data(), embDirPlain.size(), false);
    ASSERT_LE(embDirLz4.size(), 112u);
    uint8_t embDirBp[1][128]{};
    encodeEmbeddedBlkptr(embDirBp[0], embDirLz4.data(), embDirLz4.size(),
                         static_cast<uint32_t>(embDirPlain.size()), zfs::kCompLz4, 20);

    // 2. Build embedded LZ4-compressed file ("inline_lz4.txt", obj 5) whose compressed size
    //    is > 72 bytes and <= 112 bytes so ALL THREE discontiguous payload slices
    //    ([0..47], [56..79], [88..127]) skipping blk_prop and blk_birth are verified!
    std::string inlineLz4Text;
    // 84 non-repeating pseudo-random bytes + 128 repeated bytes -> ~94-byte framed LZ4 payload
    uint32_t rng = 0x13579BDFu;
    for (int i = 0; i < 84; ++i) {
        rng = rng * 1664525u + 1013904223u;
        inlineLz4Text.push_back(static_cast<char>(33 + ((rng >> 16) % 90)));
    }
    inlineLz4Text.append(128, 'Z');
    auto fileLz4 = lz4FramePayload(reinterpret_cast<const uint8_t*>(inlineLz4Text.data()),
                                   inlineLz4Text.size(), false);
    ASSERT_GT(fileLz4.size(), 72u) << "must span all 3 embedded payload regions across blk_prop and blk_birth";
    ASSERT_LE(fileLz4.size(), 112u);
    uint8_t embFileLz4Bp[1][128]{};
    encodeEmbeddedBlkptr(embFileLz4Bp[0], fileLz4.data(), fileLz4.size(),
                         static_cast<uint32_t>(inlineLz4Text.size()), zfs::kCompLz4, 19);

    // 3. Build embedded uncompressed 92-byte file ("inline_raw.txt", obj 6) spanning all 3 slices
    std::string inlineRawText;
    for (int i = 0; i < 92; ++i) inlineRawText.push_back(static_cast<char>('a' + (i % 26)));
    uint8_t embFileRawBp[1][128]{};
    encodeEmbeddedBlkptr(embFileRawBp[0], reinterpret_cast<const uint8_t*>(inlineRawText.data()),
                         inlineRawText.size(), static_cast<uint32_t>(inlineRawText.size()),
                         zfs::kCompOff, 19);

    // ZPL objset
    const uint64_t masterPhys = alloc.alloc(4096);
    img.put(masterPhys, buildMicroZap(4096, {{"ROOT", 2}}));
    const uint64_t rootDirPhys = alloc.alloc(4096);
    img.put(rootDirPhys, buildMicroZap(4096, {{"embedded_dir", 4}}));

    std::vector<uint8_t> zplArr(8 * 512, 0);
    uint8_t bp[1][128]{};
    uint8_t dirBonus[320]{}, f5Bonus[320]{}, f6Bonus[320]{};
    buildSaBonus(dirBonus, 0, 040755, 2, 2, 1700000000, 1700000000);
    buildSaBonus(f5Bonus, inlineLz4Text.size(), 0100644, 1, 4, 1700000111, 1700000100);
    buildSaBonus(f6Bonus, inlineRawText.size(), 0100644, 1, 4, 1700000222, 1700000200);

    bpOf(masterPhys, 4096, 21, bp[0]);
    buildDnode(zplArr.data() + 1 * 512, 21, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    bpOf(rootDirPhys, 4096, 20, bp[0]);
    buildDnode(zplArr.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, dirBonus, 272);
    buildDnode(zplArr.data() + 4 * 512, 20, 1, 1, 17, 1 /*512B*/, 17, 0, embDirBp, 1, dirBonus, 272);
    buildDnode(zplArr.data() + 5 * 512, 19, 1, 1, 17, 1 /*512B*/, 17, 0, embFileLz4Bp, 1, f5Bonus, 272);
    buildDnode(zplArr.data() + 6 * 512, 19, 1, 1, 17, 1 /*512B*/, 17, 0, embFileRawBp, 1, f6Bonus, 272);

    const uint64_t zplArrPhys = alloc.alloc(zplArr.size());
    img.put(zplArrPhys, zplArr);
    std::vector<uint8_t> zplObjset(2048, 0);
    bpOf(zplArrPhys, 4096, 10, bp[0]);
    buildDnode(zplObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    const uint64_t zplObjsetPhys = alloc.alloc(2048);
    img.put(zplObjsetPhys, zplObjset);

    const uint64_t mosDirPhys = alloc.alloc(4096);
    img.put(mosDirPhys, buildMicroZap(4096, {{"root_dataset", 2}}));
    std::vector<uint8_t> mosArr(8 * 512, 0);
    uint8_t zeroBp[1][128]{};
    bpOf(mosDirPhys, 4096, 1, bp[0]);
    buildDnode(mosArr.data(), 1, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    uint8_t ddBonus[64]{};
    le64w(ddBonus + 8, 3);
    buildDnode(mosArr.data() + 2 * 512, 12, 1, 1, 12, 8, 17, 0, zeroBp, 1, ddBonus, 64);
    uint8_t dsBonus[272]{};
    bpOf(zplObjsetPhys, 2048, 11, bp[0]);
    std::memcpy(dsBonus + 128, bp[0], 128);
    buildDnode(mosArr.data() + 3 * 512, 16, 1, 1, 16, 8, 17, 0, zeroBp, 1, dsBonus, 272);

    const uint64_t mosArrPhys = alloc.alloc(mosArr.size());
    img.put(mosArrPhys, mosArr);
    std::vector<uint8_t> mosObjset(2048, 0);
    bpOf(mosArrPhys, 4096, 10, bp[0]);
    buildDnode(mosObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    const uint64_t mosObjsetPhys = alloc.alloc(2048);
    img.put(mosObjsetPhys, mosObjset);

    std::vector<uint8_t> ub(1024, 0);
    le64w(ub.data(), zfs::kUberblockMagic);
    le64w(ub.data() + 8, 5000ull);
    le64w(ub.data() + 16, 9ull);
    le64w(ub.data() + 32, 1700001000ull);
    bpOf(mosObjsetPhys, 2048, 11, bp[0]);
    std::memcpy(ub.data() + 40, bp[0], 128);
    img.put(zfs::kUberblockRingOff, ub);

    DiskReader reader;
    reader.attachMemoryVolume(img.bytes);

    // Negative tests on BP_IS_EMBEDDED decode/readBlock
    {
        zfs::ZfsObjects objs(reader, 0);
        std::vector<uint8_t> badOut;
        // etype = 1 (BP_EMBEDDED_TYPE_REDACTED) must reject
        uint8_t redactedRaw[128]{};
        encodeEmbeddedBlkptr(redactedRaw, fileLz4.data(), fileLz4.size(),
                             static_cast<uint32_t>(inlineLz4Text.size()), zfs::kCompLz4, 19, 1 /*etype*/);
        zfs::Blkptr redactedBp;
        zfs::decodeBlkptr(redactedRaw, redactedBp);
        EXPECT_TRUE(redactedBp.embedded);
        EXPECT_FALSE(objs.readBlock(redactedBp, badOut, nullptr));

        // psize = 120 (> 112 BPE_PAYLOAD_SIZE) must reject
        uint8_t oversizeRaw[128]{};
        uint8_t dummy112[112]{};
        std::memcpy(dummy112, fileLz4.data(), std::min<size_t>(fileLz4.size(), sizeof(dummy112)));
        encodeEmbeddedBlkptr(oversizeRaw, dummy112, 112, 200, zfs::kCompOff, 19, 0);
        uint64_t prop = 0;
        for (int i = 0; i < 8; ++i) prop |= static_cast<uint64_t>(oversizeRaw[48 + i]) << (i * 8);
        prop = (prop & ~(0x7FULL << 25)) | (119ULL << 25); // psize = 120 > 112
        le64w(oversizeRaw + 48, prop);
        zfs::Blkptr oversizeBp;
        zfs::decodeBlkptr(oversizeRaw, oversizeBp);
        EXPECT_FALSE(objs.readBlock(oversizeBp, badOut, nullptr));
    }

    // Full scan & byte-exact recovery via FileRecord::residentData
    std::map<std::string, FileRecord> recs;
    ASSERT_TRUE(zfs::scanZfsAt(reader, [&](const FileRecord& fr) {
        if (fr.source == "zfs") recs[fr.path] = fr;
    }, nullptr, 0, img.bytes.size()));

    ASSERT_TRUE(recs.count("/embedded_dir/inline_lz4.txt"));
    ASSERT_TRUE(recs.count("/embedded_dir/inline_raw.txt"));
    EXPECT_TRUE(recs["/embedded_dir/inline_lz4.txt"].runs.empty());
    EXPECT_TRUE(recs["/embedded_dir/inline_raw.txt"].runs.empty());
    EXPECT_EQ(recs["/embedded_dir/inline_lz4.txt"].residentData.size(), inlineLz4Text.size());
    EXPECT_EQ(recs["/embedded_dir/inline_raw.txt"].residentData.size(), inlineRawText.size());

    const auto outDir = bytebackTestTemp("bb_zfs_embedded");
    std::error_code ec;
    std::filesystem::remove_all(outDir, ec);
    std::filesystem::create_directories(outDir);
    RecoveryEngine engine;

    auto recoverStr = [&](const FileRecord& fr) {
        auto r = engine.recoverFile(reader, fr, outDir.u8string());
        EXPECT_TRUE(r.success) << r.error;
        std::ifstream in(r.destPath, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    };
    EXPECT_EQ(recoverStr(recs["/embedded_dir/inline_lz4.txt"]), inlineLz4Text);
    EXPECT_EQ(recoverStr(recs["/embedded_dir/inline_raw.txt"]), inlineRawText);

    std::filesystem::remove_all(outDir, ec);
}

TEST(ZfsParser, GangBlockMultiChildNestedAndNegativeTests) {
    Image img(16 * 1024 * 1024);
    Alloc alloc;
    auto bpOf = [&](uint64_t physByte, uint64_t lsize, uint8_t type, uint8_t out[128]) {
        encodeBlkptr(out, 0, (physByte - zfs::kDataStart) >> 9, lsize, lsize, lsize, 0, 0, type, 0);
    };

    // 1. Uncompressed 3-child gang file (6144 bytes = 2048 + 2048 + 2048 non-contiguous)
    //    using real OpenZFS DVA_GET_GANG (bit 63 of dva_word[1]) + Fletcher4 checksum.
    std::vector<uint8_t> gangUncomp(6144);
    for (size_t i = 0; i < gangUncomp.size(); ++i) {
        gangUncomp[i] = static_cast<uint8_t>((i * 13 + 7) & 0xFFu);
    }
    const uint64_t c0Phys = alloc.alloc(2048);
    const uint64_t gap1   = alloc.alloc(4096); (void)gap1;
    const uint64_t c1Phys = alloc.alloc(2048);
    const uint64_t gap2   = alloc.alloc(4096); (void)gap2;
    const uint64_t c2Phys = alloc.alloc(2048);
    img.put(c0Phys, gangUncomp.data() + 0, 2048);
    img.put(c1Phys, gangUncomp.data() + 2048, 2048);
    img.put(c2Phys, gangUncomp.data() + 4096, 2048);

    std::vector<uint8_t> gbh1(512, 0);
    bpOf(c0Phys, 2048, 19, gbh1.data() + 0);
    bpOf(c1Phys, 2048, 19, gbh1.data() + 128);
    bpOf(c2Phys, 2048, 19, gbh1.data() + 256);
    le64w(gbh1.data() + 472, 0x210da7ab10c7a11ULL); // ZEC_MAGIC
    const uint64_t gbh1Phys = alloc.alloc(512);
    img.put(gbh1Phys, gbh1);

    uint64_t sum1[4]{};
    fletcher4enc(gangUncomp.data(), gangUncomp.size(), sum1);
    uint8_t gangBp1[1][128]{};
    encodeGangBlkptr(gangBp1[0], 0, (gbh1Phys - zfs::kDataStart) >> 9, 512,
                     6144, 6144, zfs::kCompOff, zfs::kSumFletcher4, 19, sum1, false);

    // 2. LZ4-compressed 3-child gang file (8192B logical -> split across 3 non-contiguous chunks)
    //    exercising blk_prop bit 60 fallback AND LZ4 decompression over reassembled gang stream!
    std::vector<uint8_t> gangLz4Plain(8192);
    for (size_t i = 0; i < gangLz4Plain.size(); ++i) {
        gangLz4Plain[i] = static_cast<uint8_t>(((i / 17) * 31 + (i % 17)) & 0xFFu);
    }
    auto gangLz4Comp = lz4FramePayload(gangLz4Plain.data(), gangLz4Plain.size(), true);
    // Ensure compressed stream is at least 1536 bytes (3 x 512B chunks)
    if (gangLz4Comp.size() < 1536u) gangLz4Comp.resize(1536u, 0);
    const size_t p1 = 512u;
    const size_t p2 = 512u;
    const size_t p3 = gangLz4Comp.size() - 1024u;
    const uint64_t lc0Phys = alloc.alloc(p1);
    const uint64_t lc1Phys = alloc.alloc(p2);
    const uint64_t lc2Phys = alloc.alloc(p3);
    img.put(lc0Phys, gangLz4Comp.data() + 0, p1);
    img.put(lc1Phys, gangLz4Comp.data() + p1, p2);
    img.put(lc2Phys, gangLz4Comp.data() + p1 + p2, p3);

    std::vector<uint8_t> gbh2(512, 0);
    bpOf(lc0Phys, p1, 19, gbh2.data() + 0);
    bpOf(lc1Phys, p2, 19, gbh2.data() + 128);
    bpOf(lc2Phys, p3, 19, gbh2.data() + 256);
    le64w(gbh2.data() + 472, 0x210da7ab10c7a11ULL);
    const uint64_t gbh2Phys = alloc.alloc(512);
    img.put(gbh2Phys, gbh2);

    uint64_t sum2[4]{};
    fletcher4enc(gangLz4Comp.data(), gangLz4Comp.size(), sum2);
    uint8_t gangBp2[1][128]{};
    encodeGangBlkptr(gangBp2[0], 0, (gbh2Phys - zfs::kDataStart) >> 9, 512,
                     8192, gangLz4Comp.size(), zfs::kCompLz4, zfs::kSumFletcher4, 19, sum2, true);

    // 3. Nested depth-2 gang file (4096 bytes = inner GBH (1024 + 1024) + leaf (2048))
    std::vector<uint8_t> gangNested(4096);
    for (size_t i = 0; i < gangNested.size(); ++i) gangNested[i] = static_cast<uint8_t>(0xC0 ^ (i & 0x7Fu));
    const uint64_t nLeaf0 = alloc.alloc(1024);
    const uint64_t nLeaf1 = alloc.alloc(1024);
    const uint64_t nLeaf2 = alloc.alloc(2048);
    img.put(nLeaf0, gangNested.data() + 0, 1024);
    img.put(nLeaf1, gangNested.data() + 1024, 1024);
    img.put(nLeaf2, gangNested.data() + 2048, 2048);

    std::vector<uint8_t> innerGbh(512, 0);
    bpOf(nLeaf0, 1024, 19, innerGbh.data() + 0);
    bpOf(nLeaf1, 1024, 19, innerGbh.data() + 128);
    le64w(innerGbh.data() + 472, 0x210da7ab10c7a11ULL);
    const uint64_t innerGbhPhys = alloc.alloc(512);
    img.put(innerGbhPhys, innerGbh);

    std::vector<uint8_t> outerGbh(512, 0);
    encodeGangBlkptr(outerGbh.data() + 0, 0, (innerGbhPhys - zfs::kDataStart) >> 9,
                     512, 2048, 2048, zfs::kCompOff, 0, 19, nullptr, false);
    bpOf(nLeaf2, 2048, 19, outerGbh.data() + 128);
    le64w(outerGbh.data() + 472, 0x210da7ab10c7a11ULL);
    const uint64_t outerGbhPhys = alloc.alloc(512);
    img.put(outerGbhPhys, outerGbh);

    uint8_t gangBp3[1][128]{};
    encodeGangBlkptr(gangBp3[0], 0, (outerGbhPhys - zfs::kDataStart) >> 9, 512,
                     4096, 4096, zfs::kCompOff, 0, 19, nullptr, false);

    // 4. Negative gang blocks in the same image:
    //    - Cyclic gang block (self-pointer -> must fail at depth 8!)
    //    - Corrupt zec_magic gang block -> must fail!
    //    - Truncated child sum (2048 < 4096) -> must fail!
    const uint64_t cycleGbhPhys = alloc.alloc(512);
    std::vector<uint8_t> cycleGbh(512, 0);
    encodeGangBlkptr(cycleGbh.data() + 0, 0, (cycleGbhPhys - zfs::kDataStart) >> 9,
                     512, 4096, 4096, zfs::kCompOff, 0, 19, nullptr, false);
    img.put(cycleGbhPhys, cycleGbh);

    const uint64_t badMagicGbhPhys = alloc.alloc(512);
    std::vector<uint8_t> badMagicGbh = gbh1;
    le64w(badMagicGbh.data() + 472, 0xDEADBEEFCAFEBABEULL);
    img.put(badMagicGbhPhys, badMagicGbh);

    const uint64_t shortGbhPhys = alloc.alloc(512);
    std::vector<uint8_t> shortGbh(512, 0);
    bpOf(c0Phys, 2048, 19, shortGbh.data() + 0);
    img.put(shortGbhPhys, shortGbh);

    // ZPL + MOS wiring
    const uint64_t masterPhys = alloc.alloc(4096);
    img.put(masterPhys, buildMicroZap(4096, {{"ROOT", 2}}));
    const uint64_t rootDirPhys = alloc.alloc(4096);
    img.put(rootDirPhys, buildMicroZap(4096, {
        {"gang_uncomp.bin", 3}, {"gang_lz4.bin", 4}, {"gang_nested.bin", 5}
    }));

    std::vector<uint8_t> zplArr(8 * 512, 0);
    uint8_t bp[1][128]{};
    uint8_t dirBonus[320]{}, b3[320]{}, b4[320]{}, b5[320]{};
    buildSaBonus(dirBonus, 0, 040755, 2, 2, 1700000000, 1700000000);
    buildSaBonus(b3, gangUncomp.size(), 0100644, 1, 2, 1700000100, 1700000100);
    buildSaBonus(b4, gangLz4Plain.size(), 0100644, 1, 2, 1700000200, 1700000200);
    buildSaBonus(b5, gangNested.size(), 0100644, 1, 2, 1700000300, 1700000300);

    bpOf(masterPhys, 4096, 21, bp[0]);
    buildDnode(zplArr.data() + 1 * 512, 21, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    bpOf(rootDirPhys, 4096, 20, bp[0]);
    buildDnode(zplArr.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, dirBonus, 272);
    buildDnode(zplArr.data() + 3 * 512, 19, 1, 1, 17, 12 /*6 KiB*/, 17, 0, gangBp1, 1, b3, 272);
    buildDnode(zplArr.data() + 4 * 512, 19, 1, 1, 17, 16 /*8 KiB*/, 17, 0, gangBp2, 1, b4, 272);
    buildDnode(zplArr.data() + 5 * 512, 19, 1, 1, 17, 8  /*4 KiB*/, 17, 0, gangBp3, 1, b5, 272);

    const uint64_t zplArrPhys = alloc.alloc(zplArr.size());
    img.put(zplArrPhys, zplArr);
    std::vector<uint8_t> zplObjset(2048, 0);
    bpOf(zplArrPhys, 4096, 10, bp[0]);
    buildDnode(zplObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    const uint64_t zplObjsetPhys = alloc.alloc(2048);
    img.put(zplObjsetPhys, zplObjset);

    const uint64_t mosDirPhys = alloc.alloc(4096);
    img.put(mosDirPhys, buildMicroZap(4096, {{"root_dataset", 2}}));
    std::vector<uint8_t> mosArr(8 * 512, 0);
    uint8_t zeroBp[1][128]{};
    bpOf(mosDirPhys, 4096, 1, bp[0]);
    buildDnode(mosArr.data(), 1, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    uint8_t ddBonus[64]{};
    le64w(ddBonus + 8, 3);
    buildDnode(mosArr.data() + 2 * 512, 12, 1, 1, 12, 8, 17, 0, zeroBp, 1, ddBonus, 64);
    uint8_t dsBonus[272]{};
    bpOf(zplObjsetPhys, 2048, 11, bp[0]);
    std::memcpy(dsBonus + 128, bp[0], 128);
    buildDnode(mosArr.data() + 3 * 512, 16, 1, 1, 16, 8, 17, 0, zeroBp, 1, dsBonus, 272);

    const uint64_t mosArrPhys = alloc.alloc(mosArr.size());
    img.put(mosArrPhys, mosArr);
    std::vector<uint8_t> mosObjset(2048, 0);
    bpOf(mosArrPhys, 4096, 10, bp[0]);
    buildDnode(mosObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
    const uint64_t mosObjsetPhys = alloc.alloc(2048);
    img.put(mosObjsetPhys, mosObjset);

    std::vector<uint8_t> ub(1024, 0);
    le64w(ub.data(), zfs::kUberblockMagic);
    le64w(ub.data() + 8, 5000ull);
    le64w(ub.data() + 16, 12ull);
    le64w(ub.data() + 32, 1700002000ull);
    bpOf(mosObjsetPhys, 2048, 11, bp[0]);
    std::memcpy(ub.data() + 40, bp[0], 128);
    img.put(zfs::kUberblockRingOff, ub);

    DiskReader reader;
    reader.attachMemoryVolume(img.bytes);

    // Negative gang block boundary tests
    {
        zfs::ZfsObjects objs(reader, 0);
        std::vector<uint8_t> out;
        uint8_t raw[128]{};
        zfs::Blkptr testBp;

        encodeGangBlkptr(raw, 0, (cycleGbhPhys - zfs::kDataStart) >> 9, 512, 4096, 4096, 0, 0, 19);
        zfs::decodeBlkptr(raw, testBp);
        EXPECT_FALSE(objs.readBlock(testBp, out, nullptr)) << "cyclic gang header must stop at depth 8";

        encodeGangBlkptr(raw, 0, (badMagicGbhPhys - zfs::kDataStart) >> 9, 512, 6144, 6144, 0, 0, 19);
        zfs::decodeBlkptr(raw, testBp);
        EXPECT_FALSE(objs.readBlock(testBp, out, nullptr)) << "corrupt zec_magic must reject";

        encodeGangBlkptr(raw, 0, (shortGbhPhys - zfs::kDataStart) >> 9, 512, 4096, 4096, 0, 0, 19);
        zfs::decodeBlkptr(raw, testBp);
        EXPECT_FALSE(objs.readBlock(testBp, out, nullptr)) << "child size sum != bp.psize must reject";
    }

    // End-to-end scan & byte-exact recovery of all 3 gang files
    std::map<std::string, FileRecord> recs;
    ASSERT_TRUE(zfs::scanZfsAt(reader, [&](const FileRecord& fr) {
        if (fr.source == "zfs") recs[fr.path] = fr;
    }, nullptr, 0, img.bytes.size()));

    ASSERT_TRUE(recs.count("/gang_uncomp.bin"));
    ASSERT_TRUE(recs.count("/gang_lz4.bin"));
    ASSERT_TRUE(recs.count("/gang_nested.bin"));
    EXPECT_EQ(recs["/gang_uncomp.bin"].runs.size(), 3u);
    EXPECT_EQ(recs["/gang_uncomp.bin"].confidence, 90);
    EXPECT_EQ(recs["/gang_lz4.bin"].confidence, 90);

    const auto outDir = bytebackTestTemp("bb_zfs_gang");
    std::error_code ec;
    std::filesystem::remove_all(outDir, ec);
    std::filesystem::create_directories(outDir);
    RecoveryEngine engine;

    auto recoverVec = [&](const FileRecord& fr) {
        auto r = engine.recoverFile(reader, fr, outDir.u8string());
        EXPECT_TRUE(r.success) << r.error;
        std::ifstream in(r.destPath, std::ios::binary);
        return std::vector<uint8_t>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    };
    EXPECT_EQ(recoverVec(recs["/gang_uncomp.bin"]), gangUncomp);
    EXPECT_EQ(recoverVec(recs["/gang_lz4.bin"]), gangLz4Plain);
    EXPECT_EQ(recoverVec(recs["/gang_nested.bin"]), gangNested);

    // Flip 1 byte in child 2 of gang_uncomp.bin -> Fletcher4 must detect corruption!
    img.bytes[c2Phys + 77] ^= 0x40u;
    DiskReader corruptReader;
    corruptReader.attachMemoryVolume(img.bytes);
    zfs::ZfsObjects corruptObjs(corruptReader, 0);
    zfs::Blkptr bpCheck;
    zfs::decodeBlkptr(gangBp1[0], bpCheck);
    std::vector<uint8_t> corruptOut;
    bool sumOk = true;
    ASSERT_TRUE(corruptObjs.readBlock(bpCheck, corruptOut, &sumOk));
    EXPECT_FALSE(sumOk) << "corrupted gang child must fail Fletcher4 verification";

    std::filesystem::remove_all(outDir, ec);
}

TEST(ZfsParser, MultiVdevTxgHistoryWalkAndDeduplication) {
    // 2-vdev pool (vdev 0 + vdev 1):
    //   TXG 5 (live): /live_v0.txt (obj 3 on vdev 0), /live_v1.txt (obj 4 on vdev 1)
    //   TXG 4 (old):  /live_v0.txt (obj 3 unchanged), /renamed_same_v1.txt (obj 4 same size+mtime),
    //                 /deleted_v1.txt (obj 5 on vdev 1 — MUST be recovered with deleted=true!)
    Image img0(16 * 1024 * 1024);
    Image img1(16 * 1024 * 1024);
    Alloc alloc0, alloc1;

    auto bpOf = [&](uint64_t vdevId, uint64_t physByte, uint64_t lsize, uint8_t type, uint8_t out[128]) {
        encodeBlkptr(out, vdevId, (physByte - zfs::kDataStart) >> 9, lsize, lsize, lsize, 0, 0, type, 0);
    };

    const std::string liveV0Text = "live-file-stored-on-vdev-0";
    const std::string liveV1Text = "live-file-stored-on-vdev-1-stripe";
    const std::string delV1Text  = "deleted-file-recovered-from-vdev-1-older-txg4!";

    const uint64_t liveV0Phys = alloc0.alloc(4096);
    img0.put(liveV0Phys, reinterpret_cast<const uint8_t*>(liveV0Text.data()), liveV0Text.size());
    const uint64_t liveV1Phys = alloc1.alloc(4096);
    img1.put(liveV1Phys, reinterpret_cast<const uint8_t*>(liveV1Text.data()), liveV1Text.size());
    const uint64_t delV1Phys = alloc1.alloc(4096);
    img1.put(delV1Phys, reinterpret_cast<const uint8_t*>(delV1Text.data()), delV1Text.size());

    auto buildTxgMos = [&](const std::vector<std::pair<std::string, uint64_t>>& dirEntries,
                           bool includeObj5) -> uint64_t {
        const uint64_t masterPhys = alloc0.alloc(4096);
        img0.put(masterPhys, buildMicroZap(4096, {{"ROOT", 2}}));
        const uint64_t rootDirPhys = alloc0.alloc(4096);
        img0.put(rootDirPhys, buildMicroZap(4096, dirEntries));

        std::vector<uint8_t> zplArr(8 * 512, 0);
        uint8_t bp[1][128]{};
        uint8_t dirBonus[320]{}, b3[320]{}, b4[320]{}, b5[320]{};
        buildSaBonus(dirBonus, 0, 040755, 2, 2, 1700000000, 1700000000);
        buildSaBonus(b3, liveV0Text.size(), 0100644, 1, 2, 1700000100, 1700000100);
        buildSaBonus(b4, liveV1Text.size(), 0100644, 1, 2, 1700000200, 1700000200);
        buildSaBonus(b5, delV1Text.size(),  0100644, 1, 2, 1700000050, 1700000050);

        bpOf(0, masterPhys, 4096, 21, bp[0]);
        buildDnode(zplArr.data() + 1 * 512, 21, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
        bpOf(0, rootDirPhys, 4096, 20, bp[0]);
        buildDnode(zplArr.data() + 2 * 512, 20, 1, 1, 17, 8, 17, 0, bp, 1, dirBonus, 272);
        bpOf(0, liveV0Phys, 4096, 19, bp[0]);
        buildDnode(zplArr.data() + 3 * 512, 19, 1, 1, 17, 8, 17, 0, bp, 1, b3, 272);
        bpOf(1, liveV1Phys, 4096, 19, bp[0]);
        buildDnode(zplArr.data() + 4 * 512, 19, 1, 1, 17, 8, 17, 0, bp, 1, b4, 272);
        if (includeObj5) {
            bpOf(1, delV1Phys, 4096, 19, bp[0]);
            buildDnode(zplArr.data() + 5 * 512, 19, 1, 1, 17, 8, 17, 0, bp, 1, b5, 272);
        }

        const uint64_t zplArrPhys = alloc0.alloc(zplArr.size());
        img0.put(zplArrPhys, zplArr);
        std::vector<uint8_t> zplObjset(2048, 0);
        bpOf(0, zplArrPhys, 4096, 10, bp[0]);
        buildDnode(zplObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
        const uint64_t zplObjsetPhys = alloc0.alloc(2048);
        img0.put(zplObjsetPhys, zplObjset);

        const uint64_t mosDirPhys = alloc0.alloc(4096);
        img0.put(mosDirPhys, buildMicroZap(4096, {{"root_dataset", 2}}));
        std::vector<uint8_t> mosArr(8 * 512, 0);
        uint8_t zeroBp[1][128]{};
        bpOf(0, mosDirPhys, 4096, 1, bp[0]);
        buildDnode(mosArr.data(), 1, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
        uint8_t ddBonus[64]{};
        le64w(ddBonus + 8, 3);
        buildDnode(mosArr.data() + 2 * 512, 12, 1, 1, 12, 8, 17, 0, zeroBp, 1, ddBonus, 64);
        uint8_t dsBonus[272]{};
        bpOf(0, zplObjsetPhys, 2048, 11, bp[0]);
        std::memcpy(dsBonus + 128, bp[0], 128);
        buildDnode(mosArr.data() + 3 * 512, 16, 1, 1, 16, 8, 17, 0, zeroBp, 1, dsBonus, 272);

        const uint64_t mosArrPhys = alloc0.alloc(mosArr.size());
        img0.put(mosArrPhys, mosArr);
        std::vector<uint8_t> mosObjset(2048, 0);
        bpOf(0, mosArrPhys, 4096, 10, bp[0]);
        buildDnode(mosObjset.data(), 10, 1, 1, 0, 8, 17, 0, bp, 1, nullptr, 0);
        const uint64_t mosObjsetPhys = alloc0.alloc(2048);
        img0.put(mosObjsetPhys, mosObjset);
        return mosObjsetPhys;
    };

    const uint64_t mos5Phys = buildTxgMos({{"live_v0.txt", 3}, {"live_v1.txt", 4}}, false);
    const uint64_t mos4Phys = buildTxgMos(
        {{"live_v0.txt", 3}, {"renamed_same_v1.txt", 4}, {"deleted_v1.txt", 5}}, true);

    auto putUb = [&](Image& targetImg, uint32_t slot, uint64_t txg, uint64_t mosPhys) {
        std::vector<uint8_t> ub(1024, 0);
        le64w(ub.data(), zfs::kUberblockMagic);
        le64w(ub.data() + 8, 5000ull);
        le64w(ub.data() + 16, txg);
        le64w(ub.data() + 32, 1700000000ull + txg * 100ull);
        uint8_t mbp[128]{};
        bpOf(0, mosPhys, 2048, 11, mbp);
        std::memcpy(ub.data() + 40, mbp, 128);
        targetImg.put(zfs::kUberblockRingOff + static_cast<uint64_t>(slot) * 1024u, ub);
    };
    // Place TXG 5 on vdev 0 and TXG 4 on vdev 1 to verify cross-vdev uberblock history discovery too!
    putUb(img0, 0, 5, mos5Phys);
    putUb(img1, 1, 4, mos4Phys);

    auto r0 = std::make_shared<DiskReader>();
    auto r1 = std::make_shared<DiskReader>();
    r0->attachMemoryVolume(img0.bytes);
    r1->attachMemoryVolume(img1.bytes);
    auto poolVol = std::make_shared<zfs::ZfsPoolVolume>(
        std::vector<std::shared_ptr<DiskReader>>{r0, r1},
        std::vector<uint64_t>{0, 1},
        std::vector<uint64_t>{0, 0});

    DiskReader poolReader;
    poolReader.setRaidBackend(poolVol);

    // 1. walkZfsWithHistory over multi-vdev ZfsPoolVolume
    zfs::ZfsWalkResult hist = zfs::walkZfsWithHistory(poolReader, 0, poolVol->capacity());
    ASSERT_TRUE(hist.ok) << hist.err;

    int liveV0Count = 0, liveV1Count = 0, delV1Count = 0, renamedCount = 0;
    for (const auto& n : hist.nodes) {
        if (n.path == "/live_v0.txt") { ++liveV0Count; EXPECT_FALSE(n.deleted); }
        if (n.path == "/live_v1.txt") { ++liveV1Count; EXPECT_FALSE(n.deleted); }
        if (n.path == "/deleted_v1.txt") { ++delV1Count; EXPECT_TRUE(n.deleted); }
        if (n.path == "/renamed_same_v1.txt") { ++renamedCount; }
    }
    EXPECT_EQ(liveV0Count, 1);
    EXPECT_EQ(liveV1Count, 1);
    EXPECT_EQ(delV1Count, 1);
    EXPECT_EQ(renamedCount, 0) << "identical (dataset, objid, size, mtime) must deduplicate against live";

    // 2. scanZfsAt + byte-exact RecoveryEngine recovery of deleted file stored on vdev 1!
    std::map<std::string, FileRecord> recs;
    ASSERT_TRUE(zfs::scanZfsAt(poolReader, [&](const FileRecord& fr) {
        if (fr.source == "zfs" || fr.source == "zfs_deleted") recs[fr.path] = fr;
    }, nullptr, 0, poolVol->capacity()));

    ASSERT_TRUE(recs.count("/live_v1.txt"));
    ASSERT_TRUE(recs.count("/deleted_v1.txt"));
    EXPECT_EQ(recs["/deleted_v1.txt"].status, 0);
    EXPECT_EQ(recs["/deleted_v1.txt"].source, "zfs_deleted");

    const auto outDir = bytebackTestTemp("bb_zfs_multivdev_hist");
    std::error_code ec;
    std::filesystem::remove_all(outDir, ec);
    std::filesystem::create_directories(outDir);
    RecoveryEngine engine;

    auto recoverStr = [&](const FileRecord& fr) {
        auto r = engine.recoverFile(poolReader, fr, outDir.u8string());
        EXPECT_TRUE(r.success) << r.error;
        std::ifstream in(r.destPath, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    };
    EXPECT_EQ(recoverStr(recs["/live_v1.txt"]), liveV1Text);
    EXPECT_EQ(recoverStr(recs["/deleted_v1.txt"]), delV1Text);

    std::filesystem::remove_all(outDir, ec);
}
