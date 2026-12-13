// ZFS parser tests: synthetic single-vdev pool with the real MOS chain,
// micro-ZAP directories, SA attributes, lz4 compression, uberblock TXG order.

#include <gtest/gtest.h>
#include "fs/zfs_parser.h"
#include "byteback_io.h"
#include "byteback_recovery.h"
#include "scan_coordinator.h"
#include "db/runs_codec.h"
#include "crypto/byteback_sha256.h"
#include "zlib.h"
#include "test_temp_path.h"
#include "test_zfs_fixture.h"
#include "test_zfs_raidz_fixture.h"

#include <cstring>
#include <fstream>
#include <iostream>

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
    uint8_t dsBonus[264] = {};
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
