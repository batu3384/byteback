// Storage Spaces assembly tests: synthetic pools written with the inverse
// fixture (valid CRCs, slots, records), verified byte-exact through the
// assembled volume — simple striping, mirror degrade, parity rebuild.

#include <gtest/gtest.h>
#include "fs/storage_spaces.h"
#include "byteback_io.h"
#include "byteback_recovery.h"
#include "scan_coordinator.h"
#include "fixtures/volume_fixtures.h"
#include "test_temp_path.h"
#include "test_ss_fixture.h"

#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <vector>

using namespace byteback;

namespace {

struct PoolFiles {
    std::vector<std::filesystem::path> paths;
    std::filesystem::path dir;
    ~PoolFiles() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

// Deterministic content byte: position-dependent so any misplacement shows.
uint8_t contentByte(uint64_t virtPos) {
    return static_cast<uint8_t>((virtPos * 2654435761u) >> 24 ^ (virtPos >> 7));
}

ssfix::FixturePool makePool(uint32_t numDrives, uint32_t resiliency, uint32_t redundancy,
                            uint32_t copies, uint32_t columns, uint64_t interleave,
                            uint64_t spaceSize) {
    ssfix::FixturePool pool;
    for (int i = 0; i < 16; ++i) pool.guid[i] = static_cast<uint8_t>(0xA0 + i);
    for (uint32_t i = 0; i < numDrives; ++i) {
        ssfix::FixtureDrive d;
        for (int j = 0; j < 16; ++j) d.guid[j] = static_cast<uint8_t>(0x10 + i * 16 + j);
        d.name = "drive" + std::to_string(i);
        d.size = 768ULL << 20;          // 512 MiB metadata/head + one unit of data
        d.dataSize = 256ULL << 20;      // one full 256 MiB unit
        pool.drives.push_back(d);
    }
    ssfix::FixtureSpace s;
    s.id = 1;
    for (int j = 0; j < 16; ++j) s.guid[j] = static_cast<uint8_t>(0x50 + j);
    s.name = "space";
    s.kind = 2;
    s.size = spaceSize;
    s.thin = false;
    s.colExtent = ssfix::kUnit;
    s.resiliency = resiliency;
    s.redundancy = redundancy;
    s.copies = copies;
    s.columns = columns;
    s.interleave = interleave;
    pool.spaces.push_back(s);
    return pool;
}

// Write member images and return their paths. Members sized 768 MiB (sparse).
PoolFiles writePool(const ssfix::FixturePool& pool, const char* tag) {
    PoolFiles out;
    out.dir = bytebackTestTemp(tag);
    std::filesystem::remove_all(out.dir);
    std::filesystem::create_directories(out.dir);
    for (size_t i = 0; i < pool.drives.size(); ++i) {
        auto p = out.dir / ("member" + std::to_string(i) + ".img");
        ssfix::writeMemberImage(p.u8string(), pool, static_cast<uint32_t>(i), 768ULL << 20);
        out.paths.push_back(p);
    }
    return out;
}

std::vector<std::pair<std::shared_ptr<DiskReader>, uint64_t>> openMembers(
    const PoolFiles& files, size_t count = SIZE_MAX, size_t skip = SIZE_MAX) {
    std::vector<std::pair<std::shared_ptr<DiskReader>, uint64_t>> members;
    const size_t n = std::min(count, files.paths.size());
    for (size_t i = 0; i < n; ++i) {
        if (i == skip) continue;
        auto r = std::make_shared<DiskReader>();
        std::string err;
        if (!r->attachEvidenceImage(files.paths[i].u8string(), &err)) return {};
        members.push_back({std::move(r), 0});
    }
    return members;
}

// Write virtual-space content into the member images using the simple/mirror
// striping geometry (inverse direction of the volume read math).
void writeVirtualStriped(const PoolFiles& files, uint32_t columns, uint64_t interleave,
                         uint64_t colExtent, uint64_t voff, const uint8_t* data, size_t len) {
    const uint64_t groupBytes = static_cast<uint64_t>(columns) * colExtent;
    const uint64_t groupUnits = groupBytes / ssfix::kUnit;
    size_t done = 0;
    while (done < len) {
        const uint64_t pos = voff + done;
        const uint64_t groupIndex = pos / groupBytes;
        const uint64_t x = pos % groupBytes;
        const uint64_t k = x / interleave;
        const uint64_t in = x % interleave;
        size_t n = static_cast<size_t>(interleave - in);
        if (n > len - done) n = len - done;
        const uint32_t col = static_cast<uint32_t>(k % columns);
        const uint64_t extOff = (k / columns) * interleave + in;
        (void)groupIndex; // single-group fixtures: vunit 0
        const uint64_t phys = ssfix::kDataArea + static_cast<uint64_t>(col) * 0 + extOff;
        // column c lives on drive c at dunit 0 in these fixtures
        ssfix::writePayload(files.paths[col].u8string(), ssfix::extentPhys(0, extOff), data + done, n);
        (void)phys;
        done += n;
    }
}

} // namespace

TEST(StorageSpaces, DriveHeaderRoundtripAndCrcRejection) {
    ssfix::FixturePool pool = makePool(1, 1, 0, 1, 1, 256 * 1024, 256ULL << 20);
    PoolFiles files = writePool(pool, "bb_ss_hdr");
    std::ifstream in(files.paths[0], std::ios::binary);
    std::vector<uint8_t> hdr(512);
    in.read(reinterpret_cast<char*>(hdr.data()), 512);

    sspaces::DriveHeader parsed;
    ASSERT_TRUE(sspaces::parseDriveHeader(hdr.data(), hdr.size(), parsed));
    EXPECT_EQ(parsed.version, 2);
    EXPECT_EQ(std::memcmp(parsed.poolGuid, pool.guid, 16), 0);

    hdr[100] ^= 0xFF;
    EXPECT_FALSE(sspaces::parseDriveHeader(hdr.data(), hdr.size(), parsed))
        << "a corrupted byte must fail the CRC";
}

TEST(StorageSpaces, DatabaseDecodesPoolDriveSpaceExtent) {
    ssfix::FixturePool pool = makePool(2, 1, 0, 1, 2, 256 * 1024, 512ULL << 20);
    pool.extents.push_back({200 + 1, 0, 0, 0, 0, 0});
    pool.extents.push_back({200 + 1, 0, 1, 0, 1, 0});
    PoolFiles files = writePool(pool, "bb_ss_db");

    auto members = openMembers(files, 1);
    ASSERT_EQ(members.size(), 1u);
    uint64_t start = 0, size = 0;
    ASSERT_TRUE(sspaces::findPartition(*members[0].first, start, size));
    EXPECT_EQ(start, 0u);

    sspaces::Database db;
    std::string err;
    ASSERT_TRUE(sspaces::readDatabase(*members[0].first, start, size, pool.guid, db, err)) << err;
    EXPECT_GE(db.records.size(), 4u);

    sspaces::Pool model;
    ASSERT_TRUE(sspaces::buildPool(db, model, err)) << err;
    ASSERT_EQ(model.spaces.size(), 1u);
    EXPECT_EQ(model.spaces[0].columns, 2u);
    EXPECT_EQ(model.spaces[0].interleave, 256u * 1024u);
    EXPECT_EQ(model.drives.size(), 2u);
    EXPECT_EQ(model.extents.size(), 2u);
}

TEST(StorageSpaces, SimpleThreeMembersReadBackExact) {
    constexpr uint32_t kCols = 3;
    constexpr uint64_t kIL = 256 * 1024;
    ssfix::FixturePool pool = makePool(kCols, 1, 0, 1, kCols, kIL, 768ULL << 20);
    for (uint32_t c = 0; c < kCols; ++c)
        pool.extents.push_back({200 + 1, 0, c, 0, c, 0});
    PoolFiles files = writePool(pool, "bb_ss_simple");

    // 900 KiB of position-dependent content crosses several pieces.
    constexpr size_t kLen = 900 * 1024;
    std::vector<uint8_t> content(kLen);
    for (size_t i = 0; i < kLen; ++i) content[i] = contentByte(i);
    writeVirtualStriped(files, kCols, kIL, ssfix::kUnit, 0, content.data(), kLen);

    auto members = openMembers(files);
    ASSERT_EQ(members.size(), kCols);
    std::string err;
    auto vol = assembleStorageSpaces(members, err);
    ASSERT_NE(vol, nullptr) << err;
    EXPECT_EQ(vol->capacity(), 768ULL << 20);

    const std::vector<uint8_t> got = vol->read(0, kLen);
    ASSERT_EQ(got.size(), kLen);
    EXPECT_EQ(std::memcmp(got.data(), content.data(), kLen), 0) << "simple striping must read back byte-exact";

    // unaligned tail read across a piece boundary
    const std::vector<uint8_t> tail = vol->read(kIL - 100, 500);
    ASSERT_EQ(tail.size(), 500u);
    EXPECT_EQ(std::memcmp(tail.data(), content.data() + kIL - 100, 500), 0);
}

TEST(StorageSpaces, MirrorReadsWithOneMemberMissing) {
    constexpr uint64_t kIL = 256 * 1024;
    ssfix::FixturePool pool = makePool(2, 2, 1, 2, 1, kIL, 256ULL << 20);
    // mirror: one column, two copies on two drives
    pool.extents.push_back({200 + 1, 0, 0, 0, 0, 0});
    pool.extents.push_back({200 + 1, 0, 0, 1, 1, 0});
    PoolFiles files = writePool(pool, "bb_ss_mirror");

    constexpr size_t kLen = 600 * 1024;
    std::vector<uint8_t> content(kLen);
    for (size_t i = 0; i < kLen; ++i) content[i] = contentByte(i);
    // mirror copies identical: write the same bytes at the same extent
    // offsets on both members
    for (size_t m = 0; m < 2; ++m)
        ssfix::writePayload(files.paths[m].u8string(), ssfix::extentPhys(0, 0), content.data(), kLen);

    // omit member 1 entirely
    auto members = openMembers(files, SIZE_MAX, 1);
    ASSERT_EQ(members.size(), 1u);
    std::string err;
    auto vol = assembleStorageSpaces(members, err);
    ASSERT_NE(vol, nullptr) << err;
    const std::vector<uint8_t> got = vol->read(0, kLen);
    ASSERT_EQ(got.size(), kLen);
    EXPECT_EQ(std::memcmp(got.data(), content.data(), kLen), 0) << "degraded mirror must serve the live copy";
}

TEST(StorageSpaces, ParitySingleRebuildsMissingColumn) {
    constexpr uint32_t kCols = 3;  // 2 data + 1 parity
    constexpr uint32_t kData = kCols - 1;
    constexpr uint64_t kIL = 512;  // minimum interleave keeps the test small
    ssfix::FixturePool pool = makePool(kCols, 3, 1, 1, kCols, kIL, 512ULL << 20);
    for (uint32_t c = 0; c < kCols; ++c)
        pool.extents.push_back({200 + 1, 0, c, 0, c, 0});
    PoolFiles files = writePool(pool, "bb_ss_par1");

    // one row: pieces 0..1 data, piece 2 = P (xor). rowNum 0 -> column = piece index.
    uint8_t d0[kIL], d1[kIL], p[kIL];
    for (size_t i = 0; i < kIL; ++i) {
        d0[i] = static_cast<uint8_t>(i * 7 + 1);
        d1[i] = static_cast<uint8_t>(i * 13 + 5);
        p[i] = d0[i] ^ d1[i];
    }
    ssfix::writePayload(files.paths[0].u8string(), ssfix::extentPhys(0, 0), d0, kIL);
    ssfix::writePayload(files.paths[1].u8string(), ssfix::extentPhys(0, 0), d1, kIL);
    ssfix::writePayload(files.paths[2].u8string(), ssfix::extentPhys(0, 0), p, kIL);

    // drop the member holding column 1: rebuild through P
    auto members = openMembers(files, SIZE_MAX, 1);
    ASSERT_EQ(members.size(), 2u);
    std::string err;
    auto vol = assembleStorageSpaces(members, err);
    ASSERT_NE(vol, nullptr) << err;

    // virtual layout: piece 0 bytes at [0,512), piece 1 at [512,1024)
    const std::vector<uint8_t> got = vol->read(0, 2 * kIL);
    ASSERT_EQ(got.size(), 2 * kIL);
    EXPECT_EQ(std::memcmp(got.data(), d0, kIL), 0) << "present column byte-exact";
    EXPECT_EQ(std::memcmp(got.data() + kIL, d1, kIL), 0) << "missing column rebuilt through parity";
    (void)kData;
}

TEST(StorageSpaces, ParityRowRotationReadsCorrectColumns) {
    // rotation: row 1 places piece i on column (k*1 + i) % n — verifies the
    // column rotation math rather than only the trivial row-0 layout
    constexpr uint32_t kCols = 3;
    constexpr uint64_t kIL = 512;
    ssfix::FixturePool pool = makePool(kCols, 3, 1, 1, kCols, kIL, 512ULL << 20);
    for (uint32_t c = 0; c < kCols; ++c)
        pool.extents.push_back({200 + 1, 0, c, 0, c, 0});
    PoolFiles files = writePool(pool, "bb_ss_rot");

    // rows 0 and 1, columns rotate on row 1 (dataCols = 2):
    // row 0: piece i -> column i      (0,1,2)
    // row 1: piece i -> column (2+i)%3 (2,0,1)
    uint8_t piece[2][3][kIL];
    for (int r = 0; r < 2; ++r) {
        for (int i = 0; i < 3; ++i) {
            for (size_t x = 0; x < kIL; ++x)
                piece[r][i][x] = static_cast<uint8_t>(r * 31 + i * 7 + x);
        }
        // parity piece (i = 2) = xor of data pieces
        for (size_t x = 0; x < kIL; ++x)
            piece[r][2][x] = piece[r][0][x] ^ piece[r][1][x];
        for (int i = 0; i < 3; ++i) {
            const uint32_t col = static_cast<uint32_t>((2 * r + i) % 3);
            ssfix::writePayload(files.paths[col].u8string(), ssfix::extentPhys(0, r * kIL), piece[r][i], kIL);
        }
    }

    auto members = openMembers(files);
    ASSERT_EQ(members.size(), 3u);
    std::string err;
    auto vol = assembleStorageSpaces(members, err);
    ASSERT_NE(vol, nullptr) << err;

    // virtual: row 0 pieces [0,1024) then row 1 pieces [1024,2048)
    const std::vector<uint8_t> got = vol->read(0, 4 * kIL);
    ASSERT_EQ(got.size(), 4 * kIL);
    for (int r = 0; r < 2; ++r)
        for (int i = 0; i < 2; ++i) {
            const size_t voff = static_cast<size_t>((r * 2 + i)) * kIL;
            EXPECT_EQ(std::memcmp(got.data() + voff, piece[r][i], kIL), 0)
                << "row " << r << " piece " << i << " misplaced";
        }
}

TEST(StorageSpaces, ParityDualRebuildsTwoMissingColumns) {
    // 2 data + P + Q, interleave 512. Q uses the bit-sliced GF(16) math of
    // the format: nibble coefficients c_j = (j+1)/t. The fixture duplicates
    // the multiply so the reconstruction is checked end to end.
    constexpr uint32_t kCols = 4;
    constexpr uint32_t kData = 2;
    constexpr uint64_t kIL = 512;
    ssfix::FixturePool pool = makePool(kCols, 3, 2, 1, kCols, kIL, 768ULL << 20);
    for (uint32_t c = 0; c < kCols; ++c)
        pool.extents.push_back({200 + 1, 0, c, 0, c, 0});
    PoolFiles files = writePool(pool, "bb_ss_par2");

    auto gf16mul = [](uint8_t a, uint8_t b) {
        uint8_t r = 0;
        while (b) {
            if (b & 1) r ^= a;
            b >>= 1;
            a <<= 1;
            if (a & 0x10) a ^= 0x13;
        }
        return static_cast<uint8_t>(r & 0xF);
    };
    auto gf16inv = [&](uint8_t a) {
        for (uint8_t x = 1; x < 16; ++x)
            if (gf16mul(a, x) == 1) return x;
        return static_cast<uint8_t>(0);
    };
    auto hweight = [](uint8_t v) {
        unsigned w = 0;
        while (v) { w += v & 1; v >>= 1; }
        return w;
    };
    auto weight = [&](uint8_t c) {
        unsigned w = 0;
        uint8_t m = c;
        for (int b = 0; b < 4; ++b) {
            w += hweight(m);
            m = gf16mul(m, 2);
        }
        return w;
    };
    // coefficients for k=2 data columns
    unsigned best = ~0u;
    uint8_t bestT = 1;
    for (uint32_t cand = 0; cand <= kData; ++cand) {
        const uint8_t t = cand == 0 ? 1 : static_cast<uint8_t>(cand);
        unsigned w = 0;
        for (uint32_t j = 0; j < kData; ++j)
            w += weight(gf16mul(static_cast<uint8_t>(j + 1), gf16inv(t)));
        if (w < best) { best = w; bestT = t; }
    }
    uint8_t coef[kData];
    for (uint32_t j = 0; j < kData; ++j)
        coef[j] = gf16mul(static_cast<uint8_t>(j + 1), gf16inv(bestT));

    auto mulPiece = [&](uint8_t* dst, const uint8_t* src, uint8_t c, bool add) {
        uint8_t m[4];
        for (int b = 0; b < 4; ++b) m[b] = gf16mul(c, static_cast<uint8_t>(1 << b));
        for (size_t off = 0; off + 512 <= kIL; off += 512) {
            uint8_t tmp[512] = {};
            for (int o = 0; o < 4; ++o)
                for (int b = 0; b < 4; ++b) {
                    if (!(m[b] & (1 << o))) continue;
                    for (int i = 0; i < 128; ++i)
                        tmp[o * 128 + i] ^= src[off + b * 128 + i];
                }
            if (add) {
                for (int i = 0; i < 512; ++i) dst[off + i] ^= tmp[i];
            } else {
                std::memcpy(dst + off, tmp, 512);
            }
        }
    };

    // one row: data pieces 0..1, P at piece 2, Q at piece 3.
    // row 0 rotation: column = (2*0 + i) % 4 = i.
    uint8_t d[kData][kIL], par[kIL] = {}, q[kIL] = {};
    for (size_t x = 0; x < kIL; ++x) {
        d[0][x] = static_cast<uint8_t>(x * 3 + 11);
        d[1][x] = static_cast<uint8_t>(x * 5 + 7);
    }
    for (size_t x = 0; x < kIL; ++x) par[x] = d[0][x] ^ d[1][x];
    for (uint32_t j = 0; j < kData; ++j) mulPiece(q, d[j], coef[j], true);

    ssfix::writePayload(files.paths[0].u8string(), ssfix::extentPhys(0, 0), d[0], kIL);
    ssfix::writePayload(files.paths[1].u8string(), ssfix::extentPhys(0, 0), d[1], kIL);
    ssfix::writePayload(files.paths[2].u8string(), ssfix::extentPhys(0, 0), par, kIL);
    ssfix::writePayload(files.paths[3].u8string(), ssfix::extentPhys(0, 0), q, kIL);

    // verify full population first: everything present reads byte-exact
    {
        auto members = openMembers(files);
        std::string err;
        auto vol = assembleStorageSpaces(members, err);
        ASSERT_NE(vol, nullptr) << err;
        const std::vector<uint8_t> got = vol->read(0, 2 * kIL);
        ASSERT_EQ(got.size(), 2 * kIL);
        EXPECT_EQ(std::memcmp(got.data(), d[0], kIL), 0);
        EXPECT_EQ(std::memcmp(got.data() + kIL, d[1], kIL), 0)
            << "fully populated dual-parity row must pass its P and Q checks";
    }
    // drop BOTH data members: rebuild a and b from P and Q
    {
        auto members = openMembers(files, SIZE_MAX, 0); // skip member 0
        // also drop member 1: keep only parity members 2 and 3
        std::vector<std::pair<std::shared_ptr<DiskReader>, uint64_t>> parityOnly;
        for (size_t i = 2; i < files.paths.size(); ++i) {
            auto r = std::make_shared<DiskReader>();
            std::string oerr;
            ASSERT_TRUE(r->attachEvidenceImage(files.paths[i].u8string(), &oerr));
            parityOnly.push_back({std::move(r), 0});
        }
        std::string err;
        auto vol = assembleStorageSpaces(parityOnly, err);
        ASSERT_NE(vol, nullptr) << err;
        const std::vector<uint8_t> got = vol->read(0, 2 * kIL);
        ASSERT_EQ(got.size(), 2 * kIL);
        EXPECT_EQ(std::memcmp(got.data(), d[0], kIL), 0) << "column 0 rebuilt from P and Q";
        EXPECT_EQ(std::memcmp(got.data() + kIL, d[1], kIL), 0) << "column 1 rebuilt from P and Q";
    }
}

TEST(StorageSpaces, MissingBeyondRedundancyFails) {
    constexpr uint32_t kCols = 3;
    constexpr uint64_t kIL = 512;
    ssfix::FixturePool pool = makePool(kCols, 3, 1, 1, kCols, kIL, 512ULL << 20);
    for (uint32_t c = 0; c < kCols; ++c)
        pool.extents.push_back({200 + 1, 0, c, 0, c, 0});
    PoolFiles files = writePool(pool, "bb_ss_beyond");

    // only ONE member present: two pieces of each row missing
    auto members = openMembers(files, 1);
    ASSERT_EQ(members.size(), 1u);
    std::string err;
    auto vol = assembleStorageSpaces(members, err);
    ASSERT_NE(vol, nullptr) << err; // assembly still succeeds; reads fail
    EXPECT_THROW((void)vol->read(0, kIL), std::runtime_error);
}

TEST(StorageSpaces, SimplePoolHostsFat16ScanAndRecovery) {
    // roadmap gate: synthetic pool hosting FAT16 -> full scan + byte-exact recovery
    constexpr uint32_t kCols = 3;
    constexpr uint64_t kIL = 256 * 1024;
    ssfix::FixturePool pool = makePool(kCols, 1, 0, 1, kCols, kIL, 768ULL << 20);
    for (uint32_t c = 0; c < kCols; ++c)
        pool.extents.push_back({200 + 1, 0, c, 0, c, 0});
    PoolFiles files = writePool(pool, "bb_ss_scan");

    auto fat = testfix::buildFat16Volume();
    writeVirtualStriped(files, kCols, kIL, ssfix::kUnit, 0, fat.data(), fat.size());

    auto members = openMembers(files);
    ASSERT_EQ(members.size(), kCols);
    std::string err;
    auto vol = assembleStorageSpaces(members, err);
    ASSERT_NE(vol, nullptr) << err;

    DiskReader reader;
    reader.setRaidBackend(vol);
    FileRecord hit;
    std::atomic<bool> running{true};
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) hit = fr;
    }, [&](uint64_t, uint64_t) {}, &running, nullptr);
    ASSERT_FALSE(hit.name.empty()) << "FAT16 striped across the pool must list TEST.TXT";

    const auto dir = bytebackTestTemp("bb_ss_recover");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    RecoveryEngine engine;
    auto res = engine.recoverFile(reader, hit, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(got, std::string("Hello FAT16"));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(StorageSpaces, DirtySingleParityReturnsHealthyDataWhenAllDataPresent) {
    constexpr uint32_t kCols = 3; // 2 data + 1 parity
    constexpr uint64_t kIL = 512;
    ssfix::FixturePool pool = makePool(kCols, 3, 1, 1, kCols, kIL, 512ULL << 20);
    for (uint32_t c = 0; c < kCols; ++c)
        pool.extents.push_back({200 + 1, 0, c, 0, c, 0});
    PoolFiles files = writePool(pool, "bb_ss_dirty_p1");

    uint8_t d0[kIL], d1[kIL], staleP[kIL];
    for (size_t i = 0; i < kIL; ++i) {
        d0[i] = static_cast<uint8_t>(i * 7 + 1);
        d1[i] = static_cast<uint8_t>(i * 13 + 5);
        staleP[i] = static_cast<uint8_t>((d0[i] ^ d1[i]) ^ 0xA5); // deliberately stale/dirty parity
    }
    ssfix::writePayload(files.paths[0].u8string(), ssfix::extentPhys(0, 0), d0, kIL);
    ssfix::writePayload(files.paths[1].u8string(), ssfix::extentPhys(0, 0), d1, kIL);
    ssfix::writePayload(files.paths[2].u8string(), ssfix::extentPhys(0, 0), staleP, kIL);

    auto members = openMembers(files);
    ASSERT_EQ(members.size(), kCols);
    std::string err;
    auto vol = assembleStorageSpaces(members, err);
    ASSERT_NE(vol, nullptr) << err;

    // All data columns read cleanly (nd == 0): must return intact data, not throw.
    const std::vector<uint8_t> got = vol->read(0, 2 * kIL);
    ASSERT_EQ(got.size(), 2 * kIL);
    EXPECT_EQ(std::memcmp(got.data(), d0, kIL), 0);
    EXPECT_EQ(std::memcmp(got.data() + kIL, d1, kIL), 0);
}

TEST(StorageSpaces, DirtyDualParityReturnsHealthyDataWhenAllDataPresent) {
    constexpr uint32_t kCols = 4; // 2 data + P + Q
    constexpr uint64_t kIL = 512;
    ssfix::FixturePool pool = makePool(kCols, 3, 2, 1, kCols, kIL, 768ULL << 20);
    for (uint32_t c = 0; c < kCols; ++c)
        pool.extents.push_back({200 + 1, 0, c, 0, c, 0});
    PoolFiles files = writePool(pool, "bb_ss_dirty_p2");

    uint8_t d0[kIL], d1[kIL], staleP[kIL], staleQ[kIL];
    for (size_t i = 0; i < kIL; ++i) {
        d0[i] = static_cast<uint8_t>(i * 3 + 11);
        d1[i] = static_cast<uint8_t>(i * 5 + 7);
        staleP[i] = 0xDE;
        staleQ[i] = 0xAD;
    }
    ssfix::writePayload(files.paths[0].u8string(), ssfix::extentPhys(0, 0), d0, kIL);
    ssfix::writePayload(files.paths[1].u8string(), ssfix::extentPhys(0, 0), d1, kIL);
    ssfix::writePayload(files.paths[2].u8string(), ssfix::extentPhys(0, 0), staleP, kIL);
    ssfix::writePayload(files.paths[3].u8string(), ssfix::extentPhys(0, 0), staleQ, kIL);

    auto members = openMembers(files);
    ASSERT_EQ(members.size(), kCols);
    std::string err;
    auto vol = assembleStorageSpaces(members, err);
    ASSERT_NE(vol, nullptr) << err;

    const std::vector<uint8_t> got = vol->read(0, 2 * kIL);
    ASSERT_EQ(got.size(), 2 * kIL);
    EXPECT_EQ(std::memcmp(got.data(), d0, kIL), 0);
    EXPECT_EQ(std::memcmp(got.data() + kIL, d1, kIL), 0);
}
