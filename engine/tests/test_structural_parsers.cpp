#include "carver/structural_parsers.h"
#include "zlib.h"
#include "byteback_carver.h"
#include "byteback_io.h"
#include <gtest/gtest.h>
#include <cstring>
#include <vector>
#include <map>
#include <atomic>

using namespace byteback::carver;

namespace {

void appendLe16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(x & 0xFF);
    v.push_back((x >> 8) & 0xFF);
}
void appendLe32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(x & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 24) & 0xFF);
}
void appendBe32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 24) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}

std::vector<uint8_t> buildMinimalZip(const char* innerPath) {
    std::vector<uint8_t> b;
    static const uint8_t local[] = {'P', 'K', 0x03, 0x04};
    b.insert(b.end(), local, local + 4);
    b.insert(b.end(), 26, 0);
    if (innerPath) {
        size_t off = b.size();
        b.resize(off + std::strlen(innerPath));
        std::memcpy(b.data() + off, innerPath, std::strlen(innerPath));
    }
    static const uint8_t central[] = {'P', 'K', 0x01, 0x02};
    b.insert(b.end(), central, central + 4);
    static const uint8_t eocd[] = {'P', 'K', 0x05, 0x06};
    b.insert(b.end(), eocd, eocd + 4);
    appendLe16(b, 0); // disk
    appendLe16(b, 0); // disk start
    appendLe16(b, 1); // entries on disk
    appendLe16(b, 1); // total entries
    appendLe32(b, 30); // central dir size
    appendLe32(b, 30); // central dir offset
    appendLe16(b, 0); // comment len
    return b;
}

std::vector<uint8_t> buildMinimalSqlite(uint32_t pageSize, uint32_t pageCount) {
    std::vector<uint8_t> b(100, 0);
    std::memcpy(b.data(), "SQLite format 3", 16);
    appendBe32(b, 0); // placeholder
    b[16] = static_cast<uint8_t>((pageSize >> 8) & 0xFF);
    b[17] = static_cast<uint8_t>(pageSize & 0xFF);
    b[28] = static_cast<uint8_t>((pageCount >> 24) & 0xFF);
    b[29] = static_cast<uint8_t>((pageCount >> 16) & 0xFF);
    b[30] = static_cast<uint8_t>((pageCount >> 8) & 0xFF);
    b[31] = static_cast<uint8_t>(pageCount & 0xFF);
    b[100] = 0x0d; // btree leaf page at page 1
    b.resize(pageSize * pageCount, 0);
    return b;
}

std::vector<uint8_t> buildMinimalMp4() {
    std::vector<uint8_t> b;
    appendBe32(b, 16);
    b.insert(b.end(), {'f', 't', 'y', 'p'});
    b.insert(b.end(), {'i', 's', 'o', 'm'});
    b.insert(b.end(), 4, 0); // ftyp minor version + padding to 16-byte atom
    appendBe32(b, 16);
    b.insert(b.end(), {'m', 'o', 'o', 'v'});
    b.insert(b.end(), 8, 0);
    appendBe32(b, 20);
    b.insert(b.end(), {'m', 'd', 'a', 't'});
    b.insert(b.end(), 12, 0xAB);
    return b;
}

} // namespace

TEST(StructuralParsers, ZipFamilyDetectsDocxSubtype) {
    auto b = buildMinimalZip("word/document.xml");
    auto r = parseZipFamily(b.data(), b.size());
    EXPECT_TRUE(r.valid);
    EXPECT_EQ(r.extension, "docx");
    EXPECT_GE(r.confidence, 85);
}

TEST(StructuralParsers, ZipFamilyEocdBoundsSize) {
    auto b = buildMinimalZip(nullptr);
    auto r = parseZipFamily(b.data(), b.size());
    EXPECT_TRUE(r.valid);
    EXPECT_EQ(r.size, b.size());
}

TEST(StructuralParsers, SqliteHeaderEstimatesSize) {
    auto b = buildMinimalSqlite(4096, 4);
    auto r = parseSqliteDb(b.data(), b.size());
    EXPECT_TRUE(r.valid);
    EXPECT_EQ(r.size, 4096u * 4);
    EXPECT_GE(r.confidence, 80);
}

TEST(StructuralParsers, Mp4AtomWalkFindsMdatEnd) {
    auto b = buildMinimalMp4();
    auto r = parseMp4Mov(b.data(), b.size());
    EXPECT_TRUE(r.valid);
    EXPECT_EQ(r.size, b.size());
    EXPECT_GE(r.confidence, 75);
}

TEST(StructuralParsers, Mp4RejectsGarbage) {
    const uint8_t g[] = {0, 0, 0, 0, 'f', 't', 'y', 'p'};
    auto r = parseMp4Mov(g, sizeof(g));
    EXPECT_FALSE(r.valid);
}

// Two-strip TIFF whose StripOffsets/StripByteCounts are SHORT arrays with
// count=2: per TIFF 6.0 the 2-SHORT value (4 bytes) is stored INLINE in the
// entry, not at an offset. The parser must size the value field by the TYPE
// (2 bytes for SHORT), not always 4.
TEST(StructuralParsers, TiffInlineShortStripArraysBoundSize) {
    std::vector<uint8_t> b;
    // Header: II, 42, IFD0 at 8.
    b.insert(b.end(), {'I', 'I', 0x2A, 0x00});
    appendLe32(b, 8);
    b.push_back(2); b.push_back(0); // 2 entries
    auto entry = [&](uint16_t tag, uint16_t type, uint32_t count,
                     uint16_t v0, uint16_t v1) {
        appendLe16(b, tag);
        appendLe16(b, type);
        appendLe32(b, count);
        appendLe16(b, v0);
        appendLe16(b, v1); // inline SHORT[2] fills bytes 8..11
    };
    entry(273, 3, 2, 100, 50); // StripOffsets SHORT[2] inline
    entry(279, 3, 2, 40, 30);  // StripByteCounts SHORT[2] inline
    appendLe32(b, 0);          // next IFD
    b.resize(140, 0xAB);       // strip payload the offsets point into

    auto r = parseTiff(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 140u); // max(100+40, 50+30)
}

std::vector<uint8_t> buildTiffWithAsciiMake(const char* make, bool dngVersion) {
    const uint32_t makeLen = static_cast<uint32_t>(std::strlen(make) + 1);
    std::vector<uint8_t> b;
    b.insert(b.end(), {'I', 'I', 0x2A, 0x00});
    appendLe32(b, 8);
    const uint16_t nent = dngVersion ? 4 : 3;
    appendLe16(b, nent);
    auto longish = [&](uint16_t tag, uint16_t type, uint32_t count, uint32_t v) {
        appendLe16(b, tag);
        appendLe16(b, type);
        appendLe32(b, count);
        appendLe32(b, v);
    };
    longish(273, 4, 1, 200); // StripOffsets LONG inline
    longish(279, 3, 1, 20);  // StripByteCounts SHORT + pad
    const uint32_t makeOff = 8 + 2 + 12u * nent + 4;
    longish(271, 2, makeLen, makeOff);
    if (dngVersion) longish(0xC612, 1, 4, 0x00000401); // DNGVersion 1.4.0.0 inline LE
    appendLe32(b, 0);
    while (b.size() < makeOff) b.push_back(0);
    b.insert(b.end(), make, make + makeLen);
    if (b.size() < 220) b.resize(220, 0xAB);
    return b;
}

TEST(StructuralParsers, TiffNikonMakeTagsNef) {
    auto b = buildTiffWithAsciiMake("NIKON", false);
    auto r = parseTiff(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.extension, "nef");
}

TEST(StructuralParsers, TiffSonyMakeTagsArw) {
    auto b = buildTiffWithAsciiMake("SONY", false);
    auto r = parseTiff(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.extension, "arw");
}

TEST(StructuralParsers, TiffDngVersionTagsDngOverMake) {
    auto b = buildTiffWithAsciiMake("NIKON", true);
    auto r = parseTiff(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.extension, "dng");
}

std::vector<uint8_t> buildMinimalX3f() {
    // FOVb header + 16-byte IMA2 payload + SECd (1 entry) + tail dir pointer.
    // kalpanika/x3f: fseek(-4, SEEK_END) then SECd {ver, count, {off,size,type}*}.
    std::vector<uint8_t> b;
    b.insert(b.end(), {'F', 'O', 'V', 'b'});
    b.insert(b.end(), 28, 0); // version + unique id + pad to 32
    const uint32_t payloadOff = static_cast<uint32_t>(b.size());
    b.insert(b.end(), 16, 0xAB);
    const uint32_t dirOff = static_cast<uint32_t>(b.size());
    b.insert(b.end(), {'S', 'E', 'C', 'd'});
    appendLe32(b, 0); // section version
    appendLe32(b, 1); // one entry
    appendLe32(b, payloadOff);
    appendLe32(b, 16);
    b.insert(b.end(), {'I', 'M', 'A', '2'});
    appendLe32(b, dirOff); // last 4 bytes: directory offset
    return b;
}

TEST(X3fParse, BoundsFromSecdAndTailPointer) {
    auto b = buildMinimalX3f();
    auto r = parseX3fBounded(b.data(), b.size(), 0, b.size(), nullptr);
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, b.size());
    EXPECT_EQ(r.extension, "x3f");
}

TEST(X3fParse, RejectsFovbWithoutDirectory) {
    uint8_t hdr[32] = {'F', 'O', 'V', 'b'};
    auto r = parseX3fBounded(hdr, sizeof(hdr), 0, sizeof(hdr), nullptr);
    EXPECT_FALSE(r.valid);
}

TEST(X3fParse, TargetedReadFindsTailPointerBeyondProbe) {
    auto b = buildMinimalX3f();
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > b.size()) return false;
        std::memcpy(out, b.data() + off, len);
        return true;
    };
    auto r = parseX3fBounded(b.data(), 32, 0, b.size(), readAt);
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, b.size());
}

// ---- 1A batch: camera/pro media structural parsers -------------------------

namespace {
std::vector<uint8_t> buildMinimalRaf(uint32_t jpgOff, uint32_t jpgLen,
                                     uint32_t metaOff, uint32_t metaLen,
                                     uint32_t cfaOff, uint32_t cfaLen) {
    std::vector<uint8_t> b(0x70, 0);
    std::memcpy(b.data(), "FUJIFILMCCD-RAW ", 16);
    std::memcpy(b.data() + 0x10, "0201", 4);
    auto putBe32 = [&](size_t at, uint32_t v) {
        b[at] = (v >> 24) & 0xFF; b[at + 1] = (v >> 16) & 0xFF;
        b[at + 2] = (v >> 8) & 0xFF; b[at + 3] = v & 0xFF;
    };
    putBe32(0x54, jpgOff); putBe32(0x58, jpgLen);
    putBe32(0x5C, metaOff); putBe32(0x60, metaLen);
    putBe32(0x64, cfaOff); putBe32(0x68, cfaLen);
    return b;
}

std::vector<uint8_t> buildMlvChain(const std::vector<std::pair<const char*, uint32_t>>& blocks) {
    std::vector<uint8_t> b;
    b.insert(b.end(), {'M', 'L', 'V', 'I'});
    appendLe32(b, 52); // header blockSize
    b.insert(b.end(), {'v', '2', '.', '0', 0, 0, 0, 0});
    for (int i = 0; i < 8; ++i) b.push_back(0); // guid
    b.insert(b.end(), 44 - b.size() % 52 - 8, 0); // pad toward 52 total
    while (b.size() < 52) b.push_back(0);
    for (const auto& blk : blocks) {
        const size_t off = b.size();
        b.resize(off + 16);
        std::memcpy(b.data() + off, blk.first, 4);
        const uint32_t sz = blk.second;
        b[off + 4] = sz & 0xFF; b[off + 5] = (sz >> 8) & 0xFF;
        b[off + 6] = (sz >> 16) & 0xFF; b[off + 7] = (sz >> 24) & 0xFF;
        if (sz >= 16) b.resize(off + sz, 0xAB);
    }
    return b;
}

void appendMxfKlv(std::vector<uint8_t>& b, const uint8_t key[16], uint64_t payloadLen) {
    b.insert(b.end(), key, key + 16);
    // BER long form, 4 length bytes
    b.push_back(0x84);
    b.push_back((payloadLen >> 24) & 0xFF);
    b.push_back((payloadLen >> 16) & 0xFF);
    b.push_back((payloadLen >> 8) & 0xFF);
    b.push_back(payloadLen & 0xFF);
    b.insert(b.end(), payloadLen, 0xCD);
}
} // namespace

TEST(StructuralParsers, TiffGoproMakeTagsGprEvenWithDngVersion) {
    auto b = buildTiffWithAsciiMake("GoPro", true);
    auto r = parseTiff(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.extension, "gpr");
}

TEST(RafParse, BoundsFromLargestOfJpegMetaCfa) {
    auto b = buildMinimalRaf(0x94, 1000, 2000, 500, 3000, 8000);
    b.resize(11000, 0);
    auto r = parseRaf(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 11000u);
    EXPECT_EQ(r.extension, "raf");
}

TEST(RafParse, RejectsBadMagicAndZeroBlocks) {
    auto b = buildMinimalRaf(0, 0, 0, 0, 0, 0);
    b.resize(4096, 0);
    EXPECT_FALSE(parseRaf(b.data(), b.size()).valid);
    b[0] = 'X';
    EXPECT_FALSE(parseRaf(b.data(), b.size()).valid);
}

TEST(MlvParse, WalksBlocksToEnd) {
    auto b = buildMlvChain({{"RAWI", 100}, {"VIDF", 2000}, {"AUDF", 500}});
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > b.size()) return false;
        std::memcpy(out, b.data() + off, len);
        return true;
    };
    auto r = parseMlvBounded(b.data(), 52, 0, b.size(), readAt);
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, b.size());
    EXPECT_EQ(r.extension, "mlv");
}

TEST(MlvParse, TruncatedTailStillBoundsTheReadablePrefix) {
    // A crash-terminated recording ends mid-block: the walk stops at the
    // unreadable point and the carved prefix is still a valid partial video.
    auto b = buildMlvChain({{"VIDF", 20}});
    b.resize(b.size() - 4); // payload cut short
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > b.size()) return false;
        std::memcpy(out, b.data() + off, len);
        return true;
    };
    auto r = parseMlvBounded(b.data(), 52, 0, 1u << 20, readAt);
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 52u + 20u);
}

TEST(MlvParse, RejectsGarbageBlockType) {
    auto b = buildMlvChain({{"", 32}});
    auto r = parseMlvBounded(b.data(), b.size(), 0, 1u << 20, nullptr);
    EXPECT_FALSE(r.valid);
}

TEST(MxfParse, WalksKlvToFileEnd) {
    static const uint8_t headerPart[16] = {0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01,
                                           0x0D, 0x01, 0x02, 0x01, 0x01, 0x02, 0x04, 0x00};
    static const uint8_t fillKey[16] = {0x06, 0x0E, 0x2B, 0x34, 0x01, 0x01, 0x01, 0x02,
                                        0x03, 0x01, 0x02, 0x10, 0x01, 0x00, 0x00, 0x00};
    std::vector<uint8_t> b;
    appendMxfKlv(b, headerPart, 64);
    appendMxfKlv(b, fillKey, 500);
    const auto expectEnd = b.size();
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > b.size()) return false;
        std::memcpy(out, b.data() + off, len);
        return true;
    };
    auto r = parseMxfBounded(b.data(), 64, 0, 1u << 20, readAt);
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, expectEnd);
    EXPECT_EQ(r.extension, "mxf");
}

TEST(MxfParse, RejectsNonPartitionLeadingKey) {
    static const uint8_t fillKey[16] = {0x06, 0x0E, 0x2B, 0x34, 0x01, 0x01, 0x01, 0x02,
                                        0x03, 0x01, 0x02, 0x10, 0x01, 0x00, 0x00, 0x00};
    std::vector<uint8_t> b;
    appendMxfKlv(b, fillKey, 64);
    auto r = parseMxfBounded(b.data(), b.size(), 0, 1u << 20, nullptr);
    EXPECT_FALSE(r.valid);
}

TEST(IcoParse, BoundsFromDirectoryExtents) {
    std::vector<uint8_t> b = {0, 0, 1, 0, 2, 0};
    // entry 1: 32x32, data size 100 at offset 38 (end of the 2-entry directory)
    b.insert(b.end(), {32, 32, 0, 0, 1, 0, 32, 0});
    appendLe32(b, 100); appendLe32(b, 38);
    // entry 2: 16x16, data size 50 at offset 138
    b.insert(b.end(), {16, 16, 0, 0, 1, 0, 32, 0});
    appendLe32(b, 50); appendLe32(b, 138);
    b.resize(188, 0);
    auto r = parseIco(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 188u);
}

TEST(IcnsParse, BoundsFromTotalLengthField) {
    std::vector<uint8_t> b = {'i', 'c', 'n', 's', 0, 0, 0, 200};
    b.resize(200, 0);
    auto r = parseIcns(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 200u);
    b[7] = 100; // shrink declared below real content: still valid but truncated bound
    auto r2 = parseIcns(b.data(), b.size());
    ASSERT_TRUE(r2.valid);
    EXPECT_EQ(r2.size, 100u);
}

TEST(DpxParse, ReadsFileSizeFieldBigEndian) {
    std::vector<uint8_t> b(64, 0);
    std::memcpy(b.data(), "SDPX", 4);
    b[16] = 0; b[17] = 0; b[18] = 0x20; b[19] = 0; // file size 8192 BE
    b.resize(8192, 0);
    auto r = parseDpx(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 8192u);
}

TEST(DpxParse, ReadsFileSizeFieldLittleEndian) {
    std::vector<uint8_t> b(64, 0);
    std::memcpy(b.data(), "XPDS", 4);
    b[16] = 0; b[17] = 0x20; b[18] = 0; b[19] = 0; // 8192 LE
    b.resize(8192, 0);
    auto r = parseDpx(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 8192u);
}

TEST(SfntParse, TtfTableExtentsBoundFile) {
    std::vector<uint8_t> b;
    appendBe32(b, 0x00010000); // sfnt version
    b.push_back(0); b.push_back(2); // numTables 2 BE
    b.insert(b.end(), 6, 0); // searchRange etc
    // table 1: head, offset 44, length 54
    b.insert(b.end(), {'h', 'e', 'a', 'd'}); appendBe32(b, 0); appendBe32(b, 44); appendBe32(b, 54);
    // table 2: maxp, offset 100, length 32
    b.insert(b.end(), {'m', 'a', 'x', 'p'}); appendBe32(b, 0); appendBe32(b, 100); appendBe32(b, 32);
    b.resize(132, 0);
    auto r = parseSfnt(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 132u);
    EXPECT_EQ(r.extension, "ttf");
}

TEST(SfntParse, OttoTagsOtf) {
    std::vector<uint8_t> b;
    b.insert(b.end(), {'O', 'T', 'T', 'O'});
    b.push_back(0); b.push_back(1);
    b.insert(b.end(), 6, 0);
    b.insert(b.end(), {'C', 'F', 'F', ' '}); appendBe32(b, 0); appendBe32(b, 28); appendBe32(b, 200);
    b.resize(228, 0);
    auto r = parseSfnt(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.extension, "otf");
    EXPECT_EQ(r.size, 228u);
}

TEST(SfntParse, RejectsZeroTables) {
    std::vector<uint8_t> b(12, 0);
    b[3] = 1; // version 0x00010000
    EXPECT_FALSE(parseSfnt(b.data(), b.size()).valid);
}

// ---- carve-pipeline integration: new signatures must reach the trie and emit

TEST(CarveIntegration1A, RafMlvMxfEmitExactSizes) {
    // MLV chain
    std::vector<uint8_t> mlv;
    mlv.insert(mlv.end(), {'M', 'L', 'V', 'I'});
    appendLe32(mlv, 52);
    mlv.insert(mlv.end(), {'v', '2', '.', '0', 0, 0, 0, 0});
    while (mlv.size() < 52) mlv.push_back(0);
    for (auto blk : {std::make_pair((const char*)"RAWI", (uint32_t)100),
                     std::make_pair((const char*)"VIDF", (uint32_t)500)}) {
        const size_t off = mlv.size();
        mlv.resize(off + 16);
        std::memcpy(mlv.data() + off, blk.first, 4);
        mlv[off + 4] = blk.second & 0xFF; mlv[off + 5] = (blk.second >> 8) & 0xFF;
        mlv.resize(off + blk.second, 0xAB);
    }
    // RAF
    std::vector<uint8_t> raf(0x70, 0);
    std::memcpy(raf.data(), "FUJIFILMCCD-RAW ", 16);
    auto putBe32 = [&](size_t at, uint32_t v) {
        raf[at] = (v >> 24) & 0xFF; raf[at + 1] = (v >> 16) & 0xFF;
        raf[at + 2] = (v >> 8) & 0xFF; raf[at + 3] = v & 0xFF;
    };
    putBe32(0x54, 0x94); putBe32(0x58, 300);
    putBe32(0x5C, 600); putBe32(0x60, 100);
    putBe32(0x64, 1000); putBe32(0x68, 5000);
    raf.resize(6000, 0);

    std::vector<uint8_t> disk(256 * 1024, 0);
    const uint64_t mlvOff = 4096, rafOff = 65536;
    std::memcpy(disk.data() + mlvOff, mlv.data(), mlv.size());
    std::memcpy(disk.data() + rafOff, raf.data(), raf.size());

    byteback::DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    byteback::CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));
    std::map<std::string, uint64_t> carved;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const byteback::FileRecord& fr) {
        if (fr.id != -1 && (fr.extension == "mlv" || fr.extension == "raf")) {
            carved[fr.extension] = fr.sizeBytes;
        }
    }, &running));
    EXPECT_EQ(carved["mlv"], mlv.size());
    EXPECT_EQ(carved["raf"], raf.size());
}

// ---- batch B: riff subtype refinement, LHA, JXL container ----------------

TEST(RiffParse, RefinesWaveAviWebpByFormType) {
    auto mk = [](const char* form, uint32_t payload) {
        std::vector<uint8_t> b(12, 0);
        std::memcpy(b.data(), "RIFF", 4);
        b[4] = (payload + 4) & 0xFF; b[5] = ((payload + 4) >> 8) & 0xFF;
        b[6] = ((payload + 4) >> 16) & 0xFF; b[7] = ((payload + 4) >> 24) & 0xFF;
        std::memcpy(b.data() + 8, form, 4);
        b.resize(payload + 8, 0);
        return b;
    };
    auto wav = mk("WAVE", 500);
    auto r1 = parseRiff(wav.data(), wav.size());
    ASSERT_TRUE(r1.valid);
    EXPECT_EQ(r1.extension, "wav");
    auto avi = mk("AVI ", 500);
    EXPECT_EQ(parseRiff(avi.data(), avi.size()).extension, "avi");
    auto webp = mk("WEBP", 500);
    EXPECT_EQ(parseRiff(webp.data(), webp.size()).extension, "webp");
    auto unknown = mk("XIMP", 500);
    EXPECT_EQ(parseRiff(unknown.data(), unknown.size()).extension, "");
}

TEST(LhaParse, Level0HeaderBoundsPackedSize) {
    // Level-0: [hdrSize u8][sum u8][method 5][packed u32][orig u32][ts u32][attr u8][level u8]
    //          [nameLen u8][name][crc u16] then packed data. hdrSize covers bytes after it.
    std::vector<uint8_t> b;
    const uint32_t packed = 700, orig = 1500;
    const char* name = "a.txt";
    const uint8_t hdrLen = 1 + 5 + 4 + 4 + 4 + 1 + 1 + 1 + 5 + 2; // every byte after the size byte
    b.push_back(hdrLen);
    b.push_back(0); // checksum (not validated)
    b.insert(b.end(), {'-', 'l', 'h', '5', '-'});
    appendLe32(b, packed);
    appendLe32(b, orig);
    appendLe32(b, 0); // timestamp
    b.push_back(0x20); b.push_back(0); // attr, level 0
    b.push_back(5);
    b.insert(b.end(), {'a', '.', 't', 'x', 't'});
    appendLe16(b, 0); // crc
    const size_t total = 1 + hdrLen + packed;
    b.resize(total, 0xAA);
    auto r = parseLha(b.data(), b.size());
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, total);
    EXPECT_EQ(r.extension, "lha");
}

TEST(LhaParse, RejectsAbsurdPackedSize) {
    std::vector<uint8_t> b(32, 0);
    b[0] = 20;
    std::memcpy(b.data() + 2, "-lh5-", 5);
    b[7] = 0xFF; b[8] = 0xFF; b[9] = 0xFF; b[10] = 0xFF; // packed ~4 GiB
    EXPECT_FALSE(parseLha(b.data(), b.size()).valid);
}

TEST(JxlParse, ContainerBoxesBoundExactEnd) {
    std::vector<uint8_t> b;
    appendBe32(b, 0x0C); b.insert(b.end(), {'J', 'X', 'L', ' ', 0x0D, 0x0A, 0x87, 0x0A});
    appendBe32(b, 20); b.insert(b.end(), {'f', 't', 'y', 'p'}); b.insert(b.end(), {'j', 'x', 'l', ' '});
    appendBe32(b, 0); appendBe32(b, 9); // brand ver + 9 bytes payload to reach 20 total? keep simple: payload len = 20-8
    b.resize(32, 0);
    appendBe32(b, 15); b.insert(b.end(), {'j', 'x', 'l', 'c'});
    b.resize(32 + 15, 0xAB);
    auto r = parseJxlBounded(b.data(), b.size(), 0, 1u << 20, nullptr);
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, 47u);
    EXPECT_EQ(r.extension, "jxl");
}

TEST(JxlParse, RejectsTruncatedBoxLength) {
    std::vector<uint8_t> b;
    appendBe32(b, 0x0C); b.insert(b.end(), {'J', 'X', 'L', ' ', 0x0D, 0x0A, 0x87, 0x0A});
    appendBe32(b, 0xFFFFFFFF); b.insert(b.end(), {'j', 'x', 'l', 'c'});
    b.resize(64, 0);
    auto r = parseJxlBounded(b.data(), b.size(), 0, 1u << 20, nullptr);
    EXPECT_FALSE(r.valid);
}

TEST(BrawParse, WideAtomQtVariantCarvesAsBraw) {
    // BRAW layout: wide(8) then mdat with a declared size, moov trailing.
    std::vector<uint8_t> b;
    appendBe32(b, 8); b.insert(b.end(), {'w', 'i', 'd', 'e'});
    const uint32_t mdatPayload = 2000;
    appendBe32(b, mdatPayload + 8); b.insert(b.end(), {'m', 'd', 'a', 't'});
    b.resize(b.size() + mdatPayload, 0xAB);
    appendBe32(b, 16); b.insert(b.end(), {'m', 'o', 'o', 'v'});
    b.insert(b.end(), 8, 0);
    const auto expectEnd = b.size();
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > b.size()) return false;
        std::memcpy(out, b.data() + off, len);
        return true;
    };
    auto r = parseIsobmffBounded(b.data(), 16, 0, b.size(), readAt);
    ASSERT_TRUE(r.valid);
    EXPECT_EQ(r.size, expectEnd);
    EXPECT_EQ(r.extension, "braw");
}

TEST(BrawParse, PlainWideGarbageRejected) {
    std::vector<uint8_t> b;
    appendBe32(b, 8); b.insert(b.end(), {'w', 'i', 'd', 'e'});
    b.insert(b.end(), 64, 0x00); // no boxes follow
    auto r = parseIsobmffBounded(b.data(), b.size(), 0, b.size(), nullptr);
    EXPECT_FALSE(r.valid);
}

// ---- Phase 1A batch 1: GLB / PST / BLEND / DDS / REGF / LZ4 / RF64 / DSF / PF ----

TEST(GlbParse, TotalLengthBoundsExactEnd) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'g', 'l', 'T', 'F'});
    appendLe32(v, 2);      // version
    appendLe32(v, 12 + 8 + 100); // total length: header + one chunk hdr + payload
    appendLe32(v, 100);    // chunk length
    appendLe32(v, 0x4E4F534A); // JSON
    v.insert(v.end(), 100, 0x20);
    v.insert(v.end(), 64, 0x5A); // foreign tail beyond declared length
    const auto pr = parseGlb(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 12u + 8u + 100u);
}

TEST(GlbParse, RejectsBadVersion) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'g', 'l', 'T', 'F'});
    appendLe32(v, 99);
    appendLe32(v, 20);
    v.insert(v.end(), 8, 0);
    EXPECT_FALSE(parseGlb(v.data(), v.size()).valid);
}

TEST(PstParse, IbFileEofBoundsExactEnd) {
    std::vector<uint8_t> v(0x200, 0);
    v[0] = 0x21; v[1] = 0x42; v[2] = 0x44; v[3] = 0x4E; // !BDN
    const uint64_t eof = 0x180;
    for (int i = 0; i < 8; ++i) v[0xB8 + i] = static_cast<uint8_t>((eof >> (8 * i)) & 0xFF);
    v.resize(0x300, 0x5A); // foreign tail
    const auto pr = parsePst(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, eof);
}

TEST(PstParse, RejectsZeroEof) {
    std::vector<uint8_t> v(0x100, 0);
    v[0] = 0x21; v[1] = 0x42; v[2] = 0x44; v[3] = 0x4E;
    EXPECT_FALSE(parsePst(v.data(), v.size()).valid);
}

TEST(BlendParse, BlockWalkEndsAtEndb) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'B', 'L', 'E', 'N', 'D', 'E', 'R'});
    v.push_back('-'); // 64-bit pointers
    v.push_back('v'); // little-endian
    v.insert(v.end(), {'3', '0', '0'});
    // one data block: code + size + 8-byte ptr + sdna + count + payload
    v.insert(v.end(), {'D', 'N', 'A', '1'});
    appendLe32(v, 16);   // payload size
    appendLe32(v, 0); appendLe32(v, 0); // old ptr (8 bytes le)
    appendLe32(v, 0);    // sdna index
    appendLe32(v, 1);    // count
    v.insert(v.end(), 16, 0x42);
    // ENDB block with empty payload
    v.insert(v.end(), {'E', 'N', 'D', 'B'});
    appendLe32(v, 0);
    appendLe32(v, 0); appendLe32(v, 0);
    appendLe32(v, 0);
    appendLe32(v, 0);
    const size_t endOfFile = v.size();
    v.insert(v.end(), 32, 0x5A); // foreign tail
    const auto pr = parseBlend(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, endOfFile);
}

TEST(DdsParse, Dxt5WithMipmapsComputesSize) {
    std::vector<uint8_t> v(128, 0);
    v[0] = 'D'; v[1] = 'D'; v[2] = 'S'; v[3] = ' ';
    const auto put32 = [&](size_t at, uint32_t x) {
        v[at] = x & 0xFF; v[at+1] = (x >> 8) & 0xFF; v[at+2] = (x >> 16) & 0xFF; v[at+3] = (x >> 24) & 0xFF;
    };
    put32(4, 124);   // header size
    put32(12, 64);   // height
    put32(16, 64);   // width
    put32(28, 2);    // mipmaps: 64x64 + 32x32
    put32(84, 0x35545844); // 'DXT5'
    // DXT5: 16 bytes per 4x4 block. 64x64 -> 16*16*16 = 4096; 32x32 -> 1024.
    const uint64_t expect = 128 + 4096 + 1024;
    v.resize(static_cast<size_t>(expect) + 32, 0x5A); // foreign tail
    const auto pr = parseDds(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(RegfParse, HbinChainBoundsFile) {
    std::vector<uint8_t> v(4096, 0);
    v[0] = 'r'; v[1] = 'e'; v[2] = 'g'; v[3] = 'f';
    const auto emitHbin = [&](size_t at, uint32_t size) {
        if (v.size() < at + size) v.resize(at + size, 0);
        v[at] = 'h'; v[at+1] = 'b'; v[at+2] = 'i'; v[at+3] = 'n';
        v[at+8] = size & 0xFF; v[at+9] = (size >> 8) & 0xFF; v[at+10] = (size >> 16) & 0xFF; v[at+11] = (size >> 24) & 0xFF;
    };
    emitHbin(4096, 4096);
    emitHbin(8192, 8192);
    const uint64_t expect = 8192 + 8192;
    v.resize(static_cast<size_t>(expect) + 128, 0x5A);
    const auto pr = parseRegf(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(RegfParse, BrokenHbinStopsWalk) {
    std::vector<uint8_t> v(4096, 0);
    v[0] = 'r'; v[1] = 'e'; v[2] = 'g'; v[3] = 'f';
    v.resize(8192, 0);
    v[4096] = 'h'; v[4097] = 'b'; v[4098] = 'i'; v[4099] = 'n';
    v[4104] = 0; v[4105] = 0x10; // size 4096
    // next hbin at 8192 is zeros -> walk stops at 8192
    const auto pr = parseRegf(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 8192u);
}

TEST(Lz4Parse, FrameWalkEndsAtEndmark) {
    std::vector<uint8_t> v;
    appendLe32(v, 0x184D2204); // frame magic
    v.push_back(0x40);         // FLG: version 01, no content size/checksum
    v.push_back(0x70);         // BD
    v.push_back(0x00);         // header checksum (not validated here)
    appendLe32(v, 5 | 0x80000000u); // one uncompressed block of 5
    v.insert(v.end(), {'h', 'e', 'l', 'l', 'o'});
    appendLe32(v, 0); // EndMark
    const size_t expect = v.size();
    v.insert(v.end(), 16, 0x5A);
    const auto pr = parseLz4(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(Rf64Parse, Ds64RiffSizeBoundsFile) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'R', 'F', '6', '4'});
    appendLe32(v, 0xFFFFFFFF);
    v.insert(v.end(), {'W', 'A', 'V', 'E'});
    v.insert(v.end(), {'d', 's', '6', '4'});
    appendLe32(v, 28);
    // riffSize u64le: total file size minus 8
    uint64_t riffSize = 4096 - 8;
    for (int i = 0; i < 8; ++i) v.push_back(static_cast<uint8_t>((riffSize >> (8 * i)) & 0xFF));
    v.insert(v.end(), 20, 0); // table entries etc.
    v.resize(4096, 0x11);
    v.insert(v.end(), 32, 0x5A);
    const auto pr = parseRf64(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 4096u);
}

TEST(DsfParse, FileSizeFieldBoundsFile) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'D', 'S', 'D', ' '});
    uint64_t chunkSize = 28;
    for (int i = 0; i < 8; ++i) v.push_back(static_cast<uint8_t>((chunkSize >> (8 * i)) & 0xFF));
    uint64_t fileSize = 8192;
    for (int i = 0; i < 8; ++i) v.push_back(static_cast<uint8_t>((fileSize >> (8 * i)) & 0xFF));
    v.resize(8192, 0x22);
    v.insert(v.end(), 16, 0x5A);
    const auto pr = parseDsf(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 8192u);
}

TEST(PrefetchParse, HeaderSizeBoundsFile) {
    std::vector<uint8_t> v(256, 0);
    const auto put32 = [&](size_t at, uint32_t x) {
        v[at] = x & 0xFF; v[at+1] = (x >> 8) & 0xFF; v[at+2] = (x >> 16) & 0xFF; v[at+3] = (x >> 24) & 0xFF;
    };
    put32(0, 0x1A); // version 26 (Win7)
    v[4] = 'S'; v[5] = 'C'; v[6] = 'C'; v[7] = 'A';
    put32(12, 200); // file size
    v.resize(300, 0x5A);
    const auto pr = parsePrefetch(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 200u);
}

TEST(PrefetchParse, RejectsUnknownVersion) {
    std::vector<uint8_t> v(256, 0);
    v[4] = 'S'; v[5] = 'C'; v[6] = 'C'; v[7] = 'A';
    EXPECT_FALSE(parsePrefetch(v.data(), v.size()).valid);
}

// ---- Phase 1A batch 2: FLAC / CAF / FLP ----

TEST(FlacParse, MetadataWalkThenFrameSyncStops) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'f', 'L', 'a', 'C'});
    // STREAMINFO block (not last): type 0, len 34
    v.push_back(0x00); v.push_back(0x00); v.push_back(0x00); v.push_back(34);
    v.insert(v.end(), 34, 0x11);
    // PADDING block (last): type 1 | 0x80, len 4
    v.push_back(0x81); v.push_back(0x00); v.push_back(0x00); v.push_back(4);
    v.insert(v.end(), 4, 0x00);
    // One plausible frame sync then garbage that breaks the walk quickly.
    v.push_back(0xFF); v.push_back(0xF8);
    v.insert(v.end(), 32, 0x22);
    const size_t endBeforeGarbage = v.size();
    v.insert(v.end(), 64, 0x5A);
    const auto pr = parseFlac(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    // Exact frame decoding is out of scope: the bound must cover at least the
    // metadata and the first sync, and must not run past the probe end.
    EXPECT_GE(pr.size, endBeforeGarbage - 32);
    EXPECT_LE(pr.size, v.size());
}

TEST(FlacParse, RejectsTruncatedMetadata) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'f', 'L', 'a', 'C'});
    v.push_back(0x00); v.push_back(0x00); v.push_back(0x01); v.push_back(0x00); // len 256, absent
    EXPECT_FALSE(parseFlac(v.data(), v.size()).valid);
}

TEST(CafParse, ChunkWalkBoundsExactEnd) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'c', 'a', 'f', 'f'});
    appendBe32(v, 1); // version... actually u16 flags: use raw bytes
    // overwrite: caff header is version u16be + flags u16be
    v[4] = 0; v[5] = 1; v[6] = 0; v[7] = 0;
    // desc chunk: type + size i64be + payload
    v.insert(v.end(), {'d', 'e', 's', 'c'});
    v.insert(v.end(), {0, 0, 0, 0, 0, 0, 0, 32}); // size 32 big-endian
    v.insert(v.end(), 32, 0x33);
    // data chunk: size 16 payload
    v.insert(v.end(), {'d', 'a', 't', 'a'});
    v.insert(v.end(), {0, 0, 0, 0, 0, 0, 0, 16});
    v.insert(v.end(), 16, 0x44);
    const size_t expect = v.size();
    v.insert(v.end(), 32, 0x5A);
    const auto pr = parseCaf(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(FlpParse, ChunkWalkBoundsExactEnd) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'F', 'L', 'h', 'd'});
    appendLe32(v, 6);   // header length
    v.insert(v.end(), {0x00, 0x00, 0x01, 0x00, 0x60, 0x00}); // 6-byte payload
    v.insert(v.end(), {'F', 'L', 'd', 't'});
    appendLe32(v, 20);
    v.insert(v.end(), 20, 0x55);
    const size_t expect = v.size();
    v.insert(v.end(), 16, 0x5A);
    const auto pr = parseFlp(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

// ---- Phase 1A batch 3: WavPack / Monkey's Audio / Musepack ----

TEST(WavpackParse, BlockWalkBoundsExactEnd) {
    std::vector<uint8_t> v;
    // wvpk block: magic + size u32le (total block size minus 8) + version u16
    // + track/index + total samples + block index + block samples + flags + crc
    const auto emitBlock = [&](uint32_t payloadLen) {
        const size_t hdrAt = v.size();
        v.insert(v.end(), {'w', 'v', 'p', 'k'});
        appendLe32(v, payloadLen + 24); // block size field excludes magic+size
        appendLe16(v, 0x410);           // version
        v.insert(v.end(), 22, 0x11);    // index/samples/flags/crc fields
        v.insert(v.end(), payloadLen, 0x22);
        (void)hdrAt;
    };
    emitBlock(40);
    emitBlock(24);
    const size_t expect = v.size();
    v.insert(v.end(), 32, 0x5A);
    const auto pr = parseWavpack(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(ApeParse, DescriptorAndHeaderBound) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'M', 'A', 'C', ' '});
    appendLe16(v, 3990);   // version
    appendLe16(v, 0);      // padding (>=3980 format)
    // APE_DESCRIPTOR u32 fields: descriptor/header/seektable/headerData sizes,
    // frame data low+high, terminating data — sizes per the SDK layout.
    appendLe32(v, 52);     // descriptor bytes
    appendLe32(v, 24);     // header bytes
    appendLe32(v, 0);      // seektable bytes
    appendLe32(v, 0);      // header data bytes
    appendLe32(v, 200);    // frame data bytes (low)
    appendLe32(v, 0);      // frame data bytes (high)
    appendLe32(v, 0);      // terminating data bytes
    v.insert(v.end(), 16, 0);   // md5
    v.insert(v.end(), 24, 0x33); // header bytes payload
    v.insert(v.end(), 200, 0x44); // frame data
    const size_t expect = v.size();
    v.insert(v.end(), 16, 0x5A);
    const auto pr = parseApe(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(MpcParse, Sv8PacketWalkBoundsEnd) {
    std::vector<uint8_t> v;
    v.insert(v.end(), {'M', 'P', 'C', 'K'});
    // SV8 packets: 2-byte key + varint size (incl. key+size bytes) + payload
    // SH packet then RG/SE; end with SE packet.
    v.insert(v.end(), {'S', 'H'});
    v.push_back(6);          // size 6 = key(2) + len(1) + payload(3)
    v.insert(v.end(), {0, 0, 0});
    v.insert(v.end(), {'S', 'E'});
    v.push_back(4);          // size 4 = key(2) + len(1) + payload(1)
    v.insert(v.end(), {0});
    const size_t expect = v.size();
    v.insert(v.end(), 16, 0x5A);
    const auto pr = parseMpc(v.data(), v.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

// ---- Batch 4 parser tests --------------------------------------------------

namespace {
// Minimal explicit-VR little-endian DICOM: 128-byte preamble, "DICM", then
// meta elements then dataset elements. If undefPixelData, pixel data uses
// encapsulated items.
std::vector<uint8_t> buildMinimalDicom(bool undefPixelData) {
    std::vector<uint8_t> b(128, 0);
    b.insert(b.end(), {'D', 'I', 'C', 'M'});
    auto elem = [&](uint16_t group, uint16_t el, const char* vr, const std::vector<uint8_t>& val) {
        b.push_back(group & 0xFF); b.push_back((group >> 8) & 0xFF);
        b.push_back(el & 0xFF); b.push_back((el >> 8) & 0xFF);
        b.push_back(static_cast<uint8_t>(vr[0])); b.push_back(static_cast<uint8_t>(vr[1]));
        const bool longVr = std::strcmp(vr, "OB") == 0 || std::strcmp(vr, "OW") == 0 ||
                            std::strcmp(vr, "OF") == 0 || std::strcmp(vr, "SQ") == 0 ||
                            std::strcmp(vr, "UT") == 0 || std::strcmp(vr, "UN") == 0;
        if (longVr) {
            b.push_back(0); b.push_back(0);
            appendLe32(b, static_cast<uint32_t>(val.size()));
        } else {
            appendLe16(b, static_cast<uint16_t>(val.size()));
        }
        b.insert(b.end(), val.begin(), val.end());
    };
    elem(0x0002, 0x0000, "UL", {4, 0, 0, 0});
    elem(0x0002, 0x0010, "UI", {'1', '.', '2', '.', '8', '4', '0', 0});
    elem(0x0008, 0x0018, "CS", {'C', 'T', ' ', ' '});
    elem(0x0010, 0x0010, "PN", {'D', 'O', 'E', '^', 'J', 'O', 'H', 'N'});
    if (!undefPixelData) {
        elem(0x7FE0, 0x0010, "OW", std::vector<uint8_t>(512, 0xAB));
    } else {
        // (7FE0,0010) OB with undefined length: item fragments + delimitation.
        b.push_back(0xE0); b.push_back(0x7F); b.push_back(0x10); b.push_back(0x00);
        b.insert(b.end(), {'O', 'B'});
        b.push_back(0); b.push_back(0);
        appendLe32(b, 0xFFFFFFFFu);
        auto item = [&](uint32_t len) {
            b.insert(b.end(), {0xFE, 0xFF, 0x00, 0xE0});
            appendLe32(b, len);
            b.insert(b.end(), len, 0xCC);
        };
        item(100);
        item(200);
        b.insert(b.end(), {0xFE, 0xFF, 0xDD, 0xE0}); // sequence delimitation
        appendLe32(b, 0);
    }
    return b;
}
} // namespace

TEST(DicomParse, ExplicitVrWalkBoundsFile) {
    auto b = buildMinimalDicom(false);
    const size_t expect = b.size();
    b.insert(b.end(), 64, 0x5A); // trailing junk must not count
    auto pr = parseDicom(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(DicomParse, UndefinedLengthPixelDataWalksItems) {
    auto b = buildMinimalDicom(true);
    const size_t expect = b.size();
    b.insert(b.end(), 32, 0);
    auto pr = parseDicom(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(DicomParse, RejectsMissingDicmAndNonMetaLead) {
    auto b = buildMinimalDicom(false);
    b[128] = 'X';
    EXPECT_FALSE(parseDicom(b.data(), b.size()).valid);
    // First element not in the file-meta group: patch group bytes to 0008.
    auto c = buildMinimalDicom(false);
    c[132] = 0x08; c[133] = 0x00;
    EXPECT_FALSE(parseDicom(c.data(), c.size()).valid);
}

TEST(DicomParse, ImplicitVrDatasetIsUnboundable) {
    // Meta group present, but the dataset uses implicit VR (no VR letters):
    // the walk cannot continue and a meta-only bound would be a junk carve.
    std::vector<uint8_t> b(128, 0);
    b.insert(b.end(), {'D', 'I', 'C', 'M'});
    b.insert(b.end(), {0x02, 0x00, 0x00, 0x00});
    b.insert(b.end(), {'U', 'L'});
    appendLe16(b, 4);
    appendLe32(b, 4);
    // implicit-VR element: group/elem + u32 length, no VR field
    b.insert(b.end(), {0x08, 0x00, 0x18, 0x00});
    appendLe32(b, 4);
    b.insert(b.end(), {'C', 'T', ' ', ' '});
    b.resize(b.size() + 256, 0xAB);
    EXPECT_FALSE(parseDicom(b.data(), b.size()).valid);
}

namespace {
std::vector<uint8_t> buildAu(uint32_t dataLen, uint32_t encoding) {
    std::vector<uint8_t> b;
    b.insert(b.end(), {0x2E, 's', 'n', 'd'});
    appendBe32(b, 24);       // data offset
    appendBe32(b, dataLen);
    appendBe32(b, encoding); // 3 = 16-bit linear PCM
    appendBe32(b, 8000);     // rate
    appendBe32(b, 1);        // channels
    if (dataLen != 0xFFFFFFFFu) b.insert(b.end(), dataLen, 0x77);
    return b;
}
} // namespace

TEST(AuParse, HeaderFieldsBoundExactSize) {
    auto b = buildAu(1000, 3);
    const size_t expect = b.size();
    b.insert(b.end(), 32, 0);
    auto pr = parseAu(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}

TEST(AuParse, RejectsUnknownSizeBadEncodingAndBadMagic) {
    auto b = buildAu(0xFFFFFFFFu, 3); // streamed/unknown size: unboundable
    b.resize(1024, 0x77);
    EXPECT_FALSE(parseAu(b.data(), b.size()).valid);
    auto c = buildAu(1000, 99); // encoding out of range
    EXPECT_FALSE(parseAu(c.data(), c.size()).valid);
    auto d = buildAu(1000, 3);
    d[0] = 0x21;
    EXPECT_FALSE(parseAu(d.data(), d.size()).valid);
}

TEST(SwfParse, FwsLengthFieldBoundsFile) {
    std::vector<uint8_t> b;
    b.insert(b.end(), {'F', 'W', 'S', 9});
    appendLe32(b, 300);
    b.resize(300, 0x41);
    // first RECORD: FileAttributes (type 69), short-form length 4
    const uint16_t tag = static_cast<uint16_t>((69 << 6) | 4);
    b[8] = tag & 0xFF; b[9] = (tag >> 8) & 0xFF;
    b.insert(b.end(), 64, 0); // trailing junk
    auto pr = parseSwf(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 300u);
}

TEST(SwfParse, FwsRejectsLeadingEndTag) {
    std::vector<uint8_t> b;
    b.insert(b.end(), {'F', 'W', 'S', 9});
    appendLe32(b, 300);
    b.resize(300, 0); // tag type 0 at offset 8: not a movie
    auto pr = parseSwf(b.data(), b.size());
    EXPECT_FALSE(pr.valid);
}

TEST(SwfParse, CwsInflateEndBoundsFile) {
    std::vector<uint8_t> payload(1000, 0x55);
    uLongf compLen = compressBound(static_cast<uLong>(payload.size()));
    std::vector<uint8_t> comp(compLen);
    ASSERT_EQ(compress2(comp.data(), &compLen, payload.data(),
                        static_cast<uLong>(payload.size()), 9), Z_OK);
    comp.resize(compLen);
    std::vector<uint8_t> b;
    b.insert(b.end(), {'C', 'W', 'S', 10});
    appendLe32(b, static_cast<uint32_t>(payload.size() + 8)); // uncompressed incl. header
    b.insert(b.end(), comp.begin(), comp.end());
    const size_t expect = b.size();
    b.insert(b.end(), 128, 0xEE); // trailing junk after the zlib stream end
    auto pr = parseSwf(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
    EXPECT_GE(pr.confidence, 90); // stream end AND declared length agree
}

TEST(SwfParse, RejectsBadVersionAndGarbage) {
    std::vector<uint8_t> b = {'F', 'W', 'S', 0, 8, 0, 0, 0};
    b.resize(64, 0);
    EXPECT_FALSE(parseSwf(b.data(), b.size()).valid);
    std::vector<uint8_t> c = {'X', 'W', 'S', 9, 8, 0, 0, 0};
    c.resize(64, 0);
    EXPECT_FALSE(parseSwf(c.data(), c.size()).valid);
}

TEST(CurParse, Type2CursorBoundsLikeIco) {
    std::vector<uint8_t> b = {0, 0, 2, 0, 1, 0}; // type 2 = CUR, one entry
    b.insert(b.end(), {32, 32, 0, 0, 5, 0, 10, 0}); // w/h/colors + hotspot x/y
    appendLe32(b, 80);
    appendLe32(b, 22); // image data right after the 1-entry directory
    b.resize(102, 0);
    auto pr = parseIco(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 102u);
    EXPECT_EQ(pr.extension, "cur");
}

namespace {
void putLe64at(std::vector<uint8_t>& b, size_t at, uint64_t v) {
    for (int i = 0; i < 8; ++i) b[at + i] = static_cast<uint8_t>(v >> (8 * i));
}
void putBe64at(std::vector<uint8_t>& b, size_t at, uint64_t v) {
    for (int i = 0; i < 8; ++i) b[at + i] = static_cast<uint8_t>(v >> (8 * (7 - i)));
}
} // namespace

TEST(BigTiffParse, LeStripExtentsBoundFile) {
    std::vector<uint8_t> b;
    b.insert(b.end(), {'I', 'I', 0x2B, 0x00});
    appendLe16(b, 8);  // offset size
    appendLe16(b, 0);  // reserved
    appendLe32(b, 16); appendLe32(b, 0); // first IFD at 16 (u64 LE)
    b.resize(16 + 8 + 40 + 8, 0);
    putLe64at(b, 16, 2); // two entries
    // entry 1: StripOffsets 273 type LONG8(16) count 1 value 200 inline
    b[24] = 273 & 0xFF; b[25] = (273 >> 8) & 0xFF;
    b[26] = 16; b[27] = 0;
    putLe64at(b, 28, 1);
    putLe64at(b, 36, 200);
    // entry 2: StripByteCounts 279 LONG8 count 1 value 120 inline
    const size_t e2 = 24 + 20;
    b[e2] = 279 & 0xFF; b[e2 + 1] = (279 >> 8) & 0xFF;
    b[e2 + 2] = 16; b[e2 + 3] = 0;
    putLe64at(b, e2 + 4, 1);
    putLe64at(b, e2 + 12, 120);
    b.resize(320, 0xAB);
    auto pr = parseTiff(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 320u); // 200 + 120
}

TEST(BigTiffParse, BeStripExtentsBoundFile) {
    std::vector<uint8_t> b(16 + 8 + 40 + 8, 0);
    b[0] = 'M'; b[1] = 'M'; b[2] = 0x00; b[3] = 0x2B;
    b[4] = 0; b[5] = 8; // offset size BE
    putBe64at(b, 8, 16); // first IFD at 16
    putBe64at(b, 16, 2);
    b[24] = (273 >> 8) & 0xFF; b[25] = 273 & 0xFF;
    b[27] = 16;
    putBe64at(b, 28, 1);
    putBe64at(b, 36, 200);
    const size_t e2 = 24 + 20;
    b[e2] = (279 >> 8) & 0xFF; b[e2 + 1] = 279 & 0xFF;
    b[e2 + 3] = 16;
    putBe64at(b, e2 + 4, 1);
    putBe64at(b, e2 + 12, 120);
    b.resize(320, 0xAB);
    auto pr = parseTiff(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, 320u);
}

TEST(BigTiffParse, RejectsBadOffsetSize) {
    std::vector<uint8_t> b(64, 0);
    b[0] = 'I'; b[1] = 'I'; b[2] = 0x2B; b[3] = 0x00;
    b[4] = 4; // offset size must be 8
    EXPECT_FALSE(parseTiff(b.data(), b.size()).valid);
}

TEST(PcapParse, NanosecondMagicsAccepted) {
    for (bool be : {false, true}) {
        std::vector<uint8_t> b;
        if (be) b.insert(b.end(), {0xA1, 0xB2, 0x3C, 0x4D});
        else    b.insert(b.end(), {0x4D, 0x3C, 0xB2, 0xA1});
        auto put16 = [&](uint16_t v) {
            if (be) { b.push_back((v >> 8) & 0xFF); b.push_back(v & 0xFF); }
            else appendLe16(b, v);
        };
        auto put32 = [&](uint32_t v) {
            if (be) appendBe32(b, v);
            else appendLe32(b, v);
        };
        put16(2); put16(4);      // version 2.4
        put32(0); put32(0);      // tz, sigfigs
        put32(65535);            // snaplen
        put32(1);                // network
        // one packet: ts sec, ts frac, incl 20, orig 20
        put32(1); put32(2); put32(20); put32(20);
        b.insert(b.end(), 20, 0xAA);
        const size_t expect = b.size();
        b.insert(b.end(), 16, 0);
        auto pr = parsePcap(b.data(), b.size());
        ASSERT_TRUE(pr.valid) << (be ? "BE" : "LE");
        EXPECT_EQ(pr.size, expect);
    }
}

TEST(LhaParse, MemberChainIncludesTerminator) {
    // Two concatenated level-0 members + zero terminator byte.
    auto member = [](const char* name, uint32_t packed, uint32_t orig) {
        std::vector<uint8_t> m;
        const uint8_t nameLen = static_cast<uint8_t>(std::strlen(name));
        const uint8_t hdrLen = 1 + 5 + 4 + 4 + 4 + 1 + 1 + 1 + nameLen + 2;
        m.push_back(hdrLen);
        m.push_back(0);
        m.insert(m.end(), {'-', 'l', 'h', '5', '-'});
        appendLe32(m, packed);
        appendLe32(m, orig);
        appendLe32(m, 0);
        m.push_back(0x20); m.push_back(0);
        m.push_back(nameLen);
        m.insert(m.end(), name, name + nameLen);
        appendLe16(m, 0);
        m.resize(1 + hdrLen + packed, 0xAA);
        return m;
    };
    auto m1 = member("a.txt", 300, 600);
    auto m2 = member("b.txt", 200, 400);
    std::vector<uint8_t> b;
    b.insert(b.end(), m1.begin(), m1.end());
    b.insert(b.end(), m2.begin(), m2.end());
    const size_t expect = b.size() + 1; // + terminator
    b.push_back(0);
    b.insert(b.end(), 32, 0x99); // trailing junk
    auto pr = parseLha(b.data(), b.size());
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, expect);
}
