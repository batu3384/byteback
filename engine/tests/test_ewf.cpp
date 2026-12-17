// Native unit tests for the shared MD5 and the EnCase EWF-E01 (.E01) writer.
//
// MD5: RFC 1321 test vectors confirm the implementation is byte-exact.
// EWF: verifies authentic EnCase EWF-E01 (libewf-compatible) binary layout:
// 13-byte EVF file header, 76-byte Adler-32-verified section descriptors,
// zlib-compressed EnCase header text, 1052-byte Adler-32-verified volume
// section, sectors chunks (standard zlib windowBits=15 vs raw + trailing
// Adler-32), 24-byte table/table2 headers with base_offset + bit-31
// compression flag + entries Adler-32, error2 acquiry errors, 36-byte hash
// section, and done/next segment chaining.
#include "crypto/byteback_md5.h"
#include "imager/ewf_reader.h"
#include "imager/ewf_writer.h"
#include "zlib.h"

#include <gtest/gtest.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace byteback;
using byteback::crypto::md5Hex;

// ---------------- MD5 ----------------
TEST(Md5, Rfc1321Vectors) {
    EXPECT_EQ(md5Hex(reinterpret_cast<const uint8_t*>(""), 0),
              "d41d8cd98f00b204e9800998ecf8427e");
    const char* a = "a";
    EXPECT_EQ(md5Hex(reinterpret_cast<const uint8_t*>(a), 1),
              "0cc175b9c0f1b6a831c399e269772661");
    const char* abc = "abc";
    EXPECT_EQ(md5Hex(reinterpret_cast<const uint8_t*>(abc), 3),
              "900150983cd24fb0d6963f7d28e17f72");
    const char* msg = "message digest";
    EXPECT_EQ(md5Hex(reinterpret_cast<const uint8_t*>(msg), 14),
              "f96b697d7cb7938d525a2f31aaf161d0");
}

TEST(Md5, ChunkedUpdateEqualsOneShot) {
    std::vector<uint8_t> buf(200);
    for (size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<uint8_t>(i * 7);

    crypto::Md5 m;
    size_t pos = 0;
    const size_t steps[] = {1, 63, 64, 65, 7};
    int s = 0;
    while (pos < buf.size()) {
        size_t take = std::min<size_t>(steps[s++ % 5], buf.size() - pos);
        m.update(buf.data() + pos, take);
        pos += take;
    }
    EXPECT_EQ(m.finalHex(), md5Hex(buf.data(), buf.size()));
}

TEST(Md5, MatchesExternalReferenceForLongInputs) {
    std::vector<uint8_t> buf(200);
    for (size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<uint8_t>(i * 7);
    EXPECT_EQ(md5Hex(buf.data(), buf.size()), "d96c89b9da43f6903ceaa14a7166a22e");

    crypto::Md5 m;
    m.update(buf.data(), 100);
    m.update(buf.data() + 100, 100);
    EXPECT_EQ(m.finalHex(), "d96c89b9da43f6903ceaa14a7166a22e");
}

TEST(Md5, AllLengthsMod64RoundTrip) {
    std::vector<uint8_t> buf(300);
    for (size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<uint8_t>(i & 0xFF);

    for (size_t len = 0; len <= 255; ++len) {
        std::string oneShot = md5Hex(buf.data(), len);
        crypto::Md5 m;
        m.update(buf.data(), len);
        EXPECT_EQ(m.finalHex(), oneShot) << "length " << len;

        crypto::Md5 m2;
        for (size_t p = 0; p < len; p += 7) {
            m2.update(buf.data() + p, std::min<size_t>(7, len - p));
        }
        EXPECT_EQ(m2.finalHex(), oneShot) << "length " << len << " (7-byte chunks)";
    }
}

TEST(Md5, SaveLoadStateResumesExactly) {
    std::vector<uint8_t> buf(300);
    for (size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<uint8_t>(i * 7);

    for (size_t split : {0u, 1u, 48u, 63u, 64u, 65u, 127u, 128u, 299u}) {
        const std::string oneShot = md5Hex(buf.data(), buf.size());

        crypto::Md5 first;
        first.update(buf.data(), split);
        crypto::Md5State st;
        ASSERT_TRUE(first.saveState(st)) << "split " << split;
        EXPECT_EQ(st.count, split);
        EXPECT_EQ(st.bufLen, split % 64);

        crypto::Md5 second;
        ASSERT_TRUE(second.loadState(st)) << "split " << split;
        second.update(buf.data() + split, buf.size() - split);
        EXPECT_EQ(second.finalHex(), oneShot) << "split " << split;
    }
}

TEST(Md5, DoubleFinalizeIsIdempotentAndUpdateAfterFinalIsNoOp) {
    const char* abc = "abc";
    const std::string ref = md5Hex(reinterpret_cast<const uint8_t*>(abc), 3);

    crypto::Md5 m;
    m.update(reinterpret_cast<const uint8_t*>(abc), 3);
    const std::string h1 = m.finalHex();
    EXPECT_EQ(h1, ref);
    EXPECT_EQ(m.finalHex(), h1);

    uint8_t raw1[16], raw2[16];
    crypto::Md5 m2;
    m2.update(reinterpret_cast<const uint8_t*>(abc), 3);
    m2.finalRaw(raw1);
    m2.finalRaw(raw2);
    EXPECT_EQ(0, std::memcmp(raw1, raw2, 16));

    crypto::Md5 m3;
    m3.update(reinterpret_cast<const uint8_t*>(abc), 3);
    (void)m3.finalHex();
    m3.update(reinterpret_cast<const uint8_t*>(abc), 3);
    EXPECT_EQ(m3.finalHex(), ref);
    crypto::Md5State st;
    EXPECT_FALSE(m3.saveState(st));
}

TEST(Md5, LoadStateRejectsInconsistentAndFinalized) {
    std::vector<uint8_t> buf(128);
    for (size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<uint8_t>(i);

    crypto::Md5 finalized;
    finalized.update(buf.data(), buf.size());
    (void)finalized.finalHex();
    crypto::Md5State st;
    EXPECT_FALSE(finalized.saveState(st));

    crypto::Md5 mid;
    mid.update(buf.data(), 100);
    ASSERT_TRUE(mid.saveState(st));
    const crypto::Md5State good = st;
    crypto::Md5 restore;
    EXPECT_TRUE(restore.loadState(good));

    crypto::Md5State corrupt = good;
    corrupt.bufLen = 65;
    EXPECT_FALSE(restore.loadState(corrupt));
    corrupt = good;
    corrupt.bufLen = static_cast<uint32_t>((corrupt.count + 1) % 64);
    EXPECT_FALSE(restore.loadState(corrupt));
}

// ---------------- EnCase EWF-E01 writer ----------------
namespace {

constexpr size_t kEwf1FileHdrSize = 13;
constexpr size_t kEwf1DescSize = 76;

std::vector<uint8_t> readAll(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

uint16_t rdU16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rdU32(const uint8_t* p) {
    uint32_t v = 0;
    for (int i = 3; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

uint64_t rdU64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

uint32_t adlerOf(const uint8_t* p, size_t n) {
    return static_cast<uint32_t>(::adler32(1UL, p, static_cast<uInt>(n)));
}

struct ParsedEwf1Section {
    std::string type;
    uint64_t offset = 0;
    uint64_t nextOffset = 0;
    uint64_t sectionSize = 0;
    uint64_t dataOffset = 0;
    uint64_t dataSize = 0;
};

bool walkEwf1Sections(const std::vector<uint8_t>& f, std::vector<ParsedEwf1Section>& out) {
    out.clear();
    if (f.size() < kEwf1FileHdrSize) return false;
    uint64_t off = kEwf1FileHdrSize;
    while (off + kEwf1DescSize <= f.size()) {
        const uint8_t* d = f.data() + off;
        if (adlerOf(d, 72) != rdU32(d + 72)) return false;
        char t[17] = {0};
        std::memcpy(t, d, 16);
        ParsedEwf1Section s;
        s.type = t;
        s.offset = off;
        s.nextOffset = rdU64(d + 16);
        s.sectionSize = rdU64(d + 24);
        s.dataOffset = off + kEwf1DescSize;
        s.dataSize = s.sectionSize >= kEwf1DescSize ? s.sectionSize - kEwf1DescSize : 0;
        out.push_back(s);
        if (s.type == "done" || s.type == "next") break;
        if (s.sectionSize < kEwf1DescSize || s.nextOffset != off + s.sectionSize) return false;
        off = s.nextOffset;
    }
    return !out.empty();
}

} // namespace

TEST(Ewf, WritesValidEnCaseEwf1ContainerLayout) {
    const std::string path = "test_output_ewf1.E01";
    ::remove(path.c_str());
    const uint64_t kSectors = 64; // 64 * 512 = 32 KiB image

    EwfOptions opts;
    opts.caseNumber = "unittest";
    opts.evidenceNumber = "EV-42";
    opts.examiner = "ExaminerAlice";
    opts.notes = "acquisition notes";
    opts.serial = "TEST0001";

    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512, opts));

    std::vector<uint8_t> img(kSectors * 512);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);
    ASSERT_TRUE(w.write(img.data(), 16 * 512));
    ASSERT_TRUE(w.write(img.data() + 16 * 512, 48 * 512));
    ASSERT_TRUE(w.finish());
    EXPECT_EQ(w.bytesWritten(), img.size());
    EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size()));

    auto f = readAll(path);
    ::remove(path.c_str());
    ASSERT_GT(f.size(), kEwf1FileHdrSize + kEwf1DescSize);

    // 1. Exact 13-byte EnCase EWF-E01 File Header.
    static const uint8_t SIG[8] = {'E', 'V', 'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00};
    EXPECT_EQ(std::memcmp(f.data(), SIG, 8), 0);
    EXPECT_EQ(f[8], 0x01u);            // fields start
    EXPECT_EQ(rdU16(f.data() + 9), 1u); // segment_number == 1
    EXPECT_EQ(rdU16(f.data() + 11), 0u); // fields end == 0

    // 2. Walk 76-byte Adler-32-verified sections.
    std::vector<ParsedEwf1Section> secs;
    ASSERT_TRUE(walkEwf1Sections(f, secs));
    ASSERT_EQ(secs.size(), 7u);
    EXPECT_EQ(secs[0].type, "header");
    EXPECT_EQ(secs[1].type, "volume");
    EXPECT_EQ(secs[2].type, "sectors");
    EXPECT_EQ(secs[3].type, "table");
    EXPECT_EQ(secs[4].type, "table2");
    EXPECT_EQ(secs[5].type, "hash");
    EXPECT_EQ(secs[6].type, "done");

    // `done` section: next_offset == self_offset, section_size == 76.
    EXPECT_EQ(secs[6].nextOffset, secs[6].offset);
    EXPECT_EQ(secs[6].sectionSize, 76u);
    EXPECT_EQ(secs[6].offset + 76u, f.size());

    // 3. `header` section: standard zlib stream decompressing to EnCase header text.
    {
        const uint8_t* hd = f.data() + secs[0].dataOffset;
        ASSERT_GE(secs[0].dataSize, 2u);
        EXPECT_EQ(hd[0], 0x78u); // standard zlib CMF (deflate, 32K window)
        std::vector<uint8_t> plain(4096, 0);
        uLongf dstLen = static_cast<uLongf>(plain.size());
        ASSERT_EQ(::uncompress(plain.data(), &dstLen, hd, static_cast<uLong>(secs[0].dataSize)),
                  Z_OK);
        const std::string text(reinterpret_cast<const char*>(plain.data()), dstLen);
        EXPECT_NE(text.find("1\r\nmain\r\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\r\n"), std::string::npos);
        EXPECT_NE(text.find("unittest"), std::string::npos);
        EXPECT_NE(text.find("EV-42"), std::string::npos);
        EXPECT_NE(text.find("ExaminerAlice"), std::string::npos);
        EXPECT_NE(text.find("acquisition notes"), std::string::npos);
    }

    // 4. `volume` section: 1052B data (1128B total) + trailing Adler-32 over 1048B.
    {
        EXPECT_EQ(secs[1].sectionSize, 1128u);
        EXPECT_EQ(secs[1].dataSize, 1052u);
        const uint8_t* vol = f.data() + secs[1].dataOffset;
        EXPECT_EQ(vol[0], 0x01u);               // media_type = fixed disk
        EXPECT_EQ(rdU32(vol + 4), 1u);          // chunk_count
        EXPECT_EQ(rdU32(vol + 8), 128u);        // sectors_per_chunk
        EXPECT_EQ(rdU32(vol + 12), 512u);       // bytes_per_sector
        EXPECT_EQ(rdU64(vol + 16), kSectors);   // sector_count
        EXPECT_EQ(vol[36], 0x01u);              // media_flags = image
        EXPECT_EQ(vol[52], 0x00u);              // compression_level = none
        bool anyGuidByte = false;
        for (int i = 0; i < 16; ++i) anyGuidByte |= (vol[64 + i] != 0);
        EXPECT_TRUE(anyGuidByte);
        EXPECT_EQ(rdU32(vol + 1048), adlerOf(vol, 1048));
    }

    // 5. `sectors` section: uncompressed chunk = raw bytes + 4-byte LE Adler-32.
    {
        EXPECT_EQ(secs[2].dataSize, img.size() + 4u);
        const uint8_t* sd = f.data() + secs[2].dataOffset;
        EXPECT_EQ(std::memcmp(sd, img.data(), img.size()), 0);
        EXPECT_EQ(rdU32(sd + img.size()), adlerOf(img.data(), img.size()));
    }

    // 6. `table` and `table2`: identical 24B header + entries + entries Adler-32.
    {
        EXPECT_EQ(secs[3].dataSize, 24u + 4u + 4u);
        EXPECT_EQ(secs[4].dataSize, secs[3].dataSize);
        const uint8_t* t1 = f.data() + secs[3].dataOffset;
        const uint8_t* t2 = f.data() + secs[4].dataOffset;
        EXPECT_EQ(std::memcmp(t1, t2, static_cast<size_t>(secs[3].dataSize)), 0);
        EXPECT_EQ(rdU32(t1 + 0), 1u);                    // entry_count
        EXPECT_EQ(rdU32(t1 + 4), 0u);                    // padding
        EXPECT_EQ(rdU64(t1 + 8), secs[2].dataOffset);    // base_offset == sectorsDataStart
        EXPECT_EQ(rdU32(t1 + 16), 0u);                   // padding
        EXPECT_EQ(rdU32(t1 + 20), adlerOf(t1, 20));      // header_adler32
        const uint32_t entry0 = rdU32(t1 + 24);
        EXPECT_EQ(entry0 & 0x80000000u, 0u);             // bit 31 clear (uncompressed)
        EXPECT_EQ(entry0 & 0x7FFFFFFFu, 0u);             // offset 0 relative to base_offset
        EXPECT_EQ(rdU32(t1 + 28), adlerOf(t1 + 24, 4));  // entries_adler32
    }

    // 7. `hash` section: 36B data = 16B MD5 + 16B zeros + 4B Adler-32 over 32B.
    {
        EXPECT_EQ(secs[5].sectionSize, 112u);
        EXPECT_EQ(secs[5].dataSize, 36u);
        const uint8_t* hd = f.data() + secs[5].dataOffset;
        crypto::Md5 m;
        m.update(img.data(), img.size());
        uint8_t raw[16];
        m.finalRaw(raw);
        EXPECT_EQ(std::memcmp(hd, raw, 16), 0);
        for (int i = 16; i < 32; ++i) EXPECT_EQ(hd[i], 0u);
        EXPECT_EQ(rdU32(hd + 32), adlerOf(hd, 32));
    }
}

TEST(Ewf, RejectsUnalignedWritesAndDoubleOpen) {
    const std::string path = "test_output2_ewf1.E01";
    ::remove(path.c_str());
    EwfWriter w;
    ASSERT_TRUE(w.open(path, 8, 512));

    // Double open while still open must fail.
    EXPECT_FALSE(w.open(path, 8, 512));

    // Unaligned length (not a multiple of the sector size) must be rejected.
    std::vector<uint8_t> bad(1000, 0);
    EXPECT_FALSE(w.write(bad.data(), bad.size()));
    ASSERT_TRUE(w.finish());
    ::remove(path.c_str());

    EwfWriter w2;
    ASSERT_TRUE(w2.open(path, 8, 512));
    std::vector<uint8_t> sec(512, 1);
    EXPECT_TRUE(w2.write(sec.data(), sec.size()));
    EXPECT_TRUE(w2.finish());
    ::remove(path.c_str());
}

// Optional independent libewf cross-check when BYTEBACK_EWFINFO is set.
TEST(Ewf, OptionalEwfinfoCrossCheck) {
    const char* tool = std::getenv("BYTEBACK_EWFINFO");
    if (!tool || !*tool) {
        GTEST_SKIP() << "Set BYTEBACK_EWFINFO to the ewfinfo binary path";
    }

    const std::string path = "crosscheck_ewf.E01";
    ::remove(path.c_str());
    const uint64_t kSectors = 8;
    std::vector<uint8_t> img(kSectors * 512, 0x5A);

    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());
    const std::string expectMd5 = w.md5Hex();

    std::string cmd = std::string("\"") + tool + "\" \"" + path + "\"";
#ifdef _WIN32
    FILE* pipe = _popen(cmd.c_str(), "r");
#else
    FILE* pipe = popen(cmd.c_str(), "r");
#endif
    ASSERT_NE(pipe, nullptr) << "Failed to run: " << cmd;

    std::string output;
    char buf[512];
    while (fgets(buf, sizeof(buf), pipe)) output += buf;
#ifdef _WIN32
    _pclose(pipe);
#else
    pclose(pipe);
#endif
    ::remove(path.c_str());

    std::string needle = expectMd5;
    for (char& c : needle) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    std::string hay = output;
    for (char& c : hay) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    EXPECT_NE(hay.find(needle), std::string::npos)
        << "ewfinfo output did not contain MD5 " << expectMd5 << "\n---\n" << output;
}

TEST(Ewf, OpenAcceptsOver4GiBGeometry) {
    EwfWriter w;
    const uint64_t sectors = (0x100000000ull / 512ull) + 1ull;
    ASSERT_TRUE(w.open("too_big_ewf1.E01", sectors, 512));
    ASSERT_TRUE(w.finish());
    ::remove("too_big_ewf1.E01");
}

TEST(Ewf, RotatesToSecondSegmentWithNextAndDone) {
    const char* p1 = "rotate_ewf1.E01";
    const char* p2 = "rotate_ewf1.E02";
    ::remove(p1);
    ::remove(p2);

    EwfOptions opts;
    opts.sectorsPerChunk = 1;
    EwfWriter w;
    // 8 chunks * (512B data + 4B Adler-32) = 4128 bytes per segment.
    w.setMaxSectorsSectionBytes(8 * (512 + 4));
    const uint64_t kSectors = 16;
    ASSERT_TRUE(w.open(p1, kSectors, 512, opts));

    std::vector<uint8_t> img(kSectors * 512);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());
    EXPECT_EQ(w.bytesWritten(), img.size());
    EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size()));
    EXPECT_EQ(w.segmentCount(), 2);

    auto a = readAll(p1);
    auto b = readAll(p2);
    ::remove(p1);
    ::remove(p2);

    static const uint8_t SIG[8] = {'E', 'V', 'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00};
    ASSERT_GT(a.size(), kEwf1FileHdrSize + kEwf1DescSize);
    ASSERT_GT(b.size(), kEwf1FileHdrSize + kEwf1DescSize);
    EXPECT_EQ(std::memcmp(a.data(), SIG, 8), 0);
    EXPECT_EQ(std::memcmp(b.data(), SIG, 8), 0);
    EXPECT_EQ(rdU16(a.data() + 9), 1u);
    EXPECT_EQ(rdU16(b.data() + 9), 2u);

    std::vector<ParsedEwf1Section> sa, sb;
    ASSERT_TRUE(walkEwf1Sections(a, sa));
    ASSERT_TRUE(walkEwf1Sections(b, sb));
    ASSERT_EQ(sa.size(), 6u);
    EXPECT_EQ(sa[0].type, "header");
    EXPECT_EQ(sa[1].type, "volume");
    EXPECT_EQ(sa[2].type, "sectors");
    EXPECT_EQ(sa[3].type, "table");
    EXPECT_EQ(sa[4].type, "table2");
    EXPECT_EQ(sa[5].type, "next");
    EXPECT_EQ(sa[5].nextOffset, sa[5].offset);
    EXPECT_EQ(sa[5].sectionSize, 76u);

    ASSERT_EQ(sb.size(), 5u);
    EXPECT_EQ(sb[0].type, "sectors");
    EXPECT_EQ(sb[1].type, "table");
    EXPECT_EQ(sb[2].type, "table2");
    EXPECT_EQ(sb[3].type, "hash");
    EXPECT_EQ(sb[4].type, "done");
    EXPECT_EQ(sb[4].nextOffset, sb[4].offset);
    EXPECT_EQ(sb[4].sectionSize, 76u);
}

TEST(Ewf, SegmentNamingE01ThroughE99ToEAA) {
    EXPECT_EQ(ewfSegmentPath("case.E01", 1), "case.E01");
    EXPECT_EQ(ewfSegmentPath("case.E01", 99), "case.E99");
    EXPECT_EQ(ewfSegmentPath("case.E01", 100), "case.EAA");
    EXPECT_EQ(ewfSegmentPath("case.E01", 101), "case.EAB");
    EXPECT_EQ(ewfSegmentPath("case.E01", 126), "case.EBA");
    EXPECT_EQ(ewfSegmentPath("case.E01", 775), "case.EZZ");
}

// ---------------- EWF-E01 compression (zlib + bit-31 flag) ----------------

TEST(EwfCompression, Level0StoresRawChunksWithTrailingAdler32) {
    const char* path = "comp_level0_ewf1.E01";
    ::remove(path);
    const uint64_t kSectors = 40;
    std::vector<uint8_t> img(kSectors * 512);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);

    EwfOptions opts;
    opts.compression = 0;
    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());
    EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size()));

    auto f = readAll(path);
    ::remove(path);
    std::vector<ParsedEwf1Section> secs;
    ASSERT_TRUE(walkEwf1Sections(f, secs));
    ASSERT_GE(secs.size(), 5u);
    ASSERT_EQ(secs[2].type, "sectors");
    ASSERT_EQ(secs[3].type, "table");
    EXPECT_EQ(secs[2].dataSize, img.size() + 4u);
    EXPECT_EQ(std::memcmp(f.data() + secs[2].dataOffset, img.data(), img.size()), 0);
    EXPECT_EQ(rdU32(f.data() + secs[2].dataOffset + img.size()), adlerOf(img.data(), img.size()));
    EXPECT_EQ(rdU32(f.data() + secs[3].dataOffset + 24) & 0x80000000u, 0u);
}

TEST(EwfCompression, Level1And6UseStandardZlibAndBit31Flag) {
    const uint64_t kSectors = 64;
    std::vector<uint8_t> img(kSectors * 512);
    std::memset(img.data(), 0x5A, img.size());
    for (size_t i = 0; i < img.size(); i += 4096) img[i] = static_cast<uint8_t>(i >> 12);

    for (uint32_t level : {1u, 6u}) {
        const std::string path = "comp_ewf1_l" + std::to_string(level) + ".E01";
        ::remove(path.c_str());
        EwfOptions opts;
        opts.compression = level;
        EwfWriter w;
        ASSERT_TRUE(w.open(path, kSectors, 512, opts)) << level;
        ASSERT_TRUE(w.write(img.data(), img.size())) << level;
        ASSERT_TRUE(w.finish()) << level;
        EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size())) << level;

        auto f = readAll(path);
        ::remove(path.c_str());
        std::vector<ParsedEwf1Section> secs;
        ASSERT_TRUE(walkEwf1Sections(f, secs)) << level;
        ASSERT_EQ(secs[1].type, "volume");
        ASSERT_EQ(secs[2].type, "sectors");
        ASSERT_EQ(secs[3].type, "table");

        // Volume compression_level byte: 1 = fast/good, 2 = best.
        EXPECT_EQ(f[secs[1].dataOffset + 52], level >= 6 ? 2u : 1u);
        // Compressed chunk shrinks and starts with 0x78 standard zlib CMF byte.
        EXPECT_LT(secs[2].dataSize, img.size()) << level;
        EXPECT_EQ(f[secs[2].dataOffset], 0x78u) << level;
        // Table entry 0 has bit 31 (0x80000000) set.
        const uint32_t entry0 = rdU32(f.data() + secs[3].dataOffset + 24);
        EXPECT_NE(entry0 & 0x80000000u, 0u) << level;
        EXPECT_EQ(entry0 & 0x7FFFFFFFu, 0u) << level;

        // Standard zlib uncompress reproduces plaintext byte-for-byte.
        std::vector<uint8_t> plain(img.size(), 0);
        uLongf dstLen = static_cast<uLongf>(plain.size());
        ASSERT_EQ(::uncompress(plain.data(), &dstLen,
                               f.data() + secs[2].dataOffset,
                               static_cast<uLong>(secs[2].dataSize)),
                  Z_OK) << level;
        EXPECT_EQ(dstLen, img.size());
        EXPECT_EQ(plain, img);
    }
}

TEST(EwfCompression, IncompressibleDataFallsBackToUncompressedWithAdler32) {
    const char* path = "comp_rand_ewf1.E01";
    ::remove(path);
    const uint64_t kSectors = 32;
    std::vector<uint8_t> img(kSectors * 512);
    uint32_t seed = 0x12345678;
    for (auto& b : img) {
        seed = seed * 1664525u + 1013904223u;
        b = static_cast<uint8_t>(seed >> 24);
    }

    EwfOptions opts;
    opts.compression = 6;
    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());
    EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size()));

    // Incompressible chunk did not shrink, so bit 31 must be clear and payload = raw + 4B Adler-32.
    auto f = readAll(path);
    std::vector<ParsedEwf1Section> secs;
    ASSERT_TRUE(walkEwf1Sections(f, secs));
    EXPECT_EQ(secs[2].dataSize, img.size() + 4u);
    EXPECT_EQ(rdU32(f.data() + secs[3].dataOffset + 24) & 0x80000000u, 0u);

    EwfReader r;
    std::string err;
    ASSERT_TRUE(r.open(path, err)) << err;
    std::vector<uint8_t> out(img.size());
    ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
    EXPECT_EQ(out, img);
    EXPECT_TRUE(r.verifyDigest());
    r.close();
    ::remove(path);
}

TEST(EwfCompression, MixedCompressibleAndIncompressibleChunksSetBit31PerChunk) {
    const char* path = "comp_mixed_ewf1.E01";
    ::remove(path);
    EwfOptions opts;
    opts.sectorsPerChunk = 8; // 4 KiB chunks
    opts.compression = 6;

    const size_t kChunk = 8u * 512u;
    std::vector<uint8_t> img(3 * kChunk, 0);
    // Chunk 0: compressible zeros.
    // Chunk 1: incompressible pseudo-random.
    uint32_t seed = 0xCAFEBABEu;
    for (size_t i = 0; i < kChunk; ++i) {
        seed = seed * 1664525u + 1013904223u;
        img[kChunk + i] = static_cast<uint8_t>(seed >> 24);
    }
    // Chunk 2: compressible repeated pattern.
    std::memset(img.data() + 2 * kChunk, 0x3C, kChunk);

    EwfWriter w;
    ASSERT_TRUE(w.open(path, 24, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    auto f = readAll(path);
    std::vector<ParsedEwf1Section> secs;
    ASSERT_TRUE(walkEwf1Sections(f, secs));
    const uint8_t* tbl = f.data() + secs[3].dataOffset;
    ASSERT_EQ(rdU32(tbl), 3u);
    EXPECT_NE(rdU32(tbl + 24 + 0) & 0x80000000u, 0u); // chunk 0 compressed
    EXPECT_EQ(rdU32(tbl + 24 + 4) & 0x80000000u, 0u); // chunk 1 stored raw + Adler-32
    EXPECT_NE(rdU32(tbl + 24 + 8) & 0x80000000u, 0u); // chunk 2 compressed

    EwfReader r;
    std::string err;
    ASSERT_TRUE(r.open(path, err)) << err;
    std::vector<uint8_t> out(img.size());
    ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
    EXPECT_EQ(out, img);
    EXPECT_TRUE(r.verifyDigest());
    r.close();
    ::remove(path);
}

// ---------------- Standard EWF-E01 `error2` acquiry error section ----------------
TEST(EwfAcquiryErrors, WriterEmitsStandardError2SectionEntries) {
    const char* path = "err2_section_ewf1.E01";
    ::remove(path);
    const uint64_t kSectors = 16;
    std::vector<uint8_t> img(kSectors * 512, 0x33);

    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    w.setAcquiryErrors({{100, 4}, {500, 1}, {501, 2}});
    ASSERT_TRUE(w.finish());
    EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size()));

    auto f = readAll(path);
    ::remove(path);
    std::vector<ParsedEwf1Section> secs;
    ASSERT_TRUE(walkEwf1Sections(f, secs));

    bool found = false;
    for (const auto& s : secs) {
        if (s.type == "error2") {
            found = true;
            ASSERT_EQ(s.dataSize, 520u + 3u * 8u + 4u);
            const uint8_t* d = f.data() + s.dataOffset;
            EXPECT_EQ(rdU32(d + 0), 3u);
            EXPECT_EQ(rdU32(d + 516), adlerOf(d, 516));
            EXPECT_EQ(rdU32(d + 520), 100u);
            EXPECT_EQ(rdU32(d + 524), 4u);
            EXPECT_EQ(rdU32(d + 528), 500u);
            EXPECT_EQ(rdU32(d + 532), 1u);
            EXPECT_EQ(rdU32(d + 536), 501u);
            EXPECT_EQ(rdU32(d + 540), 2u);
            EXPECT_EQ(rdU32(d + 544), adlerOf(d + 520, 24));
            break;
        }
    }
    EXPECT_TRUE(found);
}
