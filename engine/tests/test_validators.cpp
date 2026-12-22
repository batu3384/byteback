// Native unit tests for the Fast Object Validators (carver/file_validators.h).
//
// Each validator is fed a minimal hand-built "valid" buffer (just enough to
// satisfy the structural checks) and a few malformed buffers. The goal is to
// confirm that a structurally-sound candidate scores high while random /
// truncated / CRC-broken candidates are rejected or down-scored.
//
// Run with:
//   cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
//   cmake --build engine/build --config Release --target byteback_tests
//   ctest --test-dir engine/build --output-on-failure
#include "carver/file_validators.h"
#include "carver/structural_parsers.h"
#include "zlib.h"

#include <gtest/gtest.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace byteback::carver;

namespace {
void appendU16Le(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(x & 0xFF);
    v.push_back((x >> 8) & 0xFF);
}
void appendU16Be(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
void appendU32Be(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 3; i >= 0; --i) v.push_back((x >> (8 * i)) & 0xFF);
}
void appendU32Le(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(x & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 24) & 0xFF);
}
std::vector<uint8_t> storedZipLocalOnly() {
    std::vector<uint8_t> b;
    b.insert(b.end(), {'P', 'K', 0x03, 0x04});
    appendU16Le(b, 20);
    appendU16Le(b, 0);
    appendU16Le(b, 0);
    appendU16Le(b, 0);
    appendU16Le(b, 0);
    appendU32Le(b, 0);
    appendU32Le(b, 2);
    appendU32Le(b, 2);
    appendU16Le(b, 1);
    appendU16Le(b, 0);
    b.push_back('a');
    b.push_back('h');
    b.push_back('i');
    return b;
}
} // namespace

// ---------------- JPEG ----------------
TEST(JpegValidator, RejectsNonJpeg) {
    const uint8_t buf[] = {0x00, 0x00, 0x00, 0x00};
    EXPECT_EQ(validateJpeg(buf, sizeof(buf)), 0);
}

TEST(JpegValidator, ValidJpegWithEoiScoresHigh) {
    // SOI + DQT segment + SOS + EOI
    std::vector<uint8_t> b;
    b.push_back(0xFF); b.push_back(0xD8); // SOI
    // DQT marker, length 3 (minimal: length field itself + 1 byte)
    b.push_back(0xFF); b.push_back(0xDB); appendU16Be(b, 3); b.push_back(0x00);
    // SOS marker, length 2 (minimal)
    b.push_back(0xFF); b.push_back(0xDA); appendU16Be(b, 2);
    b.push_back(0x00); b.push_back(0x00); // entropy data
    b.push_back(0xFF); b.push_back(0xD9); // EOI
    EXPECT_GE(validateJpeg(b.data(), b.size()), 90);
}

TEST(JpegValidator, SoiOnlyScoresLow) {
    const uint8_t b[] = {0xFF, 0xD8, 0xFF, 0xC0};
    EXPECT_LT(validateJpeg(b, sizeof(b)), 60);
}

TEST(JpegRepair, AppendsEoiWhenSosPresentButNoEoi) {
    std::vector<uint8_t> b;
    b.push_back(0xFF); b.push_back(0xD8);
    b.push_back(0xFF); b.push_back(0xDB); appendU16Be(b, 3); b.push_back(0x00);
    b.push_back(0xFF); b.push_back(0xDA); appendU16Be(b, 2);
    b.push_back(0x00); b.push_back(0x00);
    EXPECT_GE(validateJpeg(b.data(), b.size()), 50);
    EXPECT_LT(validateJpeg(b.data(), b.size()), 90);
    ASSERT_TRUE(appendMissingJpegEoi(b));
    EXPECT_EQ(b[b.size() - 2], 0xFF);
    EXPECT_EQ(b.back(), 0xD9);
    EXPECT_GE(validateJpeg(b.data(), b.size()), 90);
}

TEST(JpegRepair, LeavesIntactJpegAlone) {
    std::vector<uint8_t> b;
    b.push_back(0xFF); b.push_back(0xD8);
    b.push_back(0xFF); b.push_back(0xDB); appendU16Be(b, 3); b.push_back(0x00);
    b.push_back(0xFF); b.push_back(0xDA); appendU16Be(b, 2);
    b.push_back(0x00); b.push_back(0x00);
    b.push_back(0xFF); b.push_back(0xD9);
    const size_t n = b.size();
    EXPECT_FALSE(appendMissingJpegEoi(b));
    EXPECT_EQ(b.size(), n);
}

TEST(JpegRepair, RejectsNonJpeg) {
    std::vector<uint8_t> b = {0x00, 0x01, 0x02, 0x03};
    EXPECT_FALSE(appendMissingJpegEoi(b));
}

// ---------------- PNG ----------------
TEST(PngValidator, RejectsBadSignature) {
    const uint8_t b[] = {'P', 'N', 'G', 0, 0, 0, 0, 0};
    EXPECT_EQ(validatePng(b, sizeof(b)), 0);
}

TEST(PngValidator, ValidPngWithCrcScoresVeryHigh) {
    static const uint8_t SIG[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<uint8_t> b(SIG, SIG + 8);
    // IHDR chunk: 13 bytes of data (width/height/depth/etc)
    const char* type = "IHDR";
    uint32_t dataLen = 13;
    appendU32Be(b, dataLen);
    b.insert(b.end(), type, type + 4);
    size_t dataStart = b.size();
    b.insert(b.end(), 13, 0x00); // 13 zero bytes of IHDR data
    uint32_t crc = crc32(b.data() + dataStart - 4, 4 + 13); // type+data
    appendU32Be(b, crc);
    // IEND chunk
    appendU32Be(b, 0);
    static const uint8_t IEND_TYPE[4] = {'I', 'E', 'N', 'D'};
    b.insert(b.end(), IEND_TYPE, IEND_TYPE + 4);
    size_t iendDataStart = b.size();
    (void)iendDataStart;
    uint32_t iendCrc = crc32(b.data() + b.size() - 4, 4);
    appendU32Be(b, iendCrc);

    EXPECT_GE(validatePng(b.data(), b.size()), 95);
}

TEST(PngValidator, CrcMismatchScoresLow) {
    static const uint8_t SIG[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<uint8_t> b(SIG, SIG + 8);
    appendU32Be(b, 13);
    static const uint8_t IHDR_TYPE[4] = {'I', 'H', 'D', 'R'};
    b.insert(b.end(), IHDR_TYPE, IHDR_TYPE + 4);
    b.insert(b.end(), 13, 0x01); // data
    appendU32Be(b, 0xDEADBEEF); // deliberately wrong CRC
    EXPECT_LT(validatePng(b.data(), b.size()), 60);
}

// ---------------- ZIP ----------------
TEST(ZipValidator, RejectsNonZip) {
    const uint8_t b[] = {'Z', 'I', 'P', '!'};
    EXPECT_EQ(validateZip(b, sizeof(b)), 0);
}

TEST(ZipValidator, LocalHeaderOnlyIsWeak) {
    const uint8_t b[] = {'P', 'K', 0x03, 0x04, 0, 0};
    int score = validateZip(b, sizeof(b));
    EXPECT_GT(score, 0);
    EXPECT_LT(score, 50); // no central dir / EOCD
}

TEST(ZipValidator, FullArchiveWithEocdScoresHigh) {
    auto b = storedZipLocalOnly();
    ASSERT_TRUE(rebuildMissingZipDirectory(b));
    EXPECT_GE(validateZip(b.data(), b.size()), 90);
}

TEST(ZipValidator, BifragmentedZipWithInsertedGapScoresBelow85) {
    // Build a real two-entry ZIP/DOCX archive with proper local headers,
    // Central Directory entries, and EOCD.
    struct Entry {
        std::string name;
        std::vector<uint8_t> data;
        uint32_t crc = 0;
        size_t localOff = 0;
    };
    std::vector<Entry> entries = {
        {"[Content_Types].xml", std::vector<uint8_t>(4096, 'A')},
        {"word/document.xml", std::vector<uint8_t>(4096, 'B')},
    };
    std::vector<uint8_t> zip;
    for (auto& e : entries) {
        e.localOff = zip.size();
        e.crc = byteback::carver::crc32(e.data.data(), e.data.size());
        zip.insert(zip.end(), {'P', 'K', 0x03, 0x04});
        appendU16Le(zip, 20);
        appendU16Le(zip, 0);
        appendU16Le(zip, 0); // stored
        appendU16Le(zip, 0);
        appendU16Le(zip, 0);
        appendU32Le(zip, e.crc);
        appendU32Le(zip, static_cast<uint32_t>(e.data.size()));
        appendU32Le(zip, static_cast<uint32_t>(e.data.size()));
        appendU16Le(zip, static_cast<uint16_t>(e.name.size()));
        appendU16Le(zip, 0);
        zip.insert(zip.end(), e.name.begin(), e.name.end());
        zip.insert(zip.end(), e.data.begin(), e.data.end());
    }
    const size_t splitPoint = entries[1].localOff;
    const size_t cdOff = zip.size();
    for (const auto& e : entries) {
        zip.insert(zip.end(), {'P', 'K', 0x01, 0x02});
        appendU16Le(zip, 20);
        appendU16Le(zip, 20);
        appendU16Le(zip, 0);
        appendU16Le(zip, 0);
        appendU16Le(zip, 0);
        appendU16Le(zip, 0);
        appendU32Le(zip, e.crc);
        appendU32Le(zip, static_cast<uint32_t>(e.data.size()));
        appendU32Le(zip, static_cast<uint32_t>(e.data.size()));
        appendU16Le(zip, static_cast<uint16_t>(e.name.size()));
        appendU16Le(zip, 0);
        appendU16Le(zip, 0);
        appendU16Le(zip, 0);
        appendU16Le(zip, 0);
        appendU32Le(zip, 0);
        appendU32Le(zip, static_cast<uint32_t>(e.localOff));
        zip.insert(zip.end(), e.name.begin(), e.name.end());
    }
    const uint32_t cdSize = static_cast<uint32_t>(zip.size() - cdOff);
    zip.insert(zip.end(), {'P', 'K', 0x05, 0x06});
    appendU16Le(zip, 0);
    appendU16Le(zip, 0);
    appendU16Le(zip, static_cast<uint16_t>(entries.size()));
    appendU16Le(zip, static_cast<uint16_t>(entries.size()));
    appendU32Le(zip, cdSize);
    appendU32Le(zip, static_cast<uint32_t>(cdOff));
    appendU16Le(zip, 0);

    ASSERT_GE(validateZip(zip.data(), zip.size()), 90);

    // Insert a 64 KiB gap in the middle (between entry 0 and entry 1).
    constexpr size_t kGap = 64u * 1024u;
    std::vector<uint8_t> frag;
    frag.insert(frag.end(), zip.begin(), zip.begin() + static_cast<std::ptrdiff_t>(splitPoint));
    frag.insert(frag.end(), kGap, 0x5A);
    frag.insert(frag.end(), zip.begin() + static_cast<std::ptrdiff_t>(splitPoint), zip.end());

    // Shifted CD offset MUST score < 85 so BGC triggers instead of falsely returning 95.
    EXPECT_LT(validateZip(frag.data(), frag.size()), 85);

    size_t solvedStart = 0;
    size_t solvedGap = 0;
    ASSERT_TRUE(solveZipBifragmentAlgebraic(frag.data(), frag.size(), solvedStart, solvedGap));
    EXPECT_EQ(solvedStart, splitPoint);
    EXPECT_EQ(solvedGap, kGap);
}

TEST(ZipValidator, CorruptEocdOffsetsScoreBelow85) {
    auto z = storedZipLocalOnly();
    ASSERT_TRUE(rebuildMissingZipDirectory(z));
    ASSERT_GE(validateZip(z.data(), z.size()), 90);

    // 1. Corrupt EOCD cdOffset so it no longer lands on PK\x01\x02.
    {
        auto bad = z;
        const size_t eocdOff = bad.size() - 22;
        bad[eocdOff + 16] ^= 0x05;
        EXPECT_LT(validateZip(bad.data(), bad.size()), 85);
    }
    // 2. Corrupt EOCD cdSize so cdOffset + cdSize > eocdOffset.
    {
        auto bad = z;
        const size_t eocdOff = bad.size() - 22;
        bad[eocdOff + 12] = 0xFF;
        bad[eocdOff + 13] = 0x7F;
        EXPECT_LT(validateZip(bad.data(), bad.size()), 85);
    }
    // 3. Corrupt first CD entry's localHeaderOffset so it misses PK\x03\x04.
    {
        auto bad = z;
        const size_t eocdOff = bad.size() - 22;
        const uint32_t cdOff = readLe(bad.data() + eocdOff + 16, 4);
        bad[cdOff + 42] = 5; // offset 5 is not PK\x03\x04
        EXPECT_LT(validateZip(bad.data(), bad.size()), 85);
    }
}

TEST(ZipRepair, RebuildsEocdWhenMissing) {
    auto b = storedZipLocalOnly();
    EXPECT_LT(validateZip(b.data(), b.size()), 90);
    ASSERT_TRUE(rebuildMissingZipDirectory(b));
    EXPECT_GE(validateZip(b.data(), b.size()), 90);
    const std::string s(b.begin(), b.end());
    EXPECT_NE(s.find(std::string("PK") + '\x01' + '\x02'), std::string::npos);
    EXPECT_NE(s.find(std::string("PK") + '\x05' + '\x06'), std::string::npos);
}

TEST(ZipRepair, LeavesIntactZipAlone) {
    auto b = storedZipLocalOnly();
    ASSERT_TRUE(rebuildMissingZipDirectory(b));
    const size_t n = b.size();
    EXPECT_FALSE(rebuildMissingZipDirectory(b));
    EXPECT_EQ(b.size(), n);
}

// ---------------- PDF ----------------
TEST(PdfValidator, RejectsNonPdf) {
    const uint8_t b[] = {'D', 'O', 'C', '1'};
    EXPECT_EQ(validatePdf(b, sizeof(b)), 0);
}

TEST(PdfValidator, ValidPdfWithObjAndEof) {
    const char* body = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";
    std::vector<uint8_t> b(body, body + std::strlen(body));
    ASSERT_TRUE(rebuildMissingPdfXref(b));
    EXPECT_GE(validatePdf(b.data(), b.size()), 90);
}

TEST(PdfValidator, BifragmentedPdfWithShiftedStartxrefScoresBelow85) {
    const char* body =
        "%PDF-1.4\n"
        "1 0 obj\n<< /Producer (Byteback) >>\nendobj\n"
        "2 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n"
        "3 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n";
    std::vector<uint8_t> pdf(body, body + std::strlen(body));
    ASSERT_TRUE(rebuildMissingPdfXref(pdf));
    ASSERT_GE(validatePdf(pdf.data(), pdf.size()), 90);

    // Insert a 64 KiB gap between object 1 and object 2, shifting startxref.
    const std::string s(pdf.begin(), pdf.end());
    const size_t splitPos = s.find("2 0 obj");
    ASSERT_NE(splitPos, std::string::npos);
    std::vector<uint8_t> frag;
    frag.insert(frag.end(), pdf.begin(), pdf.begin() + static_cast<std::ptrdiff_t>(splitPos));
    frag.insert(frag.end(), 64u * 1024u, 'X');
    frag.insert(frag.end(), pdf.begin() + static_cast<std::ptrdiff_t>(splitPos), pdf.end());

    EXPECT_LT(validatePdf(frag.data(), frag.size()), 85);

    // PDF 1.5+ xref stream object referenced by startxref must score >= 90.
    const std::string hdr = "%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";
    const size_t xrefStreamOff = hdr.size();
    std::string streamPdf = hdr;
    streamPdf += "2 0 obj\n<< /Type /XRef /Size 3 >>\nstream\n";
    streamPdf.append("\x00\x01\x00", 3);
    streamPdf += "\nendstream\nendobj\nstartxref\n" + std::to_string(xrefStreamOff) + "\n%%EOF\n";
    EXPECT_GE(validatePdf(reinterpret_cast<const uint8_t*>(streamPdf.data()), streamPdf.size()), 90);
}

TEST(PdfValidator, HeaderOnlyWithoutObjScoresLow) {
    const uint8_t b[] = {'%', 'P', 'D', 'F', '-', '1', '.', '4', 0, 0, 0, 0};
    EXPECT_LT(validatePdf(b, sizeof(b)), 60);
}

TEST(PdfRepair, RebuildsXrefWhenEofMissing) {
    const char* body = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";
    std::vector<uint8_t> b(body, body + std::strlen(body));
    const size_t objOff = std::strlen("%PDF-1.4\n");
    EXPECT_LT(validatePdf(b.data(), b.size()), 90);
    ASSERT_TRUE(rebuildMissingPdfXref(b));
    EXPECT_GE(validatePdf(b.data(), b.size()), 90);
    const std::string s(b.begin(), b.end());
    EXPECT_NE(s.find("xref"), std::string::npos);
    EXPECT_NE(s.find("startxref"), std::string::npos);
    EXPECT_NE(s.find("%%EOF"), std::string::npos);
    char want[16];
    std::snprintf(want, sizeof(want), "%010zu", objOff);
    EXPECT_NE(s.find(want), std::string::npos) << "xref must record object 1 offset";
}

TEST(PdfRepair, RebuildsXrefPopulatesRealCatalogNotObj1AndSupportsLargeObjNums) {
    // Object 1 is /Info, object 2 is a /Font, object 3 is the REAL /Type /Catalog,
    // and object 50000 exceeds the old 4096 object cap (now raised to 131072).
    const char* body =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Title (Report) /Author (Test) >>\nendobj\n"
        "2 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
        "3 0 obj\n<< /Type\n /Catalog /Pages 4 0 R >>\nendobj\n"
        "4 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n"
        "50000 0 obj\n<< /Length 0 >>\nendobj\n";
    std::vector<uint8_t> b(body, body + std::strlen(body));
    ASSERT_TRUE(rebuildMissingPdfXref(b));
    EXPECT_GE(validatePdf(b.data(), b.size()), 90);
    const std::string s(b.begin(), b.end());
    EXPECT_NE(s.find("/Root 3 0 R"), std::string::npos) << "must point /Root to real Catalog object 3";
    EXPECT_EQ(s.find("/Root 1 0 R"), std::string::npos) << "must not blindly pick object 1 (/Info)";
    EXPECT_NE(s.find("/Size 50001"), std::string::npos) << "must support object numbers > 4096 up to 131072";
}

TEST(PdfRepair, LeavesIntactPdfAlone) {
    std::vector<uint8_t> b;
    const char* hdr = "%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF";
    b.insert(b.end(), hdr, hdr + std::strlen(hdr));
    const size_t n = b.size();
    EXPECT_FALSE(rebuildMissingPdfXref(b));
    EXPECT_EQ(b.size(), n);
}

// ---------------- GZIP ----------------
TEST(GzipValidator, RejectsNonGzip) {
    const uint8_t b[] = {0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0};
    EXPECT_EQ(validateGzip(b, sizeof(b)), 0);
}

TEST(GzipValidator, MinimalDeflateHeaderScoresHigh) {
    // Minimal gzip: magic + deflate + no flags + mtime + xfl + os + body + footer
    std::vector<uint8_t> b = {0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF};
    // body (deflate stream) + 8-byte footer (crc32 + isize)
    b.insert(b.end(), 16, 0x00);
    EXPECT_GE(validateGzip(b.data(), b.size()), 80);
}

TEST(GzipValidator, BadCompressionMethodRejected) {
    std::vector<uint8_t> b = {0x1F, 0x8B, 0x09, 0x00, 0, 0, 0, 0, 0, 0xFF}; // method 9
    EXPECT_LT(validateGzip(b.data(), b.size()), 50);
}

// ---------------- CRC-32 primitive ----------------
TEST(Crc32, KnownVectors) {
    // CRC32 of "123456789" is 0xCBF43926.
    const uint8_t s[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    EXPECT_EQ(crc32(s, sizeof(s)), 0xCBF43926u);
    // Empty input CRC is 0.
    EXPECT_EQ(crc32(nullptr, 0), 0u);
}

// ---------------- RIFF container (CA-006) ----------------
TEST(RiffValidator, SubtypeDetection) {
    // RIFF....WEBP
    std::vector<uint8_t> webp = {'R','I','F','F', 0x10,0,0,0, 'W','E','B','P'};
    EXPECT_STREQ(detectRiffSubtype(webp.data(), webp.size()), "webp");
    EXPECT_EQ(validateRiff(webp.data(), webp.size()), 90);

    std::vector<uint8_t> avi = {'R','I','F','F', 0,0,0,0, 'A','V','I',' '};
    EXPECT_STREQ(detectRiffSubtype(avi.data(), avi.size()), "avi");
    EXPECT_EQ(validateRiff(avi.data(), avi.size()), 90);

    std::vector<uint8_t> wav = {'R','I','F','F', 0,0,0,0, 'W','A','V','E'};
    EXPECT_STREQ(detectRiffSubtype(wav.data(), wav.size()), "wav");

    // Unknown subtype -> no detection, low structural score.
    std::vector<uint8_t> other = {'R','I','F','F', 0,0,0,0, 'X','X','X','X'};
    EXPECT_EQ(detectRiffSubtype(other.data(), other.size()), nullptr);
    EXPECT_EQ(validateRiff(other.data(), other.size()), 15);

    // Too short / not RIFF.
    EXPECT_EQ(detectRiffSubtype(webp.data(), 8), nullptr);
    EXPECT_EQ(validateRiff(webp.data(), 8), 0);
    EXPECT_EQ(validateRiff(other.data() + 4, 8), 0);
}

// ---------------- MPEG-TS ----------------
TEST(MpegTsValidator, RejectsShortOrMisalignedSync) {
    const uint8_t junk[] = {0x47, 0x40, 0x00, 0x01, 0x02};
    EXPECT_EQ(validateMpegTs(junk, sizeof(junk)), 0);
}

TEST(MpegTsValidator, AcceptsFiveAlignedPackets) {
    std::vector<uint8_t> buf(188 * 5, 0);
    for (size_t i = 0; i < 5; ++i) buf[i * 188] = 0x47;
    EXPECT_GE(validateMpegTs(buf.data(), buf.size()), 90);
}

TEST(StructuralParsers, SfntTtcOffsetZeroDoesNotRecurse) {
    // Crafted TrueType Collection with fontOffset[0] == 0: previously caused
    // unbounded recursion and stack overflow in parseSfnt().
    std::vector<uint8_t> ttc(64, 0);
    ttc[0] = 't'; ttc[1] = 't'; ttc[2] = 'c'; ttc[3] = 'f';
    ttc[4] = 0; ttc[5] = 1; ttc[6] = 0; ttc[7] = 0; // version 1.0
    ttc[8] = 0; ttc[9] = 0; ttc[10] = 0; ttc[11] = 1; // numFonts = 1
    // fontOffset[0] = 0 (self-referential)
    const auto r = parseSfnt(ttc.data(), ttc.size());
    EXPECT_FALSE(r.valid);
}

// ---------------- JPEG RST0..RST7 + Break Locator ----------------
TEST(JpegValidator, RstSequenceAndInvalidScanMarkerDetection) {
    auto buildRstJpeg = [](bool corruptRst, bool injectBadFf, size_t& expectedBreakOff) {
        std::vector<uint8_t> b;
        b.push_back(0xFF); b.push_back(0xD8); // SOI
        b.push_back(0xFF); b.push_back(0xDD); appendU16Be(b, 4); appendU16Be(b, 16); // DRI
        b.push_back(0xFF); b.push_back(0xDB); appendU16Be(b, 3); b.push_back(0x00);  // DQT
        b.push_back(0xFF); b.push_back(0xDA); appendU16Be(b, 2);                     // SOS
        for (int r = 0; r < 10; ++r) {
            // Stuffed 0xFF 0x00 inside ECS is legal.
            b.push_back(0x23); b.push_back(0xFF); b.push_back(0x00); b.push_back(0x45);
            if (injectBadFf && r == 4) {
                expectedBreakOff = b.size();
                b.push_back(0xFF); b.push_back(0x42); // illegal non-stuffed marker in ECS
            }
            uint8_t rst = static_cast<uint8_t>(0xD0 + (r & 7));
            if (corruptRst && r == 5) {
                expectedBreakOff = b.size();
                rst = 0xD7; // expected RST5 (0xD5), got RST7 -> mod-8 violation
            }
            b.push_back(0xFF); b.push_back(rst);
        }
        b.push_back(0xFF); b.push_back(0xD9); // EOI
        return b;
    };

    size_t brk = 0;
    const auto valid = buildRstJpeg(false, false, brk);
    EXPECT_GE(validateJpeg(valid.data(), valid.size()), 90);
    EXPECT_EQ(locateJpegBreakOffset(valid.data(), valid.size()), valid.size());

    size_t rstBreak = 0;
    const auto badRst = buildRstJpeg(true, false, rstBreak);
    EXPECT_LT(validateJpeg(badRst.data(), badRst.size()), 85);
    EXPECT_EQ(locateJpegBreakOffset(badRst.data(), badRst.size()), rstBreak);

    size_t ffBreak = 0;
    const auto badFf = buildRstJpeg(false, true, ffBreak);
    EXPECT_LT(validateJpeg(badFf.data(), badFf.size()), 85);
    EXPECT_EQ(locateJpegBreakOffset(badFf.data(), badFf.size()), ffBreak);
}

// ---------------- PNG Break Locator (Chunk CRC + Zlib Inflate) ----------------
TEST(PngValidator, LocatePngBreakOffsetChunkAndZlib) {
    auto appendPngChunk = [](std::vector<uint8_t>& out, const char type[4],
                             const uint8_t* payload, size_t payloadLen) {
        appendU32Be(out, static_cast<uint32_t>(payloadLen));
        const size_t typeOff = out.size();
        out.insert(out.end(), type, type + 4);
        if (payloadLen > 0) out.insert(out.end(), payload, payload + payloadLen);
        const uint32_t c = byteback::carver::crc32(out.data() + typeOff, 4 + payloadLen);
        appendU32Be(out, c);
    };

    // Compress 32 KiB of 6-bit LCG data (~24 KiB real Huffman-coded zlib stream).
    std::vector<uint8_t> raw(32u * 1024u);
    uint32_t lcg = 0x517CC1B7u;
    for (size_t i = 0; i < raw.size(); ++i) {
        lcg = lcg * 1664525u + 1013904223u;
        raw[i] = static_cast<uint8_t>((lcg >> 18) & 0x3Fu);
    }
    // Build a deterministic 2-block zlib stream (Z_SYNC_FLUSH + Z_FINISH) inside
    // one IDAT so the second deflate block header starts at a known byte offset.
    std::vector<uint8_t> zdata;
    size_t secondBlockRelOff = 0;
    {
        z_stream zs{};
        ASSERT_EQ(::deflateInit(&zs, Z_DEFAULT_COMPRESSION), Z_OK);
        std::vector<uint8_t> outBuf(raw.size() + 4096u);
        const size_t half = raw.size() / 2;
        zs.next_in = raw.data();
        zs.avail_in = static_cast<uInt>(half);
        zs.next_out = outBuf.data();
        zs.avail_out = static_cast<uInt>(outBuf.size());
        ASSERT_EQ(::deflate(&zs, Z_SYNC_FLUSH), Z_OK);
        secondBlockRelOff = static_cast<size_t>(zs.total_out);
        zs.next_in = raw.data() + half;
        zs.avail_in = static_cast<uInt>(raw.size() - half);
        ASSERT_EQ(::deflate(&zs, Z_FINISH), Z_STREAM_END);
        zdata.assign(outBuf.data(), outBuf.data() + static_cast<size_t>(zs.total_out));
        ::deflateEnd(&zs);
    }
    ASSERT_GT(secondBlockRelOff, 1024u);
    ASSERT_GT(zdata.size(), secondBlockRelOff + 1024u);

    static const uint8_t SIG[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<uint8_t> png(SIG, SIG + 8);
    const std::vector<uint8_t> ihdr(13, 0);
    appendPngChunk(png, "IHDR", ihdr.data(), ihdr.size());
    const size_t idatChunkStart = png.size();
    appendPngChunk(png, "IDAT", zdata.data(), zdata.size());
    const size_t iendStart = png.size();
    appendPngChunk(png, "IEND", nullptr, 0);

    EXPECT_EQ(locatePngBreakOffset(png.data(), png.size()), png.size());

    // Corrupt right at IEND chunk boundary -> break offset lands exactly on iendStart.
    {
        auto badBoundary = png;
        badBoundary[iendStart + 4] = 0xFF; // non-ASCII chunk type
        EXPECT_EQ(locatePngBreakOffset(badBoundary.data(), badBoundary.size()), iendStart);
    }

    // Corrupt the second deflate block header inside IDAT with illegal RFC 1951
    // BTYPE=11 (0x06) -> zlib inflate pinpoints the break right at corruptAt!
    {
        auto badZlib = png;
        const size_t corruptAt = idatChunkStart + 8 + secondBlockRelOff;
        ASSERT_LT(corruptAt + 16, iendStart);
        badZlib[corruptAt] = 0x06; // reserved/invalid deflate block type (bits 1..2 == 11)
        const size_t loc = locatePngBreakOffset(badZlib.data(), badZlib.size());
        EXPECT_GE(loc, corruptAt);
        EXPECT_LE(loc, corruptAt + 16);
    }
}

// ---------------- Structural Validator Registry ----------------
TEST(StructuralValidatorRegistry, UnvalidatedFormatsReturnFalse) {
    EXPECT_FALSE(hasStructuralValidator("gif"));
    EXPECT_FALSE(hasStructuralValidator(".gif"));
    EXPECT_FALSE(hasStructuralValidator("mpg"));
    EXPECT_FALSE(hasStructuralValidator("rtf"));
    EXPECT_FALSE(hasStructuralValidator("eps"));
    EXPECT_FALSE(hasStructuralValidator(""));

    EXPECT_TRUE(hasStructuralValidator("jpg"));
    EXPECT_TRUE(hasStructuralValidator(".JPEG"));
    EXPECT_TRUE(hasStructuralValidator("png"));
    EXPECT_TRUE(hasStructuralValidator("zip"));
    EXPECT_TRUE(hasStructuralValidator("docx"));
    EXPECT_TRUE(hasStructuralValidator("pdf"));
}
