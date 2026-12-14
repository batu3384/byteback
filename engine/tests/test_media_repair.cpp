#include "recovery/media_repair.h"
#include <gtest/gtest.h>
#include <cstring>
#include <vector>

using namespace byteback::repair;

namespace {

void be16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}

void be32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}

// Minimal JPEG skeleton: SOI + SOF0 + SOS + scan bytes. NO DQT/DHT — the
// stripped-camera shape repairJpeg must graft tables into.
std::vector<uint8_t> buildStrippedJpeg(const std::vector<uint8_t>& scanBytes, bool withEoi) {
    std::vector<uint8_t> j;
    j.push_back(0xFF); j.push_back(0xD8); // SOI
    // SOF0: 8x8 grayscale, 1 component
    j.push_back(0xFF); j.push_back(0xC0);
    be16(j, 11);      // length
    j.push_back(8);   // precision
    be16(j, 8); be16(j, 8); // height, width
    j.push_back(1);   // components
    j.push_back(1); j.push_back(0x11); j.push_back(0); // id, sampling, qtable 0
    // SOS
    j.push_back(0xFF); j.push_back(0xDA);
    be16(j, 8);
    j.push_back(1);
    j.push_back(1); j.push_back(0x00); // component 1, dc/ac table 0
    j.push_back(0); j.push_back(63); j.push_back(0); // Ss, Se, Ah/Al
    j.insert(j.end(), scanBytes.begin(), scanBytes.end());
    if (withEoi) { j.push_back(0xFF); j.push_back(0xD9); }
    return j;
}

uint32_t crc32png(const uint8_t* data, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

void pngChunk(std::vector<uint8_t>& png, const char type[4], const std::vector<uint8_t>& payload) {
    be32(png, static_cast<uint32_t>(payload.size()));
    const size_t typeAt = png.size();
    png.insert(png.end(), type, type + 4);
    png.insert(png.end(), payload.begin(), payload.end());
    const uint32_t crc = crc32png(png.data() + typeAt, 4 + payload.size());
    be32(png, crc);
}

std::vector<uint8_t> buildPng(bool withIend, size_t idatPayload, size_t idatTruncateTo = 0) {
    std::vector<uint8_t> png = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<uint8_t> ihdr;
    be32(ihdr, 8); be32(ihdr, 8); // width, height
    ihdr.insert(ihdr.end(), {8, 2, 0, 0, 0}); // depth 8, color RGB, no filter/interlace
    pngChunk(png, "IHDR", ihdr);
    std::vector<uint8_t> idat(idatPayload, 0x42);
    if (idatTruncateTo > 0 && idatTruncateTo < idatPayload) {
        // Write the full declared length but only part of the payload: the
        // file ends mid-chunk, the classic truncation shape.
        be32(png, static_cast<uint32_t>(idatPayload));
        png.insert(png.end(), {'I', 'D', 'A', 'T'});
        png.insert(png.end(), idat.begin(), idat.begin() + idatTruncateTo);
        return png; // no CRC, no IEND — truncated file
    }
    pngChunk(png, "IDAT", idat);
    if (withIend) pngChunk(png, "IEND", {});
    return png;
}

} // namespace

TEST(MediaRepair, StrippedJpegGetsAnnexKTables) {
    std::vector<uint8_t> scan(64, 0x11);
    const auto jpeg = buildStrippedJpeg(scan, true);
    const auto out = repairJpeg(jpeg.data(), jpeg.size());
    ASSERT_TRUE(out.repaired);
    EXPECT_EQ(out.kind, RepairKind::JpegTablesGrafted);
    // DQT (FF DB) and DHT (FF C4) must now be present before SOS.
    bool sawDqt = false, sawDht = false;
    for (size_t i = 0; i + 1 < out.data.size(); ++i) {
        if (out.data[i] == 0xFF && out.data[i + 1] == 0xDB) sawDqt = true;
        if (out.data[i] == 0xFF && out.data[i + 1] == 0xC4) sawDht = true;
    }
    EXPECT_TRUE(sawDqt);
    EXPECT_TRUE(sawDht);
    // Original scan bytes survive at the end (before EOI).
    EXPECT_EQ(out.data[out.data.size() - 2], 0xFF);
    EXPECT_EQ(out.data[out.data.size() - 1], 0xD9);
}

TEST(MediaRepair, IntactJpegUntouched) {
    // JPEG already carrying DQT+DHT+EOI must not be modified at all.
    auto jpeg = buildStrippedJpeg(std::vector<uint8_t>(32, 0x22), true);
    // Insert a DQT + DHT segment pair right after SOI.
    std::vector<uint8_t> tables;
    tables.push_back(0xFF); tables.push_back(0xDB);
    be16(tables, 67);
    tables.push_back(0); // table 0, 8-bit
    tables.insert(tables.end(), 64, 16);
    tables.push_back(0xFF); tables.push_back(0xC4);
    be16(tables, 20);
    tables.push_back(0x00); // DC table 0
    tables.insert(tables.end(), {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    tables.push_back(0); // single symbol
    jpeg.insert(jpeg.begin() + 2, tables.begin(), tables.end());

    const auto out = repairJpeg(jpeg.data(), jpeg.size());
    EXPECT_FALSE(out.repaired) << "intact jpeg must not be rewritten";
}

TEST(MediaRepair, TruncatedScanCutAtRestartMarker) {
    // Scan data with a restart marker, then a garbage tail of zeros: repair
    // must truncate at the last restart marker and append EOI.
    std::vector<uint8_t> scan;
    scan.insert(scan.end(), 32, 0x33);
    scan.push_back(0xFF); scan.push_back(0xD0); // RST0 — last clean boundary
    scan.insert(scan.end(), 8, 0x44);
    scan.insert(scan.end(), 40, 0x00); // zero tail: truncated camera write
    const auto jpeg = buildStrippedJpeg(scan, false); // no EOI: truncation shape
    const auto out = repairJpeg(jpeg.data(), jpeg.size());
    ASSERT_TRUE(out.repaired);
    EXPECT_EQ(out.kind, RepairKind::JpegScanTruncated);
    // File ends with EOI now.
    ASSERT_GE(out.data.size(), 2u);
    EXPECT_EQ(out.data[out.data.size() - 2], 0xFF);
    EXPECT_EQ(out.data[out.data.size() - 1], 0xD9);
    // The zero tail is gone: byte before EOI belongs to the post-RST data.
    EXPECT_EQ(out.data[out.data.size() - 3], 0x44);
}

TEST(MediaRepair, PngTruncatedIdatFixedAndIendAppended) {
    const auto png = buildPng(false, 200, 120); // declares 200, only 120 present
    const auto out = repairPng(png.data(), png.size());
    ASSERT_TRUE(out.repaired);
    // Ends with a valid IEND chunk.
    ASSERT_GE(out.data.size(), 12u);
    const size_t iendAt = out.data.size() - 12;
    EXPECT_EQ(out.data[iendAt + 4], 'I');
    EXPECT_EQ(out.data[iendAt + 5], 'E');
    EXPECT_EQ(out.data[iendAt + 6], 'N');
    EXPECT_EQ(out.data[iendAt + 7], 'D');
    // The IDAT length field now reflects the truncated payload (120).
    const size_t idatLenAt = 8 + 25; // sig + IHDR chunk (12+13)
    const uint32_t declared = (static_cast<uint32_t>(out.data[idatLenAt]) << 24) |
                              (static_cast<uint32_t>(out.data[idatLenAt + 1]) << 16) |
                              (static_cast<uint32_t>(out.data[idatLenAt + 2]) << 8) |
                              out.data[idatLenAt + 3];
    EXPECT_EQ(declared, 120u);
}

TEST(MediaRepair, IntactPngUntouched) {
    const auto png = buildPng(true, 100);
    const auto out = repairPng(png.data(), png.size());
    EXPECT_FALSE(out.repaired) << "intact png must not be rewritten";
}

TEST(MediaRepair, GarbageInputRejected) {
    std::vector<uint8_t> junk(64, 0x5A);
    EXPECT_FALSE(repairJpeg(junk.data(), junk.size()).repaired);
    EXPECT_FALSE(repairPng(junk.data(), junk.size()).repaired);
}

TEST(MediaRepair, TiffBigEndianShortAndCycleSafe) {
    // Build a truncated Big-Endian TIFF ("MM") with an IFD containing:
    //  - tag 0x0100 (ImageWidth), type SHORT (3), count 1, value 640 (stored in top 16 bits = 0x0280 0x0000)
    //  - tag 0x0111 (StripOffsets), type SHORT (3), count 1, value 64
    //  - tag 0x0117 (StripByteCounts), type SHORT (3), count 1, value 200 (exceeds actual file size 120)
    //  - nextIFD points back to 8 (cycle!)
    std::vector<uint8_t> tiff(120, 0);
    tiff[0] = 'M'; tiff[1] = 'M';
    tiff[2] = 0x00; tiff[3] = 0x2A;
    tiff[4] = 0; tiff[5] = 0; tiff[6] = 0; tiff[7] = 8; // IFD at offset 8
    tiff[8] = 0; tiff[9] = 3; // 3 entries
    auto putBeEntry = [&](size_t off, uint16_t tag, uint16_t type, uint32_t count, uint16_t shortVal) {
        tiff[off] = static_cast<uint8_t>(tag >> 8);
        tiff[off + 1] = static_cast<uint8_t>(tag & 0xFF);
        tiff[off + 2] = static_cast<uint8_t>(type >> 8);
        tiff[off + 3] = static_cast<uint8_t>(type & 0xFF);
        tiff[off + 4] = static_cast<uint8_t>((count >> 24) & 0xFF);
        tiff[off + 5] = static_cast<uint8_t>((count >> 16) & 0xFF);
        tiff[off + 6] = static_cast<uint8_t>((count >> 8) & 0xFF);
        tiff[off + 7] = static_cast<uint8_t>(count & 0xFF);
        // Big-Endian SHORT inline value lives in bytes [8..9], NOT [10..11]
        tiff[off + 8] = static_cast<uint8_t>(shortVal >> 8);
        tiff[off + 9] = static_cast<uint8_t>(shortVal & 0xFF);
    };
    putBeEntry(10, 0x0100, 3, 1, 640);
    putBeEntry(22, 0x0111, 3, 1, 64);
    putBeEntry(34, 0x0117, 3, 1, 200); // out-of-bounds: 64 + 200 > 120
    // nextIFD = 8 (self-cycle)
    tiff[46] = 0; tiff[47] = 0; tiff[48] = 0; tiff[49] = 8;

    const auto out = repairTiffRaw(tiff.data(), tiff.size());
    ASSERT_TRUE(out.repaired);
    // Clamped StripByteCounts (type SHORT in BE) must be 120 - 64 = 56 in bytes [42..43], and nextIFD cleared to 0.
    const uint16_t clampedCount = (static_cast<uint16_t>(out.data[42]) << 8) | out.data[43];
    EXPECT_EQ(clampedCount, 56u);
    EXPECT_EQ(out.data[49], 0u);
}

TEST(MediaRepair, JpegReferenceRejectsBogusSosLength) {
    // Malformed JPEG where SOS marker declares length 1 (< 2) — must not underflow.
    std::vector<uint8_t> bad = {0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x01, 0x11, 0x22, 0xFF, 0xD9};
    auto ref = buildStrippedJpeg(std::vector<uint8_t>(16, 0x22), true);
    const auto out = repairJpegWithReference(bad.data(), bad.size(), ref.data(), ref.size());
    EXPECT_FALSE(out.repaired);
}
