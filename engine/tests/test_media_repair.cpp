#include "recovery/media_repair.h"
#include "recovery/validation.h"
#include "carver/file_validators.h"
#include "test_temp_path.h"
#include "zlib.h"
#include <gtest/gtest.h>
#include <cstring>
#include <filesystem>
#include <fstream>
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
    // JPEG already carrying DQT+DHT (both DC0 & AC0 for SOS Td=0,Ta=0)+EOI must not be modified.
    auto jpeg = buildStrippedJpeg(std::vector<uint8_t>(32, 0x22), true);
    // Insert a DQT + DC0/AC0 DHT segment pair right after SOI.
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
    tables.push_back(0xFF); tables.push_back(0xC4);
    be16(tables, 20);
    tables.push_back(0x10); // AC table 0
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

TEST(MediaRepair, ProgressiveJpegNeverInjectsBaselineDht) {
    // Build Progressive JPEG (SOF2 = 0xFFC2) with DQT0, NO DHT, and EOI:
    // Baseline Annex K DHT lacks EOBn symbols and breaks progressive decoders!
    auto buildProgressive = [](bool withEoi) {
        std::vector<uint8_t> j;
        j.push_back(0xFF); j.push_back(0xD8); // SOI
        // DQT table 0
        j.push_back(0xFF); j.push_back(0xDB);
        be16(j, 67);
        j.push_back(0x00);
        j.insert(j.end(), 64, 16);
        // SOF2 (0xFFC2 — Progressive DCT), 1 component, Tq=0
        j.push_back(0xFF); j.push_back(0xC2);
        be16(j, 11);
        j.push_back(8);
        be16(j, 16); be16(j, 16);
        j.push_back(1);
        j.push_back(1); j.push_back(0x11); j.push_back(0);
        // SOS
        j.push_back(0xFF); j.push_back(0xDA);
        be16(j, 8);
        j.push_back(1);
        j.push_back(1); j.push_back(0x00);
        j.push_back(0); j.push_back(0); j.push_back(0);
        j.insert(j.end(), 24, 0x33);
        if (withEoi) { j.push_back(0xFF); j.push_back(0xD9); }
        return j;
    };

    // With EOI present, Progressive JPEG stays untouched (no Baseline DHT injected).
    const auto progComplete = buildProgressive(true);
    const auto outComplete = repairJpeg(progComplete.data(), progComplete.size());
    EXPECT_FALSE(outComplete.repaired) << "Progressive JPEG with DQT+EOI must not receive Baseline DHT";

    // Without EOI, EOI is appended cleanly, still with ZERO Baseline DHT (FF C4) injected.
    const auto progTrunc = buildProgressive(false);
    const auto outTrunc = repairJpeg(progTrunc.data(), progTrunc.size());
    ASSERT_TRUE(outTrunc.repaired);
    EXPECT_EQ(outTrunc.kind, RepairKind::JpegEoiAppended);
    ASSERT_GE(outTrunc.data.size(), 2u);
    EXPECT_EQ(outTrunc.data[outTrunc.data.size() - 2], 0xFF);
    EXPECT_EQ(outTrunc.data[outTrunc.data.size() - 1], 0xD9);
    for (size_t i = 0; i + 1 < outTrunc.data.size(); ++i) {
        EXPECT_FALSE(outTrunc.data[i] == 0xFF && outTrunc.data[i + 1] == 0xC4)
            << "Baseline DHT must never be injected into a Progressive JPEG";
    }
}

TEST(MediaRepair, BaselineTablesInsertedAfterApp0AndMissingChromaInjected) {
    // 3-component YCbCr Baseline JPEG with leading APP0 (JFIF) + APP1 (EXIF),
    // carrying only Luma DQT 0 and Luma DHT (DC0/AC0), missing Chroma table 1!
    std::vector<uint8_t> j;
    j.push_back(0xFF); j.push_back(0xD8); // SOI
    // APP0 (JFIF) — length 16 (2 + 14)
    j.push_back(0xFF); j.push_back(0xE0);
    be16(j, 16);
    j.insert(j.end(), {'J', 'F', 'I', 'F', 0x00, 1, 1, 0, 0, 1, 0, 1, 0, 0});
    // APP1 (EXIF) — length 10 (2 + 8)
    j.push_back(0xFF); j.push_back(0xE1);
    be16(j, 10);
    j.insert(j.end(), {'E', 'x', 'i', 'f', 0x00, 0x00, 0x00, 0x00});
    const size_t afterLeadingApps = j.size();

    // Only Luma DQT (id 0) and Luma DHTs (0x00, 0x10) present.
    j.push_back(0xFF); j.push_back(0xDB);
    be16(j, 67);
    j.push_back(0x00);
    j.insert(j.end(), 64, 16);
    j.push_back(0xFF); j.push_back(0xC4);
    be16(j, 20);
    j.push_back(0x00);
    j.insert(j.end(), {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    j.push_back(0xFF); j.push_back(0xC4);
    be16(j, 20);
    j.push_back(0x10);
    j.insert(j.end(), {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});

    // SOF0: 3 components Y(Tq=0), Cb(Tq=1), Cr(Tq=1)
    j.push_back(0xFF); j.push_back(0xC0);
    be16(j, 17);
    j.push_back(8);
    be16(j, 16); be16(j, 16);
    j.push_back(3);
    j.push_back(1); j.push_back(0x22); j.push_back(0);
    j.push_back(2); j.push_back(0x11); j.push_back(1);
    j.push_back(3); j.push_back(0x11); j.push_back(1);

    // SOS: 3 components with Td/Ta = 0, 1, 1
    j.push_back(0xFF); j.push_back(0xDA);
    be16(j, 12);
    j.push_back(3);
    j.push_back(1); j.push_back(0x00);
    j.push_back(2); j.push_back(0x11);
    j.push_back(3); j.push_back(0x11);
    j.push_back(0); j.push_back(63); j.push_back(0);
    j.insert(j.end(), 24, 0x22);
    j.push_back(0xFF); j.push_back(0xD9);

    const auto out = repairJpeg(j.data(), j.size());
    ASSERT_TRUE(out.repaired);
    EXPECT_EQ(out.kind, RepairKind::JpegTablesGrafted);

    // APP0 and APP1 MUST remain immediately after SOI (never displaced by grafted tables).
    ASSERT_GT(out.data.size(), afterLeadingApps + 4u);
    EXPECT_EQ(out.data[2], 0xFF);
    EXPECT_EQ(out.data[3], 0xE0);
    EXPECT_EQ(std::memcmp(out.data.data(), j.data(), afterLeadingApps), 0);

    // Grafted chroma DQT (id 1) must appear right at afterLeadingApps!
    EXPECT_EQ(out.data[afterLeadingApps], 0xFF);
    EXPECT_EQ(out.data[afterLeadingApps + 1], 0xDB);
    EXPECT_EQ(out.data[afterLeadingApps + 4], 0x01); // chroma quantization table ID 1

    // Verify Chroma DC (0x01) and Chroma AC (0x11) DHTs were also injected.
    bool sawDhtDc1 = false, sawDhtAc1 = false;
    size_t pos = 2;
    while (pos + 4 <= out.data.size() && out.data[pos] == 0xFF) {
        const uint8_t m = out.data[pos + 1];
        if (m == 0xDA || m == 0xD9) break;
        const uint16_t len = static_cast<uint16_t>((out.data[pos + 2] << 8) | out.data[pos + 3]);
        ASSERT_GE(len, 2u);
        if (m == 0xC4 && pos + 5 <= out.data.size()) {
            if (out.data[pos + 4] == 0x01) sawDhtDc1 = true;
            if (out.data[pos + 4] == 0x11) sawDhtAc1 = true;
        }
        pos += 2u + len;
    }
    EXPECT_TRUE(sawDhtDc1);
    EXPECT_TRUE(sawDhtAc1);
}

TEST(MediaRepair, CorruptNonZeroScanGarbageCutAtRestartMarker) {
    // Entropy scan with valid RST0, clean interval, RST1, then invalid non-stuffed
    // 0xFF 0x55 marker + non-zero garbage bytes: must cut cleanly at RST1 and append EOI!
    std::vector<uint8_t> scan;
    scan.insert(scan.end(), 24, 0x33);
    scan.push_back(0xFF); scan.push_back(0xD0); // RST0
    scan.insert(scan.end(), 16, 0x44);
    scan.push_back(0xFF); scan.push_back(0xD1); // RST1 (opens corrupted interval)
    scan.insert(scan.end(), 6, 0x55);
    scan.push_back(0xFF); scan.push_back(0x55); // INVALID non-stuffed 0xFF marker
    scan.insert(scan.end(), 40, 0xAA);          // non-zero corrupted garbage tail

    const auto jpeg = buildStrippedJpeg(scan, false);
    const auto out = repairJpeg(jpeg.data(), jpeg.size());
    ASSERT_TRUE(out.repaired);
    EXPECT_EQ(out.kind, RepairKind::JpegScanTruncated);
    ASSERT_GE(out.data.size(), 4u);
    EXPECT_EQ(out.data[out.data.size() - 2], 0xFF);
    EXPECT_EQ(out.data[out.data.size() - 1], 0xD9);
    // Clean interval between RST0 and RST1 ends right before EOI (0x44),
    // and both the invalid FF 55 marker and 0xAA garbage are completely gone!
    EXPECT_EQ(out.data[out.data.size() - 3], 0x44);
    for (size_t i = 0; i + 1 < out.data.size(); ++i) {
        EXPECT_FALSE(out.data[i] == 0xFF && out.data[i + 1] == 0x55);
    }
}

TEST(MediaRepair, PngDropsCorruptAncillaryChunkAndRepairs) {
    std::vector<uint8_t> png = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<uint8_t> ihdr;
    be32(ihdr, 8); be32(ihdr, 8);
    ihdr.insert(ihdr.end(), {8, 2, 0, 0, 0});
    pngChunk(png, "IHDR", ihdr);

    // Ancillary tEXt chunk with deliberately corrupted CRC!
    pngChunk(png, "tEXt", {'A', 'u', 't', 'h', 'o', 'r', 0, 'X', 'Y', 'Z'});
    png[png.size() - 1] ^= 0xFFu; // flip CRC byte

    pngChunk(png, "IDAT", std::vector<uint8_t>(64, 0x42));
    // Missing IEND as well.

    const auto out = repairPng(png.data(), png.size());
    ASSERT_TRUE(out.repaired);
    EXPECT_GE(byteback::carver::validatePng(out.data.data(), out.data.size()), 95);

    // Corrupt tEXt chunk must have been dropped cleanly.
    bool sawText = false;
    for (size_t i = 0; i + 4 <= out.data.size(); ++i) {
        if (std::memcmp(out.data.data() + i, "tEXt", 4) == 0) sawText = true;
    }
    EXPECT_FALSE(sawText);

    // Negative check: corrupt CRITICAL chunk (IDAT bad CRC) must still abort repair.
    auto badCrit = buildPng(true, 64);
    // Flip a CRC byte in the complete IDAT chunk (right before the 12-byte IEND).
    badCrit[badCrit.size() - 13] ^= 0xFFu;
    EXPECT_FALSE(repairPng(badCrit.data(), badCrit.size()).repaired);
}

TEST(MediaRepair, PngTruncatedZlibStreamClosedCleanly) {
    // Build a real RFC 1950 zlib stream with a non-final stored deflate block
    // truncated right before the final block / Adler-32 / chunk CRC / IEND.
    const std::vector<uint8_t> scanline = {0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    std::vector<uint8_t> partialZlib;
    partialZlib.push_back(0x78); // CMF: deflate, 32K window
    partialZlib.push_back(0x01); // FLG: FCHECK passes (0x7801 % 31 == 0)
    // Non-final stored block (BFINAL=0, BTYPE=00)
    partialZlib.push_back(0x00);
    const uint16_t slen = static_cast<uint16_t>(scanline.size());
    const uint16_t snlen = static_cast<uint16_t>(~slen);
    partialZlib.push_back(static_cast<uint8_t>(slen & 0xFFu));
    partialZlib.push_back(static_cast<uint8_t>((slen >> 8) & 0xFFu));
    partialZlib.push_back(static_cast<uint8_t>(snlen & 0xFFu));
    partialZlib.push_back(static_cast<uint8_t>((snlen >> 8) & 0xFFu));
    partialZlib.insert(partialZlib.end(), scanline.begin(), scanline.end());

    std::vector<uint8_t> png = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<uint8_t> ihdr;
    be32(ihdr, 2); be32(ihdr, 1);
    ihdr.insert(ihdr.end(), {8, 2, 0, 0, 0});
    pngChunk(png, "IHDR", ihdr);
    // Truncated IDAT declaring larger length than available bytes.
    be32(png, static_cast<uint32_t>(partialZlib.size() + 64));
    png.insert(png.end(), {'I', 'D', 'A', 'T'});
    png.insert(png.end(), partialZlib.begin(), partialZlib.end());

    const auto out = repairPng(png.data(), png.size());
    ASSERT_TRUE(out.repaired);
    EXPECT_EQ(out.kind, RepairKind::PngIdatFixed);
    EXPECT_GE(byteback::carver::validatePng(out.data.data(), out.data.size()), 95);

    // Extract repaired IDAT payload and confirm zlib inflates cleanly to Z_STREAM_END!
    const size_t idatPos = 8u + 25u;
    const uint32_t idatLen = (static_cast<uint32_t>(out.data[idatPos]) << 24) |
                             (static_cast<uint32_t>(out.data[idatPos + 1]) << 16) |
                             (static_cast<uint32_t>(out.data[idatPos + 2]) << 8) |
                             out.data[idatPos + 3];
    ASSERT_EQ(idatLen, partialZlib.size() + 9u); // 5B empty final block + 4B Adler-32
    std::vector<uint8_t> inflated(64, 0);
    uLongf destLen = static_cast<uLongf>(inflated.size());
    ASSERT_EQ(uncompress(inflated.data(), &destLen, out.data.data() + idatPos + 8u, idatLen), Z_OK);
    inflated.resize(destLen);
    EXPECT_EQ(inflated, scanline);
}

TEST(MediaRepair, TiffRawSubIfdsMultiStripTiledAndOlympusPanasonic) {
    auto wr16le = [](std::vector<uint8_t>& b, size_t off, uint16_t v) {
        b[off] = static_cast<uint8_t>(v & 0xFFu);
        b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    };
    auto wr32le = [](std::vector<uint8_t>& b, size_t off, uint32_t v) {
        b[off] = static_cast<uint8_t>(v & 0xFFu);
        b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        b[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        b[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    };
    auto rd32le = [](const std::vector<uint8_t>& b, size_t off) -> uint32_t {
        return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
               (static_cast<uint32_t>(b[off + 2]) << 16) | (static_cast<uint32_t>(b[off + 3]) << 24);
    };
    auto putLeEntry = [&](std::vector<uint8_t>& b, size_t off, uint16_t tag, uint16_t type,
                          uint32_t cnt, uint32_t val) {
        wr16le(b, off, tag);
        wr16le(b, off + 2, type);
        wr32le(b, off + 4, cnt);
        wr32le(b, off + 8, val);
    };

    // 1) DNG/NEF/ARW layout: IFD0 -> SubIFDs (tag 330, type 13) -> SubIFD1 with
    //    multi-strip (cnt=3) StripOffsets/StripByteCounts + cycle back to IFD0!
    {
        std::vector<uint8_t> dng(256, 0);
        dng[0] = 'I'; dng[1] = 'I'; dng[2] = 0x2A; dng[3] = 0x00;
        wr32le(dng, 4, 8); // IFD0 at 8
        wr16le(dng, 8, 1); // 1 entry in IFD0
        putLeEntry(dng, 10, 330, 13, 1, 32); // SubIFDs (tag 330, type IFD=13, cnt=1, off=32)
        wr32le(dng, 22, 0); // nextIFD = 0

        // SubIFD1 at offset 32: 3 entries (StripOffsets cnt=3, StripByteCounts cnt=3, SubIFDs cycle->8)
        wr16le(dng, 32, 3);
        putLeEntry(dng, 34, 273, 4, 3, 80);  // StripOffsets array at 80 (12 bytes)
        putLeEntry(dng, 46, 279, 4, 3, 96);  // StripByteCounts array at 96 (12 bytes)
        putLeEntry(dng, 58, 330, 13, 1, 8);  // Cycle back to IFD0!
        wr32le(dng, 70, 0);

        // Strip 0: off=128, len=32 (intact: 160 <= 256)
        // Strip 1: off=200, len=500 (truncated: must clamp to 256 - 200 = 56)
        // Strip 2: off=400, len=100 (completely past EOF: must zero both off & bc)
        wr32le(dng, 80, 128); wr32le(dng, 84, 200); wr32le(dng, 88, 400);
        wr32le(dng, 96, 32);  wr32le(dng, 100, 500); wr32le(dng, 104, 100);

        const auto out = repairTiffRaw(dng.data(), dng.size());
        ASSERT_TRUE(out.repaired);
        EXPECT_EQ(out.kind, RepairKind::RawIfdRepaired);
        EXPECT_EQ(rd32le(out.data, 96), 32u);  // strip 0 untouched
        EXPECT_EQ(rd32le(out.data, 100), 56u); // strip 1 clamped
        EXPECT_EQ(rd32le(out.data, 88), 0u);   // strip 2 off zeroed
        EXPECT_EQ(rd32le(out.data, 104), 0u);  // strip 2 bc zeroed
        EXPECT_EQ(rd32le(out.data, 66), 0u);   // cyclic SubIFD pointer cleared
    }

    // 2) Tiled TIFF (TileOffsets 324 / TileByteCounts 325, cnt=2)
    {
        std::vector<uint8_t> tiled(200, 0);
        tiled[0] = 'I'; tiled[1] = 'I'; tiled[2] = 0x2A; tiled[3] = 0x00;
        wr32le(tiled, 4, 8);
        wr16le(tiled, 8, 2);
        putLeEntry(tiled, 10, 324, 4, 2, 48); // TileOffsets at 48
        putLeEntry(tiled, 22, 325, 4, 2, 64); // TileByteCounts at 64
        wr32le(tiled, 34, 0);
        wr32le(tiled, 48, 80);  wr32le(tiled, 52, 140);
        wr32le(tiled, 64, 40);  wr32le(tiled, 68, 999); // tile 1 runs past 200 -> clamp to 60

        const auto out = repairTiffRaw(tiled.data(), tiled.size());
        ASSERT_TRUE(out.repaired);
        EXPECT_EQ(rd32le(out.data, 64), 40u);
        EXPECT_EQ(rd32le(out.data, 68), 60u);
    }

    // 3) Olympus ORF (IIRO and IIRS) and Panasonic RW2 (IIU\0) magic headers
    const uint8_t magics[3][4] = {
        {'I', 'I', 'R', 'O'},
        {'I', 'I', 'R', 'S'},
        {'I', 'I', 0x55, 0x00},
    };
    for (int m = 0; m < 3; ++m) {
        std::vector<uint8_t> raw(96, 0);
        std::memcpy(raw.data(), magics[m], 4);
        wr32le(raw, 4, 8);
        wr16le(raw, 8, 2);
        putLeEntry(raw, 10, 273, 4, 1, 64);
        putLeEntry(raw, 22, 279, 4, 1, 5000); // exceeds 96 -> clamp to 32
        wr32le(raw, 34, 0);

        const auto out = repairTiffRaw(raw.data(), raw.size());
        ASSERT_TRUE(out.repaired) << "magic index " << m;
        EXPECT_EQ(out.kind, RepairKind::RawIfdRepaired);
        EXPECT_EQ(rd32le(out.data, 30), 32u);
    }
}

TEST(MediaRepair, PostRecoveryValidationRejectsLargeMoovlessMp4AndChecksPngTail) {
    namespace fs = std::filesystem;
    const fs::path tmpDir = bytebackTestTemp("byteback_val_tail");
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir);
    struct Cleanup {
        fs::path dir;
        ~Cleanup() { std::error_code e; fs::remove_all(dir, e); }
    } guard{tmpDir};

    auto appendBox = [](std::vector<uint8_t>& v, const char fourcc[4], const std::vector<uint8_t>& body) {
        be32(v, static_cast<uint32_t>(8u + body.size()));
        v.insert(v.end(), fourcc, fourcc + 4);
        v.insert(v.end(), body.begin(), body.end());
    };
    const std::vector<uint8_t> ftypBody = {'i', 's', 'o', 'm', 0, 0, 0, 0, 'i', 's', 'o', 'm'};

    // 1) >1 MiB truncated moov-less MP4 MUST fail validation (score < 60, success = false).
    {
        std::vector<uint8_t> mp4;
        appendBox(mp4, "ftyp", ftypBody);
        // Declared mdat of 2 MiB, truncated at ~1.1 MiB with NO moov anywhere.
        be32(mp4, 2u * 1024u * 1024u);
        mp4.insert(mp4.end(), {'m', 'd', 'a', 't'});
        mp4.resize((1u << 20) + 65536u, 0x11);

        const fs::path p = tmpDir / "truncated_nomoov.mp4";
        {
            std::ofstream f(p, std::ios::binary);
            ASSERT_TRUE(f.write(reinterpret_cast<const char*>(mp4.data()),
                                static_cast<std::streamsize>(mp4.size())));
        }
        byteback::RecoveryResult res;
        res.success = true;
        res.destPath = p.string();
        res.bytesRecovered = mp4.size();
        byteback::FileRecord rec;
        rec.name = "truncated_nomoov.mp4";
        rec.source = "carver";
        rec.sizeBytes = mp4.size();

        byteback::applyPostRecoveryValidation(res, rec, false);
        EXPECT_FALSE(res.success);
        EXPECT_LT(res.validationScore, 60) << "moov-less >1 MiB MP4 must not falsely score >= 60";
    }

    // 2) >1 MiB intact MP4 with moov at tail MUST pass validation (score >= 85, success = true).
    {
        std::vector<uint8_t> mp4;
        appendBox(mp4, "ftyp", ftypBody);
        appendBox(mp4, "mdat", std::vector<uint8_t>((1u << 20) + 32768u, 0x22));
        appendBox(mp4, "moov", std::vector<uint8_t>(64, 0x00));

        const fs::path p = tmpDir / "intact_tailmoov.mp4";
        {
            std::ofstream f(p, std::ios::binary);
            ASSERT_TRUE(f.write(reinterpret_cast<const char*>(mp4.data()),
                                static_cast<std::streamsize>(mp4.size())));
        }
        byteback::RecoveryResult res;
        res.success = true;
        res.destPath = p.string();
        res.bytesRecovered = mp4.size();
        byteback::FileRecord rec;
        rec.name = "intact_tailmoov.mp4";
        rec.source = "carver";
        rec.sizeBytes = mp4.size();

        byteback::applyPostRecoveryValidation(res, rec, false);
        EXPECT_TRUE(res.success);
        EXPECT_GE(res.validationScore, 85);
    }

    // 3) >1 MiB PNG: intact with tail IEND passes (>= 95), missing IEND fails (< 60).
    {
        auto bigPng = buildPng(true, (1u << 20) + 16384u);
        const fs::path pOk = tmpDir / "big_ok.png";
        {
            std::ofstream f(pOk, std::ios::binary);
            ASSERT_TRUE(f.write(reinterpret_cast<const char*>(bigPng.data()),
                                static_cast<std::streamsize>(bigPng.size())));
        }
        byteback::RecoveryResult resOk;
        resOk.success = true;
        resOk.destPath = pOk.string();
        resOk.bytesRecovered = bigPng.size();
        byteback::FileRecord recOk;
        recOk.name = "big_ok.png";
        recOk.source = "carver";
        recOk.sizeBytes = bigPng.size();
        byteback::applyPostRecoveryValidation(resOk, recOk, false);
        EXPECT_TRUE(resOk.success);
        EXPECT_GE(resOk.validationScore, 95);

        // Strip trailing 12-byte IEND.
        bigPng.resize(bigPng.size() - 12u);
        const fs::path pBad = tmpDir / "big_no_iend.png";
        {
            std::ofstream f(pBad, std::ios::binary);
            ASSERT_TRUE(f.write(reinterpret_cast<const char*>(bigPng.data()),
                                static_cast<std::streamsize>(bigPng.size())));
        }
        byteback::RecoveryResult resBad;
        resBad.success = true;
        resBad.destPath = pBad.string();
        resBad.bytesRecovered = bigPng.size();
        byteback::FileRecord recBad;
        recBad.name = "big_no_iend.png";
        recBad.source = "carver";
        recBad.sizeBytes = bigPng.size();
        byteback::applyPostRecoveryValidation(resBad, recBad, false);
        EXPECT_FALSE(resBad.success);
        EXPECT_LT(resBad.validationScore, 60);
    }

    // 4) Post-recovery repairEnabled=true wires repairTiffRaw for .dng sidecar.
    {
        std::vector<uint8_t> dng(96, 0);
        dng[0] = 'I'; dng[1] = 'I'; dng[2] = 0x2A; dng[3] = 0x00;
        dng[4] = 8;
        dng[8] = 2;
        dng[10] = 0x11; dng[11] = 0x01; dng[12] = 4; dng[14] = 1; dng[18] = 64;
        dng[22] = 0x17; dng[23] = 0x01; dng[24] = 4; dng[26] = 1; dng[30] = 0x88; dng[31] = 0x13; // 5000
        const fs::path pDng = tmpDir / "shot.dng";
        {
            std::ofstream f(pDng, std::ios::binary);
            ASSERT_TRUE(f.write(reinterpret_cast<const char*>(dng.data()),
                                static_cast<std::streamsize>(dng.size())));
        }
        byteback::RecoveryResult res;
        res.success = true;
        res.destPath = pDng.string();
        res.bytesRecovered = dng.size();
        byteback::FileRecord rec;
        rec.name = "shot.dng";
        rec.source = "carver";
        rec.sizeBytes = dng.size();
        byteback::applyPostRecoveryValidation(res, rec, true);
        EXPECT_TRUE(res.success);
        EXPECT_FALSE(res.repairedPath.empty());
        EXPECT_TRUE(fs::exists(res.repairedPath));
    }
}
