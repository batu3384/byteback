#include "smart/trim_probe.h"
#include "byteback_api.h"
#include "byteback_io.h"
#include "fixtures/volume_fixtures.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

using byteback::DiskReader;
using byteback::HardwareTrimFlags;
using byteback::TrimProbeOptions;
using byteback::decodeAtaIdentifyTrimFlags;
using byteback::decodeNvmeIdentifyNsDlfeat;
using byteback::probeDiskTrimStatus;

// Deterministic high-entropy byte filler (xorshift64*) for synthetic surviving data.
void fillHighEntropy(uint8_t* dst, size_t len, uint64_t seed = 0x9E3779B97F4A7C15ull) {
    uint64_t x = seed ? seed : 1ull;
    for (size_t i = 0; i < len; ++i) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        const uint64_t r = x * 0x2545F4914F6CDD1Dull;
        dst[i] = static_cast<uint8_t>(r >> 56);
    }
}

void assertSummaryPlainLanguage(const char (&summary)[256]) {
    // Must be NUL-terminated and non-empty.
    size_t len = 0;
    while (len < sizeof(summary) && summary[len] != '\0') ++len;
    ASSERT_GT(len, 0u);
    ASSERT_LT(len, sizeof(summary));

    std::string lower(summary, len);
    for (char& c : lower) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    static const char* kForbiddenJargon[] = {
        "mft", "sector", "carve", "carving", "fvek", "e01", "nsrl",
        "audit", "hash", "lba", "checkpoint", "hex", "unallocated", "fragment"
    };
    for (const char* word : kForbiddenJargon) {
        EXPECT_EQ(lower.find(word), std::string::npos)
            << "Plain-language summary contained forbidden jargon '" << word
            << "': " << summary;
    }
}

// Minimal spec-compliant NTFS volume (256 x 4 KiB clusters = 1 MiB) with a real
// $MFT (record 0, 2 clusters at LCN 1) and resident $Bitmap (record 6) marking
// clusters 0..31 allocated and clusters 32..255 unallocated.
std::vector<uint8_t> buildNtfsVolumeWithBitmap() {
    constexpr uint32_t ss = 512;
    constexpr uint32_t spc = 8; // 4096-byte clusters
    constexpr uint32_t totalClusters = 256;
    constexpr uint32_t totalSectors = totalClusters * spc;
    std::vector<uint8_t> img(static_cast<size_t>(totalSectors) * ss, 0);

    // Boot sector (BPB)
    img[0] = 0xEB; img[1] = 0x52; img[2] = 0x90;
    std::memcpy(img.data() + 3, "NTFS    ", 8);
    byteback::testfix::writeLe16(img, 0x0B, ss);
    img[0x0D] = static_cast<uint8_t>(spc);
    img[0x15] = 0xF8;
    byteback::testfix::writeLe64(img, 0x28, totalSectors - 1);
    byteback::testfix::writeLe64(img, 0x30, 1); // $MFT starts at LCN 1
    byteback::testfix::writeLe64(img, 0x38, 16); // $MFTMirr at LCN 16
    img[0x40] = 0xF6; // -10 => 2^10 = 1024-byte MFT records
    img[0x44] = 1;    // 1 cluster per index buffer
    img[510] = 0x55;
    img[511] = 0xAA;

    // MFT Record 0 ($MFT) at LCN 1 (offset 4096): non-resident $DATA covering LCN 1..2 (8 KiB = 8 records)
    const size_t rec0 = 1u * spc * ss;
    std::memcpy(img.data() + rec0, "FILE", 4);
    byteback::testfix::writeLe16(img, rec0 + 0x14, 0x38);
    byteback::testfix::writeLe16(img, rec0 + 0x16, 0x01); // in use
    byteback::testfix::writeLe32(img, rec0 + 0x18, 256);
    byteback::testfix::writeLe32(img, rec0 + 0x1C, 1024);

    size_t attr = rec0 + 0x38;
    byteback::testfix::writeLe32(img, attr + 0, 0x80); // $DATA
    byteback::testfix::writeLe32(img, attr + 4, 72);
    img[attr + 8] = 1; // non-resident
    byteback::testfix::writeLe16(img, attr + 0x20, 0x40); // dataRunOffset
    byteback::testfix::writeLe64(img, attr + 0x28, 8192); // allocatedSize
    byteback::testfix::writeLe64(img, attr + 0x30, 8192); // realSize
    byteback::testfix::writeLe64(img, attr + 0x38, 8192); // initializedSize
    img[attr + 0x40] = 0x11; // 1-byte len, 1-byte offset
    img[attr + 0x41] = 0x02; // 2 clusters (LCN 1..2)
    img[attr + 0x42] = 0x01; // start LCN = 1
    img[attr + 0x43] = 0x00; // run terminator
    byteback::testfix::writeLe32(img, attr + 72, 0xFFFFFFFFu);

    // MFT Record 6 ($Bitmap) at rec0 + 6 * 1024: resident $DATA (32 bytes = 256 cluster bits)
    const size_t rec6 = rec0 + 6u * 1024u;
    std::memcpy(img.data() + rec6, "FILE", 4);
    byteback::testfix::writeLe16(img, rec6 + 0x14, 0x38);
    byteback::testfix::writeLe16(img, rec6 + 0x16, 0x01); // in use
    byteback::testfix::writeLe32(img, rec6 + 0x18, 128);
    byteback::testfix::writeLe32(img, rec6 + 0x1C, 1024);

    attr = rec6 + 0x38;
    constexpr uint32_t bitmapBytes = totalClusters / 8u; // 32 bytes
    byteback::testfix::writeLe32(img, attr + 0, 0x80); // $DATA
    byteback::testfix::writeLe32(img, attr + 4, 24u + bitmapBytes);
    img[attr + 8] = 0; // resident
    byteback::testfix::writeLe32(img, attr + 16, bitmapBytes); // valueLength
    byteback::testfix::writeLe16(img, attr + 20, 24);          // valueOffset
    // Clusters 0..31 allocated (bytes 0..3 = 0xFF), clusters 32..255 free (bytes 4..31 = 0x00).
    for (size_t i = 0; i < 4; ++i) {
        img[attr + 24 + i] = 0xFF;
    }
    byteback::testfix::writeLe32(img, attr + 24 + bitmapBytes, 0xFFFFFFFFu);

    return img;
}

struct ScopedTempFile {
    std::filesystem::path path;
    explicit ScopedTempFile(const std::string& stem, const std::vector<uint8_t>& data) {
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() /
               ("bb_trim_probe_" + stem + "_" + std::to_string(stamp) + ".img");
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    ~ScopedTempFile() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

} // namespace

TEST(TrimProbe, DecodeAtaIdentifyTrimFlags_FullTrimDratDzat) {
    uint16_t words[256]{};
    words[169] = 0x0001u; // DSM TRIM supported
    words[69] = 0x4020u;  // bit 14 DRAT + bit 5 RZAT/DZAT

    int trim = -1, drat = -1, dzat = -1;
    decodeAtaIdentifyTrimFlags(words, trim, drat, dzat);
    EXPECT_EQ(trim, 1);
    EXPECT_EQ(drat, 1);
    EXPECT_EQ(dzat, 1);
}

TEST(TrimProbe, DecodeAtaIdentifyTrimFlags_DratOnlyAndBoundaries) {
    uint16_t words[256]{};
    words[169] = 0x0001u;
    words[69] = 0x4000u; // DRAT without DZAT

    int trim = -1, drat = -1, dzat = -1;
    decodeAtaIdentifyTrimFlags(words, trim, drat, dzat);
    EXPECT_EQ(trim, 1);
    EXPECT_EQ(drat, 1);
    EXPECT_EQ(dzat, 0);

    // TRIM supported, neither DRAT nor DZAT
    words[69] = 0x0000u;
    decodeAtaIdentifyTrimFlags(words, trim, drat, dzat);
    EXPECT_EQ(trim, 1);
    EXPECT_EQ(drat, 0);
    EXPECT_EQ(dzat, 0);

    // Spec boundary: Word 69 bit 5 set without DRAT bit 14 must NOT report DZAT=1
    words[69] = 0x0020u;
    decodeAtaIdentifyTrimFlags(words, trim, drat, dzat);
    EXPECT_EQ(trim, 1);
    EXPECT_EQ(drat, 0);
    EXPECT_EQ(dzat, 0);
}

TEST(TrimProbe, DecodeAtaIdentifyTrimFlags_NoTrimAndNull) {
    uint16_t words[256]{};
    int trim = -1, drat = -1, dzat = -1;

    decodeAtaIdentifyTrimFlags(words, trim, drat, dzat);
    EXPECT_EQ(trim, 0);
    EXPECT_EQ(drat, 0);
    EXPECT_EQ(dzat, 0);

    // Word 69 flags ignored when Word 169 bit 0 is clear
    words[69] = 0x4020u;
    decodeAtaIdentifyTrimFlags(words, trim, drat, dzat);
    EXPECT_EQ(trim, 0);
    EXPECT_EQ(drat, 0);
    EXPECT_EQ(dzat, 0);

    decodeAtaIdentifyTrimFlags(nullptr, trim, drat, dzat);
    EXPECT_EQ(trim, -1);
    EXPECT_EQ(drat, -1);
    EXPECT_EQ(dzat, -1);
}

TEST(TrimProbe, DecodeNvmeIdentifyNsDlfeat_ZeroFFAndUnreported) {
    uint8_t ns[4096]{};
    int dlfeat = -1, drat = -1, dzat = -1;

    // 001b => deallocated reads return 0x00 (DRAT=1, DZAT=1)
    ns[33] = 0x01u;
    decodeNvmeIdentifyNsDlfeat(ns, dlfeat, drat, dzat);
    EXPECT_EQ(dlfeat, 1);
    EXPECT_EQ(drat, 1);
    EXPECT_EQ(dzat, 1);

    // Upper bits (bits 4..3: guard/write-zeroes) must not pollute bits 2:0
    ns[33] = 0x19u; // 0001_1001b => bits 2:0 = 001b
    decodeNvmeIdentifyNsDlfeat(ns, dlfeat, drat, dzat);
    EXPECT_EQ(dlfeat, 1);
    EXPECT_EQ(drat, 1);
    EXPECT_EQ(dzat, 1);

    // 010b => deallocated reads return 0xFF (DRAT=1, DZAT=0)
    ns[33] = 0x02u;
    decodeNvmeIdentifyNsDlfeat(ns, dlfeat, drat, dzat);
    EXPECT_EQ(dlfeat, 2);
    EXPECT_EQ(drat, 1);
    EXPECT_EQ(dzat, 0);

    ns[33] = 0xFAu; // upper bits set + 010b
    decodeNvmeIdentifyNsDlfeat(ns, dlfeat, drat, dzat);
    EXPECT_EQ(dlfeat, 2);
    EXPECT_EQ(drat, 1);
    EXPECT_EQ(dzat, 0);

    // 000b => not reported (-1)
    ns[33] = 0x00u;
    decodeNvmeIdentifyNsDlfeat(ns, dlfeat, drat, dzat);
    EXPECT_EQ(dlfeat, 0);
    EXPECT_EQ(drat, -1);
    EXPECT_EQ(dzat, -1);

    // Reserved encodings (011b..111b) => not reported (-1)
    ns[33] = 0x03u;
    decodeNvmeIdentifyNsDlfeat(ns, dlfeat, drat, dzat);
    EXPECT_EQ(dlfeat, 3);
    EXPECT_EQ(drat, -1);
    EXPECT_EQ(dzat, -1);

    // Null input => all -1
    decodeNvmeIdentifyNsDlfeat(nullptr, dlfeat, drat, dzat);
    EXPECT_EQ(dlfeat, -1);
    EXPECT_EQ(drat, -1);
    EXPECT_EQ(dzat, -1);
}

TEST(TrimProbe, TrimmedAllZeroFat16Ssd) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(fatVol));

    HardwareTrimFlags hw;
    hw.isSsd = 1;
    hw.trimSupported = 1;
    hw.drat = 1;
    hw.dzat = 1;

    const bb_trim_probe_info info = probeDiskTrimStatus(reader, hw);
    EXPECT_EQ(info.valid, 1);
    EXPECT_EQ(info.is_ssd, 1);
    EXPECT_EQ(info.trim_supported, 1);
    EXPECT_EQ(info.drat, 1);
    EXPECT_EQ(info.dzat, 1);
    EXPECT_EQ(info.verdict, BB_TRIM_VERDICT_TRIMMED_ZEROED);
    EXPECT_GT(info.sampled_blocks, 0u);
    EXPECT_LE(info.sampled_blocks, 256u);
    EXPECT_EQ(info.zero_blocks, info.sampled_blocks);
    EXPECT_EQ(info.ff_blocks, 0u);
    EXPECT_EQ(info.nonzero_data_blocks, 0u);
    EXPECT_GE(info.zero_ratio, 0.99);
    EXPECT_DOUBLE_EQ(info.mean_entropy, 0.0);
    EXPECT_LE(info.elapsed_ms, 500u);
    assertSummaryPlainLanguage(info.summary);
}

TEST(TrimProbe, TrimmedAllFFNvmeSsd) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    // Unallocated clusters start at sector 35 (cluster 3).
    constexpr size_t kUnallocByteStart = 35u * 512u;
    std::memset(fatVol.data() + kUnallocByteStart, 0xFF, fatVol.size() - kUnallocByteStart);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(fatVol));

    HardwareTrimFlags hw;
    hw.isSsd = 1;
    hw.trimSupported = 1;
    hw.nvmeDlfeat = 2;
    hw.drat = 1;
    hw.dzat = 0;

    const bb_trim_probe_info info = probeDiskTrimStatus(reader, hw);
    EXPECT_EQ(info.valid, 1);
    EXPECT_EQ(info.nvme_dlfeat, 2);
    EXPECT_EQ(info.verdict, BB_TRIM_VERDICT_TRIMMED_ZEROED);
    EXPECT_GT(info.sampled_blocks, 0u);
    EXPECT_EQ(info.zero_blocks, 0u);
    EXPECT_EQ(info.ff_blocks, info.sampled_blocks);
    EXPECT_EQ(info.nonzero_data_blocks, 0u);
    EXPECT_GE(info.zero_ratio, 0.99);
    assertSummaryPlainLanguage(info.summary);
}

TEST(TrimProbe, UntrimmedSsdWithHighEntropyDeletedData) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    constexpr size_t kUnallocByteStart = 35u * 512u;
    fillHighEntropy(fatVol.data() + kUnallocByteStart, fatVol.size() - kUnallocByteStart, 0x123456789ABCDEF0ull);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(fatVol));

    HardwareTrimFlags hw;
    hw.isSsd = 1;
    hw.trimSupported = 1;

    const bb_trim_probe_info info = probeDiskTrimStatus(reader, hw);
    EXPECT_EQ(info.valid, 1);
    EXPECT_EQ(info.verdict, BB_TRIM_VERDICT_NOT_TRIMMED);
    EXPECT_GT(info.sampled_blocks, 0u);
    EXPECT_EQ(info.zero_blocks, 0u);
    EXPECT_EQ(info.ff_blocks, 0u);
    EXPECT_EQ(info.nonzero_data_blocks, info.sampled_blocks);
    EXPECT_LE(info.zero_ratio, 0.01);
    EXPECT_GT(info.mean_entropy, 4.0);
    EXPECT_LE(info.elapsed_ms, 500u);
    assertSummaryPlainLanguage(info.summary);
}

TEST(TrimProbe, PartialTrim85PercentZero) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    constexpr size_t kUnallocByteStart = 35u * 512u;
    const size_t unallocBytes = fatVol.size() - kUnallocByteStart;
    // Leave the first ~85% zeroed and fill the trailing ~15% with surviving data.
    const size_t zeroBytes = (unallocBytes * 85u) / 100u;
    const size_t dataStart = kUnallocByteStart + (zeroBytes / 4096u) * 4096u;
    fillHighEntropy(fatVol.data() + dataStart, fatVol.size() - dataStart, 0xCAFEBABE13370001ull);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(fatVol));

    HardwareTrimFlags hw;
    hw.isSsd = 1;

    const bb_trim_probe_info info = probeDiskTrimStatus(reader, hw);
    EXPECT_EQ(info.valid, 1);
    EXPECT_EQ(info.verdict, BB_TRIM_VERDICT_PARTIAL_TRIM);
    EXPECT_GT(info.sampled_blocks, 0u);
    EXPECT_GT(info.zero_blocks, 0u);
    EXPECT_GT(info.nonzero_data_blocks, 0u);
    EXPECT_GT(info.zero_ratio, 0.70);
    EXPECT_LT(info.zero_ratio, 0.98);
    EXPECT_GT(info.mean_entropy, 4.0);
    assertSummaryPlainLanguage(info.summary);
}

TEST(TrimProbe, NtfsVolumeHonorsBitmapExclusion) {
    // Part A: High-entropy data ONLY in allocated clusters (4..31); free clusters (32..255) are zero.
    auto ntfsTrimmed = buildNtfsVolumeWithBitmap();
    fillHighEntropy(ntfsTrimmed.data() + 4u * 4096u, 28u * 4096u, 0xA1B2C3D4E5F60708ull);

    DiskReader readerTrimmed;
    readerTrimmed.attachMemoryVolume(std::move(ntfsTrimmed));

    HardwareTrimFlags ssdHw;
    ssdHw.isSsd = 1;
    ssdHw.dzat = 1;

    const bb_trim_probe_info trimmedInfo = probeDiskTrimStatus(readerTrimmed, ssdHw);
    EXPECT_EQ(trimmedInfo.valid, 1);
    EXPECT_EQ(trimmedInfo.verdict, BB_TRIM_VERDICT_TRIMMED_ZEROED);
    EXPECT_GT(trimmedInfo.sampled_blocks, 0u);
    EXPECT_EQ(trimmedInfo.nonzero_data_blocks, 0u);
    EXPECT_GE(trimmedInfo.zero_ratio, 0.99);
    assertSummaryPlainLanguage(trimmedInfo.summary);

    // Part B: Fill unallocated clusters (32..255) with surviving deleted data.
    auto ntfsUntrimmed = buildNtfsVolumeWithBitmap();
    fillHighEntropy(ntfsUntrimmed.data() + 32u * 4096u, 224u * 4096u, 0x0807F6E5D4C3B2A1ull);

    DiskReader readerUntrimmed;
    readerUntrimmed.attachMemoryVolume(std::move(ntfsUntrimmed));

    const bb_trim_probe_info untrimmedInfo = probeDiskTrimStatus(readerUntrimmed, ssdHw);
    EXPECT_EQ(untrimmedInfo.valid, 1);
    EXPECT_EQ(untrimmedInfo.verdict, BB_TRIM_VERDICT_NOT_TRIMMED);
    EXPECT_EQ(untrimmedInfo.nonzero_data_blocks, untrimmedInfo.sampled_blocks);
    EXPECT_GT(untrimmedInfo.mean_entropy, 4.0);
    assertSummaryPlainLanguage(untrimmedInfo.summary);
}

TEST(TrimProbe, UnknownFsFallbackExcludesFirstAndLast1MiB) {
    constexpr size_t kOneMiB = 1024u * 1024u;
    std::vector<uint8_t> raw(4u * kOneMiB, 0);
    // Populate first 1 MiB and last 1 MiB with high-entropy data; keep middle 2 MiB all zero.
    fillHighEntropy(raw.data(), kOneMiB, 0x1111222233334444ull);
    fillHighEntropy(raw.data() + 3u * kOneMiB, kOneMiB, 0x5555666677778888ull);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(raw));

    HardwareTrimFlags hddHw;
    hddHw.isSsd = 0;

    const bb_trim_probe_info info = probeDiskTrimStatus(reader, hddHw);
    EXPECT_EQ(info.valid, 1);
    EXPECT_EQ(info.verdict, BB_TRIM_VERDICT_TRIMMED_ZEROED);
    EXPECT_EQ(info.sampled_blocks, 256u);
    EXPECT_EQ(info.zero_blocks, 256u);
    EXPECT_EQ(info.nonzero_data_blocks, 0u);
    EXPECT_GE(info.zero_ratio, 0.99);
    assertSummaryPlainLanguage(info.summary);
}

TEST(TrimProbe, UnopenedReaderAndFaultedReadsNeverFakeZeros) {
    // Unopened reader
    DiskReader emptyReader;
    const bb_trim_probe_info emptyInfo = probeDiskTrimStatus(emptyReader);
    EXPECT_EQ(emptyInfo.valid, 0);
    EXPECT_EQ(emptyInfo.verdict, BB_TRIM_VERDICT_UNKNOWN);
    EXPECT_EQ(emptyInfo.sampled_blocks, 0u);
    assertSummaryPlainLanguage(emptyInfo.summary);

    // Memory volume whose entire unallocated region fails reads
    auto fatVol = byteback::testfix::buildFat16Volume();
    DiskReader faultReader;
    faultReader.attachMemoryVolume(std::move(fatVol));
    faultReader.setMemoryFaultRange(35, 4085);

    HardwareTrimFlags ssdHw;
    ssdHw.isSsd = 1;

    const bb_trim_probe_info faultInfo = probeDiskTrimStatus(faultReader, ssdHw);
    EXPECT_EQ(faultInfo.valid, 1);
    EXPECT_EQ(faultInfo.sampled_blocks, 0u);
    EXPECT_EQ(faultInfo.zero_blocks, 0u);
    EXPECT_EQ(faultInfo.verdict, BB_TRIM_VERDICT_UNKNOWN);
    assertSummaryPlainLanguage(faultInfo.summary);
}

TEST(TrimProbe, TimeBudgetStopsSamplingCleanly) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    DiskReader slowReader;
    slowReader.attachMemoryVolume(std::move(fatVol));
    slowReader.setMemoryReadDelayUs(4000u); // 4 ms per read

    TrimProbeOptions opts;
    opts.maxSampleBlocks = 256u;
    opts.timeBudgetMs = 80u;

    const bb_trim_probe_info info = probeDiskTrimStatus(slowReader, HardwareTrimFlags{}, opts);
    EXPECT_EQ(info.valid, 1);
    EXPECT_LT(info.sampled_blocks, 256u);
    EXPECT_LE(info.elapsed_ms, opts.timeBudgetMs);
}

TEST(TrimProbe, PublicCApiProbeTempImageAndInvalidArgs) {
    // 1. Trimmed all-zero FAT16 image
    auto trimmedVol = byteback::testfix::buildFat16Volume();
    ScopedTempFile trimmedFile("trimmed", trimmedVol);
    const std::string trimmedPath = trimmedFile.path.u8string();

    bb_trim_probe_info info{};
    ASSERT_EQ(bb_probe_trim_status(trimmedPath.c_str(), &info), 0);
    EXPECT_EQ(info.valid, 1);
    EXPECT_EQ(info.is_ssd, -1);
    EXPECT_EQ(info.trim_supported, -1);
    EXPECT_EQ(info.verdict, BB_TRIM_VERDICT_TRIMMED_ZEROED);
    EXPECT_GT(info.sampled_blocks, 0u);
    EXPECT_GE(info.zero_ratio, 0.99);
    EXPECT_LE(info.elapsed_ms, 500u);
    assertSummaryPlainLanguage(info.summary);

    // 2. Untrimmed high-entropy FAT16 image
    auto untrimmedVol = byteback::testfix::buildFat16Volume();
    constexpr size_t kUnallocByteStart = 35u * 512u;
    fillHighEntropy(untrimmedVol.data() + kUnallocByteStart,
                    untrimmedVol.size() - kUnallocByteStart,
                    0xFEEDFACECAFEBEEFull);
    ScopedTempFile untrimmedFile("untrimmed", untrimmedVol);
    const std::string untrimmedPath = untrimmedFile.path.u8string();

    bb_trim_probe_info info2{};
    ASSERT_EQ(bb_probe_trim_status(untrimmedPath.c_str(), &info2), 0);
    EXPECT_EQ(info2.valid, 1);
    EXPECT_EQ(info2.verdict, BB_TRIM_VERDICT_NOT_TRIMMED);
    EXPECT_GT(info2.nonzero_data_blocks, 0u);
    EXPECT_GT(info2.mean_entropy, 4.0);
    EXPECT_LE(info2.elapsed_ms, 500u);
    assertSummaryPlainLanguage(info2.summary);

    // 3. Invalid argument handling
    bb_trim_probe_info errInfo{};
    EXPECT_EQ(bb_probe_trim_status(nullptr, &errInfo), -1);
    EXPECT_NE(std::strlen(bb_last_error()), 0u);

    EXPECT_EQ(bb_probe_trim_status("", &errInfo), -1);
    EXPECT_NE(std::strlen(bb_last_error()), 0u);

    EXPECT_EQ(bb_probe_trim_status(trimmedPath.c_str(), nullptr), -1);
    EXPECT_NE(std::strlen(bb_last_error()), 0u);

    const std::string missingPath =
        (std::filesystem::temp_directory_path() / "bb_trim_probe_nonexistent_987654321.img").u8string();
    EXPECT_EQ(bb_probe_trim_status(missingPath.c_str(), &errInfo), -1);
    EXPECT_NE(std::strlen(bb_last_error()), 0u);
}
