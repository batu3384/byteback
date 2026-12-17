#include "imager/ewf_reader.h"
#include "imager/ewf_writer.h"
#include "io/aff4_source.h"
#include "byteback_io.h"
#include "crypto/byteback_md5.h"

#include "test_temp_path.h"
#include <gtest/gtest.h>
#include <lz4.h>
#include <zlib.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace byteback;
using byteback::crypto::md5Hex;

namespace {

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rdLe64(const uint8_t* p) {
    return static_cast<uint64_t>(rdLe32(p)) | (static_cast<uint64_t>(rdLe32(p + 4)) << 32);
}

void wrLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wrLe32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
}

void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
}

void pushLe16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
}

void pushLe32(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xFFu));
}

void pushLe64(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 0; i < 8; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xFFu));
}

uint32_t adlerOf(const uint8_t* p, size_t n) {
    return static_cast<uint32_t>(::adler32(1UL, p, static_cast<uInt>(n)));
}

std::vector<uint8_t> pseudoRandomImage(size_t bytes, uint32_t seed) {
    std::vector<uint8_t> img(bytes);
    for (auto& b : img) {
        seed = seed * 1664525u + 1013904223u;
        b = static_cast<uint8_t>(seed >> 24);
    }
    return img;
}

std::vector<uint8_t> readFileBytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
}

bool writeFileBytes(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
    return out.good();
}

// Locate an EnCase EWF-E01 section (13B file header + 76B descriptors).
bool findEwf1Section(const std::vector<uint8_t>& f, const char* type,
                     uint64_t& descOff, uint64_t& dataOff, uint64_t& dataLen) {
    if (f.size() < 13) return false;
    uint64_t off = 13;
    while (off + 76 <= f.size()) {
        char t[17] = {0};
        std::memcpy(t, f.data() + off, 16);
        const uint64_t nextOff = rdLe64(f.data() + off + 16);
        const uint64_t size = rdLe64(f.data() + off + 24);
        if (std::string(t) == type) {
            descOff = off;
            dataOff = off + 76;
            dataLen = size >= 76 ? size - 76 : 0;
            return true;
        }
        if (std::string(t) == "done" || std::string(t) == "next") break;
        if (size < 76 || nextOff <= off) return false;
        off = nextOff;
    }
    return false;
}

} // namespace

TEST(EwfReader, RoundTripsWriterImageViaDiskReader) {
    const std::string path = bytebackTestTemp("reader_roundtrip", ".E01").string();
    ::remove(path.c_str());

    const uint64_t kSectors = 32;
    std::vector<uint8_t> img(kSectors * 512);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);

    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachEwfImage(path, &err)) << err;
        EXPECT_EQ(reader.getDiskSize(), img.size());
        EXPECT_EQ(reader.getSectorSize(), 512u);

        std::vector<uint8_t> out(img.size());
        auto rr = reader.readSectors(0, static_cast<uint32_t>(out.size()), out.data());
        ASSERT_TRUE(rr.success) << rr.error;
        EXPECT_EQ(std::memcmp(out.data(), img.data(), img.size()), 0);
        reader.detachImageBackend();
    }

    {
        EwfReader direct;
        std::string err;
        ASSERT_TRUE(direct.open(path, err)) << err;
        EXPECT_EQ(direct.md5Hex(), w.md5Hex());
        EXPECT_TRUE(direct.verifyDigest());
    }

    ::remove(path.c_str());
}

TEST(EwfReader, MultiSegmentLinearRead) {
    const std::string p1 = bytebackTestTemp("reader_seg", ".E01").string();
    const std::string p2 = ewfSegmentPath(p1, 2);
    ::remove(p1.c_str());
    ::remove(p2.c_str());

    EwfOptions opts;
    opts.sectorsPerChunk = 1;
    EwfWriter w;
    w.setMaxSectorsSectionBytes(8 * (512 + 4)); // 8 uncompressed chunks + 4B Adler-32 each
    const uint64_t kSectors = 16;
    std::vector<uint8_t> img(kSectors * 512);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);

    ASSERT_TRUE(w.open(p1, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());
    EXPECT_EQ(w.segmentCount(), 2);

    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachEwfImage(p1, &err)) << err;
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(reader.readSectors(0, static_cast<uint32_t>(out.size()), out.data()).success);
        EXPECT_EQ(std::memcmp(out.data(), img.data(), img.size()), 0);
        reader.detachImageBackend();
    }

    ::remove(p1.c_str());
    ::remove(p2.c_str());
}

namespace {
void abortAndVerifyReadable(int expectedSegments, uint64_t writtenSectors) {
    const std::string s1 = bytebackTestTemp("abort_ewf", ".E01").string();
    const std::string s2 = ewfSegmentPath(s1, 2);
    ::remove(s1.c_str());
    ::remove(s2.c_str());

    EwfOptions opts;
    opts.sectorsPerChunk = 1;
    EwfWriter w;
    w.setMaxSectorsSectionBytes(8 * (512 + 4)); // 8 sectors per segment
    const uint64_t kSectors = 16;               // declared (full) image size
    ASSERT_TRUE(w.open(s1, kSectors, 512, opts));

    std::vector<uint8_t> img(static_cast<size_t>(writtenSectors) * 512);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.abort());
    EXPECT_EQ(w.segmentCount(), expectedSegments);
    EXPECT_TRUE(w.md5Hex().empty());

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(s1, err)) << err;
        EXPECT_TRUE(r.md5Hex().empty());
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
        EXPECT_EQ(std::memcmp(out.data(), img.data(), img.size()), 0);
        std::vector<uint8_t> tail(512);
        EXPECT_FALSE(r.read(img.size(), tail.data(), tail.size(), err));
    }

    ::remove(s1.c_str());
    ::remove(s2.c_str());
}
} // namespace

TEST(EwfAbort, SingleSegmentStaysReadable) {
    abortAndVerifyReadable(1, 3);
}

TEST(EwfAbort, MultiSegmentStaysReadable) {
    abortAndVerifyReadable(2, 12);
}

TEST(DiskReader, RawFileBackend) {
    const std::string path = bytebackTestTemp("reader_raw", ".dd").string();
    std::vector<uint8_t> img(2048, 0xAB);
    ASSERT_TRUE(writeFileBytes(path, img));

    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachRawFile(path, &err)) << err;
        std::vector<uint8_t> out(512);
        ASSERT_TRUE(reader.readSectors(512, 512, out.data()).success);
        for (uint8_t b : out) EXPECT_EQ(b, 0xAB);
        reader.detachImageBackend();
    }

    ::remove(path.c_str());
}

TEST(EwfReader, VerifyDigestTrueOnRoundTripFalseOnCorruption) {
    const std::string path = bytebackTestTemp("reader_verify", ".E01").string();
    ::remove(path.c_str());

    const uint64_t kSectors = 32;
    std::vector<uint8_t> img(kSectors * 512);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);
    static const uint8_t marker[16] = {0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44,
                                       0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC};
    std::memcpy(img.data() + 64, marker, sizeof(marker));

    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        EXPECT_FALSE(r.md5Hex().empty());
        EXPECT_TRUE(r.verifyDigest());
    }

    // Flip one byte of the image data inside the container.
    {
        auto content = readFileBytes(path);
        ASSERT_FALSE(content.empty());
        const auto pos = std::search(content.begin(), content.end(),
                                     std::begin(marker), std::end(marker));
        ASSERT_NE(pos, content.end());
        *pos = static_cast<uint8_t>((*pos) ^ 0xFFu);
        ASSERT_TRUE(writeFileBytes(path, content));
    }

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        EXPECT_FALSE(r.verifyDigest());
    }

    ::remove(path.c_str());
}

TEST(EwfReader, VerifyDigestFalseWithoutDigestSection) {
    const std::string p1 = bytebackTestTemp("reader_verify_abort", ".E01").string();
    const std::string p2 = ewfSegmentPath(p1, 2);
    ::remove(p1.c_str());
    ::remove(p2.c_str());

    EwfOptions opts;
    opts.sectorsPerChunk = 1;
    EwfWriter w;
    w.setMaxSectorsSectionBytes(8 * (512 + 4));
    const uint64_t kSectors = 16;
    ASSERT_TRUE(w.open(p1, kSectors, 512, opts));
    std::vector<uint8_t> img(kSectors * 512, 0x5A);
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.abort());
    ASSERT_TRUE(w.md5Hex().empty());

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(p1, err)) << err;
        EXPECT_FALSE(r.verifyDigest());
    }

    ::remove(p1.c_str());
    ::remove(p2.c_str());
}

// ---------------------------------------------------------------------------
// Compressed-chunk EWF-E01 images.
// ---------------------------------------------------------------------------

TEST(EwfReaderCompressed, RoundTripsByteExactLevels1And6) {
    const uint64_t kSectors = 200; // 100 KiB; 128-sector chunks -> partial final chunk
    std::vector<uint8_t> img = pseudoRandomImage(static_cast<size_t>(kSectors) * 512, 0xC0FFEE);
    std::memset(img.data() + 4096, 0x11, 32 * 1024);

    for (uint32_t level : {1u, 6u, 9u}) {
        const std::string path =
            bytebackTestTemp("reader_comp_l" + std::to_string(level), ".E01").string();
        ::remove(path.c_str());
        EwfOptions opts;
        opts.compression = level;
        EwfWriter w;
        ASSERT_TRUE(w.open(path, kSectors, 512, opts)) << level;
        ASSERT_TRUE(w.write(img.data(), 33 * 512)) << level;
        ASSERT_TRUE(w.write(img.data() + 33 * 512, img.size() - 33 * 512)) << level;
        ASSERT_TRUE(w.finish()) << level;
        EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size())) << level;

        {
            EwfReader r;
            std::string err;
            ASSERT_TRUE(r.open(path, err)) << err;
            EXPECT_TRUE(r.verifyDigest()) << level;

            std::vector<uint8_t> out(img.size());
            ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
            EXPECT_EQ(out, img) << level;

            constexpr uint64_t kChunk = 128u * 512u;
            std::vector<uint8_t> slice(4096);
            ASSERT_TRUE(r.read(kChunk - 100, slice.data(), slice.size(), err)) << err;
            EXPECT_EQ(0, std::memcmp(slice.data(), img.data() + kChunk - 100, slice.size()))
                << level;

            EXPECT_FALSE(r.read(img.size() - 1, slice.data(), 2, err)) << level;
        }
        ::remove(path.c_str());
    }
}

TEST(EwfReaderCompressed, ReadsThroughDiskReader) {
    const std::string path = bytebackTestTemp("reader_comp_dr", ".E01").string();
    ::remove(path.c_str());
    const uint64_t kSectors = 64;
    std::vector<uint8_t> img = pseudoRandomImage(static_cast<size_t>(kSectors) * 512, 42);
    std::memset(img.data(), 0x22, 16 * 1024);

    EwfOptions opts;
    opts.compression = 1;
    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachEwfImage(path, &err)) << err;
        EXPECT_EQ(reader.getDiskSize(), img.size());
        std::vector<uint8_t> out(img.size());
        auto res = reader.readSectors(0, static_cast<uint32_t>(out.size()), out.data());
        ASSERT_TRUE(res.success) << res.error;
        EXPECT_EQ(out, img);
        reader.detachImageBackend();
    }
    ::remove(path.c_str());
}

TEST(EwfReaderCompressed, UncompressedFileRoundTripsCleanly) {
    const std::string path = bytebackTestTemp("reader_uncomp", ".E01").string();
    ::remove(path.c_str());
    const uint64_t kSectors = 32;
    std::vector<uint8_t> img(kSectors * 512);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);

    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        EXPECT_TRUE(r.verifyDigest());
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
        EXPECT_EQ(out, img);
    }
    ::remove(path.c_str());
}

TEST(EwfReaderCompressed, MultiSegmentCompressedRoundTrip) {
    const std::string p1 = bytebackTestTemp("reader_comp_seg", ".E01").string();
    for (int i = 1; i <= 9; ++i) ::remove(ewfSegmentPath(p1, i).c_str());

    EwfOptions opts;
    opts.compression = 6;
    opts.sectorsPerChunk = 8; // 4 KiB chunks
    EwfWriter w;
    w.setMaxSectorsSectionBytes(12 * 512);
    const uint64_t kSectors = 40;
    std::vector<uint8_t> img = pseudoRandomImage(static_cast<size_t>(kSectors) * 512, 7);
    // Make chunk 2 highly compressible so we exercise mixed compressed/raw across segments.
    std::memset(img.data() + 2 * 8 * 512, 0xAA, 8 * 512);

    ASSERT_TRUE(w.open(p1, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());
    EXPECT_GE(w.segmentCount(), 2);
    EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size()));

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(p1, err)) << err;
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
        EXPECT_EQ(out, img);
        EXPECT_TRUE(r.verifyDigest());
    }
    for (int i = 1; i <= w.segmentCount(); ++i) {
        ::remove(ewfSegmentPath(p1, i).c_str());
    }
}

TEST(EwfReaderCompressed, CloneReopensEwfImageIndependently) {
    const std::string path = bytebackTestTemp("reader_clone_ewf", ".E01").string();
    ::remove(path.c_str());
    const uint64_t kSectors = 64;
    std::vector<uint8_t> img = pseudoRandomImage(static_cast<size_t>(kSectors) * 512, 99);
    std::memset(img.data(), 0x77, 16 * 1024);

    EwfOptions opts;
    opts.compression = 1;
    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachEwfImage(path, &err)) << err;
        auto clone = reader.clone();
        ASSERT_NE(clone, nullptr);
        EXPECT_TRUE(reader.supportsParallelScan());

        std::vector<uint8_t> a(16 * 512), b(16 * 512);
        ASSERT_TRUE(reader.readSectors(0, 16 * 512, a.data()).success);
        ASSERT_TRUE(clone->readSectors(48 * 512, 16 * 512, b.data()).success);
        EXPECT_EQ(0, std::memcmp(a.data(), img.data(), a.size()));
        EXPECT_EQ(0, std::memcmp(b.data(), img.data() + 48 * 512, b.size()));
        clone.reset();
        reader.detachImageBackend();
    }
    ::remove(path.c_str());
}

// ---------------------------------------------------------------------------
// `error2` acquiry-error section round-trip.
// ---------------------------------------------------------------------------

TEST(EwfReaderAcquiryErrors, ParsesError2SectionEntries) {
    const std::string path = bytebackTestTemp("reader_err2", ".E01").string();
    ::remove(path.c_str());
    const uint64_t kSectors = 8;
    std::vector<uint8_t> img(kSectors * 512, 0x44);

    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    w.setAcquiryErrors({{1000, 4}, {2000, 1}});
    ASSERT_TRUE(w.finish());

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        const auto& errs = r.acquiryErrors();
        ASSERT_EQ(errs.size(), 2u);
        EXPECT_EQ(errs[0].first, 1000u);
        EXPECT_EQ(errs[0].second, 4u);
        EXPECT_EQ(errs[1].first, 2000u);
        EXPECT_EQ(errs[1].second, 1u);
    }
    ::remove(path.c_str());
}

TEST(EwfReaderAcquiryErrors, EmptyWhenNoErrorSection) {
    const std::string path = bytebackTestTemp("reader_noerr2", ".E01").string();
    ::remove(path.c_str());
    EwfWriter w;
    ASSERT_TRUE(w.open(path, 8, 512));
    std::vector<uint8_t> img(8 * 512, 0);
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        EXPECT_TRUE(r.acquiryErrors().empty());
    }
    ::remove(path.c_str());
}

// ---------------------------------------------------------------------------
// Hostile / corrupt Adler-32 & corrupt chunk tests.
// ---------------------------------------------------------------------------

TEST(EwfReaderHostile, CorruptZlibChunkFailsCleanly) {
    const std::string path = bytebackTestTemp("hostile_badzlib", ".E01").string();
    ::remove(path.c_str());
    const uint64_t kSectors = 64;
    // Compressible data so the writer stores a zlib stream (bit 31 set).
    std::vector<uint8_t> img(static_cast<size_t>(kSectors) * 512, 0x55);
    for (size_t i = 0; i < img.size(); i += 512) img[i] = static_cast<uint8_t>(i >> 9);

    EwfOptions opts;
    opts.compression = 6;
    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        auto f = readFileBytes(path);
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "sectors", descOff, dataOff, dataLen));
        ASSERT_LT(dataLen, img.size());
        EXPECT_EQ(f[dataOff], 0x78u);
        std::memset(f.data() + dataOff, 0xFF, std::min<size_t>(static_cast<size_t>(dataLen), 32));
        ASSERT_TRUE(writeFileBytes(path, f));
    }

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        std::vector<uint8_t> out(img.size());
        EXPECT_FALSE(r.read(0, out.data(), out.size(), err));
        EXPECT_FALSE(err.empty());
        EXPECT_FALSE(r.md5Hex().empty());
        EXPECT_FALSE(r.verifyDigest());
    }
    ::remove(path.c_str());
}

TEST(EwfReaderHostile, CorruptUncompressedChunkAdler32FailsCleanly) {
    const std::string path = bytebackTestTemp("hostile_badchunk_adler", ".E01").string();
    ::remove(path.c_str());
    const uint64_t kSectors = 16;
    std::vector<uint8_t> img(static_cast<size_t>(kSectors) * 512, 0x7E);

    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        auto f = readFileBytes(path);
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "sectors", descOff, dataOff, dataLen));
        ASSERT_EQ(dataLen, img.size() + 4u);
        // Flip the trailing Adler-32 checksum byte of the uncompressed chunk.
        f[dataOff + dataLen - 1] ^= 0x01u;
        ASSERT_TRUE(writeFileBytes(path, f));
    }

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        std::vector<uint8_t> out(img.size());
        EXPECT_FALSE(r.read(0, out.data(), out.size(), err));
        EXPECT_NE(err.find("Adler-32"), std::string::npos);
        EXPECT_FALSE(r.verifyDigest());
    }
    ::remove(path.c_str());
}

TEST(EwfReaderHostile, CorruptSectionVolumeTableHashAdler32Rejected) {
    const std::string basePath = bytebackTestTemp("hostile_adler_base", ".E01").string();
    ::remove(basePath.c_str());
    const uint64_t kSectors = 16;
    std::vector<uint8_t> img(static_cast<size_t>(kSectors) * 512, 0x42);

    EwfWriter w;
    ASSERT_TRUE(w.open(basePath, kSectors, 512));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());
    const auto goodBytes = readFileBytes(basePath);
    ::remove(basePath.c_str());

    auto expectOpenFails = [&](const std::string& tag, const std::vector<uint8_t>& mutated) {
        const std::string p = bytebackTestTemp("hostile_adler_" + tag, ".E01").string();
        ASSERT_TRUE(writeFileBytes(p, mutated)) << tag;
        EwfReader r;
        std::string err;
        EXPECT_FALSE(r.open(p, err)) << tag;
        EXPECT_FALSE(err.empty()) << tag;
        EXPECT_FALSE(r.isOpen()) << tag;
        r.close();
        ::remove(p.c_str());
    };

    // 1. Corrupt 76B section descriptor Adler-32 (volume descriptor byte 72).
    {
        auto f = goodBytes;
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "volume", descOff, dataOff, dataLen));
        f[descOff + 72] ^= 0xFFu;
        expectOpenFails("desc", f);
    }

    // 2. Corrupt 1052B volume payload Adler-32.
    {
        auto f = goodBytes;
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "volume", descOff, dataOff, dataLen));
        f[dataOff + 1048] ^= 0xFFu;
        expectOpenFails("vol", f);
    }

    // 3. Corrupt 24B table header Adler-32.
    {
        auto f = goodBytes;
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "table", descOff, dataOff, dataLen));
        f[dataOff + 20] ^= 0xFFu;
        expectOpenFails("tblhdr", f);
    }

    // 4. Corrupt table entries Adler-32.
    {
        auto f = goodBytes;
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "table", descOff, dataOff, dataLen));
        f[dataOff + dataLen - 1] ^= 0xFFu;
        expectOpenFails("tblent", f);
    }

    // 5. Corrupt 36B hash section Adler-32.
    {
        auto f = goodBytes;
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "hash", descOff, dataOff, dataLen));
        f[dataOff + 32] ^= 0xFFu;
        expectOpenFails("hash", f);
    }
}

TEST(EwfReaderHostile, HugeErrorCountIsBoundedByPayload) {
    const std::string path = bytebackTestTemp("hostile_errcount", ".E01").string();
    ::remove(path.c_str());
    EwfWriter w;
    ASSERT_TRUE(w.open(path, 8, 512));
    std::vector<uint8_t> img(8 * 512, 0x11);
    ASSERT_TRUE(w.write(img.data(), img.size()));
    w.setAcquiryErrors({{5, 1}});
    ASSERT_TRUE(w.finish());

    {
        auto f = readFileBytes(path);
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "error2", descOff, dataOff, dataLen));
        ASSERT_EQ(dataLen, 520u + 8u + 4u);
        // Forge count = 0xFFFFFFFF with a valid header Adler-32 to exercise payload bounding.
        wrLe32(f.data() + dataOff, 0xFFFFFFFFu);
        wrLe32(f.data() + dataOff + 516, adlerOf(f.data() + dataOff, 516));
        ASSERT_TRUE(writeFileBytes(path, f));
    }

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        EXPECT_TRUE(r.acquiryErrors().empty());
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
        EXPECT_EQ(out, img);
        EXPECT_TRUE(r.verifyDigest());
    }
    ::remove(path.c_str());
}

TEST(EwfReaderHostile, ZeroCountErrorSectionParsesEmpty) {
    const std::string path = bytebackTestTemp("hostile_errzero", ".E01").string();
    ::remove(path.c_str());
    EwfWriter w;
    ASSERT_TRUE(w.open(path, 8, 512));
    std::vector<uint8_t> img(8 * 512, 0x22);
    ASSERT_TRUE(w.write(img.data(), img.size()));
    w.setAcquiryErrors({{1, 1}});
    ASSERT_TRUE(w.finish());

    {
        auto f = readFileBytes(path);
        uint64_t descOff = 0, dataOff = 0, dataLen = 0;
        ASSERT_TRUE(findEwf1Section(f, "error2", descOff, dataOff, dataLen));
        wrLe32(f.data() + dataOff, 0u);
        wrLe32(f.data() + dataOff + 516, adlerOf(f.data() + dataOff, 516));
        ASSERT_TRUE(writeFileBytes(path, f));
    }

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        EXPECT_TRUE(r.acquiryErrors().empty());
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
        EXPECT_TRUE(r.verifyDigest());
    }
    ::remove(path.c_str());
}

TEST(EwfReaderHostile, ErrorSectionAndCompressionTogether) {
    const std::string path = bytebackTestTemp("hostile_err_comp", ".E01").string();
    ::remove(path.c_str());
    const uint64_t kSectors = 64;
    std::vector<uint8_t> img = pseudoRandomImage(static_cast<size_t>(kSectors) * 512, 2024);
    std::memset(img.data() + 8192, 0x00, 16384);

    EwfOptions opts;
    opts.compression = 6;
    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    w.setAcquiryErrors({{3, 2}, {10, 1}});
    ASSERT_TRUE(w.finish());
    EXPECT_EQ(w.md5Hex(), md5Hex(img.data(), img.size()));

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        const auto& errs = r.acquiryErrors();
        ASSERT_EQ(errs.size(), 2u);
        EXPECT_EQ(errs[0].first, 3u);
        EXPECT_EQ(errs[0].second, 2u);
        EXPECT_EQ(errs[1].first, 10u);
        EXPECT_EQ(errs[1].second, 1u);
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
        EXPECT_EQ(out, img);
        EXPECT_TRUE(r.verifyDigest());
    }
    ::remove(path.c_str());
}

TEST(EwfReaderCompressed, BackwardSeekDoesNotServeStaleChunk) {
    const std::string path = bytebackTestTemp("reader_comp_seek", ".E01").string();
    ::remove(path.c_str());
    const uint64_t kSectors = 512; // 4 full 64 KiB chunks
    std::vector<uint8_t> img = pseudoRandomImage(static_cast<size_t>(kSectors) * 512, 777);
    // Make chunks 0 and 2 compressible, chunks 1 and 3 random.
    std::memset(img.data(), 0x1A, 65536);
    std::memset(img.data() + 2 * 65536, 0x2B, 65536);

    EwfOptions opts;
    opts.compression = 9;
    EwfWriter w;
    ASSERT_TRUE(w.open(path, kSectors, 512, opts));
    ASSERT_TRUE(w.write(img.data(), img.size()));
    ASSERT_TRUE(w.finish());

    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        constexpr uint64_t kChunk = 128u * 512u;
        std::vector<uint8_t> a(kChunk), b(kChunk), c(kChunk - 123);
        ASSERT_TRUE(r.read(2 * kChunk, a.data(), a.size(), err)) << err;
        ASSERT_TRUE(r.read(0, b.data(), b.size(), err)) << err;
        ASSERT_TRUE(r.read(3 * kChunk + 123, c.data(), c.size(), err)) << err;
        EXPECT_EQ(0, std::memcmp(a.data(), img.data() + 2 * kChunk, a.size()));
        EXPECT_EQ(0, std::memcmp(b.data(), img.data(), b.size()));
        EXPECT_EQ(0, std::memcmp(c.data(), img.data() + 3 * kChunk + 123, c.size()));
        EXPECT_TRUE(r.verifyDigest());
    }
    ::remove(path.c_str());
}

TEST(EwfReader, HttpSiblingSegmentPathIsE02) {
    EXPECT_EQ(ewfSegmentPath("https://evidence.example/case.E01", 2),
              "https://evidence.example/case.E02");
    EXPECT_EQ(ewfSegmentPath("https://evidence.example/case.E01", 1),
              "https://evidence.example/case.E01");
    EXPECT_EQ(ewfSegmentPath("C:\\ev\\disk.E01", 2), "C:\\ev\\disk.E02");
}

// ---------------------------------------------------------------------------
// External EnCase compatibility (base_offset == 0, multiple sectors/table
// groups inside one segment, `disk` volume type, 80-byte `digest` section).
// ---------------------------------------------------------------------------

TEST(EwfReaderCompat, ExternalEnCaseBaseOffsetZeroMultiTableAndDigest) {
    const std::string path = bytebackTestTemp("compat_encase_v5", ".E01").string();
    ::remove(path.c_str());

    constexpr uint32_t kChunk = 4096;
    std::vector<uint8_t> chunk0(kChunk, 0xCC);
    chunk0[0] = 0x11;
    std::vector<uint8_t> chunk1 = pseudoRandomImage(kChunk, 0xFACE);
    std::vector<uint8_t> fullImg;
    fullImg.insert(fullImg.end(), chunk0.begin(), chunk0.end());
    fullImg.insert(fullImg.end(), chunk1.begin(), chunk1.end());

    std::vector<uint8_t> file;
    auto appendDesc = [&](const char* type, uint64_t nextOff, uint64_t secSize) {
        uint8_t d[76]{};
        std::memcpy(d, type, std::min<size_t>(15, std::strlen(type)));
        wrLe64(d + 16, nextOff);
        wrLe64(d + 24, secSize);
        wrLe32(d + 72, adlerOf(d, 72));
        file.insert(file.end(), d, d + 76);
    };

    // 13B file header
    static const uint8_t kSig[8] = {'E', 'V', 'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00};
    file.insert(file.end(), kSig, kSig + 8);
    file.push_back(0x01u);
    pushLe16(file, 1u);
    pushLe16(file, 0u);

    // `disk` section (1052B EnCase volume layout)
    {
        uint8_t vol[1052]{};
        vol[0] = 0x01u;
        wrLe32(vol + 4, 2u);    // 2 chunks
        wrLe32(vol + 8, 8u);    // 8 sectors/chunk
        wrLe32(vol + 12, 512u); // 512 bytes/sector
        wrLe64(vol + 16, 16u);  // 16 sectors total
        vol[36] = 0x01u;
        wrLe32(vol + 1048, adlerOf(vol, 1048));
        const uint64_t off = file.size();
        appendDesc("disk", off + 76 + 1052, 76 + 1052);
        file.insert(file.end(), vol, vol + 1052);
    }

    // Group 0: `sectors` + `table` (base_offset == 0, chunk0 zlib-compressed)
    {
        uLongf cLen = ::compressBound(kChunk);
        std::vector<uint8_t> comp(static_cast<size_t>(cLen));
        ASSERT_EQ(::compress2(comp.data(), &cLen, chunk0.data(), kChunk, 6), Z_OK);
        comp.resize(static_cast<size_t>(cLen));

        const uint64_t secOff = file.size();
        const uint64_t chunk0FileOff = secOff + 76;
        appendDesc("sectors", secOff + 76 + comp.size(), 76 + comp.size());
        file.insert(file.end(), comp.begin(), comp.end());

        std::vector<uint8_t> tbl;
        uint8_t th[24]{};
        wrLe32(th + 0, 1u);   // 1 entry
        wrLe64(th + 8, 0ull); // base_offset == 0 (EnCase v1-v5 absolute file offset!)
        wrLe32(th + 20, adlerOf(th, 20));
        tbl.insert(tbl.end(), th, th + 24);
        pushLe32(tbl, static_cast<uint32_t>(chunk0FileOff) | 0x80000000u);
        pushLe32(tbl, adlerOf(tbl.data() + 24, 4));
        const uint64_t tOff = file.size();
        appendDesc("table", tOff + 76 + tbl.size(), 76 + tbl.size());
        file.insert(file.end(), tbl.begin(), tbl.end());
    }

    // Group 1 (second sectors+table in the SAME segment): chunk1 raw + Adler-32
    {
        std::vector<uint8_t> raw = chunk1;
        pushLe32(raw, adlerOf(chunk1.data(), chunk1.size()));

        const uint64_t secOff = file.size();
        const uint64_t chunk1FileOff = secOff + 76;
        appendDesc("sectors", secOff + 76 + raw.size(), 76 + raw.size());
        file.insert(file.end(), raw.begin(), raw.end());

        std::vector<uint8_t> tbl;
        uint8_t th[24]{};
        wrLe32(th + 0, 1u);
        wrLe64(th + 8, 0ull);
        wrLe32(th + 20, adlerOf(th, 20));
        tbl.insert(tbl.end(), th, th + 24);
        pushLe32(tbl, static_cast<uint32_t>(chunk1FileOff)); // bit 31 clear
        pushLe32(tbl, adlerOf(tbl.data() + 24, 4));
        const uint64_t tOff = file.size();
        appendDesc("table", tOff + 76 + tbl.size(), 76 + tbl.size());
        file.insert(file.end(), tbl.begin(), tbl.end());
    }

    // EnCase v6 80-byte `digest` section (16B MD5 + 20B SHA1 + 40B zeros + 4B Adler-32)
    {
        uint8_t dig[80]{};
        crypto::Md5 m;
        m.update(fullImg.data(), fullImg.size());
        m.finalRaw(dig);
        wrLe32(dig + 76, adlerOf(dig, 76));
        const uint64_t off = file.size();
        appendDesc("digest", off + 76 + 80, 76 + 80);
        file.insert(file.end(), dig, dig + 80);
    }

    // `done` section
    appendDesc("done", file.size(), 76);

    ASSERT_TRUE(writeFileBytes(path, file));
    {
        EwfReader r;
        std::string err;
        ASSERT_TRUE(r.open(path, err)) << err;
        EXPECT_EQ(r.imageBytes(), fullImg.size());
        std::vector<uint8_t> out(fullImg.size());
        ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
        EXPECT_EQ(out, fullImg);
        EXPECT_TRUE(r.verifyDigest());
    }
    ::remove(path.c_str());
}

// ---------------------------------------------------------------------------
// Read-only backward compatibility for legacy pre-v2.1 Byteback 76B+40B EWF.
// ---------------------------------------------------------------------------

namespace {
std::vector<uint8_t> buildLegacyBytebackEwf(const std::vector<uint8_t>& img,
                                            uint32_t sectorsPerChunk,
                                            bool rawDeflate,
                                            const std::vector<std::pair<uint64_t, uint64_t>>& errs) {
    std::vector<uint8_t> f;
    // 76-byte legacy file header (u32(76) at byte 8).
    static const uint8_t kSig[8] = {'E', 'V', 'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00};
    f.insert(f.end(), kSig, kSig + 8);
    pushLe32(f, 76u); // fields start == 76 (legacy marker!)
    pushLe16(f, 1u);
    pushLe16(f, 1u);
    pushLe16(f, 1u); // segment 1
    pushLe16(f, 1u); // total segments 1
    while (f.size() < 76u) f.push_back(0);

    auto appendLegacySec = [&](const char* type, const std::vector<uint8_t>& data, uint8_t flag) {
        uint8_t sh[40]{};
        std::memcpy(sh, type, std::min<size_t>(15, std::strlen(type)));
        const uint64_t total = 40ull + data.size();
        wrLe64(sh + 16, total);
        wrLe64(sh + 24, total);
        sh[32] = flag;
        f.insert(f.end(), sh, sh + 40);
        f.insert(f.end(), data.begin(), data.end());
    };

    // Legacy 104B `disk` section
    {
        std::vector<uint8_t> vol(104, 0);
        wrLe32(vol.data() + 4, sectorsPerChunk);
        wrLe32(vol.data() + 8, 512u);
        wrLe64(vol.data() + 12, img.size() / 512u);
        appendLegacySec("disk", vol, 0);
    }

    // Legacy `sectors` + `table`
    std::vector<uint8_t> secPayload;
    std::vector<uint32_t> offsets;
    const size_t chunkBytes = static_cast<size_t>(sectorsPerChunk) * 512u;
    for (size_t off = 0; off < img.size(); off += chunkBytes) {
        const size_t clen = std::min<size_t>(chunkBytes, img.size() - off);
        offsets.push_back(static_cast<uint32_t>(secPayload.size()));
        if (rawDeflate) {
            z_stream zs{};
            deflateInit2_(&zs, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY,
                          ZLIB_VERSION, static_cast<int>(sizeof(zs)));
            std::vector<uint8_t> comp(static_cast<size_t>(::compressBound(static_cast<uLong>(clen))));
            zs.next_in = const_cast<Bytef*>(img.data() + off);
            zs.avail_in = static_cast<uInt>(clen);
            zs.next_out = comp.data();
            zs.avail_out = static_cast<uInt>(comp.size());
            deflate(&zs, Z_FINISH);
            const size_t produced = comp.size() - zs.avail_out;
            deflateEnd(&zs);
            secPayload.insert(secPayload.end(), comp.begin(),
                              comp.begin() + static_cast<std::ptrdiff_t>(produced));
        } else {
            secPayload.insert(secPayload.end(), img.begin() + static_cast<std::ptrdiff_t>(off),
                              img.begin() + static_cast<std::ptrdiff_t>(off + clen));
        }
    }
    const uint8_t flag = rawDeflate ? 1u : 0u;
    appendLegacySec("sectors", secPayload, flag);

    std::vector<uint8_t> tbl;
    for (uint32_t o : offsets) pushLe32(tbl, o);
    pushLe32(tbl, static_cast<uint32_t>(secPayload.size()));
    while (tbl.size() % 16 != 0) tbl.push_back(0);
    appendLegacySec("table", tbl, flag);

    if (!errs.empty()) {
        std::vector<uint8_t> ed;
        pushLe32(ed, static_cast<uint32_t>(errs.size()));
        for (const auto& [s, c] : errs) {
            pushLe64(ed, s);
            pushLe64(ed, c);
        }
        appendLegacySec("error", ed, 0);
    }

    uint8_t md5raw[16]{};
    crypto::Md5 m;
    m.update(img.data(), img.size());
    m.finalRaw(md5raw);
    appendLegacySec("digest", std::vector<uint8_t>(md5raw, md5raw + 16), 0);
    appendLegacySec("done", {}, 0);
    return f;
}
} // namespace

TEST(EwfReaderCompat, LegacyPreV21UncompressedAndRawDeflateFallback) {
    const std::vector<uint8_t> img = pseudoRandomImage(12 * 512, 0x9988);
    for (bool compressed : {false, true}) {
        const std::string path =
            bytebackTestTemp(compressed ? "legacy_comp" : "legacy_raw", ".E01").string();
        ::remove(path.c_str());
        const auto bytes = buildLegacyBytebackEwf(img, 4, compressed, {{7, 2}});
        ASSERT_TRUE(writeFileBytes(path, bytes));

        {
            EwfReader r;
            std::string err;
            ASSERT_TRUE(r.open(path, err)) << err;
            EXPECT_EQ(r.imageBytes(), img.size());
            EXPECT_EQ(r.md5Hex(), md5Hex(img.data(), img.size()));
            ASSERT_EQ(r.acquiryErrors().size(), 1u);
            EXPECT_EQ(r.acquiryErrors()[0].first, 7u);
            EXPECT_EQ(r.acquiryErrors()[0].second, 2u);
            std::vector<uint8_t> out(img.size());
            ASSERT_TRUE(r.read(0, out.data(), out.size(), err)) << err;
            EXPECT_EQ(out, img);
            EXPECT_TRUE(r.verifyDigest());
        }
        ::remove(path.c_str());
    }
}

// ===========================================================================
// AFF4 v1.0 Forensic Container Tests (Zip64, Multi-Bevy, aff4:Map, Snappy)
// ===========================================================================

namespace {

struct SynthZipItem {
    std::string name;
    std::vector<uint8_t> data;
    // Test flags to force Zip64 extra field 0x0001 sentinels in Central Directory.
    bool forceZ64Uncomp = false;
    bool forceZ64Comp = false;
    bool forceZ64Offset = false;
};

bool writeSynthZip(const std::string& path,
                   const std::vector<SynthZipItem>& items,
                   bool forceZip64Eocd,
                   bool corruptZip64EocdSig = false) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f.is_open()) return false;

    std::vector<uint64_t> localOffs;
    std::vector<uint32_t> crcs;
    localOffs.reserve(items.size());
    crcs.reserve(items.size());
    uint64_t cursor = 0;

    for (const auto& it : items) {
        localOffs.push_back(cursor);
        const uint32_t crc = it.data.empty()
                                 ? 0u
                                 : static_cast<uint32_t>(
                                       ::crc32(0L, it.data.data(), static_cast<uInt>(it.data.size())));
        crcs.push_back(crc);
        uint8_t lh[30]{};
        wrLe32(lh + 0, 0x04034B50u);
        wrLe16(lh + 4, 20u);
        wrLe16(lh + 8, 0u);
        wrLe32(lh + 14, crc);
        wrLe32(lh + 18, static_cast<uint32_t>(it.data.size()));
        wrLe32(lh + 22, static_cast<uint32_t>(it.data.size()));
        wrLe16(lh + 26, static_cast<uint16_t>(it.name.size()));
        f.write(reinterpret_cast<const char*>(lh), 30);
        f.write(it.name.data(), static_cast<std::streamsize>(it.name.size()));
        if (!it.data.empty()) {
            f.write(reinterpret_cast<const char*>(it.data.data()),
                    static_cast<std::streamsize>(it.data.size()));
        }
        cursor += 30ull + it.name.size() + it.data.size();
    }

    const uint64_t cdStart = cursor;
    for (size_t i = 0; i < items.size(); ++i) {
        const auto& it = items[i];
        const bool zU = it.forceZ64Uncomp || it.data.size() >= 0xFFFFFFFFull;
        const bool zC = it.forceZ64Comp || it.data.size() >= 0xFFFFFFFFull;
        const bool zO = it.forceZ64Offset || localOffs[i] >= 0xFFFFFFFFull;
        std::vector<uint8_t> extra;
        if (zU || zC || zO) {
            const uint16_t plen = static_cast<uint16_t>((zU ? 8 : 0) + (zC ? 8 : 0) + (zO ? 8 : 0));
            pushLe16(extra, 0x0001u);
            pushLe16(extra, plen);
            if (zU) pushLe64(extra, it.data.size());
            if (zC) pushLe64(extra, it.data.size());
            if (zO) pushLe64(extra, localOffs[i]);
        }

        uint8_t ch[46]{};
        wrLe32(ch + 0, 0x02014B50u);
        wrLe16(ch + 4, (zU || zC || zO) ? 45u : 20u);
        wrLe16(ch + 6, (zU || zC || zO) ? 45u : 20u);
        wrLe16(ch + 10, 0u);
        wrLe32(ch + 16, crcs[i]);
        wrLe32(ch + 20, zC ? 0xFFFFFFFFu : static_cast<uint32_t>(it.data.size()));
        wrLe32(ch + 24, zU ? 0xFFFFFFFFu : static_cast<uint32_t>(it.data.size()));
        wrLe16(ch + 28, static_cast<uint16_t>(it.name.size()));
        wrLe16(ch + 30, static_cast<uint16_t>(extra.size()));
        wrLe32(ch + 42, zO ? 0xFFFFFFFFu : static_cast<uint32_t>(localOffs[i]));
        f.write(reinterpret_cast<const char*>(ch), 46);
        f.write(it.name.data(), static_cast<std::streamsize>(it.name.size()));
        if (!extra.empty()) {
            f.write(reinterpret_cast<const char*>(extra.data()),
                    static_cast<std::streamsize>(extra.size()));
        }
        cursor += 46ull + it.name.size() + extra.size();
    }

    const uint64_t cdSize = cursor - cdStart;
    const uint64_t n = items.size();
    const bool emitZ64 = forceZip64Eocd || n >= 0xFFFFull || cdSize >= 0xFFFFFFFFull ||
                         cdStart >= 0xFFFFFFFFull;
    if (emitZ64) {
        const uint64_t z64Off = cursor;
        uint8_t z64[56]{};
        wrLe32(z64 + 0, corruptZip64EocdSig ? 0xDEADBEEFu : 0x06064B50u);
        wrLe64(z64 + 4, 44ull);
        wrLe16(z64 + 12, 45u);
        wrLe16(z64 + 14, 45u);
        wrLe64(z64 + 24, n);
        wrLe64(z64 + 32, n);
        wrLe64(z64 + 40, cdSize);
        wrLe64(z64 + 48, cdStart);
        f.write(reinterpret_cast<const char*>(z64), 56);
        cursor += 56ull;

        uint8_t loc[20]{};
        wrLe32(loc + 0, 0x07064B50u);
        wrLe32(loc + 4, 0u);
        wrLe64(loc + 8, z64Off);
        wrLe32(loc + 16, 1u);
        f.write(reinterpret_cast<const char*>(loc), 20);
        cursor += 20ull;
    }

    uint8_t eocd[22]{};
    wrLe32(eocd + 0, 0x06054B50u);
    wrLe16(eocd + 8, emitZ64 ? 0xFFFFu : static_cast<uint16_t>(n));
    wrLe16(eocd + 10, emitZ64 ? 0xFFFFu : static_cast<uint16_t>(n));
    wrLe32(eocd + 12, emitZ64 ? 0xFFFFFFFFu : static_cast<uint32_t>(cdSize));
    wrLe32(eocd + 16, emitZ64 ? 0xFFFFFFFFu : static_cast<uint32_t>(cdStart));
    f.write(reinterpret_cast<const char*>(eocd), 22);
    f.flush();
    return f.good();
}

void buildStoredBevy(const uint8_t* data, size_t totalBytes, uint32_t chunkSize,
                     std::vector<uint8_t>& bevyOut, std::vector<uint8_t>& indexOut) {
    bevyOut.clear();
    indexOut.clear();
    for (size_t off = 0; off < totalBytes; off += chunkSize) {
        const size_t clen = std::min<size_t>(chunkSize, totalBytes - off);
        pushLe64(indexOut, bevyOut.size());
        pushLe32(indexOut, static_cast<uint32_t>(clen));
        bevyOut.insert(bevyOut.end(), data + off, data + off + clen);
    }
}

void appendVarint(std::vector<uint8_t>& out, uint32_t v) {
    while (v >= 0x80u) {
        out.push_back(static_cast<uint8_t>((v & 0x7Fu) | 0x80u));
        v >>= 7;
    }
    out.push_back(static_cast<uint8_t>(v));
}

} // namespace

TEST(Aff4V1, StreamingMultiBevyFromBufferAndReader) {
    const std::string pathBuf = bytebackTestTemp("aff4_mb_buf", ".aff4").string();
    const std::string pathRdr = bytebackTestTemp("aff4_mb_rdr", ".aff4").string();
    ::remove(pathBuf.c_str());
    ::remove(pathRdr.c_str());

    // 9 chunks of 4096 bytes with 2 chunks/bevy -> 5 bevies (00000000..00000004).
    constexpr uint32_t kChunk = 4096u;
    constexpr uint32_t kCps = 2u;
    std::vector<uint8_t> payload(9u * kChunk);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>(((i / 32u) * 13u + (i & 15u)) & 0xFFu);
    }
    // Make chunk 5 incompressible random to exercise per-chunk stored fallback.
    auto rnd = pseudoRandomImage(kChunk, 0xABCD);
    std::memcpy(payload.data() + 5u * kChunk, rnd.data(), kChunk);

    std::string err;
    ASSERT_TRUE(aff4::writeAff4ImageFromBuffer(
        payload.data(), payload.size(), pathBuf, "MultiBevy \"Case\"", err, kChunk, kCps))
        << err;
    EXPECT_TRUE(aff4::isAff4File(pathBuf));

    // Also stream via DiskReader::attachMemoryVolume -> writeAff4ImageFromReader.
    {
        DiskReader memReader;
        memReader.attachMemoryVolume(payload, 512);
        ASSERT_TRUE(aff4::writeAff4ImageFromReader(
            memReader, pathRdr, "ReaderStreamCase", err, kChunk, kCps))
            << err;
        EXPECT_TRUE(aff4::isAff4File(pathRdr));
    }

    for (const std::string& p : {pathBuf, pathRdr}) {
        auto src = aff4::openAff4ByteSource(p, err);
        ASSERT_NE(src, nullptr) << err;
        EXPECT_EQ(src->size(), payload.size());

        // Single read spanning all 5 bevies.
        std::vector<uint8_t> full(payload.size());
        ASSERT_TRUE(src->read(0, full.data(), full.size()));
        EXPECT_EQ(full, payload);

        // Unaligned cross-bevy reads (bevy 3 -> bevy 4, then backward to bevy 0 -> bevy 1).
        std::vector<uint8_t> tailSlice(6000);
        ASSERT_TRUE(src->read(7u * kChunk + 1000, tailSlice.data(), tailSlice.size()));
        EXPECT_EQ(std::memcmp(tailSlice.data(), payload.data() + 7u * kChunk + 1000,
                              tailSlice.size()),
                  0);
        std::vector<uint8_t> earlySlice(5000);
        ASSERT_TRUE(src->read(kChunk + 123, earlySlice.data(), earlySlice.size()));
        EXPECT_EQ(std::memcmp(earlySlice.data(), payload.data() + kChunk + 123,
                              earlySlice.size()),
                  0);
    }

    ::remove(pathBuf.c_str());
    ::remove(pathRdr.c_str());
}

TEST(Aff4V1, SparseMultiBevyMissingSegmentReadsAsZeros) {
    const std::string path = bytebackTestTemp("aff4_sparse_bevy", ".aff4").string();
    ::remove(path.c_str());

    constexpr uint32_t kChunk = 4096u;
    std::vector<uint8_t> b0Data(2 * kChunk, 0xA1);
    std::vector<uint8_t> b2Data(2 * kChunk, 0xC3);
    std::vector<uint8_t> b0, i0, b2, i2;
    buildStoredBevy(b0Data.data(), b0Data.size(), kChunk, b0, i0);
    buildStoredBevy(b2Data.data(), b2Data.size(), kChunk, b2, i2);

    const std::string turtle =
        "@prefix aff4: <http://aff4.org/Schema#> .\n"
        "<aff4://sparse-stream>\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size 24576 ;\n"
        "  aff4:chunkSize 4096 ;\n"
        "  aff4:chunksPerSegment 2 ;\n"
        "  aff4:compressionMethod aff4:NullCompressor .\n";

    std::vector<SynthZipItem> items = {
        {"information.turtle", std::vector<uint8_t>(turtle.begin(), turtle.end())},
        {"aff4%3A%2F%2Fsparse-stream/00000000", b0},
        {"aff4%3A%2F%2Fsparse-stream/00000000.index", i0},
        // Bevy 00000001 intentionally omitted (sparse zero region).
        {"aff4%3A%2F%2Fsparse-stream/00000002", b2},
        {"aff4%3A%2F%2Fsparse-stream/00000002.index", i2},
    };
    ASSERT_TRUE(writeSynthZip(path, items, /*forceZip64Eocd=*/false));

    {
        std::string err;
        auto src = aff4::openAff4ByteSource(path, err);
        ASSERT_NE(src, nullptr) << err;
        EXPECT_EQ(src->size(), 24576u);
        std::vector<uint8_t> out(24576u, 0xEE);
        ASSERT_TRUE(src->read(0, out.data(), out.size()));
        for (size_t i = 0; i < 8192; ++i) EXPECT_EQ(out[i], 0xA1u);
        for (size_t i = 8192; i < 16384; ++i) EXPECT_EQ(out[i], 0x00u);
        for (size_t i = 16384; i < 24576; ++i) EXPECT_EQ(out[i], 0xC3u);
    }
    ::remove(path.c_str());
}

TEST(Aff4V1, Zip64EocdLocatorAndExtraField0x0001AndCorruptRejection) {
    const std::string path = bytebackTestTemp("aff4_zip64", ".aff4").string();
    const std::string badPath = bytebackTestTemp("aff4_zip64_bad", ".aff4").string();
    ::remove(path.c_str());
    ::remove(badPath.c_str());

    constexpr uint32_t kChunk = 4096u;
    std::vector<uint8_t> img = pseudoRandomImage(2 * kChunk, 0x6464);
    std::vector<uint8_t> bevy, idx;
    buildStoredBevy(img.data(), img.size(), kChunk, bevy, idx);

    const std::string turtle =
        "@prefix aff4: <http://aff4.org/Schema#> .\n"
        "<aff4://z64-stream>\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size 8192 ;\n"
        "  aff4:chunkSize 4096 ;\n"
        "  aff4:chunksPerSegment 4 ;\n"
        "  aff4:compressionMethod <http://aff4.org/Schema#NullCompressor> .\n";

    std::vector<SynthZipItem> items;
    // Test all three Zip64 extra-field sentinel combinations in Central Directory.
    items.push_back({"information.turtle",
                     std::vector<uint8_t>(turtle.begin(), turtle.end()),
                     /*forceZ64Uncomp=*/true, /*forceZ64Comp=*/true, /*forceZ64Offset=*/true});
    items.push_back({"aff4%3A%2F%2Fz64-stream/00000000", bevy,
                     /*forceZ64Uncomp=*/false, /*forceZ64Comp=*/false, /*forceZ64Offset=*/true});
    items.push_back({"aff4%3A%2F%2Fz64-stream/00000000.index", idx,
                     /*forceZ64Uncomp=*/true, /*forceZ64Comp=*/true, /*forceZ64Offset=*/false});

    ASSERT_TRUE(writeSynthZip(path, items, /*forceZip64Eocd=*/true));
    EXPECT_TRUE(aff4::isAff4File(path));

    {
        std::string err;
        auto src = aff4::openAff4ByteSource(path, err);
        ASSERT_NE(src, nullptr) << err;
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(src->read(0, out.data(), out.size()));
        EXPECT_EQ(out, img);
    }

    // Corrupt Zip64 EOCD signature when standard EOCD has 0xFFFF/0xFFFFFFFF sentinels must fail.
    ASSERT_TRUE(writeSynthZip(badPath, items, /*forceZip64Eocd=*/true,
                              /*corruptZip64EocdSig=*/true));
    EXPECT_FALSE(aff4::isAff4File(badPath));
    {
        std::string err;
        EXPECT_EQ(aff4::openAff4ByteSource(badPath, err), nullptr);
        EXPECT_FALSE(err.empty());
    }

    ::remove(path.c_str());
    ::remove(badPath.c_str());
}

TEST(Aff4V1, Zip64Over65535EntriesOpensCleanly) {
    const std::string path = bytebackTestTemp("aff4_zip64_many", ".aff4").string();
    ::remove(path.c_str());

    constexpr uint32_t kChunk = 4096u;
    std::vector<uint8_t> img(kChunk, 0x5D);
    std::vector<uint8_t> bevy, idx;
    buildStoredBevy(img.data(), img.size(), kChunk, bevy, idx);

    const std::string turtle =
        "@prefix aff4: <http://aff4.org/Schema#> .\n"
        "<aff4://many-entries>\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size 4096 ;\n"
        "  aff4:chunkSize 4096 ;\n"
        "  aff4:chunksPerSegment 1 ;\n"
        "  aff4:compressionMethod aff4:NullCompressor .\n";

    std::vector<SynthZipItem> items;
    items.reserve(65540u);
    for (uint32_t i = 0; i < 65537u; ++i) {
        items.push_back({"d/" + std::to_string(i), {}});
    }
    items.push_back({"information.turtle", std::vector<uint8_t>(turtle.begin(), turtle.end())});
    items.push_back({"aff4%3A%2F%2Fmany-entries/00000000", bevy});
    items.push_back({"aff4%3A%2F%2Fmany-entries/00000000.index", idx});

    ASSERT_TRUE(writeSynthZip(path, items, /*forceZip64Eocd=*/true));
    EXPECT_TRUE(aff4::isAff4File(path));

    {
        std::string err;
        auto src = aff4::openAff4ByteSource(path, err);
        ASSERT_NE(src, nullptr) << err;
        EXPECT_EQ(src->size(), img.size());
        std::vector<uint8_t> out(img.size());
        ASSERT_TRUE(src->read(0, out.data(), out.size()));
        EXPECT_EQ(out, img);
    }
    ::remove(path.c_str());
}

TEST(Aff4V1, MapWithMultiSubjectTurtleAndSymbolicTargets) {
    const std::string path = bytebackTestTemp("aff4_map", ".aff4").string();
    const std::string badMapPath = bytebackTestTemp("aff4_map_bad", ".aff4").string();
    ::remove(path.c_str());
    ::remove(badMapPath.c_str());

    constexpr uint32_t kChunk = 4096u;
    // Stream A (Deflate, 8 KiB): page 0 = 0xAA, page 1 = 0xBB.
    std::vector<uint8_t> streamAData(2 * kChunk);
    std::memset(streamAData.data(), 0xAA, kChunk);
    std::memset(streamAData.data() + kChunk, 0xBB, kChunk);
    streamAData[0] = 0x12;
    streamAData[kChunk] = 0x34;

    std::vector<uint8_t> bevyA, idxA;
    for (size_t c = 0; c < 2; ++c) {
        uLongf cLen = ::compressBound(kChunk);
        std::vector<uint8_t> comp(static_cast<size_t>(cLen));
        ASSERT_EQ(::compress2(comp.data(), &cLen, streamAData.data() + c * kChunk, kChunk, 6), Z_OK);
        pushLe64(idxA, bevyA.size());
        pushLe32(idxA, static_cast<uint32_t>(cLen));
        bevyA.insert(bevyA.end(), comp.data(), comp.data() + cLen);
    }

    // Stream B (LZ4, 4 KiB): pattern 0xCC with distinct markers.
    std::vector<uint8_t> streamBData(kChunk, 0xCC);
    streamBData[0] = 0x56;
    streamBData[kChunk - 1] = 0x78;
    std::vector<uint8_t> lz4Comp(static_cast<size_t>(LZ4_compressBound(static_cast<int>(kChunk))));
    const int lz4Size = LZ4_compress_default(
        reinterpret_cast<const char*>(streamBData.data()),
        reinterpret_cast<char*>(lz4Comp.data()),
        static_cast<int>(kChunk), static_cast<int>(lz4Comp.size()));
    ASSERT_GT(lz4Size, 0);
    ASSERT_LT(static_cast<uint32_t>(lz4Size), kChunk);
    lz4Comp.resize(static_cast<size_t>(lz4Size));
    std::vector<uint8_t> idxB;
    pushLe64(idxB, 0ull);
    pushLe32(idxB, static_cast<uint32_t>(lz4Comp.size()));

    // Multi-subject information.turtle with distinct sizes, chunkSizes, and compressors!
    const std::string turtle =
        "@prefix aff4: <http://aff4.org/Schema#> .\n"
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"
        "# Comment line with aff4:size 999999 that must be ignored\n"
        "<aff4://vol-01>\n"
        "  a aff4:ZipVolume ;\n"
        "  aff4:creationTime \"2026-12-29T00:00:00Z\"^^xsd:dateTime .\n\n"
        "<aff4://vol-01/stream-a>\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size \"8192\"^^xsd:long ;\n"
        "  aff4:chunkSize 4096 ;\n"
        "  aff4:chunksPerSegment 2 ;\n"
        "  aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950.txt> .\n\n"
        "<aff4://vol-01/stream-b>\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size 4096 ;\n"
        "  aff4:chunkSize 4096 ;\n"
        "  aff4:chunksPerSegment 1 ;\n"
        "  aff4:compressionMethod <https://code.google.com/p/lz4/> .\n\n"
        "<aff4://vol-01/disk-map>\n"
        "  a aff4:Map ;\n"
        "  aff4:size \"24576\"^^xsd:long ;\n"
        "  aff4:dependentStream <aff4://vol-01/stream-a>, <aff4://vol-01/stream-b> .\n";

    // Target URN table (/idx): 0=stream-a, 1=Zero, 2=stream-b, 3=UnknownData.
    const std::string mapIdxStr =
        "aff4://vol-01/stream-a\n"
        "http://aff4.org/Schema#Zero\n"
        "aff4://vol-01/stream-b\n"
        "http://aff4.org/Schema#UnknownData\n";

    // 28-byte binary MapPoints:
    //   [0, 4096)     -> stream-a @ 4096 (0xBB page!)
    //   [4096, 8192)  -> Zero
    //   [8192, 12288) -> UNMAPPED GAP (reads as zero!)
    //   [12288, 16384)-> stream-b @ 0 (LZ4 0xCC page!)
    //   [16384, 20480)-> UnknownData (reads as zero!)
    //   [20480, 24576)-> stream-a @ 0 (0xAA page!)
    std::vector<uint8_t> mapBin;
    auto addPoint = [&](uint64_t mOff, uint64_t len, uint64_t tOff, uint32_t tid) {
        pushLe64(mapBin, mOff);
        pushLe64(mapBin, len);
        pushLe64(mapBin, tOff);
        pushLe32(mapBin, tid);
    };
    addPoint(0, 4096, 4096, 0);
    addPoint(4096, 4096, 0, 1);
    addPoint(12288, 4096, 0, 2);
    addPoint(16384, 4096, 0, 3);
    addPoint(20480, 4096, 0, 0);

    // Note: volume-relative ZIP member names (stream-a/00000000, disk-map/map) test URN matching!
    std::vector<SynthZipItem> items = {
        {"information.turtle", std::vector<uint8_t>(turtle.begin(), turtle.end())},
        {"stream-a/00000000", bevyA},
        {"stream-a/00000000.index", idxA},
        {"stream-b/00000000", lz4Comp},
        {"stream-b/00000000.index", idxB},
        {"disk-map/idx", std::vector<uint8_t>(mapIdxStr.begin(), mapIdxStr.end())},
        {"disk-map/map", mapBin},
    };
    ASSERT_TRUE(writeSynthZip(path, items, /*forceZip64Eocd=*/false));

    std::vector<uint8_t> expect(24576u, 0);
    std::memcpy(expect.data() + 0, streamAData.data() + 4096, 4096);
    std::memcpy(expect.data() + 12288, streamBData.data(), 4096);
    std::memcpy(expect.data() + 20480, streamAData.data(), 4096);

    {
        std::string err;
        auto src = aff4::openAff4ByteSource(path, err);
        ASSERT_NE(src, nullptr) << err;
        EXPECT_EQ(src->size(), expect.size());

        std::vector<uint8_t> out(expect.size(), 0xEE);
        ASSERT_TRUE(src->read(0, out.data(), out.size()));
        EXPECT_EQ(out, expect);

        // Unaligned read spanning gap -> LZ4 stream-b -> UnknownData.
        std::vector<uint8_t> mid(8000);
        ASSERT_TRUE(src->read(10000, mid.data(), mid.size()));
        EXPECT_EQ(std::memcmp(mid.data(), expect.data() + 10000, mid.size()), 0);
    }

    // Hostile map: out-of-range target_id must be rejected cleanly.
    {
        auto badItems = items;
        std::vector<uint8_t> badMap;
        pushLe64(badMap, 0);
        pushLe64(badMap, 4096);
        pushLe64(badMap, 0);
        pushLe32(badMap, 99u); // invalid target_id
        badItems.back().data = badMap;
        ASSERT_TRUE(writeSynthZip(badMapPath, badItems, false));
        std::string err;
        EXPECT_EQ(aff4::openAff4ByteSource(badMapPath, err), nullptr);
        EXPECT_FALSE(err.empty());
    }

    ::remove(path.c_str());
    ::remove(badMapPath.c_str());
}

TEST(Aff4V1, SnappyAllTagTypesOverlappingCopyAndHostileRejection) {
    const std::string path = bytebackTestTemp("aff4_snappy", ".aff4").string();
    const std::string hostilePath = bytebackTestTemp("aff4_snappy_bad", ".aff4").string();
    ::remove(path.c_str());
    ::remove(hostilePath.c_str());

    constexpr uint32_t kChunk = 4096u;

    // Chunk 0: exercises short literal, overlapping Copy Type 1 (offset < len),
    // extended 1-byte literal (tag=60), Copy Type 2, and Copy Type 3.
    std::vector<uint8_t> expected0;
    std::vector<uint8_t> snappy0;
    appendVarint(snappy0, kChunk);

    // 1. Short literal "ABCDEF" (len=6).
    snappy0.push_back(static_cast<uint8_t>((6 - 1) << 2));
    for (uint8_t ch : {'A', 'B', 'C', 'D', 'E', 'F'}) {
        snappy0.push_back(ch);
        expected0.push_back(ch);
    }
    // 2. Copy Type 1 with overlapping RLE: offset=3, length=10 ("DEFDEFDEFD").
    snappy0.push_back(static_cast<uint8_t>(((10 - 4) << 2) | 0x01u));
    snappy0.push_back(3u);
    for (int k = 0; k < 10; ++k) expected0.push_back(expected0[expected0.size() - 3]);

    // 3. Extended 1-byte literal (len=70 -> tag=60<<2, byte=69).
    snappy0.push_back(static_cast<uint8_t>(60u << 2));
    snappy0.push_back(static_cast<uint8_t>(70u - 1u));
    for (int i = 0; i < 70; ++i) {
        const uint8_t b = static_cast<uint8_t>((i * 5 + 11) & 0xFF);
        snappy0.push_back(b);
        expected0.push_back(b);
    }

    // 4. Copy Type 2 (2-byte offset): offset=80, length=64.
    snappy0.push_back(static_cast<uint8_t>(((64 - 1) << 2) | 0x02u));
    pushLe16(snappy0, 80u);
    for (int k = 0; k < 64; ++k) expected0.push_back(expected0[expected0.size() - 80]);

    // 5. Copy Type 3 (4-byte offset): offset=100, length=50.
    snappy0.push_back(static_cast<uint8_t>(((50 - 1) << 2) | 0x03u));
    pushLe32(snappy0, 100u);
    for (int k = 0; k < 50; ++k) expected0.push_back(expected0[expected0.size() - 100]);

    // 6. Fill remaining bytes to 4096 using Copy Type 2 (offset=128).
    while (expected0.size() < kChunk) {
        const size_t take = std::min<size_t>(64, kChunk - expected0.size());
        snappy0.push_back(static_cast<uint8_t>(((take - 1) << 2) | 0x02u));
        pushLe16(snappy0, 128u);
        for (size_t k = 0; k < take; ++k) expected0.push_back(expected0[expected0.size() - 128]);
    }
    ASSERT_EQ(expected0.size(), kChunk);
    ASSERT_LT(snappy0.size(), kChunk);

    // Chunk 1: exercises extended 2-byte literal (tag=61<<2, len=300) AND
    // Copy Type 1 with non-zero upper 3 offset bits (offset = 260 = 0x104).
    std::vector<uint8_t> expected1;
    std::vector<uint8_t> snappy1;
    appendVarint(snappy1, kChunk);
    snappy1.push_back(static_cast<uint8_t>(61u << 2));
    pushLe16(snappy1, 300u - 1u);
    for (int i = 0; i < 300; ++i) {
        const uint8_t b = static_cast<uint8_t>((i * 17 + 3) & 0xFF);
        snappy1.push_back(b);
        expected1.push_back(b);
    }
    while (expected1.size() + 11 <= kChunk) {
        // offset = 260 -> hi bits = 1 (0x20), lo byte = 4; length = 11 -> (11-4)<<2 = 0x1C.
        snappy1.push_back(static_cast<uint8_t>((1u << 5) | ((11u - 4u) << 2) | 0x01u));
        snappy1.push_back(4u);
        for (int k = 0; k < 11; ++k) expected1.push_back(expected1[expected1.size() - 260]);
    }
    if (expected1.size() < kChunk) {
        const size_t rem = kChunk - expected1.size();
        snappy1.push_back(static_cast<uint8_t>(((rem - 1) << 2) | 0x02u));
        pushLe16(snappy1, 260u);
        for (size_t k = 0; k < rem; ++k) expected1.push_back(expected1[expected1.size() - 260]);
    }
    ASSERT_EQ(expected1.size(), kChunk);
    ASSERT_LT(snappy1.size(), kChunk);

    // Chunk 2: incompressible chunk stored verbatim (len == kChunk).
    std::vector<uint8_t> expected2 = pseudoRandomImage(kChunk, 0x5A99);

    std::vector<uint8_t> bevy, idx;
    auto pushChunk = [&](const std::vector<uint8_t>& c) {
        pushLe64(idx, bevy.size());
        pushLe32(idx, static_cast<uint32_t>(c.size()));
        bevy.insert(bevy.end(), c.begin(), c.end());
    };
    pushChunk(snappy0);
    pushChunk(snappy1);
    pushChunk(expected2);

    const std::string turtle =
        "@prefix aff4: <http://aff4.org/Schema#> .\n"
        "<aff4://snappy-stream>\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size 12288 ;\n"
        "  aff4:chunkSize 4096 ;\n"
        "  aff4:chunksPerSegment 4 ;\n"
        "  aff4:compressionMethod <http://code.google.com/p/snappy/> .\n";

    std::vector<SynthZipItem> items = {
        {"information.turtle", std::vector<uint8_t>(turtle.begin(), turtle.end())},
        {"aff4%3A%2F%2Fsnappy-stream/00000000", bevy},
        {"aff4%3A%2F%2Fsnappy-stream/00000000.index", idx},
    };
    ASSERT_TRUE(writeSynthZip(path, items, false));

    std::vector<uint8_t> expectFull;
    expectFull.insert(expectFull.end(), expected0.begin(), expected0.end());
    expectFull.insert(expectFull.end(), expected1.begin(), expected1.end());
    expectFull.insert(expectFull.end(), expected2.begin(), expected2.end());

    {
        std::string err;
        auto src = aff4::openAff4ByteSource(path, err);
        ASSERT_NE(src, nullptr) << err;
        std::vector<uint8_t> out(expectFull.size());
        ASSERT_TRUE(src->read(0, out.data(), out.size()));
        EXPECT_EQ(out, expectFull);
    }

    // Hostile Snappy streams (offset == 0, offset > outPos, truncated varint) must fail read().
    const std::vector<std::vector<uint8_t>> badPayloads = {
        {0x80u, 0x20u, 0x00u, 'A', 0x01u, 0x00u},             // Copy Type 1 with offset == 0
        {0x80u, 0x20u, 0x00u, 'A', 0x01u, 0x10u},             // Copy Type 1 with offset > outPos
        {0x80u, 0x80u, 0x80u, 0x80u, 0x80u, 0x01u},           // Oversized 6-byte varint
        {0x80u, 0x20u, 0x04u, 'A'},                           // Truncated literal (claims 2 bytes)
    };
    for (const auto& bad : badPayloads) {
        std::vector<uint8_t> bIdx;
        pushLe64(bIdx, 0ull);
        pushLe32(bIdx, static_cast<uint32_t>(bad.size()));
        const std::string badTurtle =
            "@prefix aff4: <http://aff4.org/Schema#> .\n"
            "<aff4://snappy-bad>\n"
            "  a aff4:ImageStream ;\n"
            "  aff4:size 4096 ;\n"
            "  aff4:chunkSize 4096 ;\n"
            "  aff4:chunksPerSegment 1 ;\n"
            "  aff4:compressionMethod <http://code.google.com/p/snappy/> .\n";
        std::vector<SynthZipItem> bItems = {
            {"information.turtle", std::vector<uint8_t>(badTurtle.begin(), badTurtle.end())},
            {"aff4%3A%2F%2Fsnappy-bad/00000000", bad},
            {"aff4%3A%2F%2Fsnappy-bad/00000000.index", bIdx},
        };
        ASSERT_TRUE(writeSynthZip(hostilePath, bItems, false));
        std::string err;
        auto src = aff4::openAff4ByteSource(hostilePath, err);
        ASSERT_NE(src, nullptr) << err;
        std::vector<uint8_t> out(kChunk);
        EXPECT_FALSE(src->read(0, out.data(), out.size()));
    }

    ::remove(path.c_str());
    ::remove(hostilePath.c_str());
}

TEST(Aff4V1, RejectsUnknownCompressionMethodUriExplicitly) {
    const std::string path = bytebackTestTemp("aff4_badcomp", ".aff4").string();
    ::remove(path.c_str());

    std::vector<uint8_t> img(4096, 0x11);
    std::vector<uint8_t> bevy, idx;
    buildStoredBevy(img.data(), img.size(), 4096u, bevy, idx);

    const std::string turtle =
        "@prefix aff4: <http://aff4.org/Schema#> .\n"
        "<aff4://bogus-comp>\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size 4096 ;\n"
        "  aff4:chunkSize 4096 ;\n"
        "  aff4:chunksPerSegment 1 ;\n"
        "  aff4:compressionMethod <http://example.com/compression/bogus-codec> .\n";

    std::vector<SynthZipItem> items = {
        {"information.turtle", std::vector<uint8_t>(turtle.begin(), turtle.end())},
        {"aff4%3A%2F%2Fbogus-comp/00000000", bevy},
        {"aff4%3A%2F%2Fbogus-comp/00000000.index", idx},
    };
    ASSERT_TRUE(writeSynthZip(path, items, false));

    std::string err;
    EXPECT_EQ(aff4::openAff4ByteSource(path, err), nullptr);
    EXPECT_NE(err.find("unsupported"), std::string::npos);

    ::remove(path.c_str());
}
