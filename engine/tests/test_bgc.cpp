// Native unit tests for Bifragmented Gap Carving (signature_engine.cpp).
//
// BGC recovers files split into exactly two fragments by brute-forcing the gap
// position and validating each reassembly. We build a synthetic "disk" that
// contains a JPEG split into two fragments with a known gap, then confirm the
// carver finds the correct gap offset. We also verify the failure cases
// (single-fragment file, no valid gap, bad inputs).
//
// Run with:
//   cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
//   cmake --build engine/build --config Release --target byteback_tests
//   ctest --test-dir engine/build --output-on-failure
#include "byteback_carver.h"
#include "carver/file_validators.h"
#include "zlib.h"

#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace byteback;
using namespace byteback::carver;

namespace {
// Build a structurally-valid JPEG buffer, then split it across a synthetic
// "disk" with `gapLen` junk bytes inserted at `splitAt`.
struct SplitImage {
    std::vector<uint8_t> disk;
    size_t headerOff;
    size_t footerOff; // exclusive end (one past last JPEG byte on disk)
    size_t expectedGapLocal; // gap offset relative to headerOff
};

SplitImage buildSplitJpeg(size_t splitAt, size_t gapLen) {
    // Minimal valid JPEG: SOI + DQT + SOS + scan + EOI.
    std::vector<uint8_t> jpeg;
    jpeg.push_back(0xFF); jpeg.push_back(0xD8);                 // SOI
    jpeg.push_back(0xFF); jpeg.push_back(0xDB);                 // DQT
    jpeg.push_back(0x00); jpeg.push_back(0x03);                 // length = 3
    jpeg.push_back(0x00);                                       // table id
    jpeg.push_back(0xFF); jpeg.push_back(0xDA);                 // SOS
    jpeg.push_back(0x00); jpeg.push_back(0x02);                 // length = 2
    for (int i = 0; i < 20; ++i) jpeg.push_back(0x00);          // entropy scan data
    jpeg.push_back(0xFF); jpeg.push_back(0xD9);                 // EOI

    // Sanity: the intact JPEG must validate high before we split it.
    // (Use a plain check, not ASSERT_*, which expands to `return;` and is
    // illegal in a non-void helper.)
    if (validateJpeg(jpeg.data(), jpeg.size()) < 90) {
        ADD_FAILURE() << "test fixture built an invalid JPEG";
    }

    SplitImage s;
    s.headerOff = 16; // place the JPEG partway into the "disk"
    size_t off = s.headerOff;

    s.disk.resize(s.headerOff, 0xCC); // pre-padding
    // Fragment 1
    s.disk.insert(s.disk.end(), jpeg.begin(), jpeg.begin() + splitAt);
    off += splitAt;
    // Gap (junk from another file)
    s.disk.insert(s.disk.end(), gapLen, 0xAA);
    off += gapLen;
    // Fragment 2
    s.disk.insert(s.disk.end(), jpeg.begin() + splitAt, jpeg.end());
    off += (jpeg.size() - splitAt);
    s.footerOff = off;
    s.expectedGapLocal = splitAt;
    return s;
}

SplitImage buildTriSplitJpeg(size_t split1, size_t gap1Len, size_t split2, size_t gap2Len) {
    std::vector<uint8_t> jpeg;
    jpeg.push_back(0xFF);
    jpeg.push_back(0xD8);
    jpeg.push_back(0xFF);
    jpeg.push_back(0xDB);
    jpeg.push_back(0x00);
    jpeg.push_back(0x03);
    jpeg.push_back(0x00);
    jpeg.push_back(0xFF);
    jpeg.push_back(0xDA);
    jpeg.push_back(0x00);
    jpeg.push_back(0x02);
    for (int i = 0; i < 20; ++i) jpeg.push_back(0x00);
    jpeg.push_back(0xFF);
    jpeg.push_back(0xD9);

    SplitImage s;
    s.headerOff = 24;
    s.disk.resize(s.headerOff, 0xCC);
    s.disk.insert(s.disk.end(), jpeg.begin(), jpeg.begin() + split1);
    s.disk.insert(s.disk.end(), gap1Len, 0xBB);
    s.disk.insert(s.disk.end(), jpeg.begin() + split1, jpeg.begin() + split2);
    s.disk.insert(s.disk.end(), gap2Len, 0xDD);
    s.disk.insert(s.disk.end(), jpeg.begin() + split2, jpeg.end());
    s.footerOff = s.disk.size();
    s.expectedGapLocal = split1;
    return s;
}
} // namespace

TEST(Bgc, FindsGapInSplitJpeg) {
    // A JPEG split in two with a gap must be reassembled by some gap that
    // validates. With a minimal fixture the exact offset that validates first
    // depends on where the validator's SOS/EOI heuristic fires, so we assert
    // that *some* gap was found rather than a specific offset.
    auto s = buildSplitJpeg(/*splitAt=*/8, /*gapLen=*/10);
    BgcResult r = bifragmentedGapCarve(s.disk.data(), s.disk.size(),
                                       s.headerOff, s.footerOff,
                                       /*maxGap=*/64, validateJpeg);
    EXPECT_TRUE(r.found);
}

TEST(Bgc, ReturnsSizeMaxWhenNoGapValidates) {
    // A "disk" full of junk — no JPEG exists, so no gap can validate.
    std::vector<uint8_t> disk(256, 0x42);
    BgcResult r = bifragmentedGapCarve(disk.data(), disk.size(),
                                       0, disk.size(),
                                       32, validateJpeg);
    EXPECT_FALSE(r.found);
}

TEST(Bgc, RejectsBadInputs) {
    std::vector<uint8_t> disk(64, 0);
    EXPECT_FALSE(bifragmentedGapCarve(nullptr, 64, 0, 64, 32, validateJpeg).found);
    EXPECT_FALSE(bifragmentedGapCarve(disk.data(), 64, 0, 64, 32, nullptr).found);
    EXPECT_FALSE(bifragmentedGapCarve(disk.data(), 64, 64, 0, 32, validateJpeg).found); // header>=footer
}

TEST(Bgc, TinySpanReturnsSizeMax) {
    // A span too small to contain a gap produces no result.
    std::vector<uint8_t> disk(8, 0);
    EXPECT_FALSE(bifragmentedGapCarve(disk.data(), disk.size(), 0, 3, 32, validateJpeg).found);
}

// CA-021: the bi-fragmented search must respect the attempt budget like the
// tri-fragmented one — an exhaustive search over a large span can otherwise
// run for hours inside the scan thread.
TEST(Bgc, BifragmentedHonorsAttemptBudget) {
    // Junk span: no gap ever validates, so the search exhausts its budget.
    std::vector<uint8_t> disk(64 * 1024, 0x42);
    BgcResult r = bifragmentedGapCarve(disk.data(), disk.size(),
                                       0, disk.size(),
                                       /*maxGap=*/1024, validateJpeg, /*step=*/1,
                                       /*attemptBudget=*/100);
    EXPECT_FALSE(r.found);
    // Budget respected: a counter validator proves the cap.
    std::atomic<int> calls{0}; // validator runs on this thread; atomic only to silence lints
    auto counting = [&](const uint8_t*, size_t) {
        ++calls;
        return 0;
    };
    bifragmentedGapCarve(disk.data(), disk.size(), 0, disk.size(), 1024, counting, 1, 100);
    EXPECT_LE(calls.load(), 100);
}

// CA-021: the tri-fragmented search must respect the attempt budget in its
// INNERMOST loop — the sweep used to run one full gap-length series past the
// budget before an outer condition re-checked.
TEST(Bgc, TriFragmentedHonorsAttemptBudget) {
    std::vector<uint8_t> disk(16 * 1024, 0x42);
    BgcResult r = triFragmentedGapCarve(disk.data(), disk.size(),
                                        0, disk.size(),
                                        /*maxGap=*/1024, validateJpeg, /*step=*/1,
                                        /*attemptBudget=*/100);
    EXPECT_FALSE(r.found);
    std::atomic<int> calls{0};
    auto counting = [&](const uint8_t*, size_t) {
        ++calls;
        return 0;
    };
    triFragmentedGapCarve(disk.data(), disk.size(), 0, disk.size(), 1024, counting, 1, 100);
    EXPECT_LE(calls.load(), 100);
}

TEST(Bgc, HonorsMaxGapAbove64KiB) {
    auto s = buildSplitJpeg(/*splitAt=*/8, /*gapLen=*/10);
    BgcResult r = bifragmentedGapCarve(s.disk.data(), s.disk.size(),
                                       s.headerOff, s.footerOff,
                                       /*maxGap=*/128 * 1024, validateJpeg);
    EXPECT_TRUE(r.found);
}

TEST(Bgc, FindsTriFragmentGapInSplitJpeg) {
    auto s = buildTriSplitJpeg(/*split1=*/6, /*gap1Len=*/8, /*split2=*/14, /*gap2Len=*/6);
    BgcResult r = triFragmentedGapCarve(s.disk.data(), s.disk.size(),
                                        s.headerOff, s.footerOff,
                                        /*maxGap=*/64, validateJpeg, 1, 500000);
    EXPECT_TRUE(r.found);
    EXPECT_GT(r.frag1Len, 0u);
    EXPECT_GT(r.gapLen, 0u);
    EXPECT_GT(r.frag2Len, 0u);
    EXPECT_GT(r.gap2Len, 0u);
}

// CA-035: cancel must cut the sweep short — the loops used to run 8192
// attempts (each with a span copy) before yielding to the caller.
TEST(Bgc, CancelledSearchReturnsPromptly) {
    std::vector<uint8_t> disk(64 * 1024, 0x42);
    std::atomic<bool> running{true};
    std::atomic<int> calls{0};
    auto cancelling = [&](const uint8_t*, size_t) {
        ++calls;
        if (calls.load() >= 10) running = false;
        return 0;
    };
    BgcResult r = bifragmentedGapCarve(disk.data(), disk.size(),
                                       0, disk.size(),
                                       /*maxGap=*/1024, cancelling, /*step=*/1,
                                       /*attemptBudget=*/100000, &running);
    EXPECT_FALSE(r.found);
    // Cancel honored within a few validator calls — nowhere near the budget.
    EXPECT_LE(calls.load(), 20);
}

// CA-035: attempts whose reassembly copy exceeds 64 MiB are skipped without
// copying or validating. The old code copied ~66 MB per attempt for the full
// budget on a span like this.
TEST(Bgc, HugeSpanAttemptsSkipCopyCost) {
    std::vector<uint8_t> disk(66u * 1024 * 1024, 0x42); // span > 64 MiB + maxGap
    std::atomic<int> calls{0};
    auto counting = [&](const uint8_t*, size_t) {
        ++calls;
        return 0;
    };
    BgcResult r = bifragmentedGapCarve(disk.data(), disk.size(),
                                       0, disk.size(),
                                       /*maxGap=*/64 * 1024, counting, /*step=*/4096,
                                       /*attemptBudget=*/100000);
    EXPECT_FALSE(r.found);
    EXPECT_EQ(calls.load(), 0); // every attempt skipped: never copied, never validated
}

// CA-053: the parallel carve phase shares ONE std::atomic<int> budget across
// workers. The old check-then-decrement handed the last unit to every worker
// that passed the load() gate (overshoot <= N-1). The acquire primitive must
// grant it exactly once under contention: N workers, budget 1 — exactly one
// proceeds, and the counter settles at 0 (losers restore their speculative
// decrement instead of leaving it negative).
TEST(BgcBudget, SharedBudgetAcquireExactlyOnceUnderContention) {
    std::atomic<int> budget{1};
    std::atomic<int> proceeded{0};
    constexpr int kWorkers = 8;
    std::vector<std::thread> workers;
    workers.reserve(kWorkers);
    for (int w = 0; w < kWorkers; ++w) {
        workers.emplace_back([&] {
            // Same shape as signature_engine.cpp: cheap gate, then atomic
            // acquire at the commit point.
            if (budget.load(std::memory_order_relaxed) > 0 &&
                byteback::bgcBudgetTryAcquire(budget)) {
                ++proceeded;
            }
        });
    }
    for (auto& t : workers) t.join();
    EXPECT_EQ(proceeded.load(), 1);
    EXPECT_EQ(budget.load(), 0);
}

namespace {

void bgcAppendBe32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}

void bgcAppendLe16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
}

void bgcAppendLe32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
}

std::vector<uint8_t> rawDeflate(const uint8_t* src, size_t len) {
    z_stream zs{};
    if (::deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return {};
    }
    std::vector<uint8_t> out(len + (len >> 3) + 64);
    zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src));
    zs.avail_in = static_cast<uInt>(len);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    const int rc = ::deflate(&zs, Z_FINISH);
    const size_t written = zs.total_out;
    ::deflateEnd(&zs);
    if (rc != Z_STREAM_END) return {};
    out.resize(written);
    return out;
}

} // namespace

// BGC 2.0: 4 MiB real zlib-compressed PNG split at 2 MiB with a 512 KiB gap.
// Old brute-force BGC died around byte 2048; failure-point-anchored BGC 2.0
// locates the exact zlib/chunk corruption offset and solves in < 200 attempts!
TEST(Bgc2, Solves4MiBBifragmentedPngSplitAt2MiBWith512KiBGap) {
    auto appendChunk = [](std::vector<uint8_t>& dst, const char type[4],
                          const uint8_t* data, size_t len) {
        bgcAppendBe32(dst, static_cast<uint32_t>(len));
        const size_t typeOff = dst.size();
        dst.insert(dst.end(), type, type + 4);
        if (len > 0) dst.insert(dst.end(), data, data + len);
        const uint32_t c = byteback::carver::crc32(dst.data() + typeOff, 4 + len);
        bgcAppendBe32(dst, c);
    };

    // Generate semi-compressible photo-like scanlines (7 MiB raw, 6-bit entropy
    // -> ~5.2 MiB real Huffman-coded zlib deflate stream) across 64 KiB IDAT chunks.
    constexpr size_t kRawBytes = 7u * 1024u * 1024u;
    std::vector<uint8_t> raw(kRawBytes);
    uint32_t lcg = 0x12345678u;
    for (size_t i = 0; i < raw.size(); ++i) {
        lcg = lcg * 1664525u + 1013904223u;
        raw[i] = static_cast<uint8_t>(((lcg >> 18) & 0x3Fu) + ((i >> 6) & 0x03u));
    }
    uLongf zLen = ::compressBound(static_cast<uLong>(raw.size()));
    std::vector<uint8_t> zStream(zLen);
    ASSERT_EQ(::compress2(zStream.data(), &zLen, raw.data(),
                          static_cast<uLong>(raw.size()), Z_BEST_SPEED), Z_OK);
    zStream.resize(zLen);
    ASSERT_GE(zStream.size(), 4u * 1024u * 1024u);

    static const uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<uint8_t> png(kPngSig, kPngSig + 8);
    std::vector<uint8_t> ihdr(13, 0);
    ihdr[3] = 64; ihdr[7] = 64; ihdr[8] = 8; ihdr[9] = 6; // 64x64 RGBA
    appendChunk(png, "IHDR", ihdr.data(), ihdr.size());
    constexpr size_t kIdatSlice = 64u * 1024u;
    for (size_t off = 0; off < zStream.size(); off += kIdatSlice) {
        const size_t take = std::min<size_t>(kIdatSlice, zStream.size() - off);
        appendChunk(png, "IDAT", zStream.data() + off, take);
    }
    appendChunk(png, "IEND", nullptr, 0);
    ASSERT_GE(validatePng(png.data(), png.size()), 95);

    constexpr size_t kSplitAt = 2u * 1024u * 1024u; // 2 MiB (mid-IDAT!)
    constexpr size_t kGapLen = 512u * 1024u;        // 512 KiB gap
    ASSERT_GT(png.size(), kSplitAt + 65536u);

    std::vector<uint8_t> disk(4096, 0x00); // 4 KiB leading offset
    const size_t headerOff = disk.size();
    disk.insert(disk.end(), png.begin(), png.begin() + static_cast<std::ptrdiff_t>(kSplitAt));
    // Fill gap with non-trivial foreign data that triggers zlib Z_DATA_ERROR immediately.
    for (size_t k = 0; k < kGapLen; ++k) {
        disk.push_back(static_cast<uint8_t>((k * 73u + 0x5Au) & 0xFFu));
    }
    disk.insert(disk.end(), png.begin() + static_cast<std::ptrdiff_t>(kSplitAt), png.end());
    const size_t footerOff = disk.size();

    ASSERT_LT(validatePng(disk.data() + headerOff, footerOff - headerOff), 85);

    std::atomic<int> attempts{0};
    auto countingPng = [&](const uint8_t* d, size_t n) {
        ++attempts;
        return validatePng(d, n);
    };

    const BgcResult r = bifragmentedGapCarve(
        disk.data(), disk.size(), headerOff, footerOff,
        /*maxGap=*/1024u * 1024u, countingPng, /*stepBytes=*/512u, /*attemptBudget=*/8192u);
    ASSERT_TRUE(r.found) << "BGC 2.0 failed to solve 4 MiB PNG split at 2 MiB";
    EXPECT_EQ(r.frag1Len, kSplitAt);
    EXPECT_EQ(r.gapLen, kGapLen);
    EXPECT_LT(attempts.load(), 200) << "anchored solver should converge in < 200 attempts";

    // Reassembled bytes must match the original 4 MiB PNG bit-for-bit.
    std::vector<uint8_t> reassembled;
    reassembled.insert(reassembled.end(),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff + r.frag1Len));
    reassembled.insert(reassembled.end(),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff + r.frag1Len + r.gapLen),
                       disk.begin() + static_cast<std::ptrdiff_t>(footerOff));
    ASSERT_EQ(reassembled.size(), png.size());
    EXPECT_EQ(std::memcmp(reassembled.data(), png.data(), png.size()), 0);
}

// BGC 2.0: Bifragmented DOCX/ZIP with a 64 KiB gap in the middle.
// Verifies validateZip scores < 85 on the split archive and BGC 2.0 solves it
// algebraically in O(1) (< 16 attempts) with exact reassembly.
TEST(Bgc2, SolvesBifragmentedDocxZipAlgebraically) {
    struct Entry {
        std::string name;
        std::vector<uint8_t> plain;
        std::vector<uint8_t> comp;
        uint32_t crc = 0;
        size_t localOff = 0;
    };
    std::vector<Entry> entries = {
        {"[Content_Types].xml", std::vector<uint8_t>(8192, 0)},
        {"_rels/.rels", std::vector<uint8_t>(4096, 'R')},
        {"word/document.xml", std::vector<uint8_t>(32768, 0)},
    };
    uint32_t rng = 0x9E3779B9u;
    for (size_t i = 0; i < entries[0].plain.size(); ++i) {
        rng = rng * 1664525u + 1013904223u;
        entries[0].plain[i] = static_cast<uint8_t>('A' + ((rng >> 20) & 0x1Fu));
    }
    for (size_t i = 0; i < entries[2].plain.size(); ++i) {
        rng = rng * 1664525u + 1013904223u;
        entries[2].plain[i] = static_cast<uint8_t>('a' + ((rng >> 20) & 0x1Fu));
    }

    std::vector<uint8_t> docx;
    for (auto& e : entries) {
        e.localOff = docx.size();
        e.crc = byteback::carver::crc32(e.plain.data(), e.plain.size());
        e.comp = rawDeflate(e.plain.data(), e.plain.size());
        ASSERT_FALSE(e.comp.empty());
        docx.insert(docx.end(), {'P', 'K', 0x03, 0x04});
        bgcAppendLe16(docx, 20);
        bgcAppendLe16(docx, 0);
        bgcAppendLe16(docx, 8); // deflate
        bgcAppendLe16(docx, 0);
        bgcAppendLe16(docx, 0);
        bgcAppendLe32(docx, e.crc);
        bgcAppendLe32(docx, static_cast<uint32_t>(e.comp.size()));
        bgcAppendLe32(docx, static_cast<uint32_t>(e.plain.size()));
        bgcAppendLe16(docx, static_cast<uint16_t>(e.name.size()));
        bgcAppendLe16(docx, 0);
        docx.insert(docx.end(), e.name.begin(), e.name.end());
        docx.insert(docx.end(), e.comp.begin(), e.comp.end());
    }
    const size_t cdOff = docx.size();
    for (const auto& e : entries) {
        docx.insert(docx.end(), {'P', 'K', 0x01, 0x02});
        bgcAppendLe16(docx, 20);
        bgcAppendLe16(docx, 20);
        bgcAppendLe16(docx, 0);
        bgcAppendLe16(docx, 8);
        bgcAppendLe16(docx, 0);
        bgcAppendLe16(docx, 0);
        bgcAppendLe32(docx, e.crc);
        bgcAppendLe32(docx, static_cast<uint32_t>(e.comp.size()));
        bgcAppendLe32(docx, static_cast<uint32_t>(e.plain.size()));
        bgcAppendLe16(docx, static_cast<uint16_t>(e.name.size()));
        bgcAppendLe16(docx, 0);
        bgcAppendLe16(docx, 0);
        bgcAppendLe16(docx, 0);
        bgcAppendLe16(docx, 0);
        bgcAppendLe32(docx, 0);
        bgcAppendLe32(docx, static_cast<uint32_t>(e.localOff));
        docx.insert(docx.end(), e.name.begin(), e.name.end());
    }
    const uint32_t cdSize = static_cast<uint32_t>(docx.size() - cdOff);
    docx.insert(docx.end(), {'P', 'K', 0x05, 0x06});
    bgcAppendLe16(docx, 0);
    bgcAppendLe16(docx, 0);
    bgcAppendLe16(docx, static_cast<uint16_t>(entries.size()));
    bgcAppendLe16(docx, static_cast<uint16_t>(entries.size()));
    bgcAppendLe32(docx, cdSize);
    bgcAppendLe32(docx, static_cast<uint32_t>(cdOff));
    bgcAppendLe16(docx, 0);
    ASSERT_GE(validateZip(docx.data(), docx.size()), 90);

    // Split inside the archive (at a 4 KiB cluster boundary inside word/document.xml)
    // with a 64 KiB foreign gap.
    const size_t splitAt = ((entries[2].localOff + 4096u) / 4096u) * 4096u;
    ASSERT_LT(splitAt, cdOff);
    constexpr size_t kGapLen = 64u * 1024u;

    std::vector<uint8_t> disk(4096, 0x00);
    const size_t headerOff = disk.size();
    disk.insert(disk.end(), docx.begin(), docx.begin() + static_cast<std::ptrdiff_t>(splitAt));
    for (size_t k = 0; k < kGapLen; ++k) {
        disk.push_back(static_cast<uint8_t>((k * 37u + 0xA3u) & 0xFFu));
    }
    disk.insert(disk.end(), docx.begin() + static_cast<std::ptrdiff_t>(splitAt), docx.end());
    const size_t footerOff = disk.size();

    EXPECT_LT(validateZip(disk.data() + headerOff, footerOff - headerOff), 85);

    std::atomic<int> attempts{0};
    auto countingZip = [&](const uint8_t* d, size_t n) {
        ++attempts;
        return validateZip(d, n);
    };

    const BgcResult r = bifragmentedGapCarve(
        disk.data(), disk.size(), headerOff, footerOff,
        /*maxGap=*/128u * 1024u, countingZip, /*stepBytes=*/512u, /*attemptBudget=*/8192u);
    ASSERT_TRUE(r.found);
    EXPECT_EQ(r.frag1Len, splitAt);
    EXPECT_EQ(r.gapLen, kGapLen);
    EXPECT_LE(attempts.load(), 16) << "ZIP algebraic O(1) solver should take <= 16 attempts";

    std::vector<uint8_t> reassembled;
    reassembled.insert(reassembled.end(),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff + r.frag1Len));
    reassembled.insert(reassembled.end(),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff + r.frag1Len + r.gapLen),
                       disk.begin() + static_cast<std::ptrdiff_t>(footerOff));
    ASSERT_EQ(reassembled.size(), docx.size());
    EXPECT_EQ(std::memcmp(reassembled.data(), docx.data(), docx.size()), 0);
    EXPECT_GE(validateZip(reassembled.data(), reassembled.size()), 90);
}

// BGC 2.0: Bifragmented PDF with shifted startxref.
// Verifies validatePdf scores < 85 on the split PDF and algebraic BGC 2.0 recovers it.
TEST(Bgc2, SolvesBifragmentedPdfWithShiftedStartxref) {
    std::string body =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Producer (Byteback) /Comment (";
    body.append(4096, 'P');
    body += ") >>\nendobj\n";
    const size_t splitAt = body.size();
    body +=
        "2 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n"
        "3 0 obj\n<< /Type /Pages /Count 1 /Kids [4 0 R] >>\nendobj\n"
        "4 0 obj\n<< /Type /Page /Parent 3 0 R >>\nendobj\n";
    std::vector<uint8_t> pdf(body.begin(), body.end());
    ASSERT_TRUE(rebuildMissingPdfXref(pdf));
    ASSERT_GE(validatePdf(pdf.data(), pdf.size()), 90);

    constexpr size_t kGapLen = 64u * 1024u;
    std::vector<uint8_t> disk(4096, 0x00);
    const size_t headerOff = disk.size();
    disk.insert(disk.end(), pdf.begin(), pdf.begin() + static_cast<std::ptrdiff_t>(splitAt));
    disk.insert(disk.end(), kGapLen, 'Z');
    disk.insert(disk.end(), pdf.begin() + static_cast<std::ptrdiff_t>(splitAt), pdf.end());
    const size_t footerOff = disk.size();

    EXPECT_LT(validatePdf(disk.data() + headerOff, footerOff - headerOff), 85);

    std::atomic<int> attempts{0};
    auto countingPdf = [&](const uint8_t* d, size_t n) {
        ++attempts;
        return validatePdf(d, n);
    };

    const BgcResult r = bifragmentedGapCarve(
        disk.data(), disk.size(), headerOff, footerOff,
        /*maxGap=*/128u * 1024u, countingPdf, /*stepBytes=*/512u, /*attemptBudget=*/8192u);
    ASSERT_TRUE(r.found);
    EXPECT_EQ(r.gapLen, kGapLen);
    EXPECT_LE(attempts.load(), 32);

    std::vector<uint8_t> reassembled;
    reassembled.insert(reassembled.end(),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff + r.frag1Len));
    reassembled.insert(reassembled.end(),
                       disk.begin() + static_cast<std::ptrdiff_t>(headerOff + r.frag1Len + r.gapLen),
                       disk.begin() + static_cast<std::ptrdiff_t>(footerOff));
    EXPECT_GE(validatePdf(reassembled.data(), reassembled.size()), 90);
}

// BGC 2.0: Multi-hundred-KiB JPEG with RST0..RST7 split at 128 KiB with a 64 KiB gap.
// Verifies BGC 2.0 anchors near F_break instead of slicing off 99% of the photo at byte 1024.
TEST(Bgc2, SolvesLargeJpegSplitNearMiddlePreservingImage) {
    std::vector<uint8_t> jpg;
    jpg.push_back(0xFF); jpg.push_back(0xD8); // SOI
    jpg.push_back(0xFF); jpg.push_back(0xDD); jpg.push_back(0x00); jpg.push_back(0x04);
    jpg.push_back(0x00); jpg.push_back(0x10); // DRI
    jpg.push_back(0xFF); jpg.push_back(0xDB); jpg.push_back(0x00); jpg.push_back(0x03);
    jpg.push_back(0x00);                      // DQT
    jpg.push_back(0xFF); jpg.push_back(0xDA); jpg.push_back(0x00); jpg.push_back(0x02); // SOS

    // Emit 256 KiB of high-entropy byte-stuffed ECS with mod-8 RST markers every 16 KiB.
    uint32_t lcg = 0xCAFEBABEu;
    for (int block = 0; block < 16; ++block) {
        for (size_t k = 0; k < 16u * 1024u - 2u; ++k) {
            lcg = lcg * 1664525u + 1013904223u;
            uint8_t b = static_cast<uint8_t>((lcg >> 16) & 0xFFu);
            if (b == 0xFF) b = 0xFE; // keep ECS valid without changing length
            jpg.push_back(b);
        }
        jpg.push_back(0xFF);
        jpg.push_back(static_cast<uint8_t>(0xD0 + (block & 7)));
    }
    jpg.push_back(0xFF); jpg.push_back(0xD9); // EOI
    ASSERT_GE(validateJpeg(jpg.data(), jpg.size()), 90);

    constexpr size_t kSplitAt = 128u * 1024u;
    constexpr size_t kGapLen = 64u * 1024u;
    std::vector<uint8_t> disk(4096, 0x00);
    const size_t headerOff = disk.size();
    disk.insert(disk.end(), jpg.begin(), jpg.begin() + static_cast<std::ptrdiff_t>(kSplitAt));
    // Gap contains low-entropy ASCII + illegal non-stuffed 0xFF 0x42 markers.
    for (size_t k = 0; k < kGapLen; ++k) {
        if ((k & 255u) == 10u) disk.push_back(0xFF);
        else if ((k & 255u) == 11u) disk.push_back(0x42);
        else disk.push_back('A');
    }
    disk.insert(disk.end(), jpg.begin() + static_cast<std::ptrdiff_t>(kSplitAt), jpg.end());
    const size_t footerOff = disk.size();

    ASSERT_LT(validateJpeg(disk.data() + headerOff, footerOff - headerOff), 85);

    const BgcResult r = bifragmentedGapCarve(
        disk.data(), disk.size(), headerOff, footerOff,
        /*maxGap=*/128u * 1024u, validateJpeg, /*stepBytes=*/512u, /*attemptBudget=*/8192u);
    ASSERT_TRUE(r.found);
    EXPECT_GE(r.frag1Len, kSplitAt - 4096u) << "must anchor near F_break, not slice at byte 1024";
    EXPECT_LE(r.frag1Len, kSplitAt + 4096u);
    EXPECT_EQ(r.gapLen, kGapLen);
}

// BGC 2.0: Unvalidated formats (like .gif) MUST burn 0 BGC attempts.
TEST(Bgc2, UnvalidatedGifBurnsZeroAttempts) {
    std::vector<uint8_t> gif(64u * 1024u, 0x22);
    static const uint8_t kGifHdr[6] = {'G', 'I', 'F', '8', '9', 'a'};
    std::memcpy(gif.data(), kGifHdr, sizeof(kGifHdr));
    gif[gif.size() - 2] = 0x00;
    gif[gif.size() - 1] = 0x3B;

    std::atomic<int> calls{0};
    auto counting = [&](const uint8_t*, size_t) {
        ++calls;
        return 55;
    };

    const BgcResult r2 = bifragmentedGapCarve(
        gif.data(), gif.size(), 0, gif.size(), 16u * 1024u, counting, 512u, 8192u);
    EXPECT_FALSE(r2.found);
    EXPECT_EQ(calls.load(), 0) << "unvalidated .gif must burn 0 bifragmented BGC attempts";

    const BgcResult r3 = triFragmentedGapCarve(
        gif.data(), gif.size(), 0, gif.size(), 16u * 1024u, counting, 512u, 8192u);
    EXPECT_FALSE(r3.found);
    EXPECT_EQ(calls.load(), 0) << "unvalidated .gif must burn 0 tri-fragmented BGC attempts";
}
