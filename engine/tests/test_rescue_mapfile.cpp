#include <gtest/gtest.h>
#include "imager/rescue_mapfile.h"

#include <array>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>

using byteback::RescueMap;
using S = RescueMap::Status;

namespace {

TEST(RescueMapfile, FullDomainStartsNonTried) {
    RescueMap map(1024);
    ASSERT_EQ(map.ranges().size(), 1u);
    EXPECT_EQ(map.ranges()[0].pos, 0u);
    EXPECT_EQ(map.ranges()[0].size, 1024u);
    EXPECT_EQ(map.ranges()[0].status, S::NonTried);
    EXPECT_EQ(map.bytesWith(S::NonTried), 1024u);
}

TEST(RescueMapfile, SetRangeSplitsAndMerges) {
    RescueMap map(1000);
    map.setRange(100, 100, S::Finished);
    // [0,100)? [100,200)+ [200,1000)?
    ASSERT_EQ(map.ranges().size(), 3u);
    EXPECT_EQ(map.ranges()[1].status, S::Finished);
    EXPECT_EQ(map.bytesWith(S::Finished), 100u);

    // Adjacent same-status writes merge into one range.
    map.setRange(200, 50, S::Finished);
    ASSERT_EQ(map.ranges().size(), 3u);
    EXPECT_EQ(map.ranges()[1].pos, 100u);
    EXPECT_EQ(map.ranges()[1].size, 150u);

    // Overwriting the middle of a finished region splits it correctly.
    map.setRange(150, 20, S::BadSector);
    ASSERT_EQ(map.ranges().size(), 5u);
    EXPECT_EQ(map.ranges()[1].size, 50u);   // finished [100,150)
    EXPECT_EQ(map.ranges()[2].status, S::BadSector);
    EXPECT_EQ(map.ranges()[2].pos, 150u);
    EXPECT_EQ(map.ranges()[2].size, 20u);
    EXPECT_EQ(map.ranges()[3].pos, 170u);
    EXPECT_EQ(map.ranges()[3].size, 80u);   // finished [170,250)
    EXPECT_EQ(map.bytesWith(S::Finished), 130u);
}

TEST(RescueMapfile, WriteSpanningMultipleRanges) {
    RescueMap map(1000);
    map.setRange(100, 100, S::Finished);
    map.setRange(300, 100, S::BadSector);
    // Now overwrite [50, 500) as NonTrimmed: one clean range.
    map.setRange(50, 450, S::NonTrimmed);
    ASSERT_EQ(map.ranges().size(), 3u);
    EXPECT_EQ(map.ranges()[0].size, 50u);   // [0,50) untried
    EXPECT_EQ(map.ranges()[1].pos, 50u);
    EXPECT_EQ(map.ranges()[1].size, 450u);
    EXPECT_EQ(map.ranges()[1].status, S::NonTrimmed);
    EXPECT_EQ(map.ranges()[2].pos, 500u);
}

TEST(RescueMapfile, OutOfDomainWritesIgnored) {
    RescueMap map(100);
    map.setRange(100, 50, S::Finished);   // starts past end
    map.setRange(0, 0, S::Finished);      // empty
    EXPECT_EQ(map.bytesWith(S::Finished), 0u);
    // Clamped tail write counts only the in-domain part.
    map.setRange(90, 50, S::Finished);
    EXPECT_EQ(map.bytesWith(S::Finished), 10u);
}

TEST(RescueMapfile, FirstRangeWithAndStatusAt) {
    RescueMap map(1000);
    map.setRange(500, 100, S::NonScraped);
    RescueMap::Range r{};
    ASSERT_TRUE(map.firstRangeWith(S::NonScraped, r));
    EXPECT_EQ(r.pos, 500u);
    EXPECT_FALSE(map.firstRangeWith(S::BadSector, r));
    S st{};
    ASSERT_TRUE(map.statusAt(550, st));
    EXPECT_EQ(st, S::NonScraped);
    EXPECT_FALSE(map.statusAt(1000, st));
}

TEST(RescueMapfile, RoundtripSerializeParse) {
    RescueMap map(4096);
    map.setRange(0, 1024, S::Finished);
    map.setRange(1024, 512, S::NonTrimmed);
    map.setRange(1536, 128, S::BadSector);
    map.setRange(1664, 256, S::NonScraped);
    const std::string text = map.serialize(1664, 2);

    // Format sanity: ddrescue header lines and hex rows.
    EXPECT_NE(text.find("# Mapfile"), std::string::npos);
    EXPECT_NE(text.find("0x"), std::string::npos);

    RescueMap back;
    ASSERT_TRUE(RescueMap::parse(text, back)) << "roundtrip parse failed";
    ASSERT_EQ(back.ranges().size(), map.ranges().size());
    for (size_t i = 0; i < map.ranges().size(); ++i) {
        EXPECT_EQ(back.ranges()[i].pos, map.ranges()[i].pos);
        EXPECT_EQ(back.ranges()[i].size, map.ranges()[i].size);
        EXPECT_EQ(back.ranges()[i].status, map.ranges()[i].status);
    }
}

TEST(RescueMapfile, ParsesRealDdrescueText) {
    // Sample straight from the ddrescue manual.
    const std::string text =
        "# Mapfile. Created by GNU ddrescue version 1.25\n"
        "# Command line: ddrescue -d /dev/sdg out.img out.map\n"
        "# Start time:   2020-01-01 00:00:00\n"
        "# Current time: 2020-01-01 00:10:00\n"
        "# Copying non-tried blocks... Pass 1 (forwards)\n"
        "# current_pos  current_status  current_pass\n"
        "0x00020000     ?               1\n"
        "#      pos        size  status\n"
        "0x00000000  0x00010000  +\n"
        "0x00010000  0x00000200  -\n"
        "0x00010200  0x0000FE00  ?\n";
    RescueMap map;
    ASSERT_TRUE(RescueMap::parse(text, map));
    ASSERT_EQ(map.ranges().size(), 3u);
    EXPECT_EQ(map.ranges()[0].status, S::Finished);
    EXPECT_EQ(map.ranges()[1].status, S::BadSector);
    EXPECT_EQ(map.ranges()[1].size, 0x200u);
    EXPECT_EQ(map.ranges()[2].status, S::NonTried);
}

TEST(RescueMapfile, RejectsHostileInput) {
    RescueMap m;
    auto bad = [&](const char* text) {
        EXPECT_FALSE(RescueMap::parse(text, m)) << text;
    };
    // Overlapping ranges.
    bad("0x0 0x100 +\n0x80 0x100 +\n");
    // Unsorted.
    bad("0x100 0x100 +\n0x0 0x100 +\n");
    // Garbage status.
    bad("0x0 0x100 X\n");
    // Overflow hex (2^64).
    bad("0x10000000000000000 0x100 +\n");
    // Zero-size row.
    bad("0x0 0x0 +\n");
    // Trailing garbage after a valid row.
    bad("0x0 0x100 + bogus\n");
}

TEST(RescueMapfile, AtomicSaveAndLoad) {
    const std::string path = (std::filesystem::temp_directory_path() / "bb_maptest.map").string();
    std::filesystem::remove(path);
    RescueMap map(2048);
    map.setRange(0, 512, S::Finished);
    ASSERT_TRUE(map.saveAtomic(path, 512, 1));
    // No temp residue.
    EXPECT_FALSE(std::filesystem::exists(path + ".tmp"));

    RescueMap back;
    ASSERT_TRUE(RescueMap::load(path, back));
    ASSERT_EQ(back.ranges().size(), 2u);
    EXPECT_EQ(back.ranges()[0].status, S::Finished);
    EXPECT_EQ(back.ranges()[0].size, 512u);
    std::filesystem::remove(path);
}

TEST(RescueMapfile, AdjacentMergingAcrossWriteBoundary) {
    // Bug-class guard: writing a range whose neighbours share its status on
    // BOTH sides must collapse three ranges into one.
    RescueMap map(300);
    map.setRange(0, 100, S::Finished);
    map.setRange(200, 100, S::Finished);
    map.setRange(100, 100, S::Finished);
    ASSERT_EQ(map.ranges().size(), 1u);
    EXPECT_EQ(map.ranges()[0].size, 300u);
}

TEST(RescueMapfile, TenThousandIntervalsSplitCoalescePerformance) {
    constexpr uint64_t kStride = 4096u;
    constexpr uint64_t kIntervals = 10000u;
    constexpr uint64_t kDomain = kIntervals * kStride;
    RescueMap map(kDomain);

    const auto t0 = std::chrono::steady_clock::now();
    // Create 10,000 alternating intervals: even = Finished, odd = NonTried / BadSector.
    for (uint64_t i = 0; i < kIntervals; i += 2) {
        map.setRange(i * kStride, kStride, S::Finished);
    }
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    EXPECT_LT(elapsedMs, 2000) << "10,000 O(log R) splits should complete well under 2s";

    ASSERT_EQ(map.rangeCount(), kIntervals);
    ASSERT_EQ(map.ranges().size(), kIntervals);
    EXPECT_EQ(map.bytesWith(S::Finished), (kIntervals / 2u) * kStride);
    EXPECT_EQ(map.bytesWith(S::NonTried), (kIntervals / 2u) * kStride);

    // Spot-check O(log R) statusAt and directional next/prev lookups.
    S st{};
    ASSERT_TRUE(map.statusAt(0, st));
    EXPECT_EQ(st, S::Finished);
    ASSERT_TRUE(map.statusAt(kStride, st));
    EXPECT_EQ(st, S::NonTried);
    ASSERT_TRUE(map.statusAt((kIntervals - 1u) * kStride + 100u, st));
    EXPECT_EQ(st, S::NonTried);

    RescueMap::Range found{};
    ASSERT_TRUE(map.nextRangeWith(S::NonTried, 5000u * kStride, found));
    EXPECT_EQ(found.pos, 5001u * kStride);
    EXPECT_EQ(found.size, kStride);

    ASSERT_TRUE(map.prevRangeWith(S::Finished, 5001u * kStride, found));
    EXPECT_EQ(found.pos, 5000u * kStride);
    EXPECT_EQ(found.size, kStride);

    // Overwrite 4,000 intervals in the middle in one shot -> coalesces immediately.
    map.setRange(2000u * kStride, 4000u * kStride, S::NonTrimmed);
    EXPECT_EQ(map.bytesWith(S::NonTrimmed), 4000u * kStride);
    EXPECT_EQ(map.bytesWith(S::Finished), 3000u * kStride);
    EXPECT_EQ(map.bytesWith(S::NonTried), 3000u * kStride);
    EXPECT_EQ(map.rangeCount(), 6001u);

    // Fill every remaining non-Finished interval -> collapses cleanly back to 1 range.
    for (uint64_t i = 1; i < kIntervals; i += 2) {
        map.setRange(i * kStride, kStride, S::Finished);
    }
    map.setRange(2000u * kStride, 4000u * kStride, S::Finished);
    ASSERT_EQ(map.rangeCount(), 1u);
    ASSERT_EQ(map.ranges().size(), 1u);
    EXPECT_EQ(map.ranges()[0].pos, 0u);
    EXPECT_EQ(map.ranges()[0].size, kDomain);
    EXPECT_EQ(map.ranges()[0].status, S::Finished);
    EXPECT_EQ(map.bytesWith(S::Finished), kDomain);
    EXPECT_EQ(map.bytesWith(S::NonTried), 0u);
    EXPECT_EQ(map.bytesWith(S::NonTrimmed), 0u);
}

TEST(RescueMapfile, CurrentStateHeaderRoundTripAndDdrescueCompat) {
    const std::string path =
        (std::filesystem::temp_directory_path() / "bb_maptest_header_rt.map").string();
    std::filesystem::remove(path);

    const std::array<S, 5> statuses = {
        S::NonTried, S::NonTrimmed, S::NonScraped, S::BadSector, S::Finished
    };
    for (size_t i = 0; i < statuses.size(); ++i) {
        RescueMap map(8192);
        map.setRange(0, 2048, S::Finished);
        map.setRange(2048, 1024, S::NonTrimmed);
        const uint64_t expectedPos = 0x1000u + static_cast<uint64_t>(i) * 0x200u;
        const uint32_t expectedPass = static_cast<uint32_t>(i + 1u);
        map.setCurrentState(expectedPos, statuses[i], expectedPass);

        const std::string text = map.serialize();
        EXPECT_EQ(text.find("0x0     ?               1"), std::string::npos);

        ASSERT_TRUE(map.save(path));
        EXPECT_FALSE(std::filesystem::exists(path + ".tmp"));

        RescueMap loaded;
        ASSERT_TRUE(RescueMap::load(path, loaded));
        EXPECT_EQ(loaded.currentPos(), expectedPos);
        EXPECT_EQ(loaded.currentStatus(), statuses[i]);
        EXPECT_EQ(loaded.currentPass(), expectedPass);
        EXPECT_EQ(loaded.bytesWith(S::Finished), 2048u);
        EXPECT_EQ(loaded.bytesWith(S::NonTrimmed), 1024u);
    }

    // Verify GNU ddrescue upstream sample header parses real position and pass.
    const std::string gnuText =
        "# Mapfile. Created by GNU ddrescue version 1.27\n"
        "# current_pos  current_status  current_pass\n"
        "0x00020000     *               2\n"
        "#      pos        size  status\n"
        "0x00000000  0x00010000  +\n"
        "0x00010000  0x00010000  *\n";
    RescueMap parsed;
    ASSERT_TRUE(RescueMap::parse(gnuText, parsed));
    EXPECT_EQ(parsed.currentPos(), 0x20000u);
    EXPECT_EQ(parsed.currentStatus(), S::NonTrimmed);
    EXPECT_EQ(parsed.currentPass(), 2u);

    std::filesystem::remove(path);
}

TEST(RescueMapfile, RejectsCorruptHeaderStatusLineWithoutMutatingOut) {
    RescueMap valid(1024);
    valid.setRange(0, 512, S::Finished);
    valid.setCurrentState(512, S::NonTried, 2);

    // Duplicate status header line must fail.
    EXPECT_FALSE(RescueMap::parse("0x0 ? 1\n0x100 ? 2\n0x0 0x100 +\n", valid));
    // Status header after domain rows must fail.
    EXPECT_FALSE(RescueMap::parse("0x0 0x100 +\n0x100 ? 1\n", valid));
    // Overflow uint32 pass must fail.
    EXPECT_FALSE(RescueMap::parse("0x0 ? 999999999999\n0x0 0x100 +\n", valid));
    // Non-numeric pass must fail.
    EXPECT_FALSE(RescueMap::parse("0x0 ? abc\n0x0 0x100 +\n", valid));

    // Original valid map remains untouched after failed parses.
    EXPECT_EQ(valid.bytesWith(S::Finished), 512u);
    EXPECT_EQ(valid.currentPos(), 512u);
    EXPECT_EQ(valid.currentPass(), 2u);
}

} // namespace
