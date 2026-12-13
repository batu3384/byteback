#include <gtest/gtest.h>
#include "byteback_imager.h"
#include "imager/rescue_mapfile.h"
#include "crypto/byteback_md5.h"
#include "crypto/byteback_sha256.h"
#include "test_temp_path.h"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <thread>
#include <vector>

using byteback::DiskImager;
using byteback::DiskReader;
using byteback::ImageFormat;
using byteback::RescueMap;
using namespace byteback;

namespace {

std::vector<uint8_t> makeVolume(size_t sectors, uint32_t sectorSize = 512) {
    std::vector<uint8_t> v(sectors * sectorSize);
    uint32_t x = 0x12345678;
    for (auto& b : v) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b = static_cast<uint8_t>(x & 0xFF);
    }
    return v;
}

std::vector<uint8_t> slurp(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
}

void runToCompletion(DiskImager& imager, std::atomic<bool>& done, int maxIter = 1200) {
    for (int i = 0; i < maxIter && !done.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager.stopImaging();
}

// End-to-end: a bad-sector island inside a healthy volume. Phase 1 marks the
// failed cluster untrimmed, phase 2 trims to the exact bad sectors, phase 3
// scrapes. Every healthy byte must land in the image byte-exact; the bad
// sectors read back as zeros.
TEST(DiskImagerMultipass, BadIslandRecoversAllHealthyBytes) {
    constexpr size_t kSectors = 512; // 256 KiB
    const auto vol = makeVolume(kSectors);
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(vol));
    // Bad island: sectors 100..103.
    reader.setMemoryFaultRange(100, 4);

    const std::string dest = bytebackTestTemp("bb_mp_island", ".raw").string();
    const std::string part = dest + ".part";
    const std::string map = dest + ".map";
    std::filesystem::remove(dest);
    std::filesystem::remove(part);
    std::filesystem::remove(map);

    DiskImager imager;
    imager.setRescueOptions(false, 0, "");
    imager.setChunkSectorsForTest(64); // 32 KiB clusters
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    runToCompletion(imager, done);
    ASSERT_TRUE(done.load());
    ASSERT_FALSE(imager.lastRunStopped()) << "rescue should complete, not stop early";

    // The completed image exists, .part is gone.
    ASSERT_TRUE(std::filesystem::exists(dest));
    EXPECT_FALSE(std::filesystem::exists(part));

    const auto out = slurp(dest);
    ASSERT_EQ(out.size(), vol.size());
    std::vector<uint8_t> expect = vol;
    std::memset(expect.data() + 100 * 512, 0, 4 * 512); // bad island zeroed
    EXPECT_EQ(out, expect) << "healthy bytes must be byte-exact, bad island zeroed";

    // Hashes match the actual image content (bad sectors as zeros).
    crypto::Md5 md5;
    md5.update(expect.data(), expect.size());
    EXPECT_EQ(imager.lastImageMd5(), md5.finalHex());
    crypto::Sha256 sha;
    sha.update(expect.data(), expect.size());
    EXPECT_EQ(imager.lastImageSha256(), sha.finalHex());

    // The mapfile is a valid ddrescue map marking exactly the island bad.
    RescueMap parsed;
    ASSERT_TRUE(RescueMap::load(map, parsed));
    uint64_t badBytes = parsed.bytesWith(RescueMap::Status::BadSector);
    EXPECT_EQ(badBytes, 4ull * 512ull);
    EXPECT_EQ(parsed.bytesWith(RescueMap::Status::Finished), vol.size() - badBytes);
    EXPECT_EQ(imager.badSectorReads(), 4u);

    std::filesystem::remove(dest);
    std::filesystem::remove(map);
}

// A transiently failing drive: fault cleared before trim/scrape — the rescue
// must recover 100% of the bytes (marginal-sector case, the entire point of
// ddrescue's design).
TEST(DiskImagerMultipass, MarginalSectorsRecoveredWhenFaultClears) {
    constexpr size_t kSectors = 512;
    const auto vol = makeVolume(kSectors);
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(vol));
    reader.setMemoryFaultRange(200, 2);

    const std::string dest = bytebackTestTemp("bb_mp_marginal", ".raw").string();
    const std::string map = dest + ".map";
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(map);

    DiskImager imager;
    imager.setRescueOptions(false, 0, "");
    imager.setChunkSectorsForTest(64);
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        // As soon as progress passes the fault island, the drive "heals" —
        // trim and scrape then succeed on the same sectors.
        if (cur > 0) reader.setMemoryFaultRange(0, 0);
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    runToCompletion(imager, done);
    ASSERT_TRUE(done.load());

    const auto out = slurp(dest);
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol) << "every sector recovered after the fault cleared";

    crypto::Md5 md5;
    md5.update(vol.data(), vol.size());
    EXPECT_EQ(imager.lastImageMd5(), md5.finalHex());

    std::filesystem::remove(dest);
    std::filesystem::remove(map);
}

// Cancel mid-copy, then resume: the .map must carry the partial state and the
// second run must produce the byte-exact image without re-reading finished
// sectors.
TEST(DiskImagerMultipass, CancelThenResumeProducesByteExactImage) {
    constexpr size_t kSectors = 1024; // 512 KiB
    const auto vol = makeVolume(kSectors);
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(vol));

    const std::string dest = bytebackTestTemp("bb_mp_resume", ".raw").string();
    const std::string part = dest + ".part";
    const std::string map = dest + ".map";
    std::filesystem::remove(dest);
    std::filesystem::remove(part);
    std::filesystem::remove(map);

    DiskImager imager;
    imager.setRescueOptions(false, 0, "");
    imager.setChunkSectorsForTest(32); // 16 KiB clusters
    std::atomic<bool> finished{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) finished = true;
        else imager.requestStop();
    }, ImageFormat::Raw);
    runToCompletion(imager, finished);
    ASSERT_TRUE(finished.load());
    EXPECT_TRUE(imager.lastRunStopped()) << "cancelled rescue reports stopped";

    // Partial state persisted: mapfile exists, has both finished and untried.
    ASSERT_TRUE(std::filesystem::exists(map));
    {
        RescueMap partial;
        ASSERT_TRUE(RescueMap::load(map, partial));
        EXPECT_GT(partial.bytesWith(RescueMap::Status::Finished), 0u);
    }
    // .part is full-size sparse; destination not yet promoted.
    EXPECT_TRUE(std::filesystem::exists(part));
    EXPECT_FALSE(std::filesystem::exists(dest));

    // Second run resumes and completes byte-exact.
    DiskImager imager2;
    imager2.setRescueOptions(false, 0, "");
    imager2.setChunkSectorsForTest(32);
    std::atomic<bool> done{false};
    imager2.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    runToCompletion(imager2, done);
    ASSERT_TRUE(done.load());
    EXPECT_FALSE(imager2.lastRunStopped());

    const auto out = slurp(dest);
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol) << "byte-exact across the resume seam";

    crypto::Sha256 sha;
    sha.update(vol.data(), vol.size());
    EXPECT_EQ(imager2.lastImageSha256(), sha.finalHex());

    std::filesystem::remove(dest);
    std::filesystem::remove(map);
}

// Reverse-pass rescue produces the same byte-exact image.
TEST(DiskImagerMultipass, ReversePassMatchesForwardResult) {
    constexpr size_t kSectors = 256;
    const auto vol = makeVolume(kSectors);
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(vol));
    reader.setMemoryFaultRange(50, 2);

    const std::string dest = bytebackTestTemp("bb_mp_reverse", ".raw").string();
    const std::string map = dest + ".map";
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(map);

    DiskImager imager;
    imager.setRescueOptions(true, 1, ""); // reverse + one retry pass
    imager.setChunkSectorsForTest(32);
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    runToCompletion(imager, done);
    ASSERT_TRUE(done.load());

    const auto out = slurp(dest);
    ASSERT_EQ(out.size(), vol.size());
    std::vector<uint8_t> expect = vol;
    std::memset(expect.data() + 50 * 512, 0, 2 * 512);
    EXPECT_EQ(out, expect);

    std::filesystem::remove(dest);
    std::filesystem::remove(map);
}

// The heatmap snapshot reports phase and bucket states while running.
TEST(DiskImagerMultipass, SnapshotReportsHeatmap) {
    constexpr size_t kSectors = 1024;
    const auto vol = makeVolume(kSectors);
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(vol));
    reader.setMemoryFaultRange(512, 4);
    // Small chunks + per-read latency stretch the imaging window far beyond the
    // poll interval — without this the run finishes before the first snapshot
    // on fast CI machines and the test flakes.
    reader.setMemoryReadDelayUs(500);

    const std::string dest = bytebackTestTemp("bb_mp_snap", ".raw").string();
    const std::string map = dest + ".map";
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(map);

    DiskImager imager;
    imager.setRescueOptions(false, 0, "");
    imager.setChunkSectorsForTest(8);
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);

    DiskImager::RescueSnapshot snap;
    bool sawLive = false;
    bool sawBadBucket = false;
    for (int i = 0; i < 1200 && !done.load(); ++i) {
        if (imager.rescueSnapshot(snap, 256) && snap.phase >= 1) {
            sawLive = true;
            for (const uint8_t b : snap.buckets) {
                if (b == 3) sawBadBucket = true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    imager.stopImaging();
    ASSERT_TRUE(done.load());
    EXPECT_TRUE(sawLive) << "snapshot never went live";
    EXPECT_TRUE(sawBadBucket) << "bad island never appeared in the heatmap";
    EXPECT_EQ(snap.totalBytes, kSectors * 512u);

    std::filesystem::remove(dest);
    std::filesystem::remove(map);
}

} // namespace
