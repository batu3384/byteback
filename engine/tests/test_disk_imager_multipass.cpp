#include <gtest/gtest.h>
#include "byteback_imager.h"
#include "imager/rescue_mapfile.h"
#include "io/runtime_image_volume.h"
#include "crypto/byteback_md5.h"
#include "crypto/byteback_sha256.h"
#include "test_temp_path.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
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

// VirtualVolume test fixture that injects deterministic per-zone latency and
// records the exact sequence of read offsets for slow-zone / weak-head proofs.
class LatencyInjectedVolume final : public VirtualVolume {
public:
    struct Zone {
        uint64_t start;
        uint64_t end;
        uint32_t delayMs;
    };

    LatencyInjectedVolume(std::vector<uint8_t> data, std::vector<Zone> slowZones)
        : data_(std::move(data)), slowZones_(std::move(slowZones)) {}

    uint64_t capacity() const override { return data_.size(); }
    std::string resumeKey() const override { return "test-latency-vol"; }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        if (offset >= data_.size() || length == 0) return {};
        const size_t avail = std::min<size_t>(length, data_.size() - offset);
        {
            std::lock_guard<std::mutex> lk(mu_);
            readLog_.emplace_back(static_cast<uint64_t>(offset), static_cast<uint64_t>(avail));
        }
        uint32_t delay = 0;
        const uint64_t reqStart = static_cast<uint64_t>(offset);
        const uint64_t reqEnd = reqStart + static_cast<uint64_t>(avail);
        for (const auto& z : slowZones_) {
            if (reqStart < z.end && reqEnd > z.start) {
                delay = std::max<uint32_t>(delay, z.delayMs);
            }
        }
        if (delay > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(delay));
        }
        return std::vector<uint8_t>(data_.begin() + static_cast<std::ptrdiff_t>(offset),
                                    data_.begin() + static_cast<std::ptrdiff_t>(offset + avail));
    }

    std::vector<std::pair<uint64_t, uint64_t>> readLog() const {
        std::lock_guard<std::mutex> lk(mu_);
        return readLog_;
    }

private:
    std::vector<uint8_t> data_;
    std::vector<Zone> slowZones_;
    mutable std::mutex mu_;
    mutable std::vector<std::pair<uint64_t, uint64_t>> readLog_;
};

// Zero-RAM synthetic 16+ TiB virtual volume generating deterministic bytes per offset.
class SparseSyntheticVolume final : public VirtualVolume {
public:
    explicit SparseSyntheticVolume(uint64_t sizeBytes) : size_(sizeBytes) {}

    uint64_t capacity() const override { return size_; }
    std::string resumeKey() const override { return "test-sparse-16tib"; }

    static uint8_t patternByte(uint64_t byteOffset) {
        const uint64_t h = (byteOffset * 0x9E3779B97F4A7C15ULL) ^ (byteOffset >> 17);
        return static_cast<uint8_t>((h >> 24) & 0xFFu);
    }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        const uint64_t off64 = static_cast<uint64_t>(offset);
        if (off64 >= size_ || length == 0) return {};
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(length, size_ - off64));
        std::vector<uint8_t> out(avail);
        for (size_t i = 0; i < avail; ++i) {
            out[i] = patternByte(off64 + static_cast<uint64_t>(i));
        }
        return out;
    }

private:
    uint64_t size_;
};

// Phase 1 self-learning slow-zone skipping: a latency-injected weak head region
// [64 KiB, 256 KiB) must be skipped so healthy regions past the slow zone finish
// first, and then Phase 1.5 revisits and recovers the slow region byte-exact.
TEST(DiskImagerMultipass, SlowZoneSkippingFinishesHealthyRegionsFirst) {
    constexpr size_t kSectors = 1024; // 512 KiB
    const auto vol = makeVolume(kSectors);
    constexpr uint64_t kSlowStart = 64ull * 1024;
    constexpr uint64_t kSlowEnd = 256ull * 1024;

    auto latVol = std::make_shared<LatencyInjectedVolume>(
        vol, std::vector<LatencyInjectedVolume::Zone>{{kSlowStart, kSlowEnd, 30u}});
    DiskReader reader;
    reader.setRaidBackend(latVol);

    const std::string dest = bytebackTestTemp("bb_mp_slowskip", ".raw").string();
    const std::string map = dest + ".map";
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(map);

    DiskImager imager;
    DiskImager::RescueOptions opts;
    opts.reversePass = false;
    opts.maxRetries = 0;
    opts.slowThresholdMs = 15u;
    imager.setRescueOptions(opts);
    imager.setChunkSectorsForTest(32); // 16 KiB clusters

    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    runToCompletion(imager, done, 4000);
    ASSERT_TRUE(done.load());
    ASSERT_FALSE(imager.lastRunStopped());

    EXPECT_GE(imager.slowReadCount(), 2u);
    EXPECT_GE(imager.slowSkipCount(), 1u);

    // Verify read ordering: healthy tail past the slow zone (>= 304 KiB) must be
    // read BEFORE the skipped slow interior ([96 KiB, 256 KiB)) finishes!
    const auto log = latVol->readLog();
    size_t firstHealthyTailIdx = log.size();
    size_t lastSlowInteriorIdx = 0;
    bool sawSlowInterior = false;
    for (size_t i = 0; i < log.size(); ++i) {
        const uint64_t off = log[i].first;
        if (off >= 304ull * 1024 && firstHealthyTailIdx == log.size()) {
            firstHealthyTailIdx = i;
        }
        if (off >= 96ull * 1024 && off < kSlowEnd) {
            lastSlowInteriorIdx = i;
            sawSlowInterior = true;
        }
    }
    ASSERT_LT(firstHealthyTailIdx, log.size()) << "healthy tail was never read";
    ASSERT_TRUE(sawSlowInterior) << "slow interior was never revisited";
    EXPECT_LT(firstHealthyTailIdx, lastSlowInteriorIdx)
        << "healthy regions past the slow zone must finish before revisiting skipped slow interior";

    // Byte-exact recovery of BOTH fast and slow regions.
    const auto out = slurp(dest);
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol);

    // Mapfile header carries real current_pos, current_status ('+'), and current_pass >= 2.
    RescueMap parsed;
    ASSERT_TRUE(RescueMap::load(map, parsed));
    EXPECT_EQ(parsed.currentStatus(), RescueMap::Status::Finished);
    EXPECT_EQ(parsed.currentPos(), vol.size());
    EXPECT_GE(parsed.currentPass(), 2u);
    EXPECT_EQ(parsed.bytesWith(RescueMap::Status::Finished), vol.size());

    std::filesystem::remove(dest);
    std::filesystem::remove(map);
}

// Periodic weak-head bands + ThermalGuard auto-pause wired inside imagingRunRescue.
TEST(DiskImagerMultipass, PeriodicWeakHeadSkippingAndThermalGuardPause) {
    constexpr size_t kSectors = 1536; // 768 KiB
    const auto vol = makeVolume(kSectors);
    // 3 periodic weak-head bands spaced every 256 KiB.
    std::vector<LatencyInjectedVolume::Zone> zones = {
        {64ull * 1024, 128ull * 1024, 25u},
        {320ull * 1024, 384ull * 1024, 25u},
        {576ull * 1024, 640ull * 1024, 25u},
    };
    auto latVol = std::make_shared<LatencyInjectedVolume>(vol, zones);
    DiskReader reader;
    reader.setRaidBackend(latVol);

    const std::string dest = bytebackTestTemp("bb_mp_periodic_therm", ".raw").string();
    const std::string map = dest + ".map";
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(map);

    DiskImager imager;
    DiskImager::RescueOptions opts;
    opts.slowThresholdMs = 12u;
    opts.thermalLimitC = 55;
    opts.thermalDriveIndex = 0;
    imager.setRescueOptions(opts);
    imager.setChunkSectorsForTest(32); // 16 KiB clusters

    std::atomic<int> probeCalls{0};
    imager.setThermalProbeForTest([&]() {
        const int n = probeCalls.fetch_add(1) + 1;
        return (n <= 2) ? 60 : 48; // Overheated on first 2 polls, cools below 50 C
    }, /*pollIntervalMs=*/0u, /*sleepStepMs=*/5u);

    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    runToCompletion(imager, done, 4000);
    ASSERT_TRUE(done.load());
    ASSERT_FALSE(imager.lastRunStopped());

    EXPECT_GE(imager.thermalPauseCount(), 1u) << "ThermalGuard must auto-pause on overheating";
    EXPECT_GT(imager.slowReadCount(), 0u);
    EXPECT_GT(imager.slowSkipCount(), 0u);

    const auto out = slurp(dest);
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol);

    std::filesystem::remove(dest);
    std::filesystem::remove(map);
}

// RuntimeImageVolume (a): 1 bad 512B sector inside a 64 KiB block must bisect to
// sectors so the other 127 healthy sectors are recovered intact (NO 64 KiB poisoning!),
// persisted across reopen, and exported accurately in the ddrescue .map file.
TEST(DiskImagerMultipass, RuntimeImageVolumeSectorBisectionNo64KPoisoning) {
    constexpr size_t kSectors = 512; // 256 KiB = 4 blocks of 64 KiB
    const auto raw = makeVolume(kSectors);

    auto srcReader = std::make_shared<DiskReader>();
    srcReader->attachMemoryVolume(std::vector<uint8_t>(raw), 512u);
    // Inject ONE bad 512B sector (sector 17) inside 64 KiB block 0 (sectors 0..127).
    srcReader->setMemoryFaultRange(17, 1);

    const std::string cachePath = bytebackTestTemp("bb_rt_bisect", ".img").string();
    const std::string rtMapPath = cachePath + ".rtmap";
    const std::string ddMapPath = cachePath + ".map";
    std::filesystem::remove(cachePath);
    std::filesystem::remove(rtMapPath);
    std::filesystem::remove(ddMapPath);

    std::vector<uint8_t> expectedBlock0(raw.begin(), raw.begin() + 65536);
    std::memset(expectedBlock0.data() + 17 * 512, 0, 512);

    {
        RuntimeImageVolume vol(srcReader, cachePath, 65536u);
        const auto got = vol.read(0, 65536);
        ASSERT_EQ(got.size(), 65536u);
        EXPECT_EQ(got, expectedBlock0)
            << "127 healthy sectors must be byte-exact; only bad sector 17 zeroed";

        const auto st1 = vol.stats();
        EXPECT_EQ(st1.partialBlocks, 1u);
        EXPECT_EQ(st1.goodBlocks, 0u);
        EXPECT_EQ(st1.badBlocks, 0u);
        EXPECT_EQ(st1.sourceReads, 1u);

        // Second read serves directly from cache without re-hammering source hardware.
        const auto got2 = vol.read(0, 65536);
        EXPECT_EQ(got2, expectedBlock0);
        const auto st2 = vol.stats();
        EXPECT_EQ(st2.sourceReads, 1u);
        EXPECT_EQ(st2.cacheHits, 1u);

        // Also test a totally dead 64 KiB block (block 2 = sectors 256..383).
        srcReader->setMemoryFaultRange(256, 128);
        const auto deadBlk = vol.read(2u * 65536u, 65536u);
        ASSERT_EQ(deadBlk.size(), 65536u);
        const std::vector<uint8_t> allZero(65536u, 0u);
        EXPECT_EQ(deadBlk, allZero);
        const auto st3 = vol.stats();
        EXPECT_EQ(st3.badBlocks, 1u);

        ASSERT_TRUE(vol.flushMap());
    }

    // Verify ddrescue .map records exact 512B bad sector in block 0 (not 64 KiB!).
    {
        RescueMap dd;
        ASSERT_TRUE(RescueMap::load(ddMapPath, dd));
        EXPECT_EQ(dd.bytesWith(RescueMap::Status::Finished), 127ull * 512ull);
        EXPECT_EQ(dd.bytesWith(RescueMap::Status::BadSector), 512ull + 65536ull);
    }

    // Reopen from v2 .rtmap: Partial block 0 must serve all 127 healthy sectors from
    // cache with zero source reads!
    {
        RuntimeImageVolume resumed(srcReader, cachePath, 65536u);
        const auto got = resumed.read(0, 65536);
        EXPECT_EQ(got, expectedBlock0);
        const auto st = resumed.stats();
        EXPECT_EQ(st.sourceReads, 0u);
        EXPECT_EQ(st.cacheHits, 1u);
        EXPECT_EQ(st.partialBlocks, 1u);
        EXPECT_EQ(st.badBlocks, 1u);
    }

    std::filesystem::remove(cachePath);
    std::filesystem::remove(rtMapPath);
    std::filesystem::remove(ddMapPath);
}

// RuntimeImageVolume (b): periodic crash-safe .rtmap + .map persistence triggers
// automatically BEFORE destruction (after 256 newly cached blocks).
TEST(DiskImagerMultipass, RuntimeImageVolumePeriodicCrashSafeFlushBeforeDestruction) {
    constexpr uint32_t kBlk = 4096u;
    constexpr size_t kBlocks = 300u; // > 256 default periodic flush threshold
    const auto raw = makeVolume((kBlocks * kBlk) / 512u);

    auto srcReader = std::make_shared<DiskReader>();
    srcReader->attachMemoryVolume(std::vector<uint8_t>(raw), 512u);

    const std::string cachePath = bytebackTestTemp("bb_rt_autoflush", ".img").string();
    const std::string rtMapPath = cachePath + ".rtmap";
    const std::string ddMapPath = cachePath + ".map";
    const std::string crashCopyPath = bytebackTestTemp("bb_rt_crashcopy", ".img").string();
    const std::string crashCopyRt = crashCopyPath + ".rtmap";
    const std::string crashCopyDd = crashCopyPath + ".map";

    auto cleanup = [&]() {
        std::error_code ec;
        std::filesystem::remove(cachePath, ec);
        std::filesystem::remove(rtMapPath, ec);
        std::filesystem::remove(ddMapPath, ec);
        std::filesystem::remove(crashCopyPath, ec);
        std::filesystem::remove(crashCopyRt, ec);
        std::filesystem::remove(crashCopyDd, ec);
    };
    cleanup();

    {
        RuntimeImageVolume vol(srcReader, cachePath, kBlk);
        // Before 256 blocks, no flush has happened yet.
        EXPECT_FALSE(std::filesystem::exists(rtMapPath));

        // Read 260 blocks without calling flushMap() or destroying `vol`.
        const auto data = vol.read(0, 260u * kBlk);
        ASSERT_EQ(data.size(), 260u * kBlk);
        EXPECT_EQ(std::memcmp(data.data(), raw.data(), 260u * kBlk), 0);

        // Crash-durable .rtmap and .map must already be persisted atomically!
        ASSERT_TRUE(std::filesystem::exists(rtMapPath));
        ASSERT_TRUE(std::filesystem::exists(ddMapPath));
        EXPECT_FALSE(std::filesystem::exists(rtMapPath + ".tmp"));
        EXPECT_FALSE(std::filesystem::exists(ddMapPath + ".tmp"));

        // Snapshot files while `vol` is still open (simulating sudden power loss).
        std::filesystem::copy_file(cachePath, crashCopyPath,
                                   std::filesystem::copy_options::overwrite_existing);
        std::filesystem::copy_file(rtMapPath, crashCopyRt,
                                   std::filesystem::copy_options::overwrite_existing);

        RuntimeImageVolume recovered(srcReader, crashCopyPath, kBlk);
        const auto st = recovered.stats();
        EXPECT_GE(st.goodBlocks, 256u);
        const auto check = recovered.read(0, 256u * kBlk);
        ASSERT_EQ(check.size(), 256u * kBlk);
        EXPECT_EQ(std::memcmp(check.data(), raw.data(), 256u * kBlk), 0);
        EXPECT_EQ(recovered.stats().sourceReads, 0u)
            << "all 256 blocks persisted before crash must hit local cache";
    }

    cleanup();
}

// RuntimeImageVolume (c): 16 TiB sparse virtual volume (> old 8 TiB cap) opens,
// caches at offset 0 and 12 TiB with tiny RAM (only 2 state pages allocated!),
// persists tiny sparse v2 .rtmap, resumes cleanly, and handles legacy v1 / corrupt maps.
TEST(DiskImagerMultipass, RuntimeImageVolumeSparse16TiBAndLegacyV1Compat) {
    constexpr uint64_t k16TiB = 16ull << 40;
    constexpr uint64_t k12TiB = 12ull << 40;
    constexpr uint32_t kBlk = 65536u;

    auto sparseVol = std::make_shared<SparseSyntheticVolume>(k16TiB);
    auto srcReader = std::make_shared<DiskReader>();
    srcReader->setRaidBackend(sparseVol);

    const std::string cachePath = bytebackTestTemp("bb_rt_16tib", ".img").string();
    const std::string rtMapPath = cachePath + ".rtmap";
    const std::string ddMapPath = cachePath + ".map";
    std::filesystem::remove(cachePath);
    std::filesystem::remove(rtMapPath);
    std::filesystem::remove(ddMapPath);

    {
        RuntimeImageVolume vol(srcReader, cachePath, kBlk);
        ASSERT_EQ(vol.capacity(), k16TiB);
        EXPECT_EQ(vol.stats().totalBlocks, k16TiB / kBlk);
        EXPECT_EQ(vol.stats().allocatedStatePages, 0u);

        // Read block 0 and block at 12 TiB (far past the old 8 TiB limit).
        const auto b0 = vol.readAt(0u, kBlk);
        const auto bHigh = vol.readAt(k12TiB, kBlk);
        ASSERT_EQ(b0.size(), kBlk);
        ASSERT_EQ(bHigh.size(), kBlk);
        for (size_t i = 0; i < kBlk; ++i) {
            ASSERT_EQ(b0[i], SparseSyntheticVolume::patternByte(i));
            ASSERT_EQ(bHigh[i], SparseSyntheticVolume::patternByte(k12TiB + i));
        }

        const auto st = vol.stats();
        EXPECT_EQ(st.goodBlocks, 2u);
        EXPECT_EQ(st.sourceReads, 2u);
        EXPECT_EQ(st.allocatedStatePages, 2u)
            << "2-level sparse page table must allocate only 2 leaf pages for a 16 TiB volume";

        ASSERT_TRUE(vol.flushMap());
        // Sparse v2 .rtmap for 2 touched pages is ~8 KiB, NOT 256 MiB!
        EXPECT_LT(std::filesystem::file_size(rtMapPath), 32768u);

        RescueMap dd;
        ASSERT_TRUE(RescueMap::load(ddMapPath, dd));
        EXPECT_EQ(dd.bytesWith(RescueMap::Status::Finished), 2ull * kBlk);
    }

    // Reopen 16 TiB sparse cache and verify zero source reads on cached 0 & 12 TiB blocks.
    {
        RuntimeImageVolume resumed(srcReader, cachePath, kBlk);
        const auto b0 = resumed.readAt(0u, kBlk);
        const auto bHigh = resumed.readAt(k12TiB, kBlk);
        ASSERT_EQ(b0.size(), kBlk);
        ASSERT_EQ(bHigh.size(), kBlk);
        for (size_t i = 0; i < kBlk; ++i) {
            ASSERT_EQ(b0[i], SparseSyntheticVolume::patternByte(i));
            ASSERT_EQ(bHigh[i], SparseSyntheticVolume::patternByte(k12TiB + i));
        }
        const auto st = resumed.stats();
        EXPECT_EQ(st.sourceReads, 0u);
        EXPECT_EQ(st.cacheHits, 2u);
        EXPECT_EQ(st.goodBlocks, 2u);
        EXPECT_EQ(st.allocatedStatePages, 2u);
    }

    std::filesystem::remove(cachePath);
    std::filesystem::remove(rtMapPath);
    std::filesystem::remove(ddMapPath);

    // Legacy v1 ("BBRTIMG1") backward-compatibility + corrupt v2 rejection.
    const auto rawSmall = makeVolume(512); // 256 KiB = 4 blocks of 64 KiB
    auto smallReader = std::make_shared<DiskReader>();
    smallReader->attachMemoryVolume(std::vector<uint8_t>(rawSmall), 512u);

    const std::string v1Path = bytebackTestTemp("bb_rt_v1compat", ".img").string();
    const std::string v1Map = v1Path + ".rtmap";
    const std::string v1Dd = v1Path + ".map";
    std::filesystem::remove(v1Path);
    std::filesystem::remove(v1Map);
    std::filesystem::remove(v1Dd);

    {
        // Seed cache image bytes for block 0.
        std::ofstream img(v1Path, std::ios::binary | std::ios::trunc);
        img.write(reinterpret_cast<const char*>(rawSmall.data()),
                  static_cast<std::streamsize>(rawSmall.size()));
    }
    {
        // Write a real legacy v1 ("BBRTIMG1") header + 4-byte flat bitmap [Good, Bad, Untried, Untried].
        uint8_t hdr[24]{};
        std::memcpy(hdr, "BBRTIMG1", 8);
        const uint64_t sz = rawSmall.size();
        for (int i = 0; i < 8; ++i) hdr[8 + i] = static_cast<uint8_t>((sz >> (8 * i)) & 0xFFu);
        hdr[16] = 0x00; hdr[17] = 0x00; hdr[18] = 0x01; hdr[19] = 0x00; // 65536 LE
        const uint8_t states[4] = {1u, 2u, 0u, 0u};
        std::ofstream mf(v1Map, std::ios::binary | std::ios::trunc);
        mf.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
        mf.write(reinterpret_cast<const char*>(states), sizeof(states));
    }
    {
        RuntimeImageVolume loadedV1(smallReader, v1Path, 65536u);
        const auto st = loadedV1.stats();
        EXPECT_EQ(st.goodBlocks, 1u);
        EXPECT_EQ(st.badBlocks, 1u);
        const auto b0 = loadedV1.read(0, 65536u);
        EXPECT_EQ(std::memcmp(b0.data(), rawSmall.data(), 65536u), 0);
        EXPECT_EQ(loadedV1.stats().sourceReads, 0u);
    }

    // Corrupt v2 header (truncated after magic) must be safely ignored without crashing.
    {
        std::ofstream badMf(v1Map, std::ios::binary | std::ios::trunc);
        badMf.write("BBRTIMG2\x00\x00\x00\x00", 12);
    }
    {
        RuntimeImageVolume afterCorrupt(smallReader, v1Path, 65536u);
        EXPECT_EQ(afterCorrupt.stats().goodBlocks, 0u);
        EXPECT_EQ(afterCorrupt.stats().badBlocks, 0u);
    }

    std::filesystem::remove(v1Path);
    std::filesystem::remove(v1Map);
    std::filesystem::remove(v1Dd);
}

// RuntimeImageVolume concurrency: cached Good-block reads must NOT block behind
// a slow physical source read executing concurrently on a different block.
TEST(DiskImagerMultipass, RuntimeImageVolumeConcurrentCacheHitsAvoidConvoy) {
    constexpr uint32_t kBlk = 65536u;
    const auto raw = makeVolume((2u * kBlk) / 512u); // 2 blocks: block 0 fast, block 1 slow (180 ms)
    auto latVol = std::make_shared<LatencyInjectedVolume>(
        raw, std::vector<LatencyInjectedVolume::Zone>{{kBlk, 2u * kBlk, 180u}});
    auto srcReader = std::make_shared<DiskReader>();
    srcReader->setRaidBackend(latVol);

    const std::string cachePath = bytebackTestTemp("bb_rt_convoy", ".img").string();
    const std::string rtMapPath = cachePath + ".rtmap";
    const std::string ddMapPath = cachePath + ".map";
    std::filesystem::remove(cachePath);
    std::filesystem::remove(rtMapPath);
    std::filesystem::remove(ddMapPath);

    {
        RuntimeImageVolume vol(srcReader, cachePath, kBlk);
        // Pre-warm block 0 into local cache.
        const auto warm = vol.read(0, kBlk);
        ASSERT_EQ(warm.size(), kBlk);
        ASSERT_EQ(std::memcmp(warm.data(), raw.data(), kBlk), 0);

        // Start a slow uncached read on block 1 in a background thread.
        std::vector<uint8_t> slowOut;
        std::thread slowReader([&]() {
            slowOut = vol.read(kBlk, kBlk);
        });

        // Give slowReader a head start to enter the 180 ms source read on block 1.
        std::this_thread::sleep_for(std::chrono::milliseconds(25));

        // 20 concurrent cache-hit reads of block 0 must complete immediately,
        // NOT waiting for block 1's 180 ms source read!
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 20; ++i) {
            const auto hit = vol.read(0, kBlk);
            ASSERT_EQ(hit.size(), kBlk);
            ASSERT_EQ(std::memcmp(hit.data(), raw.data(), kBlk), 0);
        }
        const auto hitElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();

        slowReader.join();
        EXPECT_LT(hitElapsedMs, 100)
            << "cached Good-block reads must not convoy behind a slow read on another block";
        ASSERT_EQ(slowOut.size(), kBlk);
        EXPECT_EQ(std::memcmp(slowOut.data(), raw.data() + kBlk, kBlk), 0);
    }

    std::filesystem::remove(cachePath);
    std::filesystem::remove(rtMapPath);
    std::filesystem::remove(ddMapPath);
}

} // namespace
