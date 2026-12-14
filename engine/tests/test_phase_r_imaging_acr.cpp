#include <gtest/gtest.h>

#include "byteback_api.h"
#include "byteback_io.h"
#include "carver/structural_parsers.h"
#include "carver/video_reconstructor.h"
#include "imager/thermal_guard.h"
#include "io/aff4_source.h"
#include "io/io_error_policy.h"
#include "io/runtime_image_volume.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

std::filesystem::path tempTestDir(const std::string& tag) {
    auto p = std::filesystem::temp_directory_path() / ("bb_phase_r_" + tag);
    std::error_code ec;
    std::filesystem::remove_all(p, ec);
    std::filesystem::create_directories(p, ec);
    return p;
}

void appendBe32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}

void appendNal(std::vector<uint8_t>& v, uint8_t hdr, uint32_t payloadLen, uint8_t fill) {
    appendBe32(v, payloadLen + 1);
    v.push_back(hdr);
    v.insert(v.end(), payloadLen, fill);
}

} // namespace

TEST(PhaseRImagingAcr, RuntimeImageVolumeCachesOnceAndResumesMap) {
    const auto dir = tempTestDir("runtime_img");
    const auto srcPath = dir / "source.raw";
    const auto cachePath = dir / "runtime_cache.dd";

    std::vector<uint8_t> raw(256u * 1024u);
    for (size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<uint8_t>((i * 131u + 17u) & 0xFFu);
    }
    {
        std::ofstream out(srcPath, std::ios::binary);
        out.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
    }

    auto srcReader = std::make_shared<byteback::DiskReader>();
    ASSERT_TRUE(srcReader->attachEvidenceImage(srcPath.string()));

    {
        byteback::RuntimeImageVolume vol(srcReader, cachePath.string(), 65536u);
        ASSERT_EQ(vol.capacity(), raw.size());

        // First read pulls from source (block 0 and block 1).
        const auto a1 = vol.read(0, 70000);
        ASSERT_EQ(a1.size(), 70000u);
        EXPECT_EQ(std::memcmp(a1.data(), raw.data(), 70000u), 0);
        const auto s1 = vol.stats();
        EXPECT_EQ(s1.sourceReads, 2u);
        EXPECT_EQ(s1.goodBlocks, 2u);
        EXPECT_EQ(s1.cacheHits, 0u);

        // Second read of overlapping region hits local sparse cache, zero source reads!
        const auto a2 = vol.read(4096, 65536);
        ASSERT_EQ(a2.size(), 65536u);
        EXPECT_EQ(std::memcmp(a2.data(), raw.data() + 4096, 65536u), 0);
        const auto s2 = vol.stats();
        EXPECT_EQ(s2.sourceReads, 2u);
        EXPECT_GE(s2.cacheHits, 2u);

        ASSERT_TRUE(vol.flushMap());
        EXPECT_TRUE(std::filesystem::exists(cachePath.string() + ".rtmap"));
        EXPECT_TRUE(std::filesystem::exists(cachePath.string() + ".map"));
    }

    // Re-opening resumes previously cached blocks without re-reading the source.
    {
        byteback::RuntimeImageVolume resumed(srcReader, cachePath.string(), 65536u);
        const auto b = resumed.read(0, 65536);
        ASSERT_EQ(b.size(), 65536u);
        EXPECT_EQ(std::memcmp(b.data(), raw.data(), 65536u), 0);
        const auto st = resumed.stats();
        EXPECT_EQ(st.sourceReads, 0u);
        EXPECT_EQ(st.cacheHits, 1u);
        EXPECT_EQ(st.goodBlocks, 2u);
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseRImagingAcr, ThermalGuardPausesAndResumesAfterCooldown) {
    std::atomic<int> fakeTemp{62};
    std::atomic<bool> running{true};

    byteback::ThermalGuard guard(/*maxTempC=*/55, /*cooldownDeltaC=*/5,
                                 /*pollIntervalMs=*/0u, /*sleepStepMs=*/5u);
    int polls = 0;
    guard.setProbeForTest([&]() {
        ++polls;
        if (polls >= 3) fakeTemp.store(49); // cools below 55 - 5 = 50 C
        return fakeTemp.load();
    });

    EXPECT_TRUE(guard.waitIfOverheated(running));
    EXPECT_EQ(guard.pauseCount(), 1u);
    EXPECT_FALSE(guard.isThermalPaused());
    EXPECT_EQ(guard.lastTempC(), 49);

    // Cancellation interrupts an overheated wait promptly.
    std::atomic<bool> cancelFlag{false};
    byteback::ThermalGuard guard2(55, 5, 0u, 5u);
    guard2.setProbeForTest([&]() {
        cancelFlag.store(true);
        return 70;
    });
    EXPECT_FALSE(guard2.waitIfOverheatedUntilCancelled(cancelFlag));
    EXPECT_EQ(guard2.pauseCount(), 1u);
}

TEST(PhaseRImagingAcr, IoErrorPolicySkipAndRetryConfig) {
    const uint32_t codes[2] = {23u, 1117u}; // ERROR_CRC, ERROR_IO_DEVICE
    ASSERT_EQ(bb_set_io_error_policy(codes, 2, 1u), 0);
    EXPECT_TRUE(byteback::io_policy::shouldSkipErrorCode(23u));
    EXPECT_TRUE(byteback::io_policy::shouldSkipErrorCode(1117u));
    EXPECT_FALSE(byteback::io_policy::shouldSkipErrorCode(5u));
    EXPECT_EQ(byteback::io_policy::maxErrorRetries(), 1u);

    // Reset back to clean default so no other test is affected.
    ASSERT_EQ(bb_set_io_error_policy(nullptr, 0, 2u), 0);
    EXPECT_FALSE(byteback::io_policy::shouldSkipErrorCode(23u));
}

TEST(PhaseRImagingAcr, Aff4WriteDetectAndDiskReaderRoundtrip) {
    const auto dir = tempTestDir("aff4");
    const auto aff4Path = dir / "evidence.aff4";

    std::vector<uint8_t> payload(100u * 1024u);
    for (size_t i = 0; i < payload.size(); ++i) {
        // Semi-compressible deterministic pattern spanning multiple 32 KiB chunks.
        payload[i] = static_cast<uint8_t>(((i / 16u) ^ (i & 7u)) & 0xFFu);
    }

    std::string err;
    ASSERT_TRUE(byteback::aff4::writeAff4ImageFromBuffer(
        payload.data(), payload.size(), aff4Path.string(), "UnitCase", err, 32768u)) << err;
    EXPECT_TRUE(byteback::aff4::isAff4File(aff4Path.string()));

    // Direct ByteSource verification.
    auto src = byteback::aff4::openAff4ByteSource(aff4Path.string(), err);
    ASSERT_NE(src, nullptr) << err;
    EXPECT_EQ(src->size(), payload.size());
    std::vector<uint8_t> crossChunk(40000u);
    ASSERT_TRUE(src->read(20000u, crossChunk.data(), crossChunk.size()));
    EXPECT_EQ(std::memcmp(crossChunk.data(), payload.data() + 20000u, crossChunk.size()), 0);

    // End-to-end DiskReader auto-detection via attachEvidenceImage.
    byteback::DiskReader reader;
    ASSERT_TRUE(reader.attachEvidenceImage(aff4Path.string()));
    EXPECT_EQ(reader.getDiskSize(), payload.size());
    std::vector<uint8_t> secBuf(2048u);
    const auto rr = reader.readSectors(63u * 512u, 2048u, secBuf.data()); // straddles chunk 0 -> chunk 1 boundary!
    ASSERT_TRUE(rr.success) << rr.error;
    ASSERT_EQ(rr.bytesRead, 2048u);
    EXPECT_EQ(std::memcmp(secBuf.data(), payload.data() + 63u * 512u, 2048u), 0);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseRImagingAcr, AcrCameraProfilesInsta360TrailerAndMoovlessFragmentedVideo) {
    using namespace byteback::carver;

    // 1. Camera profile detection
    const std::vector<uint8_t> sonyHdr = {'f','t','y','p','X','A','V','C',0,0,0,0,'m','p','4','2'};
    EXPECT_EQ(detectCameraProfile(sonyHdr.data(), sonyHdr.size()), CameraProfile::SonyXavc);
    const std::vector<uint8_t> canonHdr = {'f','t','y','p','c','r','x',' ',0,0,0,0,'i','s','o','m'};
    EXPECT_EQ(detectCameraProfile(canonHdr.data(), canonHdr.size()), CameraProfile::CanonCrm);
    const std::vector<uint8_t> goproHdr = {'u','d','t','a','g','p','m','d',0,0,0,0,1,2,3,4};
    EXPECT_EQ(detectCameraProfile(goproHdr.data(), goproHdr.size()), CameraProfile::GoPro);

    // 2. Insta360 gyro trailer preservation
    std::vector<uint8_t> instaTail(64, 0xAA);
    static constexpr uint8_t kInstaMagic[16] = {
        0x8d, 0xb4, 0x2d, 0x69, 0x4c, 0xcc, 0x41, 0x87,
        0x90, 0xed, 0xff, 0x43, 0x9f, 0xe0, 0x26, 0xbf
    };
    std::memcpy(instaTail.data() + 48, kInstaMagic, 16);
    EXPECT_EQ(detectCameraProfile(instaTail.data(), instaTail.size()), CameraProfile::Insta360Insv);

    // 3. Moovless fragmented AVC reconstruction across 3 non-contiguous clusters (split NAL!)
    std::vector<uint8_t> fullStream;
    appendNal(fullStream, 0x65, 900, 0x11); // IDR keyframe
    appendNal(fullStream, 0x41, 800, 0x22); // P-frame spanning cluster 0 -> cluster 1
    appendNal(fullStream, 0x41, 600, 0x33); // P-frame in cluster 1 -> cluster 2

    ASSERT_GT(fullStream.size(), 1600u);
    std::vector<uint8_t> c0(fullStream.begin(), fullStream.begin() + 1100);
    std::vector<uint8_t> c1(fullStream.begin() + 1100, fullStream.begin() + 1900);
    std::vector<uint8_t> c2(fullStream.begin() + 1900, fullStream.end());
    std::vector<uint8_t> noiseCluster(1024, 0xDE); // distractor non-video cluster

    // Feed out-of-order clusters: {noise, c2, c0, c1}
    CodecProfile donor;
    donor.codec = CodecProfile::Avc;
    donor.width = 1920;
    donor.height = 1080;
    donor.timescale = 90000;
    donor.frameDuration = 3000;
    appendNal(donor.spsPps, 0x67, 10, 0x42);
    appendNal(donor.spsPps, 0x68, 4, 0x43);

    auto movie = reconstructMoovlessFragmentedVideo(
        {noiseCluster, c2, c0, c1}, /*hevc=*/false, CameraProfile::SonyXavc, &donor);
    ASSERT_FALSE(movie.empty());

    // Validate resulting MP4 structure and frame extraction!
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > movie.size()) return false;
        std::memcpy(out, movie.data() + off, len);
        return true;
    };
    const auto parsed = parseIsobmffBounded(movie.data(), movie.size(), 0, movie.size(), readAt);
    ASSERT_TRUE(parsed.valid);
    EXPECT_GE(parsed.confidence, 90);

    VideoReconstructor vr;
    EXPECT_FALSE(vr.extractFrameBytes(movie, 0).empty());
    EXPECT_FALSE(vr.extractFrameBytes(movie, 1).empty());
    EXPECT_FALSE(vr.extractFrameBytes(movie, 2).empty());

    const size_t beforeTrailer = movie.size();
    ASSERT_TRUE(preserveInsta360Trailer(instaTail.data(), instaTail.size(), movie));
    EXPECT_GT(movie.size(), beforeTrailer);
}
