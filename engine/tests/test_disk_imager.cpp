// DiskImager over a memory volume: RAW byte-for-byte output + MD5, EWF
// with digest section, bad-read zero-fill accounting, and stop semantics.
#include "byteback_imager.h"
#include "byteback_api.h"
#include "fs/partition_scanner.h"
#include "byteback_io.h"
#include "crypto/byteback_md5.h"
#include "imager/ewf_reader.h"
#include "fs/virtual_raid.h"
#include "fixtures/volume_fixtures.h"
#include "test_temp_path.h"
#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <thread>

using namespace byteback;

namespace {

std::vector<uint8_t> makeVolume(size_t sectors, uint8_t seed) {
    std::vector<uint8_t> v(sectors * 512);
    uint8_t x = seed;
    for (auto& b : v) b = x = static_cast<uint8_t>(x * 31 + 7);
    return v;
}

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
}

void writeRaw(const std::string& path, const std::vector<uint8_t>& v) {
    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    o.write(reinterpret_cast<const char*>(v.data()), static_cast<std::streamsize>(v.size()));
}

// Cancel a RAW run right after the first chunk (deterministic 512 KiB point).
void cancelAfterFirstChunk(DiskReader& reader, const std::string& dest) {
    DiskImager imager;
    imager.setChunkSectorsForTest(1024);
    std::atomic<bool> finished{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) finished = true;
        else imager.requestStop();
    }, ImageFormat::Raw);
    for (int i = 0; i < 400 && !finished; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager.stopImaging();
    ASSERT_TRUE(finished.load());
    ASSERT_TRUE(std::filesystem::exists(dest + ".part"));
    ASSERT_TRUE(std::filesystem::exists(dest + ".part.json"));
}

// Run a RAW imaging job to completion on dest.
void runToCompletion(DiskReader& reader, const std::string& dest) {
    DiskImager imager;
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 600 && !done; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager.stopImaging();
    ASSERT_TRUE(done.load());
}

// Test-local base64 (mirrors the sidecar encoding).
std::string b64Test(const uint8_t* data, size_t len) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t v = (data[i] << 16) | (i + 1 < len ? data[i + 1] << 8 : 0) |
                           (i + 2 < len ? data[i + 2] : 0);
        out.push_back(T[(v >> 18) & 63]);
        out.push_back(T[(v >> 12) & 63]);
        out.push_back(i + 1 < len ? T[(v >> 6) & 63] : '=');
        out.push_back(i + 2 < len ? T[v & 63] : '=');
    }
    return out;
}

// Serialize a forged Md5State exactly like disk_imager does (92 bytes LE):
// state[4], count, buffer[64], bufLen.
std::string forgedStateBlob(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t s3,
                            uint64_t count, uint32_t bufLen) {
    std::vector<uint8_t> blob(92, 0);
    const uint32_t states[4] = {s0, s1, s2, s3};
    size_t o = 0;
    for (int i = 0; i < 4; ++i)
        for (int b = 0; b < 4; ++b) blob[o++] = static_cast<uint8_t>(states[i] >> (8 * b));
    for (int b = 0; b < 8; ++b) blob[o++] = static_cast<uint8_t>(count >> (8 * b));
    o += 64; // buffer stays zero
    for (int b = 0; b < 4; ++b) blob[o++] = static_cast<uint8_t>(bufLen >> (8 * b));
    return b64Test(blob.data(), blob.size());
}

// Forge a sidecar with verbatim field values (doneBytesVerbatim lets a test
// write negative/non-numeric junk the way a hostile file would).
void forgeSidecar(const std::string& sidePath, const std::string& sourceKey,
                  const std::string& totalBytesVerbatim,
                  const std::string& doneBytesVerbatim,
                  const std::string& md5StateB64) {
    std::ofstream s(sidePath, std::ios::binary | std::ios::trunc);
    s << "{\n  \"format\": \"raw\",\n"
      << "  \"sourceKey\": \"" << sourceKey << "\",\n"
      << "  \"totalBytes\": " << totalBytesVerbatim << ",\n"
      << "  \"doneBytes\": " << doneBytesVerbatim << ",\n"
      << "  \"sectorSize\": 512,\n"
      << "  \"md5StateVersion\": 1,\n"
      << "  \"md5StateBase64\": \"" << md5StateB64 << "\",\n"
      << "  \"appVersion\": \"byteback-native-1\"\n}\n";
    ASSERT_TRUE(s.good());
}

} // namespace

TEST(DiskImagerTest, RawImageMatchesSourceAndMd5) {
    const auto vol = makeVolume(64, 0x11);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));

    const std::string dest = bytebackTestTemp("bb_img_test", ".raw").string();
    DiskImager imager;
    std::atomic<bool> done{false};
    std::string md5AtEnd;
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) { done = true; }
    }, ImageFormat::Raw);
    for (int i = 0; i < 200 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load());

    std::ifstream in(dest, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    EXPECT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol);

    crypto::Md5 md5;
    md5.update(vol.data(), vol.size());
    EXPECT_EQ(imager.lastImageMd5(), md5.finalHex());
    std::filesystem::remove(dest);
}

// current == total is the "finished" signal: the bridge releases its JS
// callback and the disk-busy token on it and reports the MD5. It must come
// exactly once, after the image is final — not also after the last chunk.
TEST(DiskImagerTest, CompletionTickArrivesOnceAfterImageIsFinal) {
    const auto vol = makeVolume(64, 0x22);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));

    const std::string dest = bytebackTestTemp("bb_img_tick", ".raw").string();
    DiskImager imager;
    std::atomic<int> completionTicks{0};
    std::atomic<bool> md5Missing{false};
    std::atomic<bool> fileMissing{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (total == 0 || cur < total) return;
        ++completionTicks;
        if (imager.lastImageMd5().empty()) md5Missing = true;
        if (!std::filesystem::exists(dest)) fileMissing = true; // .part not promoted yet
    }, ImageFormat::Raw);
    for (int i = 0; i < 200 && completionTicks == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();

    EXPECT_EQ(completionTicks.load(), 1);
    EXPECT_FALSE(md5Missing.load());
    EXPECT_FALSE(fileMissing.load());
    std::filesystem::remove(dest);
}

TEST(DiskImagerTest, RawImageWritesUtf8DestDir) {
    const auto vol = makeVolume(8, 0x5A);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));

    auto dir = std::filesystem::temp_directory_path() /
               std::filesystem::u8path(u8"byteback_\u00c7\u0131k\u0131\u015f");
    dir += "_";
    dir += std::to_string(bytebackTestPid());
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::string dest = (dir / "disk.dd").u8string();
    DiskImager imager;
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 200 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load());
    const auto outPath = dir / "disk.dd";
    ASSERT_TRUE(std::filesystem::exists(outPath));
    EXPECT_EQ(std::filesystem::file_size(outPath), vol.size());
    std::filesystem::remove_all(dir);
}

TEST(DiskImagerTest, ImagesEvidenceFileToRawClone) {
    const auto vol = makeVolume(8, 0xA5);
    const std::string src = bytebackTestTemp("byteback_img_src", ".img").u8string();
    const std::string dest = bytebackTestTemp("byteback_img_clone", ".dd").u8string();
    std::filesystem::remove(src);
    std::filesystem::remove(dest);
    writeRaw(src, vol);

    DiskImager imager;
    std::atomic<bool> done{false};
    std::atomic<bool> failed{false};
    imager.startImaging(-2, dest, [&](uint64_t cur, uint64_t total) {
        if (total == 0) failed = true;
        if (cur == total && total > 0) done = true;
    }, ImageFormat::Raw, {}, src);
    for (int i = 0; i < 400 && !done && !failed; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load()) << "failed=" << failed.load();
    EXPECT_EQ(readFile(dest), vol);
    std::filesystem::remove(src);
    std::filesystem::remove(dest);
}

TEST(DiskImagerTest, EwfImageCarriesDigestAndRereadsIdentical) {
    const auto vol = makeVolume(32, 0x42);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));

    const std::string dest = bytebackTestTemp("bb_img_test", ".E01").string();
    DiskImager imager;
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Ewf);
    for (int i = 0; i < 200 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load());
    EXPECT_FALSE(imager.lastImageMd5().empty());

    // Round-trip through the reader: E01 bytes must match the source.
    DiskReader back;
    std::string err;
    ASSERT_TRUE(back.attachEwfImage(dest, &err)) << err;
    std::vector<uint8_t> out(vol.size());
    auto res = back.readSectors(0, static_cast<uint32_t>(vol.size()), out.data());
    ASSERT_TRUE(res.success);
    EXPECT_EQ(out, vol);
    back.detachImageBackend();
}

// Cancelled acquisition: the partial E01 must stay readable (tables written)
// but carry NO digest and NO MD5 — a truncated copy can never claim to be a
// verified image. requestStop from the first progress callback deterministically
// stops the run after chunk 1 (the loop re-checks the stop flag before chunk 2).
TEST(DiskImagerTest, CancelledEwfIsReadableButUnverified) {
    constexpr size_t kSectors = 131072; // 64 MiB = 4 x 16 MiB chunks
    const auto vol = makeVolume(kSectors, 0x33);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));

    const std::string dest = bytebackTestTemp("bb_img_cancel", ".E01").string();
    DiskImager imager;
    std::atomic<bool> finished{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) finished = true;
        else imager.requestStop(); // first chunk done -> cancel
    }, ImageFormat::Ewf);
    // Wait for the worker's completion tick before joining: a stopImaging()
    // from here could otherwise land before chunk 1 even starts.
    for (int i = 0; i < 400 && !finished; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager.stopImaging();
    ASSERT_TRUE(finished.load());

    EXPECT_TRUE(imager.lastImageMd5().empty());

    {
        DiskReader back;
        std::string err;
        ASSERT_TRUE(back.attachEwfImage(dest, &err)) << err;
        constexpr size_t kChunkBytes = 16u * 1024u * 1024u;
        std::vector<uint8_t> out(kChunkBytes);
        auto res = back.readSectors(0, kChunkBytes, out.data());
        ASSERT_TRUE(res.success);
        EXPECT_EQ(out, std::vector<uint8_t>(vol.begin(), vol.begin() + kChunkBytes));
        // The image ends where the cancel landed — no phantom bytes.
        EXPECT_FALSE(back.readSectors(kChunkBytes, 512, out.data()).success);
    }
    std::filesystem::remove(dest);
}

// CA-037: one bad sector used to zero-fill the entire 16MB chunk silently.
// The halving retry must zero only the actually-failed sectors and count
// each of them in badSectorReads().
TEST(DiskImagerTest, BadRegionZeroedGranularly) {
    constexpr size_t kSectors = 256;
    const auto vol = makeVolume(kSectors, 0x11);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));
    reader.setMemoryFaultRange(100, 4); // sectors 100..103 fail

    const std::string dest = bytebackTestTemp("bb_img_faults", ".raw").string();
    DiskImager imager;
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 400 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load());

    // Granular telemetry: exactly the failed sectors, not the whole chunk.
    EXPECT_EQ(imager.badSectorReads(), 4u);

    std::ifstream in(dest, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    ASSERT_EQ(out.size(), vol.size());

    // Bytes outside the fault range match the source.
    EXPECT_EQ(std::memcmp(out.data(), vol.data(), 100 * 512), 0);
    EXPECT_EQ(std::memcmp(out.data() + 104 * 512, vol.data() + 104 * 512, (kSectors - 104) * 512), 0);
    // The fault range itself is zero-filled in the image.
    EXPECT_EQ(out, [&] {
        std::vector<uint8_t> expected = vol;
        std::memset(expected.data() + 100 * 512, 0, 4 * 512);
        return expected;
    }());
    std::filesystem::remove(dest);
}

// Y4: after 8 consecutive fully-dead chunks the imager skips ahead instead
// of bisecting every dead sector. The skipped span is written as zeros and
// counted as failed — provable because this span held READABLE data.
TEST(DiskImagerTest, DeadChunksSkipAheadZeroesUnreadSpan) {
    constexpr uint32_t chunk = 64;
    constexpr size_t kSectors = chunk * 20; // 1280
    const auto vol = makeVolume(kSectors, 0x77);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));
    reader.setMemoryFaultRange(0, 8 * chunk); // exactly 8 dead chunks

    const std::string dest = bytebackTestTemp("bb_img_skip", ".raw").string();
    DiskImager imager;
    imager.setChunkSectorsForTest(chunk);
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 400 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load());

    // 8 chunks read-failed (512) + one skipped chunk (64). The skip span
    // was never actually faulted, so the trimming pass recovers it:
    // 576 counted → 64 tail-trimmed back → 512 remain bad.
    EXPECT_EQ(imager.badSectorReads(), 8 * static_cast<uint64_t>(chunk));

    std::ifstream in(dest, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    ASSERT_EQ(out.size(), vol.size());
    // Sectors 0..511 are zero (still faulted at trim time). 512..575 was
    // skipped-then-zeroed but the trim pass read it back — REAL data now.
    for (size_t s = 0; s < 8 * chunk; ++s)
        EXPECT_EQ(out[s * 512], 0) << "sector " << s;
    EXPECT_EQ(std::memcmp(out.data() + 8 * chunk * 512, vol.data() + 8 * chunk * 512,
                          (kSectors - 8 * chunk) * 512), 0);
    std::filesystem::remove(dest);
}

// Trimming pass: after the main run, the imager retries up to 64 sectors
// at each failed run's edges and patches recovered bytes into the .part.
// A flaky drive that reads on retry must yield real data, not zeros.
TEST(DiskImagerTest, TrimmingPassRecoversSkippedEdgeSectors) {
    constexpr uint32_t chunk = 64;
    constexpr size_t kSectors = chunk * 20; // 1280
    const auto vol = makeVolume(kSectors, 0x77);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));
    reader.setMemoryFaultRange(0, 8 * chunk); // 8 dead chunks → skip ahead

    const std::string dest = bytebackTestTemp("bb_img_trim", ".raw").string();
    DiskImager imager;
    imager.setChunkSectorsForTest(chunk);
    std::atomic<bool> done{false};
    std::atomic<bool> cleared{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (!cleared.load() && cur >= 9 * chunk) {
            // Dead span fully behind the cursor: the flaky drive "recovers"
            // so the trimming pass sees readable sectors.
            reader.setMemoryFaultRange(0, 0);
            cleared = true;
        }
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 400 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load());

    // Failed runs merge to {0,576}; head trim recovers 0..63, tail trim
    // 512..575 — 576 - 128 = 448 sectors remain bad.
    EXPECT_EQ(imager.badSectorReads(), 448u);

    std::ifstream in(dest, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    ASSERT_EQ(out.size(), vol.size());
    // Trimmed edges are REAL data now; only the still-dead middle is zero.
    EXPECT_EQ(std::memcmp(out.data(), vol.data(), 64 * 512), 0);
    for (size_t s = 64; s < 512; ++s) EXPECT_EQ(out[s * 512], 0) << "sector " << s;
    EXPECT_EQ(std::memcmp(out.data() + 512 * 512, vol.data() + 512 * 512,
                          (kSectors - 512) * 512), 0);
    std::filesystem::remove(dest);
}

// D3: sectors that failed during acquisition are carried into the E01's
// acquiry-error section and round-trip through EwfReader::acquiryErrors().
TEST(DiskImagerAcquiryErrors, FaultRangeLandsInEwfErrorSection) {
    constexpr size_t kSectors = 256;
    const auto vol = makeVolume(kSectors, 0x21);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));
    reader.setMemoryFaultRange(100, 4); // sectors 100..103 fail

    const std::string dest = bytebackTestTemp("bb_img_faults", ".E01").string();
    std::filesystem::remove(dest);
    DiskImager imager;
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Ewf);
    for (int i = 0; i < 400 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load());

    EwfReader back;
    std::string err;
    ASSERT_TRUE(back.open(dest, err)) << err;
    const auto& errs = back.acquiryErrors();
    ASSERT_EQ(errs.size(), 1u); // adjacent single-sector failures merge
    EXPECT_EQ(errs[0].first, 100u);
    EXPECT_EQ(errs[0].second, 4u);
    // The digest still covers the zero-filled image content.
    EXPECT_FALSE(back.md5Hex().empty());
    back.close(); // release the file handle before the Windows remove
    std::filesystem::remove(dest);
}

// ---------------------------------------------------------------------------
// B2/B3: RAW imaging resume via <dest>.part + <dest>.part.json.
// ---------------------------------------------------------------------------

// Cancel mid-image, then resume: the final file must be byte-exact with the
// source and the resumed run's MD5 must equal the one-shot digest. The
// .part/.sidecar pair is the resume point after cancel and must be gone after
// success.
TEST(DiskImagerResume, CancelThenResumeProducesByteExactImage) {
    constexpr size_t kSectors = 8192; // 4 MiB source
    const auto vol = makeVolume(kSectors, 0x77);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));

    const std::string dest = bytebackTestTemp("bb_resume", ".raw").string();
    const std::string part = dest + ".part";
    const std::string side = dest + ".part.json";
    std::filesystem::remove(dest);
    std::filesystem::remove(part);
    std::filesystem::remove(side);

    DiskImager imager;
    imager.setChunkSectorsForTest(1024); // 512 KiB chunks: deterministic cancel point
    std::atomic<bool> finished{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) finished = true;
        else imager.requestStop(); // first chunk done -> cancel after ~512 KiB
    }, ImageFormat::Raw);
    for (int i = 0; i < 400 && !finished; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager.stopImaging();
    ASSERT_TRUE(finished.load());
    EXPECT_TRUE(imager.lastImageMd5().empty()); // cancelled run is unverified

    // Resume point kept: .part holds the first chunk, sidecar present, the
    // destination itself does not exist yet.
    ASSERT_TRUE(std::filesystem::exists(part));
    ASSERT_TRUE(std::filesystem::exists(side));
    EXPECT_FALSE(std::filesystem::exists(dest));
    EXPECT_EQ(std::filesystem::file_size(part), 1024ull * 512ull);

    // Second run resumes from the sidecar and completes.
    DiskImager imager2;
    imager2.setChunkSectorsForTest(1024);
    std::atomic<bool> done{false};
    imager2.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 600 && !done; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager2.stopImaging();
    ASSERT_TRUE(done.load());

    std::ifstream in(dest, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol); // byte-exact across the resume seam
    crypto::Md5 md5;
    md5.update(vol.data(), vol.size());
    EXPECT_EQ(imager2.lastImageMd5(), md5.finalHex());

    // Success cleans up the resume bookkeeping.
    EXPECT_FALSE(std::filesystem::exists(part));
    EXPECT_FALSE(std::filesystem::exists(side));
    std::filesystem::remove(dest);
}

// Forensic rule probe: the sidecar's sourceKey for memory volumes is
// "memory:<size>" — geometry only. Imaging a DIFFERENT source of the same size
// onto the same destination must NOT resume (that would stitch source A's
// prefix onto source B's tail and report a digest over the hybrid). It must
// restart fresh and produce source B, byte-exact.
TEST(DiskImagerResume, SameSizeDifferentSourceSidecarStartsFresh) {
    constexpr size_t kSectors = 8192; // 4 MiB both — sizes collide by design
    const auto volA = makeVolume(kSectors, 0x77);
    const auto volB = makeVolume(kSectors, 0x5C); // different content, same size

    const std::string dest = bytebackTestTemp("bb_resume_swap", ".raw").string();
    const std::string part = dest + ".part";
    const std::string side = dest + ".part.json";
    std::filesystem::remove(dest);
    std::filesystem::remove(part);
    std::filesystem::remove(side);

    // Run 1: source A, cancelled after the first chunk.
    {
        std::vector<uint8_t> copyA = volA;
        DiskReader readerA;
        readerA.attachMemoryVolume(std::move(copyA));
        DiskImager imager;
        imager.setChunkSectorsForTest(1024);
        std::atomic<bool> finished{false};
        imager.startImagingFromReader(readerA, dest, [&](uint64_t cur, uint64_t total) {
            if (cur == total) finished = true;
            else imager.requestStop();
        }, ImageFormat::Raw);
        for (int i = 0; i < 400 && !finished; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        imager.stopImaging();
        ASSERT_TRUE(finished.load());
        ASSERT_TRUE(std::filesystem::exists(part));
        ASSERT_TRUE(std::filesystem::exists(side));
    }

    // Run 2: source B (same size, different bytes) onto the SAME destination.
    std::vector<uint8_t> copyB = volB;
    DiskReader readerB;
    readerB.attachMemoryVolume(std::move(copyB));
    DiskImager imager2;
    std::atomic<bool> done{false};
    imager2.startImagingFromReader(readerB, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 600 && !done; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager2.stopImaging();
    ASSERT_TRUE(done.load());

    std::ifstream in(dest, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
    in.close();
    ASSERT_EQ(out.size(), volB.size());
    // The image must be source B in full — never a hybrid of A's prefix.
    EXPECT_EQ(out, volB);
    crypto::Md5 md5;
    md5.update(volB.data(), volB.size());
    EXPECT_EQ(imager2.lastImageMd5(), md5.finalHex());
    EXPECT_FALSE(std::filesystem::exists(part));
    EXPECT_FALSE(std::filesystem::exists(side));
    std::filesystem::remove(dest);
}

// A sidecar that does not match the current source (wrong sourceKey) means a
// FRESH restart: the stale .part is discarded, the output is written from
// zero, and both artifacts are gone on success.
TEST(DiskImagerResume, StaleSidecarStartsFresh) {
    constexpr size_t kSectors = 8192; // 4 MiB
    const auto vol = makeVolume(kSectors, 0x91);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));

    const std::string dest = bytebackTestTemp("bb_resume_stale", ".raw").string();
    const std::string part = dest + ".part";
    const std::string side = dest + ".part.json";
    std::filesystem::remove(dest);
    std::filesystem::remove(part);
    std::filesystem::remove(side);

    // Forge a stale resume point from a different source.
    {
        std::ofstream p(part, std::ios::binary | std::ios::trunc);
        std::vector<uint8_t> junk(1024 * 512, 0xEE);
        p.write(reinterpret_cast<const char*>(junk.data()), junk.size());
        std::ofstream s(side, std::ios::binary | std::ios::trunc);
        s << "{\n  \"format\": \"raw\",\n"
          << "  \"sourceKey\": \"drive:99:999999999\",\n"
          << "  \"totalBytes\": " << vol.size() << ",\n"
          << "  \"doneBytes\": " << (1024ull * 512ull) << ",\n"
          << "  \"sectorSize\": 512,\n"
          << "  \"md5StateVersion\": 1,\n"
          << "  \"md5StateBase64\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\n"
          << "  \"appVersion\": \"byteback-native-1\"\n}\n";
    }

    DiskImager imager;
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 600 && !done; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager.stopImaging();
    ASSERT_TRUE(done.load());

    std::ifstream in(dest, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol); // fresh full write, none of the junk survived
    EXPECT_FALSE(std::filesystem::exists(part));
    EXPECT_FALSE(std::filesystem::exists(side));
    std::filesystem::remove(dest);
}

// Hostile/corrupt sidecar matrix. Every variant must either resume
// byte-exact or restart FRESH — none may produce a non-source image or a
// "verified" digest over one. The .part always holds junk a broken resume
// would leak into the output.
TEST(DiskImagerResume, HostileSidecarVariantsNeverCorruptOutput) {
    constexpr size_t kSectors = 8192; // 4 MiB
    const auto vol = makeVolume(kSectors, 0xA7);
    const std::string sourceKey = "memory:" + std::to_string(vol.size());

    struct Variant { const char* name; std::string json; };
    std::vector<Variant> variants;

    // Truncated JSON.
    variants.push_back({"truncated", "{\"format\": \"ra"});
    variants.push_back({"empty", ""});
    // doneBytes beyond the source size.
    variants.push_back({"doneOverTotal",
        "{\n  \"format\": \"raw\",\n  \"sourceKey\": \"" + sourceKey + "\",\n"
        "  \"totalBytes\": " + std::to_string(vol.size()) + ",\n"
        "  \"doneBytes\": " + std::to_string(vol.size() + 512 * 1024) + ",\n"
        "  \"sectorSize\": 512,\n  \"md5StateVersion\": 1,\n"
        "  \"md5StateBase64\": \"AAAA\",\n  \"appVersion\": \"x\"\n}\n"});
    // Negative doneBytes must not silently parse as positive.
    variants.push_back({"negativeDone",
        "{\n  \"format\": \"raw\",\n  \"sourceKey\": \"" + sourceKey + "\",\n"
        "  \"totalBytes\": " + std::to_string(vol.size()) + ",\n"
        "  \"doneBytes\": -512,\n"
        "  \"sectorSize\": 512,\n  \"md5StateVersion\": 1,\n"
        "  \"md5StateBase64\": \"AAAA\",\n  \"appVersion\": \"x\"\n}\n"});
    // Non-numeric doneBytes.
    variants.push_back({"nonNumericDone",
        "{\n  \"format\": \"raw\",\n  \"sourceKey\": \"" + sourceKey + "\",\n"
        "  \"totalBytes\": " + std::to_string(vol.size()) + ",\n"
        "  \"doneBytes\": \"abc\",\n"
        "  \"sectorSize\": 512,\n  \"md5StateVersion\": 1,\n"
        "  \"md5StateBase64\": \"AAAA\",\n  \"appVersion\": \"x\"\n}\n"});
    // Overflowing totalBytes.
    variants.push_back({"totalOverflows",
        "{\n  \"format\": \"raw\",\n  \"sourceKey\": \"" + sourceKey + "\",\n"
        "  \"totalBytes\": 99999999999999999999,\n"
        "  \"doneBytes\": 512,\n"
        "  \"sectorSize\": 512,\n  \"md5StateVersion\": 1,\n"
        "  \"md5StateBase64\": \"AAAA\",\n  \"appVersion\": \"x\"\n}\n"});
    // Wrong md5State blob length (91 bytes, not 92).
    {
        std::vector<uint8_t> short91(91, 0xAB);
        variants.push_back({"md5StateWrongLength",
            "{\n  \"format\": \"raw\",\n  \"sourceKey\": \"" + sourceKey + "\",\n"
            "  \"totalBytes\": " + std::to_string(vol.size()) + ",\n"
            "  \"doneBytes\": " + std::to_string(512 * 1024) + ",\n"
            "  \"sectorSize\": 512,\n  \"md5StateVersion\": 1,\n"
            "  \"md5StateBase64\": \"" + b64Test(short91.data(), short91.size()) + "\",\n"
            "  \"appVersion\": \"x\"\n}\n"});
    }
    // Crafted-but-CONSISTENT state (bufLen == count % 64) over a junk .part:
    // the crypto-level consistency check alone accepts it; the recomputed
    // prefix state must not match it.
    {
        const std::string blob = forgedStateBlob(0x67452301, 0xefcdab89, 0x98badcfe,
                                                 0x10325476, 512 * 1024, 0);
        variants.push_back({"craftedConsistentState",
            "{\n  \"format\": \"raw\",\n  \"sourceKey\": \"" + sourceKey + "\",\n"
            "  \"totalBytes\": " + std::to_string(vol.size()) + ",\n"
            "  \"doneBytes\": " + std::to_string(512 * 1024) + ",\n"
            "  \"sectorSize\": 512,\n  \"md5StateVersion\": 1,\n"
            "  \"md5StateBase64\": \"" + blob + "\",\n"
            "  \"appVersion\": \"byteback-native-1\"\n}\n"});
    }

    for (const auto& v : variants) {
        const std::string dest = bytebackTestTemp("bb_resume_hostile", ".raw").string();
        const std::string part = dest + ".part";
        const std::string side = dest + ".part.json";
        std::filesystem::remove(dest);
        std::filesystem::remove(part);
        std::filesystem::remove(side);

        // Junk .part the output must never inherit, plus the hostile sidecar.
        {
            std::ofstream p(part, std::ios::binary | std::ios::trunc);
            std::vector<uint8_t> junk(1024 * 1024, 0xEE);
            p.write(reinterpret_cast<const char*>(junk.data()), junk.size());
        }
        {
            std::ofstream s(side, std::ios::binary | std::ios::trunc);
            s << v.json;
            ASSERT_TRUE(s.good()) << v.name;
        }

        std::vector<uint8_t> copy = vol;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(copy));
        runToCompletion(reader, dest);

        std::vector<uint8_t> out = readFile(dest);
        ASSERT_EQ(out.size(), vol.size()) << v.name;
        EXPECT_EQ(out, vol) << "variant " << v.name << " leaked junk into the image";
        EXPECT_FALSE(std::filesystem::exists(part)) << v.name;
        EXPECT_FALSE(std::filesystem::exists(side)) << v.name;
        std::filesystem::remove(dest);
    }
}

// Crash semantics: the .part is SHORTER than the sidecar's doneBytes (data
// hit disk before the sidecar advanced, or the file was truncated). Resuming
// from the phantom bytes is impossible — the run must restart fresh and still
// deliver the source byte-exact.
TEST(DiskImagerResume, PartShorterThanSidecarRestartsFresh) {
    constexpr size_t kSectors = 8192;
    const auto vol = makeVolume(kSectors, 0xB2);
    const std::string dest = bytebackTestTemp("bb_resume_short", ".raw").string();
    const std::string part = dest + ".part";
    const std::string side = dest + ".part.json";
    std::filesystem::remove(dest);
    std::filesystem::remove(part);
    std::filesystem::remove(side);

    {
        std::vector<uint8_t> copy = vol;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(copy));
        cancelAfterFirstChunk(reader, dest);
    }
    // Simulate the torn write: keep the sidecar, shred the .part below it.
    std::filesystem::resize_file(part, 100);

    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));
    runToCompletion(reader, dest);

    const std::vector<uint8_t> out = readFile(dest);
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol);
    EXPECT_FALSE(std::filesystem::exists(part));
    EXPECT_FALSE(std::filesystem::exists(side));
    std::filesystem::remove(dest);
}

// Opposite tear: the .part holds MORE than the sidecar's doneBytes (crash
// between the data write and the sidecar update). The tail was never hashed,
// so resume must truncate to doneBytes and continue — the junk tail may not
// survive into the image.
TEST(DiskImagerResume, PartLongerThanSidecarIsTruncatedAndResumes) {
    constexpr size_t kSectors = 8192;
    const auto vol = makeVolume(kSectors, 0xC3);
    const std::string dest = bytebackTestTemp("bb_resume_long", ".raw").string();
    const std::string part = dest + ".part";
    const std::string side = dest + ".part.json";
    std::filesystem::remove(dest);
    std::filesystem::remove(part);
    std::filesystem::remove(side);

    {
        std::vector<uint8_t> copy = vol;
        DiskReader reader;
        reader.attachMemoryVolume(std::move(copy));
        cancelAfterFirstChunk(reader, dest);
    }
    {
        // The un-hashable tail.
        std::ofstream p(part, std::ios::binary | std::ios::app);
        std::vector<uint8_t> junk(256 * 1024, 0x5D);
        p.write(reinterpret_cast<const char*>(junk.data()), junk.size());
        ASSERT_TRUE(p.good());
    }

    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));
    runToCompletion(reader, dest);

    const std::vector<uint8_t> out = readFile(dest);
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol); // truncation happened; no 0x5D tail survived
    EXPECT_FALSE(std::filesystem::exists(part));
    EXPECT_FALSE(std::filesystem::exists(side));
    std::filesystem::remove(dest);
}

// Restart after a self-stop (stopImaging called from inside the progress
// callback): the cancelled run is parked and must be fully reaped before the
// second run starts — two writers on one destination is forbidden. The final
// image stays byte-exact with the source.
TEST(DiskImagerResume, RestartAfterSelfStopProducesByteExactImage) {
    constexpr size_t kSectors = 8192;
    const auto vol = makeVolume(kSectors, 0xD4);
    const std::string dest = bytebackTestTemp("bb_resume_selfstop", ".raw").string();
    const std::string part = dest + ".part";
    const std::string side = dest + ".part.json";
    std::filesystem::remove(dest);
    std::filesystem::remove(part);
    std::filesystem::remove(side);

    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy));

    DiskImager imager;
    imager.setChunkSectorsForTest(1024);
    std::atomic<bool> finished{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) finished = true;
        else imager.stopImaging(); // self-stop from the callback (parked run)
    }, ImageFormat::Raw);
    for (int i = 0; i < 400 && !finished; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_TRUE(finished.load());
    // Foreign stop: joins the parked run before anything else may start.
    imager.stopImaging();

    // Second run on the SAME imager and destination — resumes the .part.
    std::atomic<bool> done{false};
    imager.startImagingFromReader(reader, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 600 && !done; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager.stopImaging();
    ASSERT_TRUE(done.load());

    const std::vector<uint8_t> out = readFile(dest);
    ASSERT_EQ(out.size(), vol.size());
    EXPECT_EQ(out, vol);
    EXPECT_FALSE(std::filesystem::exists(part));
    EXPECT_FALSE(std::filesystem::exists(side));
    std::filesystem::remove(dest);
}

// Same-size RAID0 arrays used to share sourceKey "raid:<capacity>" and a
// cancelled job would stitch array A's prefix onto array B's tail.
// Prefix-verify only samples the first 1 MiB of a .part. A 2 MiB first chunk
// of two same-size volumes that share that window used to resume into a hybrid.
TEST(DiskImagerResume, MemorySamePrefixDifferentTailStartsFresh) {
    constexpr size_t kSectors = 8192; // 4 MiB
    std::vector<uint8_t> volA(kSectors * 512, 0x11);
    std::vector<uint8_t> volB(kSectors * 512, 0x11);
    for (size_t i = 1024ull * 1024ull; i < volB.size(); ++i) volB[i] = 0x22;

    const auto dest = bytebackTestTemp("bb_resume_prefix_tail", ".raw").string();
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(dest + ".part.json");

    {
        std::vector<uint8_t> copyA = volA;
        DiskReader readerA;
        readerA.attachMemoryVolume(std::move(copyA));
        DiskImager imager;
        imager.setChunkSectorsForTest(4096); // 2 MiB first chunk > 1 MiB sample window
        std::atomic<bool> finished{false};
        imager.startImagingFromReader(readerA, dest, [&](uint64_t cur, uint64_t total) {
            if (cur == total) finished = true;
            else imager.requestStop();
        }, ImageFormat::Raw);
        for (int i = 0; i < 400 && !finished; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        imager.stopImaging();
        ASSERT_TRUE(finished.load());
        ASSERT_TRUE(std::filesystem::exists(dest + ".part"));
        ASSERT_TRUE(std::filesystem::exists(dest + ".part.json"));
    }

    DiskReader readerB;
    readerB.attachMemoryVolume(std::move(volB));
    DiskImager imager2;
    std::atomic<bool> done{false};
    imager2.startImagingFromReader(readerB, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 600 && !done; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager2.stopImaging();
    ASSERT_TRUE(done.load());

    const std::vector<uint8_t> out = readFile(dest);
    ASSERT_EQ(out.size(), volA.size());
    EXPECT_EQ(out[0], 0x11);
    EXPECT_EQ(out[1024ull * 1024ull], 0x22);
    EXPECT_EQ(out.back(), 0x22);
    // Must be source B in full — never A's 2 MiB prefix stitched onto B's tail.
    std::vector<uint8_t> expectB(kSectors * 512, 0x11);
    for (size_t i = 1024ull * 1024ull; i < expectB.size(); ++i) expectB[i] = 0x22;
    EXPECT_EQ(out, expectB);
    EXPECT_FALSE(std::filesystem::exists(dest + ".part"));
    std::filesystem::remove(dest);
}

// Same image: path+size used to collide when the file at that path was replaced
// with a same-size sibling that shared the 1 MiB prefix-verify window.
TEST(DiskImagerResume, SamePathReplacedFileStartsFresh) {
    constexpr size_t kSectors = 8192; // 4 MiB
    std::vector<uint8_t> volA(kSectors * 512, 0x11);
    std::vector<uint8_t> volB(kSectors * 512, 0x11);
    for (size_t i = 1024ull * 1024ull; i < volB.size(); ++i) volB[i] = 0x33;

    const std::string srcPath = bytebackTestTemp("bb_resume_replaced", ".src").string();
    const std::string dest = bytebackTestTemp("bb_resume_replaced", ".raw").string();
    std::filesystem::remove(srcPath);
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(dest + ".part.json");
    writeRaw(srcPath, volA);

    {
        DiskReader readerA;
        std::string err;
        ASSERT_TRUE(readerA.attachRawFile(srcPath, &err)) << err;
        DiskImager imager;
        imager.setChunkSectorsForTest(4096); // 2 MiB > 1 MiB sample window
        std::atomic<bool> finished{false};
        imager.startImagingFromReader(readerA, dest, [&](uint64_t cur, uint64_t total) {
            if (cur == total) finished = true;
            else imager.requestStop();
        }, ImageFormat::Raw);
        for (int i = 0; i < 400 && !finished; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        imager.stopImaging();
        readerA.closeDrive();
        ASSERT_TRUE(finished.load());
        ASSERT_TRUE(std::filesystem::exists(dest + ".part"));
    }

    writeRaw(srcPath, volB);
    DiskReader readerB;
    std::string err;
    ASSERT_TRUE(readerB.attachRawFile(srcPath, &err)) << err;
    DiskImager imager2;
    std::atomic<bool> done{false};
    imager2.startImagingFromReader(readerB, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 600 && !done; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager2.stopImaging();
    ASSERT_TRUE(done.load());

    const std::vector<uint8_t> out = readFile(dest);
    ASSERT_EQ(out.size(), volB.size());
    EXPECT_EQ(out, volB);
    EXPECT_EQ(out[1024ull * 1024ull], 0x33);
    EXPECT_FALSE(std::filesystem::exists(dest + ".part"));
    readerB.closeDrive();
    std::error_code ec;
    std::filesystem::remove(dest, ec);
    std::filesystem::remove(srcPath, ec);
}

TEST(DiskImagerResume, RaidSameSizeDifferentMembersStartsFresh) {
    constexpr size_t kSize = 128 * 1024;
    std::vector<uint8_t> a0(kSize, static_cast<uint8_t>('A'));
    std::vector<uint8_t> a1(kSize, static_cast<uint8_t>('B'));
    std::vector<uint8_t> b0(kSize, static_cast<uint8_t>('C'));
    std::vector<uint8_t> b1(kSize, static_cast<uint8_t>('D'));
    auto raidA = std::make_shared<VirtualRaid>(
        VirtualRaid::fromImages(RaidLevel::RAID0, {a0, a1}, 65536));
    auto raidB = std::make_shared<VirtualRaid>(
        VirtualRaid::fromImages(RaidLevel::RAID0, {b0, b1}, 65536));
    ASSERT_EQ(raidA->capacity(), raidB->capacity());
    ASSERT_NE(raidA->resumeKey(), raidB->resumeKey());

    const auto dest = bytebackTestTemp("bb_raid_resume_swap", ".raw").string();
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(dest + ".part.json");

    {
        DiskReader readerA;
        readerA.setRaidBackend(raidA);
        DiskImager imager;
        imager.setChunkSectorsForTest(64); // 32 KiB — RAID volume is 256 KiB
        std::atomic<bool> finished{false};
        imager.startImagingFromReader(readerA, dest, [&](uint64_t cur, uint64_t total) {
            if (cur == total) finished = true;
            else imager.requestStop();
        }, ImageFormat::Raw);
        for (int i = 0; i < 400 && !finished; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        imager.stopImaging();
        ASSERT_TRUE(finished.load());
        ASSERT_TRUE(std::filesystem::exists(dest + ".part"));
        ASSERT_TRUE(std::filesystem::exists(dest + ".part.json"));
    }

    DiskReader readerB;
    readerB.setRaidBackend(raidB);
    DiskImager imager2;
    std::atomic<bool> done{false};
    imager2.startImagingFromReader(readerB, dest, [&](uint64_t cur, uint64_t total) {
        if (cur == total) done = true;
    }, ImageFormat::Raw);
    for (int i = 0; i < 600 && !done; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    imager2.stopImaging();
    ASSERT_TRUE(done.load());

    const std::vector<uint8_t> out = readFile(dest);
    const auto expectB = raidB->read(0, static_cast<size_t>(raidB->capacity()));
    ASSERT_EQ(out.size(), expectB.size());
    EXPECT_EQ(out, expectB);
    EXPECT_EQ(out[0], static_cast<uint8_t>('C'));
    EXPECT_EQ(out[65536], static_cast<uint8_t>('D'));
    EXPECT_FALSE(std::filesystem::exists(dest + ".part"));
    EXPECT_FALSE(std::filesystem::exists(dest + ".part.json"));
    std::filesystem::remove(dest);
}

TEST(DiskImager, ImagesAssembledRaid0FromReader) {
    auto [d0, d1] = byteback::testfix::buildRaid0MemberDisks();
    auto raid = std::make_shared<VirtualRaid>(
        VirtualRaid::fromImages(RaidLevel::RAID0, {d0, d1}, 65536));
    DiskReader reader;
    reader.setRaidBackend(raid);
    const auto dest = bytebackTestTemp("byteback_raid0", ".img").string();
    std::filesystem::remove(dest);
    std::filesystem::remove(dest + ".part");
    std::filesystem::remove(dest + ".part.json");
    runToCompletion(reader, dest);
    const std::vector<uint8_t> out = readFile(dest);
    ASSERT_EQ(out.size(), raid->capacity());
    EXPECT_EQ(out[0], static_cast<uint8_t>('A'));
    EXPECT_EQ(out[65536], static_cast<uint8_t>('B'));
    std::filesystem::remove(dest);
}


TEST(DiskImagerPhase6, SplitRawSegmentsAndTimeoutSetting) {
    std::vector<uint8_t> disk(64 * 1024);
    for (size_t i = 0; i < disk.size(); ++i) disk[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);

    byteback::DiskReader reader;
    reader.attachMemoryVolume(disk, 512);
    reader.setReadTimeoutMs(250);
    EXPECT_EQ(reader.readTimeoutMs(), 250u);

    const auto base = std::filesystem::temp_directory_path() / "byteback_phase6_split";
    byteback::DiskImager imager;
    imager.setReadTimeoutMs(250);
    imager.setSplitSizeBytes(24 * 1024); // splits 64 KiB into 24K + 24K + 16K = .001, .002, .003
    std::atomic<bool> done{false};
    imager.startImagingFromReader(
        reader, base.u8string(),
        [&](uint64_t cur, uint64_t tot) { if (tot > 0 && cur == tot) done.store(true); },
        byteback::ImageFormat::Raw);
    while (!done.load()) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();

    EXPECT_FALSE(imager.lastRunStopped());
    EXPECT_FALSE(imager.lastImageMd5().empty());
    EXPECT_EQ(std::filesystem::file_size(base.u8string() + ".001"), 24u * 1024u);
    EXPECT_EQ(std::filesystem::file_size(base.u8string() + ".002"), 24u * 1024u);
    EXPECT_EQ(std::filesystem::file_size(base.u8string() + ".003"), 16u * 1024u);

    std::error_code ec;
    std::filesystem::remove(base.u8string() + ".001", ec);
    std::filesystem::remove(base.u8string() + ".002", ec);
    std::filesystem::remove(base.u8string() + ".003", ec);
}

TEST(DiskImagerPhaseE, SplitRawBisectsSingleBadSector) {
    constexpr size_t kSectors = 128; // 64 KiB
    auto vol = makeVolume(kSectors, 0x55);
    std::vector<uint8_t> copy = vol;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(copy), 512);
    reader.setMemoryFaultRange(42, 1); // single bad sector in middle of chunk

    const auto base = bytebackTestTemp("bb_split_bisect", ".raw").u8string();
    DiskImager imager;
    imager.setChunkSectorsForTest(64);
    imager.setSplitSizeBytes(32 * 1024);
    std::atomic<bool> done{false};
    imager.startImagingFromReader(
        reader, base,
        [&](uint64_t cur, uint64_t tot) { if (tot > 0 && cur == tot) done.store(true); },
        ImageFormat::Raw);
    for (int i = 0; i < 400 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    imager.stopImaging();
    ASSERT_TRUE(done.load());

    // Only sector 42 failed; bisecting preserved the other 127 sectors.
    EXPECT_EQ(imager.badSectorReads(), 1u);
    auto p1 = readFile(base + ".001");
    auto p2 = readFile(base + ".002");
    ASSERT_EQ(p1.size(), 32u * 1024u);
    ASSERT_EQ(p2.size(), 32u * 1024u);
    EXPECT_EQ(std::memcmp(p1.data(), vol.data(), 42 * 512), 0);
    for (size_t i = 0; i < 512; ++i) EXPECT_EQ(p1[42 * 512 + i], 0u);
    EXPECT_EQ(std::memcmp(p1.data() + 43 * 512, vol.data() + 43 * 512, (64 - 43) * 512), 0);
    EXPECT_EQ(std::memcmp(p2.data(), vol.data() + 64 * 512, 64 * 512), 0);

    std::error_code ec;
    std::filesystem::remove(base + ".001", ec);
    std::filesystem::remove(base + ".002", ec);
}

TEST(DiskImagerPhaseE, CloneGuardsAndV3SplitRawApi) {
    // Garbage physical drive suffix must be rejected strictly (no std::atoi("0abc") == 0 bug).
    EXPECT_EQ(bb_clone_disk_raw("\\\\.\\PhysicalDrive1", "\\\\.\\PhysicalDrive0abc", 0, nullptr, nullptr), nullptr);
    EXPECT_EQ(bb_clone_disk_raw("\\\\.\\PhysicalDrive1", "\\\\.\\PhysicalDrive1", 0, nullptr, nullptr), nullptr);

    // Create a 64 KiB raw source image and image via bb_image_start_v3 with 32 KiB split segments.
    const auto srcPath = bytebackTestTemp("bb_v3_src", ".dd").u8string();
    const auto dstBase = bytebackTestTemp("bb_v3_dst", ".raw").u8string();
    std::error_code ec;
    std::filesystem::remove(srcPath, ec);
    std::filesystem::remove(dstBase + ".001", ec);
    std::filesystem::remove(dstBase + ".002", ec);
    auto vol = makeVolume(128, 0x33);
    {
        std::ofstream f(srcPath, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(vol.data()), static_cast<std::streamsize>(vol.size()));
    }

    bb_image_options_v3 opts{};
    opts.format = BB_IMAGE_RAW;
    opts.allow_resume = 0;
    opts.use_rescue = 0;
    opts.split_size_bytes = 32 * 1024;
    bb_image_job* job = bb_image_start_v3(srcPath.c_str(), dstBase.c_str(), &opts, nullptr, nullptr);
    ASSERT_NE(job, nullptr) << bb_last_error();
    for (int i = 0; i < 400 && bb_image_state(job) == BB_IMAGE_RUNNING; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT_EQ(bb_image_state(job), BB_IMAGE_COMPLETE);
    char md5[64]{};
    EXPECT_GT(bb_image_md5(job, md5, sizeof(md5)), 0);
    bb_image_destroy(job);

    EXPECT_EQ(std::filesystem::file_size(dstBase + ".001"), 32u * 1024u);
    EXPECT_EQ(std::filesystem::file_size(dstBase + ".002"), 32u * 1024u);
    std::filesystem::remove(srcPath, ec);
    std::filesystem::remove(dstBase + ".001", ec);
    std::filesystem::remove(dstBase + ".002", ec);
}

TEST(DiskImagerPhaseE, PartitionTableRepairApplyAndUndoRoundTrip) {
    // 4 MiB raw disk image (8192 sectors) with a wiped MBR and a valid NTFS VBR at sector 2048.
    const auto imgPath = bytebackTestTemp("bb_pt_repair", ".img").u8string();
    const auto undoPath = bytebackTestTemp("bb_pt_repair", ".undo").u8string();
    std::error_code ec;
    std::filesystem::remove(imgPath, ec);
    std::filesystem::remove(undoPath, ec);

    std::vector<uint8_t> disk(8192 * 512, 0);
    // Marker bytes inside MBR boot code [0..445] must be preserved by repair.
    disk[0] = 0xEB; disk[1] = 0x63; disk[2] = 0x90;
    // Plant a realistic NTFS boot sector at LBA 2048 (size 4096 sectors).
    uint8_t* vbr = disk.data() + 2048 * 512;
    vbr[0] = 0xEB; vbr[1] = 0x52; vbr[2] = 0x90;
    std::memcpy(vbr + 3, "NTFS    ", 8);
    vbr[11] = 0x00; vbr[12] = 0x02; // 512 B/sector
    vbr[13] = 8;                    // 8 sectors/cluster
    uint64_t totalSecs = 4096;
    std::memcpy(vbr + 40, &totalSecs, sizeof(totalSecs));
    uint64_t mftCluster = 4;
    std::memcpy(vbr + 48, &mftCluster, sizeof(mftCluster));
    vbr[64] = 0xF6; // -10 -> 1024B MFT record
    vbr[510] = 0x55; vbr[511] = 0xAA;

    {
        std::ofstream f(imgPath, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(disk.data()), static_cast<std::streamsize>(disk.size()));
    }

    char planBuf[8192]{};
    ASSERT_EQ(bb_repair_partition_table_preview(imgPath.c_str(), planBuf, sizeof(planBuf)), 0)
        << bb_last_error();
    ASSERT_NE(std::string(planBuf).find("\"startSector\":2048"), std::string::npos) << planBuf;

    // Apply repair + verify undo backup exists and MBR now exposes the NTFS partition.
    ASSERT_EQ(bb_apply_partition_table_repair(imgPath.c_str(), planBuf, undoPath.c_str()), 0)
        << bb_last_error();
    ASSERT_TRUE(std::filesystem::exists(undoPath));

    {
        DiskReader r;
        ASSERT_TRUE(r.attachEvidenceImage(imgPath));
        PartitionScanner ps(&r);
        const auto live = ps.parseTables();
        ASSERT_EQ(live.size(), 1u);
        EXPECT_EQ(live[0].startSector, 2048u);
        EXPECT_GE(live[0].sizeInSectors, 4096u);
        // Boot code marker at byte 0..2 was preserved.
        uint8_t b0[3]{};
        ASSERT_TRUE(r.readBytes(0, 3, b0).success);
        EXPECT_EQ(b0[0], 0xEB); EXPECT_EQ(b0[1], 0x63); EXPECT_EQ(b0[2], 0x90);
    }

    // Tampering with the undo backup must fail CRC-32 check and refuse restore.
    {
        auto undoBytes = readFile(undoPath);
        ASSERT_GT(undoBytes.size(), 40u);
        undoBytes[35] ^= 0xFF;
        const auto badUndo = bytebackTestTemp("bb_pt_repair_bad", ".undo").u8string();
        {
            std::ofstream bf(badUndo, std::ios::binary | std::ios::trunc);
            bf.write(reinterpret_cast<const char*>(undoBytes.data()), static_cast<std::streamsize>(undoBytes.size()));
        }
        EXPECT_EQ(bb_restore_partition_table_undo(imgPath.c_str(), badUndo.c_str()), -1);
        std::filesystem::remove(badUndo, ec);
    }

    // Restore from valid undo backup -> MBR returns to exact original wiped state (0 live partitions).
    ASSERT_EQ(bb_restore_partition_table_undo(imgPath.c_str(), undoPath.c_str()), 0)
        << bb_last_error();
    {
        auto restored = readFile(imgPath);
        ASSERT_EQ(restored.size(), disk.size());
        EXPECT_EQ(std::memcmp(restored.data(), disk.data(), 34 * 512), 0);
    }

    std::filesystem::remove(imgPath, ec);
    std::filesystem::remove(undoPath, ec);
}
