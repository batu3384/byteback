#include "carver/video_reconstructor.h"
#include "carver/avc_utils.h"
#include "carver/structural_parsers.h"
#include <gtest/gtest.h>
#include <cstring>
#include <vector>
#include <fstream>
#include <filesystem>
#include <iostream>

using namespace byteback::carver;

namespace {

void appendBe32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 24) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}

// length-prefixed AVC NAL: u32be len + nal header + payload
void appendNal(std::vector<uint8_t>& v, uint8_t nalHeader, uint32_t payloadLen, uint8_t fill) {
    appendBe32(v, payloadLen + 1);
    v.push_back(nalHeader);
    v.insert(v.end(), payloadLen, fill);
}

// One access unit = one frame: IDR or non-IDR slice NAL(s).
std::vector<uint8_t> buildAvcFrame(bool key, uint32_t payloadLen, uint8_t fill) {
    std::vector<uint8_t> f;
    appendNal(f, key ? 0x65 : 0x41, payloadLen, fill); // type 5 IDR / type 1 non-IDR
    return f;
}

std::vector<uint8_t> buildSpsPps() {
    std::vector<uint8_t> s;
    appendNal(s, 0x67, 10, 0x42); // SPS type 7
    appendNal(s, 0x68, 4, 0x43);  // PPS type 8
    return s;
}

} // namespace

TEST(VideoReconstructor, ClassifiesLengthPrefixedAvcFrames) {
    auto stream = buildSpsPps();
    auto f1 = buildAvcFrame(true, 800, 0x11);
    auto f2 = buildAvcFrame(false, 300, 0x22);
    stream.insert(stream.end(), f1.begin(), f1.end());
    stream.insert(stream.end(), f2.begin(), f2.end());

    VideoReconstructor rec;
    const auto frames = rec.classifyAvc(stream.data(), stream.size());
    ASSERT_EQ(frames.size(), 2u);
    EXPECT_TRUE(frames[0].keyframe);
    EXPECT_FALSE(frames[1].keyframe);
    EXPECT_EQ(frames[0].length, f1.size());
    EXPECT_EQ(frames[0].offset, 24u); // after the SPS+PPS prefix
    EXPECT_EQ(frames[1].offset, stream.size() - f2.size());
}

TEST(VideoReconstructor, StopsAtNonVideoJunk) {
    auto stream = buildSpsPps();
    auto f1 = buildAvcFrame(true, 800, 0x11);
    stream.insert(stream.end(), f1.begin(), f1.end());
    // JPEG magic junk cluster follows
    stream.push_back(0xFF); stream.push_back(0xD8); stream.push_back(0xFF); stream.push_back(0xE1);
    stream.insert(stream.end(), 200, 0x00);

    VideoReconstructor rec;
    const auto frames = rec.classifyAvc(stream.data(), stream.size());
    ASSERT_EQ(frames.size(), 1u);
}

TEST(VideoReconstructor, SynthesizesPlayableMoovWithExactOffsets) {
    auto sps = buildSpsPps();
    auto f1 = buildAvcFrame(true, 800, 0x11);
    auto f2 = buildAvcFrame(false, 300, 0x22);
    auto f3 = buildAvcFrame(false, 350, 0x33);

    std::vector<uint8_t> mdatPayload;
    mdatPayload.insert(mdatPayload.end(), f1.begin(), f1.end());
    mdatPayload.insert(mdatPayload.end(), f2.begin(), f2.end());
    mdatPayload.insert(mdatPayload.end(), f3.begin(), f3.end());

    VideoReconstructor rec;
    const auto frames = rec.classifyAvc(mdatPayload.data(), mdatPayload.size());
    ASSERT_EQ(frames.size(), 3u);

    CodecProfile profile;
    profile.codec = CodecProfile::Avc;
    profile.width = 1920;
    profile.height = 1080;
    profile.timescale = 90000;
    profile.frameDuration = 3000;
    profile.spsPps = sps;

    const auto movie = rec.assembleMovie(profile, frames, mdatPayload);
    ASSERT_FALSE(movie.empty());

    // The output must be a structurally valid ISOBMFF file.
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > movie.size()) return false;
        std::memcpy(out, movie.data() + off, len);
        return true;
    };
    auto pr = parseIsobmffBounded(movie.data(), movie.size(), 0, movie.size(), readAt);
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, movie.size());
    EXPECT_GE(pr.confidence, 90); // ftyp+mdat+moov all present

    // Frame payloads must survive byte-for-byte at the positions stsz/co64 declare.
    const auto frameBytes = rec.extractFrameBytes(movie, 0);
    ASSERT_EQ(frameBytes.size(), f1.size());
    EXPECT_EQ(std::memcmp(frameBytes.data(), f1.data(), f1.size()), 0);
    const auto frame2 = rec.extractFrameBytes(movie, 1);
    ASSERT_EQ(frame2.size(), f2.size());
    EXPECT_EQ(std::memcmp(frame2.data(), f2.data(), f2.size()), 0);
}

TEST(VideoReconstructor, ZeroKeyframeStreamIsNotRecoverable) {
    auto f2 = buildAvcFrame(false, 300, 0x22);
    std::vector<uint8_t> mdatPayload(f2.begin(), f2.end());
    VideoReconstructor rec;
    const auto frames = rec.classifyAvc(mdatPayload.data(), mdatPayload.size());
    CodecProfile profile;
    profile.codec = CodecProfile::Avc;
    profile.width = 1920; profile.height = 1080;
    profile.timescale = 90000; profile.frameDuration = 3000;
    profile.spsPps = buildSpsPps();
    const auto movie = rec.assembleMovie(profile, frames, mdatPayload);
    EXPECT_TRUE(movie.empty());
}

// ---- scan-integration: carved moov-less mp4 yields a reconstructed record

#include "byteback_io.h"
#include "byteback_db.h"
#include "byteback_recovery.h"
#include "test_temp_path.h"
#include "scan_coordinator.h"
#include <atomic>

namespace {
// A valid SPS NAL for 1280x720 (width 80 mbs, height 45 map units).
// Hand-rolled minimal bitstream: profile 66 (baseline, no chroma branch).
std::vector<uint8_t> buildMinimalSps720p() {
    // We craft bits: profile_idc=66, level, sps_id ue(0), log2_max_frame_num ue,
    // poc ue(0)+ue, max_ref ue, gaps bit, width ue(79), height ue(44), frame_mbs_only 1
    // Rather than hand-packing, test with width/height zero tolerance is not
    // acceptable — so pack properly with a tiny bit-writer.
    std::vector<bool> bits;
    auto putBits = [&](uint32_t v, int n) {
        for (int i = n - 1; i >= 0; --i) bits.push_back((v >> i) & 1);
    };
    auto putUe = [&](uint32_t v) {
        uint32_t x = v + 1;
        int n = 0;
        while ((1u << (n + 1)) <= x) ++n;
        for (int i = 0; i < n; ++i) bits.push_back(false);
        for (int i = n; i >= 0; --i) bits.push_back((x >> i) & 1);
    };
    putBits(66, 8);   // profile_idc baseline
    putBits(0, 8);    // constraint flags
    putBits(31, 8);   // level_idc
    putUe(0);         // sps id
    putUe(0);         // log2_max_frame_num_minus4
    putUe(0);         // pic_order_cnt_type
    putUe(0);         // log2_max_pic_order_cnt_lsb_minus4
    putUe(1);         // max_num_ref_frames
    putBits(0, 1);    // gaps flag
    putUe(79);        // width in mbs - 1 -> 80*16 = 1280
    putUe(44);        // height in map units - 1 -> 45*16 = 720
    putBits(1, 1);    // frame_mbs_only_flag
    putBits(1, 1);    // direct_8x8_inference (extra, harmless)
    putBits(0, 1);    // frame_cropping_flag
    putBits(0, 1);    // vui_parameters_present_flag
    putBits(1, 1);    // rbsp_stop_bit
    std::vector<uint8_t> nal(1, 0x67); // nal header type 7
    uint8_t cur = 0;
    int nbits = 0;
    for (bool b : bits) {
        cur = (cur << 1) | (b ? 1 : 0);
        if (++nbits == 8) {
            nal.push_back(cur);
            cur = 0;
            nbits = 0;
        }
    }
    if (nbits) {
        cur <<= (8 - nbits);
        nal.push_back(cur);
    }
    return nal;
}

void appendBe32t(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 24) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}

void appendNalt(std::vector<uint8_t>& v, uint8_t nalHeader, uint32_t payloadLen, uint8_t fill) {
    appendBe32t(v, payloadLen + 1);
    v.push_back(nalHeader);
    v.insert(v.end(), payloadLen, fill);
}

} // namespace

TEST(VideoReconstructor, SpsParserReads1280x720) {
    const auto sps = buildMinimalSps720p();
    uint32_t w = 0, h = 0;
    ASSERT_TRUE(byteback::carver::parseAvcSpsDimensions(sps.data(), sps.size(), w, h));
    EXPECT_EQ(w, 1280u);
    EXPECT_EQ(h, 720u);
}

TEST(VideoReconstructor, AnalyzeExtractsProfileAndFrames) {
    std::vector<uint8_t> payload;
    const auto sps = buildMinimalSps720p();
    appendBe32t(payload, static_cast<uint32_t>(sps.size()));
    payload.insert(payload.end(), sps.begin(), sps.end());
    appendNalt(payload, 0x68, 4, 0x43); // PPS
    const size_t firstFrameOff = payload.size();
    appendNalt(payload, 0x65, 900, 0x11); // IDR
    appendNalt(payload, 0x41, 400, 0x22); // non-IDR
    (void)firstFrameOff;

    auto outcome = byteback::carver::analyzeAvcMdatPayload(payload.data(), payload.size());
    ASSERT_TRUE(outcome.ok);
    EXPECT_EQ(outcome.width, 1280u);
    EXPECT_EQ(outcome.height, 720u);
    EXPECT_EQ(outcome.frameCount, 2);
    EXPECT_EQ(outcome.keyframes, 1);
    EXPECT_NE(outcome.paramsJson.find("\"width\":1280"), std::string::npos);
}

TEST(VideoReconstructor, DeepScanReconstructsAndRecoveryMaterializes) {
    // Build a moov-less camera recording: ftyp + mdat with the SPS/PPS-inline
    // AVC stream, split across two non-contiguous chunks with junk between.
    std::vector<uint8_t> payload;
    const auto sps = buildMinimalSps720p();
    appendBe32t(payload, static_cast<uint32_t>(sps.size()));
    payload.insert(payload.end(), sps.begin(), sps.end());
    appendNalt(payload, 0x68, 4, 0x43);
    std::vector<std::vector<uint8_t>> origFrames;
    for (int i = 0; i < 4; ++i) {
        const size_t at = payload.size();
        if (i == 0) appendNalt(payload, 0x65, 20000, 0x11);
        else if (i == 2) appendNalt(payload, 0x65, 18000, 0x15);
        else appendNalt(payload, 0x41, 16000, static_cast<uint8_t>(0x20 + i));
        const size_t end = payload.size();
        origFrames.emplace_back(payload.begin() + at, payload.begin() + end);
    }

    std::vector<uint8_t> carved;
    appendBe32t(carved, 24); carved.insert(carved.end(), {'f', 't', 'y', 'p', 'i', 's', 'o', 'm'});
    carved.insert(carved.end(), 12, 0);
    const uint32_t mdatBoxSize = static_cast<uint32_t>(payload.size() + 8);
    appendBe32t(carved, mdatBoxSize);
    carved.insert(carved.end(), {'m', 'd', 'a', 't'});
    carved.insert(carved.end(), payload.begin(), payload.end());
    // Pad past 64 KiB so the candidate size filter accepts the carve.
    carved.resize(80 * 1024, 0x00);

    std::vector<uint8_t> disk(1024 * 1024, 0);
    std::memcpy(disk.data() + 128 * 1024, carved.data(), carved.size());

    byteback::DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;
    const uint64_t totalSectors = reader.getDiskSize() / sectorSize;
    byteback::MetadataStore store;
    const auto dbPath = bytebackTestTemp("bb_video_recon", ".db").string();
    std::filesystem::remove(dbPath);
    ASSERT_TRUE(store.open(dbPath));
    const int64_t scanId = store.createScan(0, "deep", totalSectors);
    ASSERT_GT(scanId, 0);
    std::vector<byteback::FileRecord> found;
    std::atomic<bool> running{true};
    byteback::ScanBounds bounds;
    byteback::ScanTarget target;
    byteback::runDeepScan(reader, [&](const byteback::FileRecord& fr) {
        if (!fr.name.empty()) {
            found.push_back(fr);
            store.insertFile(scanId, fr);
        }
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, bounds, target, nullptr);

    const byteback::FileRecord* recon = nullptr;
    for (const auto& fr : found) {
        if (fr.reconstructed && fr.source == "video_reconstructed") {
            recon = &fr;
            break;
        }
    }
    ASSERT_NE(recon, nullptr) << "no video_reconstructed record emitted";
    EXPECT_FALSE(recon->reconstructJson.empty());
    EXPECT_EQ(recon->extension, "mp4");
    EXPECT_GE(recon->confidence, 55);

    // DB round-trip: the reconstruction parameters must survive persistence.
    const auto fromDb = store.getFiles(scanId, 0, 1000);
    const byteback::FileRecord* dbRecon = nullptr;
    for (const auto& fr : fromDb) {
        if (fr.reconstructed) { dbRecon = &fr; break; }
    }
    ASSERT_NE(dbRecon, nullptr) << "reconstructed flag lost in SQLite round-trip";
    EXPECT_EQ(dbRecon->reconstructJson, recon->reconstructJson);

    // Recovery materializes a playable movie.
    const auto destDir = bytebackTestTemp("bb_video_recon_out").string();
    std::filesystem::remove_all(destDir);
    byteback::RecoveryEngine engine;
    auto result = engine.recoverFile(reader, *dbRecon, destDir);
    ASSERT_TRUE(result.success) << result.error;
    ASSERT_FALSE(result.sha256Hash.empty());

    std::ifstream in(result.destPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    const std::vector<uint8_t> movie((std::istreambuf_iterator<char>(in)), {});
    in.close(); // Windows: an open handle blocks remove_all in cleanup
    ASSERT_FALSE(movie.empty());

    // Structural validity: the movie parses as ISOBMFF end to end.
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > movie.size()) return false;
        std::memcpy(out, movie.data() + off, len);
        return true;
    };
    auto pr = byteback::carver::parseIsobmffBounded(movie.data(), movie.size(), 0, movie.size(), readAt);
    ASSERT_TRUE(pr.valid);
    EXPECT_EQ(pr.size, movie.size());
    EXPECT_GE(pr.confidence, 90);

    // Original frame payloads survive byte-for-byte.
    byteback::carver::VideoReconstructor rec;
    for (size_t i = 0; i < origFrames.size(); ++i) {
        const auto bytes = rec.extractFrameBytes(movie, i);
        ASSERT_EQ(bytes.size(), origFrames[i].size()) << "frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), origFrames[i].data(), bytes.size()), 0) << "frame " << i;
    }

    store.close();
    std::filesystem::remove(dbPath);
    std::filesystem::remove_all(destDir);
}

TEST(VideoReconstructor, WalkReportsPartialNalState) {
    auto stream = buildSpsPps();
    auto f1 = buildAvcFrame(true, 800, 0x11);
    auto f2 = buildAvcFrame(false, 300, 0x22);
    stream.insert(stream.end(), f1.begin(), f1.end());
    stream.insert(stream.end(), f2.begin(), f2.end());

    // Complete stream: clean boundary, nothing missing.
    VideoReconstructor rec;
    const auto whole = walkAvcStream(stream.data(), stream.size());
    ASSERT_EQ(whole.frames.size(), 2u);
    EXPECT_EQ(whole.validEnd, stream.size());
    EXPECT_EQ(whole.partialNalRemaining, 0u);

    // Cut inside the second frame's NAL payload: the walk must report how
    // many bytes the open NAL is missing.
    const size_t cutInside = stream.size() - 100;
    const auto part = walkAvcStream(stream.data(), cutInside);
    ASSERT_EQ(part.frames.size(), 1u) << "only the first frame is complete";
    EXPECT_EQ(part.partialNalRemaining, 100u);
    EXPECT_TRUE(part.frameOpen);
    EXPECT_EQ(part.validEnd, cutInside);
}

TEST(VideoReconstructor, ContinuationScoring) {
    auto stream = buildSpsPps();
    auto f1 = buildAvcFrame(true, 800, 0x11);
    auto f2 = buildAvcFrame(false, 300, 0x22);
    auto f3 = buildAvcFrame(false, 300, 0x23);
    stream.insert(stream.end(), f1.begin(), f1.end());
    stream.insert(stream.end(), f2.begin(), f2.end());
    stream.insert(stream.end(), f3.begin(), f3.end());

    // Fragment inside f2: first chunk ends 100 bytes into f2's NAL payload.
    const size_t f2start = stream.size() - f3.size() - f2.size();
    const size_t fragPoint = f2start + (f2.size() - 100);
    // Continuation cluster content = the stream bytes from fragPoint on.
    std::vector<uint8_t> cont(stream.begin() + fragPoint, stream.end());

    // The partial NAL is missing 100 bytes; after skipping them the walk
    // must find the remaining complete frame f3 (f2 completes at the skip).
    const int score = scoreAvcContinuation(cont.data(), cont.size(), 100);
    EXPECT_GE(score, 1);

    // Junk cluster scores zero.
    std::vector<uint8_t> junk(4096, 0x5A);
    EXPECT_EQ(scoreAvcContinuation(junk.data(), junk.size(), 100), 0);

    // Wrong skip misaligns the length prefixes: must not score.
    EXPECT_EQ(scoreAvcContinuation(cont.data(), cont.size(), 99), 0);
}

TEST(VideoReconstructor, FragmentedChainRebuildsAcrossClusters) {
    // Layout (32 KiB alignment): ftyp+mdat header at 128 KiB, stream chunk1
    // fills to the 160 KiB boundary, junk fill to 192 KiB, then the stream
    // continuation cluster at 192 KiB. The contiguous carve reads junk after
    // chunk1; only the fragmented chain recovers all five frames intact.
    constexpr uint32_t kAlign = 32u * 1024u;
    const auto sps = buildMinimalSps720p();

    std::vector<uint8_t> stream;
    appendBe32t(stream, static_cast<uint32_t>(sps.size()));
    stream.insert(stream.end(), sps.begin(), sps.end());
    appendNalt(stream, 0x68, 4, 0x43); // PPS
    std::vector<std::pair<size_t, size_t>> frameSpans; // (start, len) in stream
    auto pushFrame = [&](bool key, uint32_t payloadLen, uint8_t fill) {
        const size_t at = stream.size();
        appendNalt(stream, key ? 0x65 : 0x41, payloadLen, fill);
        frameSpans.emplace_back(at, stream.size() - at);
    };
    pushFrame(true, 20000, 0x11);   // f1 IDR
    pushFrame(false, 300, 0x22);    // f2
    pushFrame(false, 16000, 0x33);  // f3 fragmented across the boundary
    pushFrame(false, 300, 0x44);    // f4
    pushFrame(true, 18000, 0x55);   // f5 IDR

    const size_t chunk1Len = 32736; // stream bytes before the 160 KiB boundary
    ASSERT_LT(chunk1Len, stream.size());
    ASSERT_GT(chunk1Len, frameSpans[2].first); // cut inside f3
    ASSERT_LT(chunk1Len, frameSpans[2].first + frameSpans[2].second);

    std::vector<uint8_t> disk(1024 * 1024, 0);
    const uint64_t carveAbs = 128 * 1024;
    std::vector<uint8_t> head;
    appendBe32t(head, 24); head.insert(head.end(), {'f', 't', 'y', 'p', 'i', 's', 'o', 'm'});
    head.insert(head.end(), 12, 0);
    appendBe32t(head, 400000); // camera oversized contiguous mdat allocation
    head.insert(head.end(), {'m', 'd', 'a', 't'});
    std::memcpy(disk.data() + carveAbs, head.data(), head.size());
    const uint64_t streamAbs = carveAbs + head.size();
    std::memcpy(disk.data() + streamAbs, stream.data(), chunk1Len);
    // junk fill between the two clusters
    for (uint64_t p = streamAbs + chunk1Len; p < 192u * 1024u; ++p) disk[p] = 0x5A;
    const size_t chunk2Len = std::min<size_t>(kAlign, stream.size() - chunk1Len);
    std::memcpy(disk.data() + 192 * 1024, stream.data() + chunk1Len, stream.size() - chunk1Len);
    (void)chunk2Len;

    byteback::DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;
    byteback::MetadataStore store;
    const auto dbPath = bytebackTestTemp("bb_video_frag", ".db").string();
    std::filesystem::remove(dbPath);
    ASSERT_TRUE(store.open(dbPath));
    const int64_t scanId = store.createScan(0, "deep", reader.getDiskSize() / sectorSize);
    ASSERT_GT(scanId, 0);

    std::vector<byteback::FileRecord> found;
    std::atomic<bool> running{true};
    byteback::ScanBounds bounds;
    byteback::ScanTarget target;
    byteback::runDeepScan(reader, [&](const byteback::FileRecord& fr) {
        if (!fr.name.empty()) {
            found.push_back(fr);
            store.insertFile(scanId, fr);
        }
    }, [&](uint64_t, uint64_t) {}, &running, nullptr, bounds, target, nullptr);

    const byteback::FileRecord* recon = nullptr;
    for (const auto& fr : found) {
        if (fr.reconstructed && fr.source == "video_reconstructed") { recon = &fr; break; }
    }
    ASSERT_NE(recon, nullptr) << "no reconstruction emitted";
    EXPECT_TRUE(recon->reconstructJson.find("\"chunks\"") != std::string::npos)
        << "fragmented chain did not win over the truncated contiguous carve";

    const auto fromDb = store.getFiles(scanId, 0, 1000);
    const byteback::FileRecord* dbRecon = nullptr;
    for (const auto& fr : fromDb) {
        if (fr.reconstructed) { dbRecon = &fr; break; }
    }
    ASSERT_NE(dbRecon, nullptr);

    const auto destDir = bytebackTestTemp("bb_video_frag_out").string();
    std::filesystem::remove_all(destDir);
    byteback::RecoveryEngine engine;
    auto result = engine.recoverFile(reader, *dbRecon, destDir);
    ASSERT_TRUE(result.success) << result.error;

    std::ifstream in(result.destPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    const std::vector<uint8_t> movie((std::istreambuf_iterator<char>(in)), {});
    in.close();
    ASSERT_FALSE(movie.empty());

    // All five original frames byte-exact — including f3 split across clusters.
    byteback::carver::VideoReconstructor rec;
    ASSERT_EQ(frameSpans.size(), 5u);
    for (size_t i = 0; i < frameSpans.size(); ++i) {
        const auto bytes = rec.extractFrameBytes(movie, i);
        ASSERT_EQ(bytes.size(), frameSpans[i].second) << "frame " << i;
        if (std::memcmp(bytes.data(), stream.data() + frameSpans[i].first, bytes.size()) != 0) {
            size_t diffAt = 0;
            while (diffAt < bytes.size() && bytes[diffAt] == stream[frameSpans[i].first + diffAt]) ++diffAt;
            std::cerr << "FRAME" << i << " firstdiff=" << diffAt << " got=" << (int)bytes[diffAt]
                      << " want=" << (int)stream[frameSpans[i].first + diffAt] << std::endl;
        }
        EXPECT_EQ(std::memcmp(bytes.data(), stream.data() + frameSpans[i].first, bytes.size()), 0)
            << "frame " << i << " payload mismatch";
    }

    store.close();
    std::filesystem::remove(dbPath);
    std::filesystem::remove_all(destDir);
}
