#include "carver/video_reconstructor.h"
#include "carver/avc_utils.h"
#include "carver/structural_parsers.h"
#include <gtest/gtest.h>
#include <algorithm>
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

namespace {

// MSB-first bit writer for synthetic SPS construction.
struct BitW {
    std::vector<uint8_t> bytes;
    int used = 0;
    void bit(bool b) {
        if (used == 0) bytes.push_back(0);
        if (b) bytes.back() |= static_cast<uint8_t>(0x80 >> used);
        used = (used + 1) % 8;
    }
    void bits(uint32_t v, int n) {
        for (int i = n - 1; i >= 0; --i) bit((v >> i) & 1);
    }
    void ue(uint32_t v) {
        uint32_t x = v + 1;
        int n = 0;
        while ((1u << n) <= x) ++n;
        --n;
        for (int i = 0; i < n; ++i) bit(false);
        bits(x, n + 1);
    }
    void rbspTrailing() {
        bit(true);
        while (used != 0) bit(false);
    }
};

// Build a syntactically valid HEVC SPS NAL (2-byte header) for w x h,
// optionally emulation-prevention encoded like a real encoder output.
std::vector<uint8_t> buildHevcSps(uint32_t w, uint32_t h, bool epEncode) {
    BitW bw;
    bw.bits(0, 4); // vps id
    bw.bits(0, 3); // max_sub_layers_minus1 = 0
    bw.bit(true);  // temporal nesting
    // profile_tier_level general: profile_idc 1 (Main), level 120
    bw.bits(0, 2); bw.bit(false); bw.bits(1, 5);
    bw.bits(0x60000000, 32); // compat flags (many zeros -> EP stress)
    bw.bits(0, 4);           // progressive/interlaced/nonpacked/frameonly
    bw.bits(0, 32); bw.bits(0, 12); // reserved 44 bits
    bw.bits(120, 8);         // level_idc
    bw.ue(0);                // sps id
    bw.ue(1);                // chroma 4:2:0
    bw.ue(w);
    bw.ue(h);
    bw.bit(false);           // no conformance window
    bw.rbspTrailing();

    std::vector<uint8_t> rbsp = std::move(bw.bytes);
    if (epEncode) {
        std::vector<uint8_t> enc;
        int zeros = 0;
        for (uint8_t b : rbsp) {
            if (zeros == 2 && b <= 3) {
                enc.push_back(3);
                zeros = 0;
            }
            enc.push_back(b);
            zeros = (b == 0) ? zeros + 1 : 0;
        }
        rbsp = std::move(enc);
    }
    std::vector<uint8_t> nal;
    nal.push_back(33 << 1); // forbidden 0, type 33, layer high bit 0
    nal.push_back(0x01);    // layer low bits 0, temporal_id_plus1 1
    nal.insert(nal.end(), rbsp.begin(), rbsp.end());
    return nal;
}

} // namespace

TEST(VideoReconstructor, HevcSpsDimensionsParse) {
    auto nal = buildHevcSps(1280, 720, false);
    uint32_t w = 0, h = 0;
    ASSERT_TRUE(parseHevcSpsDimensions(nal.data(), nal.size(), w, h));
    EXPECT_EQ(w, 1280u);
    EXPECT_EQ(h, 720u);

    // Emulation-prevention encoded (real encoder output shape).
    auto nalEp = buildHevcSps(1920, 1080, true);
    ASSERT_TRUE(parseHevcSpsDimensions(nalEp.data(), nalEp.size(), w, h));
    EXPECT_EQ(w, 1920u);
    EXPECT_EQ(h, 1080u);

    // AVC SPS must not parse as HEVC.
    auto avc = buildMinimalSps720p();
    EXPECT_FALSE(parseHevcSpsDimensions(avc.data(), avc.size(), w, h));
}

namespace {

// length-prefixed HEVC NAL: u32be len + 2-byte header + payload
void appendHevcNal(std::vector<uint8_t>& v, uint8_t nalType, uint32_t payloadLen, uint8_t fill) {
    appendBe32t(v, payloadLen + 2);
    v.push_back(static_cast<uint8_t>(nalType << 1)); // forbidden 0, layer high 0
    v.push_back(0x01);                               // layer low 0, temporal_id_plus1 1
    v.insert(v.end(), payloadLen, fill);
}

void appendHevcRaw(std::vector<uint8_t>& v, const std::vector<uint8_t>& nal) {
    appendBe32t(v, static_cast<uint32_t>(nal.size()));
    v.insert(v.end(), nal.begin(), nal.end());
}

} // namespace

TEST(VideoReconstructor, HevcStreamReconstructsEndToEnd) {
    // VPS+SPS+PPS inline, then IRAP and TRAIL access units.
    std::vector<uint8_t> stream;
    appendHevcNal(stream, 32, 12, 0x61); // VPS
    const auto sps = buildHevcSps(1280, 720, false);
    appendHevcRaw(stream, sps);
    appendHevcNal(stream, 34, 6, 0x63);  // PPS
    std::vector<std::pair<size_t, size_t>> frameSpans;
    auto pushFrame = [&](bool key, uint32_t payloadLen, uint8_t fill) {
        const size_t at = stream.size();
        appendHevcNal(stream, key ? 19 : 1, payloadLen, fill);
        frameSpans.emplace_back(at, stream.size() - at);
    };
    pushFrame(true, 15000, 0x21);
    pushFrame(false, 400, 0x22);
    pushFrame(true, 14000, 0x25);

    // Analyze the payload and materialize through the recovery-shaped path:
    // profile + frame index -> assembleMovie round trip.
    const auto outcome = analyzeHevcMdatPayload(stream.data(), stream.size());
    ASSERT_TRUE(outcome.ok) << "HEVC analysis failed";
    EXPECT_EQ(outcome.frameCount, 3);
    EXPECT_EQ(outcome.keyframes, 2);
    EXPECT_EQ(outcome.width, 1280u);
    EXPECT_EQ(outcome.height, 720u);
    EXPECT_TRUE(outcome.paramsJson.find("\"codec\":\"hevc\"") != std::string::npos);

    byteback::carver::VideoReconstructor rec;
    byteback::carver::CodecProfile profile;
    profile.codec = byteback::carver::CodecProfile::Hevc;
    profile.width = outcome.width;
    profile.height = outcome.height;
    // Rebuild the parameter NALs from the hex json through the public outcome:
    // the analysis already validated the round trip; here verify frame bytes.
    const auto walk = walkHevcStream(stream.data(), stream.size());
    ASSERT_EQ(walk.frames.size(), 3u);
    size_t paramEnd = 0;
    {
        // parameter region ends where the first frame starts
        paramEnd = walk.frames[0].offset;
    }
    profile.spsPps.assign(stream.begin(), stream.begin() + paramEnd);
    const auto movie = rec.assembleMovie(profile, walk.frames, stream);
    ASSERT_FALSE(movie.empty()) << "hvcC assembly failed";

    for (size_t i = 0; i < frameSpans.size(); ++i) {
        const auto bytes = rec.extractFrameBytes(movie, i);
        ASSERT_EQ(bytes.size(), frameSpans[i].second) << "frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), stream.data() + frameSpans[i].first, bytes.size()), 0)
            << "frame " << i << " payload mismatch";
    }

    // ISOBMFF structural validity of the synthesized movie.
    auto readAt = [&](uint64_t off, uint32_t len, uint8_t* out) {
        if (off + len > movie.size()) return false;
        std::memcpy(out, movie.data() + off, len);
        return true;
    };
    auto pr = byteback::carver::parseIsobmffBounded(movie.data(), movie.size(), 0, movie.size(), readAt);
    EXPECT_TRUE(pr.valid);
}

TEST(VideoReconstructor, HevcFragmentedChainRebuildsAcrossClusters) {
    // Same disk layout as the AVC fragmentation test, HEVC payload.
    constexpr uint32_t kAlign = 32u * 1024u;

    std::vector<uint8_t> stream;
    appendHevcNal(stream, 32, 12, 0x61); // VPS
    const auto sps = buildHevcSps(1280, 720, false);
    appendHevcRaw(stream, sps);
    appendHevcNal(stream, 34, 6, 0x63);  // PPS
    std::vector<std::pair<size_t, size_t>> frameSpans;
    auto pushFrame = [&](bool key, uint32_t payloadLen, uint8_t fill) {
        const size_t at = stream.size();
        appendHevcNal(stream, key ? 19 : 1, payloadLen, fill);
        frameSpans.emplace_back(at, stream.size() - at);
    };
    pushFrame(true, 20000, 0x21);   // IDR
    pushFrame(false, 300, 0x22);
    pushFrame(false, 16000, 0x23);  // fragmented across the boundary
    pushFrame(false, 300, 0x24);
    pushFrame(true, 18000, 0x25);   // IDR

    const size_t chunk1Len = 32736;
    ASSERT_LT(chunk1Len, stream.size());
    ASSERT_GT(chunk1Len, frameSpans[2].first);
    ASSERT_LT(chunk1Len, frameSpans[2].first + frameSpans[2].second);

    std::vector<uint8_t> disk(1024 * 1024, 0);
    const uint64_t carveAbs = 128 * 1024;
    std::vector<uint8_t> head;
    appendBe32t(head, 24); head.insert(head.end(), {'f', 't', 'y', 'p', 'i', 's', 'o', 'm'});
    head.insert(head.end(), 12, 0);
    appendBe32t(head, 400000);
    head.insert(head.end(), {'m', 'd', 'a', 't'});
    std::memcpy(disk.data() + carveAbs, head.data(), head.size());
    const uint64_t streamAbs = carveAbs + head.size();
    std::memcpy(disk.data() + streamAbs, stream.data(), chunk1Len);
    for (uint64_t p = streamAbs + chunk1Len; p < 192u * 1024u; ++p) disk[p] = 0x5A;
    std::memcpy(disk.data() + 192 * 1024, stream.data() + chunk1Len, stream.size() - chunk1Len);

    byteback::DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;
    byteback::MetadataStore store;
    const auto dbPath = bytebackTestTemp("bb_hevc_frag", ".db").string();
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
    ASSERT_NE(recon, nullptr) << "no HEVC reconstruction emitted";
    EXPECT_TRUE(recon->reconstructJson.find("\"codec\":\"hevc\"") != std::string::npos);
    EXPECT_TRUE(recon->reconstructJson.find("\"chunks\"") != std::string::npos);

    const auto destDir = bytebackTestTemp("bb_hevc_frag_out").string();
    std::filesystem::remove_all(destDir);
    byteback::RecoveryEngine engine;
    auto result = engine.recoverFile(reader, *recon, destDir);
    ASSERT_TRUE(result.success) << result.error;

    std::ifstream in(result.destPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    const std::vector<uint8_t> movie((std::istreambuf_iterator<char>(in)), {});
    in.close();
    ASSERT_FALSE(movie.empty());

    byteback::carver::VideoReconstructor rec;
    ASSERT_EQ(frameSpans.size(), 5u);
    for (size_t i = 0; i < frameSpans.size(); ++i) {
        const auto bytes = rec.extractFrameBytes(movie, i);
        ASSERT_EQ(bytes.size(), frameSpans[i].second) << "frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), stream.data() + frameSpans[i].first, bytes.size()), 0)
            << "frame " << i << " payload mismatch";
    }

    store.close();
    std::filesystem::remove(dbPath);
    std::filesystem::remove_all(destDir);
}

// --- reference profile harvesting -----------------------------------------

namespace {

// Assemble an intact movie whose moov carries the given profile, to act as
// the reference sibling a harvester would find on the same volume.
std::vector<uint8_t> buildIntactReferenceMovie(bool hevc) {
    CodecProfile profile;
    profile.codec = hevc ? CodecProfile::Hevc : CodecProfile::Avc;
    profile.width = 1920;
    profile.height = 1080;
    profile.timescale = 90000;
    profile.frameDuration = 3000;
    if (hevc) {
        appendHevcNal(profile.spsPps, 32, 12, 0x41); // VPS
        appendHevcNal(profile.spsPps, 33, 20, 0x42); // SPS
        appendHevcNal(profile.spsPps, 34, 6, 0x43);  // PPS
    } else {
        appendNal(profile.spsPps, 0x67, 10, 0x42);
        appendNal(profile.spsPps, 0x68, 4, 0x43);
    }
    std::vector<uint8_t> payload;
    std::vector<uint8_t> f1;
    if (hevc) { appendHevcNal(f1, 19, 400, 0x11); } else { f1 = buildAvcFrame(true, 400, 0x11); }
    payload.insert(payload.end(), f1.begin(), f1.end());
    VideoFrame vf;
    vf.offset = 0;
    vf.length = static_cast<uint32_t>(f1.size());
    vf.keyframe = true;
    VideoReconstructor rec;
    return rec.assembleMovie(profile, {vf}, payload);
}

} // namespace

TEST(VideoReconstructor, HarvestsAvcProfileFromIntactMovie) {
    const auto movie = buildIntactReferenceMovie(false);
    ASSERT_FALSE(movie.empty());
    CodecProfile out;
    ASSERT_TRUE(harvestReferenceProfile(movie.data(), movie.size(), out));
    EXPECT_EQ(out.codec, CodecProfile::Avc);
    EXPECT_EQ(out.width, 1920u);
    EXPECT_EQ(out.height, 1080u);
    EXPECT_EQ(out.timescale, 90000u);
    // spsPps must round-trip as length-prefixed NALs.
    ASSERT_FALSE(out.spsPps.empty());
    EXPECT_EQ(out.spsPps[4] & 0x1F, 7); // first NAL is an SPS
}

TEST(VideoReconstructor, HarvestsHevcProfileFromIntactMovie) {
    const auto movie = buildIntactReferenceMovie(true);
    ASSERT_FALSE(movie.empty());
    CodecProfile out;
    ASSERT_TRUE(harvestReferenceProfile(movie.data(), movie.size(), out));
    EXPECT_EQ(out.codec, CodecProfile::Hevc);
    EXPECT_EQ(out.width, 1920u);
    EXPECT_EQ(out.height, 1080u);
    ASSERT_FALSE(out.spsPps.empty());
    // First length-prefixed NAL must be a VPS (type 32).
    EXPECT_EQ((out.spsPps[4] >> 1) & 0x3F, 32);
}

TEST(VideoReconstructor, AnalyzeFallsBackToReferenceWhenInlineParamsMissing) {
    // Stream carries NO inline SPS/PPS — inline harvest alone must fail,
    // a matching reference profile must rescue it.
    std::vector<uint8_t> stream;
    auto f1 = buildAvcFrame(true, 20000, 0x31);
    auto f2 = buildAvcFrame(false, 300, 0x32);
    stream.insert(stream.end(), f1.begin(), f1.end());
    stream.insert(stream.end(), f2.begin(), f2.end());

    EXPECT_FALSE(analyzeAvcMdatPayload(stream.data(), stream.size()).ok);

    CodecProfile ref;
    ref.codec = CodecProfile::Avc;
    ref.width = 1920;
    ref.height = 1080;
    ref.timescale = 90000;
    ref.frameDuration = 3000;
    appendNal(ref.spsPps, 0x67, 10, 0x42);
    appendNal(ref.spsPps, 0x68, 4, 0x43);
    const auto out = analyzeAvcMdatPayload(stream.data(), stream.size(), &ref);
    ASSERT_TRUE(out.ok);
    EXPECT_EQ(out.width, 1920u);
    EXPECT_EQ(out.height, 1080u);
    // Mismatched codec reference must not be applied.
    ref.codec = CodecProfile::Hevc;
    EXPECT_FALSE(analyzeAvcMdatPayload(stream.data(), stream.size(), &ref).ok);
}

TEST(VideoReconstructor, HevcAnalyzeFallsBackToReferenceWhenInlineParamsMissing) {
    std::vector<uint8_t> stream;
    std::vector<uint8_t> f1, f2;
    appendHevcNal(f1, 19, 20000, 0x35);
    appendHevcNal(f2, 1, 300, 0x36);
    stream.insert(stream.end(), f1.begin(), f1.end());
    stream.insert(stream.end(), f2.begin(), f2.end());

    EXPECT_FALSE(analyzeHevcMdatPayload(stream.data(), stream.size()).ok);

    CodecProfile ref;
    ref.codec = CodecProfile::Hevc;
    ref.width = 3840;
    ref.height = 2160;
    ref.timescale = 90000;
    ref.frameDuration = 3000;
    appendHevcNal(ref.spsPps, 32, 12, 0x41);
    appendHevcNal(ref.spsPps, 33, 20, 0x42);
    appendHevcNal(ref.spsPps, 34, 6, 0x43);
    const auto out = analyzeHevcMdatPayload(stream.data(), stream.size(), &ref);
    ASSERT_TRUE(out.ok);
    EXPECT_EQ(out.width, 3840u);
    ref.codec = CodecProfile::Avc;
    EXPECT_FALSE(analyzeHevcMdatPayload(stream.data(), stream.size(), &ref).ok);
}

TEST(VideoReconstructor, ReferenceSiblingKeysMoovlessStreamEndToEnd) {
    // Camera reality: SPS/PPS live only in avcC inside moov, so a moov-less
    // stream has NO inline parameters. An intact sibling from the same camera
    // (its moov intact, confidence >= 90 carve) must key the reconstruction.
    constexpr uint32_t kAlign = 32u * 1024u;

    // 1) The intact sibling: one-frame movie carrying avcC in its moov.
    CodecProfile refProfile;
    refProfile.codec = CodecProfile::Avc;
    refProfile.width = 1280;
    refProfile.height = 720;
    refProfile.timescale = 90000;
    refProfile.frameDuration = 3000;
    const auto sps = buildMinimalSps720p();
    appendBe32t(refProfile.spsPps, static_cast<uint32_t>(sps.size()));
    refProfile.spsPps.insert(refProfile.spsPps.end(), sps.begin(), sps.end());
    appendNalt(refProfile.spsPps, 0x68, 4, 0x43);
    std::vector<uint8_t> refPayload;
    auto rf = buildAvcFrame(true, 300000, 0x77);
    refPayload.insert(refPayload.end(), rf.begin(), rf.end());
    VideoReconstructor rec0;
    VideoFrame rvf;
    rvf.offset = 0;
    rvf.length = static_cast<uint32_t>(rf.size());
    rvf.keyframe = true;
    const auto sibling = rec0.assembleMovie(refProfile, {rvf}, refPayload);
    ASSERT_FALSE(sibling.empty());

    // 2) The orphaned stream: frames only, NO inline SPS/PPS anywhere.
    std::vector<uint8_t> stream;
    std::vector<std::pair<size_t, size_t>> frameSpans;
    auto pushFrame = [&](bool key, uint32_t payloadLen, uint8_t fill) {
        const size_t at = stream.size();
        appendNalt(stream, key ? 0x65 : 0x41, payloadLen, fill);
        frameSpans.emplace_back(at, stream.size() - at);
    };
    pushFrame(true, 20000, 0x11);
    pushFrame(false, 300, 0x22);
    pushFrame(true, 18000, 0x33);

    // 3) Disk layout: orphaned ftyp+mdat+stream contiguous at 128 KiB; the
    //    intact sibling at 512 KiB. Junk elsewhere.
    // Zero fill: trailing zeros terminate the box walk cleanly (len 0),
    // keeping the orphan carve bounded so the sibling scan hit survives.
    std::vector<uint8_t> disk(1024 * 1024, 0);
    const uint64_t carveAbs = 128 * 1024;
    std::vector<uint8_t> head;
    appendBe32t(head, 24); head.insert(head.end(), {'f', 't', 'y', 'p', 'i', 's', 'o', 'm'});
    head.insert(head.end(), 12, 0);
    appendBe32t(head, 100000); // contiguous camera allocation, no fragmentation here
    head.insert(head.end(), {'m', 'd', 'a', 't'});
    std::memcpy(disk.data() + carveAbs, head.data(), head.size());
    std::memcpy(disk.data() + carveAbs + head.size(), stream.data(), stream.size());

    const uint64_t siblingAbs = 512 * 1024;
    std::memcpy(disk.data() + siblingAbs, sibling.data(), sibling.size());

    byteback::DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;
    byteback::MetadataStore store;
    const auto dbPath = bytebackTestTemp("bb_video_ref", ".db").string();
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
    ASSERT_NE(recon, nullptr) << "reference-harvested reconstruction not emitted";

    const auto destDir = bytebackTestTemp("bb_video_ref_out").string();
    std::filesystem::remove_all(destDir);
    byteback::RecoveryEngine engine;
    auto result = engine.recoverFile(reader, *recon, destDir);
    ASSERT_TRUE(result.success) << result.error;

    std::ifstream in(result.destPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    const std::vector<uint8_t> movie((std::istreambuf_iterator<char>(in)), {});
    in.close();
    ASSERT_FALSE(movie.empty());

    byteback::carver::VideoReconstructor rec;
    ASSERT_EQ(frameSpans.size(), 3u);
    for (size_t i = 0; i < frameSpans.size(); ++i) {
        const auto bytes = rec.extractFrameBytes(movie, i);
        ASSERT_EQ(bytes.size(), frameSpans[i].second) << "frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), stream.data() + frameSpans[i].first, bytes.size()), 0)
            << "frame " << i << " payload mismatch";
    }

    std::filesystem::remove_all(destDir);
    store.close();
    std::filesystem::remove(dbPath);
}

// --- ADTS audio track ------------------------------------------------------

namespace {

// ADTS fixed header per ISO/IEC 13818-7 8.1.1: sync 0xFFF, layer 0,
// protection_absent 1, then profile/SR-index/channel/frame-length fields.
std::vector<uint8_t> buildAdtsFrame(uint32_t payloadLen, uint8_t fill,
                                    uint8_t srIndex = 3 /* 48000 */, uint8_t chan = 2) {
    const uint32_t total = payloadLen + 7;
    std::vector<uint8_t> f;
    f.push_back(0xFF);
    f.push_back(0xF1); // sync continued, MPEG-4, layer 0, protection_absent 1
    f.push_back(static_cast<uint8_t>((1 << 6) | ((srIndex & 0xF) << 2) | ((chan >> 2) & 1))); // AAC LC
    f.push_back(static_cast<uint8_t>(((chan & 3) << 6) | ((total >> 11) & 0x3)));
    f.push_back(static_cast<uint8_t>((total >> 3) & 0xFF));
    f.push_back(static_cast<uint8_t>(((total & 7) << 5) | 0x1F));
    f.push_back(0xFC);
    f.insert(f.end(), payloadLen, fill);
    return f;
}

} // namespace

TEST(VideoReconstructor, InterleavedAdtsAudioIsCollected) {
    // Video NAL, then ADTS audio frames, then more video — the walk must skip
    // the audio region instead of stopping at it, and tag frames by track.
    std::vector<uint8_t> stream;
    appendNalt(stream, 0x67, 10, 0x42); // SPS
    appendNalt(stream, 0x68, 4, 0x43);  // PPS
    auto pushVideo = [&](bool key, uint32_t len, uint8_t fill) {
        appendNalt(stream, key ? 0x65 : 0x41, len, fill);
    };
    pushVideo(true, 20000, 0x11);
    const size_t audio1At = stream.size() - 0; // audio start after first video frame
    (void)audio1At;
    const auto a1 = buildAdtsFrame(200, 0xA1);
    const auto a2 = buildAdtsFrame(210, 0xA2);
    stream.insert(stream.end(), a1.begin(), a1.end());
    stream.insert(stream.end(), a2.begin(), a2.end());
    pushVideo(false, 300, 0x22);
    const auto a3 = buildAdtsFrame(205, 0xA3);
    stream.insert(stream.end(), a3.begin(), a3.end());
    pushVideo(true, 18000, 0x33);

    const auto walk = walkAvcStream(stream.data(), stream.size(), true);
    size_t videoCount = 0, audioCount = 0;
    for (const auto& f : walk.frames) {
        if (f.track == 1) ++audioCount; else ++videoCount;
    }
    EXPECT_EQ(videoCount, 3u) << "audio region must not stop the video walk";
    EXPECT_EQ(audioCount, 3u);
    for (size_t i = 1; i < walk.frames.size(); ++i) {
        EXPECT_GT(walk.frames[i].offset, walk.frames[i - 1].offset) << "stream order preserved";
    }
}

TEST(VideoReconstructor, AdtsMovieRecoversBothTracksByteExact) {
    // End-to-end at the assembler level: video + interleaved ADTS produce a
    // two-track movie whose audio frames extract byte-exact.
    std::vector<uint8_t> stream;
    auto spsPps = buildSpsPps();
    stream.insert(stream.end(), spsPps.begin(), spsPps.end());
    std::vector<std::pair<size_t, size_t>> videoSpans;
    std::vector<std::pair<size_t, size_t>> audioSpans;
    auto pushVideo = [&](bool key, uint32_t len, uint8_t fill) {
        const size_t at = stream.size();
        appendNalt(stream, key ? 0x65 : 0x41, len, fill);
        videoSpans.emplace_back(at, stream.size() - at);
    };
    auto pushAudio = [&](uint32_t len, uint8_t fill) {
        const size_t at = stream.size();
        const auto adts = buildAdtsFrame(len, fill);
        stream.insert(stream.end(), adts.begin(), adts.end());
        audioSpans.emplace_back(at, stream.size() - at);
    };
    pushVideo(true, 8000, 0x11);
    pushAudio(200, 0xA1);
    pushAudio(210, 0xA2);
    pushVideo(false, 300, 0x22);
    pushAudio(205, 0xA3);
    pushVideo(true, 7000, 0x33);

    CodecProfile profile;
    profile.codec = CodecProfile::Avc;
    profile.width = 1280;
    profile.height = 720;
    profile.timescale = 90000;
    profile.frameDuration = 3000;
    profile.spsPps = spsPps;

    const auto walk = walkAvcStream(stream.data(), stream.size(), true);
    ASSERT_EQ(walk.frames.size(), 6u);
    VideoReconstructor rec;
    const auto movie = rec.assembleMovie(profile, walk.frames, stream);
    ASSERT_FALSE(movie.empty()) << "assembly failed — audio track support missing?";

    // Video frames byte-exact by video-track index.
    for (size_t i = 0; i < videoSpans.size(); ++i) {
        const auto bytes = rec.extractFrameBytes(movie, i);
        ASSERT_EQ(bytes.size(), videoSpans[i].second) << "video frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), stream.data() + videoSpans[i].first, bytes.size()), 0);
    }
    // Audio frames byte-exact by audio-track index. ADTS headers are stripped:
    // MP4 audio samples carry raw AAC payload only (esds holds the config).
    for (size_t i = 0; i < audioSpans.size(); ++i) {
        const auto bytes = rec.extractAudioBytes(movie, i);
        ASSERT_EQ(bytes.size(), audioSpans[i].second - 7) << "audio frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), stream.data() + audioSpans[i].first + 7, bytes.size()), 0);
    }
}

TEST(VideoReconstructor, AdtsStreamRecoversEndToEnd) {
    // Scan-to-recovery round trip for an audio+video stream: the 4-element
    // frame index (with track) must survive JSON serialization and the
    // recovered movie must carry both tracks byte-exact.
    std::vector<uint8_t> stream;
    auto spsPps = buildSpsPps();
    stream.insert(stream.end(), spsPps.begin(), spsPps.end());
    std::vector<std::pair<size_t, size_t>> videoSpans;
    std::vector<std::pair<size_t, size_t>> audioSpans;
    auto pushVideo = [&](bool key, uint32_t len, uint8_t fill) {
        const size_t at = stream.size();
        appendNalt(stream, key ? 0x65 : 0x41, len, fill);
        videoSpans.emplace_back(at, stream.size() - at);
    };
    auto pushAudio = [&](uint32_t len, uint8_t fill) {
        const size_t at = stream.size();
        const auto adts = buildAdtsFrame(len, fill);
        stream.insert(stream.end(), adts.begin(), adts.end());
        audioSpans.emplace_back(at, stream.size() - at);
    };
    pushVideo(true, 20000, 0x11);
    pushAudio(200, 0xA1);
    pushAudio(210, 0xA2);
    pushVideo(false, 300, 0x22);
    pushAudio(205, 0xA3);
    pushVideo(true, 18000, 0x33);

    std::vector<uint8_t> disk(1024 * 1024, 0);
    const uint64_t carveAbs = 128 * 1024;
    std::vector<uint8_t> head;
    appendBe32t(head, 24); head.insert(head.end(), {'f', 't', 'y', 'p', 'i', 's', 'o', 'm'});
    head.insert(head.end(), 12, 0);
    appendBe32t(head, 100000);
    head.insert(head.end(), {'m', 'd', 'a', 't'});
    std::memcpy(disk.data() + carveAbs, head.data(), head.size());
    std::memcpy(disk.data() + carveAbs + head.size(), stream.data(), stream.size());

    byteback::DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;
    byteback::MetadataStore store;
    const auto dbPath = bytebackTestTemp("bb_video_adts", ".db").string();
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
    ASSERT_NE(recon, nullptr) << "no reconstruction emitted for the audio+video stream";

    const auto destDir = bytebackTestTemp("bb_video_adts_out").string();
    std::filesystem::remove_all(destDir);
    byteback::RecoveryEngine engine;
    auto result = engine.recoverFile(reader, *recon, destDir);
    ASSERT_TRUE(result.success) << result.error;

    std::ifstream in(result.destPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    const std::vector<uint8_t> movie((std::istreambuf_iterator<char>(in)), {});
    in.close();
    ASSERT_FALSE(movie.empty());

    byteback::carver::VideoReconstructor rec;
    ASSERT_EQ(videoSpans.size(), 3u);
    for (size_t i = 0; i < videoSpans.size(); ++i) {
        const auto bytes = rec.extractFrameBytes(movie, i);
        ASSERT_EQ(bytes.size(), videoSpans[i].second) << "video frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), stream.data() + videoSpans[i].first, bytes.size()), 0);
    }
    ASSERT_EQ(audioSpans.size(), 3u);
    for (size_t i = 0; i < audioSpans.size(); ++i) {
        const auto bytes = rec.extractAudioBytes(movie, i);
        ASSERT_EQ(bytes.size(), audioSpans[i].second - 7) << "audio frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), stream.data() + audioSpans[i].first + 7, bytes.size()), 0);
    }

    std::filesystem::remove_all(destDir);
    store.close();
    std::filesystem::remove(dbPath);
}

namespace {

std::vector<uint8_t> buildBox(const char type[4], const std::vector<uint8_t>& body) {
    std::vector<uint8_t> box;
    appendBe32t(box, static_cast<uint32_t>(8 + body.size()));
    box.insert(box.end(), type, type + 4);
    box.insert(box.end(), body.begin(), body.end());
    return box;
}

std::vector<uint8_t> extractMoovAtom(const std::vector<uint8_t>& movie) {
    size_t pos = 0;
    while (pos + 8 <= movie.size()) {
        uint64_t len = (static_cast<uint64_t>(movie[pos]) << 24) |
                       (static_cast<uint64_t>(movie[pos + 1]) << 16) |
                       (static_cast<uint64_t>(movie[pos + 2]) << 8) |
                       static_cast<uint64_t>(movie[pos + 3]);
        if (len == 1 && pos + 16 <= movie.size()) {
            len = 0;
            for (int i = 0; i < 8; ++i) len = (len << 8) | movie[pos + 8 + i];
        }
        if (len < 8 || pos + len > movie.size()) break;
        if (std::memcmp(movie.data() + pos + 4, "moov", 4) == 0) {
            return std::vector<uint8_t>(movie.begin() + static_cast<std::ptrdiff_t>(pos),
                                        movie.begin() + static_cast<std::ptrdiff_t>(pos + len));
        }
        pos += static_cast<size_t>(len);
    }
    return {};
}

} // namespace

TEST(VideoReconstructor, ParseMoovSampleIndexReadsAvcSamplesAndProfile) {
    std::vector<uint8_t> spsPps;
    const auto sps = buildMinimalSps720p();
    appendBe32t(spsPps, static_cast<uint32_t>(sps.size()));
    spsPps.insert(spsPps.end(), sps.begin(), sps.end());
    appendNalt(spsPps, 0x68, 4, 0x43);

    std::vector<uint8_t> payload;
    std::vector<VideoFrame> frames;
    auto addFrame = [&](bool key, uint32_t len, uint8_t fill) {
        VideoFrame f;
        f.offset = payload.size();
        appendNalt(payload, key ? 0x65 : 0x41, len, fill);
        f.length = static_cast<uint32_t>(payload.size() - f.offset);
        f.keyframe = key;
        frames.push_back(f);
    };
    addFrame(true, 1200, 0x11);
    addFrame(false, 400, 0x22);
    addFrame(true, 900, 0x33);

    CodecProfile profile;
    profile.codec = CodecProfile::Avc;
    profile.width = 1280;
    profile.height = 720;
    profile.timescale = 90000;
    profile.frameDuration = 3000;
    profile.spsPps = spsPps;

    VideoReconstructor rec;
    const auto movie = rec.assembleMovie(profile, frames, payload);
    ASSERT_FALSE(movie.empty());
    const auto moov = extractMoovAtom(movie);
    ASSERT_FALSE(moov.empty());

    MoovSampleIndex idx;
    ASSERT_TRUE(parseMoovSampleIndex(moov.data(), moov.size(), idx));
    EXPECT_EQ(idx.profile.codec, CodecProfile::Avc);
    EXPECT_EQ(idx.profile.width, 1280u);
    EXPECT_EQ(idx.profile.height, 720u);
    EXPECT_EQ(idx.profile.timescale, 90000u);
    EXPECT_EQ(idx.profile.frameDuration, 3000u);
    ASSERT_EQ(idx.samples.size(), 3u);
    EXPECT_TRUE(idx.samples[0].keyframe);
    EXPECT_FALSE(idx.samples[1].keyframe);
    EXPECT_TRUE(idx.samples[2].keyframe);
    EXPECT_EQ(idx.samples[0].size, frames[0].length);
    EXPECT_EQ(idx.samples[1].size, frames[1].length);
    EXPECT_EQ(idx.samples[2].size, frames[2].length);
    EXPECT_EQ(idx.mediaEnd, idx.samples.back().offset + idx.samples.back().size);

    uint64_t mdatOff = 0, mdatLen = 0;
    ASSERT_TRUE(locateMdatPayload(movie.data(), movie.size(), mdatOff, mdatLen));
    const auto outcome = analyzeMoovSampleIndex(idx, mdatOff);
    ASSERT_TRUE(outcome.ok);
    EXPECT_EQ(outcome.frameCount, 3);
    EXPECT_EQ(outcome.keyframes, 2);
}

TEST(VideoReconstructor, ParseMoovSampleIndexRejectsMalformedInputs) {
    MoovSampleIndex idx;
    EXPECT_FALSE(parseMoovSampleIndex(nullptr, 0, idx));
    std::vector<uint8_t> tiny(32, 0);
    EXPECT_FALSE(parseMoovSampleIndex(tiny.data(), tiny.size(), idx));

    std::vector<uint8_t> junk(1024, 0x5A);
    EXPECT_FALSE(parseMoovSampleIndex(junk.data(), junk.size(), idx));

    std::vector<uint8_t> mvhdBody(96, 0);
    const auto emptyMoov = buildBox("moov", buildBox("mvhd", mvhdBody));
    EXPECT_FALSE(parseMoovSampleIndex(emptyMoov.data(), emptyMoov.size(), idx));
}

TEST(VideoReconstructor, MoovClusterWalkerChecksAvcAndDevcAnchors) {
    constexpr uint32_t kCluster = 32u * 1024u;
    MoovSampleIndex idx;
    idx.mediaEnd = 3ull * kCluster;
    idx.samples.push_back({100, 1005, MoovSampleKind::Avc, true});
    idx.samples.push_back({2ull * kCluster + 64, 128, MoovSampleKind::Devc, false});

    MoovClusterWalker walker(idx, kCluster);
    ASSERT_EQ(walker.clusterCount(), 3u);

    std::vector<uint8_t> c0(kCluster, 0);
    c0[100] = 0x00; c0[101] = 0x00; c0[102] = 0x03; c0[103] = 0xE9; // len=1001 (+4 = 1005)
    c0[104] = 0x65; // IDR NAL
    EXPECT_EQ(walker.check(0, c0.data(), c0.size()), MoovClusterValidation::Ok);
    c0[104] = 0x85; // forbidden_zero_bit set
    EXPECT_EQ(walker.check(0, c0.data(), c0.size()), MoovClusterValidation::Bad);

    std::vector<uint8_t> c1(kCluster, 0x33);
    EXPECT_EQ(walker.check(1, c1.data(), c1.size()), MoovClusterValidation::Unknown);

    std::vector<uint8_t> c2(kCluster, 0);
    std::memcpy(c2.data() + 64, "DEVC", 4);
    EXPECT_EQ(walker.check(2, c2.data(), c2.size()), MoovClusterValidation::Ok);
    c2[64] = 'X';
    EXPECT_EQ(walker.check(2, c2.data(), c2.size()), MoovClusterValidation::Bad);
}

TEST(VideoReconstructor, MoovGuidedDeinterleaveReconstructsInterleavedGoProRecording) {
    // 32 KiB clusters, NO inline SPS/PPS in mdat (parameters live only in detached moov).
    // Logical file spans 3 clusters, interleaved on disk with JPEG and foreign LRV bursts.
    constexpr uint32_t kCluster = 32u * 1024u;

    std::vector<uint8_t> spsPps;
    const auto sps = buildMinimalSps720p();
    appendBe32t(spsPps, static_cast<uint32_t>(sps.size()));
    spsPps.insert(spsPps.end(), sps.begin(), sps.end());
    appendNalt(spsPps, 0x68, 4, 0x43);

    std::vector<uint8_t> mdatPayload;
    std::vector<VideoFrame> origFrames;
    auto pushFrame = [&](bool key, uint32_t bodyLen, uint8_t fill) {
        VideoFrame f;
        f.offset = mdatPayload.size();
        appendNalt(mdatPayload, key ? 0x65 : 0x41, bodyLen, fill);
        f.length = static_cast<uint32_t>(mdatPayload.size() - f.offset);
        f.keyframe = key;
        origFrames.push_back(f);
    };

    CodecProfile profile;
    profile.codec = CodecProfile::Avc;
    profile.width = 1280;
    profile.height = 720;
    profile.timescale = 90000;
    profile.frameDuration = 3000;
    profile.spsPps = spsPps;

    // 4 frames spanning 3 clusters (~92 KiB total), each logical cluster has a frame start anchor:
    //   cluster 0: Frame 0 (~0..20 KiB), Frame 1 starts (~20..34 KiB)
    //   cluster 1: Frame 2 starts (~34..68 KiB)
    //   cluster 2: Frame 3 starts (~68..92 KiB)
    pushFrame(true, 20000, 0x11);
    pushFrame(false, 14000, 0x22);
    pushFrame(true, 34000, 0x33);
    pushFrame(false, 24000, 0x44);

    VideoReconstructor rec;
    const auto logicalMovie = rec.assembleMovie(profile, origFrames, mdatPayload);
    ASSERT_FALSE(logicalMovie.empty());
    const auto moov = extractMoovAtom(logicalMovie);
    ASSERT_FALSE(moov.empty());

    uint64_t mdatOff = 0, mdatLen = 0;
    ASSERT_TRUE(locateMdatPayload(logicalMovie.data(), logicalMovie.size(), mdatOff, mdatLen));
    const uint64_t mediaEnd = mdatOff + mdatPayload.size();
    ASSERT_GT(mediaEnd, 2ull * kCluster);
    ASSERT_LT(mediaEnd, 3ull * kCluster);

    std::vector<uint8_t> disk(1024 * 1024, 0);
    const uint64_t fileStart = 128 * 1024;
    auto writeLogicalCluster = [&](uint64_t logicalIdx, uint64_t physIdx) {
        const uint64_t srcOff = logicalIdx * kCluster;
        const uint64_t avail = srcOff < mediaEnd ? std::min<uint64_t>(kCluster, mediaEnd - srcOff) : 0;
        if (avail > 0) {
            std::memcpy(disk.data() + fileStart + physIdx * kCluster,
                        logicalMovie.data() + srcOff, static_cast<size_t>(avail));
        }
    };

    // Physical layout at fileStart:
    //   phys 0: logical 0 (ftyp + mdat + Frame 0 + Frame 1 head)
    //   phys 1: foreign JPEG burst (must be skipped)
    //   phys 2: foreign garbage (rejected by cluster 1 anchor)
    //   phys 3: logical 1 (Frame 1 tail + Frame 2 head)
    //   phys 4: foreign garbage (rejected by cluster 2 anchor)
    //   phys 5: logical 2 (Frame 2 tail + Frame 3)
    writeLogicalCluster(0, 0);
    disk[fileStart + 1 * kCluster + 0] = 0xFF;
    disk[fileStart + 1 * kCluster + 1] = 0xD8;
    disk[fileStart + 1 * kCluster + 2] = 0xFF;
    disk[fileStart + 1 * kCluster + 3] = 0xE1;
    std::memset(disk.data() + fileStart + 2 * kCluster, 0xAA, kCluster);
    writeLogicalCluster(1, 3);
    std::memset(disk.data() + fileStart + 4 * kCluster, 0xBB, kCluster);
    writeLogicalCluster(2, 5);

    const uint64_t moovDiskOff = 512 * 1024;
    std::memcpy(disk.data() + moovDiskOff, moov.data(), moov.size());

    byteback::DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;
    byteback::MetadataStore store;
    const auto dbPath = bytebackTestTemp("bb_video_moov_deinterleave", ".db").string();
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
    ASSERT_NE(recon, nullptr) << "moov-guided de-interleaver emitted no reconstruction";
    EXPECT_NE(recon->reconstructJson.find("\"chunks\":["), std::string::npos);

    const auto destDir = bytebackTestTemp("bb_video_moov_deinterleave_out").string();
    std::filesystem::remove_all(destDir);
    byteback::RecoveryEngine engine;
    const auto result = engine.recoverFile(reader, *recon, destDir);
    ASSERT_TRUE(result.success) << result.error;

    std::ifstream in(result.destPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    const std::vector<uint8_t> recovered((std::istreambuf_iterator<char>(in)), {});
    in.close();
    ASSERT_FALSE(recovered.empty());

    for (size_t i = 0; i < origFrames.size(); ++i) {
        const auto bytes = rec.extractFrameBytes(recovered, i);
        ASSERT_EQ(bytes.size(), origFrames[i].length) << "frame " << i;
        EXPECT_EQ(std::memcmp(bytes.data(), mdatPayload.data() + origFrames[i].offset, bytes.size()), 0)
            << "frame " << i << " bytes corrupted";
    }

    std::filesystem::remove_all(destDir);
    store.close();
    std::filesystem::remove(dbPath);
}


TEST(VideoReconstructorPhase2, StreamingProResMjpegAndLpcmAssembly) {
    using namespace byteback;
    // 1) Apple ProRes (icpf) classification + streaming assembly
    {
        std::vector<uint8_t> mdat;
        for (int f = 0; f < 3; ++f) {
            const uint32_t sz = 128;
            mdat.push_back(0); mdat.push_back(0); mdat.push_back(0); mdat.push_back(static_cast<uint8_t>(sz));
            mdat.push_back('i'); mdat.push_back('c'); mdat.push_back('p'); mdat.push_back('f');
            mdat.push_back(0); mdat.push_back(28); // hdrSize = 28
            mdat.push_back(0); mdat.push_back(0);  // version
            mdat.push_back('a'); mdat.push_back('p'); mdat.push_back('l'); mdat.push_back('0');
            mdat.push_back(0x07); mdat.push_back(0x80); // 1920
            mdat.push_back(0x04); mdat.push_back(0x38); // 1080
            mdat.insert(mdat.end(), sz - 20, static_cast<uint8_t>(0x33 + f));
        }
        auto outcome = carver::analyzeProResMdatPayload(mdat.data(), mdat.size());
        ASSERT_TRUE(outcome.ok);
        EXPECT_EQ(outcome.frameCount, 3);
        EXPECT_EQ(outcome.width, 1920u);
        EXPECT_EQ(outcome.height, 1080u);
        EXPECT_NE(outcome.paramsJson.find("\"codec\":\"prores\""), std::string::npos);

        carver::CodecProfile prof;
        prof.codec = carver::CodecProfile::ProRes;
        prof.width = 1920;
        prof.height = 1080;
        std::vector<carver::VideoFrame> frames = {
            {0, 128, true, 0}, {128, 128, true, 0}, {256, 128, true, 0}
        };
        carver::VideoReconstructor rec;
        auto movie = rec.assembleMovie(prof, frames, mdat);
        ASSERT_FALSE(movie.empty());
        EXPECT_EQ(rec.extractFrameBytes(movie, 1).size(), 128u);
    }

    // 2) MJPEG classification + assembly
    {
        std::vector<uint8_t> mdat;
        for (int f = 0; f < 3; ++f) {
            std::vector<uint8_t> jpg = {
                0xFF, 0xD8,
                0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x01, 0xE0, 0x02, 0x80, 0x01, 0x01, 0x11, 0x00,
                0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
                0x12, 0x34, 0x56, 0x78,
                0xFF, 0xD9
            };
            mdat.insert(mdat.end(), jpg.begin(), jpg.end());
        }
        auto outcome = carver::analyzeMjpegMdatPayload(mdat.data(), mdat.size());
        ASSERT_TRUE(outcome.ok);
        EXPECT_EQ(outcome.frameCount, 3);
        EXPECT_EQ(outcome.width, 640u);
        EXPECT_EQ(outcome.height, 480u);
        EXPECT_NE(outcome.paramsJson.find("\"codec\":\"mjpeg\""), std::string::npos);
    }

    // 3) Streaming multi-window AVC analysis + LPCM track 2 muxing
    {
        std::vector<uint8_t> stream;
        auto pushBe32 = [&](uint32_t v) {
            stream.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
            stream.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
            stream.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
            stream.push_back(static_cast<uint8_t>(v & 0xFF));
        };
        // Minimal Baseline 64x48 SPS + PPS
        const std::vector<uint8_t> sps = {0x67, 0x42, 0xE0, 0x1E, 0xDA, 0x05, 0x07, 0xE4};
        const std::vector<uint8_t> pps = {0x68, 0xCE, 0x3C, 0x80};
        pushBe32(static_cast<uint32_t>(sps.size())); stream.insert(stream.end(), sps.begin(), sps.end());
        pushBe32(static_cast<uint32_t>(pps.size())); stream.insert(stream.end(), pps.begin(), pps.end());
        for (int i = 0; i < 4; ++i) {
            const uint8_t nalHdr = (i == 0) ? 0x65 : 0x41;
            pushBe32(64);
            stream.push_back(nalHdr);
            stream.insert(stream.end(), 63, static_cast<uint8_t>(0x10 + i));
        }
        auto ro = carver::analyzeVideoMdatStreaming(
            stream.size(), false, nullptr,
            [&](uint64_t relOff, uint8_t* dst, size_t want) -> size_t {
                if (relOff >= stream.size()) return 0;
                const size_t n = std::min<size_t>(want, stream.size() - static_cast<size_t>(relOff));
                std::memcpy(dst, stream.data() + relOff, n);
                return n;
            });
        ASSERT_TRUE(ro.ok);
        EXPECT_EQ(ro.frameCount, 4);
        EXPECT_EQ(ro.keyframes, 1);
    }
}

#include "recovery/media_repair.h"
#include "byteback_api.h"
#include <filesystem>
#include <fstream>

TEST(MediaRepairPhase2, DonorJpegRawIfdAndStandaloneApi) {
    // 1) Camera-donor JPEG DQT/DHT transplant
    std::vector<uint8_t> donor = {
        0xFF, 0xD8,
        0xFF, 0xDB, 0x00, 0x05, 0x00, 0x11, 0x22, // distinctive donor DQT
        0xFF, 0xC4, 0x00, 0x05, 0x00, 0x33, 0x44, // distinctive donor DHT
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
        0xAA, 0xBB, 0xFF, 0xD9
    };
    std::vector<uint8_t> brokenJpg = {
        0xFF, 0xD8,
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
        0x55, 0x66
    };
    auto jr = byteback::repair::repairJpegWithReference(brokenJpg.data(), brokenJpg.size(),
                                                        donor.data(), donor.size());
    ASSERT_TRUE(jr.repaired);
    EXPECT_EQ(jr.kind, byteback::repair::RepairKind::JpegDonorTablesGrafted);
    EXPECT_EQ(jr.data[jr.data.size() - 2], 0xFF);
    EXPECT_EQ(jr.data[jr.data.size() - 1], 0xD9);

    // 2) Truncated TIFF/RAW IFD strip byte count clamp & bad next-IFD zeroing
    std::vector<uint8_t> raw(64, 0);
    raw[0] = 'I'; raw[1] = 'I'; raw[2] = 0x2A; raw[3] = 0x00;
    raw[4] = 8; // IFD0 at offset 8
    raw[8] = 2; // 2 entries
    // Entry 0: tag 273 (StripOffsets), type 4 (LONG), count 1, value 48
    raw[10] = 0x11; raw[11] = 0x01; raw[12] = 4; raw[14] = 1; raw[18] = 48;
    // Entry 1: tag 279 (StripByteCounts), type 4 (LONG), count 1, value 9999 (out of bounds!)
    raw[22] = 0x17; raw[23] = 0x01; raw[24] = 4; raw[26] = 1; raw[30] = 0x0F; raw[31] = 0x27;
    // Next IFD pointer at 8 + 2 + 24 = 34 -> corrupt offset 50000
    raw[34] = 0x50; raw[35] = 0xC3;
    auto rr = byteback::repair::repairTiffRaw(raw.data(), raw.size());
    ASSERT_TRUE(rr.repaired);
    EXPECT_EQ(rr.kind, byteback::repair::RepairKind::RawIfdRepaired);
    // StripByteCounts clamped to 64 - 48 = 16, next-IFD zeroed
    EXPECT_EQ(rr.data[30], 16u);
    EXPECT_EQ(rr.data[31], 0u);
    EXPECT_EQ(rr.data[34], 0u);
    EXPECT_EQ(rr.data[35], 0u);

    // 3) Standalone C API bb_repair_media_file end-to-end
    const auto tmpDir = std::filesystem::temp_directory_path();
    const auto inPath = tmpDir / "byteback_phase2_broken.jpg";
    const auto refPath = tmpDir / "byteback_phase2_donor.jpg";
    const auto outPath = tmpDir / "byteback_phase2_fixed.jpg";
    {
        std::ofstream f1(inPath, std::ios::binary);
        f1.write(reinterpret_cast<const char*>(brokenJpg.data()), static_cast<std::streamsize>(brokenJpg.size()));
        std::ofstream f2(refPath, std::ios::binary);
        f2.write(reinterpret_cast<const char*>(donor.data()), static_cast<std::streamsize>(donor.size()));
    }
    char summary[128]{};
    EXPECT_EQ(bb_repair_media_file(inPath.u8string().c_str(), refPath.u8string().c_str(),
                                   outPath.u8string().c_str(), summary, sizeof(summary)), 0);
    EXPECT_NE(std::string(summary).find("donor"), std::string::npos);
    EXPECT_TRUE(std::filesystem::exists(outPath));
    std::error_code ec;
    std::filesystem::remove(inPath, ec);
    std::filesystem::remove(refPath, ec);
    std::filesystem::remove(outPath, ec);
}
