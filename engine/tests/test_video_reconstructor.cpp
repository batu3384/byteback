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

// ============================================================================
// Wave 4 Track C: ACR 2.0 Camera Video Reconstruction Regression Tests
// ============================================================================

namespace {

struct Acr2BitWriter {
    std::vector<uint8_t> bytes;
    int used = 0;

    void bit(bool b) {
        if (used == 0) bytes.push_back(0);
        if (b) bytes.back() |= static_cast<uint8_t>(0x80u >> used);
        used = (used + 1) % 8;
    }
    void bits(uint32_t v, int n) {
        for (int i = n - 1; i >= 0; --i) bit(((v >> i) & 1u) != 0);
    }
    void ue(uint32_t v) {
        const uint32_t x = v + 1u;
        int n = 0;
        while ((1u << (n + 1)) <= x) ++n;
        for (int i = 0; i < n; ++i) bit(false);
        bits(x, n + 1);
    }
    void se(int32_t v) {
        const uint32_t code = (v <= 0)
            ? static_cast<uint32_t>(-2 * static_cast<int64_t>(v))
            : static_cast<uint32_t>(2 * static_cast<int64_t>(v) - 1);
        ue(code);
    }
    void rbspTrailing() {
        bit(true);
        while (used != 0) bit(false);
    }
};

std::vector<uint8_t> ebspEscape(const std::vector<uint8_t>& rbsp) {
    std::vector<uint8_t> enc;
    enc.reserve(rbsp.size() + 8);
    int zeros = 0;
    for (uint8_t b : rbsp) {
        if (zeros == 2 && b <= 3) {
            enc.push_back(0x03);
            zeros = 0;
        }
        enc.push_back(b);
        zeros = (b == 0) ? (zeros + 1) : 0;
    }
    return enc;
}

uint32_t acr2Be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t acr2Be64(const uint8_t* p) {
    return (static_cast<uint64_t>(acr2Be32(p)) << 32) | acr2Be32(p + 4);
}

bool findAtomInMovie(const std::vector<uint8_t>& movie, const char type[4],
                     size_t& payloadOut, uint32_t& payloadLenOut) {
    for (size_t i = 0; i + 8 <= movie.size(); ++i) {
        if (std::memcmp(movie.data() + i + 4, type, 4) == 0) {
            const uint32_t sz = acr2Be32(movie.data() + i);
            if (sz >= 8 && i + sz <= movie.size()) {
                payloadOut = i + 8;
                payloadLenOut = sz - 8;
                return true;
            }
        }
    }
    return false;
}

// Build a real High-Profile 1920x1080 H.264 SPS (120x68 MBs = 1920x1088,
// cropped bottom by 4*2 = 8 -> 1920x1080) with scaling list (signed se(v)
// delta_scale = -8), VUI 59.94 fps timing, and 00 00 03 EBSP escaping.
std::vector<uint8_t> buildRealHighProfile1080pAvcSps(bool withScalingList = true,
                                                     bool withVui60 = true) {
    Acr2BitWriter bw;
    bw.bits(100, 8); // profile_idc = High (100)
    bw.bits(0, 8);   // constraint flags
    bw.bits(42, 8);  // level_idc = 4.2
    bw.ue(0);        // seq_parameter_set_id
    bw.ue(1);        // chroma_format_idc = 1 (4:2:0)
    bw.ue(0);        // bit_depth_luma_minus8 = 0
    bw.ue(0);        // bit_depth_chroma_minus8 = 0
    bw.bit(false);   // qpprime_y_zero_transform_bypass_flag
    bw.bit(withScalingList); // seq_scaling_matrix_present_flag
    if (withScalingList) {
        // Scaling list 0 present with delta_scale = -8 (nextScale = 0 -> default matrix);
        // signed se(-8) = codeNum 16 (buggy readUe() treated it as +16 and desynced!).
        bw.bit(true);
        bw.se(-8);
        for (int i = 1; i < 8; ++i) bw.bit(false);
    }
    bw.ue(0);   // log2_max_frame_num_minus4 = 0 (4 bits)
    bw.ue(0);   // pic_order_cnt_type = 0
    bw.ue(2);   // log2_max_pic_order_cnt_lsb_minus4 = 2 (6 bits, max = 64)
    bw.ue(2);   // max_num_ref_frames
    bw.bit(false); // gaps_in_frame_num_value_allowed_flag
    bw.ue(119); // pic_width_in_mbs_minus1 -> 120 * 16 = 1920
    bw.ue(67);  // pic_height_in_map_units_minus1 -> 68 * 16 = 1088
    bw.bit(true); // frame_mbs_only_flag = 1
    bw.bit(true); // direct_8x8_inference_flag
    bw.bit(true); // frame_cropping_flag = 1
    bw.ue(0);     // crop_left
    bw.ue(0);     // crop_right
    bw.ue(0);     // crop_top
    bw.ue(4);     // crop_bottom -> 4 * CropUnitY(2) = 8 -> 1088 - 8 = 1080!
    bw.bit(withVui60); // vui_parameters_present_flag
    if (withVui60) {
        bw.bit(false); // aspect_ratio_info_present_flag
        bw.bit(false); // overscan_info_present_flag
        bw.bit(false); // video_signal_type_present_flag
        bw.bit(false); // chroma_loc_info_present_flag
        bw.bit(true);  // timing_info_present_flag
        bw.bits(1, 32);      // num_units_in_tick = 1 (31 zero bits -> guaranteed 00 00 03 EBSP!)
        bw.bits(120, 32);    // time_scale = 120 -> 120 / (2 * 1) = 60 fps -> 1500 ticks @ 90kHz
        bw.bit(true);  // fixed_frame_rate_flag
    }
    bw.rbspTrailing();

    const auto ebsp = ebspEscape(bw.bytes);
    std::vector<uint8_t> nal;
    nal.push_back(0x67);
    nal.insert(nal.end(), ebsp.begin(), ebsp.end());
    return nal;
}

// Build a real H.264 slice NAL with exact ITU-T H.264 §7.3.3 slice_header fields
// matching buildRealHighProfile1080pAvcSps (frame_num=4 bits, poc_lsb=6 bits).
std::vector<uint8_t> buildRealAvcSliceNal(bool idr, uint8_t nalRefIdc,
                                          uint32_t firstMb, uint32_t sliceType,
                                          uint32_t ppsId, uint32_t frameNum,
                                          uint32_t pocLsb, size_t padPayloadBytes = 48,
                                          uint8_t padFill = 0xAA) {
    Acr2BitWriter bw;
    bw.ue(firstMb);
    bw.ue(sliceType);
    bw.ue(ppsId);
    bw.bits(frameNum & 0xFu, 4);
    if (idr) bw.ue(0); // idr_pic_id
    bw.bits(pocLsb & 0x3Fu, 6);
    bw.rbspTrailing();
    auto payload = ebspEscape(bw.bytes);
    payload.insert(payload.end(), padPayloadBytes, padFill);

    std::vector<uint8_t> nal;
    nal.push_back(static_cast<uint8_t>(((nalRefIdc & 3u) << 5) | (idr ? 5u : 1u)));
    nal.insert(nal.end(), payload.begin(), payload.end());
    return nal;
}

void appendLengthPrefixedNal(std::vector<uint8_t>& dst, const std::vector<uint8_t>& nal) {
    appendBe32t(dst, static_cast<uint32_t>(nal.size()));
    dst.insert(dst.end(), nal.begin(), nal.end());
}

// Build a real 10-bit 4:2:2 HEVC SPS (Main 4:2:2 10 profile_idc=4, level=153,
// 3840x2168 cropped to 3840x2160, bit_depth_luma=10, bit_depth_chroma=10, VUI 60fps).
std::vector<uint8_t> buildHevc10Bit422Sps() {
    Acr2BitWriter bw;
    bw.bits(0, 4); // sps_video_parameter_set_id
    bw.bits(0, 3); // sps_max_sub_layers_minus1 = 0
    bw.bit(true);  // sps_temporal_id_nesting_flag
    // profile_tier_level general (96 bits)
    bw.bits(0, 2);           // general_profile_space = 0
    bw.bit(true);            // general_tier_flag = 1 (High Tier)
    bw.bits(4, 5);           // general_profile_idc = 4 (RExt: Main 4:2:2 10)
    bw.bits(0x08000000u, 32);// compatibility flags
    bw.bits(0xB0000000u, 32);// constraint indicator flags high 32
    bw.bits(0x0000u, 16);    // constraint indicator flags low 16
    bw.bits(153, 8);         // general_level_idc = 153 (Level 5.1)
    bw.ue(0);                // sps_seq_parameter_set_id
    bw.ue(2);                // chroma_format_idc = 2 (4:2:2!)
    bw.ue(3840);             // pic_width_in_luma_samples
    bw.ue(2168);             // pic_height_in_luma_samples (cropped to 2160)
    bw.bit(true);            // conformance_window_flag
    bw.ue(0); bw.ue(0);      // conf_win_left/right
    bw.ue(0); bw.ue(8);      // conf_win_bottom = 8 * subH(1) = 8 -> 2160!
    bw.ue(2);                // bit_depth_luma_minus8 = 2 (10-bit!)
    bw.ue(2);                // bit_depth_chroma_minus8 = 2 (10-bit!)
    bw.ue(4);                // log2_max_pic_order_cnt_lsb_minus4
    bw.bit(false);           // sps_sub_layer_ordering_info_present_flag
    bw.ue(4); bw.ue(2); bw.ue(0); // ordering info
    bw.ue(0); bw.ue(3);      // luma coding block sizes
    bw.ue(0); bw.ue(3);      // transform block sizes
    bw.ue(1); bw.ue(1);      // max transform hierarchy depth
    bw.bit(false);           // scaling_list_enabled_flag
    bw.bit(true);            // amp_enabled_flag
    bw.bit(true);            // sample_adaptive_offset_enabled_flag
    bw.bit(false);           // pcm_enabled_flag
    bw.ue(0);                // num_short_term_ref_pic_sets
    bw.bit(false);           // long_term_ref_pics_present_flag
    bw.bit(true);            // sps_temporal_mvp_enabled_flag
    bw.bit(true);            // strong_intra_smoothing_enabled_flag
    bw.bit(true);            // vui_parameters_present_flag
    bw.bit(false);           // aspect_ratio_info
    bw.bit(false);           // overscan_info
    bw.bit(false);           // video_signal_type
    bw.bit(false);           // chroma_loc_info
    bw.bit(false); bw.bit(false); bw.bit(false); // neutral/field_seq/frame_field
    bw.bit(false);           // default_display_window_flag
    bw.bit(true);            // vui_timing_info_present_flag
    bw.bits(1, 32);          // num_units_in_tick = 1
    bw.bits(60, 32);         // time_scale = 60 -> 60 fps -> 1500 ticks @ 90kHz
    bw.rbspTrailing();

    const auto ebsp = ebspEscape(bw.bytes);
    std::vector<uint8_t> nal;
    nal.push_back(static_cast<uint8_t>(33 << 1));
    nal.push_back(0x01);
    nal.insert(nal.end(), ebsp.begin(), ebsp.end());
    return nal;
}

std::vector<uint8_t> buildHevcSliceNal(uint8_t nalType, bool firstSliceInPic,
                                       size_t payloadBytes, uint8_t fill) {
    std::vector<uint8_t> nal;
    nal.push_back(static_cast<uint8_t>(nalType << 1));
    nal.push_back(0x01);
    // Byte 2 bit 7 = first_slice_segment_in_pic_flag (H.265 §7.3.6.1).
    nal.push_back(static_cast<uint8_t>((firstSliceInPic ? 0x80u : 0x00u) | (fill & 0x7Fu)));
    nal.insert(nal.end(), payloadBytes, fill);
    return nal;
}

} // namespace

TEST(VideoReconstructorAcr2, AvcSpsEbspScalingListAndCroppingDecodesExact1920x1080) {
    const auto sps = buildRealHighProfile1080pAvcSps(/*withScalingList=*/true, /*withVui60=*/true);
    // Confirm the test SPS genuinely contains 00 00 03 emulation-prevention bytes!
    bool hasEbsp = false;
    for (size_t i = 0; i + 2 < sps.size(); ++i) {
        if (sps[i] == 0x00 && sps[i + 1] == 0x00 && sps[i + 2] == 0x03) {
            hasEbsp = true;
            break;
        }
    }
    ASSERT_TRUE(hasEbsp) << "test fixture must exercise 00 00 03 EBSP stripping";

    uint32_t w = 0, h = 0;
    ASSERT_TRUE(parseAvcSpsDimensions(sps.data(), sps.size(), w, h));
    EXPECT_EQ(w, 1920u);
    EXPECT_EQ(h, 1080u); // MUST be 1080, NOT uncropped 1088!

    uint32_t ts = 0, dur = 0;
    ASSERT_TRUE(parseAvcSpsTiming(sps.data(), sps.size(), ts, dur));
    EXPECT_EQ(ts, 90000u);
    EXPECT_EQ(dur, 1500u); // 90000 / 60 = 1500

    // Negative / corrupt SPS checks: forbidden_zero_bit set, wrong NAL type, truncated.
    auto badForbidden = sps;
    badForbidden[0] |= 0x80;
    EXPECT_FALSE(parseAvcSpsDimensions(badForbidden.data(), badForbidden.size(), w, h));
    auto badType = sps;
    badType[0] = 0x68; // PPS, not SPS
    EXPECT_FALSE(parseAvcSpsDimensions(badType.data(), badType.size(), w, h));
    EXPECT_FALSE(parseAvcSpsDimensions(sps.data(), 4, w, h));
}

TEST(VideoReconstructorAcr2, Hevc10Bit422SpsPopulatesRealHvcC) {
    const auto sps = buildHevc10Bit422Sps();

    HevcSpsInfo info;
    ASSERT_TRUE(parseHevcSpsInfo(sps.data(), sps.size(), info));
    EXPECT_EQ(info.generalProfileIdc, 4u);
    EXPECT_TRUE(info.generalTierFlag);
    EXPECT_EQ(info.generalLevelIdc, 153u);
    EXPECT_EQ(info.chromaFormatIdc, 2u);      // 4:2:2!
    EXPECT_EQ(info.bitDepthLumaMinus8, 2u);   // 10-bit!
    EXPECT_EQ(info.bitDepthChromaMinus8, 2u); // 10-bit!
    EXPECT_EQ(info.width, 3840u);
    EXPECT_EQ(info.height, 2160u);            // 2168 - 8 conformance crop!
    EXPECT_TRUE(info.hasTiming);
    EXPECT_EQ(info.timescale, 90000u);
    EXPECT_EQ(info.frameDuration, 1500u);     // 60 fps

    // Assemble a real HEVC movie and verify the emitted hvcC box carries
    // chromaFormat=2, bitDepthLumaMinus8=2, bitDepthChromaMinus8=2!
    std::vector<uint8_t> paramNals;
    appendHevcNal(paramNals, 32, 16, 0x61); // VPS
    appendLengthPrefixedNal(paramNals, sps);
    appendHevcNal(paramNals, 34, 8, 0x63);  // PPS

    std::vector<uint8_t> hvcC;
    ASSERT_TRUE(buildHevcDecoderConfigRecord(paramNals, hvcC));
    ASSERT_GE(hvcC.size(), 23u);
    EXPECT_EQ(hvcC[1] & 0x1Fu, 4u);  // general_profile_idc = 4
    EXPECT_EQ((hvcC[1] >> 5) & 1u, 1u); // general_tier_flag = 1
    EXPECT_EQ(hvcC[12], 153u);       // general_level_idc = 153
    EXPECT_EQ(hvcC[16] & 0x03u, 2u); // chromaFormat = 2 (4:2:2)
    EXPECT_EQ(hvcC[17] & 0x07u, 2u); // bitDepthLumaMinus8 = 2 (10-bit)
    EXPECT_EQ(hvcC[18] & 0x07u, 2u); // bitDepthChromaMinus8 = 2 (10-bit)

    std::vector<uint8_t> mdat;
    appendLengthPrefixedNal(mdat, buildHevcSliceNal(19, true, 120, 0x21));
    CodecProfile prof;
    prof.codec = CodecProfile::Hevc;
    prof.width = info.width;
    prof.height = info.height;
    prof.timescale = info.timescale;
    prof.frameDuration = info.frameDuration;
    prof.spsPps = paramNals;

    VideoReconstructor rec;
    const auto walk = walkHevcStream(mdat.data(), mdat.size(), true);
    ASSERT_EQ(walk.frames.size(), 1u);
    const auto movie = rec.assembleMovie(prof, walk.frames, mdat);
    ASSERT_FALSE(movie.empty());

    size_t hvccAt = 0;
    uint32_t hvccLen = 0;
    ASSERT_TRUE(findAtomInMovie(movie, "hvcC", hvccAt, hvccLen));
    ASSERT_GE(hvccLen, 23u);
    EXPECT_EQ(movie[hvccAt + 16] & 0x03u, 2u);
    EXPECT_EQ(movie[hvccAt + 17] & 0x07u, 2u);
    EXPECT_EQ(movie[hvccAt + 18] & 0x07u, 2u);

    // Negative check: corrupt forbidden_zero_bit fails parseHevcSpsInfo.
    auto badSps = sps;
    badSps[0] |= 0x80;
    EXPECT_FALSE(parseHevcSpsInfo(badSps.data(), badSps.size(), info));
}

TEST(VideoReconstructorAcr2, MultiSlice4KGroupingCombinesFourSlicesPerPicture) {
    // 1) AVC: 3 pictures x 4 slices/picture (first_mb_in_slice = 0, 30, 60, 90) = 12 NALs -> 3 frames!
    {
        const auto sps = buildRealHighProfile1080pAvcSps(false, false);
        std::vector<uint8_t> stream;
        appendLengthPrefixedNal(stream, sps);
        appendNalt(stream, 0x68, 4, 0x43); // PPS

        std::vector<std::pair<size_t, size_t>> expectedPics;
        for (uint32_t pic = 0; pic < 3; ++pic) {
            const size_t picStart = stream.size();
            const bool isIdr = (pic == 0);
            const uint32_t sliceType = isIdr ? 2u : 0u; // I or P
            for (uint32_t s = 0; s < 4; ++s) {
                const auto nal = buildRealAvcSliceNal(
                    isIdr, isIdr ? 3u : 2u, s * 30u, sliceType, 0u, pic, pic * 2u, 40, static_cast<uint8_t>(0x30 + pic * 4 + s));
                EXPECT_EQ(avcSliceStartsNewPicture(nal.data(), nal.size()), s == 0);
                appendLengthPrefixedNal(stream, nal);
            }
            expectedPics.emplace_back(picStart, stream.size() - picStart);
        }

        VideoReconstructor rec;
        const auto clsFrames = rec.classifyAvc(stream.data(), stream.size());
        ASSERT_EQ(clsFrames.size(), 3u) << "4-slice AVC pictures must group into 3 frames, not 12";
        const auto walk = walkAvcStream(stream.data(), stream.size(), true);
        ASSERT_EQ(walk.frames.size(), 3u);
        for (size_t i = 0; i < 3; ++i) {
            EXPECT_EQ(walk.frames[i].offset, expectedPics[i].first);
            EXPECT_EQ(walk.frames[i].length, expectedPics[i].second);
            EXPECT_EQ(walk.frames[i].keyframe, i == 0);
        }

        const auto outcome = analyzeAvcMdatPayload(stream.data(), stream.size());
        ASSERT_TRUE(outcome.ok);
        EXPECT_EQ(outcome.frameCount, 3);
        EXPECT_EQ(outcome.keyframes, 1);
    }

    // 2) HEVC: 3 pictures x 4 slices/picture (first_slice_segment_in_pic_flag = 1, 0, 0, 0) -> 3 frames!
    {
        const auto sps = buildHevc10Bit422Sps();
        std::vector<uint8_t> stream;
        appendHevcNal(stream, 32, 14, 0x61);
        appendLengthPrefixedNal(stream, sps);
        appendHevcNal(stream, 34, 6, 0x63);

        std::vector<std::pair<size_t, size_t>> expectedPics;
        for (uint32_t pic = 0; pic < 3; ++pic) {
            const size_t picStart = stream.size();
            const uint8_t nalType = (pic == 0) ? 19u : 1u; // IDR_W_RADL / TRAIL_R
            for (uint32_t s = 0; s < 4; ++s) {
                const auto nal = buildHevcSliceNal(nalType, s == 0, 44, static_cast<uint8_t>(0x10 + pic * 4 + s));
                EXPECT_EQ(hevcSliceStartsNewPicture(nal.data(), nal.size()), s == 0);
                appendLengthPrefixedNal(stream, nal);
            }
            expectedPics.emplace_back(picStart, stream.size() - picStart);
        }

        const auto walk = walkHevcStream(stream.data(), stream.size(), true);
        ASSERT_EQ(walk.frames.size(), 3u) << "4-slice HEVC pictures must group into 3 frames, not 12";
        for (size_t i = 0; i < 3; ++i) {
            EXPECT_EQ(walk.frames[i].offset, expectedPics[i].first);
            EXPECT_EQ(walk.frames[i].length, expectedPics[i].second);
            EXPECT_EQ(walk.frames[i].keyframe, i == 0);
        }
    }
}

TEST(VideoReconstructorAcr2, BFramePocSequenceEmitsSignedVersion1CttsBox) {
    const auto sps = buildRealHighProfile1080pAvcSps(/*withScalingList=*/false, /*withVui60=*/false);
    AvcSpsInfo spsInfo;
    ASSERT_TRUE(parseAvcSpsInfo(sps.data(), sps.size(), spsInfo));

    std::vector<uint8_t> spsPps;
    appendLengthPrefixedNal(spsPps, sps);
    appendNalt(spsPps, 0x68, 4, 0x43);

    // Classic closed-GOP I P B B P B B decode order (POCs: 0, 6, 2, 4, 12, 8, 10).
    struct Spec { bool idr; uint8_t refIdc; uint32_t sliceType; uint32_t frameNum; uint32_t poc; };
    const std::vector<Spec> seq = {
        {true,  3, 2, 0,  0}, // I  -> display 0 (cts = 0)
        {false, 2, 0, 1,  6}, // P  -> display 3 (cts = +6000)
        {false, 0, 1, 2,  2}, // B  -> display 1 (cts = -3000)
        {false, 0, 1, 2,  4}, // B  -> display 2 (cts = -3000)
        {false, 2, 0, 2, 12}, // P  -> display 6 (cts = +6000)
        {false, 0, 1, 3,  8}, // B  -> display 4 (cts = -3000)
        {false, 0, 1, 3, 10}, // B  -> display 5 (cts = -3000)
    };

    std::vector<uint8_t> payload = spsPps;
    for (const auto& s : seq) {
        const auto nal = buildRealAvcSliceNal(s.idr, s.refIdc, 0, s.sliceType, 0, s.frameNum, s.poc);
        uint32_t parsedPoc = 999;
        ASSERT_TRUE(avcSlicePicOrderCntLsb(nal.data(), nal.size(), spsInfo, parsedPoc));
        EXPECT_EQ(parsedPoc, s.poc);
        appendLengthPrefixedNal(payload, nal);
    }

    CodecProfile prof;
    prof.codec = CodecProfile::Avc;
    prof.width = 1920;
    prof.height = 1080;
    prof.timescale = 90000;
    prof.frameDuration = 3000;
    prof.spsPps = spsPps;

    auto walk = walkAvcStream(payload.data(), payload.size(), true);
    ASSERT_EQ(walk.frames.size(), seq.size());
    ASSERT_TRUE(populateAvcCtsOffsets(payload.data(), payload.size(), prof, walk.frames));

    const std::vector<int32_t> expectedCts = {0, 6000, -3000, -3000, 6000, -3000, -3000};
    for (size_t i = 0; i < expectedCts.size(); ++i) {
        EXPECT_EQ(walk.frames[i].ctsOffset, expectedCts[i]) << "frame " << i;
    }

    VideoReconstructor rec;
    const auto movie = rec.assembleMovie(prof, walk.frames, payload);
    ASSERT_FALSE(movie.empty());

    // Locate ctts inside stbl and validate version=1 signed int32_t RLE entries.
    size_t cttsAt = 0;
    uint32_t cttsLen = 0;
    ASSERT_TRUE(findAtomInMovie(movie, "ctts", cttsAt, cttsLen));
    ASSERT_GE(cttsLen, 8u);
    EXPECT_EQ(movie[cttsAt], 1u) << "ctts must be version 1 for signed int32_t B-frame offsets";
    const uint32_t entryCount = acr2Be32(movie.data() + cttsAt + 4);
    EXPECT_EQ(entryCount, 5u); // (1,0), (1,+6000), (2,-3000), (1,+6000), (2,-3000)
    ASSERT_EQ(cttsLen, 8u + entryCount * 8u);
    EXPECT_EQ(acr2Be32(movie.data() + cttsAt + 8), 1u);
    EXPECT_EQ(static_cast<int32_t>(acr2Be32(movie.data() + cttsAt + 12)), 0);
    EXPECT_EQ(acr2Be32(movie.data() + cttsAt + 16), 1u);
    EXPECT_EQ(static_cast<int32_t>(acr2Be32(movie.data() + cttsAt + 20)), 6000);
    EXPECT_EQ(acr2Be32(movie.data() + cttsAt + 24), 2u);
    EXPECT_EQ(static_cast<int32_t>(acr2Be32(movie.data() + cttsAt + 28)), -3000);
}

TEST(VideoReconstructorAcr2, InterleavedTelemetryLpcm96kHzAndRawAacDemuxWithoutOverflow) {
    const auto sps = buildRealHighProfile1080pAvcSps(false, false);
    std::vector<uint8_t> spsPps;
    appendLengthPrefixedNal(spsPps, sps);
    appendNalt(spsPps, 0x68, 4, 0x43);

    // Build interleaved camera mdat:
    //   [SPS][PPS][Frame 0 (IDR)][Frame 1 (P)]
    //   [GoPro GPMF "DEVC" telemetry packet]
    //   [DJI "djmd" telemetry packet]
    //   [Sony SMPTE 336M RTMD KLV packet]
    //   [96 kHz 16-bit stereo Big-Endian LPCM "twos" chunk (1920 bytes)]
    //   [Frame 2 (IDR)][Frame 3 (P)]
    std::vector<uint8_t> stream = spsPps;
    std::vector<std::pair<size_t, size_t>> videoSpans;
    auto pushPic = [&](bool idr, uint32_t fn, uint32_t poc, uint8_t fill) {
        const size_t at = stream.size();
        appendLengthPrefixedNal(stream, buildRealAvcSliceNal(idr, idr ? 3u : 2u, 0, idr ? 2u : 0u, 0, fn, poc, 180, fill));
        videoSpans.emplace_back(at, stream.size() - at);
    };

    pushPic(true, 0, 0, 0x11);
    pushPic(false, 1, 2, 0x22);

    // GoPro GPMF DEVC nested container: "DEVC" + type(0) + structSize(1) + repeat(32) + 32 bytes payload
    stream.insert(stream.end(), {'D', 'E', 'V', 'C', 0x00, 0x01, 0x00, 0x20});
    stream.insert(stream.end(), 32, 0x47);

    // DJI djmd box-framed telemetry: [u32be 40]["djmd"][32 bytes]
    appendBe32t(stream, 40);
    stream.insert(stream.end(), {'d', 'j', 'm', 'd'});
    stream.insert(stream.end(), 32, 0x44);

    // Sony SMPTE 336M / RDD 18 RTMD KLV: 16-byte UL + BER length (0x20 = 32) + 32 bytes
    const uint8_t smpteUl[16] = {
        0x06, 0x0E, 0x2B, 0x34, 0x02, 0x53, 0x01, 0x01,
        0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00
    };
    stream.insert(stream.end(), smpteUl, smpteUl + 16);
    stream.push_back(0x20); // BER short-form length = 32
    stream.insert(stream.end(), 32, 0x53);

    // 96 kHz 16-bit stereo Big-Endian LPCM ("twos") audio chunk (480 stereo frames = 1920 bytes).
    const size_t lpcmAt = stream.size();
    std::vector<uint8_t> lpcmChunk(1920);
    for (size_t i = 0; i < lpcmChunk.size(); ++i) {
        lpcmChunk[i] = static_cast<uint8_t>((i * 73u + 0x91u) & 0xFFu);
    }
    stream.insert(stream.end(), lpcmChunk.begin(), lpcmChunk.end());

    pushPic(true, 0, 0, 0x33);
    pushPic(false, 1, 2, 0x44);

    CodecProfile donor;
    donor.codec = CodecProfile::Avc;
    donor.width = 1920;
    donor.height = 1080;
    donor.timescale = 90000;
    donor.frameDuration = 3000;
    donor.spsPps = spsPps;
    donor.hasLpcmAudio = true;
    donor.lpcmSampleRate = 96000; // > 65535 Hz! Would overflow uint32_t << 16 without fix!
    donor.lpcmChannels = 2;
    donor.lpcmBitsPerSample = 16;
    donor.lpcmFourcc = "twos";

    const auto walk = walkAvcStream(stream.data(), stream.size(), true, &donor, true);
    size_t vidCnt = 0, lpcmCnt = 0;
    for (const auto& f : walk.frames) {
        if (f.track == 0) ++vidCnt;
        else if (f.track == 2) ++lpcmCnt;
    }
    ASSERT_EQ(vidCnt, 4u) << "walk must continue past GoPro DEVC, DJI djmd, Sony rtmd, and LPCM chunks";
    ASSERT_EQ(lpcmCnt, 1u) << "LPCM chunk must be demuxed as track 2";

    VideoReconstructor rec;
    const auto movie = rec.assembleMovie(donor, walk.frames, stream);
    ASSERT_FALSE(movie.empty());

    for (size_t i = 0; i < videoSpans.size(); ++i) {
        const auto got = rec.extractFrameBytes(movie, i);
        ASSERT_EQ(got.size(), videoSpans[i].second) << "video frame " << i;
        EXPECT_EQ(std::memcmp(got.data(), stream.data() + videoSpans[i].first, got.size()), 0);
    }

    const auto gotLpcm = rec.extractAudioBytes(movie, 0);
    ASSERT_EQ(gotLpcm.size(), lpcmChunk.size());
    EXPECT_EQ(std::memcmp(gotLpcm.data(), lpcmChunk.data(), lpcmChunk.size()), 0);

    // Verify 96 kHz LPCM "twos" sample entry did NOT overflow 16.16 samplerate
    // (wrote 0) and emitted exact 96000 Hz in the ISO/IEC 14496-12 'srat' box!
    size_t twosAt = 0, sratAt = 0;
    uint32_t twosLen = 0, sratLen = 0;
    ASSERT_TRUE(findAtomInMovie(movie, "twos", twosAt, twosLen));
    ASSERT_GE(twosLen, 28u);
    EXPECT_EQ(acr2Be32(movie.data() + twosAt + 24), 0u) << "96 kHz must write 0 in 16.16 field, not overflow";
    ASSERT_TRUE(findAtomInMovie(movie, "srat", sratAt, sratLen));
    ASSERT_GE(sratLen, 8u);
    EXPECT_EQ(acr2Be32(movie.data() + sratAt + 4), 96000u);

    // Verify harvestReferenceProfile round-trips 96 kHz LPCM donor metadata cleanly!
    CodecProfile harvested;
    ASSERT_TRUE(harvestReferenceProfile(movie.data(), movie.size(), harvested));
    EXPECT_TRUE(harvested.hasLpcmAudio);
    EXPECT_EQ(harvested.lpcmSampleRate, 96000u);
    EXPECT_EQ(harvested.lpcmFourcc, "twos");
    EXPECT_EQ(harvested.lpcmChannels, 2u);
    EXPECT_EQ(harvested.lpcmBitsPerSample, 16u);

    // Raw ADTS-less AAC interleave (without LPCM donor): skipped cleanly without stopping video walk!
    const auto walkNoLpcm = walkAvcStream(stream.data(), stream.size(), true, nullptr, true);
    size_t vidOnlyCnt = 0;
    for (const auto& f : walkNoLpcm.frames) {
        if (f.track == 0) ++vidOnlyCnt;
    }
    EXPECT_EQ(vidOnlyCnt, 4u);
    (void)lpcmAt;
}

TEST(VideoReconstructorAcr2, UnfinalizedMdatSizeZeroAnd64BitVersion1Timing) {
    const auto sps = buildRealHighProfile1080pAvcSps(false, false);
    std::vector<uint8_t> mdatPayload;
    appendLengthPrefixedNal(mdatPayload, sps);
    appendNalt(mdatPayload, 0x68, 4, 0x43);
    appendLengthPrefixedNal(mdatPayload, buildRealAvcSliceNal(true, 3, 0, 2, 0, 0, 0, 200, 0x11));
    appendLengthPrefixedNal(mdatPayload, buildRealAvcSliceNal(false, 2, 0, 0, 0, 1, 2, 160, 0x22));

    // 1) 32-bit unfinalized mdat (size == 0) — battery pull / drone crash
    std::vector<uint8_t> unfin32;
    appendBe32t(unfin32, 24);
    unfin32.insert(unfin32.end(), {'f', 't', 'y', 'p', 'm', 'p', '4', '2'});
    unfin32.insert(unfin32.end(), 12, 0);
    appendBe32t(unfin32, 0); // atomSize == 0!
    unfin32.insert(unfin32.end(), {'m', 'd', 'a', 't'});
    unfin32.insert(unfin32.end(), mdatPayload.begin(), mdatPayload.end());

    // Add Insta360 UUID trailer at EOF to verify end-to-end trailer preservation in reconstructCameraClip.
    static constexpr uint8_t kInstaMagic[16] = {
        0x8d, 0xb4, 0x2d, 0x69, 0x4c, 0xcc, 0x41, 0x87,
        0x90, 0xed, 0xff, 0x43, 0x9f, 0xe0, 0x26, 0xbf
    };
    std::vector<uint8_t> unfinWithInsta = unfin32;
    unfinWithInsta.insert(unfinWithInsta.end(), 16, 0xEE);
    unfinWithInsta.insert(unfinWithInsta.end(), kInstaMagic, kInstaMagic + 16);

    EXPECT_TRUE(isUnfinalizedCameraMp4(unfin32.data(), unfin32.size()));
    UnfinalizedMp4Probe probe32;
    ASSERT_TRUE(probeUnfinalizedCameraMp4(unfin32.data(), unfin32.size(), probe32));
    EXPECT_EQ(probe32.mdatPayloadOffset, 32u);
    EXPECT_FALSE(probe32.wide64Mdat);

    // Strict parseIsobmffBounded still rejects size==0 (preserving raw carve policy).
    EXPECT_FALSE(parseIsobmffBounded(unfin32.data(), unfin32.size(), 0, unfin32.size(), nullptr).valid);

    // scanUnfinalizedCameraMp4 accepts real AVC payload, rejects arbitrary 0xAB filler!
    const auto scanned = scanUnfinalizedCameraMp4(unfin32.data(), unfin32.size(), 0, unfin32.size(), nullptr);
    EXPECT_TRUE(scanned.valid);
    EXPECT_EQ(scanned.mdatPayloadOffset, 32u);

    std::vector<uint8_t> fillerUnfin(128, 0xAB);
    std::memcpy(fillerUnfin.data(), unfin32.data(), 32);
    EXPECT_FALSE(scanUnfinalizedCameraMp4(fillerUnfin.data(), fillerUnfin.size(), 0, fillerUnfin.size(), nullptr).valid);

    // 2) 64-bit unfinalized mdat (size32 == 1, largesize64 == 0) — Sony/Canon/QT placeholder
    std::vector<uint8_t> unfin64;
    appendBe32t(unfin64, 24);
    unfin64.insert(unfin64.end(), {'f', 't', 'y', 'p', 'q', 't', ' ', ' '});
    unfin64.insert(unfin64.end(), 12, 0);
    appendBe32t(unfin64, 1); // largesize marker
    unfin64.insert(unfin64.end(), {'m', 'd', 'a', 't'});
    appendBe32t(unfin64, 0); appendBe32t(unfin64, 0); // largesize == 0!
    unfin64.insert(unfin64.end(), mdatPayload.begin(), mdatPayload.end());
    EXPECT_TRUE(isUnfinalizedCameraMp4(unfin64.data(), unfin64.size()));
    UnfinalizedMp4Probe probe64;
    ASSERT_TRUE(probeUnfinalizedCameraMp4(unfin64.data(), unfin64.size(), probe64));
    EXPECT_TRUE(probe64.wide64Mdat);
    EXPECT_EQ(probe64.mdatPayloadOffset, 40u);

    // VideoReconstructor::reconstructCameraClip reconstructs unfinalized clip end-to-end!
    VideoReconstructor rec;
    const auto rebuilt = rec.reconstructCameraClip(unfin32.data(), unfin32.size());
    ASSERT_FALSE(rebuilt.empty());
    const auto pr = parseIsobmffBounded(rebuilt.data(), rebuilt.size(), 0, rebuilt.size(), nullptr);
    ASSERT_TRUE(pr.valid);
    EXPECT_GE(pr.confidence, 90);
    EXPECT_FALSE(rec.extractFrameBytes(rebuilt, 0).empty());
    EXPECT_FALSE(rec.extractFrameBytes(rebuilt, 1).empty());

    // Finalized movie is NOT flagged as unfinalized!
    EXPECT_FALSE(isUnfinalizedCameraMp4(rebuilt.data(), rebuilt.size()));

    // Insta360 trailer preserved when present on an unfinalized clip!
    const auto rebuiltInsta = rec.reconstructCameraClip(unfinWithInsta.data(), unfinWithInsta.size());
    ASSERT_GT(rebuiltInsta.size(), rebuilt.size());
    EXPECT_EQ(detectCameraProfile(rebuiltInsta.data(), rebuiltInsta.size()), CameraProfile::Insta360Insv);

    // 3) >UINT32_MAX duration -> 64-bit version=1 mvhd, tkhd, mdhd + co64!
    CodecProfile longProf;
    longProf.codec = CodecProfile::Avc;
    longProf.width = 1920;
    longProf.height = 1080;
    longProf.timescale = 90000;
    longProf.frameDuration = 3000000000u; // 2 frames * 3e9 = 6,000,000,000 > UINT32_MAX!
    appendLengthPrefixedNal(longProf.spsPps, sps);
    appendNalt(longProf.spsPps, 0x68, 4, 0x43);

    const auto walk2 = walkAvcStream(mdatPayload.data(), mdatPayload.size(), true);
    ASSERT_EQ(walk2.frames.size(), 2u);
    const auto longMovie = rec.assembleMovie(longProf, walk2.frames, mdatPayload);
    ASSERT_FALSE(longMovie.empty());

    size_t mvhdAt = 0, tkhdAt = 0, mdhdAt = 0, co64At = 0;
    uint32_t mvhdLen = 0, tkhdLen = 0, mdhdLen = 0, co64Len = 0;
    ASSERT_TRUE(findAtomInMovie(longMovie, "mvhd", mvhdAt, mvhdLen));
    ASSERT_TRUE(findAtomInMovie(longMovie, "tkhd", tkhdAt, tkhdLen));
    ASSERT_TRUE(findAtomInMovie(longMovie, "mdhd", mdhdAt, mdhdLen));
    ASSERT_TRUE(findAtomInMovie(longMovie, "co64", co64At, co64Len));
    EXPECT_EQ(longMovie[mvhdAt], 1u) << "mvhd must switch to version 1 when duration > UINT32_MAX";
    EXPECT_EQ(longMovie[tkhdAt], 1u) << "tkhd must switch to version 1 when duration > UINT32_MAX";
    EXPECT_EQ(longMovie[mdhdAt], 1u) << "mdhd must switch to version 1 when duration > UINT32_MAX";
    EXPECT_EQ(acr2Be64(longMovie.data() + mvhdAt + 24), 6000000000ull);
    EXPECT_EQ(acr2Be64(longMovie.data() + tkhdAt + 28), 6000000000ull);
    EXPECT_EQ(acr2Be64(longMovie.data() + mdhdAt + 24), 6000000000ull);
    EXPECT_TRUE(parseIsobmffBounded(longMovie.data(), longMovie.size(), 0, longMovie.size(), nullptr).valid);

    CodecProfile longHarvest;
    ASSERT_TRUE(harvestReferenceProfile(longMovie.data(), longMovie.size(), longHarvest));
    EXPECT_EQ(longHarvest.timescale, 90000u);

    // 4) Virtual 5 GiB (>4 GiB) analyzeVideoMdatStreaming walks past the old 4 GiB ceiling!
    constexpr uint32_t kVirtualProResFrameSize = 32u << 20; // 32 MiB per ProRes frame
    constexpr uint64_t kVirtual5GiB = 160ull * kVirtualProResFrameSize; // 5 GiB exact
    auto virtualRead = [&](uint64_t relOff, uint8_t* dst, size_t want) -> size_t {
        if (relOff >= kVirtual5GiB) return 0;
        const size_t n = static_cast<size_t>(std::min<uint64_t>(want, kVirtual5GiB - relOff));
        std::memset(dst, 0x22, n);
        // Synthesize icpf header at every 32 MiB frame boundary that intersects [relOff, relOff+n).
        const uint64_t firstFrame = relOff / kVirtualProResFrameSize;
        const uint64_t lastFrame = (relOff + n - 1) / kVirtualProResFrameSize;
        for (uint64_t fi = firstFrame; fi <= lastFrame; ++fi) {
            const uint64_t fStart = fi * kVirtualProResFrameSize;
            if (fStart >= relOff && fStart + 28 <= relOff + n) {
                uint8_t* h = dst + static_cast<size_t>(fStart - relOff);
                h[0] = (kVirtualProResFrameSize >> 24) & 0xFF;
                h[1] = (kVirtualProResFrameSize >> 16) & 0xFF;
                h[2] = (kVirtualProResFrameSize >> 8) & 0xFF;
                h[3] = kVirtualProResFrameSize & 0xFF;
                std::memcpy(h + 4, "icpf", 4);
                h[8] = 0; h[9] = 28;
                h[16] = 0x0F; h[17] = 0x00; // 3840
                h[18] = 0x08; h[19] = 0x70; // 2160
            }
        }
        return n;
    };
    const auto stream5g = analyzeVideoMdatStreaming(kVirtual5GiB, false, nullptr, virtualRead);
    ASSERT_TRUE(stream5g.ok);
    EXPECT_EQ(stream5g.frameCount, 160);
    EXPECT_EQ(stream5g.packedVideoBytes, kVirtual5GiB);
}

TEST(VideoReconstructorAcr2, CanonCrmAv1ObuAndMoovWalkerAudioWrapAround) {
    // 1) Canon .crm (CMP1 box + CRX 0xFF01/0xFF02 wavelet headers) continuation scoring
    {
        std::vector<uint8_t> crmCmp1(128, 0);
        crmCmp1[0] = 0; crmCmp1[1] = 0; crmCmp1[2] = 0; crmCmp1[3] = 64; // boxLen=64
        std::memcpy(crmCmp1.data() + 4, "CMP1", 4);
        crmCmp1[64] = 0; crmCmp1[65] = 0; crmCmp1[66] = 0; crmCmp1[67] = 64;
        std::memcpy(crmCmp1.data() + 68, "CMP1", 4);
        EXPECT_GE(scoreCameraClusterContinuation(CameraProfile::CanonCrm, crmCmp1.data(), crmCmp1.size(), 0, false), 3);

        std::vector<uint8_t> crmCrx(128, 0);
        crmCrx[0] = 0xFF; crmCrx[1] = 0x01; // CRX wavelet header sync
        crmCrx[2] = 0x00; crmCrx[3] = 0x10; // hdrLen = 16
        crmCrx[20] = 0xFF; crmCrx[21] = 0x02; // tile/plane marker
        EXPECT_GE(scoreCameraClusterContinuation(CameraProfile::CanonCrm, crmCrx.data(), crmCrx.size(), 0, false), 4);

        std::vector<uint8_t> junk(128, 0x5A);
        EXPECT_EQ(scoreCameraClusterContinuation(CameraProfile::CanonCrm, junk.data(), junk.size(), 0, false), 0);
    }

    // 2) AV1 OBU (av01) header recognition (TD + SEQ + KEY_FRAME OBU)
    {
        std::vector<uint8_t> av1Unit = {
            0x12, 0x00,                   // OBU_TEMPORAL_DELIMITER (type=2, has_size=1, size=0)
            0x0A, 0x04, 0x00, 0x00, 0x00, 0x00, // OBU_SEQUENCE_HEADER (type=1, has_size=1, size=4)
            0x32, 0x08, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 // OBU_FRAME (type=6, keyframe bit 7..5=000, size=8)
        };
        uint8_t obuType = 0;
        uint64_t totalBytes = 0;
        size_t payOff = 0;
        ASSERT_TRUE(parseAv1ObuHeader(av1Unit.data(), av1Unit.size(), obuType, totalBytes, payOff));
        EXPECT_EQ(obuType, 2u);
        EXPECT_EQ(totalBytes, 2u);
        EXPECT_TRUE(looksLikeAv1ObuStream(av1Unit.data(), av1Unit.size()));
        EXPECT_TRUE(isAv1KeyframeObuPayload(av1Unit.data() + 10, 8));
        EXPECT_GE(scoreCameraClusterContinuation(CameraProfile::Generic, av1Unit.data(), av1Unit.size(), 0, false), 2);

        // Forbidden bit set must fail AV1 OBU validation.
        std::vector<uint8_t> badAv1 = av1Unit;
        badAv1[0] |= 0x80;
        EXPECT_FALSE(parseAv1ObuHeader(badAv1.data(), badAv1.size(), obuType, totalBytes, payOff));
        EXPECT_FALSE(looksLikeAv1ObuStream(badAv1.data(), badAv1.size()));
    }

    // 3) MoovClusterWalker: preserve audio tracks from recovered moov + wrap-around lookup!
    {
        const auto sps = buildRealHighProfile1080pAvcSps(false, false);
        std::vector<uint8_t> spsPps;
        appendLengthPrefixedNal(spsPps, sps);
        appendNalt(spsPps, 0x68, 4, 0x43);

        constexpr uint32_t kCluster = 16u * 1024u;
        std::vector<uint8_t> mdatPayload;
        std::vector<VideoFrame> origFrames;
        auto pushVid = [&](bool idr, uint32_t bodyBytes, uint8_t fill) {
            VideoFrame vf;
            vf.offset = mdatPayload.size();
            appendLengthPrefixedNal(mdatPayload, buildRealAvcSliceNal(idr, idr ? 3u : 2u, 0, idr ? 2u : 0u, 0, 0, 0, bodyBytes, fill));
            vf.length = static_cast<uint32_t>(mdatPayload.size() - vf.offset);
            vf.keyframe = idr;
            vf.track = 0;
            origFrames.push_back(vf);
        };
        auto pushAdts = [&](uint32_t bodyBytes, uint8_t fill) {
            VideoFrame af;
            af.offset = mdatPayload.size();
            const auto adts = buildAdtsFrame(bodyBytes, fill);
            mdatPayload.insert(mdatPayload.end(), adts.begin(), adts.end());
            af.length = static_cast<uint32_t>(adts.size());
            af.keyframe = false;
            af.track = 1;
            origFrames.push_back(af);
        };

        // 3 clusters of interleaved video + AAC audio where every logical cluster
        // [0..16383], [16384..32767], [32768..49151] contains a video frame start anchor!
        pushVid(true, 16400, 0x11);
        pushAdts(200, 0xA1);
        pushVid(false, 16400, 0x22);
        pushAdts(200, 0xA2);
        pushVid(true, 10000, 0x33);

        CodecProfile prof;
        prof.codec = CodecProfile::Avc;
        prof.width = 1920;
        prof.height = 1080;
        prof.timescale = 90000;
        prof.frameDuration = 3000;
        prof.spsPps = spsPps;

        VideoReconstructor rec;
        const auto movie = rec.assembleMovie(prof, origFrames, mdatPayload);
        ASSERT_FALSE(movie.empty());
        const auto moov = extractMoovAtom(movie);
        ASSERT_FALSE(moov.empty());

        MoovSampleIndex idx;
        ASSERT_TRUE(parseMoovSampleIndex(moov.data(), moov.size(), idx));
        size_t vidSamples = 0, aacSamples = 0;
        for (const auto& s : idx.samples) {
            if (s.kind == MoovSampleKind::Avc) ++vidSamples;
            else if (s.kind == MoovSampleKind::Aac) ++aacSamples;
        }
        EXPECT_EQ(vidSamples, 3u);
        EXPECT_EQ(aacSamples, 2u) << "parseMoovSampleIndex must preserve AAC audio track samples";
        EXPECT_TRUE(idx.profile.hasAacAudio);

        uint64_t mdatOff = 0, mdatLen = 0;
        ASSERT_TRUE(locateMdatPayload(movie.data(), movie.size(), mdatOff, mdatLen));
        const auto moovOutcome = analyzeMoovSampleIndex(idx, mdatOff);
        ASSERT_TRUE(moovOutcome.ok);
        EXPECT_EQ(moovOutcome.frameCount, 5) << "analyzeMoovSampleIndex must preserve both 3 video + 2 audio frames";

        // Circular wrap-around physical cluster layout across 10 physical clusters:
        // Logical 0 -> phys 8 (start), Logical 1 -> phys 2 (wrapped!), Logical 2 -> phys 1 (wrapped out-of-order!)
        MoovClusterWalker walker(idx, kCluster);
        ASSERT_EQ(walker.clusterCount(), 3u);
        std::vector<std::vector<uint8_t>> physDisk(10, std::vector<uint8_t>(kCluster, 0xCC));
        // Put a JPEG distractor at phys 9
        physDisk[9][0] = 0xFF; physDisk[9][1] = 0xD8; physDisk[9][2] = 0xFF; physDisk[9][3] = 0xE1;
        auto placeLogical = [&](uint64_t logIdx, size_t physIdx) {
            const uint64_t srcOff = logIdx * kCluster;
            const size_t avail = static_cast<size_t>(std::min<uint64_t>(kCluster, idx.mediaEnd - srcOff));
            std::memcpy(physDisk[physIdx].data(), movie.data() + srcOff, avail);
        };
        placeLogical(0, 8);
        placeLogical(1, 2);
        placeLogical(2, 1);

        EXPECT_EQ(walker.findMatchingLogicalCluster(physDisk[2].data(), physDisk[2].size(), 2), 1);
        EXPECT_EQ(walker.findMatchingLogicalCluster(physDisk[1].data(), physDisk[1].size(), 0), 2);

        const auto wrap = walker.walkWrapAround(
            /*startPhysCluster=*/8,
            /*totalPhysClusters=*/physDisk.size(),
            [&](uint64_t p, uint8_t* dst, size_t want) -> size_t {
                if (p >= physDisk.size()) return 0;
                const size_t n = std::min<size_t>(want, physDisk[static_cast<size_t>(p)].size());
                std::memcpy(dst, physDisk[static_cast<size_t>(p)].data(), n);
                return n;
            });
        ASSERT_TRUE(wrap.complete);
        ASSERT_EQ(wrap.physicalClusters.size(), 3u);
        EXPECT_EQ(wrap.physicalClusters[0], 8u);
        EXPECT_EQ(wrap.physicalClusters[1], 2u);
        EXPECT_EQ(wrap.physicalClusters[2], 1u);
        EXPECT_EQ(wrap.wrappedCount, 2u);
    }
}

TEST(VideoReconstructorAdvanced, HevcBFrameCtsAndStreamingMoovHarvest) {
    // 1) Build real HEVC VPS/SPS/PPS (log2_max_pic_order_cnt_lsb_minus4 == 0 -> 4-bit POC LSB)
    //    and B-frame reordered GOP: IDR(0), TRAIL_R P(4), TRAIL_N B(2), TRAIL_N B(1).
    const auto sps = buildHevcSps(1920, 1080, false);
    HevcSpsInfo spsInfo;
    ASSERT_TRUE(parseHevcSpsInfo(sps.data(), sps.size(), spsInfo));
    const int pocBits = static_cast<int>(spsInfo.log2MaxPicOrderCntLsbMinus4 + 4u);

    auto buildHevcPpsSimple = []() -> std::vector<uint8_t> {
        // NAL type 34 (PPS): header 0x44 0x01; RBSP: pps_id=0 (1), sps_id=0 (1),
        // dep_slice=0, output_flag_present=0, num_extra_bits=000 -> 1100000_1 = 0xC1
        return {0x44, 0x01, 0xC1, 0x80};
    };
    auto buildHevcSlice = [pocBits](uint8_t nalType, uint32_t sliceType, uint32_t pocLsb) -> std::vector<uint8_t> {
        std::vector<uint8_t> nal;
        nal.push_back(static_cast<uint8_t>((nalType & 0x3F) << 1));
        nal.push_back(0x01); // nuh_temporal_id_plus1 = 1
        // Bit-pack slice_segment_header per ITU-T H.265 §7.3.6.1
        std::vector<uint8_t> bits;
        auto pushBit = [&](bool b) { bits.push_back(b ? 1 : 0); };
        auto pushBits = [&](uint32_t v, int n) {
            for (int i = n - 1; i >= 0; --i) pushBit(((v >> i) & 1u) != 0);
        };
        auto pushUe = [&](uint32_t v) {
            const uint32_t code = v + 1u;
            int len = 0;
            for (uint32_t t = code; t > 1; t >>= 1) ++len;
            for (int i = 0; i < len; ++i) pushBit(false);
            pushBits(code, len + 1);
        };
        pushBit(true); // first_slice_segment_in_pic_flag = 1
        if (nalType >= 16 && nalType <= 23) pushBit(false); // no_output_of_prior_pics_flag
        pushUe(0); // slice_pic_parameter_set_id = 0
        pushUe(sliceType); // 0=B, 1=P, 2=I
        if (nalType != 19 && nalType != 20) {
            pushBits(pocLsb, pocBits);
        }
        pushBit(true); // trailing stop bit
        while (bits.size() % 8 != 0) pushBit(false);
        for (size_t i = 0; i < bits.size(); i += 8) {
            uint8_t byte = 0;
            for (int b = 0; b < 8; ++b) byte = static_cast<uint8_t>((byte << 1) | bits[i + b]);
            nal.push_back(byte);
        }
        nal.insert(nal.end(), 16, 0x55);
        return nal;
    };

    const std::vector<uint8_t> vps = {0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x01, 0x60};
    const auto pps = buildHevcPpsSimple();

    std::vector<uint8_t> payload;
    appendLengthPrefixedNal(payload, vps);
    appendLengthPrefixedNal(payload, sps);
    appendLengthPrefixedNal(payload, pps);
    appendLengthPrefixedNal(payload, buildHevcSlice(19, 2, 0)); // IDR_W_RADL, POC=0
    appendLengthPrefixedNal(payload, buildHevcSlice(1, 1, 4));  // TRAIL_R P, POC=4
    appendLengthPrefixedNal(payload, buildHevcSlice(0, 0, 2));  // TRAIL_N B, POC=2
    appendLengthPrefixedNal(payload, buildHevcSlice(0, 0, 1));  // TRAIL_N B, POC=1

    CodecProfile prof;
    prof.codec = CodecProfile::Hevc;
    prof.width = 1920;
    prof.height = 1080;
    prof.timescale = 90000;
    prof.frameDuration = 3000;
    appendLengthPrefixedNal(prof.spsPps, vps);
    appendLengthPrefixedNal(prof.spsPps, sps);
    appendLengthPrefixedNal(prof.spsPps, pps);

    auto walk = walkHevcStream(payload.data(), payload.size(), true, &prof, false);
    ASSERT_EQ(walk.frames.size(), 4u);
    ASSERT_TRUE(populateHevcCtsOffsets(payload.data(), payload.size(), prof, walk.frames));
    // Decode order POC [0, 4, 2, 1] -> display ranks [0, 3, 2, 1] -> deltas [0, +2, 0, -2] * 3000
    EXPECT_EQ(walk.frames[0].ctsOffset, 0);
    EXPECT_EQ(walk.frames[1].ctsOffset, 6000);
    EXPECT_EQ(walk.frames[2].ctsOffset, 0);
    EXPECT_EQ(walk.frames[3].ctsOffset, -6000);

    VideoReconstructor vr;
    const auto movie = vr.assembleMovie(prof, walk.frames, payload);
    ASSERT_FALSE(movie.empty());
    // Must contain a ctts box with version 1 (signed offsets).
    bool sawCtts = false;
    for (size_t i = 0; i + 8 < movie.size(); ++i) {
        if (std::memcmp(movie.data() + i, "ctts", 4) == 0 && movie[i + 4] == 1) {
            sawCtts = true;
            break;
        }
    }
    EXPECT_TRUE(sawCtts);

    // 2) Streaming harvestReferenceProfileStreaming on a virtual 6 GiB MP4 with trailing moov!
    uint64_t mdatOff = 0, mdatLen = 0;
    ASSERT_TRUE(locateMdatPayload(movie.data(), movie.size(), mdatOff, mdatLen));
    size_t moovAt = 0;
    for (size_t i = 4; i + 4 <= movie.size(); ++i) {
        if (std::memcmp(movie.data() + i, "moov", 4) == 0) { moovAt = i - 4; break; }
    }
    ASSERT_GT(moovAt, 0u);
    const std::vector<uint8_t> moovAtom(movie.begin() + static_cast<ptrdiff_t>(moovAt), movie.end());
    const std::vector<uint8_t> ftypAtom(movie.begin(), movie.begin() + 32);
    const uint64_t kVirtualMdatBytes = 6ull << 30; // 6 GiB (> 4 GiB 32-bit boundary)
    const uint64_t moovStartVirt = ftypAtom.size() + 16ull + kVirtualMdatBytes;
    const uint64_t totalVirtSize = moovStartVirt + moovAtom.size();

    auto virtRefRead = [&](uint64_t off, uint8_t* dst, size_t want) -> size_t {
        std::memset(dst, 0, want);
        if (off < ftypAtom.size()) {
            const size_t n = std::min<size_t>(want, ftypAtom.size() - static_cast<size_t>(off));
            std::memcpy(dst, ftypAtom.data() + off, n);
            return n;
        }
        if (off == ftypAtom.size() && want >= 16) {
            // 64-bit mdat header: size=1, "mdat", largesize = 16 + 6 GiB
            dst[0] = 0; dst[1] = 0; dst[2] = 0; dst[3] = 1;
            std::memcpy(dst + 4, "mdat", 4);
            const uint64_t bigSz = 16ull + kVirtualMdatBytes;
            for (int i = 0; i < 8; ++i) dst[8 + i] = static_cast<uint8_t>((bigSz >> (8 * (7 - i))) & 0xFFu);
            return want;
        }
        if (off >= moovStartVirt && off < totalVirtSize) {
            const size_t rel = static_cast<size_t>(off - moovStartVirt);
            const size_t n = std::min<size_t>(want, moovAtom.size() - rel);
            std::memcpy(dst, moovAtom.data() + rel, n);
            return n;
        }
        return want;
    };

    CodecProfile streamed;
    ASSERT_TRUE(harvestReferenceProfileStreaming(totalVirtSize, virtRefRead, streamed));
    EXPECT_EQ(streamed.codec, CodecProfile::Hevc);
    EXPECT_EQ(streamed.width, 1920u);
    EXPECT_EQ(streamed.height, 1080u);
}

TEST(VideoReconstructorAdvanced, Av1Fmp4AnnexBAndMpegTsStreamingRepair) {
    auto writeBe32 = [](std::vector<uint8_t>& v, uint32_t x) {
        v.push_back(uint8_t((x >> 24) & 0xFF)); v.push_back(uint8_t((x >> 16) & 0xFF));
        v.push_back(uint8_t((x >> 8) & 0xFF));  v.push_back(uint8_t(x & 0xFF));
    };

    // 1) AV1 Sequence Header OBU + Keyframe + Inter-frame inside unfinalized MP4 -> av01 MP4.
    {
        // Reduced still-picture-header sequence OBU (seq_profile=0, still=0, reduced=1,
        // level=8 (01000), wBits-1=11 (1011 -> 12b), hBits-1=11 (1011 -> 12b),
        // width-1=1279 (010011111111), height-1=719 (001011001111)):
        // Bit stream: 000 0 1 01000 1011 1011 010011111111 001011001111 000000 (48 bits = 6 bytes)
        // Byte0: 00001010 = 0x0A
        // Byte1: 00101110 = 0x2E
        // Byte2: 11010011 = 0xD3
        // Byte3: 11111100 = 0xFC
        // Byte4: 10110011 = 0xB3
        // Byte5: 11000000 = 0xC0
        std::vector<uint8_t> av1Mdat = {
            0x12, 0x00,                                           // TD OBU
            0x0A, 0x06, 0x0A, 0x2E, 0xD3, 0xFC, 0xB3, 0xC0,       // SEQ HDR OBU (1280x720)
            0x32, 0x08, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, // KEY_FRAME OBU
            0x12, 0x00,                                           // TD OBU
            0x32, 0x08, 0x20, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE  // INTER_FRAME OBU
        };
        std::vector<uint8_t> av1File;
        writeBe32(av1File, 20); av1File.insert(av1File.end(), {'f','t','y','p','i','s','o','m',0,0,0,0,'a','v','0','1'});
        writeBe32(av1File, 0);  av1File.insert(av1File.end(), {'m','d','a','t'});
        av1File.insert(av1File.end(), av1Mdat.begin(), av1Mdat.end());

        std::vector<uint8_t> outMovie;
        VideoRepairStats stats;
        ASSERT_TRUE(repairVideoStream(
            av1File.size(),
            [&](uint64_t off, uint8_t* dst, size_t want) -> size_t {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(want, av1File.size() - off));
                std::memcpy(dst, av1File.data() + off, n);
                return n;
            },
            nullptr,
            [&](const uint8_t* p, size_t n) -> bool { outMovie.insert(outMovie.end(), p, p + n); return true; },
            &stats));
        EXPECT_EQ(stats.codec, CodecProfile::Av1);
        EXPECT_EQ(stats.width, 1280u);
        EXPECT_EQ(stats.height, 720u);
        EXPECT_EQ(stats.videoFrames, 2u);
        EXPECT_EQ(stats.keyframes, 1u);
        CodecProfile rt;
        ASSERT_TRUE(harvestReferenceProfile(outMovie.data(), outMovie.size(), rt));
        EXPECT_EQ(rt.codec, CodecProfile::Av1);
        EXPECT_EQ(rt.width, 1280u);
        EXPECT_EQ(rt.height, 720u);
    }

    // 2) Fragmented MP4 (ftyp + moov + [moof][mdat] + truncated [moof][mdat]) -> consolidated standard MP4.
    {
        const auto sps = buildRealHighProfile1080pAvcSps(false, false);
        std::vector<uint8_t> initPayload;
        appendLengthPrefixedNal(initPayload, sps);
        appendNalt(initPayload, 0x68, 4, 0x43);
        appendLengthPrefixedNal(initPayload, buildRealAvcSliceNal(true, 3, 0, 2, 0, 0, 20));
        CodecProfile initProf;
        initProf.codec = CodecProfile::Avc;
        initProf.width = 1920; initProf.height = 1080;
        appendLengthPrefixedNal(initProf.spsPps, sps);
        appendNalt(initProf.spsPps, 0x68, 4, 0x43);
        VideoReconstructor vr;
        const auto refMovie = vr.assembleMovie(initProf, walkAvcStream(initPayload.data(), initPayload.size(), true).frames, initPayload);
        size_t moovAt = 0;
        for (size_t i = 4; i + 4 <= refMovie.size(); ++i) {
            if (std::memcmp(refMovie.data() + i, "moov", 4) == 0) { moovAt = i - 4; break; }
        }
        ASSERT_GT(moovAt, 0u);

        std::vector<uint8_t> frag1, frag2;
        appendLengthPrefixedNal(frag1, buildRealAvcSliceNal(true, 3, 0, 2, 0, 0, 24));
        appendLengthPrefixedNal(frag1, buildRealAvcSliceNal(false, 2, 0, 0, 1, 2, 24));
        appendLengthPrefixedNal(frag2, buildRealAvcSliceNal(false, 2, 0, 0, 2, 4, 24));

        std::vector<uint8_t> fmp4;
        writeBe32(fmp4, 20); fmp4.insert(fmp4.end(), {'f','t','y','p','i','s','o','5',0,0,0,0,'m','p','4','2'});
        fmp4.insert(fmp4.end(), refMovie.begin() + static_cast<ptrdiff_t>(moovAt), refMovie.end());
        writeBe32(fmp4, 16); fmp4.insert(fmp4.end(), {'m','o','o','f', 0,0,0,8,'m','f','h','d'});
        writeBe32(fmp4, static_cast<uint32_t>(8 + frag1.size())); fmp4.insert(fmp4.end(), {'m','d','a','t'});
        fmp4.insert(fmp4.end(), frag1.begin(), frag1.end());
        writeBe32(fmp4, 16); fmp4.insert(fmp4.end(), {'m','o','o','f', 0,0,0,8,'m','f','h','d'});
        writeBe32(fmp4, 999999); fmp4.insert(fmp4.end(), {'m','d','a','t'}); // truncated final fragment mdat!
        fmp4.insert(fmp4.end(), frag2.begin(), frag2.end());

        std::vector<uint8_t> outMovie;
        VideoRepairStats stats;
        ASSERT_TRUE(repairVideoStream(
            fmp4.size(),
            [&](uint64_t off, uint8_t* dst, size_t want) -> size_t {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(want, fmp4.size() - off));
                std::memcpy(dst, fmp4.data() + off, n);
                return n;
            },
            nullptr,
            [&](const uint8_t* p, size_t n) -> bool { outMovie.insert(outMovie.end(), p, p + n); return true; },
            &stats));
        EXPECT_TRUE(stats.fragmentedMp4);
        EXPECT_EQ(stats.videoFrames, 3u);
        EXPECT_EQ(stats.keyframes, 1u);
    }

    // 3) Raw Annex-B H.264 stream (00 00 00 01 start codes) -> standard MP4.
    {
        const auto sps = buildRealHighProfile1080pAvcSps(false, false);
        const std::vector<uint8_t> pps = {0x68, 0xCE, 0x3C, 0x80};
        const auto idr = buildRealAvcSliceNal(true, 3, 0, 2, 0, 0, 24);
        const auto pfrm = buildRealAvcSliceNal(false, 2, 0, 0, 1, 2, 24);
        std::vector<uint8_t> annexB;
        auto pushSc = [&](const std::vector<uint8_t>& n) {
            annexB.insert(annexB.end(), {0x00, 0x00, 0x00, 0x01});
            annexB.insert(annexB.end(), n.begin(), n.end());
        };
        pushSc(sps); pushSc(pps); pushSc(idr); pushSc(pfrm);

        std::vector<uint8_t> outMovie;
        VideoRepairStats stats;
        ASSERT_TRUE(repairVideoStream(
            annexB.size(),
            [&](uint64_t off, uint8_t* dst, size_t want) -> size_t {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(want, annexB.size() - off));
                std::memcpy(dst, annexB.data() + off, n);
                return n;
            },
            nullptr,
            [&](const uint8_t* p, size_t n) -> bool { outMovie.insert(outMovie.end(), p, p + n); return true; },
            &stats));
        EXPECT_TRUE(stats.annexBStream);
        EXPECT_EQ(stats.videoFrames, 2u);
        EXPECT_EQ(stats.width, 1920u);
        EXPECT_EQ(stats.height, 1080u);
    }

    // 4) MPEG-TS (188-byte packets with H.264 video PES + ADTS AAC audio PES) -> dual-track MP4.
    {
        const auto sps = buildRealHighProfile1080pAvcSps(false, false);
        const std::vector<uint8_t> pps = {0x68, 0xCE, 0x3C, 0x80};
        const auto idr = buildRealAvcSliceNal(true, 3, 0, 2, 0, 0, 24);
        const auto pfrm = buildRealAvcSliceNal(false, 2, 0, 0, 1, 2, 24);
        std::vector<uint8_t> vidPes = {0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x00, 0x00};
        auto pushSc = [&](const std::vector<uint8_t>& n) {
            vidPes.insert(vidPes.end(), {0x00, 0x00, 0x00, 0x01});
            vidPes.insert(vidPes.end(), n.begin(), n.end());
        };
        pushSc(sps); pushSc(pps); pushSc(idr); pushSc(pfrm);

        // ADTS AAC frame (48kHz stereo, 20 bytes total: 7B header + 13B payload)
        std::vector<uint8_t> audPes = {0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00};
        for (int k = 0; k < 2; ++k) {
            // sync=FFF, id=0, layer=00, no-crc=1 -> FF F1
            // profile=01(LC), srIdx=3(48kHz=0011), priv=0, chCfg=2(010) -> 01001100 = 0x4C, next byte 0x80
            // frame_length = 20 (0x014) -> bits: len[12..11]=00, len[10..3]=00000010 (0x02), len[2..0]=100 (0x80)
            audPes.insert(audPes.end(), {0xFF, 0xF1, 0x4C, 0x80, 0x02, 0x9F, 0xFC});
            audPes.insert(audPes.end(), 13, uint8_t(0x70 + k));
        }

        std::vector<uint8_t> ts;
        auto emitTsPackets = [&](uint16_t pid, const std::vector<uint8_t>& pes) {
            size_t off = 0;
            bool first = true;
            uint8_t cc = 0;
            while (off < pes.size()) {
                std::vector<uint8_t> pkt(188, 0xFF);
                pkt[0] = 0x47;
                pkt[1] = static_cast<uint8_t>((first ? 0x40 : 0x00) | ((pid >> 8) & 0x1F));
                pkt[2] = static_cast<uint8_t>(pid & 0xFF);
                const size_t rem = pes.size() - off;
                if (rem >= 184) {
                    pkt[3] = static_cast<uint8_t>(0x10 | (cc++ & 0x0F));
                    std::memcpy(pkt.data() + 4, pes.data() + off, 184);
                    off += 184;
                } else {
                    const size_t pad = 184 - rem;
                    if (pad == 1) {
                        pkt[3] = static_cast<uint8_t>(0x30 | (cc++ & 0x0F));
                        pkt[4] = 0;
                        std::memcpy(pkt.data() + 5, pes.data() + off, rem);
                    } else {
                        pkt[3] = static_cast<uint8_t>(0x30 | (cc++ & 0x0F));
                        pkt[4] = static_cast<uint8_t>(pad - 1);
                        pkt[5] = 0x00;
                        std::memcpy(pkt.data() + 4 + pad, pes.data() + off, rem);
                    }
                    off += rem;
                }
                ts.insert(ts.end(), pkt.begin(), pkt.end());
                first = false;
            }
        };
        // Emit >= 4 TS packets so stride detection finds 4 consecutive 0x47 sync bytes.
        emitTsPackets(0x0100, vidPes);
        emitTsPackets(0x0101, audPes);
        // Add 2 null padding packets (PID 0x1FFF) to ensure >= 4 packets total.
        for (int p = 0; p < 2; ++p) {
            std::vector<uint8_t> nul(188, 0xFF);
            nul[0] = 0x47; nul[1] = 0x1F; nul[2] = 0xFF; nul[3] = 0x10;
            ts.insert(ts.end(), nul.begin(), nul.end());
        }

        std::vector<uint8_t> outMovie;
        VideoRepairStats stats;
        ASSERT_TRUE(repairVideoStream(
            ts.size(),
            [&](uint64_t off, uint8_t* dst, size_t want) -> size_t {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(want, ts.size() - off));
                std::memcpy(dst, ts.data() + off, n);
                return n;
            },
            nullptr,
            [&](const uint8_t* p, size_t n) -> bool { outMovie.insert(outMovie.end(), p, p + n); return true; },
            &stats));
        EXPECT_TRUE(stats.mpegTsStream);
        EXPECT_EQ(stats.videoFrames, 2u);
        EXPECT_TRUE(stats.hasAudio);
        EXPECT_EQ(stats.audioSamples, 2u);
        VideoReconstructor vr;
        EXPECT_FALSE(vr.extractFrameBytes(outMovie, 0).empty());
        EXPECT_FALSE(vr.extractAudioBytes(outMovie, 0).empty());
    }
}
