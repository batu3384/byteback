#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>
#include <string>

namespace byteback {
namespace carver {

// Phase 1B: fragmented camera video reconstruction.
// classifyAvc walks length-prefixed H.264 access units and assembleMovie
// repacks the surviving frames behind a synthesized moov (ISO/IEC 14496-12).

struct VideoFrame {
    uint64_t offset = 0;  // byte offset inside the mdat payload stream
    uint32_t length = 0;  // total access-unit bytes (length prefixes included)
    bool keyframe = false;
    int track = 0;        // 0 = video, 1 = AAC audio, 2 = LPCM audio
    int32_t ctsOffset = 0; // signed composition time offset (PTS - DTS) for ctts v1
    bool rawAac = false;  // true when track == 1 carries raw AAC payload (no ADTS header)
};

struct CodecProfile {
    enum Codec { Avc, Hevc, ProRes, Mjpeg, Av1 } codec = Avc;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t timescale = 90000;
    uint32_t frameDuration = 3000;
    std::vector<uint8_t> spsPps; // length-prefixed SPS+PPS NALs, avcC/hvcC/av1C source
    std::string proresFourcc = "apcn"; // Apple ProRes variant (apcn/apch/apcs/apco/ap4h)
    uint32_t lpcmSampleRate = 48000;
    uint16_t lpcmChannels = 2;
    uint16_t lpcmBitsPerSample = 16;
    std::string lpcmFourcc = "sowt"; // sowt (LE16) / twos (BE16) / in24 / in32 / lpcm
    bool hasLpcmAudio = false;       // donor/container indicates interleaved LPCM audio
    bool hasAacAudio = false;        // donor/container indicates AAC audio
    uint32_t aacSampleRate = 48000;
    uint8_t aacChannels = 2;
    uint8_t aacObjectType = 2;       // MPEG-4 Audio Object Type (2 = AAC LC)
    std::vector<uint8_t> insta360Trailer; // optional trailing Insta360 UUID gyro/metadata block
};

class VideoReconstructor {
public:
    // Split a candidate mdat payload into access units. Leading SPS/PPS NALs
    // are skipped (they belong to the codec profile, not a frame). Consecutive
    // multi-slice NALs belonging to the same coded picture are grouped into a
    // single VideoFrame. The walk stops at the first structurally invalid NAL.
    std::vector<VideoFrame> classifyAvc(const uint8_t* data, size_t size) const;

    // Repack frames contiguously as [ftyp][mdat][moov]. Empty result when no
    // keyframe exists — a stream without a keyframe cannot decode (honesty).
    std::vector<uint8_t> assembleMovie(const CodecProfile& profile,
                                       const std::vector<VideoFrame>& frames,
                                       const std::vector<uint8_t>& mdatPayload) const;

    // Zero-RAM-cap streaming movie assembly: streams [ftyp][64-bit mdat][moov]
    // one frame at a time for multi-gigabyte 4K/60fps recordings (AVC, HEVC,
    // Apple ProRes, MJPEG, AV1 + AAC/LPCM audio tracks, ctts v1, 64-bit mvhd/tkhd/mdhd).
    bool assembleMovieStreaming(
        const CodecProfile& profile,
        const std::vector<VideoFrame>& frames,
        const std::function<bool(const VideoFrame&, std::vector<uint8_t>&)>& readFrame,
        const std::function<bool(const uint8_t*, size_t)>& writeChunk,
        uint64_t* totalBytesOut = nullptr) const;

    // End-to-end ACR 2.0 camera clip reconstruction from a raw/unfinalized/moovless
    // recording buffer: detects camera profile (Sony XAVC, Canon CRM, GoPro, DJI,
    // Insta360), handles unfinalized mdat (size == 0 / largesize == 0), demuxes
    // interleaved telemetry/LPCM/AAC, chains scattered clusters via
    // reconstructMoovlessFragmentedVideo when needed, synthesizes ctts + 10-bit hvcC,
    // and preserves trailing Insta360 gyro UUID metadata when present.
    std::vector<uint8_t> reconstructCameraClip(
        const uint8_t* data, size_t size,
        const CodecProfile* donorProfile = nullptr,
        uint32_t clusterSize = 32768u) const;

    // Test/verification hook: read frame `index` back out of an assembled movie
    // using its own stsz/co64 tables. Empty when the tables are inconsistent.
    std::vector<uint8_t> extractFrameBytes(const std::vector<uint8_t>& movie, size_t index) const;

    // Test/verification hook for the audio track: read audio sample/chunk `index`
    // back using the audio trak stsz/stsc/co64 tables (second trak).
    std::vector<uint8_t> extractAudioBytes(const std::vector<uint8_t>& movie, size_t index) const;
};

} // namespace carver
} // namespace byteback

namespace byteback {
namespace carver {

// Detailed AVC stream walk for fragmented reconstruction: reports where the
// valid stream prefix ends and how much of the in-progress NAL is missing.
struct AvcWalkResult {
    std::vector<VideoFrame> frames; // complete frames, offsets relative to data
    size_t validEnd = 0;            // bytes forming the valid stream prefix
    uint32_t partialNalRemaining = 0; // missing bytes of the in-progress NAL (0 = clean boundary)
    bool frameOpen = false;         // partial NAL belongs to an unfinished frame
};

// Walk like classifyAvc but keep the trailing partial-NAL state needed to
// chain continuation clusters when the stream is fragmented on disk.
// Supports multi-slice 4K/8K picture grouping and multi-track camera interleave
// demuxing (GoPro gpmd/DEVC, DJI djmd, Sony rtmd, ADTS AAC, LPCM, raw AAC).
AvcWalkResult walkAvcStream(const uint8_t* data, size_t size, bool lenientFinal = false,
                            const CodecProfile* ref = nullptr,
                            bool allowInterleaveResync = true);

// Score a continuation candidate cluster: skip `skip` bytes (they complete
// the partial NAL), then count valid complete frames that follow. 0 = reject.
// skip larger than size still scores the boundary case: nothing to validate.
int scoreAvcContinuation(const uint8_t* data, size_t size, uint32_t skip, bool hevc = false);

// Scan-time analysis of a carved-but-moovless video payload. Produces the
// reconstruction parameters persisted in FileRecord::reconstructJson; the
// actual byte materialization happens at recovery time from the source disk.
struct ReconstructionOutcome {
    bool ok = false;
    int frameCount = 0;
    int keyframes = 0;
    uint64_t packedVideoBytes = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    // JSON: codec profile + mdat-relative frame index. Frames reference the
    // payload passed here; the caller adds its absolute disk offset base.
    std::string paramsJson;
};

// Walk the length-prefixed AVC stream starting at an mdat payload, classify
// frames, and — when at least one keyframe and inline SPS/PPS exist — emit
// reconstruction parameters. Payload is expected to begin at the first NAL.
ReconstructionOutcome analyzeAvcMdatPayload(const uint8_t* payload, size_t size,
                                                 const CodecProfile* ref = nullptr);

// HEVC variants: length-prefixed H.265 access units (2-byte NAL header).
AvcWalkResult walkHevcStream(const uint8_t* data, size_t size, bool lenientFinal = false,
                             const CodecProfile* ref = nullptr,
                             bool allowInterleaveResync = true);
ReconstructionOutcome analyzeHevcMdatPayload(const uint8_t* payload, size_t size,
                                                  const CodecProfile* ref = nullptr);

// Synthesize B-frame composition time offsets (VideoFrame::ctsOffset) from
// H.264 slice pic_order_cnt_lsb values (pic_order_cnt_type == 0) per ITU-T
// H.264 §8.2.1.1 so assembleMovie emits a valid ISO/IEC 14496-12 ctts v1 box.
// Returns true when non-zero B-frame reordering offsets were populated.
bool populateAvcCtsOffsets(const uint8_t* payload, size_t size,
                           const CodecProfile& profile,
                           std::vector<VideoFrame>& frames);

// HEVC B-frame composition time offsets (VideoFrame::ctsOffset) derived from
// ITU-T H.265 §7.3.6.1 slice_pic_order_cnt_lsb and §8.3.1 POC decoding.
bool populateHevcCtsOffsets(const uint8_t* payload, size_t size,
                            const CodecProfile& profile,
                            std::vector<VideoFrame>& frames);

// Streaming AVC/HEVC B-frame ctts offset synthesis for multi-GiB files (reads
// only the first <=256 bytes of each video access unit via readAt).
bool populateVideoCtsOffsetsStreaming(
    const CodecProfile& profile,
    std::vector<VideoFrame>& frames,
    const std::function<size_t(uint64_t relOff, uint8_t* dst, size_t want)>& readAt);

// Build an ISO/IEC 14496-15 §8.3.3.1.2 hvcC decoder configuration record from
// length-prefixed VPS/SPS/PPS NALs, populating real chromaFormat, bit depths
// (8/10/12-bit, 4:2:0/4:2:2/4:4:4), and profile/tier/level from SPS.
bool buildHevcDecoderConfigRecord(const std::vector<uint8_t>& paramNals,
                                  std::vector<uint8_t>& out);

// Apple ProRes (icpf), Motion-JPEG (FFD8..FFD9) & AV1 (av01 OBU) classifiers.
ReconstructionOutcome analyzeProResMdatPayload(const uint8_t* payload, size_t size,
                                               const CodecProfile* ref = nullptr);
ReconstructionOutcome analyzeMjpegMdatPayload(const uint8_t* payload, size_t size,
                                              const CodecProfile* ref = nullptr);
ReconstructionOutcome analyzeAv1MdatPayload(const uint8_t* payload, size_t size,
                                            const CodecProfile* ref = nullptr);

// Streaming multi-GiB AVC/HEVC/ProRes/MJPEG/AV1 mdat analyzer: walks up to
// 64 GiB in 16 MiB windows without loading the full video into RAM.
ReconstructionOutcome analyzeVideoMdatStreaming(
    uint64_t mdatPayloadLen, bool hevc, const CodecProfile* ref,
    const std::function<size_t(uint64_t relOff, uint8_t* dst, size_t want)>& readAt);

// Extract a codec profile from an intact MP4/MOV sibling (moov walk:
// trak -> mdia -> minf -> stbl -> stsd -> avc1/hvc1/av01/prores/mjpeg + audio
// mp4a/LPCM tracks with srat sample-rate box support, timescale from mdhd).
// spsPps is converted to length-prefixed form matching inline harvest.
bool harvestReferenceProfile(const uint8_t* data, size_t size, CodecProfile& out);

// Streaming reference profile harvest: walks top-level boxes of up to 64 GiB
// MP4/MOV files and reads ONLY the moov atom into memory (capped at 64 MiB).
bool harvestReferenceProfileStreaming(
    uint64_t fileSize,
    const std::function<size_t(uint64_t off, uint8_t* dst, size_t want)>& readAt,
    CodecProfile& out);

// Locate the first mdat payload inside a carved video file buffer
// (ftyp/wide boxes first; supports 32-bit size==0 and 64-bit largesize==0
// unfinalized mdat headers). Returns false when no mdat header is found.
bool locateMdatPayload(const uint8_t* data, size_t size, uint64_t& payloadOff, uint64_t& payloadLen);

// Streaming top-level box walk to locate the first mdat payload (up to 64 GiB).
bool locateMdatPayloadStreaming(
    uint64_t fileSize,
    const std::function<size_t(uint64_t off, uint8_t* dst, size_t want)>& readAt,
    uint64_t& payloadOff, uint64_t& payloadLen);

// Diagnostic summary populated by streaming video repair routines.
struct VideoRepairStats {
    CodecProfile::Codec codec = CodecProfile::Avc;
    uint32_t width = 0;
    uint32_t height = 0;
    uint64_t videoFrames = 0;
    uint64_t keyframes = 0;
    uint64_t audioSamples = 0;
    double durationSec = 0.0;
    bool hasAudio = false;
    bool hasBFrameSync = false;
    bool usedReference = false;
    bool fragmentedMp4 = false;
    bool annexBStream = false;
    bool mpegTsStream = false;
};

// Full 64 GiB streaming repair for MP4/MOV/BRAW/INSV, fragmented MP4 (moof/mdat),
// AV1 OBU streams, raw Annex-B H.264/H.265, and MPEG-TS/AVCHD (.ts/.mts/.m2ts).
// Streams directly from readAt to writeChunk with bounded memory.
bool repairVideoStream(
    uint64_t fileSize,
    const std::function<size_t(uint64_t off, uint8_t* dst, size_t want)>& readAt,
    const CodecProfile* donorProfile,
    const std::function<bool(const uint8_t*, size_t)>& writeChunk,
    VideoRepairStats* statsOut = nullptr,
    uint64_t* outputBytesOut = nullptr);

// Unfinalized camera MP4/MOV detection (battery pull / drone crash where mdat
// has atomSize == 0 or 64-bit largesize == 0 and no moov box was written).
// Defined in engine/src/carver/parsers/mp4_carver.cpp.
bool isUnfinalizedCameraMp4(const uint8_t* data, size_t len);

struct UnfinalizedMp4Probe {
    bool valid = false;
    uint64_t mdatPayloadOffset = 0;
    bool wide64Mdat = false;
    std::string brand;
    std::string extension;
};

// Probe a buffer for an unfinalized camera MP4/MOV header (ftyp + mdat size==0
// or size==1,largesize==0 without moov) and report the exact mdat payload start.
bool probeUnfinalizedCameraMp4(const uint8_t* data, size_t len, UnfinalizedMp4Probe& out);

// Bounded-reader scan for unfinalized camera clips: verifies both the unfinalized
// ftyp+mdat(size==0) container header AND that recognizable camera media payload
// (AVC/HEVC NAL, ProRes icpf, MJPEG SOI, Canon CMP1/CRX, or AV1 OBU) begins at
// mdatPayloadOffset (rejecting arbitrary filler so strict carving stays clean).
UnfinalizedMp4Probe scanUnfinalizedCameraMp4(
    const uint8_t* probe, size_t probeSize,
    uint64_t probeAbsOffset, uint64_t maxBytes,
    const std::function<bool(uint64_t offset, uint32_t len, uint8_t* out)>& readAt);

// Parsed sample-table evidence from a surviving standalone moov atom. Camera
// moov atoms are the strongest oracle for de-interleaving clustered streams:
// they give exact logical sample offsets/sizes, but not physical disk runs.
enum class MoovSampleKind { Avc, Hevc, Devc, ProRes, Mjpeg, Lpcm, Aac, Rtmd, Djmd, Av1 };

struct MoovSample {
    uint64_t offset = 0;      // absolute offset in the original logical file
    uint32_t size = 0;
    MoovSampleKind kind = MoovSampleKind::Avc;
    bool keyframe = false;
    int32_t ctsOffset = 0;    // optional ctts composition time offset
};

struct MoovSampleIndex {
    CodecProfile profile;
    uint64_t mediaEnd = 0;    // first byte after the media samples (usually moov)
    std::vector<MoovSample> samples; // sorted by logical file offset
};

bool parseMoovSampleIndex(const uint8_t* data, size_t size, MoovSampleIndex& out);

enum class MoovClusterValidation { Bad, Unknown, Ok };

// Precomputed logical-cluster sample anchors for a filesystem cluster size.
// Validating exact sample starts is deliberately conservative; sample payload
// bytes are not entropy-decoded or guessed.
class MoovClusterWalker {
public:
    MoovClusterWalker(const MoovSampleIndex& index, uint32_t clusterSize);

    uint64_t clusterCount() const { return clusterCount_; }
    MoovClusterValidation check(uint64_t logicalCluster, const uint8_t* data, size_t size) const;

    // Wrap-around lookup across all logical clusters starting at `startHint`
    // (wrapping around to [0, startHint)). Returns matching logical cluster or -1.
    int64_t findMatchingLogicalCluster(const uint8_t* data, size_t size,
                                       uint64_t startHint = 0) const;

    struct WrapAroundWalkResult {
        bool complete = false;
        std::vector<uint64_t> physicalClusters; // logicalCluster -> physical cluster index
        size_t anchored = 0;
        size_t wrappedCount = 0; // logical clusters resolved via wrap-around (< startPhysCluster)
    };

    // Match logical clusters to physical disk clusters with circular wrap-around
    // support (handles dashcam/camera files wrapping from end-of-card to low clusters).
    WrapAroundWalkResult walkWrapAround(
        uint64_t startPhysCluster,
        uint64_t totalPhysClusters,
        const std::function<size_t(uint64_t physCluster, uint8_t* dst, size_t want)>& readCluster,
        uint64_t maxProbeClusters = 0) const;

private:
    struct Anchor {
        uint64_t offset = 0;
        uint32_t size = 0;
        MoovSampleKind kind = MoovSampleKind::Avc;
    };
    uint32_t clusterSize_ = 0;
    uint64_t clusterCount_ = 0;
    std::vector<std::vector<Anchor>> anchors_;
};

// Convert a validated logical sample table into the existing recovery JSON
// model. payloadOff is the logical mdat payload offset; preserves both video
// samples (track 0) and recovered AAC/LPCM audio track samples (tracks 1/2).
ReconstructionOutcome analyzeMoovSampleIndex(const MoovSampleIndex& index, uint64_t payloadOff);

// ACR (Advanced Camera Recovery) camera-specific stream profiles & moovless
// multi-fragment H.264/HEVC synthesis.
enum class CameraProfile { Generic = 0, SonyXavc, CanonCrm, Insta360Insv, GoPro, Dji };

// Detect camera stream brand/profile from container/cluster metadata markers.
CameraProfile detectCameraProfile(const uint8_t* data, size_t size);

// Camera-aware cluster continuation scorer (awards profile bonuses for Sony XAVC
// RTMD/LPCM interleaves, Canon CMP1/CRX Cinema RAW Light chunks, AV1 OBUs, and
// Insta360/HEVC boundaries).
int scoreCameraClusterContinuation(CameraProfile profile, const uint8_t* data, size_t size,
                                   uint32_t skip, bool hevc);

// Preserve Insta360 trailing gyro/metadata UUID trailer (8db42d694ccc418790edff439fe026bf)
// onto a reconstructed .insv movie buffer when present in the source tail.
bool preserveInsta360Trailer(const uint8_t* srcTail, size_t tailSize, std::vector<uint8_t>& outMovie);

// Moovless multi-fragment video reconstruction: scans scattered non-contiguous
// camera clusters, chains best-scoring continuation clusters, and synthesizes a
// complete playable [ftyp][mdat][moov] MP4/MOV without requiring an original moov.
std::vector<uint8_t> reconstructMoovlessFragmentedVideo(
    const std::vector<std::vector<uint8_t>>& clusters,
    bool hevc, CameraProfile profile, const CodecProfile* donorProfile = nullptr);

} // namespace carver
} // namespace byteback
