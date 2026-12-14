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
    int track = 0;        // 0 = video, 1 = ADTS AAC audio, 2 = LPCM audio
};

struct CodecProfile {
    enum Codec { Avc, Hevc, ProRes, Mjpeg } codec = Avc;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t timescale = 90000;
    uint32_t frameDuration = 3000;
    std::vector<uint8_t> spsPps; // length-prefixed SPS+PPS NALs, avcC/hvcC source
    std::string proresFourcc = "apcn"; // Apple ProRes variant (apcn/apch/apcs/apco/ap4h)
    uint32_t lpcmSampleRate = 48000;
    uint16_t lpcmChannels = 2;
    uint16_t lpcmBitsPerSample = 16;
};

class VideoReconstructor {
public:
    // Split a candidate mdat payload into access units. Leading SPS/PPS NALs
    // are skipped (they belong to the codec profile, not a frame). The walk
    // stops at the first structurally invalid NAL — trailing junk is excluded.
    std::vector<VideoFrame> classifyAvc(const uint8_t* data, size_t size) const;

    // Repack frames contiguously as [ftyp][mdat][moov]. Empty result when no
    // keyframe exists — a stream without a keyframe cannot decode (honesty).
    std::vector<uint8_t> assembleMovie(const CodecProfile& profile,
                                       const std::vector<VideoFrame>& frames,
                                       const std::vector<uint8_t>& mdatPayload) const;

    // Zero-RAM-cap streaming movie assembly: streams [ftyp][64-bit mdat][moov]
    // one frame at a time for multi-gigabyte 4K/60fps recordings (AVC, HEVC,
    // Apple ProRes, MJPEG + AAC/LPCM audio tracks).
    bool assembleMovieStreaming(
        const CodecProfile& profile,
        const std::vector<VideoFrame>& frames,
        const std::function<bool(const VideoFrame&, std::vector<uint8_t>&)>& readFrame,
        const std::function<bool(const uint8_t*, size_t)>& writeChunk,
        uint64_t* totalBytesOut = nullptr) const;

    // Test/verification hook: read frame `index` back out of an assembled movie
    // using its own stsz/co64 tables. Empty when the tables are inconsistent.
    std::vector<uint8_t> extractFrameBytes(const std::vector<uint8_t>& movie, size_t index) const;

    // Test/verification hook for the audio track: read audio sample `index`
    // back using the audio trak stsz/co64 tables (second trak).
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
AvcWalkResult walkAvcStream(const uint8_t* data, size_t size, bool lenientFinal = false);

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
AvcWalkResult walkHevcStream(const uint8_t* data, size_t size, bool lenientFinal = false);
ReconstructionOutcome analyzeHevcMdatPayload(const uint8_t* payload, size_t size,
                                                  const CodecProfile* ref = nullptr);

// Apple ProRes (icpf) & Motion-JPEG (FFD8..FFD9) pro camera classifiers.
ReconstructionOutcome analyzeProResMdatPayload(const uint8_t* payload, size_t size,
                                               const CodecProfile* ref = nullptr);
ReconstructionOutcome analyzeMjpegMdatPayload(const uint8_t* payload, size_t size,
                                              const CodecProfile* ref = nullptr);

// Streaming multi-GiB AVC/HEVC mdat analyzer: walks up to 4 GiB in 16 MiB
// windows without loading the full video into RAM.
ReconstructionOutcome analyzeVideoMdatStreaming(
    uint64_t mdatPayloadLen, bool hevc, const CodecProfile* ref,
    const std::function<size_t(uint64_t relOff, uint8_t* dst, size_t want)>& readAt);

// Extract a codec profile from an intact MP4/MOV sibling (moov walk:
// trak -> mdia -> minf -> stbl -> stsd -> avc1/hvc1 -> avcC/hvcC, timescale
// from mdhd). Cameras usually keep SPS/PPS only in avcC, so when moov is
// lost a same-volume sibling profile is often the only correct key.
// spsPps is converted to length-prefixed form matching inline harvest.
bool harvestReferenceProfile(const uint8_t* data, size_t size, CodecProfile& out);


// Locate the first mdat payload inside a carved video file buffer
// (ftyp/wide boxes first). Returns false when no mdat header is found.
bool locateMdatPayload(const uint8_t* data, size_t size, uint64_t& payloadOff, uint64_t& payloadLen);

// Parsed sample-table evidence from a surviving standalone moov atom. Camera
// moov atoms are the strongest oracle for de-interleaving clustered streams:
// they give exact logical sample offsets/sizes, but not physical disk runs.
enum class MoovSampleKind { Avc, Hevc, Devc, ProRes, Mjpeg, Lpcm };

struct MoovSample {
    uint64_t offset = 0;      // absolute offset in the original logical file
    uint32_t size = 0;
    MoovSampleKind kind = MoovSampleKind::Avc;
    bool keyframe = false;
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
// model. payloadOff is the logical mdat payload offset; only video samples are
// materialized by the current recovery path (audio/GPMF remain validation
// evidence, not output tracks).
ReconstructionOutcome analyzeMoovSampleIndex(const MoovSampleIndex& index, uint64_t payloadOff);

// ACR (Advanced Camera Recovery) camera-specific stream profiles & moovless
// multi-fragment H.264/HEVC synthesis.
enum class CameraProfile { Generic = 0, SonyXavc, CanonCrm, Insta360Insv, GoPro, Dji };

// Detect camera stream brand/profile from container/cluster metadata markers.
CameraProfile detectCameraProfile(const uint8_t* data, size_t size);

// Camera-aware cluster continuation scorer (awards profile bonuses for Sony XAVC
// RTMD/LPCM interleaves, Canon XF-AVC/CRM markers, and Insta360/HEVC boundaries).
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
