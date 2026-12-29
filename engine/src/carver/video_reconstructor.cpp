#include "carver/video_reconstructor.h"
#include <algorithm>
#include <cstring>
#include "carver/avc_utils.h"

namespace byteback {
namespace carver {

namespace {

void be32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 24) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
void be16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
void be64(std::vector<uint8_t>& v, uint64_t x) {
    be32(v, static_cast<uint32_t>(x >> 32));
    be32(v, static_cast<uint32_t>(x & 0xFFFFFFFFu));
}
void bytes(std::vector<uint8_t>& v, const char* s, size_t n) {
    v.insert(v.end(), reinterpret_cast<const uint8_t*>(s),
             reinterpret_cast<const uint8_t*>(s) + n);
}
void fourcc(std::vector<uint8_t>& v, const char type[4]) {
    bytes(v, type, 4);
}
uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

// Write a box; the size field is patched after the payload is written.
class BoxWriter {
public:
    explicit BoxWriter(std::vector<uint8_t>& out) : out_(out) {}
    size_t begin(const char type[4]) {
        const size_t at = out_.size();
        be32(out_, 0); // patched in end()
        fourcc(out_, type);
        return at;
    }
    void end(size_t at) {
        const uint32_t size = static_cast<uint32_t>(out_.size() - at);
        out_[at] = (size >> 24) & 0xFF;
        out_[at + 1] = (size >> 16) & 0xFF;
        out_[at + 2] = (size >> 8) & 0xFF;
        out_[at + 3] = size & 0xFF;
    }
private:
    std::vector<uint8_t>& out_;
};

void fullBoxHeader(std::vector<uint8_t>& v, uint8_t version, uint32_t flags) {
    v.push_back(version);
    v.push_back((flags >> 16) & 0xFF);
    v.push_back((flags >> 8) & 0xFF);
    v.push_back(flags & 0xFF);
}

void writeMvhd(std::vector<uint8_t>& v, uint32_t timescale, uint64_t duration, uint32_t nextTrackId = 2) {
    if (duration > 0xFFFFFFFFull) {
        fullBoxHeader(v, 1, 0);
        be64(v, 0); be64(v, 0); // creation/modification time (64-bit)
        be32(v, timescale);
        be64(v, duration);
    } else {
        fullBoxHeader(v, 0, 0);
        be32(v, 0); be32(v, 0); // creation/modification time
        be32(v, timescale);
        be32(v, static_cast<uint32_t>(duration));
    }
    be32(v, 0x00010000); // rate 1.0
    be16(v, 0x0100);     // volume 1.0
    be16(v, 0);
    be32(v, 0); be32(v, 0);
    static const uint32_t matrix[9] = {0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000};
    for (uint32_t m : matrix) be32(v, m);
    for (int i = 0; i < 6; ++i) be32(v, 0);
    be32(v, nextTrackId);
}

void writeTkhd(std::vector<uint8_t>& v, uint32_t trackId, uint32_t width, uint32_t height,
               uint64_t duration, bool isAudio = false) {
    if (duration > 0xFFFFFFFFull) {
        fullBoxHeader(v, 1, 0x000003); // enabled + in movie, version 1 (64-bit)
        be64(v, 0); be64(v, 0);
        be32(v, trackId);
        be32(v, 0);
        be64(v, duration);
    } else {
        fullBoxHeader(v, 0, 0x000003); // enabled + in movie
        be32(v, 0); be32(v, 0);
        be32(v, trackId);
        be32(v, 0);
        be32(v, static_cast<uint32_t>(duration));
    }
    be32(v, 0); be32(v, 0);
    be16(v, 0); be16(v, 0);
    be16(v, isAudio ? 0x0100 : 0); // audio volume 1.0, video 0
    be16(v, 0);
    static const uint32_t matrix[9] = {0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000};
    for (uint32_t m : matrix) be32(v, m);
    be32(v, width << 16);
    be32(v, height << 16);
}

void writeMdhd(std::vector<uint8_t>& v, uint32_t timescale, uint64_t duration) {
    if (duration > 0xFFFFFFFFull) {
        fullBoxHeader(v, 1, 0);
        be64(v, 0); be64(v, 0);
        be32(v, timescale);
        be64(v, duration);
    } else {
        fullBoxHeader(v, 0, 0);
        be32(v, 0); be32(v, 0);
        be32(v, timescale);
        be32(v, static_cast<uint32_t>(duration));
    }
    be16(v, 0x55C4); // und language
    be16(v, 0);
}

void writeHdlr(std::vector<uint8_t>& v, const char type[4], const char* name) {
    fullBoxHeader(v, 0, 0);
    be32(v, 0);
    fourcc(v, type);
    be32(v, 0); be32(v, 0); be32(v, 0);
    bytes(v, name, std::strlen(name) + 1);
}

// avcC decoder configuration record from length-prefixed SPS/PPS NALs.
bool buildAvcC(const std::vector<uint8_t>& spsPps, std::vector<uint8_t>& out) {
    std::vector<std::vector<uint8_t>> sps, pps;
    size_t off = 0;
    while (off + 5 <= spsPps.size()) {
        const uint32_t len = rdBe32(spsPps.data() + off);
        if (len == 0 || len > spsPps.size() - off - 4) return false;
        const uint8_t hdr = spsPps[off + 4];
        const uint8_t type = hdr & 0x1F;
        std::vector<uint8_t> nal(spsPps.begin() + off + 4, spsPps.begin() + off + 4 + len);
        if (type == 7) sps.push_back(std::move(nal));
        else if (type == 8) pps.push_back(std::move(nal));
        off += 4 + len;
    }
    if (sps.empty() || pps.empty() || sps[0].size() < 4) return false;
    out.push_back(1);          // configurationVersion
    out.push_back(sps[0][1]);  // AVCProfileIndication
    out.push_back(sps[0][2]);  // profile_compatibility
    out.push_back(sps[0][3]);  // AVCLevelIndication
    out.push_back(0xFC | 3);   // lengthSizeMinusOne = 3 (4-byte lengths)
    out.push_back(0xE0 | static_cast<uint8_t>(sps.size()));
    for (const auto& s : sps) {
        be16(out, static_cast<uint16_t>(s.size()));
        out.insert(out.end(), s.begin(), s.end());
    }
    out.push_back(static_cast<uint8_t>(pps.size()));
    for (const auto& p : pps) {
        be16(out, static_cast<uint16_t>(p.size()));
        out.insert(out.end(), p.begin(), p.end());
    }
    return true;
}

// hvcC decoder configuration record (ISO/IEC 14496-15 §8.3.3.1.2) from
// length-prefixed VPS/SPS/PPS NALs. Extracts real chromaFormat (4:2:0/4:2:2/4:4:4),
// bitDepthLumaMinus8 / bitDepthChromaMinus8 (8/10/12-bit HDR), and profile/tier/level
// from SPS RBSP via parseHevcSpsInfo.
bool buildHvcC(const std::vector<uint8_t>& paramNals, std::vector<uint8_t>& out) {
    out.clear();
    std::vector<std::vector<uint8_t>> vps, sps, pps;
    size_t off = 0;
    while (off + 6 <= paramNals.size()) {
        const uint32_t len = rdBe32(paramNals.data() + off);
        if (len == 0 || len > paramNals.size() - off - 4) return false;
        std::vector<uint8_t> nal(paramNals.begin() + off + 4, paramNals.begin() + off + 4 + len);
        const uint8_t type = (nal[0] >> 1) & 0x3F;
        if (type == 32) vps.push_back(std::move(nal));
        else if (type == 33) sps.push_back(std::move(nal));
        else if (type == 34) pps.push_back(std::move(nal));
        off += 4 + len;
    }
    if (vps.empty() || sps.empty() || pps.empty()) return false;
    std::vector<uint8_t> rbsp;
    if (sps[0].size() < 15 || !hevc::stripEmulationPrevention(sps[0].data() + 2, sps[0].size() - 2, rbsp))
        return false;
    if (rbsp.size() < 13) return false;

    HevcSpsInfo info;
    const bool parsedSps = parseHevcSpsInfo(sps[0].data(), sps[0].size(), info);

    out.push_back(1);            // configurationVersion
    if (parsedSps) {
        const uint8_t ptlByte = static_cast<uint8_t>(
            ((info.generalProfileSpace & 0x03u) << 6) |
            (info.generalTierFlag ? 0x20u : 0x00u) |
            (info.generalProfileIdc & 0x1Fu));
        out.push_back(ptlByte);
        out.insert(out.end(), info.generalProfileCompatibilityFlags,
                   info.generalProfileCompatibilityFlags + 4);
        out.insert(out.end(), info.generalConstraintIndicatorFlags,
                   info.generalConstraintIndicatorFlags + 6);
        out.push_back(info.generalLevelIdc);
    } else {
        out.push_back(rbsp[1]);      // profile_space/tier/profile_idc
        out.insert(out.end(), rbsp.begin() + 2, rbsp.begin() + 6);   // compatibility flags
        out.insert(out.end(), rbsp.begin() + 6, rbsp.begin() + 12);  // constraint flags
        out.push_back(rbsp[12]);     // level_idc
    }
    be16(out, 0xF000);           // reserved + min_spatial_segmentation_idc 0
    out.push_back(0xFC);         // reserved + parallelismType 0
    const uint8_t chromaFmt = parsedSps ? static_cast<uint8_t>(info.chromaFormatIdc & 0x03u) : 1u;
    const uint8_t bdLuma = parsedSps ? static_cast<uint8_t>(info.bitDepthLumaMinus8 & 0x07u) : 0u;
    const uint8_t bdChroma = parsedSps ? static_cast<uint8_t>(info.bitDepthChromaMinus8 & 0x07u) : 0u;
    out.push_back(static_cast<uint8_t>(0xFCu | chromaFmt));
    out.push_back(static_cast<uint8_t>(0xF8u | bdLuma));
    out.push_back(static_cast<uint8_t>(0xF8u | bdChroma));
    be16(out, 0);                // avgFrameRate unspecified
    const uint8_t temporalLayers = parsedSps
        ? static_cast<uint8_t>(info.maxSubLayersMinus1 & 0x07u)
        : static_cast<uint8_t>((rbsp[0] >> 1) & 0x07u);
    const uint8_t temporalNested = parsedSps
        ? (info.temporalIdNestingFlag ? 1u : 0u)
        : static_cast<uint8_t>(rbsp[0] & 0x01u);
    out.push_back(static_cast<uint8_t>(
        (0u << 6) | (((temporalLayers + 1u) & 0x07u) << 3) | (temporalNested << 2) | 3u));
    auto writeArray = [&](uint8_t type, const std::vector<std::vector<uint8_t>>& nals) {
        out.push_back(static_cast<uint8_t>(0x80 | type)); // completeness 1
        be16(out, static_cast<uint16_t>(nals.size()));
        for (const auto& n : nals) {
            be16(out, static_cast<uint16_t>(n.size()));
            out.insert(out.end(), n.begin(), n.end());
        }
    };
    out.push_back(3); // numOfArrays
    writeArray(32, vps);
    writeArray(33, sps);
    writeArray(34, pps);
    return true;
}

uint8_t aacSampleRateIndex(uint32_t sampleRate) {
    static const uint32_t kRates[13] = {
        96000, 88200, 64000, 48000, 44100, 32000, 24000,
        22050, 16000, 12000, 11025, 8000, 7350
    };
    for (uint8_t i = 0; i < 13; ++i) {
        if (kRates[i] == sampleRate) return i;
    }
    return 3; // 48000 Hz default
}

} // namespace

bool buildHevcDecoderConfigRecord(const std::vector<uint8_t>& paramNals,
                                  std::vector<uint8_t>& out) {
    return buildHvcC(paramNals, out);
}

std::vector<VideoFrame> VideoReconstructor::classifyAvc
(const uint8_t* data, size_t size) const {
    std::vector<VideoFrame> frames;
    if (!data || size < 5) return frames;
    size_t off = 0;
    // Skip leading SPS/PPS/AUD parameter NALs.
    while (off + 5 <= size) {
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > size - off - 4) break;
        const uint8_t type = data[off + 4] & 0x1F;
        if (type == 7 || type == 8 || type == 9) { off += 4 + len; continue; }
        break;
    }
    VideoFrame cur;
    bool curOpen = false;
    bool curStartedAtZero = false;
    uint8_t curNalType = 0;
    uint8_t curNalRefIdc = 0;
    uint32_t curPpsId = 0;
    uint32_t curLastFirstMb = 0;
    bool sawAuBoundary = false;

    while (off + 5 <= size) {
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > size - off - 4 || len > (64u << 20)) break;
        const uint8_t hdr = data[off + 4];
        if (hdr & 0x80) break; // forbidden_zero_bit set
        const uint8_t type = hdr & 0x1F;
        if (type == 0 || type > 12) break; // not a slice/sei/parameter NAL
        if (type == 5 || type == 1) {
            const uint8_t nalRefIdc = static_cast<uint8_t>((hdr >> 5) & 0x03u);
            uint32_t firstMb = 0, sliceType = 0, ppsId = 0;
            const bool hdrOk = parseAvcSliceHeaderBasic(data + off + 4, len, firstMb, sliceType, ppsId);
            const bool startsNewPic = hdrOk ? (firstMb == 0) : avcSliceStartsNewPicture(data + off + 4, len);
            const bool samePicture = curOpen && curStartedAtZero && !startsNewPic && !sawAuBoundary &&
                hdrOk && sliceType <= 9 && type == curNalType && nalRefIdc == curNalRefIdc &&
                ppsId == curPpsId && firstMb > curLastFirstMb;
            if (!samePicture) {
                if (curOpen) frames.push_back(cur);
                cur = VideoFrame{};
                cur.offset = off;
                cur.keyframe = (type == 5);
                cur.track = 0;
                curOpen = true;
                curStartedAtZero = startsNewPic && hdrOk && sliceType <= 9;
                curNalType = type;
                curNalRefIdc = nalRefIdc;
                curPpsId = ppsId;
                curLastFirstMb = firstMb;
                sawAuBoundary = false;
            } else {
                curLastFirstMb = firstMb;
            }
        } else if (!curOpen) {
            if (type == 9 || type == 7 || type == 8) {
                off += 4 + len;
                continue;
            }
            break; // stray SEI/parameter data before any slice
        } else if (type == 9 || type == 7 || type == 8) {
            // Access Unit Delimiter or inline parameter set starts the next AU.
            frames.push_back(cur);
            curOpen = false;
            curStartedAtZero = false;
            sawAuBoundary = true;
            off += 4 + len;
            continue;
        }
        off += 4 + len;
        if (curOpen) cur.length = static_cast<uint32_t>(off - cur.offset);
    }
    if (curOpen && cur.length > 0) frames.push_back(cur);
    return frames;
}

std::vector<uint8_t> VideoReconstructor::assembleMovie(const CodecProfile& profile,
                                                       const std::vector<VideoFrame>& frames,
                                                       const std::vector<uint8_t>& mdatPayload) const {
    for (const auto& f : frames) {
        if (f.offset + f.length > mdatPayload.size() || f.length == 0) return {};
    }
    std::vector<uint8_t> out;
    out.reserve(mdatPayload.size() + 4096);
    const bool ok = assembleMovieStreaming(
        profile, frames,
        [&](const VideoFrame& f, std::vector<uint8_t>& buf) -> bool {
            if (f.offset + f.length > mdatPayload.size()) return false;
            buf.assign(mdatPayload.begin() + static_cast<ptrdiff_t>(f.offset),
                       mdatPayload.begin() + static_cast<ptrdiff_t>(f.offset + f.length));
            return true;
        },
        [&](const uint8_t* data, size_t len) -> bool {
            out.insert(out.end(), data, data + len);
            return true;
        });
    if (!ok) return {};
    if (!profile.insta360Trailer.empty()) {
        preserveInsta360Trailer(profile.insta360Trailer.data(), profile.insta360Trailer.size(), out);
    } else if (detectCameraProfile(mdatPayload.data(), mdatPayload.size()) == CameraProfile::Insta360Insv) {
        preserveInsta360Trailer(mdatPayload.data(), mdatPayload.size(), out);
    }
    return out;
}

bool VideoReconstructor::assembleMovieStreaming(
    const CodecProfile& profile,
    const std::vector<VideoFrame>& frames,
    const std::function<bool(const VideoFrame&, std::vector<uint8_t>&)>& readFrame,
    const std::function<bool(const uint8_t*, size_t)>& writeChunk,
    uint64_t* totalBytesOut) const {
    if (totalBytesOut) *totalBytesOut = 0;
    size_t keyCount = 0;
    for (const auto& f : frames) {
        if (f.track == 0 && f.keyframe) ++keyCount;
    }
    if (keyCount == 0 || frames.empty()) return false;

    std::vector<uint8_t> avcC;
    if (profile.codec == CodecProfile::Avc) {
        if (!buildAvcC(profile.spsPps, avcC)) return false;
    } else if (profile.codec == CodecProfile::Hevc) {
        if (!buildHvcC(profile.spsPps, avcC)) return false;
    } else if (profile.codec == CodecProfile::Av1) {
        avcC = profile.spsPps;
    } else if (profile.codec != CodecProfile::ProRes && profile.codec != CodecProfile::Mjpeg) {
        return false;
    }

    std::vector<size_t> videoIdx, audioIdx, lpcmIdx;
    for (size_t i = 0; i < frames.size(); ++i) {
        if (frames[i].length == 0) return false;
        if (frames[i].track == 1) audioIdx.push_back(i);
        else if (frames[i].track == 2) lpcmIdx.push_back(i);
        else videoIdx.push_back(i);
    }
    if (videoIdx.empty()) return false;

    uint8_t aacObjectType = profile.aacObjectType ? profile.aacObjectType : 2u;
    uint8_t aacSrIdx = aacSampleRateIndex(profile.aacSampleRate ? profile.aacSampleRate : 48000u);
    uint8_t aacChan = profile.aacChannels ? profile.aacChannels : 2u;
    std::vector<uint32_t> audioHdrLens(frames.size(), 0);
    uint64_t totalMdatPayload = 0;
    std::vector<uint8_t> frameBuf;
    bool gotAacCfg = false;
    for (size_t i = 0; i < frames.size(); ++i) {
        if (frames[i].track == 1) {
            if (frames[i].rawAac) {
                audioHdrLens[i] = 0;
                totalMdatPayload += frames[i].length;
            } else {
                if (!readFrame(frames[i], frameBuf) || frameBuf.size() < 7) return false;
                const uint32_t hdrLen = (frameBuf[1] & 1u) == 0 ? 9u : 7u;
                if (frameBuf.size() <= hdrLen) return false;
                audioHdrLens[i] = hdrLen;
                if (!gotAacCfg && frameBuf[0] == 0xFF) {
                    aacObjectType = static_cast<uint8_t>(((frameBuf[2] >> 6) & 0x3) + 1);
                    aacSrIdx = static_cast<uint8_t>((frameBuf[2] >> 2) & 0xF);
                    aacChan = static_cast<uint8_t>(((frameBuf[2] & 1) << 2) | ((frameBuf[3] >> 6) & 3));
                    gotAacCfg = true;
                }
                totalMdatPayload += frameBuf.size() - hdrLen;
            }
        } else {
            totalMdatPayload += frames[i].length;
        }
    }
    static const uint32_t kAacRates[13] = {96000, 88200, 64000, 48000, 44100, 32000, 24000,
                                           22050, 16000, 12000, 11025, 8000, 7350};
    const uint32_t audioRate = gotAacCfg
        ? (aacSrIdx < 13 ? kAacRates[aacSrIdx] : 48000u)
        : (profile.aacSampleRate ? profile.aacSampleRate : (aacSrIdx < 13 ? kAacRates[aacSrIdx] : 48000u));

    uint64_t written = 0;
    auto emitBytes = [&](const uint8_t* p, size_t n) -> bool {
        if (n == 0) return true;
        if (!writeChunk(p, n)) return false;
        written += n;
        return true;
    };

    std::vector<uint8_t> head;
    {
        BoxWriter w(head);
        const size_t ftyp = w.begin("ftyp");
        if (profile.codec == CodecProfile::ProRes) {
            fourcc(head, "qt  ");
            be32(head, 0x20050300);
            fourcc(head, "qt  ");
        } else {
            fourcc(head, "isom");
            be32(head, 0x200);
            fourcc(head, "isom");
            fourcc(head, "iso2");
            if (profile.codec == CodecProfile::Hevc) fourcc(head, "hvc1");
            else if (profile.codec == CodecProfile::Av1) fourcc(head, "av01");
            else fourcc(head, "avc1");
            fourcc(head, "mp41");
        }
        w.end(ftyp);

        if (totalMdatPayload + 8ull <= 0xFFFFFFFFull) {
            be32(head, static_cast<uint32_t>(totalMdatPayload + 8ull));
            fourcc(head, "mdat");
        } else {
            be32(head, 1u);
            fourcc(head, "mdat");
            be64(head, totalMdatPayload + 16ull);
        }
    }
    if (!emitBytes(head.data(), head.size())) return false;

    std::vector<uint64_t> chunkOffsets(frames.size(), 0);
    std::vector<uint32_t> storedSizes(frames.size(), 0);
    for (size_t i = 0; i < frames.size(); ++i) {
        if (!readFrame(frames[i], frameBuf) || frameBuf.size() != frames[i].length) return false;
        chunkOffsets[i] = written;
        if (frames[i].track == 1 && !frames[i].rawAac) {
            const uint32_t hdrLen = audioHdrLens[i];
            if (frameBuf.size() <= hdrLen) return false;
            const size_t rawLen = frameBuf.size() - hdrLen;
            storedSizes[i] = static_cast<uint32_t>(rawLen);
            if (!emitBytes(frameBuf.data() + hdrLen, rawLen)) return false;
        } else {
            storedSizes[i] = static_cast<uint32_t>(frameBuf.size());
            if (!emitBytes(frameBuf.data(), frameBuf.size())) return false;
        }
    }

    std::vector<uint8_t> out;
    BoxWriter w(out);
    const uint32_t videoFrames = static_cast<uint32_t>(videoIdx.size());
    const uint64_t videoDuration = static_cast<uint64_t>(videoIdx.size()) *
                                   static_cast<uint64_t>(profile.frameDuration);
    const uint64_t audioDuration = static_cast<uint64_t>(audioIdx.size()) * 1024ull;
    const uint64_t audioMovieDuration = (!audioIdx.empty() && audioRate > 0)
        ? (audioDuration * static_cast<uint64_t>(profile.timescale) / audioRate)
        : 0ull;

    const uint32_t lpcmSr = profile.lpcmSampleRate ? profile.lpcmSampleRate : 48000u;
    const uint16_t lpcmCh = profile.lpcmChannels ? profile.lpcmChannels : 2u;
    const uint16_t lpcmBps = profile.lpcmBitsPerSample ? profile.lpcmBitsPerSample : 16u;
    const uint32_t bytesPerSampleFrame = static_cast<uint32_t>(lpcmCh) * (lpcmBps / 8u);
    uint64_t totalPcmBytes = 0;
    for (size_t li : lpcmIdx) totalPcmBytes += storedSizes[li];
    const uint64_t totalPcmSamples = (bytesPerSampleFrame > 0)
        ? (totalPcmBytes / bytesPerSampleFrame) : 0ull;
    const uint64_t pcmMovieDur = (!lpcmIdx.empty() && lpcmSr > 0)
        ? (totalPcmSamples * static_cast<uint64_t>(profile.timescale) / lpcmSr)
        : 0ull;

    const uint64_t movieDuration = std::max<uint64_t>(
        videoDuration, std::max<uint64_t>(audioMovieDuration, pcmMovieDur));
    const uint32_t nextTrackId = 2u + (audioIdx.empty() ? 0u : 1u) + (lpcmIdx.empty() ? 0u : 1u);

    const size_t moov = w.begin("moov");
    {
        const size_t mvhd = w.begin("mvhd");
        writeMvhd(out, profile.timescale, movieDuration, nextTrackId);
        w.end(mvhd);

        const size_t trak = w.begin("trak");
        {
            const size_t tkhd = w.begin("tkhd");
            writeTkhd(out, 1, profile.width, profile.height, videoDuration, false);
            w.end(tkhd);

            const size_t mdia = w.begin("mdia");
            {
                const size_t mdhd = w.begin("mdhd");
                writeMdhd(out, profile.timescale, videoDuration);
                w.end(mdhd);
                const size_t hdlr = w.begin("hdlr");
                writeHdlr(out, "vide", "VideoHandler");
                w.end(hdlr);

                const size_t minf = w.begin("minf");
                {
                    const size_t vmhd = w.begin("vmhd");
                    fullBoxHeader(out, 0, 1);
                    be16(out, 0); be16(out, 0); be16(out, 0); be16(out, 0);
                    w.end(vmhd);

                    const size_t dinf = w.begin("dinf");
                    {
                        const size_t dref = w.begin("dref");
                        fullBoxHeader(out, 0, 0);
                        be32(out, 1);
                        const size_t url = w.begin("url ");
                        fullBoxHeader(out, 0, 1);
                        w.end(url);
                        w.end(dref);
                    }
                    w.end(dinf);

                    const size_t stbl = w.begin("stbl");
                    {
                        const size_t stsd = w.begin("stsd");
                        fullBoxHeader(out, 0, 0);
                        be32(out, 1);
                        {
                            char sampleFourcc[4] = {'a', 'v', 'c', '1'};
                            if (profile.codec == CodecProfile::Hevc) {
                                std::memcpy(sampleFourcc, "hvc1", 4);
                            } else if (profile.codec == CodecProfile::Av1) {
                                std::memcpy(sampleFourcc, "av01", 4);
                            } else if (profile.codec == CodecProfile::ProRes) {
                                const std::string& pf = profile.proresFourcc.size() == 4 ? profile.proresFourcc : std::string("apcn");
                                std::memcpy(sampleFourcc, pf.data(), 4);
                            } else if (profile.codec == CodecProfile::Mjpeg) {
                                std::memcpy(sampleFourcc, "jpeg", 4);
                            }
                            const size_t entryBox = w.begin(sampleFourcc);
                            for (int i = 0; i < 6; ++i) out.push_back(0);
                            be16(out, 1);
                            be16(out, 0); be16(out, 0);
                            be32(out, 0); be32(out, 0); be32(out, 0);
                            be16(out, static_cast<uint16_t>(profile.width));
                            be16(out, static_cast<uint16_t>(profile.height));
                            be32(out, 0x00480000);
                            be32(out, 0x00480000);
                            be32(out, 0);
                            be16(out, 1);
                            out.insert(out.end(), 32, 0);
                            be16(out, 0x0018);
                            be16(out, 0xFFFF);
                            if (profile.codec == CodecProfile::Avc || profile.codec == CodecProfile::Hevc) {
                                const size_t avcc = w.begin(profile.codec == CodecProfile::Hevc ? "hvcC" : "avcC");
                                out.insert(out.end(), avcC.begin(), avcC.end());
                                w.end(avcc);
                            } else if (profile.codec == CodecProfile::Av1 && !avcC.empty()) {
                                const size_t av1c = w.begin("av1C");
                                out.insert(out.end(), avcC.begin(), avcC.end());
                                w.end(av1c);
                            }
                            w.end(entryBox);
                        }
                        w.end(stsd);

                        const size_t stts = w.begin("stts");
                        fullBoxHeader(out, 0, 0);
                        be32(out, 1);
                        be32(out, videoFrames);
                        be32(out, profile.frameDuration);
                        w.end(stts);

                        // ISO/IEC 14496-12 §8.6.1.3 CompositionOffsetBox (ctts version 1,
                        // signed int32_t sample_offset) whenever B-frame reordering is present.
                        bool hasCtts = false;
                        for (size_t vi : videoIdx) {
                            if (frames[vi].ctsOffset != 0) { hasCtts = true; break; }
                        }
                        if (hasCtts) {
                            std::vector<std::pair<uint32_t, int32_t>> cttsRuns;
                            for (size_t vi : videoIdx) {
                                const int32_t co = frames[vi].ctsOffset;
                                if (!cttsRuns.empty() && cttsRuns.back().second == co) {
                                    ++cttsRuns.back().first;
                                } else {
                                    cttsRuns.emplace_back(1u, co);
                                }
                            }
                            const size_t ctts = w.begin("ctts");
                            fullBoxHeader(out, 1, 0); // version = 1 (signed int32_t offsets)
                            be32(out, static_cast<uint32_t>(cttsRuns.size()));
                            for (const auto& run : cttsRuns) {
                                be32(out, run.first);
                                be32(out, static_cast<uint32_t>(run.second));
                            }
                            w.end(ctts);
                        }

                        const size_t stsc = w.begin("stsc");
                        fullBoxHeader(out, 0, 0);
                        be32(out, 1);
                        be32(out, 1);
                        be32(out, 1);
                        be32(out, 1);
                        w.end(stsc);

                        const size_t stsz = w.begin("stsz");
                        fullBoxHeader(out, 0, 0);
                        be32(out, 0);
                        be32(out, videoFrames);
                        for (size_t vi : videoIdx) be32(out, storedSizes[vi]);
                        w.end(stsz);

                        const size_t co64 = w.begin("co64");
                        fullBoxHeader(out, 0, 0);
                        be32(out, videoFrames);
                        for (size_t vi : videoIdx) be64(out, chunkOffsets[vi]);
                        w.end(co64);

                        const size_t stss = w.begin("stss");
                        fullBoxHeader(out, 0, 0);
                        uint32_t keyEntries = 0;
                        for (size_t vi : videoIdx) {
                            if (frames[vi].keyframe) ++keyEntries;
                        }
                        be32(out, keyEntries);
                        for (size_t k = 0; k < videoIdx.size(); ++k) {
                            if (frames[videoIdx[k]].keyframe) be32(out, static_cast<uint32_t>(k + 1));
                        }
                        w.end(stss);
                    }
                    w.end(stbl);
                }
                w.end(minf);
            }
            w.end(mdia);
        }
        w.end(trak);

        if (!audioIdx.empty()) {
            const uint32_t audioFrames = static_cast<uint32_t>(audioIdx.size());
            const size_t atrak = w.begin("trak");
            {
                const size_t tkhd = w.begin("tkhd");
                writeTkhd(out, 2, 0, 0, audioMovieDuration, true);
                w.end(tkhd);

                const size_t mdia = w.begin("mdia");
                {
                    const size_t mdhd = w.begin("mdhd");
                    writeMdhd(out, audioRate, audioDuration);
                    w.end(mdhd);
                    const size_t hdlr = w.begin("hdlr");
                    writeHdlr(out, "soun", "SoundHandler");
                    w.end(hdlr);

                    const size_t minf = w.begin("minf");
                    {
                        const size_t smhd = w.begin("smhd");
                        fullBoxHeader(out, 0, 0);
                        be16(out, 0); be16(out, 0);
                        w.end(smhd);

                        const size_t dinf = w.begin("dinf");
                        {
                            const size_t dref = w.begin("dref");
                            fullBoxHeader(out, 0, 0);
                            be32(out, 1);
                            const size_t url = w.begin("url ");
                            fullBoxHeader(out, 0, 1);
                            w.end(url);
                            w.end(dref);
                        }
                        w.end(dinf);

                        const size_t stbl = w.begin("stbl");
                        {
                            const size_t stsd = w.begin("stsd");
                            fullBoxHeader(out, 0, 0);
                            be32(out, 1);
                            {
                                const size_t mp4a = w.begin("mp4a");
                                for (int i = 0; i < 6; ++i) out.push_back(0);
                                be16(out, 1);
                                be32(out, 0); be32(out, 0);
                                be16(out, static_cast<uint16_t>(aacChan));
                                be16(out, 16);
                                be16(out, 0); be16(out, 0);
                                // ISO/IEC 14496-12 §12.2.3: 16.16 fixed-point samplerate overflows above 65535 Hz.
                                be32(out, (audioRate <= 65535u) ? (audioRate << 16) : 0u);
                                {
                                    const size_t esds = w.begin("esds");
                                    fullBoxHeader(out, 0, 0);
                                    const uint16_t asc = static_cast<uint16_t>(
                                        ((aacObjectType & 0x1F) << 11) |
                                        ((aacSrIdx & 0xF) << 7) |
                                        ((aacChan & 0xF) << 3));
                                    out.push_back(0x03); out.push_back(23);
                                    be16(out, 2);
                                    out.push_back(0);
                                    out.push_back(0x04); out.push_back(15);
                                    out.push_back(0x40);
                                    out.push_back(0x15);
                                    out.push_back(0); out.push_back(0); out.push_back(0);
                                    be32(out, 0); be32(out, 0);
                                    out.push_back(0x05); out.push_back(2);
                                    be16(out, asc);
                                    out.push_back(0x06); out.push_back(1); out.push_back(2);
                                    w.end(esds);
                                }
                                if (audioRate > 65535u) {
                                    const size_t srat = w.begin("srat");
                                    fullBoxHeader(out, 0, 0);
                                    be32(out, audioRate);
                                    w.end(srat);
                                }
                                w.end(mp4a);
                            }
                            w.end(stsd);

                            const size_t stts = w.begin("stts");
                            fullBoxHeader(out, 0, 0);
                            be32(out, 1);
                            be32(out, audioFrames);
                            be32(out, 1024);
                            w.end(stts);

                            const size_t stsc = w.begin("stsc");
                            fullBoxHeader(out, 0, 0);
                            be32(out, 1);
                            be32(out, 1);
                            be32(out, 1);
                            be32(out, 1);
                            w.end(stsc);

                            const size_t stsz = w.begin("stsz");
                            fullBoxHeader(out, 0, 0);
                            be32(out, 0);
                            be32(out, audioFrames);
                            for (size_t ai : audioIdx) be32(out, storedSizes[ai]);
                            w.end(stsz);

                            const size_t co64 = w.begin("co64");
                            fullBoxHeader(out, 0, 0);
                            be32(out, audioFrames);
                            for (size_t ai : audioIdx) be64(out, chunkOffsets[ai]);
                            w.end(co64);
                        }
                        w.end(stbl);
                    }
                    w.end(minf);
                }
                w.end(mdia);
            }
            w.end(atrak);
        }

        if (!lpcmIdx.empty()) {
            const uint32_t sr = lpcmSr;
            const uint16_t ch = lpcmCh;
            const uint16_t bps = lpcmBps;
            const size_t ltrak = w.begin("trak");
            {
                const size_t tkhd = w.begin("tkhd");
                writeTkhd(out, audioIdx.empty() ? 2u : 3u, 0, 0, pcmMovieDur, true);
                w.end(tkhd);
                const size_t mdia = w.begin("mdia");
                {
                    const size_t mdhd = w.begin("mdhd");
                    writeMdhd(out, sr, totalPcmSamples);
                    w.end(mdhd);
                    const size_t hdlr = w.begin("hdlr");
                    writeHdlr(out, "soun", "SoundHandler");
                    w.end(hdlr);
                    const size_t minf = w.begin("minf");
                    {
                        const size_t smhd = w.begin("smhd");
                        fullBoxHeader(out, 0, 0);
                        be16(out, 0); be16(out, 0);
                        w.end(smhd);
                        const size_t dinf = w.begin("dinf");
                        {
                            const size_t dref = w.begin("dref");
                            fullBoxHeader(out, 0, 0);
                            be32(out, 1);
                            const size_t url = w.begin("url ");
                            fullBoxHeader(out, 0, 1);
                            w.end(url);
                            w.end(dref);
                        }
                        w.end(dinf);
                        const size_t stbl = w.begin("stbl");
                        {
                            const size_t stsd = w.begin("stsd");
                            fullBoxHeader(out, 0, 0);
                            be32(out, 1);
                            {
                                char pcmFourcc[4] = {'s', 'o', 'w', 't'};
                                if (profile.lpcmFourcc.size() == 4) {
                                    std::memcpy(pcmFourcc, profile.lpcmFourcc.data(), 4);
                                }
                                const size_t pcmEntry = w.begin(pcmFourcc);
                                for (int i = 0; i < 6; ++i) out.push_back(0);
                                be16(out, 1);
                                be32(out, 0); be32(out, 0);
                                be16(out, ch);
                                be16(out, bps);
                                be16(out, 0); be16(out, 0);
                                // ISO/IEC 14496-12 §12.2.3: write 0 when sr > 65535 (96/192 kHz)
                                // and carry exact sample rate in the SamplingRateBox ('srat').
                                be32(out, (sr <= 65535u) ? (sr << 16) : 0u);
                                if (sr > 65535u) {
                                    const size_t srat = w.begin("srat");
                                    fullBoxHeader(out, 0, 0);
                                    be32(out, sr);
                                    w.end(srat);
                                }
                                w.end(pcmEntry);
                            }
                            w.end(stsd);
                            const size_t stts = w.begin("stts");
                            fullBoxHeader(out, 0, 0);
                            std::vector<uint32_t> sttsCounts;
                            uint64_t remSamples = totalPcmSamples;
                            if (remSamples == 0) {
                                sttsCounts.push_back(0u);
                            } else {
                                while (remSamples > 0) {
                                    const uint32_t chunkCnt = static_cast<uint32_t>(
                                        std::min<uint64_t>(remSamples, 0xFFFFFFFFull));
                                    sttsCounts.push_back(chunkCnt);
                                    remSamples -= chunkCnt;
                                }
                            }
                            be32(out, static_cast<uint32_t>(sttsCounts.size()));
                            for (uint32_t cnt : sttsCounts) {
                                be32(out, cnt);
                                be32(out, 1);
                            }
                            w.end(stts);
                            const size_t stsc = w.begin("stsc");
                            fullBoxHeader(out, 0, 0);
                            be32(out, static_cast<uint32_t>(lpcmIdx.size()));
                            for (size_t k = 0; k < lpcmIdx.size(); ++k) {
                                be32(out, static_cast<uint32_t>(k + 1));
                                be32(out, bytesPerSampleFrame > 0 ? storedSizes[lpcmIdx[k]] / bytesPerSampleFrame : 1u);
                                be32(out, 1);
                            }
                            w.end(stsc);
                            const size_t stsz = w.begin("stsz");
                            fullBoxHeader(out, 0, 0);
                            be32(out, bytesPerSampleFrame);
                            be32(out, static_cast<uint32_t>(
                                std::min<uint64_t>(totalPcmSamples, 0xFFFFFFFFull)));
                            w.end(stsz);
                            const size_t co64 = w.begin("co64");
                            fullBoxHeader(out, 0, 0);
                            be32(out, static_cast<uint32_t>(lpcmIdx.size()));
                            for (size_t li : lpcmIdx) be64(out, chunkOffsets[li]);
                            w.end(co64);
                        }
                        w.end(stbl);
                    }
                    w.end(minf);
                }
                w.end(mdia);
            }
            w.end(ltrak);
        }
    }
    w.end(moov);
    if (!emitBytes(out.data(), out.size())) return false;
    if (totalBytesOut) *totalBytesOut = written;
    return true;
}

std::vector<uint8_t> VideoReconstructor::extractFrameBytes(const std::vector<uint8_t>& movie, size_t index) const {
    // Minimal stsz/co64 walker, sufficient for verification of our own output.
    auto findBox = [&](const char type[4], size_t& payloadAt, uint32_t& payloadLen) -> bool {
        for (size_t i = 0; i + 8 <= movie.size(); ++i) {
            if (std::memcmp(movie.data() + i + 4, type, 4) == 0) {
                const uint32_t sz = rdBe32(movie.data() + i);
                if (sz >= 8 && i + sz <= movie.size()) {
                    payloadAt = i + 8;
                    payloadLen = sz - 8;
                    return true;
                }
            }
        }
        return false;
    };
    size_t stszAt = 0, co64At = 0;
    uint32_t stszLen = 0, co64Len = 0;
    if (!findBox("stsz", stszAt, stszLen) || !findBox("co64", co64At, co64Len)) return {};
    if (stszLen < 12 || co64Len < 8) return {};
    const uint8_t* stsz = movie.data() + stszAt + 4;
    const uint32_t count = rdBe32(stsz + 4);
    const uint32_t maxStszEntries = (stszLen - 12u) / 4u;
    if (index >= count || index >= maxStszEntries) return {};
    const uint32_t frameLen = rdBe32(stsz + 8 + 4 * index);
    const uint8_t* co64 = movie.data() + co64At + 4;
    const uint32_t chunks = rdBe32(co64);
    const uint32_t maxCo64Entries = (co64Len - 8u) / 8u;
    if (index >= chunks || index >= maxCo64Entries) return {};
    const uint8_t* p = co64 + 4 + 8 * index;
    const uint64_t off = (static_cast<uint64_t>(rdBe32(p)) << 32) | rdBe32(p + 4);
    if (off > movie.size() || frameLen > movie.size() - off) return {};
    return std::vector<uint8_t>(movie.begin() + static_cast<size_t>(off),
                                movie.begin() + static_cast<size_t>(off + frameLen));
}

std::vector<uint8_t> VideoReconstructor::extractAudioBytes(const std::vector<uint8_t>& movie, size_t index) const {
    // Same stsz/co64 walk as extractFrameBytes, but on the SECOND occurrence
    // of each table: the video trak is written first, the audio trak second.
    // Supports both variable-size (AAC) and constant-size chunked (LPCM) tracks.
    auto findBoxNth = [&](const char type[4], int nth, size_t& payloadAt, uint32_t& payloadLen) -> bool {
        int seen = 0;
        for (size_t i = 0; i + 8 <= movie.size(); ++i) {
            if (std::memcmp(movie.data() + i + 4, type, 4) == 0) {
                const uint32_t sz = rdBe32(movie.data() + i);
                if (sz >= 8 && i + sz <= movie.size()) {
                    if (++seen == nth) {
                        payloadAt = i + 8;
                        payloadLen = sz - 8;
                        return true;
                    }
                    i += sz - 1; // skip past this box (loop ++i finishes the step)
                }
            }
        }
        return false;
    };
    size_t stszAt = 0, co64At = 0;
    uint32_t stszLen = 0, co64Len = 0;
    if (!findBoxNth("stsz", 2, stszAt, stszLen) || !findBoxNth("co64", 2, co64At, co64Len)) return {};
    if (stszLen < 12 || co64Len < 8) return {};
    const uint8_t* stsz = movie.data() + stszAt + 4;
    const uint32_t constantSize = rdBe32(stsz);
    const uint32_t count = rdBe32(stsz + 4);
    const uint8_t* co64 = movie.data() + co64At + 4;
    const uint32_t chunks = rdBe32(co64);
    const uint32_t maxCo64Entries = (co64Len - 8u) / 8u;
    if (index >= chunks || index >= maxCo64Entries) return {};

    uint32_t frameLen = 0;
    if (constantSize == 0) {
        const uint32_t maxStszEntries = (stszLen - 12u) / 4u;
        if (index >= count || index >= maxStszEntries) return {};
        frameLen = rdBe32(stsz + 8 + 4 * index);
    } else {
        size_t stscAt = 0;
        uint32_t stscLen = 0;
        if (!findBoxNth("stsc", 2, stscAt, stscLen) || stscLen < 8) return {};
        const uint8_t* stsc = movie.data() + stscAt + 4;
        const uint32_t stscCount = rdBe32(stsc);
        const uint32_t maxStsc = (stscLen - 8u) / 12u;
        const uint32_t chunkNo = static_cast<uint32_t>(index + 1);
        uint32_t samplesInChunk = 0;
        for (uint32_t i = 0; i < stscCount && i < maxStsc; ++i) {
            const uint32_t firstChunk = rdBe32(stsc + 4 + 12 * i);
            const uint32_t spc = rdBe32(stsc + 8 + 12 * i);
            if (firstChunk <= chunkNo) samplesInChunk = spc;
            else break;
        }
        if (samplesInChunk == 0) return {};
        const uint64_t bytes64 = static_cast<uint64_t>(constantSize) * samplesInChunk;
        if (bytes64 > UINT32_MAX) return {};
        frameLen = static_cast<uint32_t>(bytes64);
    }

    const uint8_t* p = co64 + 4 + 8 * index;
    const uint64_t off = (static_cast<uint64_t>(rdBe32(p)) << 32) | rdBe32(p + 4);
    if (off > movie.size() || frameLen > movie.size() - off) return {};
    return std::vector<uint8_t>(movie.begin() + static_cast<size_t>(off),
                                movie.begin() + static_cast<size_t>(off + frameLen));
}


bool locateMdatPayload(const uint8_t* data, size_t size, uint64_t& payloadOff, uint64_t& payloadLen) {
    if (!data || size < 16) return false;
    size_t pos = 0;
    while (pos + 8 <= size) {
        uint64_t boxLen = (static_cast<uint32_t>(data[pos]) << 24) | (static_cast<uint32_t>(data[pos + 1]) << 16) |
                          (static_cast<uint32_t>(data[pos + 2]) << 8) | static_cast<uint32_t>(data[pos + 3]);
        uint32_t hdrLen = 8;
        if (boxLen == 1 && pos + 16 <= size) {
            boxLen = 0;
            for (int i = 0; i < 8; ++i) boxLen = (boxLen << 8) | data[pos + 8 + i];
            hdrLen = 16;
            if (boxLen == 0) {
                boxLen = size - pos; // unfinalized 64-bit mdat (size32=1, largesize=0)
            }
        } else if (boxLen == 0) {
            boxLen = size - pos; // unfinalized 32-bit mdat extends to the carve end
        }
        if (boxLen < hdrLen) return false;
        if (std::memcmp(data + pos + 4, "mdat", 4) == 0) {
            payloadOff = pos + hdrLen;
            payloadLen = boxLen - hdrLen;
            if (payloadOff + payloadLen > size) payloadLen = size - payloadOff;
            return true;
        }
        pos += static_cast<size_t>(boxLen);
    }
    return false;
}

namespace {

std::string hexEncode(const std::vector<uint8_t>& v) {
    static const char* hex = "0123456789abcdef";
    std::string s;
    s.reserve(v.size() * 2);
    for (uint8_t b : v) {
        s.push_back(hex[b >> 4]);
        s.push_back(hex[b & 0xF]);
    }
    return s;
}

ReconstructionOutcome makeReconstructionOutcome(const CodecProfile& profile,
                                                const std::vector<VideoFrame>& frames) {
    ReconstructionOutcome out;
    int keys = 0;
    uint64_t packed = 0;
    bool hasLpcm = false;
    for (const auto& f : frames) {
        if (f.track == 0 && f.keyframe) ++keys;
        if (f.track == 2) hasLpcm = true;
        packed += f.length;
    }
    if (frames.empty() || keys == 0) return out;

    std::string json = "{";
    json += "\"codec\":\"";
    switch (profile.codec) {
        case CodecProfile::Avc:    json += "avc"; break;
        case CodecProfile::Hevc:   json += "hevc"; break;
        case CodecProfile::ProRes: json += "prores"; break;
        case CodecProfile::Mjpeg:  json += "mjpeg"; break;
        case CodecProfile::Av1:    json += "av1"; break;
    }
    json += "\"";
    if (profile.codec == CodecProfile::ProRes && profile.proresFourcc.size() == 4) {
        json += ",\"proresFourcc\":\"" + profile.proresFourcc + "\"";
    }
    if (hasLpcm) {
        json += ",\"lpcmSampleRate\":" + std::to_string(profile.lpcmSampleRate);
        json += ",\"lpcmChannels\":" + std::to_string(profile.lpcmChannels);
        json += ",\"lpcmBitsPerSample\":" + std::to_string(profile.lpcmBitsPerSample);
        if (profile.lpcmFourcc.size() == 4) {
            json += ",\"lpcmFourcc\":\"" + profile.lpcmFourcc + "\"";
        }
    }
    json += ",\"width\":" + std::to_string(profile.width);
    json += ",\"height\":" + std::to_string(profile.height);
    json += ",\"timescale\":" + std::to_string(profile.timescale);
    json += ",\"frameDuration\":" + std::to_string(profile.frameDuration);
    json += ",\"spsPpsHex\":\"" + hexEncode(profile.spsPps) + "\"";
    json += ",\"frames\":[";
    for (size_t i = 0; i < frames.size(); ++i) {
        if (i) json += ",";
        json += "[" + std::to_string(frames[i].offset) + "," + std::to_string(frames[i].length) +
                (frames[i].keyframe ? ",1" : ",0") + "," + std::to_string(frames[i].track);
        if (frames[i].ctsOffset != 0) {
            json += "," + std::to_string(frames[i].ctsOffset);
        }
        json += "]";
    }
    json += "]}";

    out.ok = true;
    out.frameCount = static_cast<int>(frames.size());
    out.keyframes = keys;
    out.packedVideoBytes = packed;
    out.width = profile.width;
    out.height = profile.height;
    out.paramsJson = std::move(json);
    return out;
}

bool extractFirstAvcSpsInfo(const std::vector<uint8_t>& spsPps, AvcSpsInfo& out) {
    size_t off = 0;
    while (off + 5 <= spsPps.size()) {
        const uint32_t len = rdBe32(spsPps.data() + off);
        if (len == 0 || len > spsPps.size() - off - 4) break;
        if ((spsPps[off + 4] & 0x1F) == 7) {
            return parseAvcSpsInfo(spsPps.data() + off + 4, len, out);
        }
        off += 4 + len;
    }
    return false;
}

bool extractFirstHevcSpsInfo(const std::vector<uint8_t>& paramNals, HevcSpsInfo& out) {
    size_t off = 0;
    while (off + 6 <= paramNals.size()) {
        const uint32_t len = rdBe32(paramNals.data() + off);
        if (len == 0 || len > paramNals.size() - off - 4) break;
        if (((paramNals[off + 4] >> 1) & 0x3F) == 33) {
            return parseHevcSpsInfo(paramNals.data() + off + 4, len, out);
        }
        off += 4 + len;
    }
    return false;
}

void copyAudioDonorProfile(const CodecProfile* ref, CodecProfile& dst) {
    if (!ref) return;
    if (ref->hasLpcmAudio) {
        dst.hasLpcmAudio = true;
        dst.lpcmSampleRate = ref->lpcmSampleRate;
        dst.lpcmChannels = ref->lpcmChannels;
        dst.lpcmBitsPerSample = ref->lpcmBitsPerSample;
        if (ref->lpcmFourcc.size() == 4) dst.lpcmFourcc = ref->lpcmFourcc;
    }
    if (ref->hasAacAudio) {
        dst.hasAacAudio = true;
        dst.aacSampleRate = ref->aacSampleRate;
        dst.aacChannels = ref->aacChannels;
        dst.aacObjectType = ref->aacObjectType;
    }
}

} // namespace

bool populateAvcCtsOffsets(const uint8_t* payload, size_t size,
                           const CodecProfile& profile,
                           std::vector<VideoFrame>& frames) {
    if (!payload || size < 5 || frames.empty() || profile.codec != CodecProfile::Avc) return false;
    AvcSpsInfo sps;
    if (!extractFirstAvcSpsInfo(profile.spsPps, sps)) return false;
    if (sps.picOrderCntType != 0) return false;

    const int64_t maxPocLsb = 1ll << (sps.log2MaxPicOrderCntLsbMinus4 + 4u);
    const int64_t frameDur = profile.frameDuration > 0 ? static_cast<int64_t>(profile.frameDuration) : 3000ll;

    // Collect video-track frame indices in decode order.
    std::vector<size_t> videoIndices;
    videoIndices.reserve(frames.size());
    for (size_t i = 0; i < frames.size(); ++i) {
        if (frames[i].track == 0) videoIndices.push_back(i);
    }
    if (videoIndices.size() < 2) return false;

    bool anyNonZero = false;
    size_t gopStart = 0;
    while (gopStart < videoIndices.size()) {
        size_t gopEnd = gopStart + 1;
        while (gopEnd < videoIndices.size() && !frames[videoIndices[gopEnd]].keyframe) {
            ++gopEnd;
        }
        const size_t gopLen = gopEnd - gopStart;
        if (gopLen >= 2) {
            std::vector<int64_t> pocs;
            pocs.reserve(gopLen);
            int64_t prevPocMsb = 0;
            int64_t prevPocLsb = 0;
            bool gopValid = true;
            bool sawReordering = false;

            for (size_t k = 0; k < gopLen; ++k) {
                const VideoFrame& vf = frames[videoIndices[gopStart + k]];
                if (vf.offset + 5 > size || vf.length < 5 || vf.offset + vf.length > size) {
                    gopValid = false;
                    break;
                }
                // Find the first VCL slice NAL inside this access unit.
                size_t pos = static_cast<size_t>(vf.offset);
                const size_t auEnd = pos + vf.length;
                bool foundSlice = false;
                uint32_t pocLsb = 0;
                uint32_t sliceType = 0;
                uint32_t firstMb = 0;
                uint8_t nalRefIdc = 0;
                uint8_t nalType = 0;
                while (pos + 5 <= auEnd) {
                    const uint32_t nlen = rdBe32(payload + pos);
                    if (nlen == 0 || pos + 4 + nlen > auEnd) break;
                    const uint8_t hdr = payload[pos + 4];
                    const uint8_t t = hdr & 0x1F;
                    if (t == 1 || t == 5) {
                        nalType = t;
                        nalRefIdc = static_cast<uint8_t>((hdr >> 5) & 0x03u);
                        if (avcSlicePicOrderCntLsb(payload + pos + 4, nlen, sps,
                                                   pocLsb, &sliceType, &firstMb) &&
                            firstMb == 0) {
                            foundSlice = true;
                        }
                        break;
                    }
                    pos += 4 + nlen;
                }
                if (!foundSlice) {
                    gopValid = false;
                    break;
                }
                int64_t poc = 0;
                if (nalType == 5) {
                    prevPocMsb = 0;
                    prevPocLsb = 0;
                    poc = static_cast<int64_t>(pocLsb);
                } else {
                    int64_t pocMsb = prevPocMsb;
                    const int64_t lsb = static_cast<int64_t>(pocLsb);
                    if (lsb < prevPocLsb && (prevPocLsb - lsb) >= (maxPocLsb / 2)) {
                        pocMsb = prevPocMsb + maxPocLsb;
                    } else if (lsb > prevPocLsb && (lsb - prevPocLsb) > (maxPocLsb / 2)) {
                        pocMsb = prevPocMsb - maxPocLsb;
                    }
                    poc = pocMsb + lsb;
                    if (nalRefIdc != 0) {
                        prevPocMsb = pocMsb;
                        prevPocLsb = lsb;
                    }
                }
                if (!pocs.empty() && poc < pocs.back()) sawReordering = true;
                pocs.push_back(poc);
            }

            if (gopValid && sawReordering && pocs.size() == gopLen) {
                std::vector<size_t> order(gopLen);
                for (size_t k = 0; k < gopLen; ++k) order[k] = k;
                std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                    return pocs[a] < pocs[b];
                });
                std::vector<size_t> displayRank(gopLen, 0);
                for (size_t rank = 0; rank < gopLen; ++rank) {
                    displayRank[order[rank]] = rank;
                }
                for (size_t k = 0; k < gopLen; ++k) {
                    const int64_t delta = static_cast<int64_t>(displayRank[k]) - static_cast<int64_t>(k);
                    const int64_t offTicks = delta * frameDur;
                    if (offTicks >= INT32_MIN && offTicks <= INT32_MAX) {
                        frames[videoIndices[gopStart + k]].ctsOffset = static_cast<int32_t>(offTicks);
                        if (offTicks != 0) anyNonZero = true;
                    }
                }
            }
        }
        gopStart = gopEnd;
    }
    return anyNonZero;
}

ReconstructionOutcome analyzeAvcMdatPayload(const uint8_t* payload, size_t size, const CodecProfile* ref) {
    ReconstructionOutcome out;
    if (!payload || size < 32) return out;

    const CameraProfile camProfile = detectCameraProfile(payload, size);
    (void)camProfile;

    VideoReconstructor rec;
    auto walkRes = walkAvcStream(payload, size, true, ref, true);
    auto& frames = walkRes.frames;
    if (frames.empty()) return out;

    // Inline SPS/PPS harvest: the reconstructor needs a codec profile; when
    // the stream carries no parameter NALs there is nothing safe to key on.
    std::vector<uint8_t> spsPps;
    bool sawSps = false, sawPps = false;
    size_t off = 0;
    while (off + 5 <= size && off < (1u << 20)) {
        const uint32_t len = rdBe32(payload + off);
        if (len == 0 || len > size - off - 4) break;
        const uint8_t type = payload[off + 4] & 0x1F;
        if (type == 1 || type == 5) break; // first slice ends the parameter region
        if (type == 7) sawSps = true;
        if (type == 8) sawPps = true;
        if (type == 7 || type == 8) {
            spsPps.insert(spsPps.end(), payload + off, payload + off + 4 + len);
        }
        off += 4 + len;
    }
    // Inline parameter sets are the exception in camera MP4s (they live in
    // avcC inside moov). Without them a matching reference profile harvested
    // from an intact sibling is the only correct key.
    const bool inlineOk = sawSps && sawPps;
    const bool useRef = !inlineOk && ref && ref->codec == CodecProfile::Avc && !ref->spsPps.empty();
    if ((!inlineOk && !useRef) || frames.size() < 1) return out;

    CodecProfile profile;
    profile.codec = CodecProfile::Avc;
    if (useRef) {
        profile = *ref;
        profile.codec = CodecProfile::Avc;
    } else {
        profile.width = 1920;
        profile.height = 1080;
        profile.timescale = 90000;
        profile.frameDuration = 3000; // 30 fps default
        profile.spsPps = spsPps;
        copyAudioDonorProfile(ref, profile);
        AvcSpsInfo spsInfo;
        if (extractFirstAvcSpsInfo(spsPps, spsInfo)) {
            profile.width = spsInfo.width;
            profile.height = spsInfo.height;
            if (spsInfo.hasTiming) {
                profile.timescale = spsInfo.timescale;
                profile.frameDuration = spsInfo.frameDuration;
            }
        }
    }
    if (profile.width == 0 || profile.height == 0) return out;

    populateAvcCtsOffsets(payload, size, profile, frames);

    // Verify the whole assembly actually round-trips before claiming it.
    std::vector<uint8_t> payloadVec(payload, payload + size);
    const auto movie = rec.assembleMovie(profile, frames, payloadVec);
    if (movie.empty()) return out;

    return makeReconstructionOutcome(profile, frames);
}

// --- Multi-track camera interleave demuxer ---------------------------------
//
// Cameras interleave non-video chunks between video GOPs / frames inside mdat:
// - ADTS AAC frames (ISO/IEC 13818-7 §8.1.1: 0xFFF sync, self-delimiting)
// - GoPro GPMF telemetry ("DEVC" KLV container, 4-byte aligned)
// - DJI telemetry ("djmd" box/FourCC-framed packets)
// - Sony XAVC real-time metadata ("rtmd" / SMPTE 336M RDD 18 KLV 06 0E 2B 34)
// - Uncompressed LPCM audio chunks (twos/sowt/in24, emitted as track 2 when donor indicates LPCM)
// - Raw ADTS-less AAC chunks (bounded-resynced cleanly to the next verified video access unit)

namespace {

// Consume consecutive ADTS frames at *pos inside [data,size). Appends them to
// frames as track-1 entries and advances pos past the run. Returns true when
// at least one valid frame was consumed.
bool consumeAdtsRun(const uint8_t* data, size_t size, size_t& pos, std::vector<VideoFrame>& frames) {
    bool consumed = false;
    while (pos + 8 <= size && data[pos] == 0xFF && (data[pos + 1] & 0xF6) == 0xF0) {
        const uint8_t srIdx = (data[pos + 2] >> 2) & 0xF;
        if (srIdx == 15) break; // explicit-rate form: rare, not self-similar enough
        const uint32_t flen = (static_cast<uint32_t>(data[pos + 3] & 3) << 11) |
                              (static_cast<uint32_t>(data[pos + 4]) << 3) |
                              (static_cast<uint32_t>(data[pos + 5] >> 5) & 7);
        if (flen < 7 || flen > 8192 || pos + flen > size) break;
        // Continuation check: the next frame must either re-sync, hand back
        // a plausible length-prefixed video NAL, or telemetry packet.
        const size_t next = pos + flen;
        bool nextOk = false;
        if (next + 2 <= size && data[next] == 0xFF && (data[next + 1] & 0xF6) == 0xF0) {
            nextOk = true;
        } else if (next + 4 <= size &&
                   (std::memcmp(data + next, "DEVC", 4) == 0 ||
                    std::memcmp(data + next, "djmd", 4) == 0 ||
                    std::memcmp(data + next, "rtmd", 4) == 0 ||
                    (data[next] == 0x06 && data[next + 1] == 0x0E &&
                     data[next + 2] == 0x2B && data[next + 3] == 0x34))) {
            nextOk = true;
        } else if (next + 5 <= size) {
            const uint32_t vlen = rdBe32(data + next);
            if (vlen >= 2 && vlen <= (64u << 20) && next + 4 + vlen <= size) nextOk = true;
        } else if (next == size) {
            nextOk = true; // run ends exactly at the stream end
        }
        if (!nextOk) break;
        VideoFrame af;
        af.offset = pos;
        af.length = flen;
        af.keyframe = false;
        af.track = 1;
        frames.push_back(af);
        pos = next;
        consumed = true;
    }
    return consumed;
}

// Parse one self-delimiting camera telemetry packet at `pos` inside [data, size):
// GoPro GPMF ("DEVC"), DJI ("djmd"), Sony XAVC ("rtmd" / SMPTE 336M KLV 06 0E 2B 34).
// Returns total packet byte length if valid, 0 otherwise.
size_t matchTelemetryPacketLen(const uint8_t* data, size_t size, size_t pos) {
    if (!data || pos + 8 > size) return 0;
    const uint8_t* p = data + pos;
    const size_t rem = size - pos;

    // 1. GoPro GPMF nested container: "DEVC" + type(0x00) + struct_size + repeat(u16be), 4-byte aligned.
    if (std::memcmp(p, "DEVC", 4) == 0) {
        const uint8_t klvType = p[4];
        const uint8_t structSz = p[5];
        const uint16_t repeat = static_cast<uint16_t>((p[6] << 8) | p[7]);
        if (klvType == 0x00 && structSz >= 1 && repeat >= 1) {
            const uint64_t rawPayload = static_cast<uint64_t>(structSz) * repeat;
            const uint64_t alignedPayload = (rawPayload + 3ull) & ~3ull;
            const uint64_t total = 8ull + alignedPayload;
            if (total >= 8ull && total <= (2ull << 20) && total <= rem) {
                return static_cast<size_t>(total);
            }
        }
        return 0;
    }

    // 2. Sony XAVC SMPTE 336M / RDD 18 RTMD KLV packet: 16-byte UL starting with 06 0E 2B 34 + BER length.
    if (rem >= 18 && p[0] == 0x06 && p[1] == 0x0E && p[2] == 0x2B && p[3] == 0x34) {
        const uint8_t b0 = p[16];
        uint64_t payLen = 0;
        size_t berBytes = 1;
        if ((b0 & 0x80) == 0) {
            payLen = b0;
        } else {
            const uint8_t nBytes = static_cast<uint8_t>(b0 & 0x7Fu);
            if (nBytes == 0 || nBytes > 4 || 17u + nBytes > rem) return 0;
            berBytes = 1u + nBytes;
            for (uint8_t i = 0; i < nBytes; ++i) {
                payLen = (payLen << 8) | p[17u + i];
            }
        }
        const uint64_t total = 16ull + berBytes + payLen;
        if (payLen > 0 && total <= (2ull << 20) && total <= rem) {
            return static_cast<size_t>(total);
        }
        return 0;
    }

    // 3. Box-framed telemetry: [u32be totalLen]["djmd" | "rtmd" | "DEVC"]
    if (std::memcmp(p + 4, "djmd", 4) == 0 || std::memcmp(p + 4, "rtmd", 4) == 0 ||
        std::memcmp(p + 4, "DEVC", 4) == 0) {
        const uint32_t boxLen = rdBe32(p);
        if (boxLen >= 8 && boxLen <= (2u << 20) && boxLen <= rem) {
            return boxLen;
        }
    }

    // 4. Tag-prefixed telemetry: ["djmd" | "rtmd"][u32be payloadLen]
    if (std::memcmp(p, "djmd", 4) == 0 || std::memcmp(p, "rtmd", 4) == 0) {
        const uint32_t payLen = rdBe32(p + 4);
        if (payLen >= 4 && payLen <= (2u << 20) && 8ull + payLen <= rem) {
            return 8u + payLen;
        }
    }

    return 0;
}

bool consumeTelemetryRun(const uint8_t* data, size_t size, size_t& pos) {
    bool consumed = false;
    while (pos + 8 <= size) {
        const size_t pktLen = matchTelemetryPacketLen(data, size, pos);
        if (pktLen == 0) break;
        pos += pktLen;
        consumed = true;
    }
    return consumed;
}

bool isValidVideoNalAt(const uint8_t* data, size_t size, size_t pos, bool hevc,
                       bool requireRealPictureStart, uint32_t& nalLenOut) {
    const size_t minHdr = hevc ? 6u : 5u;
    if (pos + minHdr > size) return false;
    const uint32_t len = rdBe32(data + pos);
    if (len < (hevc ? 3u : 2u) || len > (16u << 20) || pos + 4 + len > size) return false;
    const uint8_t h0 = data[pos + 4];
    if ((h0 & 0x80) != 0) return false;
    if (hevc) {
        if ((data[pos + 5] & 0x07) == 0) return false;
        const uint8_t t = (h0 >> 1) & 0x3F;
        if (!(t <= 21 || (t >= 32 && t <= 40))) return false;
        if (requireRealPictureStart) {
            if (t <= 21) {
                if (!hevcSliceStartsNewPicture(data + pos + 4, len)) return false;
            } else if (!(t == 32 || t == 33 || t == 34 || t == 35 || t == 39 || t == 40)) {
                return false;
            }
        }
    } else {
        const uint8_t t = h0 & 0x1F;
        if (t == 0 || t > 12) return false;
        if (requireRealPictureStart) {
            if (t == 1 || t == 5) {
                uint32_t firstMb = 0, sliceType = 0, ppsId = 0;
                if (!parseAvcSliceHeaderBasic(data + pos + 4, len, firstMb, sliceType, ppsId)) return false;
                if (firstMb != 0 || sliceType > 9 || ppsId > 31) return false;
            } else if (!(t == 6 || t == 7 || t == 8 || t == 9)) {
                return false;
            }
        }
    }
    nalLenOut = len;
    return true;
}

// Verify that [off, cand) does not look like foreign carved files or unallocated
// constant-fill junk (e.g. 0x5A / 0xDE / 0xFF filler), while still permitting
// legitimate 0x00 LPCM digital silence.
bool isForeignJunkGap(const uint8_t* data, size_t off, size_t gapLen, bool allowZeroSilence) {
    if (gapLen == 0) return true;
    const uint8_t* g = data + off;
    if (gapLen >= 3 && g[0] == 0xFF && g[1] == 0xD8 && g[2] == 0xFF) return true; // JPEG
    if (gapLen >= 4 && g[0] == 0x89 && g[1] == 'P' && g[2] == 'N' && g[3] == 'G') return true;
    if (gapLen >= 4 && g[0] == 'P' && g[1] == 'K' && g[2] == 0x03 && g[3] == 0x04) return true;
    if (gapLen >= 8 && (std::memcmp(g + 4, "ftyp", 4) == 0 || std::memcmp(g + 4, "moov", 4) == 0)) return true;

    // Reject long runs (>= 64 bytes) of non-zero constant byte fill (e.g. 0x5A junk).
    if (gapLen >= 64) {
        const uint8_t b0 = g[0];
        if (b0 != 0x00 || !allowZeroSilence) {
            size_t run = 1;
            const size_t check = std::min<size_t>(gapLen, 256u);
            while (run < check && g[run] == b0) ++run;
            if (run == check) return true;
        }
    }
    return false;
}

// Bounded resynchronization past an interleaved LPCM or raw ADTS-less AAC chunk
// inside [off, size). Only called after at least one video frame was established.
bool tryBoundedInterleaveResync(const uint8_t* data, size_t size, size_t& off,
                                bool hevc, const CodecProfile* ref,
                                std::vector<VideoFrame>& outFrames) {
    constexpr size_t kMaxInterleaveStride = 2u << 20; // 2 MiB (covers 1s of 192kHz 24-bit LPCM)
    const size_t scanEnd = std::min<size_t>(size, off + kMaxInterleaveStride);
    const bool hasLpcm = (ref && ref->hasLpcmAudio);
    const uint32_t lpcmBpf = hasLpcm
        ? std::max<uint32_t>(1u, static_cast<uint32_t>(ref->lpcmChannels ? ref->lpcmChannels : 2u) *
                                     static_cast<uint32_t>((ref->lpcmBitsPerSample ? ref->lpcmBitsPerSample : 16u) / 8u))
        : 0u;

    for (size_t cand = off + 4; cand + 6 <= scanEnd; ++cand) {
        // Fast check: stop before an embedded telemetry packet if it chains directly into video!
        if (matchTelemetryPacketLen(data, size, cand) > 0) {
            size_t afterTelem = cand;
            if (consumeTelemetryRun(data, size, afterTelem)) {
                uint32_t vlen = 0;
                if (afterTelem == size ||
                    isValidVideoNalAt(data, size, afterTelem, hevc, true, vlen)) {
                    const size_t gapLen = cand - off;
                    if (!isForeignJunkGap(data, off, gapLen, hasLpcm)) {
                        if (hasLpcm && gapLen >= lpcmBpf && (gapLen % lpcmBpf) == 0) {
                            VideoFrame lf;
                            lf.offset = off;
                            lf.length = static_cast<uint32_t>(gapLen);
                            lf.keyframe = false;
                            lf.track = 2;
                            outFrames.push_back(lf);
                        }
                        off = cand; // outer loop consumes the telemetry run next
                        return true;
                    }
                }
            }
        }

        // Fast filter for big-endian 4-byte length prefix (<= 16 MiB -> data[cand] == 0).
        if (data[cand] != 0x00) continue;
        uint32_t nlen = 0;
        if (!isValidVideoNalAt(data, size, cand, hevc, true, nlen)) continue;

        const size_t next = cand + 4 + nlen;
        bool confirmed = false;
        if (next == size && nlen >= 12) {
            confirmed = true;
        } else {
            uint32_t nlen2 = 0;
            if (isValidVideoNalAt(data, size, next, hevc, false, nlen2)) {
                confirmed = true;
            } else if (matchTelemetryPacketLen(data, size, next) > 0) {
                confirmed = true;
            } else if (next + 8 <= size && data[next] == 0xFF && (data[next + 1] & 0xF6) == 0xF0) {
                confirmed = true;
            }
        }
        if (!confirmed) continue;

        const size_t gapLen = cand - off;
        if (isForeignJunkGap(data, off, gapLen, hasLpcm)) continue;

        if (hasLpcm && gapLen >= lpcmBpf && (gapLen % lpcmBpf) == 0) {
            VideoFrame lf;
            lf.offset = off;
            lf.length = static_cast<uint32_t>(gapLen);
            lf.keyframe = false;
            lf.track = 2;
            outFrames.push_back(lf);
        }
        off = cand;
        return true;
    }
    return false;
}

} // namespace

// --- fragmented walking ---------------------------------------------------

AvcWalkResult walkAvcStream(const uint8_t* data, size_t size, bool lenientFinal,
                            const CodecProfile* ref, bool allowInterleaveResync) {
    AvcWalkResult res;
    if (!data || size < 5) return res;
    size_t off = 0;
    // Skip leading SPS/PPS/AUD parameter NALs (and any leading telemetry in lenient mode).
    while (off + 5 <= size) {
        if (lenientFinal && consumeTelemetryRun(data, size, off)) continue;
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > size - off - 4) break;
        const uint8_t type = data[off + 4] & 0x1F;
        if (type == 7 || type == 8 || type == 9) { off += 4 + len; continue; }
        break;
    }

    VideoFrame cur;
    bool curOpen = false;
    bool curStartedAtZero = false;
    uint8_t curNalType = 0;
    uint8_t curNalRefIdc = 0;
    uint32_t curPpsId = 0;
    uint32_t curLastFirstMb = 0;
    bool sawAuBoundary = false;

    auto flushCurrent = [&]() {
        if (curOpen && cur.length > 0) {
            res.frames.push_back(cur);
        }
        curOpen = false;
        curStartedAtZero = false;
        sawAuBoundary = false;
    };

    auto tryInterleave = [&](bool allowGapScan) -> bool {
        // 1. Self-delimiting camera telemetry (GoPro DEVC, DJI djmd, Sony rtmd / SMPTE KLV).
        {
            size_t tPos = off;
            if (consumeTelemetryRun(data, size, tPos)) {
                flushCurrent();
                off = tPos;
                return true;
            }
        }
        // 2. Self-delimiting ADTS AAC audio run.
        {
            std::vector<VideoFrame> af;
            size_t adtsPos = off;
            if (consumeAdtsRun(data, size, adtsPos, af)) {
                flushCurrent();
                res.frames.insert(res.frames.end(), af.begin(), af.end());
                off = adtsPos;
                return true;
            }
        }
        // 3. Bounded LPCM / raw ADTS-less AAC interleave resync (only after at least
        //    one video frame is established, never on strict cluster continuation checks).
        if (allowGapScan && allowInterleaveResync && (curOpen || !res.frames.empty())) {
            std::vector<VideoFrame> extra;
            size_t resyncPos = off;
            if (tryBoundedInterleaveResync(data, size, resyncPos, false, ref, extra)) {
                flushCurrent();
                res.frames.insert(res.frames.end(), extra.begin(), extra.end());
                off = resyncPos;
                return true;
            }
        }
        return false;
    };

    const bool canGapScan = lenientFinal || (ref && ref->hasLpcmAudio);

    while (off + 5 <= size) {
        // Catch box-framed telemetry ([len]["djmd"/"rtmd"/"DEVC"]) before NAL dispatch.
        if (matchTelemetryPacketLen(data, size, off) > 0) {
            if (tryInterleave(false)) continue;
        }
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > (64u << 20)) {
            if (tryInterleave(canGapScan)) continue;
            break;
        }
        const uint8_t hdr = data[off + 4];
        if (hdr & 0x80) {
            if (tryInterleave(canGapScan)) continue;
            break;
        }
        const uint8_t type = hdr & 0x1F;
        if (type == 0 || type > 12) {
            if (tryInterleave(canGapScan)) continue;
            break;
        }
        if (off + 4 + len > size) {
            // In lenient mode with LPCM/raw-AAC interleave, random PCM bytes can occasionally
            // form a 4-byte integer larger than remaining bytes; try interleave resync first
            // when the candidate does not begin a real coded picture.
            if (canGapScan && allowInterleaveResync && (curOpen || !res.frames.empty())) {
                const bool realPic = (type == 1 || type == 5) &&
                    avcSliceStartsNewPicture(data + off + 4, size - off - 4);
                if (!realPic && tryInterleave(true)) continue;
            }
            // A new-picture slice NAL header closes the previous frame even when this
            // NAL itself is cut: the previous frame's bytes are complete.
            bool isContinuationSlice = false;
            if ((type == 5 || type == 1) && curOpen && curStartedAtZero && !sawAuBoundary &&
                (size - off - 4) >= 2) {
                const uint8_t nalRefIdc = static_cast<uint8_t>((hdr >> 5) & 0x03u);
                uint32_t firstMb = 0, sliceType = 0, ppsId = 0;
                if (parseAvcSliceHeaderBasic(data + off + 4, size - off - 4, firstMb, sliceType, ppsId) &&
                    firstMb > curLastFirstMb && type == curNalType && nalRefIdc == curNalRefIdc &&
                    ppsId == curPpsId && sliceType <= 9) {
                    isContinuationSlice = true;
                }
            }
            if ((type == 5 || type == 1) && curOpen && !isContinuationSlice) {
                cur.length = static_cast<uint32_t>(off - cur.offset);
                if (cur.length > 0) res.frames.push_back(cur);
                curOpen = false;
            }
            // Fragmentation cut inside this NAL: report the missing tail.
            res.partialNalRemaining = static_cast<uint32_t>(off + 4 + len - size);
            res.frameOpen = curOpen || type == 5 || type == 1;
            res.validEnd = size;
            return res;
        }
        if (type == 5 || type == 1) {
            const uint8_t nalRefIdc = static_cast<uint8_t>((hdr >> 5) & 0x03u);
            uint32_t firstMb = 0, sliceType = 0, ppsId = 0;
            const bool hdrOk = parseAvcSliceHeaderBasic(data + off + 4, len, firstMb, sliceType, ppsId);
            const bool startsNewPic = hdrOk ? (firstMb == 0) : avcSliceStartsNewPicture(data + off + 4, len);
            const bool samePicture = curOpen && curStartedAtZero && !startsNewPic && !sawAuBoundary &&
                hdrOk && sliceType <= 9 && type == curNalType && nalRefIdc == curNalRefIdc &&
                ppsId == curPpsId && firstMb > curLastFirstMb;
            if (!samePicture) {
                if (curOpen) res.frames.push_back(cur);
                cur = VideoFrame{};
                cur.offset = off;
                cur.keyframe = (type == 5);
                cur.track = 0;
                curOpen = true;
                curStartedAtZero = startsNewPic && hdrOk && sliceType <= 9;
                curNalType = type;
                curNalRefIdc = nalRefIdc;
                curPpsId = ppsId;
                curLastFirstMb = firstMb;
                sawAuBoundary = false;
            } else {
                curLastFirstMb = firstMb;
            }
        } else if (!curOpen) {
            if (type == 9 || type == 7 || type == 8) {
                off += 4 + len;
                continue;
            }
            break;
        } else if (type == 9 || type == 7 || type == 8) {
            flushCurrent();
            sawAuBoundary = true;
            off += 4 + len;
            continue;
        }
        off += 4 + len;
        if (curOpen) cur.length = static_cast<uint32_t>(off - cur.offset);
    }
    // Strict mode counts the final frame only when the stream ends exactly on
    // its boundary: chained scanning anchors on the last frame end, and payload
    // is never validated, so a lenient push could anchor inside foreign junk.
    // Lenient mode (final assembly only) trusts complete NAL lengths.
    if (curOpen && cur.length > 0 && (lenientFinal || off == size)) res.frames.push_back(cur);
    res.validEnd = off;
    return res;
}


// --- HEVC walking ------------------------------------------------------------

// Length-prefixed HEVC access-unit walk. NAL header is 2 bytes: forbidden(1),
// type(6), layer(6), temporal_id_plus1(3). IRAP types 16-21 count as keyframes.
AvcWalkResult walkHevcStream(const uint8_t* data, size_t size, bool lenientFinal,
                             const CodecProfile* ref, bool allowInterleaveResync) {
    AvcWalkResult res;
    if (!data || size < 6) return res;
    auto nalType = [&](size_t at) -> uint8_t { return (data[at] >> 1) & 0x3F; };
    auto hdrValid = [&](size_t at) -> bool {
        return (data[at] & 0x80) == 0 && (data[at + 1] & 0x07) != 0;
    };
    auto layerAndTid = [&](size_t at) -> uint16_t {
        return static_cast<uint16_t>(((data[at] & 0x01u) << 8) | data[at + 1]);
    };

    size_t off = 0;
    // Skip leading VPS/SPS/PPS/AUD parameter NALs.
    while (off + 6 <= size) {
        if (lenientFinal && consumeTelemetryRun(data, size, off)) continue;
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > size - off - 4) break;
        const uint8_t type = nalType(off + 4);
        if ((type == 32 || type == 33 || type == 34 || type == 35) && hdrValid(off + 4)) {
            off += 4 + len;
            continue;
        }
        break;
    }

    VideoFrame cur;
    bool curOpen = false;
    bool curStartedAtFirstSlice = false;
    uint8_t curNalType = 0;
    uint16_t curLayerAndTid = 0;
    bool sawAuBoundary = false;

    auto isKey = [](uint8_t t) { return t >= 16 && t <= 21; };
    auto isSlice = [](uint8_t t) { return t <= 21; };
    auto isValidHevcType = [](uint8_t t) { return t <= 21 || (t >= 32 && t <= 40); };

    auto flushCurrent = [&]() {
        if (curOpen && cur.length > 0) {
            res.frames.push_back(cur);
        }
        curOpen = false;
        curStartedAtFirstSlice = false;
        sawAuBoundary = false;
    };

    auto tryInterleave = [&](bool allowGapScan) -> bool {
        {
            size_t tPos = off;
            if (consumeTelemetryRun(data, size, tPos)) {
                flushCurrent();
                off = tPos;
                return true;
            }
        }
        {
            std::vector<VideoFrame> af;
            size_t adtsPos = off;
            if (consumeAdtsRun(data, size, adtsPos, af)) {
                flushCurrent();
                res.frames.insert(res.frames.end(), af.begin(), af.end());
                off = adtsPos;
                return true;
            }
        }
        if (allowGapScan && allowInterleaveResync && (curOpen || !res.frames.empty())) {
            std::vector<VideoFrame> extra;
            size_t resyncPos = off;
            if (tryBoundedInterleaveResync(data, size, resyncPos, true, ref, extra)) {
                flushCurrent();
                res.frames.insert(res.frames.end(), extra.begin(), extra.end());
                off = resyncPos;
                return true;
            }
        }
        return false;
    };

    const bool canGapScan = lenientFinal || (ref && ref->hasLpcmAudio);

    while (off + 6 <= size) {
        if (matchTelemetryPacketLen(data, size, off) > 0) {
            if (tryInterleave(false)) continue;
        }
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > (64u << 20)) {
            if (tryInterleave(canGapScan)) continue;
            break;
        }
        if (!hdrValid(off + 4)) {
            if (tryInterleave(canGapScan)) continue;
            break;
        }
        const uint8_t type = nalType(off + 4);
        if (!isValidHevcType(type)) {
            if (tryInterleave(canGapScan)) continue;
            break;
        }
        if (off + 4 + len > size) {
            if (canGapScan && allowInterleaveResync && (curOpen || !res.frames.empty())) {
                const bool realPic = isSlice(type) &&
                    hevcSliceStartsNewPicture(data + off + 4, size - off - 4);
                if (!realPic && tryInterleave(true)) continue;
            }
            const bool startsNewPic = (size - off - 4) >= 3
                ? hevcSliceStartsNewPicture(data + off + 4, size - off - 4)
                : true;
            const bool isContinuationSlice = isSlice(type) && curOpen && curStartedAtFirstSlice &&
                !startsNewPic && !sawAuBoundary && type == curNalType &&
                layerAndTid(off + 4) == curLayerAndTid;
            if (isSlice(type) && curOpen && !isContinuationSlice) {
                cur.length = static_cast<uint32_t>(off - cur.offset);
                if (cur.length > 0) res.frames.push_back(cur);
                curOpen = false;
            }
            res.partialNalRemaining = static_cast<uint32_t>(off + 4 + len - size);
            res.frameOpen = curOpen || isSlice(type);
            res.validEnd = size;
            return res;
        }
        if (isSlice(type)) {
            const bool startsNewPic = hevcSliceStartsNewPicture(data + off + 4, len);
            const uint16_t lt = layerAndTid(off + 4);
            const bool samePicture = curOpen && curStartedAtFirstSlice && !startsNewPic &&
                !sawAuBoundary && type == curNalType && lt == curLayerAndTid;
            if (!samePicture) {
                if (curOpen) res.frames.push_back(cur);
                cur = VideoFrame{};
                cur.offset = off;
                cur.keyframe = isKey(type);
                cur.track = 0;
                curOpen = true;
                curStartedAtFirstSlice = startsNewPic;
                curNalType = type;
                curLayerAndTid = lt;
                sawAuBoundary = false;
            }
        } else if (!curOpen) {
            if (type == 32 || type == 33 || type == 34 || type == 35) {
                off += 4 + len;
                continue;
            }
            break; // stray parameter/SEI before any slice
        } else if (type == 32 || type == 33 || type == 34 || type == 35) {
            flushCurrent();
            sawAuBoundary = true;
            off += 4 + len;
            continue;
        }
        off += 4 + len;
        if (curOpen) cur.length = static_cast<uint32_t>(off - cur.offset);
    }
    if (curOpen && cur.length > 0 && (lenientFinal || off == size)) res.frames.push_back(cur);
    res.validEnd = off;
    return res;
}

int scoreAvcContinuation(const uint8_t* data, size_t size, uint32_t skip, bool hevc) {
    if (!data || size < 5 || skip >= size) return 0;
    const uint8_t* p = data + skip;
    const size_t n = size - skip;
    // After the skip the next length-prefixed NAL must align strictly; disable
    // arbitrary gap resync so misaligned offsets never score spuriously.
    const auto walk = hevc ? walkHevcStream(p, n, false, nullptr, false)
                           : walkAvcStream(p, n, false, nullptr, false);
    return static_cast<int>(walk.frames.size());
}

// --- reference profile harvesting -----------------------------------------
//
// Cameras almost never repeat SPS/PPS inside mdat: per ISO/IEC 14496-15 the
// parameter sets live only in avcC/hvcC inside moov. When moov is lost, the
// codec template of an intact sibling recorded by the same camera is the
// correct key. The walk below descends moov/trak/mdia/minf/stbl/stsd and
// converts avcC (ISO/IEC 14496-15 5.2.4.1) or hvcC (8.3.2.1) parameter sets
// into the length-prefixed form the reconstructor already consumes.

namespace {

struct ChildBox {
    size_t payload = 0;   // absolute offset of the payload inside data
    uint64_t len = 0;     // payload length in bytes
};

// First child box of type `type` inside [begin,end). Returns false when absent.
bool findChildBox(const uint8_t* data, size_t begin, size_t end, const char type[4], ChildBox& out) {
    size_t pos = begin;
    while (pos + 8 <= end) {
        uint64_t boxLen = rdBe32(data + pos);
        size_t hdr = 8;
        if (boxLen == 1) {
            if (pos + 16 > end) break;
            boxLen = 0;
            for (int i = 0; i < 8; ++i) boxLen = (boxLen << 8) | data[pos + 8 + i];
            hdr = 16;
        } else if (boxLen == 0) {
            boxLen = end - pos;
        }
        if (boxLen < hdr || pos + boxLen > end) break;
        if (std::memcmp(data + pos + 4, type, 4) == 0) {
            out.payload = pos + hdr;
            out.len = boxLen - hdr;
            return true;
        }
        pos += static_cast<size_t>(boxLen);
    }
    return false;
}

void appendLenPrefixed(std::vector<uint8_t>& dst, const uint8_t* nal, size_t nalLen) {
    dst.push_back(static_cast<uint8_t>((nalLen >> 24) & 0xFF));
    dst.push_back(static_cast<uint8_t>((nalLen >> 16) & 0xFF));
    dst.push_back(static_cast<uint8_t>((nalLen >> 8) & 0xFF));
    dst.push_back(static_cast<uint8_t>(nalLen & 0xFF));
    dst.insert(dst.end(), nal, nal + nalLen);
}

// avcC payload -> length-prefixed SPS+PPS concatenation.
bool parseAvcC(const uint8_t* p, size_t n, std::vector<uint8_t>& out) {
    if (n < 7) return false;
    size_t at = 5; // version, profile, compat, level, lengthSizeMinusOne
    const uint8_t numSps = p[at++] & 0x1F;
    bool sawSps = false, sawPps = false;
    for (uint8_t i = 0; i < numSps; ++i) {
        if (at + 2 > n) return false;
        const uint16_t len = static_cast<uint16_t>((p[at] << 8) | p[at + 1]);
        at += 2;
        if (len == 0 || at + len > n) return false;
        appendLenPrefixed(out, p + at, len);
        sawSps = true;
        at += len;
    }
    if (at + 1 > n) return false;
    const uint8_t numPps = p[at++];
    for (uint8_t i = 0; i < numPps; ++i) {
        if (at + 2 > n) return false;
        const uint16_t len = static_cast<uint16_t>((p[at] << 8) | p[at + 1]);
        at += 2;
        if (len == 0 || at + len > n) return false;
        appendLenPrefixed(out, p + at, len);
        sawPps = true;
        at += len;
    }
    return sawSps && sawPps;
}

// hvcC payload -> length-prefixed VPS+SPS+PPS concatenation (array order).
bool parseHvcC(const uint8_t* p, size_t n, std::vector<uint8_t>& out) {
    if (n < 23) return false;
    size_t at = 22; // fixed decoder-configuration fields per ISO/IEC 14496-15
    const uint8_t numArrays = p[at++];
    bool sawVps = false, sawSps = false, sawPps = false;
    for (uint8_t a = 0; a < numArrays; ++a) {
        if (at + 3 > n) return false;
        const uint8_t nalType = p[at++] & 0x3F;
        const uint16_t numNalus = static_cast<uint16_t>((p[at] << 8) | p[at + 1]);
        at += 2;
        for (uint16_t i = 0; i < numNalus; ++i) {
            if (at + 2 > n) return false;
            const uint16_t len = static_cast<uint16_t>((p[at] << 8) | p[at + 1]);
            at += 2;
            if (len == 0 || at + len > n) return false;
            appendLenPrefixed(out, p + at, len);
            if (nalType == 32) sawVps = true;
            if (nalType == 33) sawSps = true;
            if (nalType == 34) sawPps = true;
            at += len;
        }
    }
    return sawVps && sawSps && sawPps;
}

} // namespace

namespace {

bool isLpcmFourcc(const uint8_t* p) {
    return std::memcmp(p, "sowt", 4) == 0 ||
           std::memcmp(p, "twos", 4) == 0 ||
           std::memcmp(p, "in24", 4) == 0 ||
           std::memcmp(p, "in32", 4) == 0 ||
           std::memcmp(p, "lpcm", 4) == 0;
}

uint32_t parseSratChildRate(const uint8_t* data, size_t childBegin, size_t childEnd) {
    ChildBox srat;
    if (findChildBox(data, childBegin, childEnd, "srat", srat) && srat.len >= 8) {
        return rdBe32(data + srat.payload + 4);
    }
    return 0;
}

// Parse AudioSpecificConfig inside an esds box for AAC object type, rate, channels.
void parseEsdsAudioConfig(const uint8_t* p, size_t n,
                          uint8_t& objTypeOut, uint32_t& sampleRateOut, uint8_t& channelsOut) {
    if (!p || n < 12) return;
    static const uint32_t kRates[13] = {
        96000, 88200, 64000, 48000, 44100, 32000, 24000,
        22050, 16000, 12000, 11025, 8000, 7350
    };
    // Scan for DecoderSpecificInfo descriptor tag 0x05 inside esds payload.
    for (size_t i = 4; i + 4 <= n; ++i) {
        if (p[i] == 0x05) {
            size_t j = i + 1;
            uint32_t dlen = 0;
            int cnt = 0;
            while (j < n && cnt < 4) {
                const uint8_t b = p[j++];
                dlen = (dlen << 7) | (b & 0x7Fu);
                ++cnt;
                if ((b & 0x80u) == 0) break;
            }
            if (dlen >= 2 && j + 2 <= n) {
                const uint16_t asc = static_cast<uint16_t>((p[j] << 8) | p[j + 1]);
                const uint8_t ot = static_cast<uint8_t>((asc >> 11) & 0x1Fu);
                const uint8_t srIdx = static_cast<uint8_t>((asc >> 7) & 0x0Fu);
                const uint8_t ch = static_cast<uint8_t>((asc >> 3) & 0x0Fu);
                if (ot > 0) objTypeOut = ot;
                if (srIdx < 13) sampleRateOut = kRates[srIdx];
                if (ch > 0 && ch <= 8) channelsOut = ch;
                return;
            }
        }
    }
}

} // namespace

bool harvestReferenceProfile(const uint8_t* data, size_t size, CodecProfile& out) {
    if (!data || size < 32) return false;
    ChildBox moov;
    if (!findChildBox(data, 0, size, "moov", moov)) return false;
    const size_t moovEnd = moov.payload + static_cast<size_t>(moov.len);

    bool foundVideo = false;
    bool foundAudio = false;

    size_t tpos = moov.payload;
    while (tpos + 8 <= moovEnd) {
        ChildBox trak;
        if (!findChildBox(data, tpos, moovEnd, "trak", trak)) break;
        const size_t trakEnd = trak.payload + static_cast<size_t>(trak.len);
        tpos = trakEnd; // next sibling search starts past this trak

        ChildBox mdia;
        if (!findChildBox(data, trak.payload, trakEnd, "mdia", mdia)) continue;
        const size_t mdiaEnd = mdia.payload + static_cast<size_t>(mdia.len);

        uint32_t timescale = 0;
        ChildBox mdhd;
        if (findChildBox(data, mdia.payload, mdiaEnd, "mdhd", mdhd) && mdhd.len >= 20) {
            const uint8_t ver = data[mdhd.payload];
            const size_t tsOff = (ver == 1) ? 20u : 12u; // after version/flags + timestamps
            if (tsOff + 4 <= mdhd.len) timescale = rdBe32(data + mdhd.payload + tsOff);
        }

        ChildBox minf, stbl, stsd;
        if (!findChildBox(data, mdia.payload, mdiaEnd, "minf", minf)) continue;
        const size_t minfEnd = minf.payload + static_cast<size_t>(minf.len);
        if (!findChildBox(data, minf.payload, minfEnd, "stbl", stbl)) continue;
        const size_t stblEnd = stbl.payload + static_cast<size_t>(stbl.len);
        if (!findChildBox(data, stbl.payload, stblEnd, "stsd", stsd) || stsd.len < 16) continue;

        // stsd payload: version/flags(4) + entry_count(4) + entries.
        const size_t entriesAt = stsd.payload + 8;
        const size_t entriesEnd = stsd.payload + static_cast<size_t>(stsd.len);
        size_t ep = entriesAt;
        while (ep + 8 <= entriesEnd) {
            const uint32_t entryLen = rdBe32(data + ep);
            if (entryLen < 8 || ep + entryLen > entriesEnd) break;
            const uint8_t* fcc = data + ep + 4;
            const bool isAvc = std::memcmp(fcc, "avc1", 4) == 0 ||
                               std::memcmp(fcc, "avc3", 4) == 0;
            const bool isHevc = std::memcmp(fcc, "hvc1", 4) == 0 ||
                                std::memcmp(fcc, "hev1", 4) == 0;
            const bool isAv1 = std::memcmp(fcc, "av01", 4) == 0;
            const bool isProRes = std::memcmp(fcc, "apcn", 4) == 0 ||
                                  std::memcmp(fcc, "apch", 4) == 0 ||
                                  std::memcmp(fcc, "apcs", 4) == 0 ||
                                  std::memcmp(fcc, "apco", 4) == 0 ||
                                  std::memcmp(fcc, "ap4h", 4) == 0;
            const bool isMjpeg = std::memcmp(fcc, "jpeg", 4) == 0 ||
                                 std::memcmp(fcc, "mjpa", 4) == 0;
            const bool isMp4a = std::memcmp(fcc, "mp4a", 4) == 0;
            const bool isLpcm = isLpcmFourcc(fcc);

            if (!foundVideo && (isAvc || isHevc || isAv1 || isProRes || isMjpeg)) {
                // Visual sample entry: width/height 2-byte BE at fixed offsets
                // (8 hdr + 6 res + 2 dref + 2 + 2 + 12 predef = width at +32).
                if (entryLen < 86) break;
                const uint32_t width = static_cast<uint32_t>((data[ep + 32] << 8) | data[ep + 33]);
                const uint32_t height = static_cast<uint32_t>((data[ep + 34] << 8) | data[ep + 35]);

                uint32_t sttsDelta = 0;
                ChildBox sttsBox;
                if (findChildBox(data, stbl.payload, stblEnd, "stts", sttsBox) && sttsBox.len >= 16) {
                    const uint32_t entries = rdBe32(data + sttsBox.payload + 4);
                    if (entries >= 1) sttsDelta = rdBe32(data + sttsBox.payload + 12);
                }

                ChildBox cfg;
                std::vector<uint8_t> params;
                const size_t childAt = ep + 86;
                const size_t entryEnd = ep + entryLen;
                bool ok = false;
                if (isAvc && findChildBox(data, childAt, entryEnd, "avcC", cfg)) {
                    ok = parseAvcC(data + cfg.payload, static_cast<size_t>(cfg.len), params);
                } else if (isHevc && findChildBox(data, childAt, entryEnd, "hvcC", cfg)) {
                    ok = parseHvcC(data + cfg.payload, static_cast<size_t>(cfg.len), params);
                } else if (isAv1) {
                    if (findChildBox(data, childAt, entryEnd, "av1C", cfg) && cfg.len >= 4) {
                        params.assign(data + cfg.payload, data + cfg.payload + static_cast<size_t>(cfg.len));
                    }
                    ok = true;
                } else if (isProRes || isMjpeg) {
                    ok = true;
                }
                if (ok && width > 0 && height > 0) {
                    if (isAvc) out.codec = CodecProfile::Avc;
                    else if (isHevc) out.codec = CodecProfile::Hevc;
                    else if (isAv1) out.codec = CodecProfile::Av1;
                    else if (isProRes) {
                        out.codec = CodecProfile::ProRes;
                        out.proresFourcc.assign(reinterpret_cast<const char*>(fcc), 4);
                    } else {
                        out.codec = CodecProfile::Mjpeg;
                    }
                    out.width = width;
                    out.height = height;
                    out.timescale = timescale > 0 ? timescale : 90000;
                    out.frameDuration = sttsDelta > 0 ? sttsDelta : (out.timescale / 30);
                    out.spsPps = std::move(params);
                    foundVideo = true;
                }
            } else if (!foundAudio && (isMp4a || isLpcm) && entryLen >= 36) {
                const uint16_t ch = static_cast<uint16_t>((data[ep + 24] << 8) | data[ep + 25]);
                const uint16_t bps = static_cast<uint16_t>((data[ep + 26] << 8) | data[ep + 27]);
                const uint32_t sr1616 = rdBe32(data + ep + 32) >> 16;
                const uint32_t sratRate = (entryLen > 36)
                    ? parseSratChildRate(data, ep + 36, ep + entryLen) : 0u;
                const uint32_t effRate = sratRate ? sratRate : (timescale ? timescale : (sr1616 ? sr1616 : 48000u));

                if (isLpcm) {
                    out.hasLpcmAudio = true;
                    out.lpcmFourcc.assign(reinterpret_cast<const char*>(fcc), 4);
                    out.lpcmSampleRate = effRate;
                    out.lpcmChannels = (ch > 0 && ch <= 16) ? ch : 2u;
                    if (std::memcmp(fcc, "in24", 4) == 0) out.lpcmBitsPerSample = 24u;
                    else if (std::memcmp(fcc, "in32", 4) == 0) out.lpcmBitsPerSample = 32u;
                    else out.lpcmBitsPerSample = (bps >= 8 && bps <= 32) ? bps : 16u;
                    foundAudio = true;
                } else {
                    out.hasAacAudio = true;
                    out.aacSampleRate = effRate;
                    out.aacChannels = (ch > 0 && ch <= 8) ? static_cast<uint8_t>(ch) : 2u;
                    out.aacObjectType = 2u;
                    ChildBox esds;
                    if (entryLen > 36 && findChildBox(data, ep + 36, ep + entryLen, "esds", esds)) {
                        parseEsdsAudioConfig(data + esds.payload, static_cast<size_t>(esds.len),
                                             out.aacObjectType, out.aacSampleRate, out.aacChannels);
                    }
                    if (sratRate > 0) out.aacSampleRate = sratRate;
                    foundAudio = true;
                }
            }
            ep += entryLen;
        }
    }
    return foundVideo;
}

// --- camera moov sample-table oracle ---------------------------------------
//
// A surviving camera moov is evidence, not a donor to scale: its stco/co64,
// stsz and stsc tables state exact logical positions for every sample. Those
// positions validate a physical de-interleaving; they never invent missing
// payload bytes.

namespace {

struct StscEntry {
    uint32_t firstChunk = 0; // 1-based
    uint32_t samplesPerChunk = 0;
};

struct ParsedTrackTables {
    bool recognized = false;
    bool video = false;
    bool audio = false;
    MoovSampleKind kind = MoovSampleKind::Avc;
    uint32_t timescale = 0;
    uint32_t sampleDelta = 0;
    uint32_t constantSampleSize = 0;
    uint32_t totalSampleCount = 0;
    std::vector<uint64_t> chunks;
    std::vector<uint32_t> sizes;
    std::vector<StscEntry> stsc;
    std::vector<uint32_t> syncSamples; // 1-based; empty means every video sample sync
    std::vector<int32_t> ctsOffsets;   // optional ctts per-sample offsets
};

uint64_t rdBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

bool countedEntriesFit(uint64_t payloadLen, uint64_t fixed, uint32_t count, uint64_t width) {
    if (payloadLen < fixed) return false;
    const uint64_t avail = payloadLen - fixed;
    return count <= avail / width;
}

bool parseChunkOffsets(const uint8_t* data, const ChildBox& box, bool wide,
                       std::vector<uint64_t>& out) {
    if (!countedEntriesFit(box.len, 8, 0, 1)) return false;
    const uint32_t count = rdBe32(data + box.payload + 4);
    const uint64_t width = wide ? 8 : 4;
    if (count == 0 || count > 1000000 || !countedEntriesFit(box.len, 8, count, width)) return false;
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        const size_t at = box.payload + 8 + static_cast<size_t>(i) * static_cast<size_t>(width);
        out.push_back(wide ? rdBe64(data + at) : rdBe32(data + at));
    }
    return true;
}

bool parseSampleSizes(const uint8_t* data, const ChildBox& box,
                      std::vector<uint32_t>& out,
                      uint32_t& constantSizeOut,
                      uint32_t& totalCountOut,
                      bool chunkedLpcm) {
    if (box.len < 12) return false;
    const uint32_t constant = rdBe32(data + box.payload + 4);
    const uint32_t count = rdBe32(data + box.payload + 8);
    constantSizeOut = constant;
    totalCountOut = count;
    if (count == 0) return false;
    if (constant != 0) {
        if (chunkedLpcm) return true; // expanded per-chunk using stsc, avoids multi-million PCM expansion
        if (count > 2000000) return false;
        out.assign(count, constant);
        return true;
    }
    if (count > 2000000 || !countedEntriesFit(box.len, 12, count, 4)) return false;
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        out.push_back(rdBe32(data + box.payload + 12 + static_cast<size_t>(i) * 4));
    }
    return true;
}

bool parseStsc(const uint8_t* data, const ChildBox& box, std::vector<StscEntry>& out) {
    if (box.len < 8) return false;
    const uint32_t count = rdBe32(data + box.payload + 4);
    if (count == 0 || count > 1000000 || !countedEntriesFit(box.len, 8, count, 12)) return false;
    out.reserve(count);
    uint32_t previousFirst = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const size_t at = box.payload + 8 + static_cast<size_t>(i) * 12;
        StscEntry e;
        e.firstChunk = rdBe32(data + at);
        e.samplesPerChunk = rdBe32(data + at + 4);
        if (e.firstChunk == 0 || e.samplesPerChunk == 0 || e.firstChunk < previousFirst) return false;
        previousFirst = e.firstChunk;
        out.push_back(e);
    }
    return !out.empty() && out.front().firstChunk == 1;
}

bool parseSyncSamples(const uint8_t* data, const ChildBox& box, std::vector<uint32_t>& out) {
    if (box.len < 8) return false;
    const uint32_t count = rdBe32(data + box.payload + 4);
    if (count > 2000000 || !countedEntriesFit(box.len, 8, count, 4)) return false;
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        out.push_back(rdBe32(data + box.payload + 8 + static_cast<size_t>(i) * 4));
    }
    if (!std::is_sorted(out.begin(), out.end())) {
        std::sort(out.begin(), out.end());
    }
    return true;
}

void parseCttsOffsets(const uint8_t* data, const ChildBox& box, size_t maxSamples,
                      std::vector<int32_t>& out) {
    if (box.len < 8) return;
    const uint8_t ver = data[box.payload];
    const uint32_t entryCount = rdBe32(data + box.payload + 4);
    if (entryCount == 0 || entryCount > 2000000 || !countedEntriesFit(box.len, 8, entryCount, 8)) return;
    out.reserve(std::min<size_t>(maxSamples, 65536u));
    for (uint32_t i = 0; i < entryCount && out.size() < maxSamples; ++i) {
        const size_t at = box.payload + 8 + static_cast<size_t>(i) * 8;
        const uint32_t sc = rdBe32(data + at);
        const uint32_t rawOff = rdBe32(data + at + 4);
        const int32_t offVal = (ver == 1)
            ? static_cast<int32_t>(rawOff)
            : static_cast<int32_t>(std::min<uint32_t>(rawOff, static_cast<uint32_t>(INT32_MAX)));
        const size_t take = std::min<size_t>(sc, maxSamples - out.size());
        out.insert(out.end(), take, offVal);
    }
}

bool parseTrackTables(const uint8_t* data, const ChildBox& trak, ParsedTrackTables& out) {
    const size_t trakEnd = trak.payload + static_cast<size_t>(trak.len);
    ChildBox mdia;
    if (!findChildBox(data, trak.payload, trakEnd, "mdia", mdia)) return false;
    const size_t mdiaEnd = mdia.payload + static_cast<size_t>(mdia.len);

    ChildBox hdlr;
    if (!findChildBox(data, mdia.payload, mdiaEnd, "hdlr", hdlr) || hdlr.len < 12) return false;
    const bool videoHandler = std::memcmp(data + hdlr.payload + 8, "vide", 4) == 0;
    const bool soundHandler = std::memcmp(data + hdlr.payload + 8, "soun", 4) == 0;

    ChildBox mdhd;
    if (findChildBox(data, mdia.payload, mdiaEnd, "mdhd", mdhd) && mdhd.len >= 20) {
        const uint8_t ver = data[mdhd.payload];
        const size_t tsOff = (ver == 1) ? 20u : 12u;
        if (tsOff + 4 <= mdhd.len) out.timescale = rdBe32(data + mdhd.payload + tsOff);
    }

    ChildBox minf, stbl, stsd;
    if (!findChildBox(data, mdia.payload, mdiaEnd, "minf", minf)) return false;
    const size_t minfEnd = minf.payload + static_cast<size_t>(minf.len);
    if (!findChildBox(data, minf.payload, minfEnd, "stbl", stbl)) return false;
    const size_t stblEnd = stbl.payload + static_cast<size_t>(stbl.len);
    if (!findChildBox(data, stbl.payload, stblEnd, "stsd", stsd) || stsd.len < 16) return false;

    const size_t entriesAt = stsd.payload + 8;
    const size_t entriesEnd = stsd.payload + static_cast<size_t>(stsd.len);
    if (entriesAt + 8 > entriesEnd) return false;
    const uint32_t entryLen = rdBe32(data + entriesAt);
    if (entryLen < 8 || entriesAt + entryLen > entriesEnd) return false;
    const uint8_t* entry = data + entriesAt + 4;
    if (std::memcmp(entry, "avc1", 4) == 0 || std::memcmp(entry, "avc3", 4) == 0) {
        out.kind = MoovSampleKind::Avc;
        out.recognized = videoHandler;
    } else if (std::memcmp(entry, "hvc1", 4) == 0 || std::memcmp(entry, "hev1", 4) == 0) {
        out.kind = MoovSampleKind::Hevc;
        out.recognized = videoHandler;
    } else if (std::memcmp(entry, "av01", 4) == 0) {
        out.kind = MoovSampleKind::Av1;
        out.recognized = videoHandler;
    } else if (std::memcmp(entry, "apcn", 4) == 0 || std::memcmp(entry, "apch", 4) == 0 ||
               std::memcmp(entry, "apcs", 4) == 0 || std::memcmp(entry, "apco", 4) == 0 ||
               std::memcmp(entry, "ap4h", 4) == 0) {
        out.kind = MoovSampleKind::ProRes;
        out.recognized = videoHandler;
    } else if (std::memcmp(entry, "jpeg", 4) == 0 || std::memcmp(entry, "mjpa", 4) == 0) {
        out.kind = MoovSampleKind::Mjpeg;
        out.recognized = videoHandler;
    } else if (std::memcmp(entry, "gpmd", 4) == 0) {
        out.kind = MoovSampleKind::Devc;
        out.recognized = true;
    } else if (std::memcmp(entry, "rtmd", 4) == 0) {
        out.kind = MoovSampleKind::Rtmd;
        out.recognized = true;
    } else if (std::memcmp(entry, "djmd", 4) == 0) {
        out.kind = MoovSampleKind::Djmd;
        out.recognized = true;
    } else if (std::memcmp(entry, "mp4a", 4) == 0 && soundHandler) {
        out.kind = MoovSampleKind::Aac;
        out.recognized = true;
        out.audio = true;
    } else if (isLpcmFourcc(entry) && soundHandler) {
        out.kind = MoovSampleKind::Lpcm;
        out.recognized = true;
        out.audio = true;
    }
    out.video = videoHandler && out.recognized &&
        (out.kind == MoovSampleKind::Avc || out.kind == MoovSampleKind::Hevc ||
         out.kind == MoovSampleKind::Av1 || out.kind == MoovSampleKind::ProRes ||
         out.kind == MoovSampleKind::Mjpeg);

    ChildBox table;
    bool haveChunks = false;
    if (findChildBox(data, stbl.payload, stblEnd, "stco", table)) {
        haveChunks = parseChunkOffsets(data, table, false, out.chunks);
    } else if (findChildBox(data, stbl.payload, stblEnd, "co64", table)) {
        haveChunks = parseChunkOffsets(data, table, true, out.chunks);
    }
    if (!haveChunks) return false;
    const bool chunkedLpcm = (out.kind == MoovSampleKind::Lpcm);
    if (!findChildBox(data, stbl.payload, stblEnd, "stsz", table) ||
        !parseSampleSizes(data, table, out.sizes, out.constantSampleSize, out.totalSampleCount, chunkedLpcm)) {
        return false;
    }
    if (!findChildBox(data, stbl.payload, stblEnd, "stsc", table) || !parseStsc(data, table, out.stsc)) return false;
    if (findChildBox(data, stbl.payload, stblEnd, "stss", table) && !parseSyncSamples(data, table, out.syncSamples)) return false;
    if (findChildBox(data, stbl.payload, stblEnd, "stts", table) && table.len >= 16) {
        const uint32_t count = rdBe32(data + table.payload + 4);
        if (count > 0) out.sampleDelta = rdBe32(data + table.payload + 12);
    }
    if (out.video && findChildBox(data, stbl.payload, stblEnd, "ctts", table)) {
        parseCttsOffsets(data, table, out.sizes.size(), out.ctsOffsets);
    }
    return true;
}

// Expand stco/co64 + stsc + stsz into absolute file offsets. Constant-size
// LPCM audio tracks expand at chunk granularity (one MoovSample per chunk).
bool expandTrackSamples(const ParsedTrackTables& tr, std::vector<std::pair<uint64_t, uint32_t>>& out) {
    if (tr.chunks.empty()) return false;
    if (tr.kind == MoovSampleKind::Lpcm && tr.constantSampleSize > 0) {
        out.reserve(tr.chunks.size());
        size_t stscIndex = 0;
        uint64_t samplesSeen = 0;
        for (size_t chunkIndex = 0; chunkIndex < tr.chunks.size(); ++chunkIndex) {
            const uint32_t chunkNo = static_cast<uint32_t>(chunkIndex + 1);
            while (stscIndex + 1 < tr.stsc.size() && tr.stsc[stscIndex + 1].firstChunk <= chunkNo) ++stscIndex;
            if (tr.stsc[stscIndex].firstChunk > chunkNo) return false;
            const uint32_t spc = tr.stsc[stscIndex].samplesPerChunk;
            const uint64_t chunkBytes = static_cast<uint64_t>(spc) * tr.constantSampleSize;
            if (chunkBytes == 0 || chunkBytes > (64ull << 20)) return false;
            const uint64_t at = tr.chunks[chunkIndex];
            if (UINT64_MAX - at < chunkBytes) return false;
            out.emplace_back(at, static_cast<uint32_t>(chunkBytes));
            samplesSeen += spc;
        }
        (void)samplesSeen;
        return !out.empty();
    }

    if (tr.sizes.size() > 2000000) return false;
    out.reserve(tr.sizes.size());
    size_t sampleIndex = 0;
    size_t stscIndex = 0;
    for (size_t chunkIndex = 0; chunkIndex < tr.chunks.size(); ++chunkIndex) {
        const uint32_t chunkNo = static_cast<uint32_t>(chunkIndex + 1);
        while (stscIndex + 1 < tr.stsc.size() && tr.stsc[stscIndex + 1].firstChunk <= chunkNo) ++stscIndex;
        if (tr.stsc[stscIndex].firstChunk > chunkNo) return false;
        const uint32_t samplesPerChunk = tr.stsc[stscIndex].samplesPerChunk;
        if (samplesPerChunk > tr.sizes.size() - sampleIndex) {
            if (sampleIndex == tr.sizes.size()) break;
            return false;
        }
        uint64_t at = tr.chunks[chunkIndex];
        for (uint32_t j = 0; j < samplesPerChunk; ++j) {
            const uint32_t sz = tr.sizes[sampleIndex++];
            if (sz == 0) return false;
            out.push_back(std::make_pair(at, sz));
            if (UINT64_MAX - at < sz) return false;
            at += sz;
        }
    }
    return sampleIndex == tr.sizes.size() && !out.empty();
}

bool sampleStartValid(MoovSampleKind kind, const uint8_t* p, size_t available, uint32_t sampleSize) {
    if (kind == MoovSampleKind::Devc) {
        return available >= 4 && sampleSize >= 4 && std::memcmp(p, "DEVC", 4) == 0;
    }
    if (kind == MoovSampleKind::Djmd) {
        return available >= 4 && sampleSize >= 4 &&
            (std::memcmp(p, "djmd", 4) == 0 || (available >= 8 && std::memcmp(p + 4, "djmd", 4) == 0));
    }
    if (kind == MoovSampleKind::Rtmd) {
        return available >= 4 && sampleSize >= 4 &&
            (std::memcmp(p, "rtmd", 4) == 0 ||
             (p[0] == 0x06 && p[1] == 0x0E && p[2] == 0x2B && p[3] == 0x34) ||
             (available >= 8 && std::memcmp(p + 4, "rtmd", 4) == 0));
    }
    if (kind == MoovSampleKind::ProRes) {
        if (available < 8 || sampleSize < 48) return false;
        return std::memcmp(p + 4, "icpf", 4) == 0 && rdBe32(p) == sampleSize;
    }
    if (kind == MoovSampleKind::Mjpeg) {
        return available >= 3 && sampleSize >= 16 && p[0] == 0xFF && p[1] == 0xD8 && p[2] == 0xFF;
    }
    if (kind == MoovSampleKind::Av1) {
        uint8_t obuType = 0;
        uint64_t total = 0;
        size_t payOff = 0;
        return parseAv1ObuHeader(p, available, obuType, total, payOff) && total <= sampleSize;
    }
    const size_t needed = (kind == MoovSampleKind::Avc) ? 5u : 6u;
    if (available < needed) return false;
    const uint32_t len = rdBe32(p);
    if (len == 0 || len > (64u << 20) || static_cast<uint64_t>(len) + 4 > sampleSize) return false;
    if (kind == MoovSampleKind::Avc) {
        const uint8_t hdr = p[4];
        const uint8_t type = hdr & 0x1F;
        return (hdr & 0x80) == 0 && type >= 1 && type <= 23;
    }
    const uint8_t type = (p[4] >> 1) & 0x3F;
    return (p[4] & 0x80) == 0 && (p[5] & 0x07) != 0 && type <= 40;
}

} // namespace

bool parseMoovSampleIndex(const uint8_t* data, size_t size, MoovSampleIndex& out) {
    out = MoovSampleIndex{};
    if (!data || size < 64) return false;
    ChildBox moov;
    if (!findChildBox(data, 0, size, "moov", moov)) return false;
    if (!harvestReferenceProfile(data, size, out.profile)) return false;
    const size_t moovEnd = moov.payload + static_cast<size_t>(moov.len);

    uint64_t mediaEnd = 0;
    uint32_t videoDelta = 0;
    std::vector<MoovSample> samples;
    size_t pos = moov.payload;
    while (pos + 8 <= moovEnd) {
        ChildBox trak;
        if (!findChildBox(data, pos, moovEnd, "trak", trak)) break;
        const size_t trakEnd = trak.payload + static_cast<size_t>(trak.len);
        pos = trakEnd;

        ParsedTrackTables tr;
        if (!parseTrackTables(data, trak, tr)) continue;
        std::vector<std::pair<uint64_t, uint32_t>> expanded;
        if (!expandTrackSamples(tr, expanded)) continue;
        for (const auto& s : expanded) {
            if (UINT64_MAX - s.first < s.second) return false;
            mediaEnd = std::max<uint64_t>(mediaEnd, s.first + s.second);
        }
        if (!tr.recognized) continue;
        const bool matchesProfile =
            (tr.kind == MoovSampleKind::Avc && out.profile.codec == CodecProfile::Avc) ||
            (tr.kind == MoovSampleKind::Hevc && out.profile.codec == CodecProfile::Hevc) ||
            (tr.kind == MoovSampleKind::Av1 && out.profile.codec == CodecProfile::Av1) ||
            (tr.kind == MoovSampleKind::ProRes && out.profile.codec == CodecProfile::ProRes) ||
            (tr.kind == MoovSampleKind::Mjpeg && out.profile.codec == CodecProfile::Mjpeg) ||
            tr.kind == MoovSampleKind::Devc ||
            tr.kind == MoovSampleKind::Rtmd ||
            tr.kind == MoovSampleKind::Djmd ||
            tr.kind == MoovSampleKind::Aac ||
            tr.kind == MoovSampleKind::Lpcm;
        if (!matchesProfile) continue;
        if (tr.video && tr.sampleDelta != 0) videoDelta = tr.sampleDelta;
        for (uint32_t sampleNo = 1; sampleNo <= expanded.size(); ++sampleNo) {
            const auto& s = expanded[sampleNo - 1];
            MoovSample ms;
            ms.offset = s.first;
            ms.size = s.second;
            ms.kind = tr.kind;
            if (!tr.video) {
                ms.keyframe = false;
            } else if (tr.syncSamples.empty()) {
                ms.keyframe = true; // ISO BMFF: absent stss means all samples are sync samples
            } else {
                ms.keyframe = std::binary_search(tr.syncSamples.begin(), tr.syncSamples.end(), sampleNo);
            }
            if (tr.video && (sampleNo - 1) < tr.ctsOffsets.size()) {
                ms.ctsOffset = tr.ctsOffsets[sampleNo - 1];
            }
            samples.push_back(ms);
        }
    }
    if (samples.empty() || mediaEnd == 0 || mediaEnd > (1ull << 36)) return false;
    bool hasVideo = false;
    for (const auto& s : samples) {
        if (s.kind == MoovSampleKind::Avc || s.kind == MoovSampleKind::Hevc ||
            s.kind == MoovSampleKind::Av1 || s.kind == MoovSampleKind::ProRes ||
            s.kind == MoovSampleKind::Mjpeg) {
            hasVideo = true;
            break;
        }
    }
    if (!hasVideo) return false;
    std::sort(samples.begin(), samples.end(), [](const MoovSample& a, const MoovSample& b) {
        return a.offset < b.offset;
    });
    out.mediaEnd = mediaEnd;
    out.samples = std::move(samples);
    if (videoDelta != 0) out.profile.frameDuration = videoDelta;
    return true;
}

MoovClusterWalker::MoovClusterWalker(const MoovSampleIndex& index, uint32_t clusterSize)
    : clusterSize_(clusterSize) {
    if (clusterSize_ == 0 || index.mediaEnd == 0) return;
    clusterCount_ = (index.mediaEnd + clusterSize_ - 1) / clusterSize_;
    if (clusterCount_ == 0 || clusterCount_ > 1000000) {
        clusterCount_ = 0;
        return;
    }
    anchors_.resize(static_cast<size_t>(clusterCount_));
    for (const auto& s : index.samples) {
        if (s.size == 0 || s.offset >= index.mediaEnd) continue;
        const uint64_t cluster = s.offset / clusterSize_;
        if (cluster >= clusterCount_) continue;
        Anchor a;
        a.offset = s.offset;
        a.size = s.size;
        a.kind = s.kind;
        anchors_[static_cast<size_t>(cluster)].push_back(a);
    }
}

MoovClusterValidation MoovClusterWalker::check(uint64_t logicalCluster, const uint8_t* data, size_t size) const {
    if (!data || logicalCluster >= clusterCount_ || clusterSize_ == 0) return MoovClusterValidation::Bad;
    const auto& anchors = anchors_[static_cast<size_t>(logicalCluster)];
    if (anchors.empty()) return MoovClusterValidation::Unknown;
    const uint64_t base = logicalCluster * clusterSize_;
    bool valid = false;
    bool unvalidated = false;
    for (const auto& a : anchors) {
        if (a.offset < base || a.offset >= base + clusterSize_) continue;
        const uint64_t rel64 = a.offset - base;
        if (rel64 >= size) return MoovClusterValidation::Bad;
        // Raw AAC / LPCM audio payloads have no fixed framing header; do not
        // condemn a cluster or fabricate certainty solely from audio sample bytes.
        if (a.kind == MoovSampleKind::Aac || a.kind == MoovSampleKind::Lpcm) {
            unvalidated = true;
            continue;
        }
        const size_t rel = static_cast<size_t>(rel64);
        size_t needed = 6;
        if (a.kind == MoovSampleKind::Devc || a.kind == MoovSampleKind::Djmd ||
            a.kind == MoovSampleKind::Rtmd) needed = 4;
        else if (a.kind == MoovSampleKind::Avc) needed = 5;
        else if (a.kind == MoovSampleKind::Mjpeg || a.kind == MoovSampleKind::Av1) needed = 3;
        else if (a.kind == MoovSampleKind::ProRes) needed = 8;
        if (rel + needed > size) {
            unvalidated = true;
            continue;
        }
        if (!sampleStartValid(a.kind, data + rel, size - rel, a.size)) return MoovClusterValidation::Bad;
        valid = true;
    }
    if (valid) return MoovClusterValidation::Ok;
    (void)unvalidated; // a boundary too close to the cluster end or audio-only anchor is deferred
    return MoovClusterValidation::Unknown;
}

int64_t MoovClusterWalker::findMatchingLogicalCluster(const uint8_t* data, size_t size,
                                                      uint64_t startHint) const {
    if (!data || clusterCount_ == 0 || clusterSize_ == 0) return -1;
    const uint64_t start = startHint % clusterCount_;
    for (uint64_t step = 0; step < clusterCount_; ++step) {
        const uint64_t cand = (start + step) % clusterCount_;
        if (check(cand, data, size) == MoovClusterValidation::Ok) {
            return static_cast<int64_t>(cand);
        }
    }
    return -1;
}

MoovClusterWalker::WrapAroundWalkResult MoovClusterWalker::walkWrapAround(
    uint64_t startPhysCluster,
    uint64_t totalPhysClusters,
    const std::function<size_t(uint64_t physCluster, uint8_t* dst, size_t want)>& readCluster,
    uint64_t maxProbeClusters) const {
    WrapAroundWalkResult res;
    if (clusterSize_ == 0 || clusterCount_ == 0 || totalPhysClusters == 0 ||
        startPhysCluster >= totalPhysClusters || !readCluster) {
        return res;
    }

    std::vector<uint8_t> buf(clusterSize_);
    const size_t got0 = readCluster(startPhysCluster, buf.data(), clusterSize_);
    if (got0 == 0) return res;
    const auto v0 = check(0, buf.data(), got0);
    if (v0 == MoovClusterValidation::Bad) return res;

    std::vector<uint8_t> quality;
    std::vector<bool> used(static_cast<size_t>(std::min<uint64_t>(totalPhysClusters, 2000000ull)), false);
    auto markUsed = [&](uint64_t p) { if (p < used.size()) used[static_cast<size_t>(p)] = true; };
    auto isUsed = [&](uint64_t p) -> bool { return p < used.size() && used[static_cast<size_t>(p)]; };

    res.physicalClusters.push_back(startPhysCluster);
    quality.push_back(v0 == MoovClusterValidation::Ok ? 1 : 2);
    markUsed(startPhysCluster);

    const uint64_t maxRevolutions = std::min<uint64_t>(clusterCount_, 8ull);
    const uint64_t defaultLimit = std::min<uint64_t>(
        totalPhysClusters * maxRevolutions,
        clusterCount_ * 8ull + 512ull);
    const uint64_t probeLimit = (maxProbeClusters > 0) ? maxProbeClusters : defaultLimit;

    // Circular physical cursor: walks forward to totalPhysClusters-1, wraps to 0,
    // and resets miss counter on each match so out-of-order wrapped clusters resolve too.
    uint64_t cursor = (startPhysCluster + 1ull) % totalPhysClusters;
    uint64_t probed = 0;
    uint64_t missesSinceMatch = 0;

    while (res.physicalClusters.size() < clusterCount_ &&
           probed < probeLimit &&
           missesSinceMatch < totalPhysClusters) {
        const uint64_t phys = cursor;
        cursor = (cursor + 1ull) % totalPhysClusters;
        ++probed;
        ++missesSinceMatch;
        if (isUsed(phys)) continue;

        const size_t got = readCluster(phys, buf.data(), clusterSize_);
        if (got == 0) continue;
        // Skip JPEG photo-burst clusters interleaved between video runs.
        if (got >= 3 && buf[0] == 0xFF && buf[1] == 0xD8 && buf[2] == 0xFF) continue;

        const uint64_t logical = res.physicalClusters.size();
        const auto val = check(logical, buf.data(), got);
        if (val == MoovClusterValidation::Ok) {
            res.physicalClusters.push_back(phys);
            quality.push_back(1);
            markUsed(phys);
            if (phys < startPhysCluster) ++res.wrappedCount;
            missesSinceMatch = 0;
            continue;
        }
        if (val == MoovClusterValidation::Unknown) {
            res.physicalClusters.push_back(phys);
            quality.push_back(2);
            markUsed(phys);
            if (phys < startPhysCluster) ++res.wrappedCount;
            missesSinceMatch = 0;
            continue;
        }

        // Trailing-unknown eviction: if an earlier tentative unknown cluster was
        // actually foreign data, evict it and accept this anchor-validated cluster.
        size_t trailingUnknown = 0;
        for (auto it = quality.rbegin(); it != quality.rend() && *it == 2; ++it) ++trailingUnknown;
        if (trailingUnknown > 0 && !res.physicalClusters.empty()) {
            const uint64_t shiftedLogical = res.physicalClusters.size() - 1;
            if (check(shiftedLogical, buf.data(), got) == MoovClusterValidation::Ok) {
                const size_t evictAt = res.physicalClusters.size() - trailingUnknown;
                const uint64_t evictedPhys = res.physicalClusters[evictAt];
                if (evictedPhys < startPhysCluster && res.wrappedCount > 0) --res.wrappedCount;
                res.physicalClusters.erase(res.physicalClusters.begin() + static_cast<std::ptrdiff_t>(evictAt));
                quality.erase(quality.begin() + static_cast<std::ptrdiff_t>(evictAt));
                res.physicalClusters.push_back(phys);
                quality.push_back(1);
                markUsed(phys);
                if (phys < startPhysCluster) ++res.wrappedCount;
                missesSinceMatch = 0;
            }
        }
    }

    res.complete = (res.physicalClusters.size() == clusterCount_);
    for (uint8_t q : quality) {
        if (q == 1) ++res.anchored;
    }
    return res;
}

ReconstructionOutcome analyzeMoovSampleIndex(const MoovSampleIndex& index, uint64_t payloadOff) {
    ReconstructionOutcome empty;
    if (index.mediaEnd <= payloadOff || index.profile.width == 0 || index.profile.height == 0) return empty;
    MoovSampleKind wanted = MoovSampleKind::Avc;
    switch (index.profile.codec) {
        case CodecProfile::Avc:    wanted = MoovSampleKind::Avc; break;
        case CodecProfile::Hevc:   wanted = MoovSampleKind::Hevc; break;
        case CodecProfile::Av1:    wanted = MoovSampleKind::Av1; break;
        case CodecProfile::ProRes: wanted = MoovSampleKind::ProRes; break;
        case CodecProfile::Mjpeg:  wanted = MoovSampleKind::Mjpeg; break;
    }
    std::vector<VideoFrame> frames;
    for (const auto& s : index.samples) {
        if (s.offset < payloadOff || s.size == 0 || s.offset + s.size > index.mediaEnd) continue;
        if (s.kind == wanted) {
            VideoFrame f;
            f.offset = s.offset - payloadOff;
            f.length = s.size;
            f.keyframe = s.keyframe;
            f.track = 0;
            f.ctsOffset = s.ctsOffset;
            frames.push_back(f);
        } else if (s.kind == MoovSampleKind::Aac) {
            VideoFrame f;
            f.offset = s.offset - payloadOff;
            f.length = s.size;
            f.keyframe = false;
            f.track = 1;
            f.rawAac = true;
            frames.push_back(f);
        } else if (s.kind == MoovSampleKind::Lpcm) {
            VideoFrame f;
            f.offset = s.offset - payloadOff;
            f.length = s.size;
            f.keyframe = false;
            f.track = 2;
            frames.push_back(f);
        }
    }
    return makeReconstructionOutcome(index.profile, frames);
}


// HEVC variant of analyzeAvcMdatPayload: same shape, different NAL layout.
ReconstructionOutcome analyzeHevcMdatPayload(const uint8_t* payload, size_t size, const CodecProfile* ref) {
    ReconstructionOutcome out;
    if (!payload || size < 32) return out;

    const CameraProfile camProfile = detectCameraProfile(payload, size);
    (void)camProfile;

    const auto walk = walkHevcStream(payload, size, true, ref, true);
    if (walk.frames.empty()) return out;

    // Harvest inline VPS/SPS/PPS (length-prefixed) for the codec profile.
    std::vector<uint8_t> paramNals;
    bool sawVps = false, sawSps = false, sawPps = false;
    size_t off = 0;
    while (off + 6 <= size && off < (1u << 20)) {
        const uint32_t len = rdBe32(payload + off);
        if (len == 0 || len > size - off - 4) break;
        const uint8_t type = (payload[off + 4] >> 1) & 0x3F;
        if (type <= 21) break; // first VCL ends the parameter region
        if (type == 32) sawVps = true;
        if (type == 33) sawSps = true;
        if (type == 34) sawPps = true;
        if (type == 32 || type == 33 || type == 34) {
            paramNals.insert(paramNals.end(), payload + off, payload + off + 4 + len);
        }
        off += 4 + len;
    }
    const bool inlineOk = sawVps && sawSps && sawPps;
    const bool useRef = !inlineOk && ref && ref->codec == CodecProfile::Hevc && !ref->spsPps.empty();
    if ((!inlineOk && !useRef)) return out;

    CodecProfile profile;
    profile.codec = CodecProfile::Hevc;
    if (useRef) {
        profile = *ref;
        profile.codec = CodecProfile::Hevc;
    } else {
        profile.width = 1920;
        profile.height = 1080;
        profile.timescale = 90000;
        profile.frameDuration = 3000;
        profile.spsPps = paramNals;
        copyAudioDonorProfile(ref, profile);
        HevcSpsInfo spsInfo;
        if (extractFirstHevcSpsInfo(paramNals, spsInfo)) {
            profile.width = spsInfo.width;
            profile.height = spsInfo.height;
            if (spsInfo.hasTiming) {
                profile.timescale = spsInfo.timescale;
                profile.frameDuration = spsInfo.frameDuration;
            }
        }
    }
    if (profile.width == 0 || profile.height == 0) return out;

    std::vector<uint8_t> hvcC;
    if (!buildHvcC(profile.spsPps, hvcC)) return out;
    auto frames = walk.frames;
    populateHevcCtsOffsets(payload, size, profile, frames);
    return makeReconstructionOutcome(profile, frames);
}

ReconstructionOutcome analyzeProResMdatPayload(const uint8_t* payload, size_t size, const CodecProfile* ref) {
    ReconstructionOutcome out;
    if (!payload || size < 48) return out;
    std::vector<VideoFrame> frames;
    uint32_t width = 0, height = 0;
    size_t off = 0;
    while (off + 28 <= size) {
        const uint32_t frameSize = rdBe32(payload + off);
        if (frameSize < 48 || frameSize > (64u << 20) || off + frameSize > size) break;
        if (std::memcmp(payload + off + 4, "icpf", 4) != 0) break;
        const uint16_t hdrSize = static_cast<uint16_t>((payload[off + 8] << 8) | payload[off + 9]);
        if (hdrSize < 20 || hdrSize >= frameSize) break;
        const uint16_t w = static_cast<uint16_t>((payload[off + 16] << 8) | payload[off + 17]);
        const uint16_t h = static_cast<uint16_t>((payload[off + 18] << 8) | payload[off + 19]);
        if (w < 16 || h < 16 || w > 16384 || h > 16384) break;
        if (width == 0) { width = w; height = h; }
        VideoFrame vf;
        vf.offset = off;
        vf.length = frameSize;
        vf.keyframe = true;
        vf.track = 0;
        frames.push_back(vf);
        off += frameSize;
    }
    if (frames.empty() || width == 0 || height == 0) return out;
    CodecProfile profile;
    profile.codec = CodecProfile::ProRes;
    profile.width = width;
    profile.height = height;
    profile.timescale = (ref && ref->timescale > 0) ? ref->timescale : 90000u;
    profile.frameDuration = (ref && ref->frameDuration > 0) ? ref->frameDuration : 3000u;
    if (ref && ref->codec == CodecProfile::ProRes && ref->proresFourcc.size() == 4) {
        profile.proresFourcc = ref->proresFourcc;
    }
    return makeReconstructionOutcome(profile, frames);
}

ReconstructionOutcome analyzeMjpegMdatPayload(const uint8_t* payload, size_t size, const CodecProfile* ref) {
    ReconstructionOutcome out;
    if (!payload || size < 64) return out;
    if (payload[0] != 0xFF || payload[1] != 0xD8) return out;
    std::vector<VideoFrame> frames;
    uint32_t width = 0, height = 0;
    size_t off = 0;
    while (off + 4 <= size) {
        if (payload[off] != 0xFF || payload[off + 1] != 0xD8) break;
        size_t pos = off + 2;
        bool sawSos = false;
        size_t frameEnd = 0;
        while (pos + 2 <= size) {
            if (!sawSos) {
                if (payload[pos] != 0xFF) break;
                const uint8_t m = payload[pos + 1];
                if (m == 0xFF || m == 0x00) { ++pos; continue; }
                if (m == 0xD9) { frameEnd = pos + 2; break; }
                if (pos + 4 > size) break;
                const uint16_t segLen = static_cast<uint16_t>((payload[pos + 2] << 8) | payload[pos + 3]);
                if (segLen < 2 || pos + 2 + segLen > size) break;
                if ((m == 0xC0 || m == 0xC2) && segLen >= 7 && width == 0) {
                    height = static_cast<uint16_t>((payload[pos + 5] << 8) | payload[pos + 6]);
                    width  = static_cast<uint16_t>((payload[pos + 7] << 8) | payload[pos + 8]);
                }
                if (m == 0xDA) sawSos = true;
                pos += 2 + segLen;
            } else {
                if (payload[pos] == 0xFF && payload[pos + 1] == 0xD9) {
                    frameEnd = pos + 2;
                    break;
                }
                ++pos;
            }
        }
        if (frameEnd <= off || frameEnd - off > (32u << 20)) break;
        VideoFrame vf;
        vf.offset = off;
        vf.length = static_cast<uint32_t>(frameEnd - off);
        vf.keyframe = true;
        vf.track = 0;
        frames.push_back(vf);
        off = frameEnd;
        while (off < size && payload[off] == 0x00) ++off;
    }
    if (frames.size() < 2 || width == 0 || height == 0) return out;
    CodecProfile profile;
    profile.codec = CodecProfile::Mjpeg;
    profile.width = width;
    profile.height = height;
    profile.timescale = (ref && ref->timescale > 0) ? ref->timescale : 90000u;
    profile.frameDuration = (ref && ref->frameDuration > 0) ? ref->frameDuration : 3000u;
    return makeReconstructionOutcome(profile, frames);
}

ReconstructionOutcome analyzeVideoMdatStreaming(
    uint64_t mdatPayloadLen, bool hevc, const CodecProfile* ref,
    const std::function<size_t(uint64_t relOff, uint8_t* dst, size_t want)>& readAt) {
    ReconstructionOutcome out;
    if (mdatPayloadLen < 32 || !readAt) return out;
    constexpr uint64_t kMaxStream = 64ull << 30; // 64 GiB streaming limit (co64 + v1 timing)
    constexpr size_t kWindow = 16u << 20;
    const uint64_t limit = std::min<uint64_t>(mdatPayloadLen, kMaxStream);

    const size_t firstWant = static_cast<size_t>(std::min<uint64_t>(limit, kWindow));
    std::vector<uint8_t> win(firstWant);
    const size_t firstGot = readAt(0, win.data(), firstWant);
    if (firstGot < 32) return out;
    win.resize(firstGot);

    const CameraProfile camProfile = detectCameraProfile(win.data(), win.size());
    (void)camProfile;

    // ProRes streaming fast-path (MOV icpf atoms across >4 GiB recordings up to 64 GiB).
    if (!hevc && win.size() >= 28 && std::memcmp(win.data() + 4, "icpf", 4) == 0) {
        CodecProfile p;
        p.codec = CodecProfile::ProRes;
        p.timescale = (ref && ref->timescale > 0) ? ref->timescale : 90000u;
        p.frameDuration = (ref && ref->frameDuration > 0) ? ref->frameDuration : 3000u;
        if (ref && ref->codec == CodecProfile::ProRes && ref->proresFourcc.size() == 4) {
            p.proresFourcc = ref->proresFourcc;
        }
        std::vector<VideoFrame> frames;
        uint64_t pos = 0;
        uint8_t hdr[28]{};
        while (pos + 28 <= limit) {
            if (readAt(pos, hdr, sizeof(hdr)) < sizeof(hdr)) break;
            const uint32_t fsz = rdBe32(hdr);
            if (fsz < 48 || fsz > (64u << 20) || pos + fsz > limit) break;
            if (std::memcmp(hdr + 4, "icpf", 4) != 0) break;
            const uint16_t wPx = static_cast<uint16_t>((hdr[16] << 8) | hdr[17]);
            const uint16_t hPx = static_cast<uint16_t>((hdr[18] << 8) | hdr[19]);
            if (wPx < 16 || hPx < 16 || wPx > 16384 || hPx > 16384) break;
            if (p.width == 0) { p.width = wPx; p.height = hPx; }
            frames.push_back({pos, fsz, true, 0});
            pos += fsz;
        }
        if (frames.size() >= 2 && p.width > 0 && p.height > 0) {
            return makeReconstructionOutcome(p, frames);
        }
    }

    // MJPEG full multi-window streaming path (back-to-back SOI..EOI frames up to 64 GiB).
    if (!hevc && win.size() >= 64 && win[0] == 0xFF && win[1] == 0xD8) {
        std::vector<VideoFrame> mjpegFrames;
        uint32_t mjpegW = 0, mjpegH = 0;
        uint64_t baseOff = 0;
        while (baseOff < limit) {
            if (baseOff > 0) {
                const size_t want = static_cast<size_t>(std::min<uint64_t>(limit - baseOff, kWindow));
                win.resize(want);
                const size_t got = readAt(baseOff, win.data(), want);
                if (got < 4) break;
                win.resize(got);
            }
            size_t off = 0;
            while (off < win.size() && win[off] == 0x00) ++off;
            size_t parsedInWin = 0;
            while (off + 4 <= win.size()) {
                if (win[off] != 0xFF || win[off + 1] != 0xD8) break;
                size_t pos = off + 2;
                bool sawSos = false;
                size_t frameEnd = 0;
                while (pos + 2 <= win.size()) {
                    if (!sawSos) {
                        if (win[pos] != 0xFF) break;
                        const uint8_t m = win[pos + 1];
                        if (m == 0xFF || m == 0x00) { ++pos; continue; }
                        if (m == 0xD9) { frameEnd = pos + 2; break; }
                        if (pos + 4 > win.size()) break;
                        const uint16_t segLen = static_cast<uint16_t>((win[pos + 2] << 8) | win[pos + 3]);
                        if (segLen < 2 || pos + 2 + segLen > win.size()) break;
                        if ((m == 0xC0 || m == 0xC2) && segLen >= 7 && mjpegW == 0) {
                            mjpegH = static_cast<uint16_t>((win[pos + 5] << 8) | win[pos + 6]);
                            mjpegW = static_cast<uint16_t>((win[pos + 7] << 8) | win[pos + 8]);
                        }
                        if (m == 0xDA) sawSos = true;
                        pos += 2 + segLen;
                    } else {
                        if (win[pos] == 0xFF && win[pos + 1] == 0xD9) {
                            frameEnd = pos + 2;
                            break;
                        }
                        ++pos;
                    }
                }
                if (frameEnd <= off || frameEnd - off > (32u << 20)) break;
                VideoFrame vf;
                vf.offset = baseOff + off;
                vf.length = static_cast<uint32_t>(frameEnd - off);
                vf.keyframe = true;
                vf.track = 0;
                mjpegFrames.push_back(vf);
                off = frameEnd;
                while (off < win.size() && win[off] == 0x00) ++off;
                ++parsedInWin;
            }
            if (parsedInWin == 0 || off == 0) break;
            baseOff += off;
            if (baseOff >= limit) break;
        }
        if (mjpegFrames.size() >= 2 && mjpegW > 0 && mjpegH > 0) {
            CodecProfile p;
            p.codec = CodecProfile::Mjpeg;
            p.width = mjpegW;
            p.height = mjpegH;
            p.timescale = (ref && ref->timescale > 0) ? ref->timescale : 90000u;
            p.frameDuration = (ref && ref->frameDuration > 0) ? ref->frameDuration : 3000u;
            return makeReconstructionOutcome(p, mjpegFrames);
        }
    }

    CodecProfile profile;
    profile.codec = hevc ? CodecProfile::Hevc : CodecProfile::Avc;
    if (ref && ref->codec == profile.codec && !ref->spsPps.empty() && ref->width > 0 && ref->height > 0) {
        profile = *ref;
    } else {
        std::vector<uint8_t> params;
        size_t pOff = 0;
        bool sawSps = false, sawPps = false, sawVps = !hevc;
        while (pOff + 6 <= win.size() && pOff < (1u << 20)) {
            const uint32_t len = rdBe32(win.data() + pOff);
            if (len == 0 || len > win.size() - pOff - 4) break;
            if (hevc) {
                const uint8_t t = (win[pOff + 4] >> 1) & 0x3F;
                if (t <= 21) break;
                if (t == 32) sawVps = true;
                if (t == 33) sawSps = true;
                if (t == 34) sawPps = true;
                if (t == 32 || t == 33 || t == 34) {
                    params.insert(params.end(), win.begin() + static_cast<ptrdiff_t>(pOff),
                                  win.begin() + static_cast<ptrdiff_t>(pOff + 4 + len));
                }
            } else {
                const uint8_t t = win[pOff + 4] & 0x1F;
                if (t == 1 || t == 5) break;
                if (t == 7) sawSps = true;
                if (t == 8) sawPps = true;
                if (t == 7 || t == 8) {
                    params.insert(params.end(), win.begin() + static_cast<ptrdiff_t>(pOff),
                                  win.begin() + static_cast<ptrdiff_t>(pOff + 4 + len));
                }
            }
            pOff += 4 + len;
        }
        if (!sawVps || !sawSps || !sawPps) return out;
        profile.spsPps = std::move(params);
        profile.width = 1920;
        profile.height = 1080;
        profile.timescale = 90000;
        profile.frameDuration = 3000;
        copyAudioDonorProfile(ref, profile);
        if (hevc) {
            HevcSpsInfo spsInfo;
            if (extractFirstHevcSpsInfo(profile.spsPps, spsInfo)) {
                profile.width = spsInfo.width;
                profile.height = spsInfo.height;
                if (spsInfo.hasTiming) {
                    profile.timescale = spsInfo.timescale;
                    profile.frameDuration = spsInfo.frameDuration;
                }
            }
        } else {
            AvcSpsInfo spsInfo;
            if (extractFirstAvcSpsInfo(profile.spsPps, spsInfo)) {
                profile.width = spsInfo.width;
                profile.height = spsInfo.height;
                if (spsInfo.hasTiming) {
                    profile.timescale = spsInfo.timescale;
                    profile.frameDuration = spsInfo.frameDuration;
                }
            }
        }
        if (profile.width == 0 || profile.height == 0) return out;
    }

    std::vector<uint8_t> cfgCheck;
    if (hevc ? !buildHvcC(profile.spsPps, cfgCheck) : !buildAvcC(profile.spsPps, cfgCheck)) return out;

    std::vector<VideoFrame> allFrames;
    uint64_t baseOff = 0;
    while (baseOff < limit) {
        if (baseOff > 0) {
            const size_t want = static_cast<size_t>(std::min<uint64_t>(limit - baseOff, kWindow));
            win.resize(want);
            const size_t got = readAt(baseOff, win.data(), want);
            if (got < 8) break;
            win.resize(got);
        }
        const bool isLast = (baseOff + win.size() >= limit);
        const auto walk = hevc ? walkHevcStream(win.data(), win.size(), isLast, &profile, true)
                               : walkAvcStream(win.data(), win.size(), isLast, &profile, true);
        if (walk.frames.empty()) break;
        for (const auto& f : walk.frames) {
            VideoFrame shifted = f;
            shifted.offset += baseOff;
            allFrames.push_back(shifted);
        }
        const auto& last = walk.frames.back();
        const uint64_t advance = last.offset + last.length;
        if (advance == 0) break;
        baseOff += advance;
        if (isLast) break;
    }
    return makeReconstructionOutcome(profile, allFrames);
}

CameraProfile detectCameraProfile(const uint8_t* data, size_t size) {
    if (!data || size < 16) return CameraProfile::Generic;
    auto hasTag = [&](const char* tag, size_t tagLen) {
        if (size < tagLen) return false;
        const size_t scanMax = std::min<size_t>(size, 65536u);
        for (size_t i = 0; i + tagLen <= scanMax; ++i) {
            if (std::memcmp(data + i, tag, tagLen) == 0) return true;
        }
        return false;
    };
    static constexpr uint8_t kInsta360Magic[16] = {
        0x8d, 0xb4, 0x2d, 0x69, 0x4c, 0xcc, 0x41, 0x87,
        0x90, 0xed, 0xff, 0x43, 0x9f, 0xe0, 0x26, 0xbf
    };
    if (size >= 16) {
        const size_t tailOff = (size > 4096) ? (size - 4096) : 0;
        for (size_t i = tailOff; i + 16 <= size; ++i) {
            if (std::memcmp(data + i, kInsta360Magic, 16) == 0) return CameraProfile::Insta360Insv;
        }
    }
    if (hasTag("XAVC", 4) || hasTag("rtmd", 4)) return CameraProfile::SonyXavc;
    if (hasTag("crx ", 4) || hasTag("CMP1", 4) || hasTag("CNTH", 4) || hasTag("CANON", 5)) return CameraProfile::CanonCrm;
    if (hasTag("gpmd", 4) || hasTag("DEVC", 4) || hasTag("GoPro", 5)) return CameraProfile::GoPro;
    if (hasTag("djmd", 4) || hasTag("DJI.", 4)) return CameraProfile::Dji;
    if (hasTag("insv", 4)) return CameraProfile::Insta360Insv;
    return CameraProfile::Generic;
}

namespace {

// Score Canon Cinema RAW Light (.crm / CRX) continuation chunks:
// Checks Canon CMP1 wavelet boxes/headers AND CRX 0xFF 0x01 / 0xFF 0x02 / 0xFF 0x03
// tile/subband headers instead of H.264 NAL units.
int scoreCanonCrmContinuation(const uint8_t* p, size_t rem) {
    if (!p || rem < 12) return 0;
    int score = 0;

    // 1. Box-framed Canon CMP1 chunk: [u32be boxLen >= 36]["CMP1"]
    if (rem >= 36 && std::memcmp(p + 4, "CMP1", 4) == 0) {
        const uint32_t boxLen = rdBe32(p);
        if (boxLen >= 36 && boxLen <= (128u << 20)) {
            score += 3;
            // Walk subsequent CMP1 frames if present in this cluster.
            size_t off = boxLen;
            while (off + 36 <= rem && std::memcmp(p + off + 4, "CMP1", 4) == 0) {
                const uint32_t nextLen = rdBe32(p + off);
                if (nextLen < 36 || nextLen > (128u << 20)) break;
                score += 2;
                off += nextLen;
            }
            return score;
        }
    }

    // 2. Raw CMP1 header at offset 0 (Cinema RAW Light descriptor / header chunk).
    if (rem >= 36 && std::memcmp(p, "CMP1", 4) == 0) {
        const uint32_t w = rdBe32(p + 12);
        const uint32_t h = rdBe32(p + 16);
        if (w >= 64 && w <= 16384 && h >= 64 && h <= 16384) {
            return 3;
        }
        return 2;
    }

    // 3. Canon CRX wavelet bitstream frame/tile header: 0xFF 0x01 + u16be hdrLen,
    //    followed by plane/tile marker 0xFF 0x02 or subband marker 0xFF 0x03.
    if (p[0] == 0xFF && p[1] == 0x01) {
        const uint16_t hdrLen = static_cast<uint16_t>((p[2] << 8) | p[3]);
        if (hdrLen >= 8 && hdrLen <= 256 && 4u + hdrLen <= rem) {
            score = 2;
            const size_t nextOff = 4u + hdrLen;
            if (nextOff + 4 <= rem && p[nextOff] == 0xFF &&
                (p[nextOff + 1] == 0x02 || p[nextOff + 1] == 0x03)) {
                score += 2;
            }
            return score;
        }
    }

    // 4. Canon CRM metadata container headers (CNTH / CNDA / CMT1 / CTBO).
    if (rem >= 16 && (std::memcmp(p + 4, "CNTH", 4) == 0 || std::memcmp(p + 4, "CNDA", 4) == 0 ||
                      std::memcmp(p + 4, "CTBO", 4) == 0 || std::memcmp(p + 4, "CMT1", 4) == 0)) {
        const uint32_t blen = rdBe32(p);
        if (blen >= 16 && blen <= (64u << 20)) return 2;
    }
    return 0;
}

} // namespace

int scoreCameraClusterContinuation(CameraProfile profile, const uint8_t* data, size_t size,
                                   uint32_t skip, bool hevc) {
    if (!data || skip > size) return 0;
    if (skip == size) return 1; // entire cluster completes a split NAL/chunk exactly at boundary
    const uint8_t* p = data + skip;
    const size_t rem = size - skip;

    // Canon Cinema RAW Light (.crm): wavelet CMP1/CRX chunks are NOT H.264 NAL units!
    if (profile == CameraProfile::CanonCrm) {
        const int crmScore = scoreCanonCrmContinuation(p, rem);
        if (crmScore > 0) return crmScore;
    }

    int base = scoreAvcContinuation(data, size, skip, hevc);
    if (base <= 0) {
        // High-bitrate 4K/8K frames frequently span 2+ clusters: after finishing the
        // previous partial NAL at `skip`, the next NAL starts cleanly here and itself
        // extends into the following cluster (`partialNalRemaining > 0`).
        const auto w = hevc ? walkHevcStream(p, rem, false, nullptr, false)
                            : walkAvcStream(p, rem, false, nullptr, false);
        if (w.partialNalRemaining > 0 && w.validEnd == rem) {
            base = 1;
        } else {
            // Check AV1 OBU (av01) temporal unit continuation.
            int av1Frames = 0;
            if (looksLikeAv1ObuStream(p, rem, &av1Frames)) {
                return std::max<int>(1, av1Frames + 1);
            }
            return 0;
        }
    }
    if (profile == CameraProfile::SonyXavc) {
        // Sony XAVC-S/HS interleaves 4-byte BE NAL units with RTMD/LPCM markers.
        if (rem >= 8 && (std::memcmp(p, "rtmd", 4) == 0 ||
                         (p[0] == 0x06 && p[1] == 0x0E && p[2] == 0x2B && p[3] == 0x34) ||
                         (p[0] == 0 && p[1] == 0))) {
            base += 2;
        }
    } else if (profile == CameraProfile::CanonCrm) {
        if (rem >= 8 && (std::memcmp(p + 4, "crx ", 4) == 0 || (p[0] == 0 && p[1] == 0))) base += 2;
    } else if (profile == CameraProfile::Insta360Insv) {
        if (hevc && rem >= 6 && p[0] == 0 && p[1] == 0) base += 2;
    } else if (profile == CameraProfile::GoPro) {
        if (rem >= 8 && (std::memcmp(p, "DEVC", 4) == 0 || (p[0] == 0 && p[1] == 0))) base += 1;
    } else if (profile == CameraProfile::Dji) {
        if (rem >= 8 && (std::memcmp(p, "djmd", 4) == 0 || (p[0] == 0 && p[1] == 0))) base += 1;
    }
    return base;
}

bool preserveInsta360Trailer(const uint8_t* srcTail, size_t tailSize, std::vector<uint8_t>& outMovie) {
    static constexpr uint8_t kInsta360Magic[16] = {
        0x8d, 0xb4, 0x2d, 0x69, 0x4c, 0xcc, 0x41, 0x87,
        0x90, 0xed, 0xff, 0x43, 0x9f, 0xe0, 0x26, 0xbf
    };
    if (!srcTail || tailSize < 24 || outMovie.empty()) return false;
    for (size_t i = tailSize - 16; ; --i) {
        if (std::memcmp(srcTail + i, kInsta360Magic, 16) == 0) {
            // Insta360 trailer stores le32 total trailer size 16+8 bytes before end (or starts at i-8).
            const size_t start = (i >= 8) ? (i - 8) : i;
            outMovie.insert(outMovie.end(), srcTail + start, srcTail + tailSize);
            return true;
        }
        if (i == 0) break;
    }
    return false;
}

std::vector<uint8_t> reconstructMoovlessFragmentedVideo(
    const std::vector<std::vector<uint8_t>>& clusters,
    bool hevc, CameraProfile profile, const CodecProfile* donorProfile) {
    if (clusters.empty()) return {};

    // Auto-detect camera profile across clusters when Generic was passed.
    if (profile == CameraProfile::Generic) {
        for (const auto& cl : clusters) {
            const CameraProfile detected = detectCameraProfile(cl.data(), cl.size());
            if (detected != CameraProfile::Generic) {
                profile = detected;
                break;
            }
        }
    }

    // 1. Find seed cluster containing a valid keyframe (and inline SPS/PPS/VPS if no donor).
    size_t seedIdx = std::string::npos;
    for (size_t i = 0; i < clusters.size(); ++i) {
        if (clusters[i].size() < 16) continue;
        const auto w = hevc ? walkHevcStream(clusters[i].data(), clusters[i].size(), false, donorProfile, false)
                            : walkAvcStream(clusters[i].data(), clusters[i].size(), false, donorProfile, false);
        bool hasKey = false;
        for (const auto& f : w.frames) {
            if (f.track == 0 && f.keyframe) { hasKey = true; break; }
        }
        if (hasKey) { seedIdx = i; break; }
    }
    if (seedIdx == std::string::npos) return {};

    // 2. Greedily chain non-contiguous continuation clusters by scoring partial-NAL handoffs.
    std::vector<bool> used(clusters.size(), false);
    used[seedIdx] = true;
    std::vector<uint8_t> stitched = clusters[seedIdx];
    for (size_t step = 0; step < clusters.size(); ++step) {
        const auto w = hevc ? walkHevcStream(stitched.data(), stitched.size(), false, donorProfile, false)
                            : walkAvcStream(stitched.data(), stitched.size(), false, donorProfile, false);
        const uint32_t skip = w.partialNalRemaining;
        size_t bestCand = std::string::npos;
        int bestScore = 0;
        for (size_t c = 0; c < clusters.size(); ++c) {
            if (used[c] || clusters[c].size() < skip) continue;
            const int sc = scoreCameraClusterContinuation(
                profile, clusters[c].data(), clusters[c].size(), skip, hevc);
            if (sc > bestScore) {
                bestScore = sc;
                bestCand = c;
            }
        }
        if (bestCand == std::string::npos) break;
        used[bestCand] = true;
        stitched.insert(stitched.end(), clusters[bestCand].begin(), clusters[bestCand].end());
    }

    // 3. Classify frames across the stitched payload and synthesize a complete playable MP4.
    auto finalWalk = hevc ? walkHevcStream(stitched.data(), stitched.size(), true, donorProfile, true)
                          : walkAvcStream(stitched.data(), stitched.size(), true, donorProfile, true);
    if (finalWalk.frames.empty()) return {};

    CodecProfile prof;
    if (donorProfile && !donorProfile->spsPps.empty()) {
        prof = *donorProfile;
    } else {
        prof.codec = hevc ? CodecProfile::Hevc : CodecProfile::Avc;
        prof.timescale = 90000;
        prof.frameDuration = 3000;
        copyAudioDonorProfile(donorProfile, prof);
        size_t pOff = 0;
        bool sawSps = false, sawPps = false, sawVps = !hevc;
        while (pOff + 6 <= stitched.size() && pOff < (1u << 20)) {
            const uint32_t len = rdBe32(stitched.data() + pOff);
            if (len == 0 || len > stitched.size() - pOff - 4) break;
            if (hevc) {
                const uint8_t t = (stitched[pOff + 4] >> 1) & 0x3F;
                if (t <= 21) break;
                if (t == 32) sawVps = true;
                if (t == 33) {
                    sawSps = true;
                    HevcSpsInfo info;
                    if (parseHevcSpsInfo(stitched.data() + pOff + 4, len, info)) {
                        prof.width = info.width;
                        prof.height = info.height;
                        if (info.hasTiming) {
                            prof.timescale = info.timescale;
                            prof.frameDuration = info.frameDuration;
                        }
                    }
                }
                if (t == 34) sawPps = true;
                if (t == 32 || t == 33 || t == 34) {
                    prof.spsPps.insert(prof.spsPps.end(), stitched.begin() + static_cast<ptrdiff_t>(pOff),
                                       stitched.begin() + static_cast<ptrdiff_t>(pOff + 4 + len));
                }
            } else {
                const uint8_t t = stitched[pOff + 4] & 0x1F;
                if (t == 1 || t == 5) break;
                if (t == 7) {
                    sawSps = true;
                    AvcSpsInfo info;
                    if (parseAvcSpsInfo(stitched.data() + pOff + 4, len, info)) {
                        prof.width = info.width;
                        prof.height = info.height;
                        if (info.hasTiming) {
                            prof.timescale = info.timescale;
                            prof.frameDuration = info.frameDuration;
                        }
                    }
                }
                if (t == 8) sawPps = true;
                if (t == 7 || t == 8) {
                    prof.spsPps.insert(prof.spsPps.end(), stitched.begin() + static_cast<ptrdiff_t>(pOff),
                                       stitched.begin() + static_cast<ptrdiff_t>(pOff + 4 + len));
                }
            }
            pOff += 4 + len;
        }
        if (!sawVps || !sawSps || !sawPps) return {};
        if (prof.width == 0 || prof.height == 0) { prof.width = 1920; prof.height = 1080; }
    }

    if (!hevc) {
        populateAvcCtsOffsets(stitched.data(), stitched.size(), prof, finalWalk.frames);
    } else {
        populateHevcCtsOffsets(stitched.data(), stitched.size(), prof, finalWalk.frames);
    }

    VideoReconstructor vr;
    auto movie = vr.assembleMovie(prof, finalWalk.frames, stitched);
    if (!movie.empty() && profile == CameraProfile::Insta360Insv) {
        // If any cluster carried an Insta360 gyro/metadata UUID trailer, preserve it.
        for (auto it = clusters.rbegin(); it != clusters.rend(); ++it) {
            if (preserveInsta360Trailer(it->data(), it->size(), movie)) break;
        }
    }
    return movie;
}

std::vector<uint8_t> VideoReconstructor::reconstructCameraClip(
    const uint8_t* data, size_t size,
    const CodecProfile* donorProfile,
    uint32_t clusterSize) const {
    if (!data || size < 32) return {};

    // 1. Detect camera brand/profile across container header and tail (e.g. Insta360 UUID).
    const CameraProfile camProfile = detectCameraProfile(data, size);

    // 2. Locate mdat payload (handling unfinalized mdat size==0 / 64-bit largesize==0).
    uint64_t mdatOff = 0, mdatLen = 0;
    UnfinalizedMp4Probe unfin;
    if (probeUnfinalizedCameraMp4(data, size, unfin) && unfin.mdatPayloadOffset < size) {
        mdatOff = unfin.mdatPayloadOffset;
        mdatLen = size - mdatOff;
    } else if (!locateMdatPayload(data, size, mdatOff, mdatLen)) {
        // Raw headerless mdat payload fallback when donor or inline NALs exist.
        mdatOff = 0;
        mdatLen = size;
    }
    if (mdatOff >= size || mdatLen < 32) return {};
    const uint8_t* payload = data + static_cast<size_t>(mdatOff);
    const size_t paySize = static_cast<size_t>(std::min<uint64_t>(mdatLen, size - mdatOff));

    // 3. Try contiguous multi-codec reconstruction (prefer donor codec when provided).
    std::vector<CodecProfile::Codec> order = {
        CodecProfile::Avc, CodecProfile::Hevc, CodecProfile::ProRes, CodecProfile::Mjpeg
    };
    if (donorProfile) {
        order.erase(std::remove(order.begin(), order.end(), donorProfile->codec), order.end());
        order.insert(order.begin(), donorProfile->codec);
    }

    std::vector<uint8_t> bestMovie;
    size_t bestFrameCount = 0;
    bool inferredHevc = (donorProfile && donorProfile->codec == CodecProfile::Hevc);

    for (CodecProfile::Codec c : order) {
        const CodecProfile* useRef = (donorProfile && donorProfile->codec == c) ? donorProfile : nullptr;
        if (c == CodecProfile::Avc || c == CodecProfile::Hevc) {
            const bool isHevc = (c == CodecProfile::Hevc);
            auto walk = isHevc
                ? walkHevcStream(payload, paySize, true, useRef ? useRef : donorProfile, true)
                : walkAvcStream(payload, paySize, true, useRef ? useRef : donorProfile, true);
            if (walk.frames.empty()) continue;

            // Build profile from inline parameter sets or matching donor.
            CodecProfile prof;
            prof.codec = c;
            if (useRef && !useRef->spsPps.empty() && useRef->width > 0 && useRef->height > 0) {
                prof = *useRef;
            } else {
                const auto ro = isHevc
                    ? analyzeHevcMdatPayload(payload, paySize, useRef ? useRef : donorProfile)
                    : analyzeAvcMdatPayload(payload, paySize, useRef ? useRef : donorProfile);
                if (!ro.ok) continue;
                prof.width = ro.width;
                prof.height = ro.height;
                prof.timescale = 90000;
                prof.frameDuration = 3000;
                copyAudioDonorProfile(donorProfile, prof);
                // Harvest inline parameter sets directly from payload start.
                size_t pOff = 0;
                while (pOff + 6 <= paySize && pOff < (1u << 20)) {
                    const uint32_t len = rdBe32(payload + pOff);
                    if (len == 0 || len > paySize - pOff - 4) break;
                    if (isHevc) {
                        const uint8_t t = (payload[pOff + 4] >> 1) & 0x3F;
                        if (t <= 21) break;
                        if (t == 32 || t == 33 || t == 34) {
                            prof.spsPps.insert(prof.spsPps.end(), payload + pOff, payload + pOff + 4 + len);
                        }
                    } else {
                        const uint8_t t = payload[pOff + 4] & 0x1F;
                        if (t == 1 || t == 5) break;
                        if (t == 7 || t == 8) {
                            prof.spsPps.insert(prof.spsPps.end(), payload + pOff, payload + pOff + 4 + len);
                        }
                    }
                    pOff += 4 + len;
                }
                if (isHevc) {
                    HevcSpsInfo info;
                    if (extractFirstHevcSpsInfo(prof.spsPps, info) && info.hasTiming) {
                        prof.timescale = info.timescale;
                        prof.frameDuration = info.frameDuration;
                    }
                } else {
                    AvcSpsInfo info;
                    if (extractFirstAvcSpsInfo(prof.spsPps, info) && info.hasTiming) {
                        prof.timescale = info.timescale;
                        prof.frameDuration = info.frameDuration;
                    }
                }
            }
            if (!isHevc) {
                populateAvcCtsOffsets(payload, paySize, prof, walk.frames);
            } else {
                populateHevcCtsOffsets(payload, paySize, prof, walk.frames);
            }
            std::vector<uint8_t> movie;
            const bool ok = assembleMovieStreaming(
                prof, walk.frames,
                [&](const VideoFrame& f, std::vector<uint8_t>& buf) -> bool {
                    if (f.offset > paySize || f.length > paySize - f.offset) return false;
                    buf.assign(payload + static_cast<size_t>(f.offset),
                               payload + static_cast<size_t>(f.offset + f.length));
                    return true;
                },
                [&](const uint8_t* chunk, size_t len) -> bool {
                    movie.insert(movie.end(), chunk, chunk + len);
                    return true;
                });
            if (ok && !movie.empty() && walk.frames.size() > bestFrameCount) {
                bestMovie = std::move(movie);
                bestFrameCount = walk.frames.size();
                inferredHevc = isHevc;
            }
        } else if (c == CodecProfile::ProRes || c == CodecProfile::Mjpeg) {
            const auto ro = (c == CodecProfile::ProRes)
                ? analyzeProResMdatPayload(payload, paySize, useRef)
                : analyzeMjpegMdatPayload(payload, paySize, useRef);
            if (!ro.ok) continue;
            CodecProfile prof;
            prof.codec = c;
            prof.width = ro.width;
            prof.height = ro.height;
            if (useRef) {
                prof.timescale = useRef->timescale;
                prof.frameDuration = useRef->frameDuration;
                if (c == CodecProfile::ProRes && useRef->proresFourcc.size() == 4) {
                    prof.proresFourcc = useRef->proresFourcc;
                }
            }
            // Extract frames by re-walking directly into VideoFrame list.
            std::vector<VideoFrame> frames;
            if (c == CodecProfile::ProRes) {
                size_t off = 0;
                while (off + 28 <= paySize) {
                    const uint32_t fsz = rdBe32(payload + off);
                    if (fsz < 48 || fsz > (64u << 20) || off + fsz > paySize) break;
                    if (std::memcmp(payload + off + 4, "icpf", 4) != 0) break;
                    frames.push_back({off, fsz, true, 0});
                    off += fsz;
                }
            } else {
                size_t off = 0;
                while (off + 4 <= paySize) {
                    if (payload[off] != 0xFF || payload[off + 1] != 0xD8) break;
                    size_t pos = off + 2;
                    bool sawSos = false;
                    size_t frameEnd = 0;
                    while (pos + 2 <= paySize) {
                        if (!sawSos) {
                            if (payload[pos] != 0xFF) break;
                            const uint8_t m = payload[pos + 1];
                            if (m == 0xFF || m == 0x00) { ++pos; continue; }
                            if (m == 0xD9) { frameEnd = pos + 2; break; }
                            if (pos + 4 > paySize) break;
                            const uint16_t segLen = static_cast<uint16_t>((payload[pos + 2] << 8) | payload[pos + 3]);
                            if (segLen < 2 || pos + 2 + segLen > paySize) break;
                            if (m == 0xDA) sawSos = true;
                            pos += 2 + segLen;
                        } else {
                            if (payload[pos] == 0xFF && payload[pos + 1] == 0xD9) {
                                frameEnd = pos + 2;
                                break;
                            }
                            ++pos;
                        }
                    }
                    if (frameEnd <= off || frameEnd - off > (32u << 20)) break;
                    frames.push_back({off, static_cast<uint32_t>(frameEnd - off), true, 0});
                    off = frameEnd;
                    while (off < paySize && payload[off] == 0x00) ++off;
                }
            }
            std::vector<uint8_t> movie;
            const bool ok = assembleMovieStreaming(
                prof, frames,
                [&](const VideoFrame& f, std::vector<uint8_t>& buf) -> bool {
                    if (f.offset > paySize || f.length > paySize - f.offset) return false;
                    buf.assign(payload + static_cast<size_t>(f.offset),
                               payload + static_cast<size_t>(f.offset + f.length));
                    return true;
                },
                [&](const uint8_t* chunk, size_t len) -> bool {
                    movie.insert(movie.end(), chunk, chunk + len);
                    return true;
                });
            if (ok && !movie.empty() && frames.size() > bestFrameCount) {
                bestMovie = std::move(movie);
                bestFrameCount = frames.size();
            }
        }
    }

    // 4. Fragmented multi-cluster fallback via reconstructMoovlessFragmentedVideo
    //    whenever contiguous reconstruction failed or left >1 cluster unconsumed.
    if (clusterSize >= 512 && paySize > clusterSize) {
        const auto probeWalk = inferredHevc
            ? walkHevcStream(payload, paySize, true, donorProfile, true)
            : walkAvcStream(payload, paySize, true, donorProfile, true);
        if (bestMovie.empty() || probeWalk.validEnd + clusterSize < paySize) {
            std::vector<std::vector<uint8_t>> clusters;
            for (size_t pos = 0; pos < paySize; pos += clusterSize) {
                const size_t chunkLen = std::min<size_t>(clusterSize, paySize - pos);
                clusters.emplace_back(payload + pos, payload + pos + chunkLen);
            }
            const CodecProfile* fragDonor = donorProfile;
            auto fragMovie = reconstructMoovlessFragmentedVideo(clusters, inferredHevc, camProfile, fragDonor);
            if (!fragMovie.empty() && fragMovie.size() > bestMovie.size()) {
                bestMovie = std::move(fragMovie);
            }
        }
    }

    // 5. Preserve trailing Insta360 gyro/metadata UUID trailer when detected.
    if (!bestMovie.empty() && camProfile == CameraProfile::Insta360Insv) {
        preserveInsta360Trailer(data, size, bestMovie);
    }

    return bestMovie;
}

} // namespace carver
} // namespace byteback
