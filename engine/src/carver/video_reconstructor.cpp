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

void writeMvhd(std::vector<uint8_t>& v, uint32_t timescale, uint32_t duration, uint32_t nextTrackId = 2) {
    fullBoxHeader(v, 0, 0);
    be32(v, 0); be32(v, 0); // creation/modification time
    be32(v, timescale);
    be32(v, duration);
    be32(v, 0x00010000); // rate 1.0
    be16(v, 0x0100);     // volume 1.0
    be16(v, 0);
    be32(v, 0); be32(v, 0);
    static const uint32_t matrix[9] = {0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000};
    for (uint32_t m : matrix) be32(v, m);
    for (int i = 0; i < 6; ++i) be32(v, 0);
    be32(v, nextTrackId);
}

void writeTkhd(std::vector<uint8_t>& v, uint32_t trackId, uint32_t width, uint32_t height, uint32_t duration) {
    fullBoxHeader(v, 0, 0x000003); // enabled + in movie
    be32(v, 0); be32(v, 0);
    be32(v, trackId);
    be32(v, 0);
    be32(v, duration);
    be32(v, 0); be32(v, 0);
    be16(v, 0); be16(v, 0); be16(v, 0); be16(v, 0);
    static const uint32_t matrix[9] = {0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000};
    for (uint32_t m : matrix) be32(v, m);
    be32(v, width << 16);
    be32(v, height << 16);
}

void writeMdhd(std::vector<uint8_t>& v, uint32_t timescale, uint32_t duration) {
    fullBoxHeader(v, 0, 0);
    be32(v, 0); be32(v, 0);
    be32(v, timescale);
    be32(v, duration);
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

// hvcC decoder configuration record (ISO/IEC 14496-15 8.3.3.1.2) from
// length-prefixed VPS/SPS/PPS NALs. The general_profile_tier_level bytes are
// copied from the emulation-prevention-stripped SPS RBSP.
bool buildHvcC(const std::vector<uint8_t>& paramNals, std::vector<uint8_t>& out) {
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

    out.push_back(1);            // configurationVersion
    out.push_back(rbsp[1]);      // profile_space/tier/profile_idc
    out.insert(out.end(), rbsp.begin() + 2, rbsp.begin() + 6);   // compatibility flags
    out.insert(out.end(), rbsp.begin() + 6, rbsp.begin() + 12);  // constraint flags
    out.push_back(rbsp[12]);     // level_idc
    be16(out, 0xF000);           // reserved + min_spatial_segmentation_idc 0
    out.push_back(0xFC);         // reserved + parallelismType 0
    out.push_back(0xFC | 1);     // reserved + chromaFormat 1 (4:2:0)
    out.push_back(0xF8);         // reserved + bitDepthLumaMinus8 0
    out.push_back(0xF8);         // reserved + bitDepthChromaMinus8 0
    be16(out, 0);                // avgFrameRate unspecified
    const uint8_t temporalLayers = static_cast<uint8_t>((rbsp[0] >> 1) & 0x7);
    out.push_back(static_cast<uint8_t>((0 << 6) | ((temporalLayers + 1) << 3) | (1 << 2) | 3));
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

} // namespace

std::vector<VideoFrame> VideoReconstructor::classifyAvc
(const uint8_t* data, size_t size) const {
    std::vector<VideoFrame> frames;
    if (!data || size < 5) return frames;
    size_t off = 0;
    // Skip leading SPS/PPS parameter NALs.
    while (off + 5 <= size) {
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > size - off - 4) break;
        const uint8_t type = data[off + 4] & 0x1F;
        if (type == 7 || type == 8) { off += 4 + len; continue; }
        break;
    }
    VideoFrame cur;
    bool curOpen = false;
    while (off + 5 <= size) {
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > size - off - 4 || len > (64u << 20)) break;
        const uint8_t hdr = data[off + 4];
        if (hdr & 0x80) break; // forbidden_zero_bit set
        const uint8_t type = hdr & 0x1F;
        if (type == 0 || type > 12) break; // not a slice/sei/parameter NAL
        if (type == 5 || type == 1) {
            // shortcut: one slice NAL per frame; multi-slice frames still decode
            // when indexed as separate samples. upgrade: first_mb_in_slice grouping
            if (curOpen) frames.push_back(cur);
            cur = VideoFrame{};
            cur.offset = off;
            cur.keyframe = (type == 5);
            curOpen = true;
        } else if (!curOpen) {
            break; // stray SEI/parameter data before any slice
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

    uint8_t aacObjectType = 2, aacSrIdx = 3, aacChan = 2;
    std::vector<uint32_t> audioHdrLens(frames.size(), 0);
    uint64_t totalMdatPayload = 0;
    std::vector<uint8_t> frameBuf;
    bool gotAacCfg = false;
    for (size_t i = 0; i < frames.size(); ++i) {
        if (frames[i].track == 1) {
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
        } else {
            totalMdatPayload += frames[i].length;
        }
    }
    static const uint32_t kAacRates[13] = {96000, 88200, 64000, 48000, 44100, 32000, 24000,
                                           22050, 16000, 12000, 11025, 8000, 7350};
    const uint32_t audioRate = aacSrIdx < 13 ? kAacRates[aacSrIdx] : 48000;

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
            fourcc(head, profile.codec == CodecProfile::Hevc ? "hvc1" : "avc1");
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
        if (frames[i].track == 1) {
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
    const uint32_t duration = videoFrames * profile.frameDuration;
    const uint32_t nextTrackId = 2u + (audioIdx.empty() ? 0u : 1u) + (lpcmIdx.empty() ? 0u : 1u);
    const size_t moov = w.begin("moov");
    {
        const size_t mvhd = w.begin("mvhd");
        writeMvhd(out, profile.timescale, duration, nextTrackId);
        w.end(mvhd);

        const size_t trak = w.begin("trak");
        {
            const size_t tkhd = w.begin("tkhd");
            writeTkhd(out, 1, profile.width, profile.height, duration);
            w.end(tkhd);

            const size_t mdia = w.begin("mdia");
            {
                const size_t mdhd = w.begin("mdhd");
                writeMdhd(out, profile.timescale, duration);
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
            const uint32_t audioDuration = audioFrames * 1024;
            const uint32_t audioMovieDuration = audioRate > 0
                ? static_cast<uint32_t>(static_cast<uint64_t>(audioDuration) * profile.timescale / audioRate)
                : audioDuration;
            const size_t atrak = w.begin("trak");
            {
                const size_t tkhd = w.begin("tkhd");
                writeTkhd(out, 2, 0, 0, audioMovieDuration);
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
                                be32(out, audioRate << 16);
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
            const uint32_t sr = profile.lpcmSampleRate ? profile.lpcmSampleRate : 48000u;
            const uint16_t ch = profile.lpcmChannels ? profile.lpcmChannels : 2u;
            const uint16_t bps = profile.lpcmBitsPerSample ? profile.lpcmBitsPerSample : 16u;
            const uint32_t bytesPerSampleFrame = static_cast<uint32_t>(ch) * (bps / 8u);
            uint64_t totalPcmBytes = 0;
            for (size_t li : lpcmIdx) totalPcmBytes += storedSizes[li];
            const uint32_t totalSamples = bytesPerSampleFrame > 0
                ? static_cast<uint32_t>(totalPcmBytes / bytesPerSampleFrame) : 0u;
            const uint32_t pcmMovieDur = sr > 0
                ? static_cast<uint32_t>(static_cast<uint64_t>(totalSamples) * profile.timescale / sr) : totalSamples;
            const size_t ltrak = w.begin("trak");
            {
                const size_t tkhd = w.begin("tkhd");
                writeTkhd(out, audioIdx.empty() ? 2u : 3u, 0, 0, pcmMovieDur);
                w.end(tkhd);
                const size_t mdia = w.begin("mdia");
                {
                    const size_t mdhd = w.begin("mdhd");
                    writeMdhd(out, sr, totalSamples);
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
                                const size_t sowt = w.begin("sowt");
                                for (int i = 0; i < 6; ++i) out.push_back(0);
                                be16(out, 1);
                                be32(out, 0); be32(out, 0);
                                be16(out, ch);
                                be16(out, bps);
                                be16(out, 0); be16(out, 0);
                                be32(out, sr << 16);
                                w.end(sowt);
                            }
                            w.end(stsd);
                            const size_t stts = w.begin("stts");
                            fullBoxHeader(out, 0, 0);
                            be32(out, 1);
                            be32(out, totalSamples);
                            be32(out, 1);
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
                            be32(out, totalSamples);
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
        } else if (boxLen == 0) {
            boxLen = size - pos; // unfinalized mdat extends to the carve end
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
    for (const auto& f : frames) {
        if (f.keyframe) ++keys;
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
    }
    json += "\"";
    if (profile.codec == CodecProfile::ProRes && profile.proresFourcc.size() == 4) {
        json += ",\"proresFourcc\":\"" + profile.proresFourcc + "\"";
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
                (frames[i].keyframe ? ",1" : ",0") + "," + std::to_string(frames[i].track) + "]";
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

} // namespace

ReconstructionOutcome analyzeAvcMdatPayload(const uint8_t* payload, size_t size, const CodecProfile* ref) {
    ReconstructionOutcome out;
    if (!payload || size < 32) return out;

    VideoReconstructor rec;
    const auto walkRes = walkAvcStream(payload, size, true);
    const auto& frames = walkRes.frames;
    if (frames.empty()) return out;

    // Inline SPS/PPS harvest: the reconstructor needs a codec profile; when
    // the stream carries no parameter NALs there is nothing safe to key on.
    std::vector<uint8_t> spsPps;
    bool sawSps = false, sawPps = false;
    size_t off = 0;
    while (off + 5 <= size && off < (1u << 20)) {
        const uint32_t len = (static_cast<uint32_t>(payload[off]) << 24) |
                             (static_cast<uint32_t>(payload[off + 1]) << 16) |
                             (static_cast<uint32_t>(payload[off + 2]) << 8) |
                             static_cast<uint32_t>(payload[off + 3]);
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
        profile.timescale = ref->timescale;
        profile.frameDuration = ref->frameDuration;
        profile.spsPps = ref->spsPps;
        profile.width = ref->width;
        profile.height = ref->height;
    } else {
        profile.timescale = 90000;
        profile.frameDuration = 3000; // 30 fps default
        profile.spsPps = spsPps;
        // Width/height from the first SPS.
        size_t spsOff = 4; // skip the length prefix of the first NAL
        if (spsPps.size() > 5) {
            uint32_t w = 0, h = 0;
            if (parseAvcSpsDimensions(spsPps.data() + spsOff, spsPps.size() - spsOff, w, h)) {
                profile.width = w;
                profile.height = h;
            }
        }
    }
    if (profile.width == 0 || profile.height == 0) return out;

    // Verify the whole assembly actually round-trips before claiming it.
    std::vector<uint8_t> payloadVec(payload, payload + size);
    const auto movie = rec.assembleMovie(profile, frames, payloadVec);
    if (movie.empty()) return out;

    return makeReconstructionOutcome(profile, frames);
}

// --- ADTS audio interleave -------------------------------------------------
//
// Length-prefixed video NAL walking stops at the first invalid header — but
// cameras that write audio interleave AAC frames between video access units.
// When the AAC frames are ADTS-framed (ISO/IEC 13818-7 8.1.1: 0xFFF sync,
// self-delimiting frame_length) the region is recoverable without moov.
// Raw AAC samples (no ADTS) have no boundaries without stsz and are honestly
// skipped: detection failure is a silent gap, never corrupted bytes.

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
        // Continuation check: the next frame must either re-sync or hand back
        // a plausible length-prefixed video NAL. Rejecting single stray syncs
        // keeps entropy-rich video payload from masquerading as audio.
        const size_t next = pos + flen;
        bool nextOk = false;
        if (next + 2 <= size && data[next] == 0xFF && (data[next + 1] & 0xF6) == 0xF0) {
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


// --- fragmented walking ---------------------------------------------------

AvcWalkResult walkAvcStream(const uint8_t* data, size_t size, bool lenientFinal) {
    AvcWalkResult res;
    if (!data || size < 5) return res;
    size_t off = 0;
    // Skip leading SPS/PPS parameter NALs.
    while (off + 5 <= size) {
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > size - off - 4) break;
        const uint8_t type = data[off + 4] & 0x1F;
        if (type == 7 || type == 8) { off += 4 + len; continue; }
        break;
    }
    VideoFrame cur;
    bool curOpen = false;
    while (off + 5 <= size) {
        const uint32_t len = rdBe32(data + off);
        // Audio interleave: probe first, close the video frame only when an
        // ADTS run really follows. A failed probe must leave the strict walk
        // untouched or the fragmented chain anchors inside junk.
        auto tryAudio = [&]() {
            std::vector<VideoFrame> af;
            size_t adtsPos = off;
            if (!consumeAdtsRun(data, size, adtsPos, af)) return false;
            if (curOpen && cur.length > 0) { res.frames.push_back(cur); curOpen = false; }
            res.frames.insert(res.frames.end(), af.begin(), af.end());
            off = adtsPos;
            return true;
        };
        if (len == 0 || len > (64u << 20)) {
            if (tryAudio()) continue;
            break;
        }
        const uint8_t hdr = data[off + 4];
        if (hdr & 0x80) {
            if (tryAudio()) continue;
            break;
        }
        const uint8_t type = hdr & 0x1F;
        if (type == 0 || type > 12) {
            if (tryAudio()) continue;
            break;
        }
        if (off + 4 + len > size) {
            // A slice NAL header closes the previous frame even when this
            // NAL itself is cut: the previous frame's bytes are complete.
            if ((type == 5 || type == 1) && curOpen) {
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
            if (curOpen) res.frames.push_back(cur);
            cur = VideoFrame{};
            cur.offset = off;
            cur.keyframe = (type == 5);
            curOpen = true;
        } else if (!curOpen) {
            break;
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
AvcWalkResult walkHevcStream(const uint8_t* data, size_t size, bool lenientFinal) {
    AvcWalkResult res;
    if (!data || size < 6) return res;
    auto nalType = [&](size_t at) -> uint8_t { return (data[at] >> 1) & 0x3F; };
    auto hdrValid = [&](size_t at) -> bool {
        return (data[at] & 0x80) == 0 && (data[at + 1] & 0x07) != 0;
    };
    size_t off = 0;
    // Skip leading VPS/SPS/PPS parameter NALs.
    while (off + 6 <= size) {
        const uint32_t len = rdBe32(data + off);
        if (len == 0 || len > size - off - 4) break;
        const uint8_t type = nalType(off + 4);
        if ((type == 32 || type == 33 || type == 34) && hdrValid(off + 4)) { off += 4 + len; continue; }
        break;
    }
    VideoFrame cur;
    bool curOpen = false;
    auto isKey = [](uint8_t t) { return t >= 16 && t <= 21; };
    auto isSlice = [](uint8_t t) { return t <= 21; };
    while (off + 6 <= size) {
        const uint32_t len = rdBe32(data + off);
        auto tryAudio = [&]() {
            std::vector<VideoFrame> af;
            size_t adtsPos = off;
            if (!consumeAdtsRun(data, size, adtsPos, af)) return false;
            if (curOpen && cur.length > 0) { res.frames.push_back(cur); curOpen = false; }
            res.frames.insert(res.frames.end(), af.begin(), af.end());
            off = adtsPos;
            return true;
        };
        if (len == 0 || len > (64u << 20)) {
            if (tryAudio()) continue;
            break;
        }
        if (!hdrValid(off + 4)) {
            if (tryAudio()) continue;
            break;
        }
        const uint8_t type = nalType(off + 4);
        if (type > 34) {
            if (tryAudio()) continue;
            break;
        }
        if (off + 4 + len > size) {
            if (isSlice(type) && curOpen) {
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
            // shortcut: one slice NAL per frame (see classifyAvc note)
            if (curOpen) res.frames.push_back(cur);
            cur = VideoFrame{};
            cur.offset = off;
            cur.keyframe = isKey(type);
            curOpen = true;
        } else if (!curOpen) {
            break; // stray parameter/SEI before any slice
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
    // After the skip the next length-prefixed NAL must align exactly; count
    // complete frames following it. Reuse the strict walk for consistency.
    const auto walk = hevc ? walkHevcStream(p, n) : walkAvcStream(p, n);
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

bool harvestReferenceProfile(const uint8_t* data, size_t size, CodecProfile& out) {
    if (!data || size < 32) return false;
    ChildBox moov;
    if (!findChildBox(data, 0, size, "moov", moov)) return false;
    const size_t moovEnd = moov.payload + static_cast<size_t>(moov.len);

    // Every trak: pick the first one carrying avc1/hvc1/hev1 in its stsd.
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
        if (findChildBox(data, mdia.payload, mdiaEnd, "mdhd", mdhd) && mdhd.len >= 24) {
            const uint8_t ver = data[mdhd.payload];
            const size_t tsOff = ver == 1 ? 20 : 12; // after version/flags + timestamps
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
            const bool isAvc = std::memcmp(data + ep + 4, "avc1", 4) == 0 ||
                               std::memcmp(data + ep + 4, "avc3", 4) == 0;
            const bool isHevc = std::memcmp(data + ep + 4, "hvc1", 4) == 0 ||
                                std::memcmp(data + ep + 4, "hev1", 4) == 0;
            const bool isProRes = std::memcmp(data + ep + 4, "apcn", 4) == 0 ||
                                  std::memcmp(data + ep + 4, "apch", 4) == 0 ||
                                  std::memcmp(data + ep + 4, "apcs", 4) == 0 ||
                                  std::memcmp(data + ep + 4, "apco", 4) == 0 ||
                                  std::memcmp(data + ep + 4, "ap4h", 4) == 0;
            const bool isMjpeg = std::memcmp(data + ep + 4, "jpeg", 4) == 0 ||
                                 std::memcmp(data + ep + 4, "mjpa", 4) == 0;
            if (!isAvc && !isHevc && !isProRes && !isMjpeg) { ep += entryLen; continue; }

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
            } else if (isProRes || isMjpeg) {
                ok = true;
            }
            if (ok && width > 0 && height > 0) {
                if (isAvc) out.codec = CodecProfile::Avc;
                else if (isHevc) out.codec = CodecProfile::Hevc;
                else if (isProRes) {
                    out.codec = CodecProfile::ProRes;
                    out.proresFourcc.assign(reinterpret_cast<const char*>(data + ep + 4), 4);
                } else {
                    out.codec = CodecProfile::Mjpeg;
                }
                out.width = width;
                out.height = height;
                out.timescale = timescale > 0 ? timescale : 90000;
                out.frameDuration = sttsDelta > 0 ? sttsDelta : (out.timescale / 30);
                out.spsPps = std::move(params);
                return true;
            }
            ep += entryLen;
        }
    }
    return false;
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
    MoovSampleKind kind = MoovSampleKind::Avc;
    uint32_t timescale = 0;
    uint32_t sampleDelta = 0;
    std::vector<uint64_t> chunks;
    std::vector<uint32_t> sizes;
    std::vector<StscEntry> stsc;
    std::vector<uint32_t> syncSamples; // 1-based; empty means every video sample sync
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

bool parseSampleSizes(const uint8_t* data, const ChildBox& box, std::vector<uint32_t>& out) {
    if (box.len < 12) return false;
    const uint32_t constant = rdBe32(data + box.payload + 4);
    const uint32_t count = rdBe32(data + box.payload + 8);
    if (count == 0 || count > 2000000) return false;
    out.reserve(count);
    if (constant != 0) {
        out.assign(count, constant);
        return true;
    }
    if (!countedEntriesFit(box.len, 12, count, 4)) return false;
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

bool parseTrackTables(const uint8_t* data, const ChildBox& trak, ParsedTrackTables& out) {
    const size_t trakEnd = trak.payload + static_cast<size_t>(trak.len);
    ChildBox mdia;
    if (!findChildBox(data, trak.payload, trakEnd, "mdia", mdia)) return false;
    const size_t mdiaEnd = mdia.payload + static_cast<size_t>(mdia.len);

    ChildBox hdlr;
    if (!findChildBox(data, mdia.payload, mdiaEnd, "hdlr", hdlr) || hdlr.len < 12) return false;
    const bool videoHandler = std::memcmp(data + hdlr.payload + 8, "vide", 4) == 0;

    ChildBox mdhd;
    if (findChildBox(data, mdia.payload, mdiaEnd, "mdhd", mdhd) && mdhd.len >= 24) {
        const uint8_t ver = data[mdhd.payload];
        const size_t tsOff = ver == 1 ? 20 : 12;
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
    } else if (std::memcmp(entry, "gpmd", 4) == 0) {
        out.kind = MoovSampleKind::Devc;
        out.recognized = true;
    }
    out.video = videoHandler && out.recognized && out.kind != MoovSampleKind::Devc;

    ChildBox table;
    bool haveChunks = false;
    if (findChildBox(data, stbl.payload, stblEnd, "stco", table)) {
        haveChunks = parseChunkOffsets(data, table, false, out.chunks);
    } else if (findChildBox(data, stbl.payload, stblEnd, "co64", table)) {
        haveChunks = parseChunkOffsets(data, table, true, out.chunks);
    }
    if (!haveChunks) return false;
    if (!findChildBox(data, stbl.payload, stblEnd, "stsz", table) || !parseSampleSizes(data, table, out.sizes)) return false;
    if (!findChildBox(data, stbl.payload, stblEnd, "stsc", table) || !parseStsc(data, table, out.stsc)) return false;
    if (findChildBox(data, stbl.payload, stblEnd, "stss", table) && !parseSyncSamples(data, table, out.syncSamples)) return false;
    if (findChildBox(data, stbl.payload, stblEnd, "stts", table) && table.len >= 16) {
        const uint32_t count = rdBe32(data + table.payload + 4);
        if (count > 0) out.sampleDelta = rdBe32(data + table.payload + 12);
    }
    return true;
}

// Expand stco/co64 + stsc + stsz into absolute file offsets. This is the
// ordinary non-fragmented ISO BMFF layout cameras write; ISO fragmented MP4
// (moof/moof) is intentionally outside this camera-moov path.
bool expandTrackSamples(const ParsedTrackTables& tr, std::vector<std::pair<uint64_t, uint32_t>>& out) {
    if (tr.chunks.empty() || tr.sizes.size() > 2000000) return false;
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
    const size_t needed = kind == MoovSampleKind::Avc ? 5 : 6;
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
            tr.kind == MoovSampleKind::Devc;
        if (!matchesProfile) continue;
        if (tr.video && tr.sampleDelta != 0) videoDelta = tr.sampleDelta;
        for (uint32_t sampleNo = 1; sampleNo <= expanded.size(); ++sampleNo) {
            const auto& s = expanded[sampleNo - 1];
            MoovSample ms;
            ms.offset = s.first;
            ms.size = s.second;
            ms.kind = tr.kind;
            if (tr.kind == MoovSampleKind::Devc) {
                ms.keyframe = false;
            } else if (tr.syncSamples.empty()) {
                ms.keyframe = true; // ISO BMFF: absent stss means all samples are sync samples
            } else {
                ms.keyframe = std::binary_search(tr.syncSamples.begin(), tr.syncSamples.end(), sampleNo);
            }
            samples.push_back(ms);
        }
    }
    if (samples.empty() || mediaEnd == 0 || mediaEnd > (1ull << 36)) return false;
    bool hasVideo = false;
    for (const auto& s : samples) {
        if (s.kind != MoovSampleKind::Devc) { hasVideo = true; break; }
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
        const size_t rel = static_cast<size_t>(rel64);
        const size_t needed = a.kind == MoovSampleKind::Devc ? 4 : (a.kind == MoovSampleKind::Avc ? 5 : 6);
        if (rel + needed > size) {
            unvalidated = true;
            continue;
        }
        if (!sampleStartValid(a.kind, data + rel, size - rel, a.size)) return MoovClusterValidation::Bad;
        valid = true;
    }
    if (valid) return MoovClusterValidation::Ok;
    (void)unvalidated; // a boundary too close to the cluster end is deferred, not condemned
    return MoovClusterValidation::Unknown;
}

ReconstructionOutcome analyzeMoovSampleIndex(const MoovSampleIndex& index, uint64_t payloadOff) {
    ReconstructionOutcome empty;
    if (index.mediaEnd <= payloadOff || index.profile.width == 0 || index.profile.height == 0) return empty;
    const MoovSampleKind wanted = index.profile.codec == CodecProfile::Avc ? MoovSampleKind::Avc : MoovSampleKind::Hevc;
    std::vector<VideoFrame> frames;
    for (const auto& s : index.samples) {
        if (s.kind != wanted) continue;
        if (s.offset < payloadOff || s.size == 0 || s.offset + s.size > index.mediaEnd) continue;
        VideoFrame f;
        f.offset = s.offset - payloadOff;
        f.length = s.size;
        f.keyframe = s.keyframe;
        f.track = 0;
        frames.push_back(f);
    }
    return makeReconstructionOutcome(index.profile, frames);
}


// HEVC variant of analyzeAvcMdatPayload: same shape, different NAL layout.
ReconstructionOutcome analyzeHevcMdatPayload(const uint8_t* payload, size_t size, const CodecProfile* ref) {
    ReconstructionOutcome out;
    if (!payload || size < 32) return out;

    const auto walk = walkHevcStream(payload, size, true);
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
        profile.timescale = ref->timescale;
        profile.frameDuration = ref->frameDuration;
        profile.spsPps = ref->spsPps;
        profile.width = ref->width;
        profile.height = ref->height;
    } else {
        profile.timescale = 90000;
        profile.frameDuration = 3000;
        profile.spsPps = paramNals;
        // Width/height from the first SPS NAL (skip its 4-byte length prefix).
        size_t at = 0;
        while (at + 6 <= paramNals.size()) {
            const uint32_t len = rdBe32(paramNals.data() + at);
            if (len == 0 || len > paramNals.size() - at - 4) break;
            if (((paramNals[at + 4] >> 1) & 0x3F) == 33) {
                uint32_t w = 0, h = 0;
                if (parseHevcSpsDimensions(paramNals.data() + at + 4, len, w, h)) {
                    profile.width = w;
                    profile.height = h;
                }
                break;
            }
            at += 4 + len;
        }
    }
    if (profile.width == 0 || profile.height == 0) return out;

    std::vector<uint8_t> hvcC;
    if (!buildHvcC(profile.spsPps, hvcC)) return out;
    return makeReconstructionOutcome(profile, walk.frames);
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
    constexpr uint64_t kMaxStream = 4ull << 30;
    constexpr size_t kWindow = 16u << 20;
    const uint64_t limit = std::min<uint64_t>(mdatPayloadLen, kMaxStream);

    const size_t firstWant = static_cast<size_t>(std::min<uint64_t>(limit, kWindow));
    std::vector<uint8_t> win(firstWant);
    const size_t firstGot = readAt(0, win.data(), firstWant);
    if (firstGot < 32) return out;
    win.resize(firstGot);

    // ProRes streaming fast-path (MOV icpf atoms across >64 MiB recordings up to 4 GiB).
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

    // MJPEG streaming fast-path (back-to-back SOI..EOI frames across up to 4 GiB).
    if (!hevc && win.size() >= 64 && win[0] == 0xFF && win[1] == 0xD8) {
        auto mjpegRes = analyzeMjpegMdatPayload(win.data(), win.size(), ref);
        if (mjpegRes.ok) return mjpegRes;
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
        profile.timescale = 90000;
        profile.frameDuration = 3000;
        size_t at = 0;
        while (at + 6 <= profile.spsPps.size()) {
            const uint32_t len = rdBe32(profile.spsPps.data() + at);
            if (len == 0 || len > profile.spsPps.size() - at - 4) break;
            if (hevc) {
                if (((profile.spsPps[at + 4] >> 1) & 0x3F) == 33) {
                    parseHevcSpsDimensions(profile.spsPps.data() + at + 4, len, profile.width, profile.height);
                    break;
                }
            } else {
                if ((profile.spsPps[at + 4] & 0x1F) == 7) {
                    parseAvcSpsDimensions(profile.spsPps.data() + at + 4, len, profile.width, profile.height);
                    parseAvcSpsTiming(profile.spsPps.data() + at + 4, len, profile.timescale, profile.frameDuration);
                    break;
                }
            }
            at += 4 + len;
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
        const auto walk = hevc ? walkHevcStream(win.data(), win.size(), isLast)
                               : walkAvcStream(win.data(), win.size(), isLast);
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
    if (hasTag("crx ", 4) || hasTag("CNTH", 4) || hasTag("CANON", 5)) return CameraProfile::CanonCrm;
    if (hasTag("gpmd", 4) || hasTag("GoPro", 5)) return CameraProfile::GoPro;
    if (hasTag("djmd", 4) || hasTag("DJI.", 4)) return CameraProfile::Dji;
    if (hasTag("insv", 4)) return CameraProfile::Insta360Insv;
    return CameraProfile::Generic;
}

int scoreCameraClusterContinuation(CameraProfile profile, const uint8_t* data, size_t size,
                                   uint32_t skip, bool hevc) {
    if (!data || skip > size) return 0;
    if (skip == size) return 1; // entire cluster completes a split NAL exactly at boundary
    int base = scoreAvcContinuation(data, size, skip, hevc);
    if (base <= 0) {
        // High-bitrate 4K/8K frames frequently span 2+ clusters: after finishing the
        // previous partial NAL at `skip`, the next NAL starts cleanly here and itself
        // extends into the following cluster (`partialNalRemaining > 0`).
        const auto w = hevc ? walkHevcStream(data + skip, size - skip, false)
                            : walkAvcStream(data + skip, size - skip, false);
        if (w.partialNalRemaining > 0 && w.validEnd == size - skip) {
            base = 1;
        } else {
            return 0;
        }
    }
    const uint8_t* p = data + skip;
    const size_t rem = size - skip;
    if (profile == CameraProfile::SonyXavc) {
        // Sony XAVC-S/HS interleaves 4-byte BE NAL units with RTMD/LPCM markers.
        if (rem >= 8 && (std::memcmp(p, "rtmd", 4) == 0 || (p[0] == 0 && p[1] == 0))) base += 2;
    } else if (profile == CameraProfile::CanonCrm) {
        if (rem >= 8 && (std::memcmp(p + 4, "crx ", 4) == 0 || (p[0] == 0 && p[1] == 0))) base += 2;
    } else if (profile == CameraProfile::Insta360Insv) {
        if (hevc && rem >= 6 && p[0] == 0 && p[1] == 0) base += 2;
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

    // 1. Find seed cluster containing a valid keyframe (and inline SPS/PPS/VPS if no donor).
    size_t seedIdx = std::string::npos;
    for (size_t i = 0; i < clusters.size(); ++i) {
        if (clusters[i].size() < 16) continue;
        const auto w = hevc ? walkHevcStream(clusters[i].data(), clusters[i].size(), false)
                            : walkAvcStream(clusters[i].data(), clusters[i].size(), false);
        bool hasKey = false;
        for (const auto& f : w.frames) {
            if (f.keyframe) { hasKey = true; break; }
        }
        if (hasKey) { seedIdx = i; break; }
    }
    if (seedIdx == std::string::npos) return {};

    // 2. Greedily chain non-contiguous continuation clusters by scoring partial-NAL handoffs.
    std::vector<bool> used(clusters.size(), false);
    used[seedIdx] = true;
    std::vector<uint8_t> stitched = clusters[seedIdx];
    for (size_t step = 0; step < clusters.size(); ++step) {
        const auto w = hevc ? walkHevcStream(stitched.data(), stitched.size(), false)
                            : walkAvcStream(stitched.data(), stitched.size(), false);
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
    const auto finalWalk = hevc ? walkHevcStream(stitched.data(), stitched.size(), true)
                                : walkAvcStream(stitched.data(), stitched.size(), true);
    if (finalWalk.frames.empty()) return {};

    CodecProfile prof;
    if (donorProfile && !donorProfile->spsPps.empty()) {
        prof = *donorProfile;
    } else {
        prof.codec = hevc ? CodecProfile::Hevc : CodecProfile::Avc;
        prof.timescale = 90000;
        prof.frameDuration = 3000;
        size_t pOff = 0;
        bool sawSps = false, sawPps = false, sawVps = !hevc;
        while (pOff + 6 <= stitched.size() && pOff < (1u << 20)) {
            const uint32_t len = rdBe32(stitched.data() + pOff);
            if (len == 0 || len > stitched.size() - pOff - 4) break;
            if (hevc) {
                const uint8_t t = (stitched[pOff + 4] >> 1) & 0x3F;
                if (t <= 21) break;
                if (t == 32) sawVps = true;
                if (t == 33) { sawSps = true; parseHevcSpsDimensions(stitched.data() + pOff + 4, len, prof.width, prof.height); }
                if (t == 34) sawPps = true;
                if (t == 32 || t == 33 || t == 34) {
                    prof.spsPps.insert(prof.spsPps.end(), stitched.begin() + static_cast<ptrdiff_t>(pOff),
                                       stitched.begin() + static_cast<ptrdiff_t>(pOff + 4 + len));
                }
            } else {
                const uint8_t t = stitched[pOff + 4] & 0x1F;
                if (t == 1 || t == 5) break;
                if (t == 7) { sawSps = true; parseAvcSpsDimensions(stitched.data() + pOff + 4, len, prof.width, prof.height); }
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

    VideoReconstructor vr;
    return vr.assembleMovie(prof, finalWalk.frames, stitched);
}

} // namespace carver
} // namespace byteback
