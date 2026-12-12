#include "carver/video_reconstructor.h"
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

void writeMvhd(std::vector<uint8_t>& v, uint32_t timescale, uint32_t duration) {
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
    be32(v, 2); // next track id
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
    size_t keyCount = 0;
    for (const auto& f : frames) {
        if (f.keyframe) ++keyCount;
    }
    if (keyCount == 0 || frames.empty()) return {};
    if (profile.codec != CodecProfile::Avc && profile.codec != CodecProfile::Hevc) return {};
    for (const auto& f : frames) {
        if (f.offset + f.length > mdatPayload.size() || f.length == 0) return {};
    }

    std::vector<uint8_t> avcC;
    if (profile.codec == CodecProfile::Avc) {
        if (!buildAvcC(profile.spsPps, avcC)) return {};
    } else {
        if (!buildHvcC(profile.spsPps, avcC)) return {};
    }

    std::vector<uint8_t> out;
    BoxWriter w(out);

    const size_t ftyp = w.begin("ftyp");
    fourcc(out, "isom");
    be32(out, 0x200);
    fourcc(out, "isom");
    fourcc(out, "iso2");
    fourcc(out, "avc1");
    fourcc(out, "mp41");
    w.end(ftyp);

    // Split by track: video keeps stream order, audio frames are ADTS-framed
    // in the source but stored headerless (raw AAC) behind mp4a/esds.
    std::vector<size_t> videoIdx, audioIdx;
    for (size_t i = 0; i < frames.size(); ++i) {
        if (frames[i].track == 1) audioIdx.push_back(i); else videoIdx.push_back(i);
    }
    if (videoIdx.empty()) return {};

    // Audio codec config from the first ADTS header (sample-rate index and
    // channel configuration feed both the esds descriptor and mdhd timescale).
    uint8_t aacObjectType = 2, aacSrIdx = 3, aacChan = 2;
    if (!audioIdx.empty()) {
        const auto& a0 = frames[audioIdx.front()];
        if (a0.length >= 7 && a0.offset + 7 <= mdatPayload.size() &&
            mdatPayload[a0.offset] == 0xFF) {
            const uint8_t* h = mdatPayload.data() + a0.offset;
            aacObjectType = static_cast<uint8_t>(((h[2] >> 6) & 0x3) + 1);
            aacSrIdx = static_cast<uint8_t>((h[2] >> 2) & 0xF);
            aacChan = static_cast<uint8_t>(((h[2] & 1) << 2) | ((h[3] >> 6) & 3));
        }
    }
    static const uint32_t kAacRates[13] = {96000, 88200, 64000, 48000, 44100, 32000, 24000,
                                           22050, 16000, 12000, 11025, 8000, 7350};
    const uint32_t audioRate = aacSrIdx < 13 ? kAacRates[aacSrIdx] : 48000;

    const size_t mdat = w.begin("mdat");
    std::vector<uint64_t> chunkOffsets; // per input frame index, stream order
    for (const auto& f : frames) {
        chunkOffsets.push_back(out.size());
        if (f.track == 1) {
            // Strip the 7-byte ADTS header: MP4 audio samples are raw AAC.
            out.insert(out.end(), mdatPayload.begin() + f.offset + 7, mdatPayload.begin() + f.offset + f.length);
        } else {
            out.insert(out.end(), mdatPayload.begin() + f.offset, mdatPayload.begin() + f.offset + f.length);
        }
    }
    w.end(mdat);

    const uint32_t videoFrames = static_cast<uint32_t>(videoIdx.size());
    const uint32_t duration = videoFrames * profile.frameDuration;
    const size_t moov = w.begin("moov");
    {
        const size_t mvhd = w.begin("mvhd");
        writeMvhd(out, profile.timescale, duration);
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
                        fullBoxHeader(out, 0, 1); // self-contained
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
                            const bool hevc = profile.codec == CodecProfile::Hevc;
                            const size_t avc1 = w.begin(hevc ? "hvc1" : "avc1");
                            for (int i = 0; i < 6; ++i) out.push_back(0);
                            be16(out, 1); // data reference index
                            be16(out, 0); be16(out, 0);
                            be32(out, 0); be32(out, 0); be32(out, 0);
                            be16(out, static_cast<uint16_t>(profile.width));
                            be16(out, static_cast<uint16_t>(profile.height));
                            be32(out, 0x00480000); // 72 dpi horiz
                            be32(out, 0x00480000); // 72 dpi vert
                            be32(out, 0);
                            be16(out, 1);
                            out.insert(out.end(), 32, 0); // compressor name
                            be16(out, 0x0018); // depth 24
                            be16(out, 0xFFFF);
                            {
                                const size_t avcc = w.begin(hevc ? "hvcC" : "avcC");
                                out.insert(out.end(), avcC.begin(), avcC.end());
                                w.end(avcc);
                            }
                            w.end(avc1);
                        }
                        w.end(stsd);

                        const size_t stts = w.begin("stts");
                        fullBoxHeader(out, 0, 0);
                        be32(out, 1);
                        be32(out, videoFrames);
                        be32(out, profile.frameDuration);
                        w.end(stts);

                        // stsc: one chunk per sample
                        const size_t stsc = w.begin("stsc");
                        fullBoxHeader(out, 0, 0);
                        be32(out, 1);
                        be32(out, 1); // first chunk
                        be32(out, 1); // samples per chunk
                        be32(out, 1); // sample description index
                        w.end(stsc);

                        const size_t stsz = w.begin("stsz");
                        fullBoxHeader(out, 0, 0);
                        be32(out, 0); // variable sizes
                        be32(out, videoFrames);
                        for (size_t vi : videoIdx) be32(out, frames[vi].length);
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
            // ISO/IEC 14496-12 sound track: mp4a sample entry with an esds
            // carrying the AudioSpecificConfig recovered from the ADTS header.
            const uint32_t audioFrames = static_cast<uint32_t>(audioIdx.size());
            const uint32_t audioDuration = audioFrames * 1024; // AAC frame = 1024 samples
            const size_t atrak = w.begin("trak");
            {
                const size_t tkhd = w.begin("tkhd");
                writeTkhd(out, 2, 0, 0, audioDuration);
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
                                be16(out, 1); // data reference index
                                be32(out, 0); be32(out, 0); // reserved
                                be16(out, static_cast<uint16_t>(aacChan));
                                be16(out, 16); // sample size
                                be16(out, 0); be16(out, 0);
                                be32(out, audioRate << 16); // 16.16 fixed point
                                {
                                    // esds per ISO/IEC 14496-1: ES_Descriptor(0x03)
                                    // -> DecoderConfigDescriptor(0x04)
                                    // -> DecoderSpecificInfo(0x05, AudioSpecificConfig)
                                    const size_t esds = w.begin("esds");
                                    fullBoxHeader(out, 0, 0);
                                    // AudioSpecificConfig: objectType(5) srIdx(4) chan(4)
                                    const uint16_t asc = static_cast<uint16_t>(
                                        ((aacObjectType & 0x1F) << 11) |
                                        ((aacSrIdx & 0xF) << 7) |
                                        ((aacChan & 0xF) << 3));
                                    out.push_back(0x03); out.push_back(23); // ES_Descriptor
                                    be16(out, 2);  // ES_ID = track 2
                                    out.push_back(0); // flags
                                    out.push_back(0x04); out.push_back(15); // DecoderConfigDescriptor
                                    out.push_back(0x40); // objectTypeIndication: AAC
                                    out.push_back(0x15); // streamType audio(5)<<3 | upstream 0 | reserved 1
                                    out.push_back(0); out.push_back(0); out.push_back(0); // bufferSizeDB
                                    be32(out, 0); be32(out, 0); // max/avg bitrate unknown
                                    out.push_back(0x05); out.push_back(2); // DecoderSpecificInfo
                                    be16(out, asc);
                                    out.push_back(0x06); out.push_back(1); out.push_back(2); // SLConfig predefined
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
                            for (size_t ai : audioIdx) be32(out, frames[ai].length - 7); // ADTS stripped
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
    }
    w.end(moov);

    return out;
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
    const uint8_t* stsz = movie.data() + stszAt + 4;
    const uint32_t count = rdBe32(stsz + 4);
    if (index >= count) return {};
    const uint32_t frameLen = rdBe32(stsz + 8 + 4 * index);
    const uint8_t* co64 = movie.data() + co64At + 4;
    const uint32_t chunks = rdBe32(co64);
    if (index >= chunks) return {};
    const uint8_t* p = co64 + 4 + 8 * index;
    const uint64_t off = (static_cast<uint64_t>(rdBe32(p)) << 32) | rdBe32(p + 4);
    if (off + frameLen > movie.size()) return {};
    return std::vector<uint8_t>(movie.begin() + off, movie.begin() + off + frameLen);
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
    const uint8_t* stsz = movie.data() + stszAt + 4;
    const uint32_t count = rdBe32(stsz + 4);
    if (index >= count) return {};
    const uint32_t frameLen = rdBe32(stsz + 8 + 4 * index);
    const uint8_t* co64 = movie.data() + co64At + 4;
    const uint32_t chunks = rdBe32(co64);
    if (index >= chunks) return {};
    const uint8_t* p = co64 + 4 + 8 * index;
    const uint64_t off = (static_cast<uint64_t>(rdBe32(p)) << 32) | rdBe32(p + 4);
    if (off + frameLen > movie.size()) return {};
    return std::vector<uint8_t>(movie.begin() + off, movie.begin() + off + frameLen);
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

    int keys = 0;
    uint64_t packed = 0;
    for (const auto& f : frames) {
        if (f.keyframe) ++keys;
        packed += f.length;
    }
    if (keys == 0) return out;

    // Serialize the parameters recovery needs: profile + frame index.
    static const char* hex = "0123456789abcdef";
    auto hexEnc = [&](const std::vector<uint8_t>& v) {
        std::string s;
        s.reserve(v.size() * 2);
        for (uint8_t b : v) {
            s.push_back(hex[b >> 4]);
            s.push_back(hex[b & 0xF]);
        }
        return s;
    };
    std::string json = "{";
    json += "\"codec\":\"avc\"";
    json += ",\"width\":" + std::to_string(profile.width);
    json += ",\"height\":" + std::to_string(profile.height);
    json += ",\"timescale\":" + std::to_string(profile.timescale);
    json += ",\"frameDuration\":" + std::to_string(profile.frameDuration);
    json += ",\"spsPpsHex\":\"" + hexEnc(profile.spsPps) + "\"";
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
            if (!isAvc && !isHevc) { ep += entryLen; continue; }

            // Visual sample entry: width/height 2-byte BE at fixed offsets
            // (8 hdr + 6 res + 2 dref + 2 + 2 + 12 predef = width at +32).
            if (entryLen < 86) break;
            const uint32_t width = static_cast<uint32_t>((data[ep + 32] << 8) | data[ep + 33]);
            const uint32_t height = static_cast<uint32_t>((data[ep + 34] << 8) | data[ep + 35]);

            ChildBox cfg;
            std::vector<uint8_t> params;
            const size_t childAt = ep + 86;
            const size_t entryEnd = ep + entryLen;
            bool ok = false;
            if (isAvc && findChildBox(data, childAt, entryEnd, "avcC", cfg)) {
                ok = parseAvcC(data + cfg.payload, static_cast<size_t>(cfg.len), params);
            } else if (isHevc && findChildBox(data, childAt, entryEnd, "hvcC", cfg)) {
                ok = parseHvcC(data + cfg.payload, static_cast<size_t>(cfg.len), params);
            }
            if (ok && width > 0 && height > 0) {
                out.codec = isAvc ? CodecProfile::Avc : CodecProfile::Hevc;
                out.width = width;
                out.height = height;
                out.timescale = timescale > 0 ? timescale : 90000;
                out.frameDuration = out.timescale / 30; // shortcut: assume 30 fps
                out.spsPps = std::move(params);
                return true;
            }
            ep += entryLen;
        }
    }
    return false;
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

    std::vector<uint8_t> payloadVec(payload, payload + size);
    VideoReconstructor rec;
    const auto movie = rec.assembleMovie(profile, walk.frames, payloadVec);
    if (movie.empty()) return out;

    int keys = 0;
    uint64_t packed = 0;
    for (const auto& f : walk.frames) {
        if (f.keyframe) ++keys;
        packed += f.length;
    }
    if (keys == 0) return out;

    static const char* hex = "0123456789abcdef";
    auto hexEnc = [&](const std::vector<uint8_t>& v) {
        std::string s;
        s.reserve(v.size() * 2);
        for (uint8_t b : v) {
            s.push_back(hex[b >> 4]);
            s.push_back(hex[b & 0xF]);
        }
        return s;
    };
    std::string json = "{";
    json += "\"codec\":\"hevc\"";
    json += ",\"width\":" + std::to_string(profile.width);
    json += ",\"height\":" + std::to_string(profile.height);
    json += ",\"timescale\":" + std::to_string(profile.timescale);
    json += ",\"frameDuration\":" + std::to_string(profile.frameDuration);
    json += ",\"spsPpsHex\":\"" + hexEnc(profile.spsPps) + "\"";
    json += ",\"frames\":[";
    for (size_t i = 0; i < walk.frames.size(); ++i) {
        if (i) json += ",";
        json += "[" + std::to_string(walk.frames[i].offset) + "," + std::to_string(walk.frames[i].length) +
                (walk.frames[i].keyframe ? ",1" : ",0") + "," + std::to_string(walk.frames[i].track) + "]";
    }
    json += "]}";

    out.ok = true;
    out.frameCount = static_cast<int>(walk.frames.size());
    out.keyframes = keys;
    out.packedVideoBytes = packed;
    out.width = profile.width;
    out.height = profile.height;
    out.paramsJson = std::move(json);
    return out;
}

} // namespace carver
} // namespace byteback
