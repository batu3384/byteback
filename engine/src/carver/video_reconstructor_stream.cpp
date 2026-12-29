#include "carver/video_reconstructor.h"
#include "carver/avc_utils.h"

#include <algorithm>
#include <climits>
#include <cstring>
#include <map>
#include <utility>
#include <vector>

namespace byteback {
namespace carver {

namespace {

uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t rdBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}

void wrBe32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
}

bool extractFirstAvcSpsLocal(const std::vector<uint8_t>& spsPps, AvcSpsInfo& out) {
    size_t off = 0;
    while (off + 5 <= spsPps.size()) {
        const uint32_t len = rdBe32(spsPps.data() + off);
        if (len == 0 || len > spsPps.size() - off - 4) break;
        const uint8_t* nal = spsPps.data() + off + 4;
        if ((nal[0] & 0x1F) == 7 && parseAvcSpsInfo(nal, len, out)) return true;
        off += 4 + len;
    }
    return false;
}

bool extractFirstHevcSpsAndPps(const std::vector<uint8_t>& paramNals,
                               HevcSpsInfo& spsOut, bool& hasPpsOut, HevcPpsInfo& ppsOut) {
    bool foundSps = false;
    hasPpsOut = false;
    size_t off = 0;
    while (off + 6 <= paramNals.size()) {
        const uint32_t len = rdBe32(paramNals.data() + off);
        if (len == 0 || len > paramNals.size() - off - 4) break;
        const uint8_t* nal = paramNals.data() + off + 4;
        const uint8_t t = (nal[0] >> 1) & 0x3F;
        if (t == 33 && !foundSps && parseHevcSpsInfo(nal, len, spsOut)) {
            foundSps = true;
        } else if (t == 34 && !hasPpsOut && parseHevcPpsInfo(nal, len, ppsOut)) {
            hasPpsOut = true;
        }
        off += 4 + len;
    }
    return foundSps;
}

void copyAudioMeta(const CodecProfile* ref, CodecProfile& dst) {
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

// Compute display-order CTS offsets for one GOP given decoded POC values.
bool assignGopCtsOffsets(const std::vector<int64_t>& pocs,
                         const std::vector<size_t>& videoIndices,
                         size_t gopStart, int64_t frameDur,
                         std::vector<VideoFrame>& frames) {
    const size_t gopLen = pocs.size();
    if (gopLen < 2) return false;
    bool sawReordering = false;
    for (size_t k = 1; k < gopLen; ++k) {
        if (pocs[k] < pocs[k - 1]) {
            sawReordering = true;
            break;
        }
    }
    if (!sawReordering) return false;

    std::vector<size_t> order(gopLen);
    for (size_t k = 0; k < gopLen; ++k) order[k] = k;
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        return pocs[a] < pocs[b];
    });
    std::vector<size_t> displayRank(gopLen, 0);
    for (size_t rank = 0; rank < gopLen; ++rank) {
        displayRank[order[rank]] = rank;
    }
    bool anyNonZero = false;
    for (size_t k = 0; k < gopLen; ++k) {
        const int64_t delta = static_cast<int64_t>(displayRank[k]) - static_cast<int64_t>(k);
        const int64_t offTicks = delta * frameDur;
        if (offTicks >= INT32_MIN && offTicks <= INT32_MAX) {
            frames[videoIndices[gopStart + k]].ctsOffset = static_cast<int32_t>(offTicks);
            if (offTicks != 0) anyNonZero = true;
        }
    }
    return anyNonZero;
}

// Walk AV1 OBUs inside a payload buffer into temporal-unit VideoFrames.
bool walkAv1Payload(const uint8_t* data, size_t size,
                    std::vector<VideoFrame>& framesOut,
                    std::vector<uint8_t>& av1cOut,
                    uint32_t& widthOut, uint32_t& heightOut,
                    const CodecProfile* ref) {
    framesOut.clear();
    av1cOut.clear();
    widthOut = 0;
    heightOut = 0;
    if (!data || size < 8) return false;

    if (ref && ref->codec == CodecProfile::Av1 && !ref->spsPps.empty() &&
        ref->width > 0 && ref->height > 0) {
        av1cOut = ref->spsPps;
        widthOut = ref->width;
        heightOut = ref->height;
    }

    size_t pos = 0;
    size_t curStart = 0;
    bool inFrame = false;
    bool curKey = false;
    bool curHasPicture = false;

    auto flushCurrent = [&](size_t endPos) {
        if (inFrame && curHasPicture && endPos > curStart) {
            VideoFrame vf;
            vf.offset = curStart;
            vf.length = static_cast<uint32_t>(endPos - curStart);
            vf.keyframe = curKey;
            vf.track = 0;
            framesOut.push_back(vf);
        }
        inFrame = false;
        curKey = false;
        curHasPicture = false;
    };

    while (pos + 2 <= size) {
        uint8_t obuType = 0;
        uint64_t total = 0;
        size_t payOff = 0;
        if (!parseAv1ObuHeader(data + pos, size - pos, obuType, total, payOff)) break;
        if (total == 0 || pos + total > size) break;

        if (obuType == 2) {
            // OBU_TEMPORAL_DELIMITER starts a new temporal unit (frame).
            flushCurrent(pos);
            curStart = pos;
            inFrame = true;
        } else if (obuType == 1) {
            // OBU_SEQUENCE_HEADER
            if (av1cOut.empty()) {
                Av1SeqInfo info;
                std::vector<uint8_t> rec;
                if (buildAv1CodecConfigRecord(data + pos, static_cast<size_t>(total), rec, &info)) {
                    av1cOut = std::move(rec);
                    widthOut = info.width;
                    heightOut = info.height;
                }
            }
            if (inFrame && curHasPicture) {
                flushCurrent(pos);
            }
            if (!inFrame) {
                curStart = pos;
                inFrame = true;
            }
        } else if (obuType == 3 || obuType == 6) {
            // OBU_FRAME_HEADER or OBU_FRAME
            if (inFrame && curHasPicture) {
                flushCurrent(pos);
            }
            if (!inFrame) {
                curStart = pos;
                inFrame = true;
            }
            if (isAv1KeyframeObuPayload(data + pos + payOff,
                                        static_cast<size_t>(total) - payOff)) {
                curKey = true;
            }
            curHasPicture = true;
        } else if (!inFrame) {
            curStart = pos;
            inFrame = true;
        }
        pos += static_cast<size_t>(total);
    }
    flushCurrent(pos);

    if (framesOut.empty() || av1cOut.empty() || widthOut == 0 || heightOut == 0) {
        return false;
    }
    bool anyKey = false;
    for (const auto& f : framesOut) {
        if (f.keyframe) { anyKey = true; break; }
    }
    return anyKey;
}

// Walk top-level boxes of a fragmented MP4 (ftyp/styp + moov? + [moof][mdat]...)
// collecting surviving mdat slices and an embedded initial moov if present.
struct Fmp4Slice {
    uint64_t fileOff = 0;
    uint64_t len = 0;
};

bool scanFragmentedMp4Layout(
    uint64_t fileSize,
    const std::function<size_t(uint64_t off, uint8_t* dst, size_t want)>& readAt,
    std::vector<Fmp4Slice>& mdatSlicesOut,
    CodecProfile& initProfileOut,
    bool& hasInitProfileOut) {
    mdatSlicesOut.clear();
    hasInitProfileOut = false;
    if (fileSize < 32 || !readAt) return false;

    uint64_t pos = 0;
    bool sawMoof = false;
    int boxCount = 0;
    uint8_t hdr[16]{};

    while (pos + 8 <= fileSize && boxCount < 100000) {
        ++boxCount;
        const size_t want = static_cast<size_t>(std::min<uint64_t>(16ull, fileSize - pos));
        if (readAt(pos, hdr, want) < 8) break;
        uint64_t boxSize = rdBe32(hdr);
        uint64_t hdrLen = 8;
        if (boxSize == 1ull) {
            if (want < 16) break;
            boxSize = rdBe64(hdr + 8);
            hdrLen = 16;
        } else if (boxSize == 0ull) {
            boxSize = fileSize - pos;
        }
        if (boxSize < hdrLen) break;
        // Validate printable ASCII fourcc so corruption stops cleanly.
        bool validFcc = true;
        for (int k = 4; k < 8; ++k) {
            if (hdr[k] < 0x20 || hdr[k] > 0x7E) { validFcc = false; break; }
        }
        if (!validFcc) break;

        const bool truncated = (pos + boxSize > fileSize);
        const uint64_t availBox = truncated ? (fileSize - pos) : boxSize;
        const uint64_t payOff = pos + hdrLen;
        const uint64_t payLen = availBox > hdrLen ? (availBox - hdrLen) : 0ull;

        if (std::memcmp(hdr + 4, "moov", 4) == 0 && !truncated && !hasInitProfileOut &&
            availBox <= (64ull << 20)) {
            std::vector<uint8_t> moovBuf(static_cast<size_t>(availBox));
            if (readAt(pos, moovBuf.data(), moovBuf.size()) == moovBuf.size()) {
                hasInitProfileOut = harvestReferenceProfile(moovBuf.data(), moovBuf.size(), initProfileOut);
            }
        } else if (std::memcmp(hdr + 4, "moof", 4) == 0) {
            sawMoof = true;
        } else if (std::memcmp(hdr + 4, "mdat", 4) == 0 && payLen >= 16) {
            mdatSlicesOut.push_back({payOff, payLen});
        }

        if (truncated) break;
        pos += boxSize;
    }
    return sawMoof && !mdatSlicesOut.empty();
}

// --- MPEG-TS (188B / 192B AVCHD) & Annex-B H.264/H.265 demuxer -------------

bool detectMpegTsStride(const uint8_t* probe, size_t len, size_t& strideOut, size_t& syncOffOut) {
    for (size_t stride : {size_t{188}, size_t{192}}) {
        if (len < stride * 4u) continue;
        for (size_t start = 0; start < stride && start + stride * 3u < len; ++start) {
            if (probe[start] == 0x47u &&
                probe[start + stride] == 0x47u &&
                probe[start + stride * 2u] == 0x47u &&
                probe[start + stride * 3u] == 0x47u) {
                strideOut = stride;
                syncOffOut = start;
                return true;
            }
        }
    }
    return false;
}

bool findNextStartCode(const uint8_t* data, size_t size, size_t from,
                       size_t& scPosOut, size_t& scLenOut) {
    for (size_t i = from; i + 3 <= size; ++i) {
        if (data[i] == 0x00 && data[i + 1] == 0x00) {
            if (data[i + 2] == 0x01) {
                scPosOut = i;
                scLenOut = 3;
                return true;
            }
            if (i + 4 <= size && data[i + 2] == 0x00 && data[i + 3] == 0x01) {
                scPosOut = i;
                scLenOut = 4;
                return true;
            }
        }
    }
    return false;
}

// Convert Annex-B H.264/H.265 byte stream into 4-byte length-prefixed AVCC/HVCC
// buffer and detect whether it is H.264 or H.265.
bool convertAnnexBToLengthPrefixed(const uint8_t* annexB, size_t size,
                                   std::vector<uint8_t>& outPayload,
                                   bool& isHevcOut) {
    outPayload.clear();
    isHevcOut = false;
    if (!annexB || size < 16) return false;

    size_t pos = 0;
    size_t scPos = 0, scLen = 0;
    if (!findNextStartCode(annexB, size, 0, scPos, scLen) || scPos > 4096u) return false;

    int avcParamHits = 0, hevcParamHits = 0;
    int avcVclHits = 0, hevcVclHits = 0;

    std::vector<std::pair<size_t, size_t>> nals;
    pos = scPos;
    while (pos < size) {
        const size_t nalStart = scPos + scLen;
        size_t nextSc = 0, nextScLen = 0;
        const bool hasNext = findNextStartCode(annexB, size, nalStart, nextSc, nextScLen);
        size_t nalEnd = hasNext ? nextSc : size;
        // Strip trailing zero padding bytes before next start code.
        while (nalEnd > nalStart && annexB[nalEnd - 1] == 0x00) --nalEnd;
        const size_t nalLen = nalEnd > nalStart ? (nalEnd - nalStart) : 0;
        if (nalLen >= 2 && nalLen <= (32u << 20)) {
            const uint8_t b0 = annexB[nalStart];
            if ((b0 & 0x80) == 0) {
                nals.push_back({nalStart, nalLen});
                const uint8_t avcType = b0 & 0x1F;
                if (avcType == 7 || avcType == 8) ++avcParamHits;
                else if (avcType == 1 || avcType == 5) ++avcVclHits;
                if (nalLen >= 3 && (annexB[nalStart + 1] & 0x07) != 0) {
                    const uint8_t hevcType = (b0 >> 1) & 0x3F;
                    if (hevcType == 32 || hevcType == 33 || hevcType == 34) ++hevcParamHits;
                    else if (hevcType <= 21) ++hevcVclHits;
                }
            }
        }
        if (!hasNext) break;
        scPos = nextSc;
        scLen = nextScLen;
        pos = scPos;
    }

    if (nals.empty()) return false;
    isHevcOut = (hevcParamHits > avcParamHits) ||
                (hevcParamHits > 0 && avcParamHits == 0) ||
                (avcParamHits == 0 && hevcParamHits == 0 && hevcVclHits > avcVclHits);

    outPayload.reserve(size + nals.size() * 2u);
    for (const auto& nr : nals) {
        wrBe32(outPayload, static_cast<uint32_t>(nr.second));
        outPayload.insert(outPayload.end(),
                          annexB + nr.first,
                          annexB + nr.first + nr.second);
    }
    return !outPayload.empty();
}

// Extract elementary video (PES 0xE0..0xEF) and optional ADTS AAC audio
// (PES 0xC0..0xDF) streams from an MPEG-TS (188B) or AVCHD BDAV (192B) stream.
bool demuxMpegTsStreams(
    uint64_t fileSize, size_t stride, size_t syncOff,
    const std::function<size_t(uint64_t off, uint8_t* dst, size_t want)>& readAt,
    std::vector<uint8_t>& videoEsOut,
    std::vector<uint8_t>& audioEsOut) {
    videoEsOut.clear();
    audioEsOut.clear();
    // Bounded elementary demux cap (256 MiB) to keep RAM bounded when converting TS.
    constexpr uint64_t kMaxTsDemux = 256ull << 20;
    const uint64_t limit = std::min<uint64_t>(fileSize, kMaxTsDemux);
    constexpr size_t kChunkPackets = 2048u;
    std::vector<uint8_t> buf(kChunkPackets * stride);

    uint16_t videoPid = 0xFFFFu;
    uint16_t audioPid = 0xFFFFu;
    std::map<uint16_t, uint8_t> pidStreamId;

    uint64_t pos = syncOff;
    while (pos + stride <= limit) {
        const uint64_t remPkts = (limit - pos) / stride;
        const size_t takePkts = static_cast<size_t>(std::min<uint64_t>(remPkts, kChunkPackets));
        const size_t wantBytes = takePkts * stride;
        const size_t got = readAt(pos, buf.data(), wantBytes);
        if (got < stride) break;
        const size_t gotPkts = got / stride;

        for (size_t i = 0; i < gotPkts; ++i) {
            const uint8_t* pkt = buf.data() + i * stride;
            if (pkt[0] != 0x47u) continue;
            const bool pusi = (pkt[1] & 0x40u) != 0;
            const uint16_t pid = static_cast<uint16_t>(((pkt[1] & 0x1Fu) << 8) | pkt[2]);
            if (pid == 0x0000u || pid == 0x1FFFu) continue;
            const uint8_t afc = static_cast<uint8_t>((pkt[3] >> 4) & 0x03u);
            if ((afc & 0x01u) == 0) continue; // no payload
            size_t payOff = 4;
            if (afc & 0x02u) {
                if (payOff >= 188u) continue;
                const uint8_t afLen = pkt[payOff];
                payOff += 1u + afLen;
            }
            if (payOff >= 188u) continue;
            const uint8_t* pay = pkt + payOff;
            size_t payLen = 188u - payOff;

            if (pusi && payLen >= 9 && pay[0] == 0x00 && pay[1] == 0x00 && pay[2] == 0x01) {
                const uint8_t sid = pay[3];
                const uint8_t hdrDataLen = pay[8];
                const size_t pesHdr = 9u + hdrDataLen;
                if (pesHdr > payLen) continue;
                pidStreamId[pid] = sid;
                if (sid >= 0xE0u && sid <= 0xEFu && videoPid == 0xFFFFu) videoPid = pid;
                if (sid >= 0xC0u && sid <= 0xDFu && audioPid == 0xFFFFu) audioPid = pid;
                pay += pesHdr;
                payLen -= pesHdr;
            }
            if (payLen == 0) continue;
            if (pid == videoPid) {
                videoEsOut.insert(videoEsOut.end(), pay, pay + payLen);
            } else if (pid == audioPid) {
                audioEsOut.insert(audioEsOut.end(), pay, pay + payLen);
            }
        }
        pos += static_cast<uint64_t>(gotPkts) * stride;
    }
    return !videoEsOut.empty();
}

void parseAdtsAudioFrames(const std::vector<uint8_t>& adts,
                          std::vector<std::vector<uint8_t>>& framesOut,
                          uint32_t& sampleRateOut, uint8_t& channelsOut) {
    static constexpr uint32_t kRates[13] = {
        96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350
    };
    framesOut.clear();
    sampleRateOut = 48000;
    channelsOut = 2;
    size_t pos = 0;
    while (pos + 7 <= adts.size()) {
        if (adts[pos] != 0xFFu || (adts[pos + 1] & 0xF6u) != 0xF0u) {
            ++pos;
            continue;
        }
        const uint8_t srIdx = static_cast<uint8_t>((adts[pos + 2] >> 2) & 0x0Fu);
        const uint8_t chCfg = static_cast<uint8_t>(((adts[pos + 2] & 0x01u) << 2) | ((adts[pos + 3] >> 6) & 0x03u));
        const uint32_t flen = ((static_cast<uint32_t>(adts[pos + 3] & 0x03u)) << 11) |
                              (static_cast<uint32_t>(adts[pos + 4]) << 3) |
                              ((static_cast<uint32_t>(adts[pos + 5]) >> 5) & 0x07u);
        const size_t hdrLen = (adts[pos + 1] & 0x01u) ? 7u : 9u;
        if (srIdx >= 13u || flen <= hdrLen || pos + flen > adts.size()) {
            ++pos;
            continue;
        }
        if (framesOut.empty()) {
            sampleRateOut = kRates[srIdx];
            channelsOut = (chCfg >= 1 && chCfg <= 7) ? chCfg : 2u;
        }
        framesOut.emplace_back(adts.begin() + static_cast<ptrdiff_t>(pos),
                               adts.begin() + static_cast<ptrdiff_t>(pos + flen));
        pos += flen;
    }
}

void fillStats(const CodecProfile& prof, const std::vector<VideoFrame>& frames,
               bool hasBFrameSync, bool usedRef, bool fmp4, bool annexB, bool ts,
               VideoRepairStats* statsOut) {
    if (!statsOut) return;
    *statsOut = VideoRepairStats{};
    statsOut->codec = prof.codec;
    statsOut->width = prof.width;
    statsOut->height = prof.height;
    statsOut->hasBFrameSync = hasBFrameSync;
    statsOut->usedReference = usedRef;
    statsOut->fragmentedMp4 = fmp4;
    statsOut->annexBStream = annexB;
    statsOut->mpegTsStream = ts;
    for (const auto& f : frames) {
        if (f.track == 0) {
            ++statsOut->videoFrames;
            if (f.keyframe) ++statsOut->keyframes;
        } else {
            ++statsOut->audioSamples;
            statsOut->hasAudio = true;
        }
    }
    if (prof.timescale > 0 && prof.frameDuration > 0 && statsOut->videoFrames > 0) {
        statsOut->durationSec =
            static_cast<double>(statsOut->videoFrames) * static_cast<double>(prof.frameDuration) /
            static_cast<double>(prof.timescale);
    }
}

} // namespace

bool populateHevcCtsOffsets(const uint8_t* payload, size_t size,
                            const CodecProfile& profile,
                            std::vector<VideoFrame>& frames) {
    if (!payload || size < 6 || frames.empty() || profile.codec != CodecProfile::Hevc) return false;
    return populateVideoCtsOffsetsStreaming(
        profile, frames,
        [payload, size](uint64_t relOff, uint8_t* dst, size_t want) -> size_t {
            if (relOff >= size) return 0;
            const size_t avail = static_cast<size_t>(std::min<uint64_t>(want, size - relOff));
            std::memcpy(dst, payload + relOff, avail);
            return avail;
        });
}

bool populateVideoCtsOffsetsStreaming(
    const CodecProfile& profile,
    std::vector<VideoFrame>& frames,
    const std::function<size_t(uint64_t relOff, uint8_t* dst, size_t want)>& readAt) {
    if (frames.empty() || !readAt) return false;
    if (profile.codec != CodecProfile::Avc && profile.codec != CodecProfile::Hevc) return false;

    const bool isHevc = (profile.codec == CodecProfile::Hevc);
    AvcSpsInfo avcSps;
    HevcSpsInfo hevcSps;
    HevcPpsInfo hevcPps;
    bool hasHevcPps = false;

    if (isHevc) {
        if (!extractFirstHevcSpsAndPps(profile.spsPps, hevcSps, hasHevcPps, hevcPps)) return false;
    } else {
        if (!extractFirstAvcSpsLocal(profile.spsPps, avcSps)) return false;
        if (avcSps.picOrderCntType != 0) return false;
    }

    const uint32_t log2Minus4 = isHevc ? hevcSps.log2MaxPicOrderCntLsbMinus4
                                       : avcSps.log2MaxPicOrderCntLsbMinus4;
    if (log2Minus4 > 12) return false;
    const int64_t maxPocLsb = 1ll << (log2Minus4 + 4u);
    const int64_t frameDur = profile.frameDuration > 0 ? static_cast<int64_t>(profile.frameDuration) : 3000ll;

    std::vector<size_t> videoIndices;
    videoIndices.reserve(frames.size());
    for (size_t i = 0; i < frames.size(); ++i) {
        if (frames[i].track == 0) videoIndices.push_back(i);
    }
    if (videoIndices.size() < 2) return false;

    std::vector<uint8_t> headBuf(256);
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

            for (size_t k = 0; k < gopLen; ++k) {
                const VideoFrame& vf = frames[videoIndices[gopStart + k]];
                if (vf.length < 6) { gopValid = false; break; }
                const size_t want = static_cast<size_t>(std::min<uint32_t>(vf.length, 256u));
                const size_t got = readAt(vf.offset, headBuf.data(), want);
                if (got < 6) { gopValid = false; break; }

                bool foundSlice = false;
                uint32_t pocLsb = 0;
                bool isIdr = false;
                bool updateRef = true;
                size_t pos = 0;
                while (pos + 6 <= got) {
                    const uint32_t nlen = rdBe32(headBuf.data() + pos);
                    if (nlen == 0) break;
                    const size_t availNal = std::min<size_t>(static_cast<size_t>(nlen), got - pos - 4);
                    const uint8_t* nal = headBuf.data() + pos + 4;
                    if (isHevc) {
                        const uint8_t t = (nal[0] >> 1) & 0x3F;
                        if (t <= 21) {
                            uint32_t st = 0;
                            if (hevcSlicePicOrderCntLsb(nal, availNal, hevcSps,
                                                        hasHevcPps ? &hevcPps : nullptr,
                                                        pocLsb, &st, &isIdr)) {
                                // H.265 §8.3.1: STSA/RASL/RADL/SLNR non-ref sub-layer 0 updates only when TemporalId==0 & ref
                                const uint8_t tid = static_cast<uint8_t>((nal[1] & 0x07u) - 1u);
                                const bool isSlnr = (t == 0 || t == 2 || t == 4 || t == 6 || t == 8);
                                updateRef = (tid == 0) && !isSlnr && (t != 6 && t != 7);
                                foundSlice = true;
                            }
                            break;
                        }
                    } else {
                        const uint8_t t = nal[0] & 0x1F;
                        if (t == 1 || t == 5) {
                            uint32_t st = 0, firstMb = 0;
                            if (avcSlicePicOrderCntLsb(nal, availNal, avcSps,
                                                       pocLsb, &st, &firstMb) && firstMb == 0) {
                                isIdr = (t == 5);
                                updateRef = (((nal[0] >> 5) & 0x03u) != 0);
                                foundSlice = true;
                            }
                            break;
                        }
                    }
                    if (pos + 4 + nlen > got) break;
                    pos += 4 + nlen;
                }
                if (!foundSlice) {
                    gopValid = false;
                    break;
                }
                int64_t poc = 0;
                if (isIdr) {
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
                    if (updateRef) {
                        prevPocMsb = pocMsb;
                        prevPocLsb = lsb;
                    }
                }
                pocs.push_back(poc);
            }
            if (gopValid && assignGopCtsOffsets(pocs, videoIndices, gopStart, frameDur, frames)) {
                anyNonZero = true;
            }
        }
        gopStart = gopEnd;
    }
    return anyNonZero;
}

bool harvestReferenceProfileStreaming(
    uint64_t fileSize,
    const std::function<size_t(uint64_t off, uint8_t* dst, size_t want)>& readAt,
    CodecProfile& out) {
    if (fileSize < 32 || !readAt) return false;
    constexpr uint64_t kMaxMoovBytes = 64ull << 20;

    uint64_t pos = 0;
    uint8_t hdr[16]{};
    int boxes = 0;
    while (pos + 8 <= fileSize && boxes < 4096) {
        ++boxes;
        const size_t want = static_cast<size_t>(std::min<uint64_t>(16ull, fileSize - pos));
        if (readAt(pos, hdr, want) < 8) break;
        uint64_t boxSize = rdBe32(hdr);
        uint64_t hdrLen = 8;
        if (boxSize == 1ull) {
            if (want < 16) break;
            boxSize = rdBe64(hdr + 8);
            hdrLen = 16;
        } else if (boxSize == 0ull) {
            boxSize = fileSize - pos;
        }
        if (boxSize < hdrLen || pos + boxSize > fileSize) break;
        if (std::memcmp(hdr + 4, "moov", 4) == 0 && boxSize <= kMaxMoovBytes) {
            std::vector<uint8_t> moovBuf(static_cast<size_t>(boxSize));
            if (readAt(pos, moovBuf.data(), moovBuf.size()) == moovBuf.size()) {
                return harvestReferenceProfile(moovBuf.data(), moovBuf.size(), out);
            }
            return false;
        }
        pos += boxSize;
    }
    return false;
}

bool locateMdatPayloadStreaming(
    uint64_t fileSize,
    const std::function<size_t(uint64_t off, uint8_t* dst, size_t want)>& readAt,
    uint64_t& payloadOff, uint64_t& payloadLen) {
    payloadOff = 0;
    payloadLen = 0;
    if (fileSize < 16 || !readAt) return false;

    uint64_t pos = 0;
    uint8_t hdr[16]{};
    int boxes = 0;
    while (pos + 8 <= fileSize && boxes < 4096) {
        ++boxes;
        const size_t want = static_cast<size_t>(std::min<uint64_t>(16ull, fileSize - pos));
        if (readAt(pos, hdr, want) < 8) break;
        uint64_t boxSize = rdBe32(hdr);
        uint64_t hdrLen = 8;
        if (boxSize == 1ull) {
            if (want < 16) break;
            boxSize = rdBe64(hdr + 8);
            hdrLen = 16;
            if (boxSize == 0ull) {
                // Unfinalized 64-bit mdat (largesize == 0).
                if (std::memcmp(hdr + 4, "mdat", 4) == 0) {
                    payloadOff = pos + 16ull;
                    payloadLen = fileSize > payloadOff ? (fileSize - payloadOff) : 0ull;
                    return payloadLen >= 16;
                }
                break;
            }
        } else if (boxSize == 0ull) {
            boxSize = fileSize - pos;
        }
        if (std::memcmp(hdr + 4, "mdat", 4) == 0) {
            if (boxSize < hdrLen) return false;
            payloadOff = pos + hdrLen;
            const uint64_t declared = boxSize - hdrLen;
            const uint64_t avail = fileSize > payloadOff ? (fileSize - payloadOff) : 0ull;
            payloadLen = std::min<uint64_t>(declared, avail);
            return payloadLen >= 16;
        }
        if (boxSize < hdrLen || pos + boxSize > fileSize) break;
        pos += boxSize;
    }
    return false;
}

ReconstructionOutcome analyzeAv1MdatPayload(const uint8_t* payload, size_t size,
                                            const CodecProfile* ref) {
    ReconstructionOutcome out;
    std::vector<VideoFrame> frames;
    std::vector<uint8_t> av1c;
    uint32_t w = 0, h = 0;
    if (!walkAv1Payload(payload, size, frames, av1c, w, h, ref)) return out;

    CodecProfile prof;
    prof.codec = CodecProfile::Av1;
    prof.width = w;
    prof.height = h;
    prof.timescale = (ref && ref->timescale > 0) ? ref->timescale : 90000u;
    prof.frameDuration = (ref && ref->frameDuration > 0) ? ref->frameDuration : 3000u;
    prof.spsPps = std::move(av1c);

    // Populate ReconstructionOutcome summary + JSON.
    out.ok = true;
    out.width = w;
    out.height = h;
    for (const auto& f : frames) {
        ++out.frameCount;
        if (f.keyframe) ++out.keyframes;
        out.packedVideoBytes += f.length;
    }
    std::string json = "{\"codec\":\"av1\",\"width\":" + std::to_string(w) +
                       ",\"height\":" + std::to_string(h) +
                       ",\"timescale\":" + std::to_string(prof.timescale) +
                       ",\"frameDuration\":" + std::to_string(prof.frameDuration) +
                       ",\"frames\":[";
    for (size_t i = 0; i < frames.size(); ++i) {
        if (i) json += ',';
        json += '[' + std::to_string(frames[i].offset) + ',' +
                std::to_string(frames[i].length) + ',' +
                (frames[i].keyframe ? '1' : '0') + ",0]";
    }
    json += "]}";
    out.paramsJson = std::move(json);
    return out;
}

bool repairVideoStream(
    uint64_t fileSize,
    const std::function<size_t(uint64_t off, uint8_t* dst, size_t want)>& readAt,
    const CodecProfile* donorProfile,
    const std::function<bool(const uint8_t*, size_t)>& writeChunk,
    VideoRepairStats* statsOut,
    uint64_t* outputBytesOut) {
    if (fileSize < 32 || !readAt || !writeChunk) return false;
    constexpr uint64_t kMaxStream = 64ull << 30;
    const uint64_t limitFile = std::min<uint64_t>(fileSize, kMaxStream);

    const size_t headSize = static_cast<size_t>(std::min<uint64_t>(limitFile, 65536ull));
    std::vector<uint8_t> headProbe(headSize);
    const size_t headGot = readAt(0, headProbe.data(), headSize);
    if (headGot < 16) return false;
    headProbe.resize(headGot);

    // -----------------------------------------------------------------------
    // Path A: MPEG-TS (188B) / AVCHD BDAV (192B) -> MP4 remux
    // -----------------------------------------------------------------------
    size_t tsStride = 0, tsSyncOff = 0;
    if (detectMpegTsStride(headProbe.data(), headProbe.size(), tsStride, tsSyncOff)) {
        std::vector<uint8_t> videoEs, audioEs;
        if (demuxMpegTsStreams(limitFile, tsStride, tsSyncOff, readAt, videoEs, audioEs)) {
            std::vector<uint8_t> lengthPrefixed;
            bool isHevc = false;
            if (convertAnnexBToLengthPrefixed(videoEs.data(), videoEs.size(), lengthPrefixed, isHevc)) {
                CodecProfile prof;
                prof.codec = isHevc ? CodecProfile::Hevc : CodecProfile::Avc;
                auto walk = isHevc ? walkHevcStream(lengthPrefixed.data(), lengthPrefixed.size(), true, donorProfile, false)
                                   : walkAvcStream(lengthPrefixed.data(), lengthPrefixed.size(), true, donorProfile, false);
                // Harvest inline parameter sets from lengthPrefixed.
                if (donorProfile && donorProfile->codec == prof.codec && !donorProfile->spsPps.empty()) {
                    prof = *donorProfile;
                } else {
                    size_t pOff = 0;
                    bool sawSps = false, sawPps = false, sawVps = !isHevc;
                    while (pOff + 6 <= lengthPrefixed.size()) {
                        const uint32_t nlen = rdBe32(lengthPrefixed.data() + pOff);
                        if (nlen == 0 || nlen > lengthPrefixed.size() - pOff - 4) break;
                        const uint8_t* nal = lengthPrefixed.data() + pOff + 4;
                        if (isHevc) {
                            const uint8_t t = (nal[0] >> 1) & 0x3F;
                            if (t == 32 && !sawVps) {
                                sawVps = true;
                                prof.spsPps.insert(prof.spsPps.end(), lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff),
                                                   lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                            } else if (t == 33 && !sawSps) {
                                sawSps = true;
                                prof.spsPps.insert(prof.spsPps.end(), lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff),
                                                   lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                                HevcSpsInfo si;
                                if (parseHevcSpsInfo(nal, nlen, si)) {
                                    prof.width = si.width; prof.height = si.height;
                                    if (si.hasTiming) { prof.timescale = si.timescale; prof.frameDuration = si.frameDuration; }
                                }
                            } else if (t == 34 && !sawPps) {
                                sawPps = true;
                                prof.spsPps.insert(prof.spsPps.end(), lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff),
                                                   lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                            }
                        } else {
                            const uint8_t t = nal[0] & 0x1F;
                            if (t == 7 && !sawSps) {
                                sawSps = true;
                                prof.spsPps.insert(prof.spsPps.end(), lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff),
                                                   lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                                AvcSpsInfo si;
                                if (parseAvcSpsInfo(nal, nlen, si)) {
                                    prof.width = si.width; prof.height = si.height;
                                    if (si.hasTiming) { prof.timescale = si.timescale; prof.frameDuration = si.frameDuration; }
                                }
                            } else if (t == 8 && !sawPps) {
                                sawPps = true;
                                prof.spsPps.insert(prof.spsPps.end(), lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff),
                                                   lengthPrefixed.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                            }
                        }
                        if (sawVps && sawSps && sawPps) break;
                        pOff += 4 + nlen;
                    }
                    if (!sawVps || !sawSps || !sawPps) return false;
                    if (prof.width == 0 || prof.height == 0) { prof.width = 1920; prof.height = 1080; }
                }

                // Append optional ADTS AAC frames from audioEs into combined buffer.
                std::vector<std::vector<uint8_t>> adtsFrames;
                uint32_t aacSr = 48000;
                uint8_t aacCh = 2;
                if (!audioEs.empty()) {
                    parseAdtsAudioFrames(audioEs, adtsFrames, aacSr, aacCh);
                    if (!adtsFrames.empty()) {
                        prof.hasAacAudio = true;
                        prof.aacSampleRate = aacSr;
                        prof.aacChannels = aacCh;
                        for (const auto& af : adtsFrames) {
                            VideoFrame vf;
                            vf.offset = lengthPrefixed.size();
                            vf.length = static_cast<uint32_t>(af.size());
                            vf.keyframe = false;
                            vf.track = 1;
                            walk.frames.push_back(vf);
                            lengthPrefixed.insert(lengthPrefixed.end(), af.begin(), af.end());
                        }
                    }
                }

                const bool cttsOk = isHevc
                    ? populateHevcCtsOffsets(lengthPrefixed.data(), lengthPrefixed.size(), prof, walk.frames)
                    : populateAvcCtsOffsets(lengthPrefixed.data(), lengthPrefixed.size(), prof, walk.frames);
                VideoReconstructor vr;
                uint64_t written = 0;
                const bool ok = vr.assembleMovieStreaming(
                    prof, walk.frames,
                    [&](const VideoFrame& f, std::vector<uint8_t>& dst) -> bool {
                        if (f.offset > lengthPrefixed.size() || f.length > lengthPrefixed.size() - f.offset) return false;
                        dst.assign(lengthPrefixed.begin() + static_cast<ptrdiff_t>(f.offset),
                                   lengthPrefixed.begin() + static_cast<ptrdiff_t>(f.offset + f.length));
                        return true;
                    },
                    writeChunk, &written);
                if (ok) {
                    if (outputBytesOut) *outputBytesOut = written;
                    fillStats(prof, walk.frames, cttsOk, donorProfile != nullptr, false, false, true, statsOut);
                    return true;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Path B: Fragmented MP4 (moof + mdat) -> contiguous MP4 streaming repair
    // -----------------------------------------------------------------------
    std::vector<Fmp4Slice> fmp4Slices;
    CodecProfile initProfile;
    bool hasInitProfile = false;
    if (scanFragmentedMp4Layout(limitFile, readAt, fmp4Slices, initProfile, hasInitProfile)) {
        const CodecProfile* effRef = hasInitProfile ? &initProfile : donorProfile;
        // Build virtual contiguous reader across all surviving moof/mdat slices.
        uint64_t totalVirtual = 0;
        std::vector<uint64_t> slicePrefix;
        slicePrefix.reserve(fmp4Slices.size() + 1u);
        slicePrefix.push_back(0);
        for (const auto& sl : fmp4Slices) {
            totalVirtual += sl.len;
            slicePrefix.push_back(totalVirtual);
        }
        auto virtRead = [&](uint64_t relOff, uint8_t* dst, size_t want) -> size_t {
            if (relOff >= totalVirtual || want == 0) return 0;
            size_t totalRead = 0;
            auto it = std::upper_bound(slicePrefix.begin(), slicePrefix.end(), relOff);
            size_t idx = (it == slicePrefix.begin()) ? 0 : static_cast<size_t>((it - slicePrefix.begin()) - 1);
            while (totalRead < want && idx < fmp4Slices.size()) {
                const uint64_t inSlice = relOff + totalRead - slicePrefix[idx];
                const uint64_t rem = fmp4Slices[idx].len - inSlice;
                const size_t take = static_cast<size_t>(std::min<uint64_t>(want - totalRead, rem));
                const size_t got = readAt(fmp4Slices[idx].fileOff + inSlice, dst + totalRead, take);
                totalRead += got;
                if (got < take) break;
                ++idx;
            }
            return totalRead;
        };

        // Run multi-window streaming walk over the concatenated fragment payloads.
        constexpr size_t kWin = 16u << 20;
        std::vector<CodecProfile::Codec> codecs = {
            CodecProfile::Avc, CodecProfile::Hevc, CodecProfile::Av1
        };
        if (effRef) {
            codecs.erase(std::remove(codecs.begin(), codecs.end(), effRef->codec), codecs.end());
            codecs.insert(codecs.begin(), effRef->codec);
        }
        for (CodecProfile::Codec c : codecs) {
            if (c == CodecProfile::Av1 && totalVirtual <= (256ull << 20)) {
                std::vector<uint8_t> allBuf(static_cast<size_t>(totalVirtual));
                if (virtRead(0, allBuf.data(), allBuf.size()) == allBuf.size()) {
                    std::vector<VideoFrame> frames;
                    std::vector<uint8_t> av1c;
                    uint32_t w = 0, h = 0;
                    if (walkAv1Payload(allBuf.data(), allBuf.size(), frames, av1c, w, h, effRef)) {
                        CodecProfile prof;
                        prof.codec = CodecProfile::Av1;
                        prof.width = w;
                        prof.height = h;
                        prof.timescale = (effRef && effRef->timescale > 0) ? effRef->timescale : 90000u;
                        prof.frameDuration = (effRef && effRef->frameDuration > 0) ? effRef->frameDuration : 3000u;
                        prof.spsPps = std::move(av1c);
                        VideoReconstructor vr;
                        uint64_t written = 0;
                        if (vr.assembleMovieStreaming(
                                prof, frames,
                                [&](const VideoFrame& f, std::vector<uint8_t>& dst) -> bool {
                                    dst.resize(f.length);
                                    return virtRead(f.offset, dst.data(), f.length) == f.length;
                                },
                                writeChunk, &written)) {
                            if (outputBytesOut) *outputBytesOut = written;
                            fillStats(prof, frames, false, effRef != nullptr, true, false, false, statsOut);
                            return true;
                        }
                    }
                }
                continue;
            }
            if (c != CodecProfile::Avc && c != CodecProfile::Hevc) continue;
            const bool isHevc = (c == CodecProfile::Hevc);
            CodecProfile prof;
            prof.codec = c;
            if (effRef && effRef->codec == c && !effRef->spsPps.empty() && effRef->width > 0 && effRef->height > 0) {
                prof = *effRef;
            } else {
                // Probe first window for inline parameter sets.
                const size_t pw = static_cast<size_t>(std::min<uint64_t>(totalVirtual, 1u << 20));
                std::vector<uint8_t> pbuf(pw);
                const size_t pgot = virtRead(0, pbuf.data(), pw);
                pbuf.resize(pgot);
                size_t pOff = 0;
                bool sawSps = false, sawPps = false, sawVps = !isHevc;
                while (pOff + 6 <= pbuf.size()) {
                    const uint32_t nlen = rdBe32(pbuf.data() + pOff);
                    if (nlen == 0 || nlen > pbuf.size() - pOff - 4) break;
                    const uint8_t* nal = pbuf.data() + pOff + 4;
                    if (isHevc) {
                        const uint8_t t = (nal[0] >> 1) & 0x3F;
                        if (t <= 21) break;
                        if (t == 32) sawVps = true;
                        if (t == 33) {
                            sawSps = true;
                            HevcSpsInfo si;
                            if (parseHevcSpsInfo(nal, nlen, si)) {
                                prof.width = si.width; prof.height = si.height;
                                if (si.hasTiming) { prof.timescale = si.timescale; prof.frameDuration = si.frameDuration; }
                            }
                        }
                        if (t == 34) sawPps = true;
                        if (t == 32 || t == 33 || t == 34) {
                            prof.spsPps.insert(prof.spsPps.end(), pbuf.begin() + static_cast<ptrdiff_t>(pOff),
                                               pbuf.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                        }
                    } else {
                        const uint8_t t = nal[0] & 0x1F;
                        if (t == 1 || t == 5) break;
                        if (t == 7) {
                            sawSps = true;
                            AvcSpsInfo si;
                            if (parseAvcSpsInfo(nal, nlen, si)) {
                                prof.width = si.width; prof.height = si.height;
                                if (si.hasTiming) { prof.timescale = si.timescale; prof.frameDuration = si.frameDuration; }
                            }
                        }
                        if (t == 8) sawPps = true;
                        if (t == 7 || t == 8) {
                            prof.spsPps.insert(prof.spsPps.end(), pbuf.begin() + static_cast<ptrdiff_t>(pOff),
                                               pbuf.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                        }
                    }
                    pOff += 4 + nlen;
                }
                if (!sawVps || !sawSps || !sawPps) continue;
                if (prof.width == 0 || prof.height == 0) { prof.width = 1920; prof.height = 1080; }
                copyAudioMeta(effRef, prof);
            }

            std::vector<VideoFrame> allFrames;
            std::vector<uint8_t> win;
            uint64_t baseOff = 0;
            while (baseOff < totalVirtual) {
                const size_t want = static_cast<size_t>(std::min<uint64_t>(totalVirtual - baseOff, kWin));
                win.resize(want);
                const size_t got = virtRead(baseOff, win.data(), want);
                if (got < 8) break;
                win.resize(got);
                const bool isLast = (baseOff + got >= totalVirtual);
                const auto walk = isHevc ? walkHevcStream(win.data(), win.size(), isLast, &prof, true)
                                         : walkAvcStream(win.data(), win.size(), isLast, &prof, true);
                if (walk.frames.empty()) break;
                for (const auto& f : walk.frames) {
                    VideoFrame shifted = f;
                    shifted.offset += baseOff;
                    allFrames.push_back(shifted);
                }
                const uint64_t adv = walk.frames.back().offset + walk.frames.back().length;
                if (adv == 0) break;
                baseOff += adv;
                if (isLast) break;
            }
            if (allFrames.empty()) continue;
            const bool cttsOk = populateVideoCtsOffsetsStreaming(prof, allFrames, virtRead);
            VideoReconstructor vr;
            uint64_t written = 0;
            if (vr.assembleMovieStreaming(
                    prof, allFrames,
                    [&](const VideoFrame& f, std::vector<uint8_t>& dst) -> bool {
                        dst.resize(f.length);
                        return virtRead(f.offset, dst.data(), f.length) == f.length;
                    },
                    writeChunk, &written)) {
                if (outputBytesOut) *outputBytesOut = written;
                fillStats(prof, allFrames, cttsOk, effRef != nullptr, true, false, false, statsOut);
                return true;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Path C: Standard / Unfinalized MP4/MOV/BRAW/INSV (up to 64 GiB streaming)
    // -----------------------------------------------------------------------
    uint64_t mdatOff = 0, mdatLen = 0;
    bool foundMdat = locateMdatPayloadStreaming(limitFile, readAt, mdatOff, mdatLen);

    // Path D fallback: Raw Annex-B H.264/H.265 stream (.h264/.h265/.264/.265)
    // when there is no MP4/MOV container box.
    if (!foundMdat) {
        size_t scPos = 0, scLen = 0;
        if (findNextStartCode(headProbe.data(), headProbe.size(), 0, scPos, scLen) &&
            scPos < 256u && limitFile <= (256ull << 20)) {
            std::vector<uint8_t> rawBuf(static_cast<size_t>(limitFile));
            if (readAt(0, rawBuf.data(), rawBuf.size()) == rawBuf.size()) {
                std::vector<uint8_t> lp;
                bool isHevc = false;
                if (convertAnnexBToLengthPrefixed(rawBuf.data(), rawBuf.size(), lp, isHevc)) {
                    CodecProfile prof;
                    prof.codec = isHevc ? CodecProfile::Hevc : CodecProfile::Avc;
                    auto walk = isHevc ? walkHevcStream(lp.data(), lp.size(), true, donorProfile, false)
                                       : walkAvcStream(lp.data(), lp.size(), true, donorProfile, false);
                    if (donorProfile && donorProfile->codec == prof.codec && !donorProfile->spsPps.empty()) {
                        prof = *donorProfile;
                    } else {
                        size_t pOff = 0;
                        bool sawSps = false, sawPps = false, sawVps = !isHevc;
                        while (pOff + 6 <= lp.size()) {
                            const uint32_t nlen = rdBe32(lp.data() + pOff);
                            if (nlen == 0 || nlen > lp.size() - pOff - 4) break;
                            const uint8_t* nal = lp.data() + pOff + 4;
                            if (isHevc) {
                                const uint8_t t = (nal[0] >> 1) & 0x3F;
                                if (t == 32 && !sawVps) {
                                    sawVps = true;
                                    prof.spsPps.insert(prof.spsPps.end(), lp.begin() + static_cast<ptrdiff_t>(pOff),
                                                       lp.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                                } else if (t == 33 && !sawSps) {
                                    sawSps = true;
                                    prof.spsPps.insert(prof.spsPps.end(), lp.begin() + static_cast<ptrdiff_t>(pOff),
                                                       lp.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                                    HevcSpsInfo si;
                                    if (parseHevcSpsInfo(nal, nlen, si)) {
                                        prof.width = si.width; prof.height = si.height;
                                        if (si.hasTiming) { prof.timescale = si.timescale; prof.frameDuration = si.frameDuration; }
                                    }
                                } else if (t == 34 && !sawPps) {
                                    sawPps = true;
                                    prof.spsPps.insert(prof.spsPps.end(), lp.begin() + static_cast<ptrdiff_t>(pOff),
                                                       lp.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                                }
                            } else {
                                const uint8_t t = nal[0] & 0x1F;
                                if (t == 7 && !sawSps) {
                                    sawSps = true;
                                    prof.spsPps.insert(prof.spsPps.end(), lp.begin() + static_cast<ptrdiff_t>(pOff),
                                                       lp.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                                    AvcSpsInfo si;
                                    if (parseAvcSpsInfo(nal, nlen, si)) {
                                        prof.width = si.width; prof.height = si.height;
                                        if (si.hasTiming) { prof.timescale = si.timescale; prof.frameDuration = si.frameDuration; }
                                    }
                                } else if (t == 8 && !sawPps) {
                                    sawPps = true;
                                    prof.spsPps.insert(prof.spsPps.end(), lp.begin() + static_cast<ptrdiff_t>(pOff),
                                                       lp.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                                }
                            }
                            if (sawVps && sawSps && sawPps) break;
                            pOff += 4 + nlen;
                        }
                        if (!sawVps || !sawSps || !sawPps) return false;
                        if (prof.width == 0 || prof.height == 0) { prof.width = 1920; prof.height = 1080; }
                    }
                    const bool cttsOk = isHevc
                        ? populateHevcCtsOffsets(lp.data(), lp.size(), prof, walk.frames)
                        : populateAvcCtsOffsets(lp.data(), lp.size(), prof, walk.frames);
                    VideoReconstructor vr;
                    uint64_t written = 0;
                    if (vr.assembleMovieStreaming(
                            prof, walk.frames,
                            [&](const VideoFrame& f, std::vector<uint8_t>& dst) -> bool {
                                if (f.offset > lp.size() || f.length > lp.size() - f.offset) return false;
                                dst.assign(lp.begin() + static_cast<ptrdiff_t>(f.offset),
                                           lp.begin() + static_cast<ptrdiff_t>(f.offset + f.length));
                                return true;
                            },
                            writeChunk, &written)) {
                        if (outputBytesOut) *outputBytesOut = written;
                        fillStats(prof, walk.frames, cttsOk, donorProfile != nullptr, false, true, false, statsOut);
                        return true;
                    }
                }
            }
        }
        if (!donorProfile) return false;
        mdatOff = 0;
        mdatLen = limitFile;
    }

    if (mdatOff >= limitFile || mdatLen < 16) return false;
    const uint64_t payLimit = std::min<uint64_t>(mdatLen, limitFile - mdatOff);
    auto mdatRead = [&](uint64_t relOff, uint8_t* dst, size_t want) -> size_t {
        if (relOff >= payLimit || want == 0) return 0;
        const size_t clamped = static_cast<size_t>(std::min<uint64_t>(want, payLimit - relOff));
        return readAt(mdatOff + relOff, dst, clamped);
    };

    std::vector<CodecProfile::Codec> order = {
        CodecProfile::Avc, CodecProfile::Hevc, CodecProfile::ProRes,
        CodecProfile::Mjpeg, CodecProfile::Av1
    };
    if (donorProfile) {
        order.erase(std::remove(order.begin(), order.end(), donorProfile->codec), order.end());
        order.insert(order.begin(), donorProfile->codec);
    }

    constexpr size_t kWindow = 16u << 20;
    const size_t firstWant = static_cast<size_t>(std::min<uint64_t>(payLimit, kWindow));
    std::vector<uint8_t> firstWin(firstWant);
    const size_t firstGot = mdatRead(0, firstWin.data(), firstWant);
    if (firstGot < 16) return false;
    firstWin.resize(firstGot);

    for (CodecProfile::Codec c : order) {
        const CodecProfile* useRef = (donorProfile && donorProfile->codec == c) ? donorProfile : nullptr;
        CodecProfile prof;
        prof.codec = c;
        std::vector<VideoFrame> frames;

        if (c == CodecProfile::ProRes) {
            if (firstWin.size() < 28 || std::memcmp(firstWin.data() + 4, "icpf", 4) != 0) continue;
            prof.timescale = (useRef && useRef->timescale > 0) ? useRef->timescale : 90000u;
            prof.frameDuration = (useRef && useRef->frameDuration > 0) ? useRef->frameDuration : 3000u;
            if (useRef && useRef->proresFourcc.size() == 4) prof.proresFourcc = useRef->proresFourcc;
            uint64_t pos = 0;
            uint8_t ph[28]{};
            while (pos + 28 <= payLimit) {
                if (mdatRead(pos, ph, sizeof(ph)) < sizeof(ph)) break;
                const uint32_t fsz = rdBe32(ph);
                if (fsz < 48 || fsz > (64u << 20) || pos + fsz > payLimit) break;
                if (std::memcmp(ph + 4, "icpf", 4) != 0) break;
                const uint16_t wPx = static_cast<uint16_t>((ph[16] << 8) | ph[17]);
                const uint16_t hPx = static_cast<uint16_t>((ph[18] << 8) | ph[19]);
                if (wPx < 16 || hPx < 16 || wPx > 16384 || hPx > 16384) break;
                if (prof.width == 0) { prof.width = wPx; prof.height = hPx; }
                frames.push_back({pos, fsz, true, 0});
                pos += fsz;
            }
            if (frames.empty() || prof.width == 0 || prof.height == 0) continue;
        } else if (c == CodecProfile::Mjpeg) {
            if (firstWin.size() < 64 || firstWin[0] != 0xFFu || firstWin[1] != 0xD8u) continue;
            prof.timescale = (useRef && useRef->timescale > 0) ? useRef->timescale : 90000u;
            prof.frameDuration = (useRef && useRef->frameDuration > 0) ? useRef->frameDuration : 3000u;
            uint64_t baseOff = 0;
            std::vector<uint8_t> win;
            while (baseOff < payLimit) {
                const uint8_t* wptr = nullptr;
                size_t wlen = 0;
                if (baseOff == 0) {
                    wptr = firstWin.data();
                    wlen = firstWin.size();
                } else {
                    const size_t want = static_cast<size_t>(std::min<uint64_t>(payLimit - baseOff, kWindow));
                    win.resize(want);
                    const size_t got = mdatRead(baseOff, win.data(), want);
                    if (got < 4) break;
                    win.resize(got);
                    wptr = win.data();
                    wlen = win.size();
                }
                size_t off = 0;
                while (off < wlen && wptr[off] == 0x00) ++off;
                size_t parsed = 0;
                while (off + 4 <= wlen) {
                    if (wptr[off] != 0xFFu || wptr[off + 1] != 0xD8u) break;
                    size_t pos = off + 2;
                    bool sawSos = false;
                    size_t fEnd = 0;
                    while (pos + 2 <= wlen) {
                        if (!sawSos) {
                            if (wptr[pos] != 0xFFu) break;
                            const uint8_t m = wptr[pos + 1];
                            if (m == 0xFFu || m == 0x00u) { ++pos; continue; }
                            if (m == 0xD9u) { fEnd = pos + 2; break; }
                            if (pos + 4 > wlen) break;
                            const uint16_t sl = static_cast<uint16_t>((wptr[pos + 2] << 8) | wptr[pos + 3]);
                            if (sl < 2 || pos + 2 + sl > wlen) break;
                            if ((m == 0xC0u || m == 0xC2u) && sl >= 7 && prof.width == 0) {
                                prof.height = static_cast<uint16_t>((wptr[pos + 5] << 8) | wptr[pos + 6]);
                                prof.width = static_cast<uint16_t>((wptr[pos + 7] << 8) | wptr[pos + 8]);
                            }
                            if (m == 0xDAu) sawSos = true;
                            pos += 2 + sl;
                        } else {
                            if (wptr[pos] == 0xFFu && wptr[pos + 1] == 0xD9u) {
                                fEnd = pos + 2;
                                break;
                            }
                            ++pos;
                        }
                    }
                    if (fEnd <= off || fEnd - off > (32u << 20)) break;
                    frames.push_back({baseOff + off, static_cast<uint32_t>(fEnd - off), true, 0});
                    off = fEnd;
                    while (off < wlen && wptr[off] == 0x00) ++off;
                    ++parsed;
                }
                if (parsed == 0 || off == 0) break;
                baseOff += off;
            }
            if (frames.empty() || prof.width == 0 || prof.height == 0) continue;
        } else if (c == CodecProfile::Av1) {
            if (!looksLikeAv1ObuStream(firstWin.data(), std::min<size_t>(firstWin.size(), 65536u))) continue;
            uint64_t baseOff = 0;
            std::vector<uint8_t> av1c;
            uint32_t w = 0, h = 0;
            if (useRef && !useRef->spsPps.empty() && useRef->width > 0 && useRef->height > 0) {
                av1c = useRef->spsPps;
                w = useRef->width;
                h = useRef->height;
            }
            std::vector<uint8_t> win;
            while (baseOff < payLimit) {
                const uint8_t* wptr = nullptr;
                size_t wlen = 0;
                if (baseOff == 0) {
                    wptr = firstWin.data();
                    wlen = firstWin.size();
                } else {
                    const size_t want = static_cast<size_t>(std::min<uint64_t>(payLimit - baseOff, kWindow));
                    win.resize(want);
                    const size_t got = mdatRead(baseOff, win.data(), want);
                    if (got < 4) break;
                    win.resize(got);
                    wptr = win.data();
                    wlen = win.size();
                }
                std::vector<VideoFrame> chunkFrames;
                std::vector<uint8_t> chunkAv1c;
                uint32_t cw = 0, ch = 0;
                CodecProfile curRef;
                curRef.codec = CodecProfile::Av1;
                curRef.spsPps = av1c;
                curRef.width = w;
                curRef.height = h;
                if (!walkAv1Payload(wptr, wlen, chunkFrames, chunkAv1c, cw, ch,
                                    av1c.empty() ? nullptr : &curRef)) {
                    break;
                }
                if (av1c.empty()) { av1c = std::move(chunkAv1c); w = cw; h = ch; }
                for (const auto& f : chunkFrames) {
                    VideoFrame shifted = f;
                    shifted.offset += baseOff;
                    frames.push_back(shifted);
                }
                const uint64_t adv = chunkFrames.back().offset + chunkFrames.back().length;
                if (adv == 0) break;
                baseOff += adv;
                if (baseOff >= payLimit) break;
            }
            if (frames.empty() || av1c.empty() || w == 0 || h == 0) continue;
            prof.width = w;
            prof.height = h;
            prof.timescale = (useRef && useRef->timescale > 0) ? useRef->timescale : 90000u;
            prof.frameDuration = (useRef && useRef->frameDuration > 0) ? useRef->frameDuration : 3000u;
            prof.spsPps = std::move(av1c);
        } else {
            // AVC or HEVC streaming walk across up to 64 GiB with donor audio/telemetry demux.
            const bool isHevc = (c == CodecProfile::Hevc);
            if (useRef && !useRef->spsPps.empty() && useRef->width > 0 && useRef->height > 0) {
                prof = *useRef;
            } else {
                size_t pOff = 0;
                bool sawSps = false, sawPps = false, sawVps = !isHevc;
                const size_t scanCap = std::min<size_t>(firstWin.size(), 1u << 20);
                while (pOff + 6 <= scanCap) {
                    const uint32_t nlen = rdBe32(firstWin.data() + pOff);
                    if (nlen == 0 || nlen > firstWin.size() - pOff - 4) break;
                    const uint8_t* nal = firstWin.data() + pOff + 4;
                    if (isHevc) {
                        const uint8_t t = (nal[0] >> 1) & 0x3F;
                        if (t <= 21) break;
                        if (t == 32) sawVps = true;
                        if (t == 33) {
                            sawSps = true;
                            HevcSpsInfo si;
                            if (parseHevcSpsInfo(nal, nlen, si)) {
                                prof.width = si.width; prof.height = si.height;
                                if (si.hasTiming) { prof.timescale = si.timescale; prof.frameDuration = si.frameDuration; }
                            }
                        }
                        if (t == 34) sawPps = true;
                        if (t == 32 || t == 33 || t == 34) {
                            prof.spsPps.insert(prof.spsPps.end(),
                                               firstWin.begin() + static_cast<ptrdiff_t>(pOff),
                                               firstWin.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                        }
                    } else {
                        const uint8_t t = nal[0] & 0x1F;
                        if (t == 1 || t == 5) break;
                        if (t == 7) {
                            sawSps = true;
                            AvcSpsInfo si;
                            if (parseAvcSpsInfo(nal, nlen, si)) {
                                prof.width = si.width; prof.height = si.height;
                                if (si.hasTiming) { prof.timescale = si.timescale; prof.frameDuration = si.frameDuration; }
                            }
                        }
                        if (t == 8) sawPps = true;
                        if (t == 7 || t == 8) {
                            prof.spsPps.insert(prof.spsPps.end(),
                                               firstWin.begin() + static_cast<ptrdiff_t>(pOff),
                                               firstWin.begin() + static_cast<ptrdiff_t>(pOff + 4 + nlen));
                        }
                    }
                    pOff += 4 + nlen;
                }
                if (!sawVps || !sawSps || !sawPps) continue;
                if (prof.width == 0 || prof.height == 0) { prof.width = 1920; prof.height = 1080; }
                copyAudioMeta(donorProfile, prof);
            }

            uint64_t baseOff = 0;
            std::vector<uint8_t> win;
            while (baseOff < payLimit) {
                const uint8_t* wptr = nullptr;
                size_t wlen = 0;
                if (baseOff == 0) {
                    wptr = firstWin.data();
                    wlen = firstWin.size();
                } else {
                    const size_t want = static_cast<size_t>(std::min<uint64_t>(payLimit - baseOff, kWindow));
                    win.resize(want);
                    const size_t got = mdatRead(baseOff, win.data(), want);
                    if (got < 8) break;
                    win.resize(got);
                    wptr = win.data();
                    wlen = win.size();
                }
                const bool isLast = (baseOff + wlen >= payLimit);
                const auto walk = isHevc
                    ? walkHevcStream(wptr, wlen, isLast, &prof, true)
                    : walkAvcStream(wptr, wlen, isLast, &prof, true);
                if (walk.frames.empty()) break;
                for (const auto& f : walk.frames) {
                    VideoFrame shifted = f;
                    shifted.offset += baseOff;
                    frames.push_back(shifted);
                }
                const uint64_t adv = walk.frames.back().offset + walk.frames.back().length;
                if (adv == 0) break;
                baseOff += adv;
                if (isLast) break;
            }
            if (frames.empty()) continue;
        }

        const bool cttsOk = (c == CodecProfile::Avc || c == CodecProfile::Hevc)
            ? populateVideoCtsOffsetsStreaming(prof, frames, mdatRead)
            : false;

        VideoReconstructor vr;
        uint64_t written = 0;
        const bool ok = vr.assembleMovieStreaming(
            prof, frames,
            [&](const VideoFrame& f, std::vector<uint8_t>& dst) -> bool {
                dst.resize(f.length);
                return mdatRead(f.offset, dst.data(), f.length) == f.length;
            },
            writeChunk, &written);
        if (ok) {
            // Preserve Insta360 gyro/metadata UUID trailer when present at source tail.
            if (limitFile >= 32) {
                const size_t tailWant = static_cast<size_t>(std::min<uint64_t>(limitFile, 4096ull));
                std::vector<uint8_t> tailBuf(tailWant);
                const size_t tailGot = readAt(limitFile - tailWant, tailBuf.data(), tailWant);
                if (tailGot >= 32) {
                    static constexpr uint8_t kInsta360Magic[16] = {
                        0x8d, 0xb4, 0x2d, 0x69, 0x4c, 0xcc, 0x41, 0x87,
                        0x90, 0xed, 0xff, 0x43, 0x9f, 0xe0, 0x26, 0xbf
                    };
                    for (size_t i = 0; i + 16 <= tailGot; ++i) {
                        if (std::memcmp(tailBuf.data() + i, kInsta360Magic, 16) == 0) {
                            const size_t tStart = (i >= 8 && std::memcmp(tailBuf.data() + i - 4, "uuid", 4) == 0)
                                ? (i - 8) : i;
                            const size_t tLen = tailGot - tStart;
                            if (writeChunk(tailBuf.data() + tStart, tLen)) {
                                written += tLen;
                            }
                            break;
                        }
                    }
                }
            }
            if (outputBytesOut) *outputBytesOut = written;
            fillStats(prof, frames, cttsOk, useRef != nullptr, false, false, false, statsOut);
            return true;
        }
    }
    return false;
}

} // namespace carver
} // namespace byteback
