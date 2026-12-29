#include "recovery/media_repair.h"
#include "carver/video_reconstructor.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

namespace byteback {
namespace repair {

namespace {

uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void appendLe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

// EBML variable-length integer (VINT) reader per RFC 8794 §4.
bool readEbmlVint(const uint8_t* data, size_t size, size_t pos, bool maskMarker,
                  uint64_t& valOut, size_t& lenOut, bool& unknownOut) {
    unknownOut = false;
    if (!data || pos >= size) return false;
    const uint8_t first = data[pos];
    if (first == 0) return false;
    size_t len = 1;
    uint8_t mask = 0x80u;
    while (len <= 8 && (first & mask) == 0) {
        mask >>= 1;
        ++len;
    }
    if (len > 8 || pos + len > size) return false;
    uint64_t v = maskMarker ? static_cast<uint64_t>(first & (mask - 1u)) : static_cast<uint64_t>(first);
    for (size_t i = 1; i < len; ++i) {
        v = (v << 8) | static_cast<uint64_t>(data[pos + i]);
    }
    if (maskMarker) {
        const uint64_t allOnes = (1ull << (7u * len)) - 1ull;
        if (v == allOnes) unknownOut = true;
    }
    valOut = v;
    lenOut = len;
    return true;
}

// Write an EBML VINT size of fixed width `width` bytes (preserving header layout).
bool writeEbmlVintSizeFixed(uint8_t* dst, size_t width, uint64_t value) {
    if (width == 0 || width > 8) return false;
    const uint64_t maxVal = (1ull << (7u * width)) - 2ull;
    if (value > maxVal) return false;
    for (size_t i = width; i > 0; --i) {
        dst[i - 1] = static_cast<uint8_t>(value & 0xFFu);
        value >>= 8;
    }
    dst[0] |= static_cast<uint8_t>(0x80u >> (width - 1u));
    return true;
}

// FLAC CRC-8 (polynomial x^8 + x^2 + x + 1 = 0x07) per RFC 9639 §9.1.8.
uint8_t flacCrc8(const uint8_t* data, size_t len) {
    uint8_t crc = 0;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 0x80u) ? static_cast<uint8_t>((crc << 1) ^ 0x07u)
                                : static_cast<uint8_t>(crc << 1);
        }
    }
    return crc;
}

// Decode FLAC UTF-8-like coded number (sample/frame index in frame header).
bool readFlacUtf8Number(const uint8_t* data, size_t size, size_t pos,
                        uint64_t& valOut, size_t& lenOut) {
    if (pos >= size) return false;
    const uint8_t b0 = data[pos];
    if ((b0 & 0x80u) == 0) {
        valOut = b0;
        lenOut = 1;
        return true;
    }
    size_t extra = 0;
    uint8_t mask = 0;
    if ((b0 & 0xE0u) == 0xC0u) { extra = 1; mask = 0x1Fu; }
    else if ((b0 & 0xF0u) == 0xE0u) { extra = 2; mask = 0x0Fu; }
    else if ((b0 & 0xF8u) == 0xF0u) { extra = 3; mask = 0x07u; }
    else if ((b0 & 0xFCu) == 0xF8u) { extra = 4; mask = 0x03u; }
    else if ((b0 & 0xFEu) == 0xFCu) { extra = 5; mask = 0x01u; }
    else if (b0 == 0xFEu) { extra = 6; mask = 0x00u; }
    else return false;
    if (pos + 1u + extra > size) return false;
    uint64_t v = static_cast<uint64_t>(b0 & mask);
    for (size_t i = 0; i < extra; ++i) {
        const uint8_t c = data[pos + 1u + i];
        if ((c & 0xC0u) != 0x80u) return false;
        v = (v << 6) | static_cast<uint64_t>(c & 0x3Fu);
    }
    valOut = v;
    lenOut = 1u + extra;
    return true;
}

// Parse and CRC-8 verify a FLAC frame header per RFC 9639 §9.1.
bool parseFlacFrameHeader(const uint8_t* data, size_t size, size_t pos,
                          uint32_t streamInfoSampleRate,
                          uint32_t& blockSamplesOut, size_t& headerBytesOut) {
    if (pos + 6 > size) return false;
    // Sync code 0xFFF8 (fixed blocksize) or 0xFFF9 (variable blocksize).
    if (data[pos] != 0xFFu || (data[pos + 1] & 0xFEu) != 0xF8u) return false;
    const uint8_t bsCode = static_cast<uint8_t>((data[pos + 2] >> 4) & 0x0Fu);
    const uint8_t srCode = static_cast<uint8_t>(data[pos + 2] & 0x0Fu);
    const uint8_t chAssign = static_cast<uint8_t>((data[pos + 3] >> 4) & 0x0Fu);
    const uint8_t szCode = static_cast<uint8_t>((data[pos + 3] >> 1) & 0x07u);
    const uint8_t reserved = static_cast<uint8_t>(data[pos + 3] & 0x01u);
    if (bsCode == 0 || srCode == 15 || chAssign > 10 || szCode == 3 || szCode == 7 || reserved != 0) {
        return false;
    }

    size_t p = pos + 4u;
    uint64_t frameOrSample = 0;
    size_t numLen = 0;
    if (!readFlacUtf8Number(data, size, p, frameOrSample, numLen)) return false;
    p += numLen;

    uint32_t bs = 0;
    if (bsCode == 1) bs = 192;
    else if (bsCode >= 2 && bsCode <= 5) bs = 576u << (bsCode - 2u);
    else if (bsCode == 6) {
        if (p + 1 > size) return false;
        bs = static_cast<uint32_t>(data[p]) + 1u;
        p += 1;
    } else if (bsCode == 7) {
        if (p + 2 > size) return false;
        bs = (static_cast<uint32_t>(data[p]) << 8) | data[p + 1];
        bs += 1u;
        p += 2;
    } else {
        bs = 256u << (bsCode - 8u);
    }

    if (srCode == 12) {
        if (p + 1 > size) return false;
        p += 1;
    } else if (srCode == 13 || srCode == 14) {
        if (p + 2 > size) return false;
        p += 2;
    } else if (srCode == 0 && streamInfoSampleRate == 0) {
        return false;
    }

    if (p >= size) return false;
    const uint8_t storedCrc = data[p];
    const uint8_t calcCrc = flacCrc8(data + pos, p - pos);
    if (storedCrc != calcCrc) return false;

    blockSamplesOut = bs;
    headerBytesOut = (p - pos) + 1u;
    return true;
}

// Parse MPEG-1/2/2.5 Layer III (MP3) frame header and compute exact frame length in bytes.
bool parseMp3FrameHeader(const uint8_t* p, size_t avail, size_t& frameLenOut) {
    if (!p || avail < 4) return false;
    if (p[0] != 0xFFu || (p[1] & 0xE0u) != 0xE0u) return false;
    const uint8_t verBits = static_cast<uint8_t>((p[1] >> 3) & 0x03u);
    const uint8_t layerBits = static_cast<uint8_t>((p[1] >> 1) & 0x03u);
    const uint8_t brIdx = static_cast<uint8_t>((p[2] >> 4) & 0x0Fu);
    const uint8_t srIdx = static_cast<uint8_t>((p[2] >> 2) & 0x03u);
    const uint8_t pad = static_cast<uint8_t>((p[2] >> 1) & 0x01u);

    if (verBits == 1 || layerBits != 1) return false; // reserved version or not Layer III
    if (brIdx == 0 || brIdx == 15 || srIdx == 3) return false;

    static constexpr uint32_t kBrMpeg1L3[16] = {
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0
    };
    static constexpr uint32_t kBrMpeg2L3[16] = {
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0
    };
    static constexpr uint32_t kSrMpeg1[3] = {44100, 48000, 32000};
    static constexpr uint32_t kSrMpeg2[3] = {22050, 24000, 16000};
    static constexpr uint32_t kSrMpeg25[3] = {11025, 12000, 8000};

    const bool isMpeg1 = (verBits == 3);
    const uint32_t kbps = isMpeg1 ? kBrMpeg1L3[brIdx] : kBrMpeg2L3[brIdx];
    const uint32_t sr = (verBits == 3) ? kSrMpeg1[srIdx]
                      : (verBits == 2) ? kSrMpeg2[srIdx]
                                       : kSrMpeg25[srIdx];
    if (kbps == 0 || sr == 0) return false;
    const uint32_t coef = isMpeg1 ? 144000u : 72000u;
    const size_t flen = static_cast<size_t>((coef * kbps) / sr + pad);
    if (flen < 24 || flen > 4096) return false;
    frameLenOut = flen;
    return true;
}

const char* codecName(byteback::carver::CodecProfile::Codec c) {
    using C = byteback::carver::CodecProfile::Codec;
    switch (c) {
        case C::Avc:    return "H.264/AVC";
        case C::Hevc:   return "H.265/HEVC";
        case C::ProRes: return "Apple ProRes";
        case C::Mjpeg:  return "Motion-JPEG";
        case C::Av1:    return "AV1";
        default:        return "Video";
    }
}

std::string buildRichSummary(const MediaRepairReport& r) {
    std::ostringstream oss;
    oss << repairKindLabel(r.kind);
    if (!r.codec.empty()) {
        oss << " · " << r.codec;
    }
    if (r.width > 0 && r.height > 0) {
        oss << " " << r.width << "x" << r.height;
    }
    if (r.framesRecovered > 0) {
        oss << " · " << r.framesRecovered << " frames";
        if (r.keyframes > 0) oss << " (" << r.keyframes << " keyframes)";
    }
    if (r.durationSec >= 0.1) {
        oss << " · " << std::fixed << std::setprecision(1) << r.durationSec << "s";
    }
    if (r.hasAudio) {
        oss << " · Audio";
    }
    if (r.hasBFrameSync) {
        oss << " · B-frame sync";
    }
    if (r.usedReference) {
        oss << " · Reference camera profile";
    }
    return oss.str();
}

} // namespace

const char* repairKindLabel(RepairKind kind) {
    switch (kind) {
        case RepairKind::JpegEoiAppended:        return "JPEG EOI appended";
        case RepairKind::JpegTablesGrafted:      return "JPEG standard tables grafted";
        case RepairKind::JpegDonorTablesGrafted: return "JPEG camera donor tables grafted";
        case RepairKind::JpegDonorHeaderRebuilt: return "JPEG header rebuilt from donor camera";
        case RepairKind::JpegRstSliceResynced:   return "JPEG corrupt slice resynced";
        case RepairKind::JpegScanTruncated:      return "JPEG corrupt tail truncated";
        case RepairKind::PngIdatFixed:           return "PNG truncated IDAT fixed";
        case RepairKind::PngIendAppended:        return "PNG IEND appended";
        case RepairKind::RawIfdRepaired:         return "TIFF/RAW IFD strip bounds repaired";
        case RepairKind::Cr3Repaired:            return "Canon CR3 container repaired";
        case RepairKind::HeicRepaired:           return "HEIC/AVIF container repaired";
        case RepairKind::WebpRepaired:           return "WebP RIFF chunk repaired";
        case RepairKind::Mp4Rebuilt:             return "MP4/MOV moov rebuilt";
        case RepairKind::Fmp4Rebuilt:            return "Fragmented MP4 consolidated";
        case RepairKind::AnnexBRemuxed:          return "MPEG-TS / Annex-B stream remuxed to MP4";
        case RepairKind::AviRebuilt:             return "AVI header and idx1 index rebuilt";
        case RepairKind::MkvRepaired:            return "MKV/WebM cluster boundary repaired";
        case RepairKind::WavRepaired:            return "WAV RIFF/data header repaired";
        case RepairKind::FlacRepaired:           return "FLAC STREAMINFO and frames repaired";
        case RepairKind::Mp3Repaired:            return "MP3 frame chain resynced";
        default:                                 return "repaired";
    }
}

RepairOutcome repairAvi(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 64) return out;
    if (std::memcmp(data, "RIFF", 4) != 0 || std::memcmp(data + 8, "AVI ", 4) != 0) return out;

    // Locate LIST 'movi' and check whether an intact idx1 exists after it.
    size_t moviListPos = 0;
    size_t moviDataStart = 0;
    size_t moviDeclaredEnd = 0;
    bool hasValidIdx1 = false;

    size_t pos = 12;
    while (pos + 8 <= size) {
        const uint8_t* fcc = data + pos;
        const uint32_t csz = rdLe32(data + pos + 4);
        const uint64_t padded = static_cast<uint64_t>(csz) + (csz & 1u);
        if (std::memcmp(fcc, "LIST", 4) == 0 && pos + 12 <= size) {
            if (std::memcmp(data + pos + 8, "movi", 4) == 0) {
                moviListPos = pos;
                moviDataStart = pos + 12;
                moviDeclaredEnd = (pos + 8ull + csz <= size) ? (pos + 8u + csz) : size;
                if (pos + 8ull + padded <= size) {
                    pos += 8u + static_cast<size_t>(padded);
                    continue;
                }
                break;
            }
        } else if (std::memcmp(fcc, "idx1", 4) == 0 && moviListPos > 0) {
            if (csz >= 16 && (csz % 16u) == 0 && pos + 8ull + csz <= size) {
                hasValidIdx1 = true;
            }
            break;
        }
        if (pos + 8ull + padded > size) break;
        pos += 8u + static_cast<size_t>(padded);
    }

    if (moviListPos == 0 || moviDataStart >= size) return out;

    const uint32_t declaredRiff = rdLe32(data + 4);
    const bool riffMatches = (declaredRiff == size - 8u);
    const bool moviMatches = (moviListPos + 8ull + rdLe32(data + moviListPos + 4) <= size);
    if (hasValidIdx1 && riffMatches && moviMatches) {
        return out; // intact AVI with idx1
    }

    // Walk all complete media chunks inside movi and rebuild idx1 index entries.
    struct IdxEntry {
        uint8_t id[4];
        uint32_t flags;
        uint32_t offset; // relative to 'movi' fourcc (offset 4 = first chunk)
        uint32_t length;
    };
    std::vector<IdxEntry> entries;
    size_t scanEnd = (moviDeclaredEnd > moviDataStart) ? moviDeclaredEnd : size;
    size_t cur = moviDataStart;
    size_t lastValidEnd = moviDataStart;
    while (cur + 8 <= scanEnd) {
        const uint8_t* id = data + cur;
        // Stop cleanly at idx1 or non-ASCII corruption.
        if (std::memcmp(id, "idx1", 4) == 0) break;
        bool ascii = true;
        for (int k = 0; k < 4; ++k) {
            if (id[k] < 0x20 || id[k] > 0x7E) { ascii = false; break; }
        }
        if (!ascii) break;
        const uint32_t clen = rdLe32(data + cur + 4);
        if (clen > scanEnd - (cur + 8u)) break;
        const size_t next = cur + 8u + clen + (clen & 1u);
        if (next > scanEnd) break;

        // Index stream chunks (##dc, ##db, ##wb) or rec lists.
        const bool isVideo = (id[2] == 'd' && (id[3] == 'c' || id[3] == 'b'));
        const bool isAudio = (id[2] == 'w' && id[3] == 'b');
        if (isVideo || isAudio) {
            IdxEntry e{};
            std::memcpy(e.id, id, 4);
            // AVIIF_KEYFRAME = 0x10; mark audio, uncompressed db, MJPEG SOI, or first video frame as key.
            bool key = isAudio || (id[3] == 'b') || entries.empty();
            if (isVideo && clen >= 2 && data[cur + 8] == 0xFFu && data[cur + 9] == 0xD8u) key = true;
            e.flags = key ? 0x00000010u : 0x00000000u;
            e.offset = static_cast<uint32_t>((cur - moviDataStart) + 4u);
            e.length = clen;
            entries.push_back(e);
        }
        lastValidEnd = next;
        cur = next;
    }

    if (entries.empty()) return out;

    out.data.reserve(lastValidEnd + 8u + entries.size() * 16u);
    out.data.assign(data, data + lastValidEnd);
    // Patch LIST 'movi' size (bytes from 'movi' fourcc through lastValidEnd).
    wrLe32(out.data.data() + moviListPos + 4u,
           static_cast<uint32_t>(lastValidEnd - (moviListPos + 8u)));

    // Append freshly built idx1 chunk.
    out.data.insert(out.data.end(), {'i', 'd', 'x', '1'});
    appendLe32(out.data, static_cast<uint32_t>(entries.size() * 16u));
    for (const auto& e : entries) {
        out.data.insert(out.data.end(), e.id, e.id + 4);
        appendLe32(out.data, e.flags);
        appendLe32(out.data, e.offset);
        appendLe32(out.data, e.length);
    }
    // Patch top-level RIFF size.
    wrLe32(out.data.data() + 4u, static_cast<uint32_t>(out.data.size() - 8u));

    out.repaired = true;
    out.kind = RepairKind::AviRebuilt;
    return out;
}

RepairOutcome repairMkv(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 24) return out;
    // EBML header ID: 0x1A 0x45 0xDF 0xA3
    if (data[0] != 0x1Au || data[1] != 0x45u || data[2] != 0xDFu || data[3] != 0xA3u) return out;

    uint64_t ebmlSize = 0;
    size_t ebmlLenWidth = 0;
    bool ebmlUnknown = false;
    if (!readEbmlVint(data, size, 4, true, ebmlSize, ebmlLenWidth, ebmlUnknown)) return out;
    if (ebmlUnknown || 4u + ebmlLenWidth + ebmlSize >= size) return out;

    const size_t segPos = 4u + ebmlLenWidth + static_cast<size_t>(ebmlSize);
    if (segPos + 6 > size) return out;
    // Matroska Segment ID: 0x18 0x53 0x80 0x67
    if (data[segPos] != 0x18u || data[segPos + 1] != 0x53u ||
        data[segPos + 2] != 0x80u || data[segPos + 3] != 0x67u) {
        return out;
    }

    uint64_t segSize = 0;
    size_t segLenWidth = 0;
    bool segUnknown = false;
    if (!readEbmlVint(data, size, segPos + 4u, true, segSize, segLenWidth, segUnknown)) return out;
    const size_t segDataStart = segPos + 4u + segLenWidth;

    bool segTruncated = (!segUnknown && (segDataStart + segSize > size));
    bool anyClusterTruncated = false;
    size_t lastCleanEnd = segDataStart;
    size_t truncatedClusterPos = 0;
    size_t truncatedClusterLenWidth = 0;
    size_t truncatedClusterCleanEnd = 0;

    size_t pos = segDataStart;
    int topElems = 0;
    while (pos + 2 <= size && topElems < 200000) {
        ++topElems;
        uint64_t elemId = 0, elemSize = 0;
        size_t idLen = 0, szLen = 0;
        bool idUnk = false, szUnk = false;
        if (!readEbmlVint(data, size, pos, false, elemId, idLen, idUnk)) break;
        if (!readEbmlVint(data, size, pos + idLen, true, elemSize, szLen, szUnk)) break;
        const size_t payStart = pos + idLen + szLen;

        if (elemId == 0x1F43B675ull) { // Cluster
            if (!szUnk && payStart + elemSize <= size) {
                lastCleanEnd = payStart + static_cast<size_t>(elemSize);
                pos = lastCleanEnd;
                continue;
            }
            // Truncated or unknown-size Cluster: walk child elements (Timestamp/SimpleBlock/BlockGroup)
            // to find the last complete block boundary.
            size_t cpos = payStart;
            size_t cClean = payStart;
            while (cpos + 2 <= size) {
                uint64_t cid = 0, csz = 0;
                size_t cidLen = 0, cszLen = 0;
                bool cIdUnk = false, cSzUnk = false;
                if (!readEbmlVint(data, size, cpos, false, cid, cidLen, cIdUnk)) break;
                if (cid == 0x1F43B675ull) break; // next cluster
                if (!readEbmlVint(data, size, cpos + cidLen, true, csz, cszLen, cSzUnk)) break;
                if (cSzUnk || cpos + cidLen + cszLen + csz > size) {
                    anyClusterTruncated = true;
                    break;
                }
                cClean = cpos + cidLen + cszLen + static_cast<size_t>(csz);
                cpos = cClean;
            }
            if (cClean > payStart) {
                truncatedClusterPos = pos;
                truncatedClusterLenWidth = szLen;
                truncatedClusterCleanEnd = cClean;
                lastCleanEnd = cClean;
                if (!szUnk && payStart + elemSize > size) anyClusterTruncated = true;
            } else {
                anyClusterTruncated = true;
            }
            break;
        }

        if (szUnk || payStart + elemSize > size) {
            segTruncated = true;
            break;
        }
        lastCleanEnd = payStart + static_cast<size_t>(elemSize);
        pos = lastCleanEnd;
    }

    if (!segTruncated && !anyClusterTruncated) return out;
    if (lastCleanEnd <= segDataStart) return out;

    out.data.assign(data, data + lastCleanEnd);
    if (truncatedClusterPos > 0 && truncatedClusterCleanEnd > truncatedClusterPos + 4u + truncatedClusterLenWidth) {
        const uint64_t newClusterSz =
            truncatedClusterCleanEnd - (truncatedClusterPos + 4u + truncatedClusterLenWidth);
        writeEbmlVintSizeFixed(out.data.data() + truncatedClusterPos + 4u,
                               truncatedClusterLenWidth, newClusterSz);
    }
    if (!segUnknown) {
        const uint64_t newSegSz = lastCleanEnd - segDataStart;
        writeEbmlVintSizeFixed(out.data.data() + segPos + 4u, segLenWidth, newSegSz);
    }
    out.repaired = true;
    out.kind = RepairKind::MkvRepaired;
    return out;
}

RepairOutcome repairWav(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 44) return out;
    if (std::memcmp(data, "RIFF", 4) != 0 || std::memcmp(data + 8, "WAVE", 4) != 0) return out;

    uint16_t blockAlign = 0;
    size_t dataChunkPos = 0;
    uint32_t dataDeclared = 0;
    size_t pos = 12;
    while (pos + 8 <= size) {
        const uint8_t* fcc = data + pos;
        const uint32_t csz = rdLe32(data + pos + 4);
        if (std::memcmp(fcc, "fmt ", 4) == 0 && csz >= 16 && pos + 8u + csz <= size) {
            blockAlign = rdLe16(data + pos + 8u + 12u);
        } else if (std::memcmp(fcc, "data", 4) == 0) {
            dataChunkPos = pos;
            dataDeclared = csz;
            break;
        }
        const uint64_t step = 8ull + csz + (csz & 1u);
        if (pos + step > size) break;
        pos += static_cast<size_t>(step);
    }
    if (dataChunkPos == 0 || dataChunkPos + 8 >= size) return out;

    const size_t rawAvail = size - (dataChunkPos + 8u);
    size_t alignedData = rawAvail;
    if (blockAlign > 1 && alignedData >= blockAlign) {
        alignedData -= (alignedData % blockAlign);
    }
    if (alignedData == 0) return out;

    const uint32_t declaredRiff = rdLe32(data + 4);
    const size_t cleanEnd = dataChunkPos + 8u + alignedData;
    const bool dataOk = (dataDeclared > 0 && dataDeclared <= rawAvail &&
                         (blockAlign <= 1 || (dataDeclared % blockAlign) == 0));
    const bool riffOk = (declaredRiff == size - 8u);
    if (dataOk && riffOk) return out; // intact WAV

    out.data.assign(data, data + cleanEnd);
    wrLe32(out.data.data() + dataChunkPos + 4u, static_cast<uint32_t>(alignedData));
    wrLe32(out.data.data() + 4u, static_cast<uint32_t>(out.data.size() - 8u));
    out.repaired = true;
    out.kind = RepairKind::WavRepaired;
    return out;
}

RepairOutcome repairFlac(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 46) return out;
    if (std::memcmp(data, "fLaC", 4) != 0) return out;

    // Parse metadata blocks; first block MUST be STREAMINFO (type 0, length 34).
    if ((data[4] & 0x7Fu) != 0) return out;
    const uint32_t siLen = (static_cast<uint32_t>(data[5]) << 16) |
                           (static_cast<uint32_t>(data[6]) << 8) | data[7];
    if (siLen != 34u || 8u + 34u > size) return out;

    const size_t siDataOff = 8u;
    const uint32_t sampleRate = (static_cast<uint32_t>(data[siDataOff + 10]) << 12) |
                                (static_cast<uint32_t>(data[siDataOff + 11]) << 4) |
                                (static_cast<uint32_t>(data[siDataOff + 12]) >> 4);
    const uint64_t storedSamples =
        (static_cast<uint64_t>(data[siDataOff + 13] & 0x0Fu) << 32) |
        (static_cast<uint64_t>(data[siDataOff + 14]) << 24) |
        (static_cast<uint64_t>(data[siDataOff + 15]) << 16) |
        (static_cast<uint64_t>(data[siDataOff + 16]) << 8) |
        static_cast<uint64_t>(data[siDataOff + 17]);

    size_t pos = 4;
    bool sawLastMeta = false;
    while (pos + 4 <= size) {
        const bool isLast = (data[pos] & 0x80u) != 0;
        const uint32_t mlen = (static_cast<uint32_t>(data[pos + 1]) << 16) |
                              (static_cast<uint32_t>(data[pos + 2]) << 8) | data[pos + 3];
        if (pos + 4u + mlen > size) return out;
        pos += 4u + mlen;
        if (isLast) { sawLastMeta = true; break; }
    }
    if (!sawLastMeta || pos + 6 > size) return out;

    // Scan valid CRC-8-verified FLAC frame headers to compute real total_samples
    // and detect truncated/corrupt tail bytes.
    struct FlacFrameLoc {
        size_t offset = 0;
        uint32_t samples = 0;
    };
    std::vector<FlacFrameLoc> frames;
    size_t cur = pos;
    while (cur + 6 <= size) {
        uint32_t bs = 0;
        size_t hlen = 0;
        if (parseFlacFrameHeader(data, size, cur, sampleRate, bs, hlen)) {
            frames.push_back({cur, bs});
            cur += hlen;
            continue;
        }
        ++cur;
    }
    if (frames.empty()) return out;

    // Trim trailing zero padding (>= 32 bytes) after the final frame if present.
    size_t cleanEnd = size;
    while (cleanEnd > frames.back().offset + 8 && data[cleanEnd - 1] == 0x00) --cleanEnd;
    const bool hadZeroTail = (size >= cleanEnd + 32u);
    if (!hadZeroTail) cleanEnd = size;

    uint64_t totalSamples = 0;
    for (const auto& f : frames) totalSamples += f.samples;

    const bool samplesMismatch = (storedSamples == 0 || storedSamples != totalSamples);
    if (!samplesMismatch && !hadZeroTail) return out;

    out.data.assign(data, data + cleanEnd);
    // Patch 36-bit total_samples in STREAMINFO (bytes 13..17, low 4 bits of byte 13).
    out.data[siDataOff + 13] = static_cast<uint8_t>((out.data[siDataOff + 13] & 0xF0u) |
                                                    ((totalSamples >> 32) & 0x0Fu));
    out.data[siDataOff + 14] = static_cast<uint8_t>((totalSamples >> 24) & 0xFFu);
    out.data[siDataOff + 15] = static_cast<uint8_t>((totalSamples >> 16) & 0xFFu);
    out.data[siDataOff + 16] = static_cast<uint8_t>((totalSamples >> 8) & 0xFFu);
    out.data[siDataOff + 17] = static_cast<uint8_t>(totalSamples & 0xFFu);
    out.repaired = true;
    out.kind = RepairKind::FlacRepaired;
    return out;
}

RepairOutcome repairMp3(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 128) return out;

    // Inspect optional ID3v2 header.
    size_t audioStart = 0;
    bool validId3 = false;
    bool corruptId3 = false;
    if (size >= 10 && std::memcmp(data, "ID3", 3) == 0) {
        const uint8_t ver = data[3];
        const bool synchsafeOk = ((data[6] | data[7] | data[8] | data[9]) & 0x80u) == 0;
        if (ver >= 2 && ver <= 4 && synchsafeOk) {
            const uint32_t tagSz = (static_cast<uint32_t>(data[6]) << 21) |
                                   (static_cast<uint32_t>(data[7]) << 14) |
                                   (static_cast<uint32_t>(data[8]) << 7) |
                                   static_cast<uint32_t>(data[9]);
            if (10u + tagSz < size) {
                audioStart = 10u + tagSz;
                validId3 = true;
            } else {
                corruptId3 = true;
            }
        } else {
            corruptId3 = true;
        }
    }

    // Locate the first valid chain of >= 3 consecutive MPEG Layer III frames.
    size_t firstSync = size;
    const size_t searchLim = std::min<size_t>(size, audioStart + 65536u);
    for (size_t i = (validId3 ? audioStart : 0); i + 4 <= searchLim; ++i) {
        size_t l1 = 0, l2 = 0, l3 = 0;
        if (!parseMp3FrameHeader(data + i, size - i, l1)) continue;
        if (i + l1 + 4 > size) continue;
        if (!parseMp3FrameHeader(data + i + l1, size - (i + l1), l2)) continue;
        if (i + l1 + l2 + 4 > size) continue;
        if (!parseMp3FrameHeader(data + i + l1 + l2, size - (i + l1 + l2), l3)) continue;
        firstSync = i;
        break;
    }
    if (firstSync >= size) return out;

    // Walk all complete consecutive MP3 frames from firstSync.
    size_t pos = firstSync;
    size_t lastFrameEnd = firstSync;
    size_t frameCount = 0;
    while (pos + 4 <= size) {
        size_t flen = 0;
        if (!parseMp3FrameHeader(data + pos, size - pos, flen)) break;
        if (pos + flen > size) break; // truncated final frame
        lastFrameEnd = pos + flen;
        pos = lastFrameEnd;
        ++frameCount;
    }
    if (frameCount < 3 || lastFrameEnd <= firstSync) return out;

    // Check optional trailing ID3v1 tag (128 bytes starting with "TAG").
    size_t tailEnd = lastFrameEnd;
    if (lastFrameEnd + 128u == size && std::memcmp(data + lastFrameEnd, "TAG", 3) == 0) {
        tailEnd = size;
    }

    const bool leadingJunk = (!validId3 && firstSync > 0) || (validId3 && firstSync > audioStart) || corruptId3;
    const bool trailingJunk = (tailEnd < size);
    if (!leadingJunk && !trailingJunk) return out; // intact MP3

    if (validId3 && !corruptId3) {
        out.data.insert(out.data.end(), data, data + audioStart);
    }
    out.data.insert(out.data.end(), data + firstSync, data + tailEnd);
    out.repaired = true;
    out.kind = RepairKind::Mp3Repaired;
    return out;
}

bool repairMediaFile(const std::filesystem::path& corruptPath,
                     const std::filesystem::path& referencePath,
                     const std::filesystem::path& outputPath,
                     MediaRepairReport& reportOut,
                     std::string& errorOut) {
    reportOut = MediaRepairReport{};
    errorOut.clear();

    std::error_code ec;
    const uint64_t fileSize = std::filesystem::file_size(corruptPath, ec);
    if (ec || fileSize == 0) {
        errorOut = "cannot open or empty corrupt input file";
        return false;
    }
    reportOut.inputBytes = fileSize;

    std::ifstream in(corruptPath, std::ios::binary);
    if (!in) {
        errorOut = "cannot open corrupt input file";
        return false;
    }

    const size_t probeLen = static_cast<size_t>(std::min<uint64_t>(fileSize, 65536ull));
    std::vector<uint8_t> head(probeLen);
    in.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(probeLen));
    const size_t gotHead = static_cast<size_t>(in.gcount());
    if (gotHead < 8) {
        errorOut = "corrupt input file too small";
        return false;
    }
    head.resize(gotHead);

    auto readAllFile = [](const std::filesystem::path& p, std::vector<uint8_t>& dst,
                          uint64_t cap) -> bool {
        std::error_code sec;
        const uint64_t sz = std::filesystem::file_size(p, sec);
        if (sec || sz == 0 || sz > cap) return false;
        std::ifstream f(p, std::ios::binary);
        if (!f) return false;
        dst.resize(static_cast<size_t>(sz));
        return static_cast<bool>(f.read(reinterpret_cast<char*>(dst.data()),
                                        static_cast<std::streamsize>(sz)));
    };

    auto writeAllOut = [&](const std::vector<uint8_t>& bytes) -> bool {
        std::ofstream out(outputPath, std::ios::binary | std::ios::trunc);
        if (!out) {
            errorOut = "cannot open output file for writing";
            return false;
        }
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
        out.flush();
        if (!out.good()) {
            errorOut = "failed writing repaired output";
            return false;
        }
        reportOut.outputBytes = bytes.size();
        return true;
    };

    // Detect format by magic signature.
    const uint8_t* h = head.data();
    const bool isJpeg = (gotHead >= 4 && h[0] == 0xFFu && h[1] == 0xD8u);
    const bool isPng = (gotHead >= 8 && h[0] == 0x89u && h[1] == 'P' && h[2] == 'N' && h[3] == 'G');
    const bool isTiffRaw = (gotHead >= 16 && (
        (h[0] == 'I' && h[1] == 'I' && (h[2] == 0x2Au || h[2] == 0x2Bu || h[2] == 0x55u) && h[3] == 0x00u) ||
        (h[0] == 'M' && h[1] == 'M' && h[2] == 0x00u && (h[3] == 0x2Au || h[3] == 0x2Bu)) ||
        (h[0] == 'I' && h[1] == 'I' && h[2] == 'R' && (h[3] == 'O' || h[3] == 'S'))));
    const bool isFtyp = (gotHead >= 16 && std::memcmp(h + 4, "ftyp", 4) == 0);
    const bool isCr3 = isFtyp && std::memcmp(h + 8, "crx ", 4) == 0;
    const bool isHeic = isFtyp && (
        std::memcmp(h + 8, "heic", 4) == 0 || std::memcmp(h + 8, "heix", 4) == 0 ||
        std::memcmp(h + 8, "hevc", 4) == 0 || std::memcmp(h + 8, "mif1", 4) == 0 ||
        std::memcmp(h + 8, "msf1", 4) == 0 || std::memcmp(h + 8, "avif", 4) == 0 ||
        std::memcmp(h + 8, "avis", 4) == 0);
    const bool isRiff = (gotHead >= 16 && std::memcmp(h, "RIFF", 4) == 0);
    const bool isWebp = isRiff && std::memcmp(h + 8, "WEBP", 4) == 0;
    const bool isAvi = isRiff && std::memcmp(h + 8, "AVI ", 4) == 0;
    const bool isWav = isRiff && std::memcmp(h + 8, "WAVE", 4) == 0;
    const bool isMkv = (gotHead >= 16 && h[0] == 0x1Au && h[1] == 0x45u && h[2] == 0xDFu && h[3] == 0xA3u);
    const bool isFlac = (gotHead >= 46 && std::memcmp(h, "fLaC", 4) == 0);

    bool isMp3 = (gotHead >= 128 && std::memcmp(h, "ID3", 3) == 0);
    if (!isMp3 && gotHead >= 128) {
        size_t l1 = 0, l2 = 0, l3 = 0;
        if (parseMp3FrameHeader(h, gotHead, l1) &&
            l1 + 4 <= gotHead && parseMp3FrameHeader(h + l1, gotHead - l1, l2) &&
            l1 + l2 + 4 <= gotHead && parseMp3FrameHeader(h + l1 + l2, gotHead - l1 - l2, l3)) {
            isMp3 = true;
        }
    }

    // Check if reference file is a JPEG donor (supports headerless corrupt JPEG recovery).
    bool refIsJpeg = false;
    if (!referencePath.empty()) {
        std::ifstream rf(referencePath, std::ios::binary);
        uint8_t rmagic[4]{};
        if (rf && rf.read(reinterpret_cast<char*>(rmagic), 4) && rf.gcount() >= 2 &&
            rmagic[0] == 0xFFu && rmagic[1] == 0xD8u) {
            refIsJpeg = true;
        }
    }

    constexpr uint64_t kMaxInMemMedia = 512ull << 20;

    auto finishInMem = [&](const RepairOutcome& outcome, const char* fmt, const char* cdc,
                           bool usedRef) -> bool {
        reportOut.format = fmt;
        reportOut.codec = cdc;
        reportOut.usedReference = usedRef;
        if (!outcome.repaired || outcome.data.empty()) {
            reportOut.alreadyIntact = true;
            reportOut.summary = "no repairable structural defect found";
            return true;
        }
        if (!writeAllOut(outcome.data)) return false;
        reportOut.repaired = true;
        reportOut.kind = outcome.kind;
        reportOut.summary = buildRichSummary(reportOut);
        return true;
    };

    if (isJpeg || (refIsJpeg && !isPng && !isTiffRaw && !isFtyp && !isRiff && !isMkv && !isFlac && !isMp3)) {
        std::vector<uint8_t> corruptBuf, refBuf;
        if (!readAllFile(corruptPath, corruptBuf, kMaxInMemMedia)) {
            errorOut = "cannot read corrupt JPEG file";
            return false;
        }
        if (!referencePath.empty()) {
            readAllFile(referencePath, refBuf, 128ull << 20);
        }
        const auto out = repairJpegWithReference(
            corruptBuf.data(), corruptBuf.size(),
            refBuf.empty() ? nullptr : refBuf.data(), refBuf.size());
        return finishInMem(out, "JPEG", "JPEG", !refBuf.empty() &&
                           (out.kind == RepairKind::JpegDonorTablesGrafted ||
                            out.kind == RepairKind::JpegDonorHeaderRebuilt));
    }
    if (isPng) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read PNG"; return false; }
        return finishInMem(repairPng(buf.data(), buf.size()), "PNG", "PNG", false);
    }
    if (isTiffRaw) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read TIFF/RAW"; return false; }
        return finishInMem(repairTiffRaw(buf.data(), buf.size()), "TIFF/RAW", "RAW", false);
    }
    if (isCr3) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read Canon CR3"; return false; }
        return finishInMem(repairCr3(buf.data(), buf.size()), "Canon CR3", "CRX/RAW", false);
    }
    if (isHeic) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read HEIC/AVIF"; return false; }
        return finishInMem(repairHeic(buf.data(), buf.size()), "HEIC/AVIF", "HEVC/AV1", false);
    }
    if (isWebp) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read WebP"; return false; }
        return finishInMem(repairWebp(buf.data(), buf.size()), "WebP", "VP8/VP8L", false);
    }
    if (isAvi) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read AVI"; return false; }
        return finishInMem(repairAvi(buf.data(), buf.size()), "AVI", "AVI", false);
    }
    if (isWav) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read WAV"; return false; }
        reportOut.hasAudio = true;
        return finishInMem(repairWav(buf.data(), buf.size()), "WAV", "PCM", false);
    }
    if (isMkv) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read MKV/WebM"; return false; }
        return finishInMem(repairMkv(buf.data(), buf.size()), "MKV/WebM", "Matroska", false);
    }
    if (isFlac) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read FLAC"; return false; }
        reportOut.hasAudio = true;
        return finishInMem(repairFlac(buf.data(), buf.size()), "FLAC", "FLAC", false);
    }
    if (isMp3) {
        std::vector<uint8_t> buf;
        if (!readAllFile(corruptPath, buf, kMaxInMemMedia)) { errorOut = "cannot read MP3"; return false; }
        reportOut.hasAudio = true;
        return finishInMem(repairMp3(buf.data(), buf.size()), "MP3", "MPEG Layer III", false);
    }

    // -----------------------------------------------------------------------
    // 64 GiB Streaming Video Path: MP4 / MOV / BRAW / INSV / fMP4 / TS / Annex-B
    // -----------------------------------------------------------------------
    using namespace byteback::carver;
    CodecProfile donor;
    const CodecProfile* donorPtr = nullptr;
    if (!referencePath.empty()) {
        std::error_code rec;
        const uint64_t refSize = std::filesystem::file_size(referencePath, rec);
        std::ifstream refIn(referencePath, std::ios::binary);
        if (!rec && refSize >= 64 && refIn) {
            auto refRead = [&refIn, refSize](uint64_t off, uint8_t* dst, size_t want) -> size_t {
                if (off >= refSize || want == 0) return 0;
                const size_t take = static_cast<size_t>(std::min<uint64_t>(want, refSize - off));
                refIn.clear();
                refIn.seekg(static_cast<std::streamoff>(off), std::ios::beg);
                if (!refIn) return 0;
                refIn.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(take));
                return static_cast<size_t>(refIn.gcount());
            };
            if (harvestReferenceProfileStreaming(refSize, refRead, donor)) {
                donorPtr = &donor;
            }
        }
    }

    auto streamRead = [&in, fileSize](uint64_t off, uint8_t* dst, size_t want) -> size_t {
        if (off >= fileSize || want == 0) return 0;
        const size_t take = static_cast<size_t>(std::min<uint64_t>(want, fileSize - off));
        in.clear();
        in.seekg(static_cast<std::streamoff>(off), std::ios::beg);
        if (!in) return 0;
        in.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(take));
        return static_cast<size_t>(in.gcount());
    };

    // Defer creating outputPath until the first chunk is emitted so an
    // unrepairable input never leaves behind a zero-byte output file.
    std::ofstream outStream;
    bool outOpened = false;
    bool writeFailed = false;
    auto streamWrite = [&](const uint8_t* chunk, size_t len) -> bool {
        if (!outOpened) {
            outStream.open(outputPath, std::ios::binary | std::ios::trunc);
            if (!outStream) {
                writeFailed = true;
                errorOut = "cannot open output file for writing";
                return false;
            }
            outOpened = true;
        }
        outStream.write(reinterpret_cast<const char*>(chunk), static_cast<std::streamsize>(len));
        if (!outStream.good()) {
            writeFailed = true;
            errorOut = "failed writing repaired output";
            return false;
        }
        return true;
    };

    VideoRepairStats stats;
    uint64_t outBytes = 0;
    const bool ok = repairVideoStream(fileSize, streamRead, donorPtr, streamWrite, &stats, &outBytes);
    if (outOpened) {
        outStream.flush();
        outStream.close();
    }
    if (writeFailed) {
        std::filesystem::remove(outputPath, ec);
        return false;
    }
    if (!ok || outBytes == 0) {
        if (outOpened) std::filesystem::remove(outputPath, ec);
        reportOut.alreadyIntact = true;
        reportOut.summary = "no repairable structural defect found";
        return true;
    }

    reportOut.repaired = true;
    if (stats.mpegTsStream) {
        reportOut.kind = RepairKind::AnnexBRemuxed;
        reportOut.format = "MPEG-TS / AVCHD -> MP4";
    } else if (stats.annexBStream) {
        reportOut.kind = RepairKind::AnnexBRemuxed;
        reportOut.format = "Annex-B -> MP4";
    } else if (stats.fragmentedMp4) {
        reportOut.kind = RepairKind::Fmp4Rebuilt;
        reportOut.format = "Fragmented MP4";
    } else {
        reportOut.kind = RepairKind::Mp4Rebuilt;
        reportOut.format = "MP4/MOV";
    }
    reportOut.codec = codecName(stats.codec);
    reportOut.width = stats.width;
    reportOut.height = stats.height;
    reportOut.framesRecovered = stats.videoFrames;
    reportOut.keyframes = stats.keyframes;
    reportOut.audioSamples = stats.audioSamples;
    reportOut.durationSec = stats.durationSec;
    reportOut.hasAudio = stats.hasAudio;
    reportOut.hasBFrameSync = stats.hasBFrameSync;
    reportOut.usedReference = stats.usedReference;
    reportOut.outputBytes = outBytes;
    reportOut.summary = buildRichSummary(reportOut);
    return true;
}

} // namespace repair
} // namespace byteback
