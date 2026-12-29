#include "recovery/media_repair.h"
#include "carver/video_reconstructor.h"
#include "zlib.h"

#include <algorithm>
#include <cstring>
#include <deque>
#include <unordered_set>

namespace byteback {
namespace repair {

namespace {

// --- ITU T.81 Annex K standard tables -------------------------------------
// MJPEG and stripped camera JPEGs omit DQT/DHT because the standard tables
// are implied. Grafting them back is exactly correct for that shape; for
// files that lost custom-optimized tables the output still renders, which is
// why repair is opt-in and separately reported.

const uint8_t kDqtLum[64] = {
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
};
const uint8_t kDqtChrom[64] = {
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
};

// Zigzag order maps natural row-major coefficient order into the scan order
// DQT segments store (ITU T.81 A.3.6).
const uint8_t kZigzag[64] = {
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5,
    12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
};

const uint8_t kDcLumBits[16] = {0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0};
const uint8_t kDcChromBits[16] = {0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0};
const uint8_t kAcLumBits[16] = {0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d};
const uint8_t kAcChromBits[16] = {0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77};

const uint8_t kAcLumVals[162] = {
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06,
    0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08,
    0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72,
    0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
    0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75,
    0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3,
    0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
    0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
    0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4,
    0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
};

const uint8_t kAcChromVals[162] = {
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41,
    0x51, 0x07, 0x61, 0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91,
    0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1,
    0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44,
    0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74,
    0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a,
    0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4,
    0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4,
    0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
};

void appendBe16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}

void appendDqt(std::vector<uint8_t>& v, uint8_t id, const uint8_t table[64]) {
    v.push_back(0xFF);
    v.push_back(0xDB);
    appendBe16(v, 67);
    v.push_back(id);
    for (int i = 0; i < 64; ++i) v.push_back(table[kZigzag[i]]);
}

void appendDht(std::vector<uint8_t>& v, uint8_t clsAndId, const uint8_t bits[16],
               const uint8_t* vals, size_t valCount) {
    v.push_back(0xFF);
    v.push_back(0xC4);
    appendBe16(v, static_cast<uint16_t>(2 + 1 + 16 + valCount));
    v.push_back(clsAndId);
    v.insert(v.end(), bits, bits + 16);
    v.insert(v.end(), vals, vals + valCount);
}

uint32_t crc32png(const uint8_t* data, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

bool isAsciiAlpha(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

// Parse DQT segment payload [payloadStart, segEnd) and mark present table IDs 0..3.
void parseDqtSegment(const uint8_t* data, size_t payloadStart, size_t segEnd,
                     bool presentDqt[4]) {
    size_t tp = payloadStart;
    while (tp < segEnd) {
        const uint8_t pqtq = data[tp];
        const uint8_t pq = static_cast<uint8_t>((pqtq >> 4) & 0x0Fu);
        const uint8_t tq = static_cast<uint8_t>(pqtq & 0x0Fu);
        if (tq < 4) presentDqt[tq] = true;
        const size_t step = 1u + (pq == 0 ? 64u : 128u);
        if (tp + step > segEnd) break;
        tp += step;
    }
}

// Parse DHT segment payload [payloadStart, segEnd) and mark present DC/AC table IDs 0..3.
void parseDhtSegment(const uint8_t* data, size_t payloadStart, size_t segEnd,
                     bool presentDc[4], bool presentAc[4]) {
    size_t tp = payloadStart;
    while (tp < segEnd) {
        const uint8_t tcth = data[tp];
        const uint8_t tc = static_cast<uint8_t>((tcth >> 4) & 0x0Fu);
        const uint8_t th = static_cast<uint8_t>(tcth & 0x0Fu);
        if (th < 4) {
            if (tc == 0) presentDc[th] = true;
            else if (tc == 1) presentAc[th] = true;
        }
        if (tp + 17u > segEnd) break;
        size_t valCount = 0;
        for (int k = 0; k < 16; ++k) valCount += data[tp + 1u + static_cast<size_t>(k)];
        const size_t step = 17u + valCount;
        if (tp + step > segEnd) break;
        tp += step;
    }
}

// Walk JPEG headers up to the first SOS, inventorying DQT/DHT tables, SOF/SOS selectors,
// progressive mode, and the compliant insertion offset right after leading APP0/APP1.
struct JpegHeaderInfo {
    bool sawSof = false;
    bool isProgressive = false;
    bool hasDri = false;
    bool sawAnyDqt = false;
    bool sawAnyDht = false;
    bool presentDqt[4] = {false, false, false, false};
    bool presentDcDht[4] = {false, false, false, false};
    bool presentAcDht[4] = {false, false, false, false};
    bool neededDqt[4] = {false, false, false, false};
    bool neededDcDht[4] = {false, false, false, false};
    bool neededAcDht[4] = {false, false, false, false};
    size_t insertAt = 2; // immediately after leading APP0 (JFIF) / APP1 (EXIF)
    size_t sosAt = 0;
    size_t scanStart = 0;
};

bool inspectJpegHeaders(const uint8_t* data, size_t size, JpegHeaderInfo& info) {
    if (!data || size < 8 || data[0] != 0xFF || data[1] != 0xD8) return false;
    bool inLeadingApp = true;
    size_t pos = 2;
    while (pos + 2 <= size) {
        if (data[pos] != 0xFF) break;
        while (pos + 1 < size && data[pos + 1] == 0xFF) ++pos;
        if (pos + 1 >= size) break;
        const uint8_t marker = data[pos + 1];
        if (marker == 0x00) { pos += 2; continue; }
        if (marker == 0xD9) break; // EOI before SOS: empty file
        if (marker == 0xDA) { info.sosAt = pos; break; }
        if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
            inLeadingApp = false;
            pos += 2;
            continue;
        }
        if (pos + 4 > size) break;
        const uint16_t len = static_cast<uint16_t>((data[pos + 2] << 8) | data[pos + 3]);
        if (len < 2 || pos + 2 + len > size) break;
        const size_t segEnd = pos + 2u + len;

        // Per JFIF 1.02 / EXIF 2.3, APP0/APP1 must remain immediately after SOI.
        if (inLeadingApp && (marker == 0xE0 || marker == 0xE1)) {
            info.insertAt = segEnd;
        } else {
            inLeadingApp = false;
        }

        if (marker == 0xDD && len == 4) {
            const uint16_t ri = static_cast<uint16_t>((data[pos + 4u] << 8) | data[pos + 5u]);
            if (ri > 0) info.hasDri = true;
        } else if (marker == 0xDB) {
            info.sawAnyDqt = true;
            parseDqtSegment(data, pos + 4u, segEnd, info.presentDqt);
        } else if (marker == 0xC4) {
            info.sawAnyDht = true;
            parseDhtSegment(data, pos + 4u, segEnd, info.presentDcDht, info.presentAcDht);
        } else if (marker == 0xC0 || marker == 0xC1 || marker == 0xC2 ||
                   marker == 0xC6 || marker == 0xCA || marker == 0xCE) {
            info.sawSof = true;
            if (marker == 0xC2 || marker == 0xC6 || marker == 0xCA || marker == 0xCE) {
                info.isProgressive = true;
            }
            // SOF payload: P(1) Y(2) X(2) Nf(1) + Nf * (Ci(1) HiVi(1) Tqi(1))
            if (len >= 8) {
                const uint8_t nf = data[pos + 9u];
                size_t compOff = pos + 10u;
                for (uint8_t c = 0; c < nf && compOff + 3u <= segEnd; ++c, compOff += 3u) {
                    const uint8_t tq = static_cast<uint8_t>(data[compOff + 2u] & 0x03u);
                    info.neededDqt[tq] = true;
                }
            }
        }
        pos = segEnd;
    }

    if (!info.sawSof || info.sosAt == 0 || info.sosAt + 4 > size) return false;
    const uint16_t sosLen = static_cast<uint16_t>((data[info.sosAt + 2] << 8) | data[info.sosAt + 3]);
    if (sosLen < 2 || info.sosAt + 2u + sosLen > size) return false;
    info.scanStart = info.sosAt + 2u + sosLen;

    // Parse SOS component Huffman table selectors (Td/Ta).
    bool parsedAnySosSelector = false;
    if (sosLen >= 6) {
        const size_t sosEnd = info.scanStart;
        const uint8_t ns = data[info.sosAt + 4u];
        const uint8_t ss = data[sosEnd - 3u];
        const uint8_t se = data[sosEnd - 2u];
        size_t compOff = info.sosAt + 5u;
        for (uint8_t c = 0; c < ns && compOff + 2u <= sosEnd - 3u; ++c, compOff += 2u) {
            const uint8_t td = static_cast<uint8_t>((data[compOff + 1u] >> 4) & 0x03u);
            const uint8_t ta = static_cast<uint8_t>(data[compOff + 1u] & 0x03u);
            if (ss == 0) info.neededDcDht[td] = true;
            if (se > 0) info.neededAcDht[ta] = true;
            parsedAnySosSelector = true;
        }
    }

    bool anyNeededDqt = false;
    for (int i = 0; i < 4; ++i) anyNeededDqt = anyNeededDqt || info.neededDqt[i];
    if (!anyNeededDqt) info.neededDqt[0] = true;

    if (!parsedAnySosSelector) {
        for (int i = 0; i < 4; ++i) {
            if (info.neededDqt[i]) {
                info.neededDcDht[i] = true;
                info.neededAcDht[i] = true;
            }
        }
    }
    return true;
}

// Check if a marker encountered inside entropy-coded scan data is a valid inter-scan
// marker (e.g. DHT/SOS/DRI/DQT/DNL/APPn/COM in progressive or multi-scan JPEGs).
bool isValidInterScanSegment(const uint8_t* data, size_t size, size_t markerPos,
                             uint8_t marker, bool isProgressive, size_t& nextPosOut,
                             bool& enteredNewScanOut) {
    enteredNewScanOut = false;
    if (markerPos + 4 > size) return false;
    const uint16_t segLen = static_cast<uint16_t>((data[markerPos + 2] << 8) | data[markerPos + 3]);
    if (segLen < 2 || markerPos + 2u + segLen > size) return false;

    if (marker == 0xDD || marker == 0xDC) { // DRI or DNL always has length 4
        if (segLen != 4) return false;
        nextPosOut = markerPos + 2u + segLen;
        return true;
    }
    if (marker == 0xDA) { // SOS: Ls == 6 + 2 * Ns (Ns in 1..4)
        if (segLen < 8) return false;
        const uint8_t ns = data[markerPos + 4u];
        if (ns < 1 || ns > 4 || segLen != static_cast<uint16_t>(6u + 2u * ns)) return false;
        nextPosOut = markerPos + 2u + segLen;
        enteredNewScanOut = true;
        return true;
    }
    if (marker == 0xC4 || marker == 0xDB) { // DHT or DQT between scans
        nextPosOut = markerPos + 2u + segLen;
        return true;
    }
    if (isProgressive && ((marker >= 0xE0 && marker <= 0xEF) || marker == 0xFE)) {
        nextPosOut = markerPos + 2u + segLen;
        return true;
    }
    return false;
}

// If a truncated PNG IDAT holds a valid RFC 1950 zlib stream truncated at a deflate
// block boundary, append an empty final stored deflate block (01 00 00 FF FF) and
// the matching 4-byte Adler-32 trailer so strict zlib decoders hit Z_STREAM_END.
void tryCloseTruncatedZlibStream(const std::vector<uint8_t>& rebuilt,
                                 const std::vector<std::pair<size_t, size_t>>& priorIdatSpans,
                                 std::vector<uint8_t>& truncPayload) {
    // Locate first 2 bytes of the combined zlib stream.
    uint8_t hdr[2] = {0, 0};
    size_t got = 0;
    for (const auto& sp : priorIdatSpans) {
        for (size_t k = 0; k < sp.second && got < 2; ++k) {
            hdr[got++] = rebuilt[sp.first + k];
        }
        if (got == 2) break;
    }
    for (size_t k = 0; k < truncPayload.size() && got < 2; ++k) {
        hdr[got++] = truncPayload[k];
    }
    if (got < 2) return;

    // Validate RFC 1950 zlib header: CM==8 (deflate), CINFO<=7, FCHECK mod 31==0, FDICT==0.
    const uint8_t cmf = hdr[0];
    const uint8_t flg = hdr[1];
    if ((cmf & 0x0Fu) != 8u || ((cmf >> 4) & 0x0Fu) > 7u) return;
    if ((flg & 0x20u) != 0u) return;
    if ((((static_cast<uint16_t>(cmf) << 8) | flg) % 31u) != 0u) return;

    z_stream zs{};
    if (inflateInit2(&zs, 15) != Z_OK) return;

    constexpr size_t kMaxInflateOut = 64u * 1024u * 1024u;
    uint8_t scratch[4096];
    size_t totalOut = 0;
    int ret = Z_OK;

    auto feed = [&](const uint8_t* ptr, size_t len, int flushMode) -> bool {
        size_t off = 0;
        while (off < len && (ret == Z_OK || ret == Z_BUF_ERROR) && totalOut < kMaxInflateOut) {
            const uInt chunk = static_cast<uInt>(std::min<size_t>(len - off, 0x40000000u));
            zs.next_in = const_cast<Bytef*>(ptr + off);
            zs.avail_in = chunk;
            bool needMoreOut = true;
            while ((zs.avail_in > 0 || needMoreOut) && totalOut < kMaxInflateOut) {
                zs.next_out = scratch;
                zs.avail_out = sizeof(scratch);
                ret = inflate(&zs, flushMode);
                const size_t produced = sizeof(scratch) - zs.avail_out;
                totalOut += produced;
                needMoreOut = (zs.avail_out == 0);
                if (ret == Z_STREAM_END) return true;
                if (ret != Z_OK && ret != Z_BUF_ERROR) return false;
                if (produced == 0 && (zs.avail_in == 0 || ret == Z_BUF_ERROR)) break;
            }
            off += chunk - zs.avail_in;
            if (zs.avail_in > 0) break;
        }
        return (ret == Z_OK || ret == Z_BUF_ERROR || ret == Z_STREAM_END);
    };

    bool ok = true;
    for (const auto& sp : priorIdatSpans) {
        if (!feed(rebuilt.data() + sp.first, sp.second, Z_NO_FLUSH)) { ok = false; break; }
        if (ret == Z_STREAM_END) break;
    }
    if (ok && ret != Z_STREAM_END && !truncPayload.empty()) {
        ok = feed(truncPayload.data(), truncPayload.size(), Z_NO_FLUSH);
    }

    // Only attempt to append the empty final stored deflate block when the surviving
    // stream is valid so far and genuinely unfinished (not already Z_STREAM_END).
    if (ok && ret != Z_STREAM_END && totalOut < kMaxInflateOut && zs.avail_in == 0) {
        static const uint8_t kEmptyFinalBlock[5] = {0x01, 0x00, 0x00, 0xFF, 0xFF};
        if (feed(kEmptyFinalBlock, sizeof(kEmptyFinalBlock), Z_SYNC_FLUSH) &&
            zs.avail_in == 0 && (ret == Z_OK || ret == Z_BUF_ERROR)) {
            const uint32_t adler = static_cast<uint32_t>(zs.adler);
            const uint8_t adlerBe[4] = {
                static_cast<uint8_t>((adler >> 24) & 0xFFu),
                static_cast<uint8_t>((adler >> 16) & 0xFFu),
                static_cast<uint8_t>((adler >> 8) & 0xFFu),
                static_cast<uint8_t>(adler & 0xFFu),
            };
            if (feed(adlerBe, sizeof(adlerBe), Z_FINISH) && ret == Z_STREAM_END) {
                truncPayload.insert(truncPayload.end(), kEmptyFinalBlock,
                                    kEmptyFinalBlock + sizeof(kEmptyFinalBlock));
                truncPayload.insert(truncPayload.end(), adlerBe, adlerBe + sizeof(adlerBe));
            }
        }
    }

    inflateEnd(&zs);
}

} // namespace

RepairOutcome repairJpeg(const uint8_t* data, size_t size) {
    RepairOutcome out;
    JpegHeaderInfo hdr;
    if (!inspectJpegHeaders(data, size, hdr)) return out;

    // 1) Determine which missing DQT / DHT tables need to be grafted.
    // Progressive JPEGs (SOF2) must NEVER receive Baseline Annex K DHT tables:
    // Baseline AC Huffman tables omit EOBn symbols and corrupt progressive decoding.
    std::vector<uint8_t> tables;
    for (uint8_t id = 0; id < 4; ++id) {
        if (hdr.neededDqt[id] && !hdr.presentDqt[id]) {
            appendDqt(tables, id, id == 0 ? kDqtLum : kDqtChrom);
        }
    }
    if (!hdr.isProgressive) {
        static const uint8_t kDcVals[12] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
        for (uint8_t id = 0; id < 4; ++id) {
            if (hdr.neededDcDht[id] && !hdr.presentDcDht[id]) {
                appendDht(tables, static_cast<uint8_t>(0x00u | id),
                          id == 0 ? kDcLumBits : kDcChromBits, kDcVals, 12);
            }
            if (hdr.neededAcDht[id] && !hdr.presentAcDht[id]) {
                appendDht(tables, static_cast<uint8_t>(0x10u | id),
                          id == 0 ? kAcLumBits : kAcChromBits,
                          id == 0 ? kAcLumVals : kAcChromVals, 162);
            }
        }
    }

    // 2) Walk entropy scan(s) forward to detect EOI, RST0..RST7 boundaries, or invalid
    //    non-stuffed 0xFF markers (corrupted non-zero garbage tail).
    size_t curScanStart = hdr.scanStart;
    bool foundRealEoi = false;
    size_t realEoiPos = size;
    bool foundCorruptMarker = false;
    size_t corruptMarkerPos = 0;
    bool hasRstInCurScan = false;
    size_t lastRstPos = 0;
    {
        size_t i = hdr.scanStart;
        while (i < size) {
            if (data[i] != 0xFF) { ++i; continue; }
            const size_t ffStart = i;
            while (i + 1 < size && data[i + 1] == 0xFF) ++i;
            if (i + 1 >= size) {
                foundCorruptMarker = true;
                corruptMarkerPos = ffStart;
                break;
            }
            const uint8_t m = data[i + 1];
            if (m == 0x00) {
                i += 2; // valid byte-stuffed literal 0xFF inside entropy scan
                continue;
            }
            if (m >= 0xD0 && m <= 0xD7) {
                hasRstInCurScan = true;
                lastRstPos = ffStart;
                i += 2;
                continue;
            }
            if (m == 0xD9) {
                foundRealEoi = true;
                realEoiPos = ffStart;
                break;
            }
            size_t nextPos = 0;
            bool newScan = false;
            if (isValidInterScanSegment(data, size, i, m, hdr.isProgressive, nextPos, newScan)) {
                i = nextPos;
                if (newScan) {
                    curScanStart = nextPos;
                    hasRstInCurScan = false;
                    lastRstPos = 0;
                }
                continue;
            }
            // Invalid non-stuffed 0xFF marker inside entropy scan -> corruption boundary.
            foundCorruptMarker = true;
            corruptMarkerPos = ffStart;
            break;
        }
    }

    // Check trailing zero padding before EOI / EOF when no corrupt marker fired.
    const size_t scanLimit = foundRealEoi ? realEoiPos : size;
    size_t zeroTrimEnd = scanLimit;
    while (zeroTrimEnd > curScanStart && data[zeroTrimEnd - 1] == 0x00) --zeroTrimEnd;
    if (zeroTrimEnd > curScanStart && zeroTrimEnd < scanLimit && data[zeroTrimEnd - 1] == 0xFF) {
        ++zeroTrimEnd; // preserve JPEG byte-stuffed 0xFF 0x00
    }
    const bool hasZeroTail = (scanLimit >= zeroTrimEnd + 16u);

    if (tables.empty() && foundRealEoi && !foundCorruptMarker && !hasZeroTail) {
        return out; // intact: never rewrite
    }

    out.data.assign(data, data + size);
    bool anyRepair = false;
    size_t delta = 0;

    // Step 1: Graft missing DQT/DHT cleanly AFTER leading APP0/APP1 markers.
    if (!tables.empty()) {
        out.data.insert(out.data.begin() + static_cast<std::ptrdiff_t>(hdr.insertAt),
                        tables.begin(), tables.end());
        delta = tables.size();
        anyRepair = true;
        out.kind = RepairKind::JpegTablesGrafted;
    }

    bool hasEoi = foundRealEoi;

    // Step 2a: Corrupt non-zero garbage after an invalid non-stuffed 0xFF marker.
    // When DRI restart intervals are enabled and a subsequent valid RST0..RST7 +
    // trailing EOI survives beyond the corrupted burst, neutralize stray 0xFF
    // markers inside the damaged interval so decoders resync at the next RST and
    // recover the lower strips of the photo instead of truncating it.
    if (foundCorruptMarker) {
        const size_t adjScanStart = curScanStart + delta;
        const size_t adjCorrupt = corruptMarkerPos + delta;
        bool resynced = false;
        if (hdr.hasDri && !hdr.isProgressive) {
            // Find the next valid RST0..RST7 followed eventually by a real EOI.
            size_t nextRst = 0;
            size_t eoiAfter = 0;
            for (size_t k = adjCorrupt + 2; k + 1 < out.data.size(); ++k) {
                if (out.data[k] != 0xFF) continue;
                const uint8_t m = out.data[k + 1];
                if (nextRst == 0 && m >= 0xD0 && m <= 0xD7) {
                    nextRst = k;
                    continue;
                }
                if (nextRst != 0 && m == 0xD9) {
                    eoiAfter = k;
                    break;
                }
            }
            if (nextRst > adjCorrupt && eoiAfter > nextRst) {
                // Rebuild out.data sanitizing invalid 0xFF <m> bytes across all
                // damaged intervals between adjScanStart and eoiAfter while
                // preserving valid FF 00 stuffing and RST0..RST7 sync markers.
                std::vector<uint8_t> cleaned;
                cleaned.reserve(eoiAfter + 64u);
                cleaned.insert(cleaned.end(), out.data.begin(),
                               out.data.begin() + static_cast<std::ptrdiff_t>(adjScanStart));
                bool fixedAny = false;
                size_t k = adjScanStart;
                while (k < eoiAfter) {
                    if (out.data[k] != 0xFF) {
                        cleaned.push_back(out.data[k++]);
                        continue;
                    }
                    if (k + 1 >= eoiAfter) {
                        cleaned.push_back(0xFF);
                        cleaned.push_back(0x00);
                        fixedAny = true;
                        break;
                    }
                    const uint8_t m = out.data[k + 1];
                    if (m == 0x00 || (m >= 0xD0 && m <= 0xD7)) {
                        cleaned.push_back(0xFF);
                        cleaned.push_back(m);
                        k += 2;
                        continue;
                    }
                    // Replace stray non-stuffed 0xFF inside damaged slice with
                    // byte-stuffed 0xFF 0x00 so the decoder reaches the next RST.
                    cleaned.push_back(0xFF);
                    cleaned.push_back(0x00);
                    fixedAny = true;
                    ++k;
                }
                if (fixedAny) {
                    cleaned.push_back(0xFF);
                    cleaned.push_back(0xD9);
                    out.data = std::move(cleaned);
                    anyRepair = true;
                    out.kind = RepairKind::JpegRstSliceResynced;
                    hasEoi = true;
                    resynced = true;
                }
            }
        }
        if (!resynced) {
            size_t cutPos = adjCorrupt;
            if (hasRstInCurScan && (lastRstPos + delta) > adjScanStart) {
                cutPos = lastRstPos + delta;
            }
            // Strip any trailing zero run directly before the cut point (preserving FF 00).
            size_t trim = cutPos;
            while (trim > adjScanStart && out.data[trim - 1] == 0x00) --trim;
            if (trim > adjScanStart && trim < cutPos && out.data[trim - 1] == 0xFF) {
                ++trim;
            }
            if (cutPos >= trim + 16u) cutPos = trim;

            out.data.resize(cutPos);
            out.data.push_back(0xFF);
            out.data.push_back(0xD9);
            anyRepair = true;
            out.kind = RepairKind::JpegScanTruncated;
            hasEoi = true;
        }
    } else if (hasZeroTail) {
        // Step 2b: Trailing zero run (>= 16 zeros) inside scan data.
        const size_t cutPos = zeroTrimEnd + delta;
        out.data.resize(cutPos);
        out.data.push_back(0xFF);
        out.data.push_back(0xD9);
        anyRepair = true;
        out.kind = RepairKind::JpegScanTruncated;
        hasEoi = true;
    }

    // Step 3: Plain missing EOI.
    if (!hasEoi) {
        const size_t end = out.data.size();
        if (!(end >= 2 && out.data[end - 2] == 0xFF && out.data[end - 1] == 0xD9)) {
            out.data.push_back(0xFF);
            out.data.push_back(0xD9);
            anyRepair = true;
            if (out.kind == RepairKind::None) out.kind = RepairKind::JpegEoiAppended;
        }
    }

    out.repaired = anyRepair;
    if (!out.repaired) {
        out.data.clear();
        out.kind = RepairKind::None;
    }
    return out;
}

RepairOutcome repairPng(const uint8_t* data, size_t size) {
    RepairOutcome out;
    static const uint8_t kSig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    if (!data || size < 8 || std::memcmp(data, kSig, 8) != 0) return out;

    // Rebuild chunk chain cleanly so bad-CRC non-critical ancillary chunks
    // (lowercase first letter: (type[0] & 0x20) != 0) can be dropped without
    // aborting repair of surviving critical image data.
    std::vector<uint8_t> rebuilt;
    rebuilt.reserve(size + 32u);
    rebuilt.insert(rebuilt.end(), kSig, kSig + 8);

    std::vector<std::pair<size_t, size_t>> idatSpans;
    size_t pos = 8;
    bool sawIhdr = false;
    bool sawIend = false;
    bool sawIdat = false;
    bool droppedAncillary = false;
    bool fixedTruncatedIdat = false;
    size_t truncIdatAt = 0;
    size_t truncIdatAvail = 0;

    while (pos + 8 <= size) {
        const uint32_t len = (static_cast<uint32_t>(data[pos]) << 24) |
                             (static_cast<uint32_t>(data[pos + 1]) << 16) |
                             (static_cast<uint32_t>(data[pos + 2]) << 8) |
                             data[pos + 3];
        const uint8_t* type = data + pos + 4;
        if (!isAsciiAlpha(type[0]) || !isAsciiAlpha(type[1]) ||
            !isAsciiAlpha(type[2]) || !isAsciiAlpha(type[3])) {
            break; // tail garbage / corrupt chunk header
        }
        if (len > (64u << 20)) break; // implausible length: treat as tail corruption

        const bool ancillary = (type[0] & 0x20u) != 0u;
        const uint64_t chunkEnd64 = static_cast<uint64_t>(pos) + 12ull + static_cast<uint64_t>(len);
        if (chunkEnd64 > size) {
            if (std::memcmp(type, "IDAT", 4) == 0) {
                fixedTruncatedIdat = true;
                truncIdatAt = pos;
                truncIdatAvail = size - (pos + 8u);
                sawIdat = true;
            } else if (ancillary) {
                droppedAncillary = true;
            }
            break;
        }
        const size_t chunkEnd = static_cast<size_t>(chunkEnd64);
        const uint32_t wantCrc = crc32png(type, 4u + static_cast<size_t>(len));
        const uint32_t gotCrc = (static_cast<uint32_t>(data[pos + 8u + len]) << 24) |
                                (static_cast<uint32_t>(data[pos + 8u + len + 1u]) << 16) |
                                (static_cast<uint32_t>(data[pos + 8u + len + 2u]) << 8) |
                                data[pos + 8u + len + 3u];
        if (wantCrc != gotCrc) {
            if (ancillary) {
                // Non-critical ancillary chunk (eXIf/tEXt/iTXt/zTXt/iCCP/pHYs/tIME/...):
                // drop and continue repairing instead of aborting!
                droppedAncillary = true;
                pos = chunkEnd;
                continue;
            }
            if (std::memcmp(type, "IEND", 4) == 0 && len == 0 && sawIhdr && sawIdat) {
                // Corrupt IEND CRC: drop and re-append a valid IEND below.
                break;
            }
            return out; // critical chunk (IHDR/PLTE/IDAT) damaged: honest no-op
        }

        if (std::memcmp(type, "IHDR", 4) == 0) {
            sawIhdr = true;
        } else if (std::memcmp(type, "IDAT", 4) == 0) {
            sawIdat = true;
            idatSpans.push_back({rebuilt.size() + 8u, static_cast<size_t>(len)});
        } else if (std::memcmp(type, "IEND", 4) == 0) {
            sawIend = true;
            rebuilt.insert(rebuilt.end(), data + pos, data + chunkEnd);
            pos = chunkEnd;
            break;
        }

        rebuilt.insert(rebuilt.end(), data + pos, data + chunkEnd);
        pos = chunkEnd;
    }

    if (!sawIhdr || !sawIdat) return out;
    if (sawIend && !fixedTruncatedIdat && !droppedAncillary) return out; // intact

    out.repaired = true;
    out.kind = RepairKind::PngIendAppended;

    if (fixedTruncatedIdat) {
        std::vector<uint8_t> truncPayload(data + truncIdatAt + 8u,
                                          data + truncIdatAt + 8u + truncIdatAvail);
        tryCloseTruncatedZlibStream(rebuilt, idatSpans, truncPayload);

        const uint32_t newLen = static_cast<uint32_t>(truncPayload.size());
        const size_t chunkStart = rebuilt.size();
        rebuilt.push_back(static_cast<uint8_t>((newLen >> 24) & 0xFFu));
        rebuilt.push_back(static_cast<uint8_t>((newLen >> 16) & 0xFFu));
        rebuilt.push_back(static_cast<uint8_t>((newLen >> 8) & 0xFFu));
        rebuilt.push_back(static_cast<uint8_t>(newLen & 0xFFu));
        rebuilt.push_back('I');
        rebuilt.push_back('D');
        rebuilt.push_back('A');
        rebuilt.push_back('T');
        rebuilt.insert(rebuilt.end(), truncPayload.begin(), truncPayload.end());
        const uint32_t crc = crc32png(rebuilt.data() + chunkStart + 4u, 4u + truncPayload.size());
        rebuilt.push_back(static_cast<uint8_t>((crc >> 24) & 0xFFu));
        rebuilt.push_back(static_cast<uint8_t>((crc >> 16) & 0xFFu));
        rebuilt.push_back(static_cast<uint8_t>((crc >> 8) & 0xFFu));
        rebuilt.push_back(static_cast<uint8_t>(crc & 0xFFu));
        out.kind = RepairKind::PngIdatFixed;
    }

    if (!sawIend) {
        const size_t before = rebuilt.size();
        rebuilt.resize(before + 12u);
        rebuilt[before] = 0; rebuilt[before + 1] = 0; rebuilt[before + 2] = 0; rebuilt[before + 3] = 0;
        rebuilt[before + 4] = 'I'; rebuilt[before + 5] = 'E';
        rebuilt[before + 6] = 'N'; rebuilt[before + 7] = 'D';
        const uint32_t iendCrc = crc32png(rebuilt.data() + before + 4u, 4u);
        rebuilt[before + 8] = static_cast<uint8_t>((iendCrc >> 24) & 0xFFu);
        rebuilt[before + 9] = static_cast<uint8_t>((iendCrc >> 16) & 0xFFu);
        rebuilt[before + 10] = static_cast<uint8_t>((iendCrc >> 8) & 0xFFu);
        rebuilt[before + 11] = static_cast<uint8_t>(iendCrc & 0xFFu);
    }

    out.data = std::move(rebuilt);
    return out;
}

RepairOutcome repairJpegWithReference(const uint8_t* data, size_t size,
                                      const uint8_t* refData, size_t refSize) {
    if (!refData || refSize < 32 || refData[0] != 0xFF || refData[1] != 0xD8) {
        return repairJpeg(data, size);
    }
    JpegHeaderInfo hdr;
    if (!inspectJpegHeaders(data, size, hdr)) {
        // Damaged or zeroed JPEG header (missing SOI/SOF/DQT/DHT) where the
        // entropy scan survives: transplant the entire donor header through SOS.
        JpegHeaderInfo refHdr;
        if (!data || size < 16 || !inspectJpegHeaders(refData, refSize, refHdr) ||
            refHdr.scanStart <= refHdr.sosAt || refHdr.scanStart > refSize) {
            return repairJpeg(data, size);
        }
        // Locate surviving SOS (FF DA) inside corrupt file (if present), else
        // verify trailing EOI (FF D9) so random binary files are never mis-repaired.
        size_t corruptScanStart = 0;
        bool foundScan = false;
        const size_t searchMax = std::min<size_t>(size, 65536u);
        for (size_t i = 0; i + 4 <= searchMax; ++i) {
            if (data[i] == 0xFF && data[i + 1] == 0xDA) {
                const uint16_t sl = static_cast<uint16_t>((data[i + 2] << 8) | data[i + 3]);
                if (sl >= 6 && sl <= 20 && i + 2u + sl < size) {
                    corruptScanStart = i + 2u + sl;
                    foundScan = true;
                    break;
                }
            }
        }
        if (!foundScan) {
            // Check for headerless entropy scan ending with FF D9 (starts with
            // zero-wiped header sectors or raw scan data).
            size_t eoi = 0;
            for (size_t i = size; i >= 2; --i) {
                if (data[i - 2] == 0xFF && data[i - 1] == 0xD9) {
                    eoi = i - 2;
                    break;
                }
                if (data[i - 1] != 0x00 && size - i > 64u) break;
            }
            if (eoi < 16) return RepairOutcome{};
            size_t firstNonZero = 0;
            while (firstNonZero < eoi && data[firstNonZero] == 0x00) ++firstNonZero;
            if (firstNonZero >= eoi || eoi - firstNonZero < 16) return RepairOutcome{};
            corruptScanStart = firstNonZero;
        }
        std::vector<uint8_t> rebuilt;
        rebuilt.reserve(refHdr.scanStart + (size - corruptScanStart) + 2u);
        rebuilt.insert(rebuilt.end(), refData, refData + refHdr.scanStart);
        rebuilt.insert(rebuilt.end(), data + corruptScanStart, data + size);
        auto cleaned = repairJpeg(rebuilt.data(), rebuilt.size());
        RepairOutcome out;
        out.repaired = true;
        out.kind = RepairKind::JpegDonorHeaderRebuilt;
        out.data = cleaned.repaired ? std::move(cleaned.data) : std::move(rebuilt);
        return out;
    }

    // Extract donor camera's DQT (0xDB) and DHT (0xC4) segments before SOS.
    std::vector<uint8_t> donorDqt, donorDht;
    bool donorProgressive = false;
    size_t rpos = 2;
    while (rpos + 4 <= refSize) {
        if (refData[rpos] != 0xFF) break;
        const uint8_t m = refData[rpos + 1];
        if (m == 0x00 || m == 0xFF) { ++rpos; continue; }
        if (m == 0xDA || m == 0xD9) break;
        if (m == 0x01 || (m >= 0xD0 && m <= 0xD7)) { rpos += 2; continue; }
        const uint16_t len = static_cast<uint16_t>((refData[rpos + 2] << 8) | refData[rpos + 3]);
        if (len < 2 || rpos + 2 + len > refSize) break;
        if (m == 0xC2 || m == 0xC6 || m == 0xCA || m == 0xCE) donorProgressive = true;
        if (m == 0xDB) donorDqt.insert(donorDqt.end(), refData + rpos, refData + rpos + 2 + len);
        if (m == 0xC4) donorDht.insert(donorDht.end(), refData + rpos, refData + rpos + 2 + len);
        rpos += 2 + len;
    }

    bool missingDqt = false, missingDht = false;
    for (int i = 0; i < 4; ++i) {
        if (hdr.neededDqt[i] && !hdr.presentDqt[i]) missingDqt = true;
        if (!hdr.isProgressive) {
            if (hdr.neededDcDht[i] && !hdr.presentDcDht[i]) missingDht = true;
            if (hdr.neededAcDht[i] && !hdr.presentAcDht[i]) missingDht = true;
        }
    }
    if (!missingDqt && !missingDht) return repairJpeg(data, size);

    std::vector<uint8_t> graft;
    bool usedDonor = false;
    if (missingDqt && !donorDqt.empty()) {
        graft.insert(graft.end(), donorDqt.begin(), donorDqt.end());
        usedDonor = true;
    }
    if (missingDht && !donorDht.empty() && donorProgressive == hdr.isProgressive) {
        graft.insert(graft.end(), donorDht.begin(), donorDht.end());
        usedDonor = true;
    }
    if (!usedDonor) return repairJpeg(data, size);

    std::vector<uint8_t> patched;
    patched.reserve(size + graft.size() + 2u);
    patched.insert(patched.end(), data, data + hdr.insertAt);
    patched.insert(patched.end(), graft.begin(), graft.end());
    patched.insert(patched.end(), data + hdr.insertAt, data + size);
    // Run standard tail/EOI/missing-table cleanup on the donor-grafted stream.
    auto tailFix = repairJpeg(patched.data(), patched.size());
    RepairOutcome out;
    out.repaired = true;
    out.kind = RepairKind::JpegDonorTablesGrafted;
    out.data = tailFix.repaired ? std::move(tailFix.data) : std::move(patched);
    return out;
}

RepairOutcome repairTiffRaw(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 16) return out;
    // Classic TIFF (II*\0 / MM\0*), BigTIFF (II+\0 / MM\0+),
    // Olympus ORF (IIRO / IIRS), Panasonic RW2 (IIU\0 / 0x0055).
    const bool classicLe = (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00);
    const bool classicBe = (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A);
    const bool bigLe = (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2B && data[3] == 0x00);
    const bool bigBe = (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2B);
    const bool olympusOrf = (data[0] == 'I' && data[1] == 'I' && data[2] == 'R' &&
                             (data[3] == 'O' || data[3] == 'S'));
    const bool panasonicRw2 = (data[0] == 'I' && data[1] == 'I' && data[2] == 0x55 && data[3] == 0x00);
    if (!classicLe && !classicBe && !bigLe && !bigBe && !olympusOrf && !panasonicRw2) return out;
    const bool le = !(classicBe || bigBe);

    auto rd16 = [&](const uint8_t* p) -> uint16_t {
        return le ? static_cast<uint16_t>(p[0] | (p[1] << 8))
                  : static_cast<uint16_t>((p[0] << 8) | p[1]);
    };
    auto rd32 = [&](const uint8_t* p) -> uint32_t {
        return le ? (static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                     (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24))
                  : ((static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                     (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]));
    };
    auto rd64 = [&](const uint8_t* p) -> uint64_t {
        uint64_t v = 0;
        if (le) {
            for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
        } else {
            for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
        }
        return v;
    };
    auto wr16 = [&](uint8_t* p, uint16_t v) {
        if (le) { p[0] = static_cast<uint8_t>(v & 0xFFu); p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu); }
        else    { p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu); p[1] = static_cast<uint8_t>(v & 0xFFu); }
    };
    auto wr32 = [&](uint8_t* p, uint32_t v) {
        if (le) {
            p[0] = static_cast<uint8_t>(v & 0xFFu); p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
            p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu); p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        } else {
            p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu); p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
            p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu); p[3] = static_cast<uint8_t>(v & 0xFFu);
        }
    };
    auto wr64 = [&](uint8_t* p, uint64_t v) {
        if (le) {
            for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
        } else {
            for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * (7 - i))) & 0xFFu);
        }
    };

    // BigTIFF (64-bit IFD offsets and 20-byte tag entries).
    if (bigLe || bigBe) {
        if (size < 24 || rd16(data + 4) != 8 || rd16(data + 6) != 0) return out;
        const uint64_t ifd0 = rd64(data + 8);
        if (ifd0 < 16 || ifd0 + 8 > size) return out;
        out.data.assign(data, data + size);
        bool modified = false;

        struct BigEntryLoc {
            bool present = false;
            uint16_t type = 0;
            uint64_t count = 0;
            size_t valFieldOff = 0;
        };
        auto elemSz = [](uint16_t t) -> size_t {
            if (t == 3) return 2u;
            if (t == 4 || t == 13) return 4u;
            if (t == 16 || t == 18) return 8u; // LONG8 / IFD8
            return 0u;
        };
        auto resolveBig = [&](const BigEntryLoc& e, uint64_t idx, size_t& locOut) -> bool {
            if (!e.present || idx >= e.count) return false;
            const size_t es = elemSz(e.type);
            if (es == 0 || e.count > (UINT64_MAX / es)) return false;
            const uint64_t total = e.count * es;
            if (total <= 8ull) {
                const size_t off = e.valFieldOff + static_cast<size_t>(idx * es);
                if (off + es > size) return false;
                locOut = off;
                return true;
            }
            const uint64_t arrOff = rd64(out.data.data() + e.valFieldOff);
            if (arrOff < 16 || arrOff > size || idx * es > size - arrOff || arrOff + idx * es + es > size) return false;
            locOut = static_cast<size_t>(arrOff + idx * es);
            return true;
        };
        auto readBig = [&](const BigEntryLoc& e, size_t loc) -> uint64_t {
            if (e.type == 3) return rd16(out.data.data() + loc);
            if (e.type == 4 || e.type == 13) return rd32(out.data.data() + loc);
            return rd64(out.data.data() + loc);
        };
        auto writeBig = [&](const BigEntryLoc& e, size_t loc, uint64_t v) {
            if (e.type == 3) wr16(out.data.data() + loc, static_cast<uint16_t>(std::min<uint64_t>(v, 0xFFFFull)));
            else if (e.type == 4 || e.type == 13) wr32(out.data.data() + loc, static_cast<uint32_t>(std::min<uint64_t>(v, 0xFFFFFFFFull)));
            else wr64(out.data.data() + loc, v);
        };
        auto clampBigPair = [&](const BigEntryLoc& offs, const BigEntryLoc& cnts) {
            if (!offs.present || !cnts.present || elemSz(offs.type) == 0 || elemSz(cnts.type) == 0) return;
            const uint64_t n = std::min<uint64_t>(std::min<uint64_t>(offs.count, cnts.count), 65536ull);
            for (uint64_t k = 0; k < n; ++k) {
                size_t ol = 0, cl = 0;
                if (!resolveBig(offs, k, ol) || !resolveBig(cnts, k, cl)) break;
                const uint64_t off = readBig(offs, ol);
                const uint64_t bc = readBig(cnts, cl);
                if (off > 0 && off < size && bc > size - off) {
                    writeBig(cnts, cl, size - off);
                    modified = true;
                } else if (off >= size && bc > 0) {
                    writeBig(offs, ol, 0);
                    writeBig(cnts, cl, 0);
                    modified = true;
                }
            }
        };

        std::deque<uint64_t> q;
        std::unordered_set<uint64_t> visited;
        q.push_back(ifd0);
        while (!q.empty() && visited.size() < 128u) {
            const uint64_t cur = q.front();
            q.pop_front();
            if (cur < 16 || cur + 8 > size || !visited.insert(cur).second) continue;
            const uint64_t cnt = rd64(out.data.data() + static_cast<size_t>(cur));
            const uint64_t base = cur + 8ull;
            if (cnt > 2048ull || base + cnt * 20ull + 8ull > size) {
                const uint64_t maxFit = (size > base + 8ull) ? ((size - base - 8ull) / 20ull) : 0ull;
                if (maxFit == 0) continue;
                const uint64_t clamped = std::min<uint64_t>(cnt, maxFit);
                wr64(out.data.data() + static_cast<size_t>(cur), clamped);
                wr64(out.data.data() + static_cast<size_t>(base + clamped * 20ull), 0);
                modified = true;
                continue;
            }
            BigEntryLoc sOff, sCnt, tOff, tCnt, jOff, jCnt, subIfds;
            for (uint64_t i = 0; i < cnt; ++i) {
                const size_t ep = static_cast<size_t>(base + i * 20ull);
                const uint16_t tag = rd16(out.data.data() + ep);
                const uint16_t type = rd16(out.data.data() + ep + 2u);
                const uint64_t ecnt = rd64(out.data.data() + ep + 4u);
                const BigEntryLoc loc{true, type, ecnt, ep + 12u};
                if (tag == 273) sOff = loc;
                else if (tag == 279) sCnt = loc;
                else if (tag == 324) tOff = loc;
                else if (tag == 325) tCnt = loc;
                else if (tag == 513) jOff = loc;
                else if (tag == 514) jCnt = loc;
                else if (tag == 330) subIfds = loc;
            }
            clampBigPair(sOff, sCnt);
            clampBigPair(tOff, tCnt);
            clampBigPair(jOff, jCnt);
            if (subIfds.present && elemSz(subIfds.type) >= 4) {
                const uint64_t sc = std::min<uint64_t>(subIfds.count, 64ull);
                for (uint64_t s = 0; s < sc; ++s) {
                    size_t sl = 0;
                    if (!resolveBig(subIfds, s, sl)) break;
                    const uint64_t so = readBig(subIfds, sl);
                    if (so == 0) continue;
                    if (so < 16 || so + 8 > size || visited.count(so)) {
                        writeBig(subIfds, sl, 0);
                        modified = true;
                    } else {
                        q.push_back(so);
                    }
                }
            }
            const size_t nextPos = static_cast<size_t>(base + cnt * 20ull);
            const uint64_t nextIfd = rd64(out.data.data() + nextPos);
            if (nextIfd != 0) {
                if (nextIfd < 16 || nextIfd + 8 > size || visited.count(nextIfd)) {
                    wr64(out.data.data() + nextPos, 0);
                    modified = true;
                } else {
                    q.push_back(nextIfd);
                }
            }
        }
        if (!modified) {
            out.data.clear();
            return out;
        }
        out.repaired = true;
        out.kind = RepairKind::RawIfdRepaired;
        return out;
    }

    const uint32_t ifd0 = rd32(data + 4);
    if (ifd0 < 8 || static_cast<size_t>(ifd0) + 2 > size) return out;

    out.data.assign(data, data + size);
    bool modified = false;

    struct IfdEntryLoc {
        bool present = false;
        uint16_t type = 0;
        uint32_t count = 0;
        size_t valFieldOff = 0;
    };

    auto resolveElemOff = [&](const IfdEntryLoc& e, uint32_t idx, size_t& locOut) -> bool {
        if (!e.present || idx >= e.count) return false;
        const size_t elemSize = (e.type == 3) ? 2u : ((e.type == 4 || e.type == 13) ? 4u : 0u);
        if (elemSize == 0) return false;
        const uint64_t totalBytes = static_cast<uint64_t>(e.count) * elemSize;
        if (totalBytes <= 4ull) {
            const size_t off = e.valFieldOff + static_cast<size_t>(idx) * elemSize;
            if (off + elemSize > size) return false;
            locOut = off;
            return true;
        }
        const uint32_t arrOff = rd32(out.data.data() + e.valFieldOff);
        const uint64_t off64 = static_cast<uint64_t>(arrOff) + static_cast<uint64_t>(idx) * elemSize;
        if (arrOff < 8 || off64 + elemSize > size) return false;
        locOut = static_cast<size_t>(off64);
        return true;
    };

    auto readElem = [&](const IfdEntryLoc& e, size_t loc) -> uint32_t {
        return (e.type == 3) ? static_cast<uint32_t>(rd16(out.data.data() + loc))
                             : rd32(out.data.data() + loc);
    };
    auto writeElem = [&](const IfdEntryLoc& e, size_t loc, uint32_t v) {
        if (e.type == 3) wr16(out.data.data() + loc, static_cast<uint16_t>(std::min<uint32_t>(v, 0xFFFFu)));
        else wr32(out.data.data() + loc, v);
    };

    auto clampOffsetCountPair = [&](const IfdEntryLoc& offs, const IfdEntryLoc& cnts) {
        if (!offs.present || !cnts.present) return;
        if ((offs.type != 3 && offs.type != 4) || (cnts.type != 3 && cnts.type != 4)) return;
        const uint32_t n = std::min<uint32_t>(std::min<uint32_t>(offs.count, cnts.count), 65536u);
        for (uint32_t k = 0; k < n; ++k) {
            size_t offLoc = 0, cntLoc = 0;
            if (!resolveElemOff(offs, k, offLoc) || !resolveElemOff(cnts, k, cntLoc)) break;
            const uint32_t off = readElem(offs, offLoc);
            const uint32_t bc = readElem(cnts, cntLoc);
            if (off > 0 && off < size && static_cast<uint64_t>(off) + bc > size) {
                const uint32_t clamped = static_cast<uint32_t>(size - off);
                writeElem(cnts, cntLoc, clamped);
                modified = true;
            } else if (off >= size && bc > 0) {
                writeElem(offs, offLoc, 0);
                writeElem(cnts, cntLoc, 0);
                modified = true;
            }
        }
    };

    // BFS worklist covering both main IFD chains and SubIFDs (tag 330) with cycle guard.
    std::deque<uint32_t> ifdQueue;
    std::unordered_set<uint32_t> visitedIfds;
    ifdQueue.push_back(ifd0);

    while (!ifdQueue.empty() && visitedIfds.size() < 128u) {
        const uint32_t curIfd = ifdQueue.front();
        ifdQueue.pop_front();
        if (curIfd < 8 || static_cast<size_t>(curIfd) + 2 > size) continue;
        if (!visitedIfds.insert(curIfd).second) continue;

        const uint16_t count = rd16(out.data.data() + curIfd);
        const size_t entriesBase = static_cast<size_t>(curIfd) + 2u;
        if (count > 2048 || entriesBase + static_cast<size_t>(count) * 12u + 4u > size) {
            // Clamp count to what fits and zero next-IFD pointer
            const size_t maxFit = (size > entriesBase + 4u) ? ((size - entriesBase - 4u) / 12u) : 0u;
            if (maxFit == 0) continue;
            const uint16_t clamped = static_cast<uint16_t>(std::min<size_t>(count, maxFit));
            wr16(out.data.data() + curIfd, clamped);
            wr32(out.data.data() + entriesBase + static_cast<size_t>(clamped) * 12u, 0);
            modified = true;
            continue;
        }

        IfdEntryLoc stripOffs, stripCnts;
        IfdEntryLoc tileOffs, tileCnts;
        IfdEntryLoc jpegOffs, jpegCnts;
        IfdEntryLoc subIfds;

        for (uint16_t i = 0; i < count; ++i) {
            const size_t ep = entriesBase + static_cast<size_t>(i) * 12u;
            const uint16_t tag = rd16(out.data.data() + ep);
            const uint16_t type = rd16(out.data.data() + ep + 2u);
            const uint32_t cnt = rd32(out.data.data() + ep + 4u);
            const IfdEntryLoc loc{true, type, cnt, ep + 8u};
            if (tag == 273) stripOffs = loc;       // StripOffsets
            else if (tag == 279) stripCnts = loc;  // StripByteCounts
            else if (tag == 324) tileOffs = loc;   // TileOffsets
            else if (tag == 325) tileCnts = loc;   // TileByteCounts
            else if (tag == 513) jpegOffs = loc;   // JPEGInterchangeFormat
            else if (tag == 514) jpegCnts = loc;   // JPEGInterchangeFormatLength
            else if (tag == 330) subIfds = loc;    // SubIFDs (DNG/NEF/ARW RAW payload IFDs)
        }

        clampOffsetCountPair(stripOffs, stripCnts);
        clampOffsetCountPair(tileOffs, tileCnts);
        clampOffsetCountPair(jpegOffs, jpegCnts);

        if (subIfds.present && (subIfds.type == 4 || subIfds.type == 13)) {
            const uint32_t subCount = std::min<uint32_t>(subIfds.count, 64u);
            for (uint32_t s = 0; s < subCount; ++s) {
                size_t subLoc = 0;
                if (!resolveElemOff(subIfds, s, subLoc)) break;
                const uint32_t subOff = rd32(out.data.data() + subLoc);
                if (subOff == 0) continue;
                if (subOff < 8 || static_cast<size_t>(subOff) + 2 > size || visitedIfds.count(subOff)) {
                    wr32(out.data.data() + subLoc, 0);
                    modified = true;
                } else {
                    ifdQueue.push_back(subOff);
                }
            }
        }

        const size_t nextIfdPos = entriesBase + static_cast<size_t>(count) * 12u;
        const uint32_t nextIfd = rd32(out.data.data() + nextIfdPos);
        if (nextIfd != 0) {
            if (nextIfd < 8 || static_cast<size_t>(nextIfd) + 2 > size || visitedIfds.count(nextIfd)) {
                wr32(out.data.data() + nextIfdPos, 0);
                modified = true;
            } else {
                ifdQueue.push_back(nextIfd);
            }
        }
    }

    if (!modified) {
        out.data.clear();
        return out;
    }
    out.repaired = true;
    out.kind = RepairKind::RawIfdRepaired;
    return out;
}

RepairOutcome repairCr3(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 24) return out;
    if (std::memcmp(data + 4, "ftyp", 4) != 0 || std::memcmp(data + 8, "crx ", 4) != 0) return out;

    auto rdBe32 = [](const uint8_t* p) -> uint32_t {
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    };
    auto rdBe64 = [](const uint8_t* p) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
        return v;
    };
    auto wrBe32 = [](uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[3] = static_cast<uint8_t>(v & 0xFFu);
    };
    auto wrBe64 = [](uint8_t* p, uint64_t v) {
        for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * (7 - i))) & 0xFFu);
    };

    out.data.assign(data, data + size);
    bool modified = false;
    bool sawMoov = false;
    size_t pos = 0;
    while (pos + 8 <= size) {
        uint64_t bsz = rdBe32(out.data.data() + pos);
        bool wide = false;
        uint64_t hdr = 8;
        if (bsz == 1ull) {
            if (pos + 16 > size) break;
            bsz = rdBe64(out.data.data() + pos + 8);
            wide = true;
            hdr = 16;
        }
        const uint8_t* fcc = out.data.data() + pos + 4;
        if (std::memcmp(fcc, "moov", 4) == 0 && bsz >= hdr && pos + bsz <= size) {
            sawMoov = true;
        }
        if (bsz == 0ull || bsz < hdr || pos + bsz > size) {
            // Clamp truncated final CR3 box (typically mdat or uuid PRVW) to EOF.
            const uint64_t rem = size - pos;
            if (rem >= hdr) {
                if (wide) wrBe64(out.data.data() + pos + 8, rem);
                else wrBe32(out.data.data() + pos, static_cast<uint32_t>(rem));
                modified = true;
            }
            break;
        }
        pos += static_cast<size_t>(bsz);
    }

    if (modified && sawMoov) {
        out.repaired = true;
        out.kind = RepairKind::Cr3Repaired;
        return out;
    }

    // If moov is missing/destroyed, salvage the largest embedded full-res JPEG
    // (PRVW / full preview inside mdat) so the photographer still recovers the shot.
    if (!sawMoov) {
        size_t bestStart = 0, bestLen = 0;
        for (size_t i = 0; i + 4 < size; ++i) {
            if (data[i] == 0xFF && data[i + 1] == 0xD8 && data[i + 2] == 0xFF) {
                for (size_t j = i + 4; j + 1 < size; ++j) {
                    if (data[j] == 0xFF && data[j + 1] == 0xD9) {
                        const size_t candLen = (j + 2) - i;
                        if (candLen > bestLen) {
                            bestStart = i;
                            bestLen = candLen;
                        }
                        break;
                    }
                }
            }
        }
        if (bestLen >= 64) {
            out.data.assign(data + bestStart, data + bestStart + bestLen);
            auto jfix = repairJpeg(out.data.data(), out.data.size());
            if (jfix.repaired) out.data = std::move(jfix.data);
            out.repaired = true;
            out.kind = RepairKind::Cr3Repaired;
            return out;
        }
    }
    out.data.clear();
    return out;
}

RepairOutcome repairHeic(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 24 || std::memcmp(data + 4, "ftyp", 4) != 0) return out;
    const uint8_t* brand = data + 8;
    const bool isHeicBrand =
        std::memcmp(brand, "heic", 4) == 0 || std::memcmp(brand, "heix", 4) == 0 ||
        std::memcmp(brand, "hevc", 4) == 0 || std::memcmp(brand, "mif1", 4) == 0 ||
        std::memcmp(brand, "msf1", 4) == 0 || std::memcmp(brand, "avif", 4) == 0 ||
        std::memcmp(brand, "avis", 4) == 0;
    if (!isHeicBrand) return out;

    auto rdBe32 = [](const uint8_t* p) -> uint32_t {
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    };
    auto rdBe64 = [](const uint8_t* p) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
        return v;
    };
    auto wrBe32 = [](uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[3] = static_cast<uint8_t>(v & 0xFFu);
    };
    auto wrBe64 = [](uint8_t* p, uint64_t v) {
        for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * (7 - i))) & 0xFFu);
    };

    out.data.assign(data, data + size);
    bool modified = false;
    size_t metaStart = 0, metaEnd = 0;
    size_t pos = 0;
    while (pos + 8 <= size) {
        uint64_t bsz = rdBe32(out.data.data() + pos);
        bool wide = false;
        uint64_t hdr = 8;
        if (bsz == 1ull) {
            if (pos + 16 > size) break;
            bsz = rdBe64(out.data.data() + pos + 8);
            wide = true;
            hdr = 16;
        }
        const uint8_t* fcc = out.data.data() + pos + 4;
        if (std::memcmp(fcc, "meta", 4) == 0 && bsz >= hdr + 4 && pos + bsz <= size) {
            metaStart = pos + static_cast<size_t>(hdr) + 4u; // FullBox version+flags
            metaEnd = pos + static_cast<size_t>(bsz);
        }
        if (bsz == 0ull || bsz < hdr || pos + bsz > size) {
            const uint64_t rem = size - pos;
            if (rem >= hdr) {
                if (wide) wrBe64(out.data.data() + pos + 8, rem);
                else wrBe32(out.data.data() + pos, static_cast<uint32_t>(rem));
                modified = true;
            }
            break;
        }
        pos += static_cast<size_t>(bsz);
    }

    // Clamp out-of-bounds iloc extent lengths inside meta (ISO/IEC 14496-12 §8.11.3).
    if (metaStart > 0 && metaEnd > metaStart && metaEnd <= size) {
        size_t mp = metaStart;
        while (mp + 8 <= metaEnd) {
            const uint32_t csz = rdBe32(out.data.data() + mp);
            if (csz < 8 || mp + csz > metaEnd) break;
            if (std::memcmp(out.data.data() + mp + 4, "iloc", 4) == 0 && csz >= 16) {
                const size_t ilocEnd = mp + csz;
                size_t ip = mp + 8; // version(1)+flags(3)
                const uint8_t ver = out.data[ip];
                ip += 4;
                if (ip + 2 <= ilocEnd) {
                    const uint8_t offSize = static_cast<uint8_t>((out.data[ip] >> 4) & 0x0Fu);
                    const uint8_t lenSize = static_cast<uint8_t>(out.data[ip] & 0x0Fu);
                    const uint8_t baseOffSize = static_cast<uint8_t>((out.data[ip + 1] >> 4) & 0x0Fu);
                    const uint8_t idxSize = (ver == 1 || ver == 2) ? static_cast<uint8_t>(out.data[ip + 1] & 0x0Fu) : 0u;
                    ip += 2;
                    uint32_t itemCount = 0;
                    if (ver < 2 && ip + 2 <= ilocEnd) {
                        itemCount = static_cast<uint16_t>((out.data[ip] << 8) | out.data[ip + 1]);
                        ip += 2;
                    } else if (ver == 2 && ip + 4 <= ilocEnd) {
                        itemCount = rdBe32(out.data.data() + ip);
                        ip += 4;
                    }
                    auto rdVar = [&](size_t at, uint8_t sz) -> uint64_t {
                        if (sz == 4) return rdBe32(out.data.data() + at);
                        if (sz == 8) return rdBe64(out.data.data() + at);
                        return 0;
                    };
                    auto wrVar = [&](size_t at, uint8_t sz, uint64_t v) {
                        if (sz == 4) wrBe32(out.data.data() + at, static_cast<uint32_t>(std::min<uint64_t>(v, 0xFFFFFFFFull)));
                        else if (sz == 8) wrBe64(out.data.data() + at, v);
                    };
                    for (uint32_t it = 0; it < itemCount && ip < ilocEnd; ++it) {
                        ip += (ver < 2) ? 2u : 4u; // item_ID
                        if (ver == 1 || ver == 2) ip += 2u; // construction_method
                        ip += 2u; // data_reference_index
                        if (ip + baseOffSize + 2u > ilocEnd) break;
                        const uint64_t baseOff = rdVar(ip, baseOffSize);
                        ip += baseOffSize;
                        const uint16_t extCount = static_cast<uint16_t>((out.data[ip] << 8) | out.data[ip + 1]);
                        ip += 2u;
                        for (uint16_t ex = 0; ex < extCount; ++ex) {
                            if (ip + idxSize + offSize + lenSize > ilocEnd) { ip = ilocEnd; break; }
                            ip += idxSize;
                            const uint64_t extOff = rdVar(ip, offSize);
                            ip += offSize;
                            const size_t lenAt = ip;
                            const uint64_t extLen = rdVar(lenAt, lenSize);
                            ip += lenSize;
                            const uint64_t absOff = baseOff + extOff;
                            if (lenSize >= 4 && absOff < size && extLen > size - absOff) {
                                wrVar(lenAt, lenSize, size - absOff);
                                modified = true;
                            }
                        }
                    }
                }
                break;
            }
            mp += csz;
        }
    }

    if (!modified) {
        out.data.clear();
        return out;
    }
    out.repaired = true;
    out.kind = RepairKind::HeicRepaired;
    return out;
}

RepairOutcome repairWebp(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 20) return out;
    if (std::memcmp(data, "RIFF", 4) != 0 || std::memcmp(data + 8, "WEBP", 4) != 0) return out;

    auto rdLe32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    auto wrLe32 = [](uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>(v & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    };

    out.data.assign(data, data + size);
    bool modified = false;
    bool sawImageChunk = false;
    size_t pos = 12;
    while (pos + 8 <= out.data.size()) {
        const uint8_t* fcc = out.data.data() + pos;
        if (std::memcmp(fcc, "VP8 ", 4) == 0 || std::memcmp(fcc, "VP8L", 4) == 0 ||
            std::memcmp(fcc, "VP8X", 4) == 0) {
            sawImageChunk = true;
        }
        const uint32_t csz = rdLe32(out.data.data() + pos + 4);
        const uint64_t avail = out.data.size() - (pos + 8);
        if (csz > avail) {
            wrLe32(out.data.data() + pos + 4, static_cast<uint32_t>(avail));
            modified = true;
            pos = out.data.size();
            if ((avail & 1ull) != 0) {
                out.data.push_back(0x00u);
            }
            break;
        }
        pos += 8u + csz + (csz & 1u);
    }
    if (!sawImageChunk) {
        out.data.clear();
        return out;
    }
    const uint32_t expectedRiff = static_cast<uint32_t>(out.data.size() - 8u);
    if (rdLe32(out.data.data() + 4) != expectedRiff) {
        wrLe32(out.data.data() + 4, expectedRiff);
        modified = true;
    }
    if (!modified) {
        out.data.clear();
        return out;
    }
    out.repaired = true;
    out.kind = RepairKind::WebpRepaired;
    return out;
}

RepairOutcome repairMp4WithReference(const uint8_t* data, size_t size,
                                     const uint8_t* refData, size_t refSize) {
    RepairOutcome out;
    if (!data || size < 64) return out;
    using namespace byteback::carver;

    CodecProfile refProfile;
    const CodecProfile* refPtr = nullptr;
    if (refData && refSize >= 64 && harvestReferenceProfile(refData, refSize, refProfile)) {
        refPtr = &refProfile;
    }

    VideoRepairStats stats;
    std::vector<uint8_t> movie;
    const bool ok = repairVideoStream(
        size,
        [data, size](uint64_t off, uint8_t* dst, size_t want) -> size_t {
            if (off >= size || want == 0) return 0;
            const size_t avail = static_cast<size_t>(std::min<uint64_t>(want, size - off));
            std::memcpy(dst, data + off, avail);
            return avail;
        },
        refPtr,
        [&movie](const uint8_t* chunk, size_t len) -> bool {
            movie.insert(movie.end(), chunk, chunk + len);
            return true;
        },
        &stats);
    if (!ok || movie.empty()) return out;

    out.repaired = true;
    if (stats.mpegTsStream || stats.annexBStream) out.kind = RepairKind::AnnexBRemuxed;
    else if (stats.fragmentedMp4) out.kind = RepairKind::Fmp4Rebuilt;
    else out.kind = RepairKind::Mp4Rebuilt;
    out.data = std::move(movie);
    return out;
}

} // namespace repair
} // namespace byteback
