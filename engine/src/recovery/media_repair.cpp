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

        if (marker == 0xDB) {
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
    // Scan backward to the last valid RST0..RST7 boundary (if inside this scan) or
    // cut right before the invalid marker, also trimming any preceding zero padding.
    if (foundCorruptMarker) {
        const size_t adjScanStart = curScanStart + delta;
        size_t cutPos = corruptMarkerPos + delta;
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
    if (!inspectJpegHeaders(data, size, hdr)) return repairJpeg(data, size);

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
    // Classic TIFF (II*\0 / MM\0*), Olympus ORF (IIRO / IIRS), Panasonic RW2 (IIU\0 / 0x0055).
    const bool classicLe = (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00);
    const bool classicBe = (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A);
    const bool olympusOrf = (data[0] == 'I' && data[1] == 'I' && data[2] == 'R' &&
                             (data[3] == 'O' || data[3] == 'S'));
    const bool panasonicRw2 = (data[0] == 'I' && data[1] == 'I' && data[2] == 0x55 && data[3] == 0x00);
    if (!classicLe && !classicBe && !olympusOrf && !panasonicRw2) return out;
    const bool le = !classicBe;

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

RepairOutcome repairMp4WithReference(const uint8_t* data, size_t size,
                                     const uint8_t* refData, size_t refSize) {
    RepairOutcome out;
    if (!data || size < 1024) return out;
    using namespace byteback::carver;

    CodecProfile refProfile;
    const CodecProfile* refPtr = nullptr;
    if (refData && refSize >= 64 && harvestReferenceProfile(refData, refSize, refProfile)) {
        refPtr = &refProfile;
    }

    uint64_t mdatOff = 0, mdatLen = 0;
    if (!locateMdatPayload(data, size, mdatOff, mdatLen)) {
        // Fallback: allow raw headerless camera mdat payload when reference profile exists
        if (!refPtr) return out;
        mdatOff = 0;
        mdatLen = size;
    }
    if (mdatOff >= size || mdatLen < 64) return out;
    const uint8_t* payload = data + mdatOff;
    const size_t paySize = static_cast<size_t>(std::min<uint64_t>(mdatLen, size - mdatOff));

    // Try codecs in order (prefer donor codec when provided)
    std::vector<CodecProfile::Codec> order = {
        CodecProfile::Avc, CodecProfile::Hevc, CodecProfile::ProRes, CodecProfile::Mjpeg
    };
    if (refPtr) {
        order.erase(std::remove(order.begin(), order.end(), refPtr->codec), order.end());
        order.insert(order.begin(), refPtr->codec);
    }

    for (CodecProfile::Codec c : order) {
        ReconstructionOutcome ro;
        const CodecProfile* useRef = (refPtr && refPtr->codec == c) ? refPtr : nullptr;
        if (c == CodecProfile::Avc) ro = analyzeAvcMdatPayload(payload, paySize, useRef);
        else if (c == CodecProfile::Hevc) ro = analyzeHevcMdatPayload(payload, paySize, useRef);
        else if (c == CodecProfile::ProRes) ro = analyzeProResMdatPayload(payload, paySize, useRef);
        else ro = analyzeMjpegMdatPayload(payload, paySize, useRef);
        if (!ro.ok) continue;

        // Materialize frames cleanly via VideoReconstructor::assembleMovie
        CodecProfile p;
        p.codec = c;
        p.width = ro.width;
        p.height = ro.height;
        if (useRef) {
            p = *useRef;
            p.width = ro.width;
            p.height = ro.height;
        }
        std::vector<VideoFrame> frames;
        if (c == CodecProfile::Avc) frames = walkAvcStream(payload, paySize, true).frames;
        else if (c == CodecProfile::Hevc) frames = walkHevcStream(payload, paySize, true).frames;
        else {
            // Re-parse frames from ro.paramsJson ("frames":[[off,len,key,track],...])
            const size_t fa = ro.paramsJson.find("\"frames\":[");
            if (fa != std::string::npos) {
                const char* cur = ro.paramsJson.c_str() + fa + 10;
                while (*cur) {
                    while (*cur && *cur != '[' && *cur != ']') ++cur;
                    if (*cur != '[') break;
                    ++cur;
                    char* end = nullptr;
                    const uint64_t off = std::strtoull(cur, &end, 10);
                    if (end == cur || *end != ',') break;
                    cur = end + 1;
                    const uint64_t len = std::strtoull(cur, &end, 10);
                    if (end == cur || *end != ',') break;
                    cur = end + 1;
                    const long key = std::strtol(cur, &end, 10);
                    int track = 0;
                    if (end && *end == ',') track = static_cast<int>(std::strtol(end + 1, nullptr, 10));
                    frames.push_back({off, static_cast<uint32_t>(len), key != 0, track});
                    while (*cur && *cur != ']') ++cur;
                    if (*cur == ']') ++cur;
                }
            }
        }
        if ((c == CodecProfile::Avc || c == CodecProfile::Hevc) && p.spsPps.empty()) {
            const std::string hk = "\"spsPpsHex\":\"";
            const size_t hs = ro.paramsJson.find(hk);
            if (hs != std::string::npos) {
                const size_t he = ro.paramsJson.find('"', hs + hk.size());
                if (he != std::string::npos) {
                    const std::string hex = ro.paramsJson.substr(hs + hk.size(), he - hs - hk.size());
                    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
                        auto nib = [](char ch) -> int {
                            if (ch >= '0' && ch <= '9') return ch - '0';
                            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
                            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
                            return 0;
                        };
                        p.spsPps.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
                    }
                }
            }
        }
        // Stream directly from `payload` without duplicating the full mdat into a temporary vector.
        VideoReconstructor rec;
        std::vector<uint8_t> movie;
        const bool assembled = rec.assembleMovieStreaming(
            p, frames,
            [&](const VideoFrame& f, std::vector<uint8_t>& buf) -> bool {
                if (f.offset > paySize || f.length > paySize - f.offset) return false;
                buf.assign(payload + f.offset, payload + f.offset + f.length);
                return true;
            },
            [&](const uint8_t* chunk, size_t len) -> bool {
                movie.insert(movie.end(), chunk, chunk + len);
                return true;
            });
        if (assembled && !movie.empty()) {
            out.repaired = true;
            out.kind = RepairKind::Mp4Rebuilt;
            out.data = std::move(movie);
            return out;
        }
    }
    return out;
}

} // namespace repair
} // namespace byteback
