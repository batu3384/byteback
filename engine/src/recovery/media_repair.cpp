#include "recovery/media_repair.h"

#include <cstring>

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

} // namespace

RepairOutcome repairJpeg(const uint8_t* data, size_t size) {
    RepairOutcome out;
    if (!data || size < 8 || data[0] != 0xFF || data[1] != 0xD8) return out;

    // Walk the marker chain up to SOS: inventory DQT/DHT, remember positions.
    bool sawDqt = false, sawDht = false, sawSof = false;
    size_t sosAt = 0; // offset of the SOS marker byte pair
    size_t pos = 2;
    while (pos + 4 <= size) {
        if (data[pos] != 0xFF) break;
        const uint8_t marker = data[pos + 1];
        if (marker == 0x00 || marker == 0xFF) { ++pos; continue; } // padding/stuffing outside scan
        if (marker == 0xD9) break;                                // EOI before SOS: empty file
        if (marker == 0xDA) { sosAt = pos; break; }
        if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) { pos += 2; continue; }
        const uint16_t len = static_cast<uint16_t>((data[pos + 2] << 8) | data[pos + 3]);
        if (len < 2 || pos + 2 + len > size) break;
        if (marker == 0xDB) sawDqt = true;
        if (marker == 0xC4) sawDht = true;
        if (marker == 0xC0 || marker == 0xC2) sawSof = true;
        pos += 2 + len;
    }
    if (!sawSof || sosAt == 0 || sosAt + 4 > size) return out; // no image body: hopeless

    const uint16_t sosLen = static_cast<uint16_t>((data[sosAt + 2] << 8) | data[sosAt + 3]);
    if (sosLen < 2 || sosAt + 2 + sosLen > size) return out;
    const size_t scanStart = sosAt + 2 + sosLen;

    // Scan-data tail analysis: EOI present, or trailing zero run to strip.
    bool hasEoi = size >= 2 && data[size - 2] == 0xFF && data[size - 1] == 0xD9;
    size_t scanEnd = size;
    if (hasEoi) scanEnd = size - 2;

    if (sawDqt && sawDht && hasEoi) return out; // intact: never rewrite

    out.data.assign(data, data + size);
    bool anyRepair = false;

    // 1) Graft standard tables immediately after SOI when absent.
    if (!sawDqt || !sawDht) {
        std::vector<uint8_t> tables;
        if (!sawDqt) {
            appendDqt(tables, 0, kDqtLum);
            appendDqt(tables, 1, kDqtChrom);
        }
        if (!sawDht) {
            static const uint8_t dcVals[12] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
            appendDht(tables, 0x00, kDcLumBits, dcVals, 12);      // DC lum
            appendDht(tables, 0x10, kAcLumBits, kAcLumVals, 162); // AC lum
            appendDht(tables, 0x01, kDcChromBits, dcVals, 12);    // DC chrom
            appendDht(tables, 0x11, kAcChromBits, kAcChromVals, 162); // AC chrom
        }
        out.data.insert(out.data.begin() + 2, tables.begin(), tables.end());
        anyRepair = true;
        out.kind = RepairKind::JpegTablesGrafted;
    }

    // 2) Trailing zero run inside scan data: truncated camera write. Strip it,
    //    then terminate. The scan data region shifted by any table graft.
    {
        // Recompute the scan tail inside the possibly-modified buffer.
        size_t end = out.data.size();
        if (end >= 2 && out.data[end - 2] == 0xFF && out.data[end - 1] == 0xD9) end -= 2;
        size_t lastNonZero = end;
        while (lastNonZero > scanStart && out.data[lastNonZero - 1] == 0x00) --lastNonZero;
        if (lastNonZero < end) {
            out.data.resize(lastNonZero);
            out.data.push_back(0xFF);
            out.data.push_back(0xD9);
            anyRepair = true;
            // Cutting scan data is the most invasive repair: always report it
            // over table grafting or a mere EOI append.
            out.kind = RepairKind::JpegScanTruncated;
            hasEoi = true;
        }
    }

    // 3) Plain missing EOI.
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

    // Walk the chunk chain. Each chunk: len(4) type(4) payload(len) crc(4).
    size_t pos = 8;
    bool sawIend = false;
    bool sawIdat = false;
    size_t truncChunkAt = 0;   // offset of a chunk whose bytes run past EOF
    uint32_t truncAvail = 0;   // payload bytes actually present for it
    while (pos + 8 <= size) {
        const uint32_t len = (static_cast<uint32_t>(data[pos]) << 24) |
                             (static_cast<uint32_t>(data[pos + 1]) << 16) |
                             (static_cast<uint32_t>(data[pos + 2]) << 8) |
                             data[pos + 3];
        if (len > (64u << 20)) break; // implausible: corruption, treat as tail garbage
        const size_t chunkEnd = pos + 8 + len + 4;
        if (chunkEnd > size) {
            // Truncated final chunk: only an IDAT is worth rescuing.
            if (std::memcmp(data + pos + 4, "IDAT", 4) == 0) {
                truncChunkAt = pos;
                truncAvail = static_cast<uint32_t>(size - (pos + 8));
            }
            break;
        }
        // CRC check on complete chunks — a bad CRC means the file is damaged
        // in ways this repair pass does not rewrite (honest no-op).
        const uint32_t wantCrc = crc32png(data + pos + 4, 4 + len);
        const uint32_t gotCrc = (static_cast<uint32_t>(data[pos + 8 + len]) << 24) |
                                (static_cast<uint32_t>(data[pos + 8 + len + 1]) << 16) |
                                (static_cast<uint32_t>(data[pos + 8 + len + 2]) << 8) |
                                data[pos + 8 + len + 3];
        if (wantCrc != gotCrc) return out;
        if (std::memcmp(data + pos + 4, "IEND", 4) == 0) { sawIend = true; }
        if (std::memcmp(data + pos + 4, "IDAT", 4) == 0) { sawIdat = true; }
        pos = chunkEnd;
    }

    if (sawIend && truncChunkAt == 0) return out; // intact
    // Clean chain without IEND: safe to terminate once image data exists.
    const bool missingIendOnly = !sawIend && truncChunkAt == 0 && sawIdat;
    if (!sawIend && truncChunkAt == 0 && !missingIendOnly) return out;

    out.data.assign(data, data + size);
    out.repaired = true;
    out.kind = RepairKind::PngIendAppended;

    if (truncChunkAt != 0) {
        // Rewrite the truncated IDAT: clamp length to the bytes present,
        // recompute its CRC, drop everything after.
        const size_t lenAt = truncChunkAt;
        out.data[lenAt] = static_cast<uint8_t>((truncAvail >> 24) & 0xFF);
        out.data[lenAt + 1] = static_cast<uint8_t>((truncAvail >> 16) & 0xFF);
        out.data[lenAt + 2] = static_cast<uint8_t>((truncAvail >> 8) & 0xFF);
        out.data[lenAt + 3] = static_cast<uint8_t>(truncAvail & 0xFF);
        out.data.resize(truncChunkAt + 8 + truncAvail);
        const uint32_t crc = crc32png(out.data.data() + truncChunkAt + 4, 4 + truncAvail);
        out.data.push_back(static_cast<uint8_t>((crc >> 24) & 0xFF));
        out.data.push_back(static_cast<uint8_t>((crc >> 16) & 0xFF));
        out.data.push_back(static_cast<uint8_t>((crc >> 8) & 0xFF));
        out.data.push_back(static_cast<uint8_t>(crc & 0xFF));
        out.kind = RepairKind::PngIdatFixed;
    }

    // Append IEND.
    const size_t before = out.data.size();
    out.data.resize(before + 12);
    out.data[before] = 0; out.data[before + 1] = 0; out.data[before + 2] = 0; out.data[before + 3] = 0;
    out.data[before + 4] = 'I'; out.data[before + 5] = 'E';
    out.data[before + 6] = 'N'; out.data[before + 7] = 'D';
    const uint32_t iendCrc = crc32png(out.data.data() + before + 4, 4);
    out.data[before + 8] = static_cast<uint8_t>((iendCrc >> 24) & 0xFF);
    out.data[before + 9] = static_cast<uint8_t>((iendCrc >> 16) & 0xFF);
    out.data[before + 10] = static_cast<uint8_t>((iendCrc >> 8) & 0xFF);
    out.data[before + 11] = static_cast<uint8_t>(iendCrc & 0xFF);
    return out;
}

} // namespace repair
} // namespace byteback
