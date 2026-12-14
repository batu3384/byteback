#include "recovery/media_repair.h"
#include "carver/video_reconstructor.h"

#include <algorithm>
#include <cstring>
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
    size_t scanStart = sosAt + 2 + sosLen;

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
        scanStart += tables.size();
        anyRepair = true;
        out.kind = RepairKind::JpegTablesGrafted;
    }

    // 2) Trailing zero run inside scan data: truncated camera write. Strip it,
    //    then terminate. Require >= 16 zeros and preserve valid 0xFF 0x00 stuffing.
    {
        size_t end = out.data.size();
        if (end >= 2 && out.data[end - 2] == 0xFF && out.data[end - 1] == 0xD9) end -= 2;
        size_t lastNonZero = end;
        while (lastNonZero > scanStart && out.data[lastNonZero - 1] == 0x00) --lastNonZero;
        if (lastNonZero > scanStart && lastNonZero < end && out.data[lastNonZero - 1] == 0xFF) {
            ++lastNonZero; // preserve JPEG byte-stuffed 0xFF 0x00
        }
        if (end >= lastNonZero + 16) {
            out.data.resize(lastNonZero);
            out.data.push_back(0xFF);
            out.data.push_back(0xD9);
            anyRepair = true;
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

    out.data.assign(data, data + (truncChunkAt != 0 ? size : pos));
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

RepairOutcome repairJpegWithReference(const uint8_t* data, size_t size,
                                      const uint8_t* refData, size_t refSize) {
    if (!refData || refSize < 32 || refData[0] != 0xFF || refData[1] != 0xD8) {
        return repairJpeg(data, size);
    }
    if (!data || size < 8 || data[0] != 0xFF || data[1] != 0xD8) return {};

    // Extract donor camera's DQT (0xDB) and DHT (0xC4) segments before SOS.
    std::vector<uint8_t> donorDqt, donorDht;
    size_t rpos = 2;
    while (rpos + 4 <= refSize) {
        if (refData[rpos] != 0xFF) break;
        const uint8_t m = refData[rpos + 1];
        if (m == 0x00 || m == 0xFF) { ++rpos; continue; }
        if (m == 0xDA || m == 0xD9) break;
        if (m == 0x01 || (m >= 0xD0 && m <= 0xD7)) { rpos += 2; continue; }
        const uint16_t len = static_cast<uint16_t>((refData[rpos + 2] << 8) | refData[rpos + 3]);
        if (len < 2 || rpos + 2 + len > refSize) break;
        if (m == 0xDB) donorDqt.insert(donorDqt.end(), refData + rpos, refData + rpos + 2 + len);
        if (m == 0xC4) donorDht.insert(donorDht.end(), refData + rpos, refData + rpos + 2 + len);
        rpos += 2 + len;
    }

    // Inventory damaged JPEG headers.
    bool sawDqt = false, sawDht = false, sawSof = false;
    size_t sosAt = 0, pos = 2;
    while (pos + 4 <= size) {
        if (data[pos] != 0xFF) break;
        const uint8_t m = data[pos + 1];
        if (m == 0x00 || m == 0xFF) { ++pos; continue; }
        if (m == 0xD9) break;
        if (m == 0xDA) { sosAt = pos; break; }
        if (m == 0x01 || (m >= 0xD0 && m <= 0xD7)) { pos += 2; continue; }
        const uint16_t len = static_cast<uint16_t>((data[pos + 2] << 8) | data[pos + 3]);
        if (len < 2 || pos + 2 + len > size) break;
        if (m == 0xDB) sawDqt = true;
        if (m == 0xC4) sawDht = true;
        if (m == 0xC0 || m == 0xC2) sawSof = true;
        pos += 2 + len;
    }
    if (!sawSof || sosAt == 0 || sosAt + 4 > size || (sawDqt && sawDht)) return repairJpeg(data, size);
    const uint16_t sosLen = static_cast<uint16_t>((data[sosAt + 2] << 8) | data[sosAt + 3]);
    if (sosLen < 2 || sosAt + 2 + sosLen > size) return repairJpeg(data, size);

    std::vector<uint8_t> graft;
    bool usedDonor = false;
    if (!sawDqt && !donorDqt.empty()) { graft.insert(graft.end(), donorDqt.begin(), donorDqt.end()); usedDonor = true; }
    if (!sawDht && !donorDht.empty()) { graft.insert(graft.end(), donorDht.begin(), donorDht.end()); usedDonor = true; }
    if (!usedDonor) return repairJpeg(data, size);

    std::vector<uint8_t> patched;
    patched.reserve(size + graft.size() + 2);
    patched.push_back(0xFF);
    patched.push_back(0xD8);
    patched.insert(patched.end(), graft.begin(), graft.end());
    patched.insert(patched.end(), data + 2, data + size);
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
    const bool le = (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00);
    const bool be = (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A);
    if (!le && !be) return out;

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
        if (le) { p[0] = static_cast<uint8_t>(v & 0xFF); p[1] = static_cast<uint8_t>((v >> 8) & 0xFF); }
        else    { p[0] = static_cast<uint8_t>((v >> 8) & 0xFF); p[1] = static_cast<uint8_t>(v & 0xFF); }
    };
    auto wr32 = [&](uint8_t* p, uint32_t v) {
        if (le) {
            p[0] = static_cast<uint8_t>(v & 0xFF); p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
            p[2] = static_cast<uint8_t>((v >> 16) & 0xFF); p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
        } else {
            p[0] = static_cast<uint8_t>((v >> 24) & 0xFF); p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
            p[2] = static_cast<uint8_t>((v >> 8) & 0xFF); p[3] = static_cast<uint8_t>(v & 0xFF);
        }
    };

    const uint32_t ifd0 = rd32(data + 4);
    if (ifd0 < 8 || static_cast<size_t>(ifd0) + 2 > size) return out;

    out.data.assign(data, data + size);
    bool modified = false;
    uint32_t curIfd = ifd0;
    std::unordered_set<uint32_t> visitedIfds;
    for (int depth = 0; depth < 32 && curIfd >= 8 && static_cast<size_t>(curIfd) + 2 <= size; ++depth) {
        if (!visitedIfds.insert(curIfd).second) break;
        const uint16_t count = rd16(out.data.data() + curIfd);
        const size_t entriesBase = static_cast<size_t>(curIfd) + 2;
        if (count > 2048 || entriesBase + static_cast<size_t>(count) * 12 + 4 > size) {
            // Clamp count to what fits and zero next-IFD pointer
            const size_t maxFit = (size > entriesBase + 4) ? ((size - entriesBase - 4) / 12) : 0;
            if (maxFit == 0) break;
            const uint16_t clamped = static_cast<uint16_t>(std::min<size_t>(count, maxFit));
            if (le) { out.data[curIfd] = static_cast<uint8_t>(clamped & 0xFF); out.data[curIfd + 1] = static_cast<uint8_t>(clamped >> 8); }
            else    { out.data[curIfd] = static_cast<uint8_t>(clamped >> 8); out.data[curIfd + 1] = static_cast<uint8_t>(clamped & 0xFF); }
            wr32(out.data.data() + entriesBase + static_cast<size_t>(clamped) * 12, 0);
            modified = true;
            break;
        }
        uint32_t stripOff = 0;
        size_t stripByteCountPos = 0;
        uint16_t stripByteCountType = 0;
        uint32_t stripByteCount = 0;
        for (uint16_t i = 0; i < count; ++i) {
            const size_t ep = entriesBase + static_cast<size_t>(i) * 12;
            const uint16_t tag = rd16(out.data.data() + ep);
            const uint16_t type = rd16(out.data.data() + ep + 2);
            const uint32_t cnt = rd32(out.data.data() + ep + 4);
            // TIFF SHORT (type == 3) single value lives in first 2 bytes of the 4-byte value field!
            const uint32_t val = (type == 3 && cnt == 1)
                ? static_cast<uint32_t>(rd16(out.data.data() + ep + 8))
                : rd32(out.data.data() + ep + 8);
            if ((tag == 273 || tag == 513) && cnt == 1 && (type == 4 || type == 3)) stripOff = val;
            if ((tag == 279 || tag == 514) && cnt == 1 && (type == 4 || type == 3)) {
                stripByteCountPos = ep + 8;
                stripByteCountType = type;
                stripByteCount = val;
            }
        }
        if (stripOff > 0 && stripOff < size && stripByteCountPos > 0 &&
            static_cast<uint64_t>(stripOff) + stripByteCount > size) {
            const uint32_t clamped = static_cast<uint32_t>(size - stripOff);
            if (stripByteCountType == 3 && clamped <= 0xFFFFu) {
                wr16(out.data.data() + stripByteCountPos, static_cast<uint16_t>(clamped));
            } else if (stripByteCountType == 4) {
                wr32(out.data.data() + stripByteCountPos, clamped);
            }
            modified = true;
        }
        const size_t nextIfdPos = entriesBase + static_cast<size_t>(count) * 12;
        const uint32_t nextIfd = rd32(out.data.data() + nextIfdPos);
        if (nextIfd != 0 && (nextIfd < 8 || static_cast<size_t>(nextIfd) + 2 > size || visitedIfds.count(nextIfd))) {
            wr32(out.data.data() + nextIfdPos, 0);
            modified = true;
            break;
        }
        curIfd = nextIfd;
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
