#pragma once

// Fast Object Validation (FOV) for carved files.
//
// Aho-Corasick header/footer matching (the carving engine) is fast but
// imprecise: any byte sequence starting with FF D8 FF is accepted as JPEG,
// and ZIP / ODT / DOCX / EPUB share the PK 03 04 magic. These structural
// validators walk the *internal* layout of each candidate type and reject
// candidates whose body does not conform, which is what separates Scalpel
// (header/footer) from X-Ways / Garfinkel's validated carving.
//
// Each validator takes the candidate buffer [data, data+size) and returns a
// confidence in [0,100]: 0 = rejected, 100 = fully validated, intermediate
// values for partial validation (e.g. footer truncated but header sound).
// Validators are pure and side-effect free so they can be unit-tested.

#include <algorithm>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "zlib.h"

namespace byteback {
namespace carver {

// Read a little-endian unsigned of N bytes (1..4) from a bounds-checked ptr.
inline uint32_t readLe(const uint8_t* p, size_t bytes) {
    uint32_t v = 0;
    for (size_t i = 0; i < bytes; ++i) v |= uint32_t(p[i]) << (8 * i);
    return v;
}

inline uint64_t readLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

// Read a big-endian unsigned of N bytes (1..4). JPEG segment lengths and PNG
// chunk lengths/CRCs are stored big-endian; ZIP and GZIP are little-endian.
inline uint32_t readBe(const uint8_t* p, size_t bytes) {
    uint32_t v = 0;
    for (size_t i = 0; i < bytes; ++i) v = (v << 8) | uint32_t(p[i]);
    return v;
}

// Returns true iff Byteback has a real structural validator for `ext`.
// Formats without a structural validator (e.g. .gif, .mpg, .rtf, .eps) must
// never burn BGC attempt budget because their validator score is constant.
inline bool hasStructuralValidator(const std::string& ext) {
    if (ext.empty()) return false;
    std::string e = ext;
    if (!e.empty() && e[0] == '.') e.erase(e.begin());
    for (char& c : e) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return e == "jpg" || e == "jpeg" || e == "png" ||
           e == "zip" || e == "docx" || e == "xlsx" || e == "pptx" ||
           e == "odt" || e == "ods" || e == "odp" || e == "epub" ||
           e == "apk" || e == "jar" ||
           e == "pdf" ||
           e == "gz" || e == "gzip" || e == "tgz" ||
           e == "riff" || e == "bmp" || e == "ts" ||
           e == "sqlite" || e == "db" ||
           e == "mp4" || e == "mov" || e == "m4v" || e == "m4a" ||
           e == "qt" || e == "3gp" || e == "heic" || e == "heif" ||
           e == "f4v" || e == "3ga" || e == "avif" || e == "cr3" || e == "braw";
}

// Identify a known file format extension from leading magic bytes.
// Returns "" when the buffer does not match any known header magic.
inline std::string detectMagicExtension(const uint8_t* data, size_t len) {
    if (!data || len < 2) return {};
    if (len >= 8 && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G' &&
        data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A) {
        return "png";
    }
    if (data[0] == 0xFF && data[1] == 0xD8) {
        return "jpg";
    }
    if (len >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04) {
        return "zip";
    }
    if (len >= 5 && std::memcmp(data, "%PDF-", 5) == 0) {
        return "pdf";
    }
    if (len >= 4 && std::memcmp(data, "GIF8", 4) == 0) {
        return "gif";
    }
    if (len >= 4 && data[0] == 0x00 && data[1] == 0x00 && data[2] == 0x01 && data[3] == 0xBA) {
        return "mpg";
    }
    if (len >= 6 && std::memcmp(data, "{\\rtf1", 6) == 0) {
        return "rtf";
    }
    if (len >= 10 && std::memcmp(data, "%!PS-Adobe", 10) == 0) {
        return "eps";
    }
    if (len >= 11 && std::memcmp(data, "-----BEGIN ", 11) == 0) {
        return "pem";
    }
    if (len >= 11 && std::memcmp(data, "BEGIN:VCARD", 11) == 0) {
        return "vcf";
    }
    if (len >= 15 && std::memcmp(data, "BEGIN:VCALENDAR", 15) == 0) {
        return "ics";
    }
    if (len >= 8 && data[0] == 0x8A && data[1] == 'M' && data[2] == 'N' && data[3] == 'G') {
        return "mng";
    }
    if (len >= 3 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 0x08) {
        return "gz";
    }
    if (len >= 4 && std::memcmp(data, "RIFF", 4) == 0) {
        return "riff";
    }
    if (len >= 16 && std::memcmp(data, "SQLite format 3\0", 16) == 0) {
        return "sqlite";
    }
    if (len >= 12 && (std::memcmp(data + 4, "ftyp", 4) == 0 ||
                      (data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 8 &&
                       std::memcmp(data + 4, "wide", 4) == 0))) {
        return "mp4";
    }
    if (data[0] == 'B' && data[1] == 'M') {
        return "bmp";
    }
    if (len >= 188 * 5 && data[0] == 0x47 && data[188] == 0x47 && data[376] == 0x47) {
        return "ts";
    }
    return {};
}

// CRC-32 (IEEE 802.3, reflected), the polynomial PNG chunks and GZIP footers
// use. Inline here so validators can verify chunk/footer CRCs without linking
// an external hash library. Polynomial 0xEDB88320.
inline uint32_t crc32(const uint8_t* data, size_t len) {
    struct CrcTable {
        uint32_t v[256];
        CrcTable() {
            for (uint32_t i = 0; i < 256; ++i) {
                uint32_t c = i;
                for (int k = 0; k < 8; ++k)
                    c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                v[i] = c;
            }
        }
    };
    static const CrcTable table;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i)
        crc = table.v[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

// ---- JPEG ----
// Structure: FF D8 (SOI), then a sequence of segments FF xx [len payload],
// terminated by FF D9 (EOI). Per ITU-T T.81 (ISO/IEC 10918-1):
// - Between header segments, only 0xFF fill bytes may precede the next marker.
// - Inside entropy-coded scan (ECS) data after SOS (FF DA), every 0xFF must be
//   either byte-stuffed (FF 00), an in-sequence restart marker RST0..RST7
//   (FF D0..FF D7 cycling strictly mod 8), EOI (FF D9), or a valid inter-scan
//   marker (e.g. progressive SOS/DHT/DQT/DRI/APPn/COM). Any other non-stuffed
//   0xFF byte or out-of-order RST marker inside ECS is a syntax break.
namespace detail {

inline bool isValidJpegHeaderMarker(uint8_t m) {
    // Length-bearing markers per ITU-T T.81 Table B.1:
    // SOF0..SOF15 / DHT / JPG / DAC (0xC0..0xCF) and SOS..COM (0xDA..0xFE).
    return (m >= 0xC0 && m <= 0xCF) || (m >= 0xDA && m <= 0xFE);
}

inline bool isValidJpegInterScanMarker(uint8_t m) {
    // Markers legally terminating an ECS to begin another scan/table in
    // multi-scan or progressive JPEGs.
    return m == 0xDA || m == 0xC4 || m == 0xDB || m == 0xDC ||
           m == 0xDD || m == 0xCC || (m >= 0xE0 && m <= 0xEF) || m == 0xFE;
}

struct JpegScanInfo {
    bool validSoi = false;
    bool sawSegment = false;
    bool sawSos = false;
    bool sawEoi = false;
    bool syntaxBroken = false;
    size_t breakOffset = 0;
    int rstCount = 0;
};

inline JpegScanInfo inspectJpeg(const uint8_t* data, size_t size) {
    JpegScanInfo info;
    if (!data || size < 2 || data[0] != 0xFF || data[1] != 0xD8) {
        info.syntaxBroken = true;
        info.breakOffset = 0;
        return info;
    }
    info.validSoi = true;
    info.breakOffset = size;

    size_t i = 2;
    while (i < size) {
        if (data[i] != 0xFF) {
            info.syntaxBroken = true;
            info.breakOffset = i;
            return info;
        }
        const size_t markerStart = i;
        while (i < size && data[i] == 0xFF) ++i;
        if (i >= size) {
            info.breakOffset = markerStart;
            return info;
        }
        const uint8_t marker = data[i++];
        if (marker == 0xD9) { // EOI
            info.sawEoi = true;
            info.breakOffset = size;
            return info;
        }
        if (marker == 0x01) { // TEM (standalone)
            continue;
        }
        if (!isValidJpegHeaderMarker(marker)) {
            // Includes 0x00, 0x02..0xBF, 0xD0..0xD8 outside ECS.
            info.syntaxBroken = true;
            info.breakOffset = markerStart;
            return info;
        }
        if (i + 2 > size) {
            info.breakOffset = markerStart;
            return info;
        }
        const uint16_t segLen = static_cast<uint16_t>(readBe(data + i, 2));
        if (segLen < 2) {
            info.syntaxBroken = true;
            info.breakOffset = markerStart;
            return info;
        }
        if (marker == 0xDD && segLen != 4) { // DRI length is always 4
            info.syntaxBroken = true;
            info.breakOffset = markerStart;
            return info;
        }
        if (i + segLen > size) {
            // Truncated segment (e.g. EXIF APP1 thumbnail cut before main SOS).
            info.breakOffset = markerStart;
            return info;
        }
        info.sawSegment = true;
        i += segLen;

        if (marker == 0xDA) { // SOS -> entropy-coded scan follows
            info.sawSos = true;
            uint8_t expectedRst = 0;
            while (i < size) {
                if (data[i] != 0xFF) {
                    ++i;
                    continue;
                }
                const size_t ffPos = i;
                if (i + 1 >= size) {
                    i = size;
                    break;
                }
                if (data[i + 1] == 0x00) { // byte-stuffed literal 0xFF
                    i += 2;
                    continue;
                }
                // Skip optional 0xFF fill bytes preceding a marker.
                size_t mPos = i + 1;
                while (mPos < size && data[mPos] == 0xFF) ++mPos;
                if (mPos >= size) {
                    i = size;
                    break;
                }
                const uint8_t m = data[mPos];
                if (m == 0x00) {
                    // Fill bytes followed by 0x00 is illegal in ITU-T T.81 ECS.
                    info.syntaxBroken = true;
                    info.breakOffset = ffPos;
                    return info;
                }
                if (m >= 0xD0 && m <= 0xD7) { // RST0..RST7 mod-8 sequence
                    const uint8_t rstIdx = static_cast<uint8_t>(m - 0xD0);
                    if (rstIdx != expectedRst) {
                        info.syntaxBroken = true;
                        info.breakOffset = ffPos;
                        return info;
                    }
                    expectedRst = static_cast<uint8_t>((expectedRst + 1u) & 7u);
                    ++info.rstCount;
                    i = mPos + 1;
                    continue;
                }
                if (m == 0xD9) { // EOI
                    info.sawEoi = true;
                    info.breakOffset = size;
                    return info;
                }
                if (isValidJpegInterScanMarker(m)) {
                    // Return to outer marker loop to validate the inter-scan segment.
                    i = ffPos;
                    break;
                }
                // Invalid non-stuffed 0xFF <m> inside ECS.
                info.syntaxBroken = true;
                info.breakOffset = ffPos;
                return info;
            }
        }
    }
    return info;
}

} // namespace detail

inline size_t locateJpegBreakOffset(const uint8_t* data, size_t len) {
    const detail::JpegScanInfo info = detail::inspectJpeg(data, len);
    return info.breakOffset;
}

inline int validateJpeg(const uint8_t* data, size_t size) {
    if (!data || size < 4) return 0;
    const detail::JpegScanInfo info = detail::inspectJpeg(data, size);
    if (!info.validSoi) return 0;
    if (info.syntaxBroken) {
        // After SOS, return 62 (>= 60 so EXIF thumbnail guard does not mask
        // bifragmented main scans, < 85 so BGC triggers and rejects broken splices).
        if (info.sawSos) return 62;
        return info.sawSegment ? 45 : 20;
    }
    if (info.sawEoi) return info.sawSos ? 95 : (info.sawSegment ? 70 : 30);
    // No EOI found but structure is sound -> partial (common for carving).
    return info.sawSos ? 75 : (info.sawSegment ? 50 : 20);
}

// Append EOI only when SOS exists and the buffer is not already closed.
// Leaves intact JPEGs and non-JPEGs unchanged. Score 75 → 95 typical.
inline bool appendMissingJpegEoi(std::vector<uint8_t>& buf) {
    if (buf.size() < 4) return false;
    if (buf[0] != 0xFF || buf[1] != 0xD8) return false;
    // Ignore trailing zero padding (common on sector-aligned carved JPEGs)
    // before deciding whether EOI is truly missing.
    size_t trimmed = buf.size();
    while (trimmed > 2 && buf[trimmed - 1] == 0x00) --trimmed;
    if (trimmed >= 4 && buf[trimmed - 2] == 0xFF && buf[trimmed - 1] == 0xD9) return false;
    if (validateJpeg(buf.data(), buf.size()) < 75) return false;
    buf.push_back(0xFF);
    buf.push_back(0xD9);
    return true;
}

// ---- PNG ----
// Signature (8 bytes), then chunks: [length:4][type:4][data:length][crc:4].
// IHDR must be first; IEND terminates. We verify the CRC of every chunk we
// can reach — a correct CRC is extremely strong evidence the carve is real.
inline int validatePng(const uint8_t* data, size_t size) {
    static const uint8_t SIG[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    if (!data || size < 8 || std::memcmp(data, SIG, 8) != 0) return 0;

    size_t i = 8;
    bool sawIhdr = false;
    bool sawIend = false;
    int checkedChunks = 0;
    while (i + 12 <= size) {
        uint32_t len = readBe(data + i, 4);
        const uint8_t* type = data + i + 4;
        // Chunk type must be ASCII letters.
        bool typeOk = true;
        for (int k = 0; k < 4; ++k) {
            uint8_t c = type[k];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) { typeOk = false; break; }
        }
        if (!typeOk) return sawIend ? 90 : (checkedChunks > 0 ? 45 : 30);

        if (!sawIhdr) {
            if (std::memcmp(type, "IHDR", 4) != 0) return 10; // IHDR must be first
            sawIhdr = true;
        }
        if (std::memcmp(type, "IEND", 4) == 0) { sawIend = true; break; }

        uint64_t dataStart = static_cast<uint64_t>(i) + 8ull;
        uint64_t crcPos = dataStart + static_cast<uint64_t>(len);
        if (crcPos + 4ull > size) return sawIend ? 90 : 60; // truncated chunk

        uint32_t stored = readBe(data + static_cast<size_t>(crcPos), 4);
        uint32_t computed = byteback::carver::crc32(data + i + 4, static_cast<size_t>(len) + 4);
        if (stored != computed) return 40; // CRC mismatch -> likely false positive
        checkedChunks++;
        i = static_cast<size_t>(crcPos) + 4;
    }
    if (!sawIhdr) return 0;
    // IEND present + at least one validated chunk => very high confidence.
    if (sawIend && checkedChunks > 0) return 98;
    if (sawIend) return 80;
    return checkedChunks > 0 ? 70 : 40; // truncated but structurally sound
}

// Walk PNG chunk lengths + IEEE CRC-32 + streaming zlib inflate across IDAT
// chunks to pinpoint the exact byte offset where a bifragmented PNG breaks.
// Returns `len` if the PNG is completely valid through IEND.
inline size_t locatePngBreakOffset(const uint8_t* data, size_t len) {
    static const uint8_t SIG[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    if (!data || len < 8 || std::memcmp(data, SIG, 8) != 0) return 0;

    struct ZStreamGuard {
        z_stream zs{};
        bool active = false;
        bool done = false;
        uint64_t outTotal = 0;
        ZStreamGuard() {
            if (::inflateInit(&zs) == Z_OK) active = true;
        }
        ~ZStreamGuard() {
            if (active) ::inflateEnd(&zs);
        }
        // Returns false on deflate data error and writes exact file fail offset.
        bool feed(const uint8_t* p, size_t n, size_t fileBaseOff, size_t& failFileOff) {
            if (!active || done || n == 0) return true;
            constexpr uint64_t kMaxInflateOut = 64ull * 1024 * 1024;
            std::vector<uint8_t> scratch(16384);
            size_t off = 0;
            while (off < n && !done) {
                const size_t step = std::min<size_t>(n - off, size_t{65536});
                zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(p + off));
                zs.avail_in = static_cast<uInt>(step);
                while (zs.avail_in > 0 && !done) {
                    zs.next_out = scratch.data();
                    zs.avail_out = static_cast<uInt>(scratch.size());
                    const int rc = ::inflate(&zs, Z_NO_FLUSH);
                    const size_t produced = scratch.size() - static_cast<size_t>(zs.avail_out);
                    outTotal += produced;
                    if (outTotal > kMaxInflateOut) {
                        done = true; // zip-bomb cap: stop tracking without false error
                        return true;
                    }
                    if (rc == Z_STREAM_END) {
                        done = true;
                        break;
                    }
                    if (rc == Z_OK) {
                        continue;
                    }
                    if (rc == Z_BUF_ERROR && zs.avail_in == 0) {
                        break;
                    }
                    const size_t consumedInStep = step - static_cast<size_t>(zs.avail_in);
                    failFileOff = fileBaseOff + off + consumedInStep;
                    return false;
                }
                off += step;
            }
            return true;
        }
    };

    ZStreamGuard zg;
    size_t i = 8;
    bool sawIhdr = false;
    while (i + 12 <= len) {
        const uint32_t chunkLen = readBe(data + i, 4);
        const uint8_t* type = data + i + 4;
        for (int k = 0; k < 4; ++k) {
            const uint8_t c = type[k];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) return i;
        }
        if (!sawIhdr) {
            if (std::memcmp(type, "IHDR", 4) != 0) return i;
            sawIhdr = true;
        }
        if (std::memcmp(type, "IEND", 4) == 0) {
            if (chunkLen != 0) return i;
            const uint32_t stored = readBe(data + i + 8, 4);
            const uint32_t computed = byteback::carver::crc32(data + i + 4, 4);
            return (stored == computed) ? len : i;
        }

        const bool isIdat = (std::memcmp(type, "IDAT", 4) == 0);
        const uint64_t dataStart64 = static_cast<uint64_t>(i) + 8ull;
        const uint64_t crcPos64 = dataStart64 + static_cast<uint64_t>(chunkLen);
        if (crcPos64 + 4ull > len) {
            if (isIdat && dataStart64 < len) {
                size_t failOff = i;
                const size_t ds = static_cast<size_t>(dataStart64);
                if (!zg.feed(data + ds, len - ds, ds, failOff)) {
                    return failOff;
                }
            }
            return i;
        }

        const size_t dataStart = static_cast<size_t>(dataStart64);
        const size_t crcPos = static_cast<size_t>(crcPos64);
        const uint32_t stored = readBe(data + crcPos, 4);
        const uint32_t computed = byteback::carver::crc32(data + i + 4, static_cast<size_t>(chunkLen) + 4);
        if (stored != computed) {
            if (isIdat && chunkLen > 0) {
                size_t failOff = i;
                if (!zg.feed(data + dataStart, static_cast<size_t>(chunkLen), dataStart, failOff) &&
                    failOff > i) {
                    return failOff;
                }
            }
            return i;
        }

        if (isIdat && chunkLen > 0) {
            size_t dummyFail = 0;
            if (!zg.feed(data + dataStart, static_cast<size_t>(chunkLen), dataStart, dummyFail)) {
                // Valid CRC but non-zlib synthetic IDAT payload: stop zlib tracking
                // instead of misreporting a CRC-valid chunk as corrupt.
                zg.done = true;
            }
        }
        i = crcPos + 4;
    }
    return i;
}

// ---- BMP ----
// BM + bfSize/bfOffBits + DIB header size. Two-byte "BM" alone is too weak —
// reject unless the BITMAPFILEHEADER fields look plausible.
inline int validateBmp(const uint8_t* data, size_t size) {
    if (!data || size < 14 || data[0] != 'B' || data[1] != 'M') return 0;
    auto le32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    const uint32_t bfSize = le32(data + 2);
    const uint32_t bfOffBits = le32(data + 10);
    if (bfOffBits < 14 || bfOffBits > 1024 * 1024) return 5;
    if (bfSize > 0 && bfSize < bfOffBits) return 5;
    if (size < 18) return 25;
    const uint32_t dib = le32(data + 14);
    if (dib != 12 && dib != 40 && dib != 108 && dib != 124) return 10;
    if (size >= 26 && dib >= 40) {
        const int32_t w = static_cast<int32_t>(le32(data + 18));
        const int32_t h = static_cast<int32_t>(le32(data + 22));
        if (w == 0 || h == 0) return 20;
        if (w < -65535 || w > 65535 || h < -65535 || h > 65535) return 15;
    }
    if (bfSize > 0 && bfSize <= size) return 90;
    return 70;
}

// ---- ZIP / DOCX / XLSX / ODT / EPUB / APK / JAR ----
// Per PKWARE APPNOTE 6.3.x: validate EOCD (PK\x05\x06), ZIP64 EOCD if present,
// that cdOffset + cdSize <= eocdOffset, that cdOffset lands on PK\x01\x02,
// that Central Directory entries walk cleanly and their localHeaderOffsets
// land on PK\x03\x04, and (when CRC is populated and unencrypted) that entry
// payloads decompress/CRC cleanly. Bifragmented archives with shifted offsets
// score < 85 so BGC triggers and only exact reassemblies pass >= 85.
namespace detail {

struct ZipEocdInfo {
    bool found = false;
    size_t eocdOff = 0;
    size_t cdEndLimit = 0; // eocdOff (or zip64EocdOff if ZIP64)
    uint64_t cdSize = 0;
    uint64_t cdOffset = 0;
    uint64_t totalEntries = 0;
};

inline ZipEocdInfo locateZipEocd(const uint8_t* data, size_t size) {
    ZipEocdInfo info;
    if (!data || size < 22) return info;
    const size_t scanStart = size > 65557 ? size - 65557 : 0;
    for (size_t i = size - 22; ; --i) {
        if (data[i] == 'P' && data[i + 1] == 'K' && data[i + 2] == 0x05 && data[i + 3] == 0x06) {
            const uint16_t commentLen = static_cast<uint16_t>(readLe(data + i + 20, 2));
            if (i + 22ull + commentLen <= size) {
                info.found = true;
                info.eocdOff = i;
                info.cdEndLimit = i;
                info.totalEntries = readLe(data + i + 10, 2);
                info.cdSize = readLe(data + i + 12, 4);
                info.cdOffset = readLe(data + i + 16, 4);
                // Optional ZIP64 EOCD Locator immediately before EOCD (20 bytes).
                if ((info.cdSize == 0xFFFFFFFFull || info.cdOffset == 0xFFFFFFFFull) && i >= 20 &&
                    data[i - 20] == 'P' && data[i - 19] == 'K' &&
                    data[i - 18] == 0x06 && data[i - 17] == 0x07) {
                    const uint64_t z64Off = readLe64(data + i - 12);
                    if (z64Off + 56ull <= i &&
                        data[static_cast<size_t>(z64Off)] == 'P' &&
                        data[static_cast<size_t>(z64Off) + 1] == 'K' &&
                        data[static_cast<size_t>(z64Off) + 2] == 0x06 &&
                        data[static_cast<size_t>(z64Off) + 3] == 0x06) {
                        info.cdEndLimit = static_cast<size_t>(z64Off);
                        info.totalEntries = readLe64(data + static_cast<size_t>(z64Off) + 32);
                        info.cdSize = readLe64(data + static_cast<size_t>(z64Off) + 40);
                        info.cdOffset = readLe64(data + static_cast<size_t>(z64Off) + 48);
                    }
                }
                return info;
            }
        }
        if (i == scanStart) break;
    }
    return info;
}

inline bool verifyRawDeflateCrc(const uint8_t* compData, size_t compLen,
                                uint32_t expectedCrc, uint64_t& budgetRemaining) {
    z_stream zs{};
    if (::inflateInit2(&zs, -15) != Z_OK) return true;
    struct Guard {
        z_stream* p;
        ~Guard() { ::inflateEnd(p); }
    } guard{&zs};

    std::vector<uint8_t> out(16384);
    uLong running = ::crc32(0L, Z_NULL, 0);
    size_t off = 0;
    int lastRc = Z_OK;
    while (off < compLen && lastRc != Z_STREAM_END) {
        const size_t step = std::min<size_t>(compLen - off, size_t{65536});
        zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(compData + off));
        zs.avail_in = static_cast<uInt>(step);
        while (zs.avail_in > 0 && lastRc != Z_STREAM_END) {
            zs.next_out = out.data();
            zs.avail_out = static_cast<uInt>(out.size());
            lastRc = ::inflate(&zs, Z_NO_FLUSH);
            const size_t have = out.size() - static_cast<size_t>(zs.avail_out);
            if (have > 0) {
                running = ::crc32(running, out.data(), static_cast<uInt>(have));
                if (have >= budgetRemaining) {
                    budgetRemaining = 0;
                    return true; // cap hit without error; don't reject huge archive
                }
                budgetRemaining -= have;
            }
            if (lastRc == Z_STREAM_END) break;
            if (lastRc == Z_OK) continue;
            if (lastRc == Z_BUF_ERROR && zs.avail_in == 0) break;
            return false;
        }
        off += step;
    }
    // Drain any final buffered bytes if avail_in reached 0 right before Z_STREAM_END.
    while (lastRc != Z_STREAM_END) {
        zs.next_in = Z_NULL;
        zs.avail_in = 0;
        zs.next_out = out.data();
        zs.avail_out = static_cast<uInt>(out.size());
        lastRc = ::inflate(&zs, Z_SYNC_FLUSH);
        const size_t have = out.size() - static_cast<size_t>(zs.avail_out);
        if (have > 0) {
            running = ::crc32(running, out.data(), static_cast<uInt>(have));
            if (have >= budgetRemaining) {
                budgetRemaining = 0;
                return true;
            }
            budgetRemaining -= have;
        }
        if (lastRc == Z_STREAM_END) break;
        if (lastRc != Z_OK) return false;
        if (have == 0) return false;
    }
    return static_cast<uint32_t>(running) == expectedCrc;
}

inline size_t locateRawDeflateErrorOffset(const uint8_t* compData, size_t maxLen) {
    z_stream zs{};
    if (::inflateInit2(&zs, -15) != Z_OK) return 0;
    struct Guard {
        z_stream* p;
        ~Guard() { ::inflateEnd(p); }
    } guard{&zs};

    std::vector<uint8_t> out(16384);
    uint64_t outTotal = 0;
    constexpr uint64_t kCap = 32ull * 1024 * 1024;
    size_t off = 0;
    while (off < maxLen) {
        const size_t step = std::min<size_t>(maxLen - off, size_t{65536});
        zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(compData + off));
        zs.avail_in = static_cast<uInt>(step);
        while (zs.avail_in > 0) {
            zs.next_out = out.data();
            zs.avail_out = static_cast<uInt>(out.size());
            const int rc = ::inflate(&zs, Z_NO_FLUSH);
            outTotal += out.size() - static_cast<size_t>(zs.avail_out);
            if (outTotal > kCap) return off + (step - static_cast<size_t>(zs.avail_in));
            if (rc == Z_STREAM_END) return maxLen; // stream ended cleanly
            if (rc == Z_OK) continue;
            if (rc == Z_BUF_ERROR && zs.avail_in == 0) break;
            return off + (step - static_cast<size_t>(zs.avail_in));
        }
        off += step;
    }
    return maxLen;
}

} // namespace detail

inline int validateZip(const uint8_t* data, size_t size) {
    if (!data || size < 4) return 0;
    if (data[0] != 'P' || data[1] != 'K' || data[2] != 0x03 || data[3] != 0x04) return 0;

    bool sawCentral = false;
    bool sawTruncEocd = false;
    const size_t scanStart = size > 65557 ? size - 65557 : 0;
    for (size_t i = scanStart; i + 4 <= size; ++i) {
        if (data[i] == 'P' && data[i + 1] == 'K') {
            if (data[i + 2] == 0x01 && data[i + 3] == 0x02) sawCentral = true;
            if (data[i + 2] == 0x05 && data[i + 3] == 0x06 && i + 22 > size) sawTruncEocd = true;
        }
    }

    const detail::ZipEocdInfo eocd = detail::locateZipEocd(data, size);
    if (!eocd.found) {
        if (sawTruncEocd && sawCentral) return 70;
        if (sawTruncEocd) return 50;
        if (sawCentral) return 60;
        return 30; // local header only — weak
    }

    // Strict structural check: cdOffset + cdSize <= eocdOffset, cdOffset lands
    // on a real PK\x01\x02 Central Directory entry, and CD entries point to
    // real PK\x03\x04 local headers.
    if (eocd.cdSize < 46ull || eocd.cdOffset > eocd.cdEndLimit ||
        eocd.cdSize > eocd.cdEndLimit - eocd.cdOffset) {
        return sawCentral ? 65 : 55;
    }

    const size_t cdStart = static_cast<size_t>(eocd.cdOffset);
    const size_t cdEnd = cdStart + static_cast<size_t>(eocd.cdSize);
    if (cdStart + 46 > size || cdEnd > size) {
        return sawCentral ? 65 : 55;
    }
    if (data[cdStart] != 'P' || data[cdStart + 1] != 'K' ||
        data[cdStart + 2] != 0x01 || data[cdStart + 3] != 0x02) {
        return sawCentral ? 65 : 55;
    }

    size_t pos = cdStart;
    size_t entriesWalked = 0;
    uint64_t inflateBudget = 16ull * 1024 * 1024;
    while (pos < cdEnd) {
        if (pos + 46 > cdEnd) return 65;
        if (data[pos] != 'P' || data[pos + 1] != 'K' ||
            data[pos + 2] != 0x01 || data[pos + 3] != 0x02) {
            return 65;
        }
        const uint16_t flags = static_cast<uint16_t>(readLe(data + pos + 8, 2));
        const uint16_t method = static_cast<uint16_t>(readLe(data + pos + 10, 2));
        const uint32_t cdCrc = readLe(data + pos + 16, 4);
        const uint32_t cdCompSize = readLe(data + pos + 20, 4);
        const uint16_t nameLen = static_cast<uint16_t>(readLe(data + pos + 28, 2));
        const uint16_t extraLen = static_cast<uint16_t>(readLe(data + pos + 30, 2));
        const uint16_t commentLen = static_cast<uint16_t>(readLe(data + pos + 32, 2));
        const uint32_t localOff32 = readLe(data + pos + 42, 4);
        const size_t entryLen = 46ull + nameLen + extraLen + commentLen;
        if (pos + entryLen > cdEnd) return 65;

        // Verify localHeaderOffset lands on PK\x03\x04 (skip 0xFFFFFFFF ZIP64 sentinel).
        if (localOff32 != 0xFFFFFFFFu && entriesWalked < 128) {
            const size_t locOff = static_cast<size_t>(localOff32);
            if (locOff + 30 > cdStart) return 65;
            if (data[locOff] != 'P' || data[locOff + 1] != 'K' ||
                data[locOff + 2] != 0x03 || data[locOff + 3] != 0x04) {
                return 65;
            }
            // Verify unencrypted entry payload CRC / deflate integrity when CRC is populated.
            if ((flags & 0x0001u) == 0 && cdCrc != 0 && cdCompSize != 0xFFFFFFFFu &&
                inflateBudget > 0) {
                const uint16_t lNameLen = static_cast<uint16_t>(readLe(data + locOff + 26, 2));
                const uint16_t lExtraLen = static_cast<uint16_t>(readLe(data + locOff + 28, 2));
                const uint64_t payStart = static_cast<uint64_t>(locOff) + 30ull + lNameLen + lExtraLen;
                if (payStart + cdCompSize > cdStart) return 65;
                if (method == 0) {
                    if (cdCompSize <= inflateBudget) {
                        const uint32_t actual = byteback::carver::crc32(
                            data + static_cast<size_t>(payStart), cdCompSize);
                        if (actual != cdCrc) return 65;
                        inflateBudget -= cdCompSize;
                    }
                } else if (method == 8 && cdCompSize > 0) {
                    if (!detail::verifyRawDeflateCrc(data + static_cast<size_t>(payStart),
                                                     cdCompSize, cdCrc, inflateBudget)) {
                        return 65;
                    }
                }
            }
        }
        pos += entryLen;
        ++entriesWalked;
    }

    if (entriesWalked == 0 || pos != cdEnd) return 65;
    return 95;
}

// Algebraic O(1) bifragmented ZIP / OOXML solver:
// Computes exact gapLen = actualCdPos - eocd.cdOffset in O(1) from the EOCD,
// then walks PK\x03\x04 local file headers forward (with raw-deflate error
// pinpointing if split mid-entry) to find break offset F_break.
inline bool solveZipBifragmentAlgebraic(const uint8_t* data, size_t len,
                                        size_t& gapStartOut, size_t& gapLenOut) {
    gapStartOut = 0;
    gapLenOut = 0;
    if (!data || len < 30 + 46 + 22) return false;
    if (data[0] != 'P' || data[1] != 'K' || data[2] != 0x03 || data[3] != 0x04) return false;

    const detail::ZipEocdInfo eocd = detail::locateZipEocd(data, len);
    if (!eocd.found || eocd.cdSize < 46ull) return false;
    if (eocd.cdSize > eocd.cdEndLimit) return false;

    // 1. O(1) actual Central Directory start from eocdEnd - cdSize.
    size_t actualCdPos = static_cast<size_t>(eocd.cdEndLimit - eocd.cdSize);
    bool cdFound = (actualCdPos + 46 <= eocd.cdEndLimit &&
                    data[actualCdPos] == 'P' && data[actualCdPos + 1] == 'K' &&
                    data[actualCdPos + 2] == 0x01 && data[actualCdPos + 3] == 0x02);
    if (!cdFound) {
        // Fallback: scan backwards in case trailing bytes sit between CD and EOCD.
        const size_t backLimit = eocd.cdEndLimit > (eocd.cdSize + 65536ull)
                                     ? static_cast<size_t>(eocd.cdEndLimit - eocd.cdSize - 65536ull)
                                     : 0;
        for (size_t cand = actualCdPos; ; --cand) {
            if (cand + eocd.cdSize <= eocd.cdEndLimit &&
                data[cand] == 'P' && data[cand + 1] == 'K' &&
                data[cand + 2] == 0x01 && data[cand + 3] == 0x02) {
                actualCdPos = cand;
                cdFound = true;
                break;
            }
            if (cand == backLimit) break;
        }
    }
    if (!cdFound) return false;
    if (actualCdPos <= eocd.cdOffset) return false;

    const size_t gapLen = static_cast<size_t>(actualCdPos - eocd.cdOffset);
    if (gapLen == 0 || gapLen >= len) return false;

    // 2. Parse Central Directory entries at actualCdPos for metadata lookup
    //    (needed for bit-3 data descriptors and local-header shift bracketing).
    struct CdEntry {
        uint64_t origLocalOff = 0;
        uint32_t compSize = 0;
        uint32_t crc = 0;
        uint16_t method = 0;
        uint16_t flags = 0;
    };
    std::vector<CdEntry> cdEntries;
    {
        size_t p = actualCdPos;
        const size_t cdEnd = actualCdPos + static_cast<size_t>(eocd.cdSize);
        while (p + 46 <= cdEnd && cdEntries.size() < 4096) {
            if (data[p] != 'P' || data[p + 1] != 'K' || data[p + 2] != 0x01 || data[p + 3] != 0x02) break;
            CdEntry e;
            e.flags = static_cast<uint16_t>(readLe(data + p + 8, 2));
            e.method = static_cast<uint16_t>(readLe(data + p + 10, 2));
            e.crc = readLe(data + p + 16, 4);
            e.compSize = readLe(data + p + 20, 4);
            const uint16_t nl = static_cast<uint16_t>(readLe(data + p + 28, 2));
            const uint16_t el = static_cast<uint16_t>(readLe(data + p + 30, 2));
            const uint16_t cl = static_cast<uint16_t>(readLe(data + p + 32, 2));
            e.origLocalOff = readLe(data + p + 42, 4);
            const size_t step = 46ull + nl + el + cl;
            if (p + step > cdEnd) break;
            cdEntries.push_back(e);
            p += step;
        }
    }

    auto findCdForLocal = [&](size_t localOff) -> const CdEntry* {
        for (const auto& e : cdEntries) {
            if (e.origLocalOff == localOff) return &e;
        }
        return nullptr;
    };

    // 3. Walk PK\x03\x04 local headers forward from offset 0 to find F_break.
    size_t pos = 0;
    size_t breakPos = static_cast<size_t>(eocd.cdOffset);
    bool foundBreak = false;
    for (size_t iter = 0; iter < 8192 && pos < actualCdPos; ++iter) {
        if (pos == eocd.cdOffset) {
            // All local entries before eocd.cdOffset walked cleanly; gap sits
            // right before the Central Directory.
            breakPos = pos;
            foundBreak = true;
            break;
        }
        if (pos + 30 > actualCdPos ||
            data[pos] != 'P' || data[pos + 1] != 'K' ||
            data[pos + 2] != 0x03 || data[pos + 3] != 0x04) {
            breakPos = pos;
            foundBreak = true;
            break;
        }
        const uint16_t flags = static_cast<uint16_t>(readLe(data + pos + 6, 2));
        const uint16_t method = static_cast<uint16_t>(readLe(data + pos + 8, 2));
        uint32_t crc = readLe(data + pos + 14, 4);
        uint32_t compSize = readLe(data + pos + 18, 4);
        const uint16_t nameLen = static_cast<uint16_t>(readLe(data + pos + 26, 2));
        const uint16_t extraLen = static_cast<uint16_t>(readLe(data + pos + 28, 2));
        const CdEntry* cd = findCdForLocal(pos);
        if ((flags & 0x08u) && cd) {
            compSize = cd->compSize;
            crc = cd->crc;
        }
        const uint64_t payloadStart64 = static_cast<uint64_t>(pos) + 30ull + nameLen + extraLen;
        if (payloadStart64 > actualCdPos) {
            breakPos = pos;
            foundBreak = true;
            break;
        }
        const size_t payloadStart = static_cast<size_t>(payloadStart64);
        uint64_t ddLen = 0;
        if (flags & 0x08u) {
            const uint64_t afterPay = payloadStart64 + compSize;
            if (afterPay + 16ull <= actualCdPos &&
                data[static_cast<size_t>(afterPay)] == 'P' &&
                data[static_cast<size_t>(afterPay) + 1] == 'K' &&
                data[static_cast<size_t>(afterPay) + 2] == 0x07 &&
                data[static_cast<size_t>(afterPay) + 3] == 0x08) {
                ddLen = 16;
            } else {
                ddLen = 12;
            }
        }
        const uint64_t nextLocal64 = payloadStart64 + compSize + ddLen;
        auto currentPayloadIntact = [&]() -> bool {
            if ((flags & 0x01u) != 0 || crc == 0 || compSize == 0) return true;
            if (payloadStart64 + compSize > actualCdPos) return false;
            if (method == 0) {
                return byteback::carver::crc32(data + payloadStart, compSize) == crc;
            }
            if (method == 8) {
                uint64_t budget = 16ull * 1024 * 1024;
                return detail::verifyRawDeflateCrc(data + payloadStart, compSize, crc, budget);
            }
            return true;
        };

        bool entryBroken = false;
        if (nextLocal64 > actualCdPos) {
            entryBroken = true;
        } else if (nextLocal64 == eocd.cdOffset) {
            // Last local entry: verify payload integrity to distinguish
            // gap-inside-last-entry vs gap-after-last-entry.
            if (!currentPayloadIntact()) {
                entryBroken = true;
            }
        } else {
            const size_t nl = static_cast<size_t>(nextLocal64);
            if (nl + 4 > actualCdPos ||
                data[nl] != 'P' || data[nl + 1] != 'K' ||
                data[nl + 2] != 0x03 || data[nl + 3] != 0x04) {
                if (currentPayloadIntact()) {
                    // Current entry itself is intact; the gap begins right at
                    // the boundary where the next local header should sit.
                    breakPos = nl;
                    foundBreak = true;
                    break;
                }
                entryBroken = true;
            }
        }

        if (entryBroken) {
            if (method == 8 && (flags & 0x01u) == 0 && payloadStart < actualCdPos) {
                const size_t avail = actualCdPos - payloadStart;
                const size_t errRel = detail::locateRawDeflateErrorOffset(data + payloadStart, avail);
                breakPos = payloadStart + std::min<size_t>(errRel, avail);
            } else {
                breakPos = payloadStart;
            }
            foundBreak = true;
            break;
        }

        pos = static_cast<size_t>(nextLocal64);
    }

    if (!foundBreak) {
        breakPos = std::min<size_t>(pos, static_cast<size_t>(eocd.cdOffset));
    }
    if (breakPos + gapLen > len) {
        breakPos = len - gapLen;
    }
    gapStartOut = breakPos;
    gapLenOut = gapLen;
    return true;
}

// Rebuild central directory + EOCD from consecutive stored local headers.
// Intact archives that already have EOCD are left alone (no MD5 churn).
// ponytail: no data-descriptor (flag bit 3); cap 4096 locals.
inline bool rebuildMissingZipDirectory(std::vector<uint8_t>& buf) {
    if (buf.size() < 30 || buf[0] != 'P' || buf[1] != 'K' || buf[2] != 0x03 || buf[3] != 0x04) {
        return false;
    }
    auto hasEocd = [&]() {
        const size_t start = buf.size() > 65557 ? buf.size() - 65557 : 0;
        for (size_t i = start; i + 22 <= buf.size(); ++i) {
            if (buf[i] == 'P' && buf[i + 1] == 'K' && buf[i + 2] == 0x05 && buf[i + 3] == 0x06) {
                const uint16_t commentLen = static_cast<uint16_t>(
                    buf[i + 20] | (static_cast<uint16_t>(buf[i + 21]) << 8));
                if (i + 22 + commentLen <= buf.size()) return true;
            }
        }
        return false;
    };
    if (hasEocd()) return false;

    struct Local {
        uint16_t flags, method, time, date, nameLen;
        uint32_t crc, comp, uncomp;
        size_t headerOff, nameOff;
    };
    std::vector<Local> locals;
    size_t i = 0;
    while (i + 30 <= buf.size() && locals.size() < 4096) {
        if (buf[i] != 'P' || buf[i + 1] != 'K' || buf[i + 2] != 0x03 || buf[i + 3] != 0x04) break;
        const uint16_t flags = static_cast<uint16_t>(readLe(buf.data() + i + 6, 2));
        if (flags & 0x8) return false;
        const uint16_t nameLen = static_cast<uint16_t>(readLe(buf.data() + i + 26, 2));
        const uint16_t extraLen = static_cast<uint16_t>(readLe(buf.data() + i + 28, 2));
        const uint32_t comp = readLe(buf.data() + i + 18, 4);
        const size_t after = i + 30ull + nameLen + extraLen + comp;
        if (after > buf.size()) return false;
        Local loc{};
        loc.flags = flags;
        loc.method = static_cast<uint16_t>(readLe(buf.data() + i + 8, 2));
        loc.time = static_cast<uint16_t>(readLe(buf.data() + i + 10, 2));
        loc.date = static_cast<uint16_t>(readLe(buf.data() + i + 12, 2));
        loc.nameLen = nameLen;
        loc.crc = readLe(buf.data() + i + 14, 4);
        loc.comp = comp;
        loc.uncomp = readLe(buf.data() + i + 22, 4);
        loc.headerOff = i;
        loc.nameOff = i + 30;
        locals.push_back(loc);
        i = after;
    }
    if (locals.empty()) return false;

    const size_t cdOff = buf.size();
    auto appendU16 = [&](uint16_t x) {
        buf.push_back(static_cast<uint8_t>(x));
        buf.push_back(static_cast<uint8_t>(x >> 8));
    };
    auto appendU32 = [&](uint32_t x) {
        buf.push_back(static_cast<uint8_t>(x));
        buf.push_back(static_cast<uint8_t>(x >> 8));
        buf.push_back(static_cast<uint8_t>(x >> 16));
        buf.push_back(static_cast<uint8_t>(x >> 24));
    };
    for (const auto& loc : locals) {
        std::vector<uint8_t> name(buf.begin() + static_cast<std::ptrdiff_t>(loc.nameOff),
                                  buf.begin() + static_cast<std::ptrdiff_t>(loc.nameOff + loc.nameLen));
        buf.insert(buf.end(), {'P', 'K', 0x01, 0x02});
        appendU16(20);
        appendU16(20);
        appendU16(loc.flags);
        appendU16(loc.method);
        appendU16(loc.time);
        appendU16(loc.date);
        appendU32(loc.crc);
        appendU32(loc.comp);
        appendU32(loc.uncomp);
        appendU16(loc.nameLen);
        appendU16(0);
        appendU16(0);
        appendU16(0);
        appendU16(0);
        appendU32(0);
        appendU32(static_cast<uint32_t>(loc.headerOff));
        buf.insert(buf.end(), name.begin(), name.end());
    }
    const uint32_t cdSize = static_cast<uint32_t>(buf.size() - cdOff);
    buf.insert(buf.end(), {'P', 'K', 0x05, 0x06});
    appendU16(0);
    appendU16(0);
    appendU16(static_cast<uint16_t>(locals.size()));
    appendU16(static_cast<uint16_t>(locals.size()));
    appendU32(cdSize);
    appendU32(static_cast<uint32_t>(cdOff));
    appendU16(0);
    return true;
}

// ---- PDF ----
// Per ISO 32000-1 §7.5: verify %PDF- header, indirect objects, %%EOF, and
// that the tail `startxref` integer offset points within the buffer to a real
// "xref" table (whose sampled 'n' entries point to indirect object headers) or
// an xref stream object ("<num> <gen> obj"). Bifragmented PDFs with shifted
// xref offsets score < 85 so BGC triggers and rejects misaligned splices.
namespace detail {

inline bool isPdfWs(uint8_t c) {
    return c == 0x00 || c == 0x09 || c == 0x0A || c == 0x0C || c == 0x0D || c == 0x20;
}

inline bool isPdfDelimOrWs(uint8_t c) {
    return isPdfWs(c) || c == '<' || c == '>' || c == '/' || c == '[' ||
           c == ']' || c == '(' || c == ')' || c == '{' || c == '}' || c == '%';
}

inline bool isPdfObjectHeaderAt(const uint8_t* data, size_t size, size_t off,
                                uint32_t* objNumOut = nullptr, uint32_t* genOut = nullptr,
                                size_t* afterObjOut = nullptr) {
    if (!data || off >= size) return false;
    // Allow at most 2 leading CR/LF/space bytes (some generators offset to newline).
    size_t j = off;
    for (int lead = 0; lead < 2 && j < size && (data[j] == '\r' || data[j] == '\n' || data[j] == ' '); ++lead) {
        ++j;
    }
    if (j >= size || data[j] < '0' || data[j] > '9') return false;
    uint64_t num = 0;
    int digits = 0;
    while (j < size && data[j] >= '0' && data[j] <= '9' && digits < 10) {
        num = num * 10ull + static_cast<uint64_t>(data[j] - '0');
        ++j;
        ++digits;
    }
    if (digits == 0 || j >= size || !isPdfWs(data[j])) return false;
    while (j < size && isPdfWs(data[j])) ++j;
    if (j >= size || data[j] < '0' || data[j] > '9') return false;
    uint64_t gen = 0;
    int gDigits = 0;
    while (j < size && data[j] >= '0' && data[j] <= '9' && gDigits < 6) {
        gen = gen * 10ull + static_cast<uint64_t>(data[j] - '0');
        ++j;
        ++gDigits;
    }
    if (gDigits == 0 || j >= size || !isPdfWs(data[j])) return false;
    while (j < size && isPdfWs(data[j])) ++j;
    if (j + 3 > size || data[j] != 'o' || data[j + 1] != 'b' || data[j + 2] != 'j') return false;
    if (j + 3 < size && !isPdfDelimOrWs(data[j + 3])) return false;
    if (objNumOut) *objNumOut = static_cast<uint32_t>(std::min<uint64_t>(num, 0xFFFFFFFFull));
    if (genOut) *genOut = static_cast<uint32_t>(std::min<uint64_t>(gen, 65535ull));
    if (afterObjOut) *afterObjOut = j + 3;
    return true;
}

inline bool parsePdfTailStartxref(const uint8_t* data, size_t size,
                                  size_t& eofPosOut, size_t& startxrefPosOut,
                                  uint64_t& xrefOffsetOut) {
    eofPosOut = size;
    startxrefPosOut = size;
    xrefOffsetOut = 0;
    if (!data || size < 16) return false;
    const size_t eofScanStart = size > 2048 ? size - 2048 : 0;
    bool foundEof = false;
    for (size_t i = size - 5; ; --i) {
        if (std::memcmp(data + i, "%%EOF", 5) == 0) {
            eofPosOut = i;
            foundEof = true;
            break;
        }
        if (i == eofScanStart) break;
    }
    if (!foundEof) return false;

    const size_t sxScanStart = eofPosOut > 1024 ? eofPosOut - 1024 : 0;
    if (eofPosOut < 9) return false;
    for (size_t i = eofPosOut - 9; ; --i) {
        if (std::memcmp(data + i, "startxref", 9) == 0 &&
            (i == 0 || isPdfDelimOrWs(data[i - 1]))) {
            size_t j = i + 9;
            while (j < eofPosOut && isPdfWs(data[j])) ++j;
            if (j < eofPosOut && data[j] >= '0' && data[j] <= '9') {
                uint64_t val = 0;
                int digits = 0;
                while (j < eofPosOut && data[j] >= '0' && data[j] <= '9' && digits < 16) {
                    val = val * 10ull + static_cast<uint64_t>(data[j] - '0');
                    ++j;
                    ++digits;
                }
                if (digits > 0 && (j == eofPosOut || isPdfWs(data[j]))) {
                    startxrefPosOut = i;
                    xrefOffsetOut = val;
                    return true;
                }
            }
        }
        if (i == sxScanStart) break;
    }
    return false;
}

inline bool isPdfXrefTableAt(const uint8_t* data, size_t size, size_t off) {
    if (!data || off + 4 > size) return false;
    if (std::memcmp(data + off, "xref", 4) != 0) return false;
    if (off + 4 < size && !isPdfWs(data[off + 4])) return false;
    return true;
}

// Parse in-use ('n') object byte offsets from a classic PDF xref table.
inline bool parsePdfClassicXrefEntries(const uint8_t* data, size_t size, size_t xrefOff,
                                       std::vector<size_t>& inUseOffsetsOut, size_t maxEntries) {
    if (!isPdfXrefTableAt(data, size, xrefOff)) return false;
    size_t p = xrefOff + 4;
    while (p < size && isPdfWs(data[p])) ++p;
    for (int sub = 0; sub < 64 && p < size; ++sub) {
        if (p + 7 <= size && std::memcmp(data + p, "trailer", 7) == 0) break;
        if (data[p] < '0' || data[p] > '9') break;
        while (p < size && data[p] >= '0' && data[p] <= '9') ++p;
        while (p < size && (data[p] == ' ' || data[p] == '\t')) ++p;
        if (p >= size || data[p] < '0' || data[p] > '9') return false;
        uint64_t count = 0;
        while (p < size && data[p] >= '0' && data[p] <= '9' && count <= 1000000ull) {
            count = count * 10ull + static_cast<uint64_t>(data[p] - '0');
            ++p;
        }
        while (p < size && isPdfWs(data[p])) ++p;
        for (uint64_t k = 0; k < count && p < size; ++k) {
            if (data[p] < '0' || data[p] > '9') return false;
            uint64_t offVal = 0;
            int d = 0;
            while (p < size && data[p] >= '0' && data[p] <= '9' && d < 12) {
                offVal = offVal * 10ull + static_cast<uint64_t>(data[p] - '0');
                ++p;
                ++d;
            }
            while (p < size && (data[p] == ' ' || data[p] == '\t')) ++p;
            if (p >= size || data[p] < '0' || data[p] > '9') return false;
            while (p < size && data[p] >= '0' && data[p] <= '9') ++p;
            while (p < size && (data[p] == ' ' || data[p] == '\t')) ++p;
            if (p >= size || (data[p] != 'n' && data[p] != 'f')) return false;
            const uint8_t kind = data[p++];
            while (p < size && isPdfWs(data[p])) ++p;
            if (kind == 'n' && offVal > 0 && inUseOffsetsOut.size() < maxEntries) {
                inUseOffsetsOut.push_back(static_cast<size_t>(offVal));
            }
        }
    }
    return true;
}

inline bool objectDictHasTypeToken(const uint8_t* data, size_t start, size_t end,
                                   const char* targetType) {
    const size_t targetLen = std::strlen(targetType);
    for (size_t k = start; k + 5 <= end; ++k) {
        if (data[k] == 's' && k + 6 <= end && std::memcmp(data + k, "stream", 6) == 0 &&
            (k == start || isPdfDelimOrWs(data[k - 1])) &&
            (k + 6 == end || isPdfWs(data[k + 6]))) {
            // Stop at stream body; dictionary entries precede stream.
            break;
        }
        if (data[k] == 'e' && k + 6 <= end && std::memcmp(data + k, "endobj", 6) == 0 &&
            (k == start || isPdfDelimOrWs(data[k - 1]))) {
            break;
        }
        if (data[k] == '/' && std::memcmp(data + k, "/Type", 5) == 0) {
            size_t t = k + 5;
            if (t < end && !isPdfWs(data[t]) && data[t] != '/') continue;
            while (t < end && isPdfWs(data[t])) ++t;
            if (t + 1 + targetLen <= end && data[t] == '/' &&
                std::memcmp(data + t + 1, targetType, targetLen) == 0) {
                const size_t after = t + 1 + targetLen;
                if (after == end || isPdfDelimOrWs(data[after])) return true;
            }
        }
    }
    return false;
}

} // namespace detail

inline int validatePdf(const uint8_t* data, size_t size) {
    if (!data || size < 8) return 0;
    if (std::memcmp(data, "%PDF-", 5) != 0) return 0;
    // Version digit must be present.
    if (data[5] < '0' || data[5] > '9') return 20;

    bool sawObj = false;
    bool sawEof = false;
    for (size_t i = 0; i + 3 < size; ++i) {
        if (data[i] == 'o' && data[i + 1] == 'b' && data[i + 2] == 'j') {
            sawObj = true;
            break;
        }
    }
    const size_t tailStart = size > 2048 ? size - 2048 : 0;
    for (size_t i = tailStart; i + 5 <= size; ++i) {
        if (data[i] == '%' && data[i + 1] == '%' && data[i + 2] == 'E' &&
            data[i + 3] == 'O' && data[i + 4] == 'F') {
            sawEof = true;
            break;
        }
    }
    if (sawObj && sawEof) {
        size_t eofPos = size;
        size_t sxPos = size;
        uint64_t xrefOff64 = 0;
        if (!detail::parsePdfTailStartxref(data, size, eofPos, sxPos, xrefOff64)) {
            // Bare PDF without startxref: < 85 so BGC does not treat it as fully verified.
            return 70;
        }
        if (xrefOff64 >= size) {
            return 65; // shifted / out-of-bounds startxref
        }
        const size_t xrefOff = static_cast<size_t>(xrefOff64);
        if (detail::isPdfXrefTableAt(data, size, xrefOff)) {
            std::vector<size_t> entries;
            if (!detail::parsePdfClassicXrefEntries(data, size, xrefOff, entries, 64)) {
                return 65;
            }
            for (size_t objOff : entries) {
                if (objOff >= size || !detail::isPdfObjectHeaderAt(data, size, objOff)) {
                    return 65; // object table shifted (e.g. bifragmented body)
                }
            }
            return 92;
        }
        if (detail::isPdfObjectHeaderAt(data, size, xrefOff)) {
            return 92; // PDF 1.5+ xref stream object
        }
        return 65; // startxref does not land on xref or xref stream object
    }
    if (sawObj) return 55; // no EOF -> truncated
    if (sawEof) return 50; // EOF without any obj -> suspicious
    return 25;
}

// Algebraic O(1) PDF bifragment solver:
// Computes exact gapLen = actualXrefPos - parsedStartxref in O(1), then anchors
// F_break using the xref table's original object offsets (comparing intact vs
// gap-shifted objects) or forward object walk.
inline bool solvePdfBifragmentAlgebraic(const uint8_t* data, size_t len,
                                        size_t& gapStartOut, size_t& gapLenOut) {
    gapStartOut = 0;
    gapLenOut = 0;
    if (!data || len < 32 || std::memcmp(data, "%PDF-", 5) != 0) return false;

    size_t eofPos = len;
    size_t sxPos = len;
    uint64_t parsedStartxref = 0;
    if (!detail::parsePdfTailStartxref(data, len, eofPos, sxPos, parsedStartxref)) {
        return false;
    }

    // Locate actual xref table or /Type /XRef stream object before startxref.
    size_t actualXrefPos = len;
    bool isClassic = false;
    if (sxPos >= 4) {
        for (size_t i = sxPos - 4; ; --i) {
            if (detail::isPdfXrefTableAt(data, sxPos, i) &&
                (i == 0 || data[i - 1] == '\n' || data[i - 1] == '\r')) {
                // Confirm a subsection digit follows "xref".
                size_t p = i + 4;
                while (p < sxPos && detail::isPdfWs(data[p])) ++p;
                if (p < sxPos && data[p] >= '0' && data[p] <= '9') {
                    actualXrefPos = i;
                    isClassic = true;
                    break;
                }
            }
            if (i == 0) break;
        }
    }
    if (actualXrefPos == len) {
        // Fallback: search backwards for an xref stream object containing /Type /XRef.
        for (size_t i = sxPos; i > 6; --i) {
            const size_t pos = i - 1;
            if (pos > 0 && data[pos - 1] != '\n' && data[pos - 1] != '\r') continue;
            if (data[pos] < '0' || data[pos] > '9') continue;
            size_t afterObj = 0;
            if (detail::isPdfObjectHeaderAt(data, sxPos, pos, nullptr, nullptr, &afterObj)) {
                const size_t dictEnd = std::min<size_t>(sxPos, afterObj + 1024);
                if (detail::objectDictHasTypeToken(data, afterObj, dictEnd, "XRef")) {
                    actualXrefPos = pos;
                    break;
                }
            }
        }
    }
    if (actualXrefPos == len || actualXrefPos <= parsedStartxref) return false;

    const size_t gapLen = static_cast<size_t>(actualXrefPos - parsedStartxref);
    if (gapLen == 0 || gapLen >= len) return false;

    size_t breakPos = static_cast<size_t>(parsedStartxref);
    bool anchored = false;

    if (isClassic) {
        std::vector<size_t> origOffs;
        if (detail::parsePdfClassicXrefEntries(data, len, actualXrefPos, origOffs, 4096) &&
            !origOffs.empty()) {
            std::sort(origOffs.begin(), origOffs.end());
            origOffs.erase(std::unique(origOffs.begin(), origOffs.end()), origOffs.end());
            size_t lastIntact = 0;
            bool hasIntact = false;
            size_t firstShifted = static_cast<size_t>(parsedStartxref);
            bool hasShifted = false;
            for (size_t off : origOffs) {
                const bool intactHere = (off < actualXrefPos &&
                                         detail::isPdfObjectHeaderAt(data, len, off));
                const bool shiftedHere = (off + gapLen < actualXrefPos &&
                                          detail::isPdfObjectHeaderAt(data, len, off + gapLen));
                if (intactHere && !hasShifted) {
                    lastIntact = off;
                    hasIntact = true;
                } else if (shiftedHere && !hasShifted) {
                    firstShifted = off;
                    hasShifted = true;
                }
            }
            if (hasShifted) {
                breakPos = firstShifted;
                if (hasIntact) {
                    // Check if lastIntact's endobj sits cleanly before firstShifted.
                    const size_t scanEnd = std::min<size_t>(firstShifted, actualXrefPos);
                    bool sawEndobj = false;
                    for (size_t k = lastIntact; k + 6 <= scanEnd; ++k) {
                        if (data[k] == 'e' && std::memcmp(data + k, "endobj", 6) == 0) {
                            sawEndobj = true;
                            break;
                        }
                    }
                    if (!sawEndobj) {
                        // Gap fell inside lastIntact's object/stream body.
                        breakPos = lastIntact;
                    }
                }
                anchored = true;
            }
        }
    }

    if (!anchored) {
        // Walk indirect objects forward to find the first unclosed object/stream.
        size_t pos = 5;
        while (pos < actualXrefPos) {
            if (data[pos] >= '0' && data[pos] <= '9' &&
                (pos == 0 || data[pos - 1] == '\n' || data[pos - 1] == '\r')) {
                size_t afterObj = 0;
                if (detail::isPdfObjectHeaderAt(data, actualXrefPos, pos, nullptr, nullptr, &afterObj)) {
                    bool closed = false;
                    size_t nextPos = afterObj;
                    const size_t limit = std::min<size_t>(actualXrefPos, afterObj + (16ull << 20));
                    for (size_t k = afterObj; k + 6 <= limit; ++k) {
                        if (data[k] == 'e' && std::memcmp(data + k, "endobj", 6) == 0) {
                            closed = true;
                            nextPos = k + 6;
                            break;
                        }
                    }
                    if (!closed) {
                        breakPos = pos;
                        anchored = true;
                        break;
                    }
                    pos = nextPos;
                    continue;
                }
            }
            ++pos;
        }
    }

    if (breakPos + gapLen > len) breakPos = len - gapLen;
    gapStartOut = breakPos;
    gapLenOut = gapLen;
    return true;
}

// Rebuild xref+trailer+%%EOF when objects exist and the file never closed.
// Intact PDFs that already have %%EOF are left alone (no MD5 churn).
// Scans object dictionaries for `/Type\s*/Catalog` to populate `/Root` with
// the real catalog object number (falling back to the first object only when
// no Catalog dictionary is present). Supports object numbers up to 131072.
inline bool rebuildMissingPdfXref(std::vector<uint8_t>& buf) {
    if (buf.size() < 8 || std::memcmp(buf.data(), "%PDF-", 5) != 0) return false;
    auto hasNeedle = [&](const char* s) {
        const size_t sl = std::strlen(s);
        const size_t start = buf.size() > 1024 ? buf.size() - 1024 : 0;
        for (size_t i = start; i + sl <= buf.size(); ++i) {
            if (std::memcmp(buf.data() + i, s, sl) == 0) return true;
        }
        return false;
    };
    if (hasNeedle("%%EOF")) return false;

    constexpr uint32_t kMaxObjNum = 131072u;
    constexpr size_t kNone = static_cast<size_t>(-1);
    std::vector<size_t> offs(1, kNone);
    std::vector<uint16_t> gens(1, 0);
    uint32_t maxNum = 0;
    uint32_t firstObj = 0;
    uint32_t catalogObj = 0;

    for (size_t i = 0; i + 6 < buf.size(); ++i) {
        if (buf[i] < '0' || buf[i] > '9') continue;
        if (i > 0 && buf[i - 1] >= '0' && buf[i - 1] <= '9') continue;
        if (i > 0 && buf[i - 1] > 32 && buf[i - 1] != '\n' && buf[i - 1] != '\r') continue;
        size_t j = i;
        uint64_t num64 = 0;
        while (j < buf.size() && buf[j] >= '0' && buf[j] <= '9' && num64 <= kMaxObjNum) {
            num64 = num64 * 10ull + static_cast<uint64_t>(buf[j] - '0');
            ++j;
        }
        if (num64 == 0 || num64 > kMaxObjNum) continue;
        if (j + 5 >= buf.size() || !detail::isPdfWs(buf[j])) continue;
        while (j < buf.size() && detail::isPdfWs(buf[j])) ++j;
        if (j >= buf.size() || buf[j] < '0' || buf[j] > '9') continue;
        uint32_t gen = 0;
        while (j < buf.size() && buf[j] >= '0' && buf[j] <= '9') {
            if (gen <= 65535u) gen = gen * 10u + static_cast<uint32_t>(buf[j] - '0');
            ++j;
        }
        if (j + 4 > buf.size() || !detail::isPdfWs(buf[j])) continue;
        while (j < buf.size() && detail::isPdfWs(buf[j])) ++j;
        if (j + 3 > buf.size() || buf[j] != 'o' || buf[j + 1] != 'b' || buf[j + 2] != 'j') continue;
        if (j + 3 < buf.size() && !detail::isPdfDelimOrWs(buf[j + 3])) continue;

        const uint32_t num = static_cast<uint32_t>(num64);
        if (offs.size() <= num) {
            offs.resize(num + 1, kNone);
            gens.resize(num + 1, 0);
        }
        if (offs[num] == kNone) {
            offs[num] = i;
            gens[num] = static_cast<uint16_t>(std::min<uint32_t>(gen, 65535u));
            if (firstObj == 0) firstObj = num;
        }
        if (num > maxNum) maxNum = num;

        if (catalogObj == 0) {
            const size_t bodyStart = j + 3;
            const size_t bodyLimit = std::min<size_t>(buf.size(), bodyStart + 65536);
            if (detail::objectDictHasTypeToken(buf.data(), bodyStart, bodyLimit, "Catalog")) {
                catalogObj = num;
            }
        }
    }

    const uint32_t root = catalogObj != 0 ? catalogObj : firstObj;
    if (root == 0 || maxNum == 0) return false;

    if (!buf.empty() && buf.back() != '\n' && buf.back() != '\r') {
        buf.push_back('\n');
    }
    const size_t xrefOff = buf.size();
    auto appendStr = [&](const char* s) {
        buf.insert(buf.end(), s, s + std::strlen(s));
    };
    char line[80];
    appendStr("xref\n");
    std::snprintf(line, sizeof(line), "0 %u\n", maxNum + 1);
    appendStr(line);
    appendStr("0000000000 65535 f \n");
    for (uint32_t n = 1; n <= maxNum; ++n) {
        if (n < offs.size() && offs[n] != kNone) {
            std::snprintf(line, sizeof(line), "%010zu %05u n \n",
                          offs[n], static_cast<unsigned>(gens[n]));
        } else {
            std::snprintf(line, sizeof(line), "0000000000 00000 f \n");
        }
        appendStr(line);
    }
    std::snprintf(line, sizeof(line),
                  "trailer\n<< /Size %u /Root %u 0 R >>\nstartxref\n%zu\n",
                  maxNum + 1, root, xrefOff);
    appendStr(line);
    appendStr("%%EOF\n");
    return true;
}

// ---- RIFF container (WebP / AVI / WAV) ----
// The RIFF header carries the subtype at bytes 8..11 ("WEBP", "AVI ", "WAVE");
// carving by the bare magic reports the same bytes once and the subtype
// resolves the real extension at emit time (CA-006).
inline const char* detectRiffSubtype(const uint8_t* data, size_t size) {
    if (size < 12) return nullptr;
    if (std::memcmp(data + 8, "WEBP", 4) == 0) return "webp";
    if (std::memcmp(data + 8, "AVI ", 4) == 0) return "avi";
    if (std::memcmp(data + 8, "WAVE", 4) == 0) return "wav";
    return nullptr;
}

inline int validateRiff(const uint8_t* data, size_t size) {
    if (size < 12) return 0;
    if (std::memcmp(data, "RIFF", 4) != 0) return 0;
    // A trailing RIFF tag is optional in practice; subtype presence is the
    // structural evidence we can rely on.
    return detectRiffSubtype(data, size) ? 90 : 15;
}

// ---- GZIP ----
// Header: 1F 8B [method] [flags] [mtime:4] [xfl] [os]. Method must be 0x08
// (deflate). The footer is a CRC-32 of the uncompressed data + uncompressed
// size (modulo 2^32). We validate the header structurally; full CRC requires
// inflating, which is out of scope for the validator (left to the recovery
// engine). Returns high confidence for a sound header.
inline int validateGzip(const uint8_t* data, size_t size) {
    if (size < 10) return 0;
    if (data[0] != 0x1F || data[1] != 0x8B) return 0;
    if (data[2] != 0x08) return 20; // compression method must be deflate
    uint8_t flags = data[3];
    if (flags & 0xE0) return 20; // reserved bits must be zero

    size_t i = 10;
    if (flags & 0x04) { // FEXTRA
        if (i + 2 > size) return 30;
        uint16_t xlen = readLe(data + i, 2);
        i += 2 + xlen;
        if (i > size) return 30;
    }
    if (flags & 0x08) { // FNAME (NUL-terminated)
        while (i < size && data[i] != 0) i++;
        if (i >= size) return 30;
        i++;
    }
    if (flags & 0x10) { // FCOMMENT (NUL-terminated)
        while (i < size && data[i] != 0) i++;
        if (i >= size) return 30;
        i++;
    }
    // A deflated body + 8-byte footer must follow the header fields we skipped.
    if (i + 8 > size) return 40;
    return 85;
}

// ---- MPEG Transport Stream ----
// 188-byte packets each begin with sync byte 0x47. A lone 0x47 0x40 0x00
// prefix is extremely common in random disk data; require several aligned
// packets before accepting a carve (CA-008).
inline int validateMpegTs(const uint8_t* data, size_t size) {
    constexpr size_t kPacket = 188;
    constexpr int kPackets = 5;
    if (size < kPacket * kPackets) return 0;
    for (int i = 0; i < kPackets; ++i) {
        if (data[i * kPacket] != 0x47) return 0;
    }
    return 92;
}

} // namespace carver
} // namespace byteback
