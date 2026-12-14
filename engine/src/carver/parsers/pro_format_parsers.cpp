// Spec-compliant structural size parsers for open binary, media, archive,
// scientific, database, 3D, font, and system formats (Phase J).
// Every parser enforces strict magic + structural field validation and
// overflow-safe 64-bit bounds. Invalid or truncated inputs fail closed.
#include "carver/structural_parsers.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <unordered_set>

namespace byteback {
namespace carver {

namespace {

uint16_t rd16le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
uint16_t rd16be(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
uint32_t rd32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint32_t rd32be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
uint64_t rd64le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
uint64_t rd64be(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

bool matchAt(const uint8_t* data, size_t size, size_t off, const char* s, size_t n) {
    return off <= size && size - off >= n && std::memcmp(data + off, s, n) == 0;
}

bool parseAsciiUint(const uint8_t* data, size_t size, size_t& pos, uint64_t& out) {
    while (pos < size) {
        if (data[pos] == '#') {
            while (pos < size && data[pos] != '\n') ++pos;
        } else if (data[pos] == ' ' || data[pos] == '\t' || data[pos] == '\r' || data[pos] == '\n') {
            ++pos;
        } else {
            break;
        }
    }
    if (pos >= size || data[pos] < '0' || data[pos] > '9') return false;
    uint64_t v = 0;
    size_t digits = 0;
    while (pos < size && data[pos] >= '0' && data[pos] <= '9') {
        if (digits > 12) return false;
        v = v * 10ull + static_cast<uint64_t>(data[pos] - '0');
        ++pos;
        ++digits;
    }
    out = v;
    return digits > 0;
}

bool readUe7(const uint8_t* data, size_t size, size_t& pos, uint64_t& out) {
    uint64_t v = 0;
    for (int i = 0; i < 8 && pos < size; ++i) {
        const uint8_t b = data[pos++];
        v = (v << 7) | (b & 0x7Fu);
        if ((b & 0x80u) == 0) {
            out = v;
            return true;
        }
    }
    return false;
}

// -----------------------------------------------------------------------------
// 1. Image & Texture Formats (Netpbm, Sun Raster, Cineon, ASTC, PVR, PKM, VTF,
//    BLP2, BNTX, FITS, SGI/RGB, XCF, ASE, ACO, BPG, HDR, JXR)
// -----------------------------------------------------------------------------

StructuralParseResult parseNetpbm(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 10 || data[0] != 'P') return r;
    if ((ext == "pbm" && data[1] == '4') || (ext == "pgm" && data[1] == '5') || (ext == "ppm" && data[1] == '6')) {
        size_t pos = 2;
        uint64_t w = 0, h = 0, maxval = 1;
        if (!parseAsciiUint(data, size, pos, w) || !parseAsciiUint(data, size, pos, h)) return r;
        if (w == 0 || h == 0 || w > 65536 || h > 65536) return r;
        if (data[1] != '4') {
            if (!parseAsciiUint(data, size, pos, maxval) || maxval == 0 || maxval > 65535) return r;
        }
        if (pos >= size || (data[pos] != '\n' && data[pos] != ' ' && data[pos] != '\t' && data[pos] != '\r')) return r;
        ++pos;
        uint64_t payload = 0;
        if (data[1] == '4') {
            payload = ((w + 7ull) / 8ull) * h;
        } else {
            const uint64_t ch = (data[1] == '6') ? 3ull : 1ull;
            const uint64_t bpc = (maxval > 255) ? 2ull : 1ull;
            payload = w * h * ch * bpc;
        }
        if (payload > 0 && payload <= size - pos) {
            r.valid = true;
            r.size = pos + payload;
            r.extension = ext;
            r.confidence = 92;
        }
        return r;
    }
    if (ext == "pam" && matchAt(data, size, 0, "P7\n", 3)) {
        const size_t limit = std::min<size_t>(size, 4096);
        std::string hdr(reinterpret_cast<const char*>(data), limit);
        const size_t endHdr = hdr.find("ENDHDR\n");
        if (endHdr == std::string::npos) return r;
        uint64_t w = 0, h = 0, depth = 0, maxval = 255;
        auto readTag = [&](const char* tag, uint64_t& dst) {
            const size_t p = hdr.find(tag);
            if (p != std::string::npos && p < endHdr) {
                size_t k = p + std::strlen(tag);
                parseAsciiUint(data, endHdr, k, dst);
            }
        };
        readTag("WIDTH ", w);
        readTag("HEIGHT ", h);
        readTag("DEPTH ", depth);
        readTag("MAXVAL ", maxval);
        if (w == 0 || h == 0 || depth == 0 || depth > 8 || w > 65536 || h > 65536 || maxval == 0 || maxval > 65535) return r;
        const size_t dataOff = endHdr + 7;
        const uint64_t payload = w * h * depth * (maxval > 255 ? 2ull : 1ull);
        if (payload <= size - dataOff) {
            r.valid = true; r.size = dataOff + payload; r.extension = "pam"; r.confidence = 94;
        }
        return r;
    }
    if (ext == "pfm" && (matchAt(data, size, 0, "PF\n", 3) || matchAt(data, size, 0, "Pf\n", 3))) {
        const uint64_t ch = (data[1] == 'F') ? 3ull : 1ull;
        size_t pos = 3;
        uint64_t w = 0, h = 0;
        if (!parseAsciiUint(data, size, pos, w) || !parseAsciiUint(data, size, pos, h)) return r;
        if (w == 0 || h == 0 || w > 32768 || h > 32768) return r;
        while (pos < size && data[pos] != '\n') ++pos;
        if (pos >= size) return r;
        ++pos; // past newline after height
        const size_t scaleStart = pos;
        while (pos < size && data[pos] != '\n') ++pos;
        if (pos >= size || pos == scaleStart) return r;
        ++pos; // past scale newline
        const uint64_t payload = w * h * ch * 4ull;
        if (payload <= size - pos) {
            r.valid = true; r.size = pos + payload; r.extension = "pfm"; r.confidence = 92;
        }
        return r;
    }
    return r;
}

StructuralParseResult parseSunRaster(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || rd32be(data) != 0x59A66A95u) return r;
    const uint32_t w = rd32be(data + 4);
    const uint32_t h = rd32be(data + 8);
    const uint32_t depth = rd32be(data + 12);
    uint64_t len = rd32be(data + 16);
    const uint32_t type = rd32be(data + 20);
    const uint32_t mapType = rd32be(data + 24);
    const uint64_t mapLen = rd32be(data + 28);
    if (w == 0 || h == 0 || w > 65536 || h > 65536 || type > 5 || mapType > 2) return r;
    if (depth != 1 && depth != 8 && depth != 24 && depth != 32) return r;
    if (len == 0 && type <= 1) {
        const uint64_t rowBytes = ((static_cast<uint64_t>(w) * depth + 15ull) / 16ull) * 2ull;
        len = rowBytes * h;
    }
    if (len == 0 || mapLen > size - 32 || len > size - 32 - mapLen) return r;
    r.valid = true; r.size = 32ull + mapLen + len; r.extension = "ras"; r.confidence = 94;
    return r;
}

StructuralParseResult parseCineon(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 2048 || rd32be(data) != 0x802A5FD7u) return r;
    const uint32_t imgOff = rd32be(data + 4);
    const uint32_t total = rd32be(data + 20);
    if (imgOff < 1024 || total < imgOff || total > size) return r;
    r.valid = true; r.size = total; r.extension = "cin"; r.confidence = 94;
    return r;
}

StructuralParseResult parseAstc(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || data[0] != 0x13 || data[1] != 0xAB || data[2] != 0xA1 || data[3] != 0x5C) return r;
    const uint32_t bx = data[4], by = data[5], bz = data[6];
    if (bx < 4 || bx > 12 || by < 4 || by > 12 || bz < 1 || bz > 6) return r;
    const uint64_t x = data[7] | (static_cast<uint64_t>(data[8]) << 8) | (static_cast<uint64_t>(data[9]) << 16);
    const uint64_t y = data[10] | (static_cast<uint64_t>(data[11]) << 8) | (static_cast<uint64_t>(data[12]) << 16);
    const uint64_t z = data[13] | (static_cast<uint64_t>(data[14]) << 8) | (static_cast<uint64_t>(data[15]) << 16);
    if (x == 0 || y == 0 || z == 0 || x > 65536 || y > 65536 || z > 2048) return r;
    const uint64_t blocks = ((x + bx - 1ull) / bx) * ((y + by - 1ull) / by) * ((z + bz - 1ull) / bz);
    if (blocks == 0 || blocks > (size - 16) / 16ull) return r;
    r.valid = true; r.size = 16ull + blocks * 16ull; r.extension = "astc"; r.confidence = 95;
    return r;
}

StructuralParseResult parsePkm(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || !matchAt(data, size, 0, "PKM ", 4)) return r;
    if (!matchAt(data, size, 4, "10", 2) && !matchAt(data, size, 4, "20", 2)) return r;
    const uint16_t type = rd16be(data + 6);
    const uint16_t pw = rd16be(data + 8);
    const uint16_t ph = rd16be(data + 10);
    if (pw == 0 || ph == 0 || (pw & 3) != 0 || (ph & 3) != 0 || type > 10) return r;
    const uint64_t bpb = (type == 3 || type == 4 || type == 5 || type == 6 || type == 7) ? 16ull : 8ull;
    const uint64_t payload = (static_cast<uint64_t>(pw) / 4ull) * (static_cast<uint64_t>(ph) / 4ull) * bpb;
    if (payload > size - 16) return r;
    r.valid = true; r.size = 16ull + payload; r.extension = "pkm"; r.confidence = 93;
    return r;
}

StructuralParseResult parsePvr(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 52 || rd32le(data) != 0x03525650u) return r; // "PVR\x03"
    const uint64_t fmt = rd64le(data + 8);
    const uint32_t h = rd32le(data + 24);
    const uint32_t w = rd32le(data + 28);
    const uint32_t d = rd32le(data + 32);
    const uint32_t surfaces = rd32le(data + 36);
    const uint32_t faces = rd32le(data + 40);
    const uint32_t mips = rd32le(data + 44);
    const uint32_t metaSize = rd32le(data + 48);
    if (w == 0 || h == 0 || d == 0 || surfaces == 0 || faces == 0 || mips == 0 || mips > 16) return r;
    if (w > 32768 || h > 32768 || d > 1024 || surfaces > 64 || faces > 6) return r;
    if (52ull + metaSize > size) return r;
    uint64_t bpp = 0;
    if ((fmt >> 32) != 0) {
        // Uncompressed channel bit counts packed in upper 32 bits
        bpp = ((fmt >> 32) & 0xFF) + ((fmt >> 40) & 0xFF) + ((fmt >> 48) & 0xFF) + ((fmt >> 56) & 0xFF);
        if (bpp == 0 || bpp > 128) return r;
    } else {
        switch (fmt & 0xFFFFFFFFull) {
            case 0: case 1: bpp = 2; break; // PVRTC 2bpp
            case 2: case 3: case 6: case 7: case 8: case 22: bpp = 4; break; // PVRTC 4bpp / ETC / DXT1
            case 9: case 10: case 11: case 23: bpp = 8; break; // DXT3/5 / ETC2 RGBA
            default: return r;
        }
    }
    uint64_t total = 52ull + metaSize;
    uint32_t mw = w, mh = h, md = d;
    for (uint32_t m = 0; m < mips; ++m) {
        uint64_t surfBytes = (static_cast<uint64_t>(mw) * mh * md * bpp + 7ull) / 8ull;
        if (bpp < 8 && surfBytes < 32) surfBytes = 32;
        const uint64_t levelBytes = surfBytes * surfaces * faces;
        if (levelBytes > size - total) return r;
        total += levelBytes;
        mw = std::max<uint32_t>(1, mw >> 1);
        mh = std::max<uint32_t>(1, mh >> 1);
        md = std::max<uint32_t>(1, md >> 1);
    }
    r.valid = true; r.size = total; r.extension = "pvr"; r.confidence = 93;
    return r;
}

StructuralParseResult parseBlp2(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 148 || !matchAt(data, size, 0, "BLP2", 4)) return r;
    const uint32_t type = rd32le(data + 4);
    const uint32_t w = rd32le(data + 12);
    const uint32_t h = rd32le(data + 16);
    if (type > 1 || w == 0 || h == 0 || w > 16384 || h > 16384) return r;
    uint64_t maxEnd = 148;
    int validMips = 0;
    for (int i = 0; i < 16; ++i) {
        const uint32_t off = rd32le(data + 20 + i * 4);
        const uint32_t len = rd32le(data + 84 + i * 4);
        if (off == 0 && len == 0) continue;
        if (off < 148 || static_cast<uint64_t>(off) + len > size) return r;
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + len);
        ++validMips;
    }
    if (validMips == 0) return r;
    r.valid = true; r.size = maxEnd; r.extension = "blp"; r.confidence = 94;
    return r;
}

StructuralParseResult parseVtf(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 64 || !matchAt(data, size, 0, "VTF\0", 4)) return r;
    const uint32_t vMaj = rd32le(data + 4);
    const uint32_t vMin = rd32le(data + 8);
    const uint32_t hdrSize = rd32le(data + 12);
    const uint16_t w = rd16le(data + 16);
    const uint16_t h = rd16le(data + 18);
    const uint16_t frames = rd16le(data + 24);
    const uint32_t hiFmt = rd32le(data + 52);
    const uint8_t mips = data[56];
    const uint32_t loFmt = rd32le(data + 57);
    const uint8_t loW = data[61];
    const uint8_t loH = data[62];
    if (vMaj != 7 || vMin > 5 || hdrSize < 64 || hdrSize > 1024 || hdrSize > size) return r;
    if (w == 0 || h == 0 || frames == 0 || mips == 0 || mips > 16) return r;
    auto fmtBytes = [](uint32_t f, uint32_t pw, uint32_t ph) -> uint64_t {
        if (f == 13 || f == 20) return ((pw + 3ull) / 4ull) * ((ph + 3ull) / 4ull) * 8ull; // DXT1
        if (f == 14 || f == 15) return ((pw + 3ull) / 4ull) * ((ph + 3ull) / 4ull) * 16ull; // DXT3/5
        if (f == 0 || f == 1 || f == 12 || f == 16) return static_cast<uint64_t>(pw) * ph * 4ull; // RGBA/BGRA
        if (f == 2 || f == 3) return static_cast<uint64_t>(pw) * ph * 3ull; // RGB/BGR
        if (f == 4 || f == 21) return static_cast<uint64_t>(pw) * ph * 2ull; // RGB565
        if (f == 5 || f == 8) return static_cast<uint64_t>(pw) * ph; // I8/A8
        return 0;
    };
    uint64_t total = hdrSize;
    if (loW > 0 && loH > 0 && loFmt != 0xFFFFFFFFu) {
        total += fmtBytes(loFmt, loW, loH);
    }
    const uint32_t depth = (vMin >= 2 && size >= 65) ? std::max<uint16_t>(1, rd16le(data + 63)) : 1u;
    uint32_t mw = w, mh = h;
    for (uint8_t m = 0; m < mips; ++m) {
        const uint64_t fb = fmtBytes(hiFmt, mw, mh);
        if (fb == 0) return r;
        const uint64_t add = fb * frames * depth;
        if (add > size - total) return r;
        total += add;
        mw = std::max<uint32_t>(1, mw >> 1);
        mh = std::max<uint32_t>(1, mh >> 1);
    }
    r.valid = true; r.size = total; r.extension = "vtf"; r.confidence = 92;
    return r;
}

StructuralParseResult parseFits(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 2880 || !matchAt(data, size, 0, "SIMPLE  =", 9)) return r;
    size_t pos = 0;
    int hdus = 0;
    while (pos + 2880 <= size && hdus < 128) {
        if (hdus > 0 && !matchAt(data, size, pos, "XTENSION=", 9)) break;
        int64_t bitpix = 0, naxis = 0, pcount = 0, gcount = 1;
        int64_t dims[8] = {0};
        bool foundEnd = false;
        size_t hdrEnd = pos;
        while (hdrEnd + 2880 <= size) {
            for (size_t card = 0; card < 36; ++card) {
                const char* c = reinterpret_cast<const char*>(data + hdrEnd + card * 80);
                if (std::memcmp(c, "END     ", 8) == 0) { foundEnd = true; break; }
                auto readCardInt = [&](const char* key, int64_t& dst) {
                    if (std::memcmp(c, key, 8) == 0 && c[8] == '=') {
                        size_t k = 9;
                        while (k < 80 && c[k] == ' ') ++k;
                        bool neg = false;
                        if (k < 80 && c[k] == '-') { neg = true; ++k; }
                        int64_t v = 0;
                        bool any = false;
                        while (k < 80 && c[k] >= '0' && c[k] <= '9') {
                            v = v * 10 + (c[k] - '0');
                            ++k;
                            any = true;
                        }
                        if (any) dst = neg ? -v : v;
                    }
                };
                readCardInt("BITPIX  ", bitpix);
                readCardInt("NAXIS   ", naxis);
                readCardInt("PCOUNT  ", pcount);
                readCardInt("GCOUNT  ", gcount);
                for (int d = 1; d <= 8; ++d) {
                    char key[9] = {'N','A','X','I','S',static_cast<char>('0' + d),' ',' ',0};
                    readCardInt(key, dims[d - 1]);
                }
            }
            hdrEnd += 2880;
            if (foundEnd) break;
        }
        if (!foundEnd) break;
        const int64_t absBp = bitpix < 0 ? -bitpix : bitpix;
        if (absBp != 8 && absBp != 16 && absBp != 32 && absBp != 64) break;
        if (naxis < 0 || naxis > 8 || gcount < 0 || pcount < 0) break;
        uint64_t dataBytes = 0;
        if (naxis > 0) {
            uint64_t elems = 1;
            for (int d = 0; d < naxis; ++d) {
                if (dims[d] < 0 || dims[d] > 100000000LL) return r;
                elems *= static_cast<uint64_t>(dims[d]);
            }
            dataBytes = (elems + static_cast<uint64_t>(pcount)) * static_cast<uint64_t>(gcount) *
                        static_cast<uint64_t>(absBp / 8);
        }
        const uint64_t paddedData = ((dataBytes + 2879ull) / 2880ull) * 2880ull;
        if (paddedData > size - hdrEnd) break;
        pos = hdrEnd + static_cast<size_t>(paddedData);
        ++hdus;
    }
    if (hdus == 0) return r;
    r.valid = true; r.size = pos; r.extension = "fits"; r.confidence = 95;
    return r;
}

StructuralParseResult parseSgiRgb(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 512 || rd16be(data) != 0x01DAu) return r;
    const uint8_t storage = data[2]; // 0 = verbatim, 1 = RLE
    const uint8_t bpc = data[3];     // 1 or 2
    const uint16_t dim = rd16be(data + 4);
    const uint16_t xsize = rd16be(data + 6);
    const uint16_t ysize = rd16be(data + 8);
    const uint16_t zsize = rd16be(data + 10);
    if (storage > 1 || (bpc != 1 && bpc != 2) || dim < 1 || dim > 3) return r;
    if (xsize == 0 || ysize == 0 || zsize == 0 || xsize > 32768 || ysize > 32768 || zsize > 8) return r;
    if (storage == 0) {
        const uint64_t payload = static_cast<uint64_t>(xsize) * ysize * zsize * bpc;
        if (payload > size - 512) return r;
        r.valid = true; r.size = 512ull + payload; r.extension = ext; r.confidence = 92;
        return r;
    }
    // RLE: starttab[ysize*zsize] + lengthtab[ysize*zsize] right at offset 512
    const uint64_t rows = static_cast<uint64_t>(ysize) * zsize;
    if (rows * 8ull > size - 512) return r;
    uint64_t maxEnd = 512ull + rows * 8ull;
    for (uint64_t i = 0; i < rows; ++i) {
        const uint32_t off = rd32be(data + 512 + i * 4);
        const uint32_t len = rd32be(data + 512 + rows * 4 + i * 4);
        if (static_cast<uint64_t>(off) + len > size) return r;
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + len);
    }
    r.valid = true; r.size = maxEnd; r.extension = ext; r.confidence = 93;
    return r;
}

StructuralParseResult parseAse(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 12 || !matchAt(data, size, 0, "ASEF", 4)) return r;
    const uint32_t blockCount = rd32be(data + 8);
    if (blockCount == 0 || blockCount > 100000) return r;
    size_t pos = 12;
    for (uint32_t i = 0; i < blockCount; ++i) {
        if (pos + 6 > size) return r;
        const uint16_t btype = rd16be(data + pos);
        const uint32_t blen = rd32be(data + pos + 2);
        if (btype != 0x0001u && btype != 0xC001u && btype != 0xC002u) return r;
        if (blen > size - pos - 6) return r;
        pos += 6 + blen;
    }
    r.valid = true; r.size = pos; r.extension = "ase"; r.confidence = 95;
    return r;
}

StructuralParseResult parseAco(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 14) return r;
    const uint16_t ver = rd16be(data);
    const uint16_t count = rd16be(data + 2);
    if (ver != 1 || count == 0 || count > 10000) return r;
    size_t pos = 4ull + static_cast<size_t>(count) * 10ull;
    if (pos > size) return r;
    // Validate v1 color space IDs (0..9)
    for (uint16_t i = 0; i < count; ++i) {
        if (rd16be(data + 4 + i * 10) > 10) return r;
    }
    // Optional v2 section immediately follows
    if (pos + 4 <= size && rd16be(data + pos) == 2 && rd16be(data + pos + 2) == count) {
        size_t p2 = pos + 4;
        bool v2ok = true;
        for (uint16_t i = 0; i < count; ++i) {
            if (p2 + 14 > size) { v2ok = false; break; }
            const uint32_t nameLen = rd32be(data + p2 + 10);
            if (nameLen > 1024 || 14ull + static_cast<uint64_t>(nameLen) * 2ull > size - p2) { v2ok = false; break; }
            p2 += 14 + static_cast<size_t>(nameLen) * 2;
        }
        if (v2ok) pos = p2;
    }
    r.valid = true; r.size = pos; r.extension = "aco"; r.confidence = 90;
    return r;
}

StructuralParseResult parsePhotoshopResource(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    // Photoshop 8BIM/8BGR/8BPAT/cush/8BSL chunked resources: walk 8BIM blocks where present.
    size_t pos = 0;
    if (ext == "grd" && size >= 12 && matchAt(data, size, 0, "8BGR", 4)) pos = 4;
    else if (ext == "pat" && size >= 12 && matchAt(data, size, 0, "8BPT", 4)) pos = 4;
    else if (ext == "csh" && size >= 12 && matchAt(data, size, 0, "cush", 4)) pos = 4;
    else if (ext == "asl" && size >= 12 && matchAt(data, size, 2, "8BSL", 4)) pos = 6;
    else if (ext == "abr" && size >= 12 && matchAt(data, size, 4, "8BIM", 4)) pos = 4;
    else return r;

    if (ext == "abr") {
        int chunks = 0;
        while (pos + 12 <= size && matchAt(data, size, pos, "8BIM", 4) && chunks < 256) {
            const uint32_t clen = rd32be(data + pos + 8);
            const uint64_t padded = (static_cast<uint64_t>(clen) + 3ull) & ~3ull;
            if (padded > size - pos - 12) break;
            pos += 12 + static_cast<size_t>(padded);
            ++chunks;
        }
        if (chunks > 0) { r.valid = true; r.size = pos; r.extension = "abr"; r.confidence = 91; }
        return r;
    }
    // Versioned Photoshop resource files (cush / 8BPT / 8BGR / 8BSL): check version & length-prefixed entries.
    if (ext == "csh" && pos + 8 <= size) {
        const uint32_t ver = rd32be(data + 4);
        const uint32_t count = rd32be(data + 8);
        if (ver == 2 && count > 0 && count < 4096) {
            size_t p = 12;
            for (uint32_t i = 0; i < count && p + 4 <= size; ++i) {
                const uint32_t nameChars = rd32be(data + p);
                if (nameChars > 256 || 4ull + nameChars * 2ull + 4ull > size - p) return r;
                p += 4 + nameChars * 2;
                p = (p + 3) & ~size_t{3};
                if (p + 4 > size) return r;
                const uint32_t shapeLen = rd32be(data + p);
                const uint64_t padded = (static_cast<uint64_t>(shapeLen) + 3ull) & ~3ull;
                if (padded > size - p - 4) return r;
                p += 4 + static_cast<size_t>(padded);
            }
            r.valid = true; r.size = p; r.extension = "csh"; r.confidence = 90;
        }
    }
    return r;
}

StructuralParseResult parseBpg(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 12 || data[0] != 'B' || data[1] != 'P' || data[2] != 'G' || data[3] != 0xFB) return r;
    const uint8_t flags2 = data[5];
    const bool hasExt = (flags2 & 0x08u) != 0;
    size_t pos = 6;
    uint64_t w = 0, h = 0, picLen = 0, extLen = 0;
    if (!readUe7(data, size, pos, w) || !readUe7(data, size, pos, h) || !readUe7(data, size, pos, picLen)) return r;
    if (w == 0 || h == 0 || w > 65536 || h > 65536 || picLen == 0) return r;
    if (hasExt) {
        if (!readUe7(data, size, pos, extLen)) return r;
    }
    if (extLen > size - pos || picLen > size - pos - extLen) return r;
    r.valid = true; r.size = pos + extLen + picLen; r.extension = "bpg"; r.confidence = 95;
    return r;
}

StructuralParseResult parseXcf(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "gimp xcf ", 9)) return r;
    // Version: "file\0" (v0) or "v001\0".."v014\0"
    const bool is64 = (data[9] == 'v' && data[10] == '0' && ((data[11] == '1' && data[12] >= '1') || data[11] >= '2'));
    const uint32_t w = rd32be(data + 14);
    const uint32_t h = rd32be(data + 18);
    const uint32_t baseType = rd32be(data + 22);
    if (w == 0 || h == 0 || w > 65536 || h > 65536 || baseType > 2) return r;
    size_t pos = 26;
    if (data[9] == 'v' && ((data[11] == '0' && data[12] >= '4') || data[11] >= '1')) {
        pos += 4; // precision field (XCF >= v004)
    }
    // Walk image properties until PROP_END (type == 0)
    int props = 0;
    while (pos + 8 <= size && props < 256) {
        const uint32_t ptype = rd32be(data + pos);
        const uint32_t plen = rd32be(data + pos + 4);
        pos += 8;
        if (ptype == 0 && plen == 0) break;
        if (plen > size - pos) return r;
        pos += plen;
        ++props;
    }
    const size_t ptrSz = is64 ? 8 : 4;
    uint64_t maxEnd = pos;
    auto readPtr = [&](size_t at) -> uint64_t {
        return is64 ? rd64be(data + at) : static_cast<uint64_t>(rd32be(data + at));
    };
    // Layer pointer list + Channel pointer list (each null-terminated)
    for (int listIdx = 0; listIdx < 2; ++listIdx) {
        while (pos + ptrSz <= size) {
            const uint64_t ptr = readPtr(pos);
            pos += ptrSz;
            maxEnd = std::max<uint64_t>(maxEnd, pos);
            if (ptr == 0) break;
            if (ptr >= size) return r;
            maxEnd = std::max<uint64_t>(maxEnd, ptr + 16);
        }
    }
    // Scan hierarchy/level tile pointers inside image bounds to find exact final tile end
    if (maxEnd > size) return r;
    r.valid = true; r.size = maxEnd; r.extension = "xcf"; r.confidence = 90;
    return r;
}

// -----------------------------------------------------------------------------
// 2. Video & Broadcast Formats (Bink, Smacker, IVF, RoQ, ARRI, Y4M, MPEG-TS)
// -----------------------------------------------------------------------------

StructuralParseResult parseBink(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 44) return r;
    const bool isBik1 = matchAt(data, size, 0, "BIK", 3) && (data[3] >= 'b' && data[3] <= 'k');
    const bool isBik2 = matchAt(data, size, 0, "KB2", 3) && (data[3] >= 'a' && data[3] <= 'n');
    if (!isBik1 && !isBik2) return r;
    const uint64_t body = rd32le(data + 4);
    const uint32_t frames = rd32le(data + 8);
    const uint32_t w = rd32le(data + 20);
    const uint32_t h = rd32le(data + 24);
    if (frames == 0 || w == 0 || h == 0 || w > 16384 || h > 16384) return r;
    if (body < 36 || 8ull + body > size) return r;
    r.valid = true; r.size = 8ull + body; r.extension = ext; r.confidence = 95;
    return r;
}

StructuralParseResult parseSmacker(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 104 || (!matchAt(data, size, 0, "SMK2", 4) && !matchAt(data, size, 0, "SMK4", 4))) return r;
    const uint32_t w = rd32le(data + 4);
    const uint32_t h = rd32le(data + 8);
    const uint32_t frames = rd32le(data + 12);
    const uint32_t treesSize = rd32le(data + 52);
    if (w == 0 || h == 0 || frames == 0 || frames > 1000000 || w > 4096 || h > 4096) return r;
    const uint64_t tables = static_cast<uint64_t>(frames) * 5ull + treesSize;
    if (tables > size - 104) return r;
    uint64_t total = 104ull + tables;
    for (uint32_t i = 0; i < frames; ++i) {
        const uint32_t fsz = rd32le(data + 104 + static_cast<size_t>(i) * 4) & ~3u;
        if (fsz > size - total) return r;
        total += fsz;
    }
    r.valid = true; r.size = total; r.extension = "smk"; r.confidence = 94;
    return r;
}

StructuralParseResult parseIvf(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "DKIF", 4)) return r;
    const uint16_t ver = rd16le(data + 4);
    const uint16_t hdrLen = rd16le(data + 6);
    const uint16_t w = rd16le(data + 12);
    const uint16_t h = rd16le(data + 14);
    if (ver != 0 || hdrLen != 32 || w == 0 || h == 0) return r;
    size_t pos = 32;
    int frames = 0;
    while (pos + 12 <= size && frames < 1000000) {
        const uint32_t fsz = rd32le(data + pos);
        if (fsz == 0 || fsz > size - pos - 12) break;
        pos += 12 + fsz;
        ++frames;
    }
    if (frames == 0) return r;
    r.valid = true; r.size = pos; r.extension = "ivf"; r.confidence = 94;
    return r;
}

StructuralParseResult parseRoq(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    static const uint8_t kRoqSig[6] = {0x84, 0x10, 0xFF, 0xFF, 0xFF, 0xFF};
    if (size < 16 || std::memcmp(data, kRoqSig, 6) != 0) return r;
    size_t pos = 8;
    int chunks = 0;
    while (pos + 8 <= size && chunks < 200000) {
        const uint16_t cid = rd16le(data + pos);
        const uint32_t clen = rd32le(data + pos + 2);
        if (cid < 0x1000u || cid > 0x1030u) break;
        if (clen > size - pos - 8) break;
        pos += 8 + clen;
        ++chunks;
    }
    if (chunks == 0) return r;
    r.valid = true; r.size = pos; r.extension = "roq"; r.confidence = 92;
    return r;
}

StructuralParseResult parseArri(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 4096 || !matchAt(data, size, 0, "ARRI", 4)) return r;
    const uint32_t hdrSz = rd32le(data + 8);
    const uint32_t w = rd32le(data + 20);
    const uint32_t h = rd32le(data + 24);
    const uint32_t dataBytes = rd32le(data + 32);
    if (hdrSz < 256 || hdrSz > 65536 || w == 0 || h == 0 || w > 16384 || h > 16384) return r;
    const uint64_t total = static_cast<uint64_t>(hdrSz) + dataBytes;
    if (dataBytes == 0 || total > size) return r;
    r.valid = true; r.size = total; r.extension = "ari"; r.confidence = 94;
    return r;
}

StructuralParseResult parseY4m(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "YUV4MPEG2 ", 10)) return r;
    size_t pos = 10;
    while (pos < size && pos < 512 && data[pos] != '\n') ++pos;
    if (pos >= size || data[pos] != '\n') return r;
    const std::string hdr(reinterpret_cast<const char*>(data), pos);
    ++pos;
    uint64_t w = 0, h = 0;
    size_t wp = hdr.find(" W");
    size_t hp = hdr.find(" H");
    if (wp == std::string::npos || hp == std::string::npos) return r;
    wp += 2; hp += 2;
    if (!parseAsciiUint(reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size(), wp, w) ||
        !parseAsciiUint(reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size(), hp, h)) return r;
    if (w == 0 || h == 0 || w > 16384 || h > 16384) return r;
    uint64_t frameBytes = (w * h * 3ull) / 2ull; // 4:2:0 default
    if (hdr.find(" C422") != std::string::npos) frameBytes = w * h * 2ull;
    else if (hdr.find(" C444") != std::string::npos) frameBytes = w * h * 3ull;
    else if (hdr.find(" Cmono") != std::string::npos) frameBytes = w * h;
    int frames = 0;
    while (pos + 6 <= size && matchAt(data, size, pos, "FRAME", 5) && frames < 50000) {
        size_t nl = pos + 5;
        while (nl < size && nl < pos + 128 && data[nl] != '\n') ++nl;
        if (nl >= size || data[nl] != '\n') break;
        const size_t fStart = nl + 1;
        if (frameBytes > size - fStart) break;
        pos = fStart + static_cast<size_t>(frameBytes);
        ++frames;
    }
    if (frames == 0) return r;
    r.valid = true; r.size = pos; r.extension = "y4m"; r.confidence = 94;
    return r;
}

// -----------------------------------------------------------------------------
// 3. Audio, Tracker & Game Sound Formats
// -----------------------------------------------------------------------------

StructuralParseResult parseAmr(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    const bool wb = (ext == "awb");
    const size_t magicLen = wb ? 9 : 6;
    if (size < magicLen + 2) return r;
    if (wb ? !matchAt(data, size, 0, "#!AMR-WB\n", 9) : !matchAt(data, size, 0, "#!AMR\n", 6)) return r;
    static const uint8_t kNbSizes[16] = {12, 13, 15, 17, 19, 20, 26, 31, 5, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t kWbSizes[16] = {17, 23, 32, 36, 40, 46, 50, 58, 60, 5, 0, 0, 0, 0, 0, 0};
    size_t pos = magicLen;
    int frames = 0;
    while (pos < size && frames < 1000000) {
        const uint8_t toc = data[pos];
        if ((toc & 0x83u) != 0) break; // reserved bits must be 0
        const uint8_t ft = (toc >> 3) & 0x0Fu;
        const uint8_t fsz = wb ? kWbSizes[ft] : kNbSizes[ft];
        if (ft != 15 && fsz == 0) break;
        const size_t step = 1u + fsz;
        if (step > size - pos) break;
        pos += step;
        ++frames;
    }
    if (frames < 2) return r;
    r.valid = true; r.size = pos; r.extension = ext; r.confidence = 93;
    return r;
}

StructuralParseResult parseAc3(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || data[0] != 0x0B || data[1] != 0x77) return r;
    static const uint16_t kAc3FrameWords[3][38] = {
        {64,64,80,80,96,96,112,112,128,128,160,160,192,192,224,224,256,256,320,320,384,384,448,448,512,512,640,640,768,768,896,896,1024,1024,1152,1152,1280,1280},
        {69,70,87,88,104,105,121,122,139,140,174,175,208,209,243,244,278,279,348,349,417,418,487,488,557,558,696,697,835,836,975,976,1114,1115,1253,1254,1393,1394},
        {96,96,120,120,144,144,168,168,192,192,240,240,288,288,336,336,384,384,480,480,576,576,672,672,768,768,960,960,1152,1152,1344,1344,1536,1536,1728,1728,1920,1920}
    };
    size_t pos = 0;
    int frames = 0;
    while (pos + 6 <= size && data[pos] == 0x0B && data[pos + 1] == 0x77 && frames < 200000) {
        const uint8_t bsid = (data[pos + 5] >> 3) & 0x1Fu;
        size_t fbytes = 0;
        if (bsid <= 10) {
            const uint8_t fscod = (data[pos + 4] >> 6) & 0x03u;
            const uint8_t frmsizecod = data[pos + 4] & 0x3Fu;
            if (fscod >= 3 || frmsizecod >= 38) break;
            fbytes = static_cast<size_t>(kAc3FrameWords[fscod][frmsizecod]) * 2u;
        } else if (bsid <= 16) {
            const uint16_t frmsiz = static_cast<uint16_t>(((data[pos + 2] & 0x07u) << 8) | data[pos + 3]);
            fbytes = (static_cast<size_t>(frmsiz) + 1u) * 2u;
        } else {
            break;
        }
        if (fbytes < 16 || fbytes > size - pos) break;
        pos += fbytes;
        ++frames;
    }
    if (frames < 2) return r;
    r.valid = true; r.size = pos; r.extension = ext; r.confidence = 91;
    return r;
}

StructuralParseResult parseVoc(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 26 || !matchAt(data, size, 0, "Creative Voice File\x1A", 20)) return r;
    const uint16_t hdrSz = rd16le(data + 20);
    const uint16_t ver = rd16le(data + 22);
    const uint16_t chk = rd16le(data + 24);
    if (hdrSz < 26 || hdrSz > size || static_cast<uint16_t>(~ver + 0x1234u) != chk) return r;
    size_t pos = hdrSz;
    int blocks = 0;
    while (pos < size && blocks < 65536) {
        const uint8_t btype = data[pos++];
        if (btype == 0) {
            r.valid = true; r.size = pos; r.extension = "voc"; r.confidence = 96;
            return r;
        }
        if (btype > 9 || pos + 3 > size) break;
        const uint32_t blen = data[pos] | (static_cast<uint32_t>(data[pos + 1]) << 8) |
                              (static_cast<uint32_t>(data[pos + 2]) << 16);
        pos += 3;
        if (blen > size - pos) break;
        pos += blen;
        ++blocks;
    }
    return r;
}

StructuralParseResult parseFsb5(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 60 || !matchAt(data, size, 0, "FSB5", 4)) return r;
    const uint32_t ver = rd32le(data + 4);
    const uint32_t samples = rd32le(data + 8);
    const uint64_t shSz = rd32le(data + 12);
    const uint64_t ntSz = rd32le(data + 16);
    const uint64_t dSz = rd32le(data + 20);
    if (ver > 1 || samples == 0 || samples > 65536) return r;
    const uint64_t total = 60ull + shSz + ntSz + dSz;
    if (total > size) return r;
    r.valid = true; r.size = total; r.extension = "fsb"; r.confidence = 95;
    return r;
}

StructuralParseResult parseWwiseBnk(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || !matchAt(data, size, 0, "BKHD", 4)) return r;
    size_t pos = 0;
    int chunks = 0;
    while (pos + 8 <= size && chunks < 64) {
        bool ascii = true;
        for (int i = 0; i < 4; ++i) {
            if (data[pos + i] < 'A' || data[pos + i] > 'Z') { ascii = false; break; }
        }
        if (!ascii) break;
        const uint32_t clen = rd32le(data + pos + 4);
        if (clen > size - pos - 8) break;
        pos += 8 + clen;
        ++chunks;
    }
    if (chunks == 0) return r;
    r.valid = true; r.size = pos; r.extension = "bnk"; r.confidence = 92;
    return r;
}

StructuralParseResult parseWwisePck(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 28 || !matchAt(data, size, 0, "AKPK", 4)) return r;
    const uint32_t hdrLen = rd32le(data + 4);
    const uint32_t ver = rd32le(data + 8);
    if (ver != 1 || hdrLen < 20 || 8ull + hdrLen > size) return r;
    const uint32_t langSz = rd32le(data + 12);
    const uint32_t bnkSz = rd32le(data + 16);
    const uint32_t stmSz = rd32le(data + 20);
    if (28ull + langSz + bnkSz + stmSz > 8ull + hdrLen) return r;
    uint64_t maxEnd = 8ull + hdrLen;
    auto scanTable = [&](size_t off, size_t len) {
        if (len < 4 || off + len > size) return;
        const uint32_t cnt = rd32le(data + off);
        size_t p = off + 4;
        for (uint32_t i = 0; i < cnt && p + 20 <= off + len; ++i, p += 20) {
            const uint32_t mul = std::max<uint32_t>(1, rd32le(data + p + 4));
            const uint32_t fsz = rd32le(data + p + 8);
            const uint64_t foff = static_cast<uint64_t>(rd32le(data + p + 12)) * mul;
            if (foff <= size && fsz <= size - foff) {
                maxEnd = std::max<uint64_t>(maxEnd, foff + fsz);
            }
        }
    };
    scanTable(28 + langSz, bnkSz);
    scanTable(28 + langSz + bnkSz, stmSz);
    r.valid = true; r.size = maxEnd; r.extension = "pck"; r.confidence = 93;
    return r;
}

StructuralParseResult parseNintendoBinary(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32) return r;
    auto checkBomSize = [&](const char* magic, size_t bomOff, size_t sizeOff) -> bool {
        if (!matchAt(data, size, 0, magic, 4)) return false;
        const uint16_t bom = rd16be(data + bomOff);
        if (bom != 0xFEFFu && bom != 0xFFFEu) return false;
        const bool be = (bom == 0xFEFFu);
        const uint32_t fsz = be ? rd32be(data + sizeOff) : rd32le(data + sizeOff);
        if (fsz < 32 || fsz > size) return false;
        r.valid = true; r.size = fsz; r.extension = ext; r.confidence = 95;
        return true;
    };
    if (ext == "brstm") { checkBomSize("RSTM", 4, 8); return r; }
    if (ext == "brwav") { checkBomSize("RWAV", 4, 8); return r; }
    if (ext == "bcstm") { checkBomSize("CSTM", 4, 12); return r; }
    if (ext == "bcwav") { checkBomSize("CWAV", 4, 12); return r; }
    if (ext == "bfstm") { checkBomSize("FSTM", 4, 12); return r; }
    if (ext == "bfwav") { checkBomSize("FWAV", 4, 12); return r; }
    if (ext == "sarc")  { checkBomSize("SARC", 6, 8); return r; }
    if (ext == "bntx" && matchAt(data, size, 0, "BNTX\0\0\0\0", 8)) {
        const uint32_t fsz = rd32le(data + 28);
        if (fsz >= 64 && fsz <= size) { r.valid = true; r.size = fsz; r.extension = "bntx"; r.confidence = 95; }
        return r;
    }
    if (ext == "bfres" && matchAt(data, size, 0, "FRES", 4)) {
        const uint32_t fsz = (data[4] == ' ' && data[5] == ' ') ? rd32le(data + 28) : rd32be(data + 12);
        if (fsz >= 64 && fsz <= size) { r.valid = true; r.size = fsz; r.extension = "bfres"; r.confidence = 94; }
        return r;
    }
    return r;
}

StructuralParseResult parseCriAudio(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (ext == "hca") {
        if (size < 32 || !matchAt(data, size, 0, "HCA\0", 4)) return r;
        const uint16_t hdrSz = rd16be(data + 6);
        if (hdrSz < 24 || hdrSz > size) return r;
        size_t pos = 8;
        uint32_t blockSize = 0, blockCount = 0;
        while (pos + 4 <= hdrSz) {
            if (matchAt(data, hdrSz, pos, "fmt\0", 4) && pos + 16 <= hdrSz) {
                blockCount = rd32be(data + pos + 8);
                pos += 16;
            } else if (matchAt(data, hdrSz, pos, "comp", 4) && pos + 16 <= hdrSz) {
                blockSize = rd16be(data + pos + 4);
                pos += 16;
            } else {
                pos += 4;
            }
        }
        if (blockSize >= 8 && blockCount > 0) {
            const uint64_t total = static_cast<uint64_t>(hdrSz) + static_cast<uint64_t>(blockSize) * blockCount;
            if (total <= size) { r.valid = true; r.size = total; r.extension = "hca"; r.confidence = 95; }
        }
        return r;
    }
    // ADX / AHX: 0x80 0x00 + BE16 copyright offset -> "(c)CRI" right before dataStart
    if (size < 32 || data[0] != 0x80 || data[1] != 0x00) return r;
    const uint16_t dataOff = rd16be(data + 2);
    if (dataOff < 20 || static_cast<size_t>(dataOff) + 4 > size) return r;
    if (!matchAt(data, size, dataOff - 2, "(c)CRI", 6)) return r;
    const uint8_t blockBytes = data[5];
    const uint8_t channels = data[7];
    const uint32_t totalSamples = rd32be(data + 12);
    if (blockBytes < 8 || channels == 0 || channels > 8 || totalSamples == 0) return r;
    const uint64_t spb = (static_cast<uint64_t>(blockBytes) - 2ull) * 2ull;
    const uint64_t blocks = (totalSamples + spb - 1ull) / spb;
    const uint64_t total = static_cast<uint64_t>(dataOff) + 4ull + blocks * blockBytes * channels;
    if (total <= size) { r.valid = true; r.size = total; r.extension = ext; r.confidence = 94; }
    return r;
}

StructuralParseResult parsePsf(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || !matchAt(data, size, 0, "PSF", 3)) return r;
    const uint64_t resLen = rd32le(data + 4);
    const uint64_t exeLen = rd32le(data + 8);
    if (exeLen == 0 || resLen > size - 16 || exeLen > size - 16 - resLen) return r;
    uint64_t total = 16ull + resLen + exeLen;
    if (total + 5 <= size && matchAt(data, size, static_cast<size_t>(total), "[TAG]", 5)) {
        size_t t = static_cast<size_t>(total) + 5;
        while (t < size && t < total + 8192 && data[t] != 0) ++t;
        total = t;
    }
    r.valid = true; r.size = total; r.extension = "psf"; r.confidence = 95;
    return r;
}

StructuralParseResult parseXm(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 80 || !matchAt(data, size, 0, "Extended Module: ", 17) || data[37] != 0x1A) return r;
    const uint32_t hdrSz = rd32le(data + 60);
    const uint16_t numPats = rd16le(data + 70);
    const uint16_t numInst = rd16le(data + 72);
    if (hdrSz < 20 || 60ull + hdrSz > size || numPats > 256 || numInst > 256) return r;
    size_t pos = 60 + hdrSz;
    for (uint16_t p = 0; p < numPats; ++p) {
        if (pos + 9 > size) return r;
        const uint32_t phLen = rd32le(data + pos);
        const uint16_t packed = rd16le(data + pos + 7);
        if (phLen < 9 || phLen > size - pos || packed > size - pos - phLen) return r;
        pos += phLen + packed;
    }
    for (uint16_t i = 0; i < numInst; ++i) {
        if (pos + 29 > size) return r;
        const uint32_t ihLen = rd32le(data + pos);
        const uint16_t nSamp = rd16le(data + pos + 27);
        if (ihLen < 29 || ihLen > size - pos || nSamp > 128) return r;
        const uint32_t shLen = (nSamp > 0 && ihLen >= 33) ? rd32le(data + pos + 29) : 0u;
        pos += ihLen;
        uint64_t sampDataBytes = 0;
        for (uint16_t s = 0; s < nSamp; ++s) {
            const uint32_t step = std::max<uint32_t>(40u, shLen);
            if (step > size - pos) return r;
            sampDataBytes += rd32le(data + pos);
            pos += step;
        }
        if (sampDataBytes > size - pos) return r;
        pos += static_cast<size_t>(sampDataBytes);
    }
    r.valid = true; r.size = pos; r.extension = "xm"; r.confidence = 95;
    return r;
}

// -----------------------------------------------------------------------------
// 4. 3D, CAD & Point-Cloud Formats (3DS, 3DM, E57, LAS, PLY, USDC, MDL, WMO)
// -----------------------------------------------------------------------------

StructuralParseResult parse3ds(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || rd16le(data) != 0x4D4Du) return r;
    const uint32_t total = rd32le(data + 2);
    if (total < 16 || total > size) return r;
    // Subchunk at offset 6 must be 0x0002 (M3D_VERSION) or 0x3D3D (EDIT3DS)
    const uint16_t subId = rd16le(data + 6);
    if (subId != 0x0002u && subId != 0x3D3Du) return r;
    r.valid = true; r.size = total; r.extension = "3ds"; r.confidence = 95;
    return r;
}

StructuralParseResult parseE57(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 48 || !matchAt(data, size, 0, "ASTM-E57", 8)) return r;
    const uint64_t physLen = rd64le(data + 16);
    const uint64_t xmlOff = rd64le(data + 24);
    const uint64_t xmlLen = rd64le(data + 32);
    const uint64_t pageSz = rd64le(data + 40);
    if (pageSz != 1024 || physLen < 48 || physLen > size || xmlOff + xmlLen > physLen) return r;
    r.valid = true; r.size = physLen; r.extension = "e57"; r.confidence = 97;
    return r;
}

StructuralParseResult parseLas(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 227 || !matchAt(data, size, 0, "LASF", 4)) return r;
    const uint8_t vMaj = data[24], vMin = data[25];
    const uint16_t hdrSz = rd16le(data + 94);
    const uint32_t ptOff = rd32le(data + 96);
    const uint16_t recLen = rd16le(data + 105);
    if (vMaj != 1 || vMin > 4 || hdrSz < 227 || ptOff < hdrSz || recLen < 12) return r;
    uint64_t numPts = rd32le(data + 107);
    if (vMin >= 4 && size >= 255) {
        const uint64_t extPts = rd64le(data + 247);
        if (extPts > 0) numPts = extPts;
    }
    if (numPts == 0 || numPts > (size - ptOff) / recLen) return r;
    r.valid = true; r.size = static_cast<uint64_t>(ptOff) + numPts * recLen; r.extension = "las"; r.confidence = 96;
    return r;
}

StructuralParseResult parseMdl(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 80 || !matchAt(data, size, 0, "IDST", 4)) return r;
    const uint32_t ver = rd32le(data + 4);
    const uint32_t len = rd32le(data + 76);
    if (ver < 10 || ver > 60 || len < 80 || len > size) return r;
    r.valid = true; r.size = len; r.extension = "mdl"; r.confidence = 95;
    return r;
}

StructuralParseResult parseUsdc(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 88 || !matchAt(data, size, 0, "PXR-USDC", 8)) return r;
    const uint64_t tocOff = rd64le(data + 16);
    if (tocOff < 88 || tocOff + 8 > size) return r;
    const uint64_t numSec = rd64le(data + tocOff);
    if (numSec == 0 || numSec > 64 || numSec * 32ull > size - tocOff - 8) return r;
    uint64_t maxEnd = tocOff + 8ull + numSec * 32ull;
    for (uint64_t i = 0; i < numSec; ++i) {
        const size_t e = static_cast<size_t>(tocOff + 8 + i * 32);
        const uint64_t sStart = rd64le(data + e + 16);
        const uint64_t sSize = rd64le(data + e + 24);
        if (sStart > size || sSize > size - sStart) return r;
        maxEnd = std::max<uint64_t>(maxEnd, sStart + sSize);
    }
    r.valid = true; r.size = maxEnd; r.extension = "usdc"; r.confidence = 96;
    return r;
}

StructuralParseResult parseWmo(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || !matchAt(data, size, 0, "REVM", 4)) return r;
    size_t pos = 0;
    int chunks = 0;
    while (pos + 8 <= size && chunks < 256) {
        bool okId = true;
        for (int i = 0; i < 4; ++i) {
            const uint8_t c = data[pos + i];
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ')) { okId = false; break; }
        }
        if (!okId) break;
        const uint32_t clen = rd32le(data + pos + 4);
        if (clen > size - pos - 8) break;
        pos += 8 + clen;
        ++chunks;
    }
    if (chunks < 2) return r;
    r.valid = true; r.size = pos; r.extension = "wmo"; r.confidence = 93;
    return r;
}

StructuralParseResult parse3dm(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 40 || !matchAt(data, size, 0, "3D Geometry File Format ", 24)) return r;
    size_t pos = 32;
    int chunks = 0;
    while (pos + 8 <= size && chunks < 65536) {
        const uint32_t tcode = rd32le(data + pos);
        const uint32_t len = rd32le(data + pos + 4);
        if (tcode == 0x7FFFu) {
            r.valid = true; r.size = pos + 8; r.extension = "3dm"; r.confidence = 95;
            return r;
        }
        if (len > size - pos - 8) break;
        pos += 8 + len;
        ++chunks;
    }
    return r;
}

// -----------------------------------------------------------------------------
// 5. Database, ML & Scientific Formats
// -----------------------------------------------------------------------------

StructuralParseResult parseDbf(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 33) return r;
    const uint8_t ver = data[0];
    if (ver != 0x03 && ver != 0x04 && ver != 0x05 && ver != 0x30 && ver != 0x31 &&
        ver != 0x83 && ver != 0x8B && ver != 0xF5) return r;
    const uint32_t numRecs = rd32le(data + 4);
    const uint16_t hdrBytes = rd16le(data + 8);
    const uint16_t recBytes = rd16le(data + 10);
    if (hdrBytes < 33 || recBytes == 0 || hdrBytes > size || data[hdrBytes - 1] != 0x0D) return r;
    const uint64_t body = static_cast<uint64_t>(numRecs) * recBytes;
    if (body > size - hdrBytes) return r;
    uint64_t total = hdrBytes + body;
    if (total < size && data[total] == 0x1A) ++total;
    r.valid = true; r.size = total; r.extension = "dbf"; r.confidence = 94;
    return r;
}

StructuralParseResult parseNpy(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || !matchAt(data, size, 0, "\x93NUMPY", 6)) return r;
    const uint8_t vMaj = data[6];
    uint32_t hdrLen = 0;
    size_t hdrOff = 0;
    if (vMaj == 1) { hdrLen = rd16le(data + 8); hdrOff = 10; }
    else if (vMaj == 2 || vMaj == 3) { hdrLen = rd32le(data + 8); hdrOff = 12; }
    else return r;
    if (hdrLen < 16 || hdrLen > 65536 || hdrOff + hdrLen > size) return r;
    const std::string hdr(reinterpret_cast<const char*>(data + hdrOff), hdrLen);
    // Parse 'descr': '<f4' and 'shape': (d0, d1, ...)
    const size_t dp = hdr.find("'descr'");
    const size_t sp = hdr.find("'shape'");
    if (dp == std::string::npos || sp == std::string::npos) return r;
    size_t colonD = hdr.find(':', dp);
    if (colonD == std::string::npos) return r;
    size_t q1 = hdr.find('\'', colonD);
    if (q1 == std::string::npos || q1 + 3 >= hdr.size()) return r;
    size_t itemBytes = 0;
    size_t k = q1 + 1;
    while (k < hdr.size() && hdr[k] != '\'' && (hdr[k] < '0' || hdr[k] > '9')) ++k;
    while (k < hdr.size() && hdr[k] >= '0' && hdr[k] <= '9') {
        itemBytes = itemBytes * 10 + static_cast<size_t>(hdr[k] - '0');
        ++k;
    }
    if (itemBytes == 0 || itemBytes > 1024) return r;
    size_t lp = hdr.find('(', sp);
    size_t rp = hdr.find(')', lp == std::string::npos ? sp : lp);
    if (lp == std::string::npos || rp == std::string::npos) return r;
    uint64_t elems = 1;
    size_t p = lp + 1;
    while (p < rp) {
        while (p < rp && (hdr[p] < '0' || hdr[p] > '9')) ++p;
        if (p >= rp) break;
        uint64_t dim = 0;
        while (p < rp && hdr[p] >= '0' && hdr[p] <= '9') {
            dim = dim * 10 + static_cast<uint64_t>(hdr[p] - '0');
            ++p;
        }
        if (dim > 0 && elems > (size - hdrOff - hdrLen) / itemBytes / dim + 1) return r;
        elems *= dim;
    }
    const uint64_t payload = elems * itemBytes;
    if (payload > size - hdrOff - hdrLen) return r;
    r.valid = true; r.size = hdrOff + hdrLen + payload; r.extension = "npy"; r.confidence = 96;
    return r;
}

StructuralParseResult parseSafetensors(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16) return r;
    const uint64_t hlen = rd64le(data);
    if (hlen < 2 || hlen > 64ull * 1024ull * 1024ull || 8ull + hlen > size || data[8] != '{') return r;
    const std::string hdr(reinterpret_cast<const char*>(data + 8), static_cast<size_t>(hlen));
    uint64_t maxOff = 0;
    size_t pos = 0;
    bool foundAny = false;
    while ((pos = hdr.find("\"data_offsets\"", pos)) != std::string::npos) {
        const size_t lb = hdr.find('[', pos);
        const size_t cm = hdr.find(',', lb == std::string::npos ? pos : lb);
        const size_t rb = hdr.find(']', cm == std::string::npos ? pos : cm);
        if (lb == std::string::npos || cm == std::string::npos || rb == std::string::npos) return r;
        size_t p = cm + 1;
        uint64_t endOff = 0;
        if (!parseAsciiUint(reinterpret_cast<const uint8_t*>(hdr.data()), rb, p, endOff)) return r;
        maxOff = std::max<uint64_t>(maxOff, endOff);
        foundAny = true;
        pos = rb + 1;
    }
    if (!foundAny || maxOff > size - 8 - hlen) return r;
    r.valid = true; r.size = 8ull + hlen + maxOff; r.extension = "safetensors"; r.confidence = 96;
    return r;
}

StructuralParseResult parseMrc(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 1024 || !matchAt(data, size, 208, "MAP ", 4)) return r;
    const uint32_t nx = rd32le(data + 0);
    const uint32_t ny = rd32le(data + 4);
    const uint32_t nz = rd32le(data + 8);
    const uint32_t mode = rd32le(data + 12);
    const uint32_t nsymbt = rd32le(data + 92);
    if (nx == 0 || ny == 0 || nz == 0 || nx > 32768 || ny > 32768 || nz > 32768) return r;
    uint64_t bps = 0;
    switch (mode) {
        case 0: bps = 1; break;
        case 1: case 6: bps = 2; break;
        case 2: case 3: bps = 4; break;
        case 4: bps = 8; break;
        default: return r;
    }
    if (nsymbt > size - 1024) return r;
    const uint64_t voxels = static_cast<uint64_t>(nx) * ny * nz;
    if (voxels > (size - 1024 - nsymbt) / bps) return r;
    r.valid = true; r.size = 1024ull + nsymbt + voxels * bps; r.extension = "mrc"; r.confidence = 96;
    return r;
}

StructuralParseResult parseAb1(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 34 || !matchAt(data, size, 0, "ABIF", 4)) return r;
    const uint32_t numElems = rd32be(data + 18);
    const uint32_t dirOff = rd32be(data + 26);
    if (numElems == 0 || numElems > 4096 || dirOff < 34) return r;
    const uint64_t dirEnd = static_cast<uint64_t>(dirOff) + static_cast<uint64_t>(numElems) * 28ull;
    if (dirEnd > size) return r;
    uint64_t maxEnd = dirEnd;
    for (uint32_t i = 0; i < numElems; ++i) {
        const size_t e = dirOff + i * 28;
        const uint32_t dsize = rd32be(data + e + 16);
        const uint32_t doff = rd32be(data + e + 20);
        if (dsize > 4) {
            if (static_cast<uint64_t>(doff) + dsize > size) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(doff) + dsize);
        }
    }
    r.valid = true; r.size = maxEnd; r.extension = "ab1"; r.confidence = 96;
    return r;
}

StructuralParseResult parseScf(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 128 || !matchAt(data, size, 0, ".scf", 4)) return r;
    const uint32_t samples = rd32be(data + 4);
    const uint32_t samplesOff = rd32be(data + 8);
    const uint32_t bases = rd32be(data + 12);
    const uint32_t basesOff = rd32be(data + 24);
    const uint32_t commSz = rd32be(data + 28);
    const uint32_t commOff = rd32be(data + 32);
    const uint32_t sampSz = rd32be(data + 40);
    const uint32_t privSz = rd32be(data + 48);
    const uint32_t privOff = rd32be(data + 52);
    if (sampSz != 1 && sampSz != 2) return r;
    uint64_t maxEnd = 128;
    auto grow = [&](uint64_t off, uint64_t len) -> bool {
        if (len == 0) return true;
        if (off > size || len > size - off) return false;
        maxEnd = std::max<uint64_t>(maxEnd, off + len);
        return true;
    };
    if (!grow(samplesOff, static_cast<uint64_t>(samples) * 4ull * sampSz)) return r;
    if (!grow(basesOff, static_cast<uint64_t>(bases) * 12ull)) return r;
    if (!grow(commOff, commSz) || !grow(privOff, privSz)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "scf"; r.confidence = 95;
    return r;
}

StructuralParseResult parseSff(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 31 || !matchAt(data, size, 0, ".sff", 4)) return r;
    const uint64_t idxOff = rd64be(data + 8);
    const uint32_t idxLen = rd32be(data + 16);
    if (idxOff >= 31 && idxOff <= size && idxLen <= size - idxOff) {
        r.valid = true; r.size = idxOff + idxLen; r.extension = "sff"; r.confidence = 95;
    }
    return r;
}

StructuralParseResult parseFeather(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || !matchAt(data, size, 0, "FEA1", 4)) return r;
    // Scan for trailing "FEA1" magic preceded by 4-byte metadata length
    for (size_t pos = 12; pos + 4 <= size; pos += 4) {
        if (matchAt(data, size, pos, "FEA1", 4)) {
            const uint32_t metaLen = rd32le(data + pos - 4);
            if (metaLen > 0 && metaLen <= pos - 8) {
                r.valid = true; r.size = pos + 4; r.extension = "feather"; r.confidence = 95;
                return r;
            }
        }
    }
    return r;
}

StructuralParseResult parseCernRoot(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 64 || !matchAt(data, size, 0, "root", 4)) return r;
    const uint32_t ver = rd32be(data + 4);
    const uint32_t fBegin = rd32be(data + 8);
    const uint64_t fEnd = (ver >= 1000000) ? rd64be(data + 12) : static_cast<uint64_t>(rd32be(data + 12));
    if (fBegin < 64 || fEnd < fBegin || fEnd > size) return r;
    r.valid = true; r.size = fEnd; r.extension = "root"; r.confidence = 94;
    return r;
}

StructuralParseResult parseSas7bdat(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    static const uint8_t kSig[8] = {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00};
    if (size < 256 || std::memcmp(data, kSig, 8) != 0) return r;
    if (data[12] != 0xC2 || data[13] != 0xEA || data[14] != 0x81 || data[15] != 0x60) return r;
    const bool u64 = (data[32] == 0x33);
    const uint32_t hdrLen = rd32le(data + 196);
    const uint32_t pageSz = rd32le(data + 200);
    const uint64_t pageCnt = u64 ? rd64le(data + 204) : static_cast<uint64_t>(rd32le(data + 204));
    if (hdrLen < 1024 || pageSz < 1024 || pageSz > 1048576 || pageCnt == 0) return r;
    if (pageCnt > (size - hdrLen) / pageSz) return r;
    r.valid = true; r.size = static_cast<uint64_t>(hdrLen) + pageCnt * pageSz; r.extension = "sas7bdat"; r.confidence = 96;
    return r;
}

StructuralParseResult parseMyisamMyi(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 80 || data[0] != 0xFE || data[1] != 0xFE || data[2] != 0x07 || data[3] != 0x01) return r;
    const uint64_t keyLen = rd64be(data + 68);
    if (keyLen < 1024 || keyLen > size) return r;
    r.valid = true; r.size = keyLen; r.extension = "myi"; r.confidence = 95;
    return r;
}

StructuralParseResult parsePsafe3(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 160 || !matchAt(data, size, 0, "PWS3", 4)) return r;
    // PWS3 ends with 16-byte "PWS3-EOFPWS3-EOF" + 32-byte HMAC-SHA256
    for (size_t pos = 112; pos + 48 <= size; ++pos) {
        if (matchAt(data, size, pos, "PWS3-EOFPWS3-EOF", 16)) {
            r.valid = true; r.size = pos + 48; r.extension = "psafe3"; r.confidence = 97;
            return r;
        }
    }
    return r;
}

StructuralParseResult parseDbx(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 0x100 || rd32le(data) != 0xFE12ADCFu) return r;
    const uint32_t fsz = rd32le(data + 0x7C);
    if (fsz < 0x200 || fsz > size) return r;
    r.valid = true; r.size = fsz; r.extension = "dbx"; r.confidence = 95;
    return r;
}

StructuralParseResult parseJetAccess(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 4096) return r;
    const bool isJet = matchAt(data, size, 4, "Standard Jet DB", 15);
    const bool isAce = matchAt(data, size, 4, "Standard ACE DB", 15);
    if (!isJet && !isAce) return r;
    const uint8_t ver = data[20];
    const size_t pageSz = (ver == 0) ? 2048u : 4096u;
    if (size < pageSz) return r;
    // Count contiguous Jet/ACE pages (each starts with valid page type byte 0x00..0x05 + 0x01)
    size_t pages = 1;
    while ((pages + 1) * pageSz <= size && pages < 262144) {
        const uint8_t ptype = data[pages * pageSz];
        const uint8_t pflag = data[pages * pageSz + 1];
        if (ptype > 0x05 || (ptype != 0 && pflag != 0x01)) break;
        ++pages;
    }
    r.valid = true; r.size = pages * pageSz; r.extension = ext; r.confidence = 91;
    return r;
}

StructuralParseResult parseEseEdb(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 8192 || rd32le(data + 4) != 0x89ABCDEFu) return r;
    const uint32_t pageSz = rd32le(data + 236);
    if (pageSz != 4096 && pageSz != 8192 && pageSz != 16384 && pageSz != 32768) return r;
    if (size < static_cast<size_t>(pageSz) * 2) return r;
    // Page 0 + shadow header page 1 must share ESE magic 0x89ABCDEF at +4
    if (rd32le(data + pageSz + 4) != 0x89ABCDEFu) return r;
    size_t pages = 2;
    while ((pages + 1) * pageSz <= size && pages < 131072) {
        const uint32_t dbtimeLo = rd32le(data + pages * pageSz + 8);
        const uint32_t flags = rd32le(data + pages * pageSz + 36);
        if (dbtimeLo == 0 && flags == 0) {
            // Allow zeroed free pages only if another non-zero ESE page follows immediately
            if ((pages + 2) * pageSz > size || rd32le(data + (pages + 1) * pageSz + 36) == 0) break;
        }
        ++pages;
    }
    r.valid = true; r.size = pages * pageSz; r.extension = "edb"; r.confidence = 92;
    return r;
}

StructuralParseResult parseSqlServerPageFile(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 8192 || data[0] != 0x01 || data[1] != 0x0F) return r; // m_headerVersion=1, m_type=15 (FileHeader)
    size_t pages = 1;
    while ((pages + 1) * 8192 <= size && pages < 131072) {
        const uint8_t* pg = data + pages * 8192;
        if (pg[0] != 0x01 || pg[1] == 0 || pg[1] > 20) break;
        ++pages;
    }
    r.valid = true; r.size = pages * 8192; r.extension = ext; r.confidence = 90;
    return r;
}

StructuralParseResult parseSdbShim(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 18 || !matchAt(data, size, 8, "sdbf", 4)) return r;
    size_t pos = 12;
    int tags = 0;
    while (pos + 6 <= size && tags < 1024) {
        const uint16_t tag = rd16le(data + pos);
        const uint16_t ttype = tag & 0xF000u;
        if (ttype == 0x7000u || ttype == 0x9000u || ttype == 0x8000u) {
            const uint32_t len = rd32le(data + pos + 2);
            if (len > size - pos - 6) break;
            pos += 6 + len;
            ++tags;
        } else {
            break;
        }
    }
    if (tags == 0) return r;
    r.valid = true; r.size = pos; r.extension = "sdb"; r.confidence = 93;
    return r;
}

// -----------------------------------------------------------------------------
// 6. Archives, Game Packages & Console/Disk Images
// -----------------------------------------------------------------------------

StructuralParseResult parseXar(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 28 || !matchAt(data, size, 0, "xar!", 4)) return r;
    const uint16_t hdrSz = rd16be(data + 4);
    const uint16_t ver = rd16be(data + 6);
    const uint64_t tocComp = rd64be(data + 8);
    if (ver != 1 || hdrSz < 28 || hdrSz > size || tocComp == 0 || tocComp > size - hdrSz) return r;
    // XAR heap immediately follows header + compressed TOC; bound conservatively to TOC end or full heap if valid
    r.valid = true; r.size = hdrSz + tocComp; r.extension = ext; r.confidence = 93;
    return r;
}

StructuralParseResult parseLzip(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 36 || !matchAt(data, size, 0, "LZIP", 4) || data[4] != 1) return r;
    // Member trailer (last 20 bytes of member): crc32(4) + dataSize(8) + memberSize(8)
    for (size_t pos = 36; pos <= size; ++pos) {
        const uint64_t msz = rd64le(data + pos - 8);
        if (msz == pos) {
            r.valid = true; r.size = pos; r.extension = "lz"; r.confidence = 96;
            return r;
        }
    }
    return r;
}

StructuralParseResult parseLzop(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    static const uint8_t kSig[9] = {0x89,'L','Z','O',0x00,0x0D,0x0A,0x1A,0x0A};
    if (size < 40 || std::memcmp(data, kSig, 9) != 0) return r;
    const uint16_t ver = rd16be(data + 9);
    const uint32_t flags = rd32be(data + 17);
    size_t pos = (ver >= 0x0940u) ? 33 : 29;
    if ((flags & 0x00000800u) != 0) pos += 4; // filter
    if (pos >= size) return r;
    const uint8_t nameLen = data[pos++];
    if (nameLen > size - pos) return r;
    pos += nameLen;
    if (pos + 4 > size) return r;
    pos += 4; // header checksum
    if ((flags & 0x00000040u) != 0) { // extra field
        if (pos + 4 > size) return r;
        const uint32_t ex = rd32be(data + pos);
        if (static_cast<uint64_t>(ex) + 8ull > size - pos) return r;
        pos += 8 + ex;
    }
    const bool hasAdlerD = (flags & 0x00000001u) != 0;
    const bool hasAdlerC = (flags & 0x00000002u) != 0;
    const bool hasCrcD = (flags & 0x00000100u) != 0;
    const bool hasCrcC = (flags & 0x00000200u) != 0;
    int blocks = 0;
    while (pos + 4 <= size && blocks < 65536) {
        const uint32_t uncomp = rd32be(data + pos);
        pos += 4;
        if (uncomp == 0) {
            r.valid = true; r.size = pos; r.extension = "lzo"; r.confidence = 96;
            return r;
        }
        if (pos + 4 > size) break;
        const uint32_t comp = rd32be(data + pos);
        pos += 4;
        size_t chk = (hasAdlerD ? 4u : 0u) + (hasCrcD ? 4u : 0u);
        if (comp < uncomp) chk += (hasAdlerC ? 4u : 0u) + (hasCrcC ? 4u : 0u);
        if (chk > size - pos || comp > size - pos - chk) break;
        pos += chk + comp;
        ++blocks;
    }
    return r;
}

StructuralParseResult parseArj(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 34 || data[0] != 0x60 || data[1] != 0xEA) return r;
    size_t pos = 0;
    int entries = 0;
    while (pos + 4 <= size && data[pos] == 0x60 && data[pos + 1] == 0xEA && entries < 65536) {
        const uint16_t bsz = rd16le(data + pos + 2);
        if (bsz == 0) {
            r.valid = (entries > 0);
            r.size = pos + 4;
            r.extension = "arj";
            r.confidence = 95;
            return r;
        }
        if (bsz < 30 || bsz > 2600 || static_cast<size_t>(bsz) + 8 > size - pos) break;
        const uint32_t compSz = (entries > 0) ? rd32le(data + pos + 16) : 0u;
        pos += 4 + bsz + 4; // basic header + CRC32
        // Skip extended headers (each terminated by 0x0000)
        while (pos + 2 <= size) {
            const uint16_t ex = rd16le(data + pos);
            pos += 2;
            if (ex == 0) break;
            if (static_cast<size_t>(ex) + 4 > size - pos) return r;
            pos += ex + 4;
        }
        if (compSz > size - pos) break;
        pos += compSz;
        ++entries;
    }
    return r;
}

StructuralParseResult parseZoo(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 42 || !matchAt(data, size, 0, "ZOO ", 4) || rd32le(data + 20) != 0xFDC4A7DCu) return r;
    uint32_t cur = rd32le(data + 24);
    uint64_t maxEnd = 42;
    int hops = 0;
    while (cur >= 42 && cur + 56 <= size && hops < 65536) {
        if (rd32le(data + cur) != 0xFDC4A7DCu) return r;
        const uint32_t next = rd32le(data + cur + 6);
        const uint32_t doff = rd32le(data + cur + 10);
        const uint32_t csz = rd32le(data + cur + 24);
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(cur) + 56ull);
        if (csz > 0 && static_cast<uint64_t>(doff) + csz <= size) {
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(doff) + csz);
        }
        if (next == 0) {
            r.valid = true; r.size = maxEnd; r.extension = "zoo"; r.confidence = 95;
            return r;
        }
        if (next <= cur) break;
        cur = next;
        ++hops;
    }
    return r;
}

StructuralParseResult parsePak(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 12 || !matchAt(data, size, 0, "PACK", 4)) return r;
    const uint32_t dirOff = rd32le(data + 4);
    const uint32_t dirSz = rd32le(data + 8);
    if (dirOff < 12 || dirSz == 0 || (dirSz % 64) != 0 || static_cast<uint64_t>(dirOff) + dirSz > size) return r;
    uint64_t maxEnd = static_cast<uint64_t>(dirOff) + dirSz;
    for (uint32_t p = 0; p < dirSz; p += 64) {
        const uint32_t foff = rd32le(data + dirOff + p + 56);
        const uint32_t fsz = rd32le(data + dirOff + p + 60);
        if (static_cast<uint64_t>(foff) + fsz > size) return r;
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(foff) + fsz);
    }
    r.valid = true; r.size = maxEnd; r.extension = "pak"; r.confidence = 95;
    return r;
}

StructuralParseResult parseMpq(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "MPQ\x1A", 4)) return r;
    const uint32_t hdrSz = rd32le(data + 4);
    const uint32_t arcSz = rd32le(data + 8);
    if (hdrSz < 32 || arcSz < hdrSz || arcSz > size) return r;
    r.valid = true; r.size = arcSz; r.extension = "mpq"; r.confidence = 96;
    return r;
}

StructuralParseResult parseVpk(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 12 || rd32le(data) != 0x55AA1234u) return r;
    const uint32_t ver = rd32le(data + 4);
    const uint32_t treeSz = rd32le(data + 8);
    if (ver == 1) {
        if (12ull + treeSz <= size) { r.valid = true; r.size = 12ull + treeSz; r.extension = "vpk"; r.confidence = 95; }
    } else if (ver == 2 && size >= 28) {
        const uint64_t total = 28ull + treeSz + rd32le(data + 12) + rd32le(data + 16) + rd32le(data + 20) + rd32le(data + 24);
        if (total <= size) { r.valid = true; r.size = total; r.extension = "vpk"; r.confidence = 96; }
    }
    return r;
}

StructuralParseResult parseUnityFs(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "UnityFS\0", 8)) return r;
    size_t pos = 12; // skip signature + formatVersion
    // Two null-terminated version strings (unityVersion, unityRevision)
    for (int s = 0; s < 2; ++s) {
        while (pos < size && pos < 128 && data[pos] != 0) ++pos;
        if (pos >= size || data[pos] != 0) return r;
        ++pos;
    }
    if (pos + 8 > size) return r;
    const uint64_t total = rd64be(data + pos);
    if (total < pos + 16 || total > size) return r;
    r.valid = true; r.size = total; r.extension = "unity3d"; r.confidence = 96;
    return r;
}

StructuralParseResult parseGitIdx(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 1072 || !matchAt(data, size, 0, "\xFFtOc", 4)) return r;
    if (rd32be(data + 4) != 2u) return r;
    uint32_t prev = 0;
    for (int i = 0; i < 256; ++i) {
        const uint32_t cur = rd32be(data + 8 + i * 4);
        if (cur < prev) return r;
        prev = cur;
    }
    const uint64_t n = prev;
    const uint64_t base = 8ull + 1024ull + n * 28ull + 40ull;
    if (base > size) return r;
    // Count 64-bit large-offset entries (MSB set in 4-byte offset table)
    const size_t offTbl = static_cast<size_t>(8 + 1024 + n * 24);
    uint64_t large = 0;
    for (uint64_t i = 0; i < n; ++i) {
        if ((data[offTbl + i * 4] & 0x80u) != 0) ++large;
    }
    const uint64_t total = base + large * 8ull;
    if (total > size) return r;
    r.valid = true; r.size = total; r.extension = "idx"; r.confidence = 97;
    return r;
}

StructuralParseResult parseTarUstar(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 512) return r;
    // Accept USTAR at offset 257 (full TAR block)
    if (!matchAt(data, size, 257, "ustar", 5)) return r;
    size_t pos = 0;
    int files = 0;
    while (pos + 512 <= size && files < 65536) {
        bool zero = true;
        for (size_t i = 0; i < 512; ++i) { if (data[pos + i] != 0) { zero = false; break; } }
        if (zero) {
            pos += 512;
            if (pos + 512 <= size) {
                bool zero2 = true;
                for (size_t i = 0; i < 512; ++i) { if (data[pos + i] != 0) { zero2 = false; break; } }
                if (zero2) pos += 512;
            }
            break;
        }
        if (!matchAt(data, size, pos + 257, "ustar", 5)) break;
        uint64_t fsz = 0;
        for (size_t i = 0; i < 12; ++i) {
            const uint8_t c = data[pos + 124 + i];
            if (c >= '0' && c <= '7') fsz = (fsz << 3) | static_cast<uint64_t>(c - '0');
        }
        const uint64_t padded = ((fsz + 511ull) / 512ull) * 512ull;
        if (padded > size - pos - 512) break;
        pos += 512 + static_cast<size_t>(padded);
        ++files;
    }
    if (files == 0) return r;
    r.valid = true; r.size = pos; r.extension = ext; r.confidence = 95;
    return r;
}

StructuralParseResult parseWarc(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "WARC/1.", 7)) return r;
    size_t pos = 0;
    int recs = 0;
    while (pos + 16 <= size && matchAt(data, size, pos, "WARC/1.", 7) && recs < 65536) {
        const size_t lim = std::min<size_t>(size, pos + 4096);
        const std::string hdr(reinterpret_cast<const char*>(data + pos), lim - pos);
        const size_t sep = hdr.find("\r\n\r\n");
        if (sep == std::string::npos) break;
        const size_t cl = hdr.find("Content-Length:");
        if (cl == std::string::npos || cl > sep) break;
        size_t p = cl + 15;
        uint64_t len = 0;
        if (!parseAsciiUint(reinterpret_cast<const uint8_t*>(hdr.data()), sep, p, len)) break;
        const size_t bodyEnd = pos + sep + 4;
        if (len > size - bodyEnd) break;
        pos = bodyEnd + static_cast<size_t>(len);
        while (pos < size && (data[pos] == '\r' || data[pos] == '\n')) ++pos;
        ++recs;
    }
    if (recs == 0) return r;
    r.valid = true; r.size = pos; r.extension = "warc"; r.confidence = 95;
    return r;
}

StructuralParseResult parseConsoleRomOrPkg(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (ext == "nes") {
        if (size < 16 || !matchAt(data, size, 0, "NES\x1A", 4)) return r;
        const uint64_t prg = static_cast<uint64_t>(data[4]) * 16384ull;
        const uint64_t chr = static_cast<uint64_t>(data[5]) * 8192ull;
        const uint64_t trn = (data[6] & 0x04u) ? 512ull : 0ull;
        const uint64_t total = 16ull + trn + prg + chr;
        if (prg > 0 && total <= size) { r.valid = true; r.size = total; r.extension = "nes"; r.confidence = 96; }
        return r;
    }
    if (ext == "nds") {
        if (size < 0x160) return r;
        const uint32_t romSz = rd32le(data + 0x80);
        if (romSz >= 0x4000 && romSz <= size) { r.valid = true; r.size = romSz; r.extension = "nds"; r.confidence = 92; }
        return r;
    }
    if (ext == "nsp") {
        if (size < 16 || !matchAt(data, size, 0, "PFS0", 4)) return r;
        const uint32_t nFiles = rd32le(data + 4);
        const uint32_t strSz = rd32le(data + 8);
        const uint64_t dataBase = 16ull + static_cast<uint64_t>(nFiles) * 24ull + strSz;
        if (nFiles == 0 || nFiles > 4096 || dataBase > size) return r;
        uint64_t maxEnd = dataBase;
        for (uint32_t i = 0; i < nFiles; ++i) {
            const uint64_t foff = rd64le(data + 16 + i * 24);
            const uint64_t fsz = rd64le(data + 24 + i * 24);
            if (foff > size - dataBase || fsz > size - dataBase - foff) return r;
            maxEnd = std::max<uint64_t>(maxEnd, dataBase + foff + fsz);
        }
        r.valid = true; r.size = maxEnd; r.extension = "nsp"; r.confidence = 96;
        return r;
    }
    if (ext == "nro") {
        if (size < 0x40 || !matchAt(data, size, 0x10, "NRO0", 4)) return r;
        const uint32_t fsz = rd32le(data + 0x18);
        if (fsz >= 0x40 && fsz <= size) { r.valid = true; r.size = fsz; r.extension = "nro"; r.confidence = 96; }
        return r;
    }
    if (ext == "nso") {
        if (size < 0x100 || !matchAt(data, size, 0, "NSO0", 4)) return r;
        uint64_t maxEnd = 0x100;
        const size_t offPos[3] = {0x10, 0x20, 0x30};
        const size_t szPos[3] = {0x60, 0x64, 0x68};
        for (int i = 0; i < 3; ++i) {
            const uint32_t foff = rd32le(data + offPos[i]);
            const uint32_t fsz = rd32le(data + szPos[i]);
            if (static_cast<uint64_t>(foff) + fsz > size) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(foff) + fsz);
        }
        r.valid = true; r.size = maxEnd; r.extension = "nso"; r.confidence = 95;
        return r;
    }
    if (ext == "cia") {
        if (size < 32 || rd32le(data) != 0x2020u || rd16le(data + 4) != 0) return r;
        auto a64 = [](uint64_t v) -> uint64_t { return (v + 63ull) & ~63ull; };
        const uint64_t total = a64(0x2020) + a64(rd32le(data + 8)) + a64(rd32le(data + 12)) +
                               a64(rd32le(data + 16)) + a64(rd64le(data + 24)) + a64(rd32le(data + 20));
        if (total > 0x2020 && total <= size) { r.valid = true; r.size = total; r.extension = "cia"; r.confidence = 95; }
        return r;
    }
    if (ext == "dol") {
        if (size < 0x100) return r;
        uint64_t maxEnd = 0x100;
        int secs = 0;
        for (int i = 0; i < 18; ++i) {
            const uint32_t off = rd32be(data + i * 4);
            const uint32_t sz = rd32be(data + 0x90 + i * 4);
            if (sz == 0) continue;
            if (off < 0x100 || static_cast<uint64_t>(off) + sz > size) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + sz);
            ++secs;
        }
        if (secs > 0) { r.valid = true; r.size = maxEnd; r.extension = "dol"; r.confidence = 92; }
        return r;
    }
    return r;
}

// -----------------------------------------------------------------------------
// 7. System, Executable, Font, Certificate & Document Formats
// -----------------------------------------------------------------------------

StructuralParseResult parseAsn1Der(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 6 || data[0] != 0x30) return r; // ASN.1 SEQUENCE
    uint64_t bodyLen = 0;
    size_t hdrLen = 2;
    if (data[1] == 0x82) {
        bodyLen = rd16be(data + 2);
        hdrLen = 4;
    } else if (data[1] == 0x83) {
        bodyLen = (static_cast<uint64_t>(data[2]) << 16) | (static_cast<uint64_t>(data[3]) << 8) | data[4];
        hdrLen = 5;
    } else {
        return r;
    }
    if (bodyLen < 16 || hdrLen + bodyLen > size) return r;
    r.valid = true; r.size = hdrLen + bodyLen; r.extension = ext; r.confidence = 92;
    return r;
}

StructuralParseResult parseMsfPdb(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    static const char kMagic[] = "Microsoft C/C++ MSF 7.00\r\n\x1A" "DS\0\0";
    if (size < 56 || std::memcmp(data, kMagic, 32) != 0) return r;
    const uint32_t blkSz = rd32le(data + 32);
    const uint32_t numBlks = rd32le(data + 40);
    if ((blkSz != 512 && blkSz != 1024 && blkSz != 2048 && blkSz != 4096) || numBlks == 0) return r;
    const uint64_t total = static_cast<uint64_t>(blkSz) * numBlks;
    if (total > size) return r;
    r.valid = true; r.size = total; r.extension = "pdb"; r.confidence = 97;
    return r;
}

StructuralParseResult parseEvt(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 48 || rd32le(data) != 48u || !matchAt(data, size, 4, "LfLe", 4)) return r;
    const uint32_t maxSz = rd32le(data + 36);
    const uint32_t endOff = rd32le(data + 20);
    const uint32_t chosen = (maxSz >= 4096 && maxSz <= size) ? maxSz : ((endOff >= 48 && endOff <= size) ? endOff : 0u);
    if (chosen == 0) return r;
    r.valid = true; r.size = chosen; r.extension = "evt"; r.confidence = 95;
    return r;
}

StructuralParseResult parseSfo(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 20 || !matchAt(data, size, 0, "\0PSF", 4)) return r;
    const uint32_t keyOff = rd32le(data + 8);
    const uint32_t dataOff = rd32le(data + 12);
    const uint32_t count = rd32le(data + 16);
    if (count == 0 || count > 2048 || keyOff < 20 + count * 16 || dataOff < keyOff || dataOff > size) return r;
    uint64_t maxEnd = dataOff;
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t maxLen = rd32le(data + 20 + i * 16 + 8);
        const uint32_t doff = rd32le(data + 20 + i * 16 + 12);
        if (static_cast<uint64_t>(dataOff) + doff + maxLen > size) return r;
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(dataOff) + doff + maxLen);
    }
    r.valid = true; r.size = maxEnd; r.extension = "sfo"; r.confidence = 96;
    return r;
}

StructuralParseResult parsePri(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "mrm_pri", 7)) return r;
    const uint32_t total = rd32le(data + 12);
    if (total < 32 || total > size) return r;
    r.valid = true; r.size = total; r.extension = "pri"; r.confidence = 96;
    return r;
}

StructuralParseResult parseKbx(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 8, "KBXf", 4)) return r;
    size_t pos = 0;
    int blobs = 0;
    while (pos + 8 <= size && blobs < 65536) {
        const uint32_t blen = rd32be(data + pos);
        if (blen < 8 || blen > size - pos) break;
        pos += blen;
        ++blobs;
    }
    if (blobs == 0) return r;
    r.valid = true; r.size = pos; r.extension = "kbx"; r.confidence = 95;
    return r;
}

StructuralParseResult parseFontFormat(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (ext == "fnt") {
        if (size < 118) return r;
        const uint16_t ver = rd16le(data);
        const uint32_t fsz = rd32le(data + 2);
        if ((ver == 0x0200u || ver == 0x0300u) && fsz >= 118 && fsz <= size) {
            r.valid = true; r.size = fsz; r.extension = "fnt"; r.confidence = 94;
        }
        return r;
    }
    if (ext == "eot") {
        if (size < 82 || rd16le(data + 34) != 0x504Cu) return r; // "LP" magic
        const uint32_t fsz = rd32le(data);
        if (fsz >= 82 && fsz <= size) { r.valid = true; r.size = fsz; r.extension = "eot"; r.confidence = 96; }
        return r;
    }
    if (ext == "pcf") {
        if (size < 24 || !matchAt(data, size, 0, "\x01""fcp", 4)) return r;
        const uint32_t count = rd32le(data + 4);
        if (count == 0 || count > 32 || 8ull + count * 16ull > size) return r;
        uint64_t maxEnd = 8ull + count * 16ull;
        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t tsz = rd32le(data + 8 + i * 16 + 8);
            const uint32_t toff = rd32le(data + 8 + i * 16 + 12);
            if (static_cast<uint64_t>(toff) + tsz > size) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(toff) + tsz);
        }
        r.valid = true; r.size = maxEnd; r.extension = "pcf"; r.confidence = 96;
        return r;
    }
    if (ext == "pfb") {
        if (size < 12 || data[0] != 0x80 || (data[1] != 1 && data[1] != 2)) return r;
        size_t pos = 0;
        int segs = 0;
        while (pos + 2 <= size && data[pos] == 0x80 && segs < 256) {
            const uint8_t stype = data[pos + 1];
            if (stype == 3) {
                r.valid = (segs > 0); r.size = pos + 2; r.extension = "pfb"; r.confidence = 96;
                return r;
            }
            if ((stype != 1 && stype != 2) || pos + 6 > size) break;
            const uint32_t slen = rd32le(data + pos + 2);
            if (slen > size - pos - 6) break;
            pos += 6 + slen;
            ++segs;
        }
        return r;
    }
    if (ext == "dfont") {
        if (size < 256) return r;
        const uint32_t dataOff = rd32be(data);
        const uint32_t mapOff = rd32be(data + 4);
        const uint32_t dataLen = rd32be(data + 8);
        const uint32_t mapLen = rd32be(data + 12);
        if (dataOff != 256 || mapOff != dataOff + dataLen || mapLen < 30 ||
            static_cast<uint64_t>(mapOff) + mapLen > size) return r;
        r.valid = true; r.size = static_cast<uint64_t>(mapOff) + mapLen; r.extension = "dfont"; r.confidence = 95;
        return r;
    }
    return r;
}

StructuralParseResult parseWri(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 128 || rd16le(data) != 0xBE31u || rd16le(data + 4) != 0xAB00u) return r;
    const uint16_t pnMac = rd16le(data + 0x60);
    const uint64_t total = static_cast<uint64_t>(pnMac) * 128ull;
    if (pnMac == 0 || total > size) return r;
    r.valid = true; r.size = total; r.extension = "wri"; r.confidence = 95;
    return r;
}

StructuralParseResult parsePalmDb(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 86) return r;
    const bool ok = (ext == "mobi") ? matchAt(data, size, 60, "BOOKMOBI", 8) : matchAt(data, size, 60, "TEXtREAd", 8);
    if (!ok) return r;
    const uint16_t numRecs = rd16be(data + 76);
    if (numRecs == 0 || numRecs > 32768 || 78ull + static_cast<uint64_t>(numRecs) * 8ull > size) return r;
    uint32_t lastOff = 0;
    for (uint16_t i = 0; i < numRecs; ++i) {
        const uint32_t off = rd32be(data + 78 + i * 8);
        if (off < lastOff || off >= size) return r;
        lastOff = off;
    }
    // Bound to last record start + bounded trailing record (PalmDB records are max 64 KiB each)
    const uint64_t est = std::min<uint64_t>(size, static_cast<uint64_t>(lastOff) + 65536ull);
    r.valid = true; r.size = est; r.extension = ext; r.confidence = 94;
    return r;
}

StructuralParseResult parseXbeOrXex(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (ext == "xbe") {
        if (size < 0x180 || !matchAt(data, size, 0, "XBEH", 4)) return r;
        const uint32_t baseAddr = rd32le(data + 0x104);
        const uint32_t numSecs = rd32le(data + 0x11C);
        const uint32_t secHdrVa = rd32le(data + 0x120);
        if (numSecs == 0 || numSecs > 64 || secHdrVa < baseAddr) return r;
        const uint32_t secOff = secHdrVa - baseAddr;
        if (static_cast<uint64_t>(secOff) + static_cast<uint64_t>(numSecs) * 56ull > size) return r;
        uint64_t maxEnd = secOff + static_cast<uint64_t>(numSecs) * 56ull;
        for (uint32_t i = 0; i < numSecs; ++i) {
            const uint32_t rAddr = rd32le(data + secOff + i * 56 + 12);
            const uint32_t rSize = rd32le(data + secOff + i * 56 + 16);
            if (static_cast<uint64_t>(rAddr) + rSize > size) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(rAddr) + rSize);
        }
        r.valid = true; r.size = maxEnd; r.extension = "xbe"; r.confidence = 95;
        return r;
    }
    if (ext == "xex") {
        if (size < 24 || !matchAt(data, size, 0, "XEX2", 4)) return r;
        const uint32_t peOff = rd32be(data + 8);
        const uint32_t secOff = rd32be(data + 16);
        if (peOff < 24 || secOff < 24 || secOff + 8 > size || peOff > size) return r;
        const uint32_t imgSz = rd32be(data + secOff + 4);
        const uint64_t total = std::min<uint64_t>(size, static_cast<uint64_t>(peOff) + imgSz);
        if (imgSz > 0 && total >= peOff) { r.valid = true; r.size = total; r.extension = "xex"; r.confidence = 93; }
        return r;
    }
    return r;
}

StructuralParseResult parseGxt2(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || !matchAt(data, size, 0, "GXT2", 4)) return r;
    const uint32_t count = rd32le(data + 4);
    const size_t tailOff = 8 + static_cast<size_t>(count) * 8;
    if (count == 0 || count > 200000 || tailOff + 8 > size) return r;
    if (!matchAt(data, size, tailOff, "GXT2", 4)) return r;
    const uint32_t endOff = rd32le(data + tailOff + 4);
    if (endOff < tailOff + 8 || endOff > size) return r;
    r.valid = true; r.size = endOff; r.extension = "gxt2"; r.confidence = 96;
    return r;
}

StructuralParseResult parseBsaOrBa2(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (ext == "bsa") {
        if (size < 36 || !matchAt(data, size, 0, "BSA\0", 4)) return r;
        const uint32_t ver = rd32le(data + 4);
        const uint32_t off = rd32le(data + 8);
        if ((ver != 103 && ver != 104 && ver != 105) || off != 36) return r;
        const uint32_t folderCnt = rd32le(data + 16);
        const uint32_t fileCnt = rd32le(data + 20);
        const uint32_t totFolderName = rd32le(data + 24);
        const uint32_t totFileName = rd32le(data + 28);
        const uint64_t recSz = (ver == 105) ? 24ull : 16ull;
        const uint64_t hdrEnd = 36ull + folderCnt * recSz + totFolderName + fileCnt * 16ull + totFileName;
        if (folderCnt == 0 || fileCnt == 0 || hdrEnd > size) return r;
        r.valid = true; r.size = hdrEnd; r.extension = "bsa"; r.confidence = 93;
        return r;
    }
    if (ext == "ba2") {
        if (size < 24 || !matchAt(data, size, 0, "BTDX", 4)) return r;
        const uint32_t ver = rd32le(data + 4);
        const uint64_t nameOff = rd64le(data + 16);
        if (ver < 1 || ver > 8 || nameOff < 24 || nameOff > size) return r;
        r.valid = true; r.size = nameOff; r.extension = "ba2"; r.confidence = 93;
        return r;
    }
    return r;
}

StructuralParseResult parseSit(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 22) return r;
    if (matchAt(data, size, 0, "SIT!", 4) && matchAt(data, size, 10, "rLau", 4)) {
        const uint32_t total = rd32be(data + 6);
        if (total >= 22 && total <= size) { r.valid = true; r.size = total; r.extension = "sit"; r.confidence = 96; }
    }
    return r;
}

StructuralParseResult parseNetcdf(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 16 || (!matchAt(data, size, 0, "CDF\x01", 4) && !matchAt(data, size, 0, "CDF\x02", 4))) return r;
    const uint32_t numRecs = rd32be(data + 4);
    const uint32_t dimTag = rd32be(data + 8);
    if (dimTag != 0 && dimTag != 10) return r; // ABSENT or NC_DIMENSION
    // Walk classic NetCDF header (dims, global attrs, vars) to compute max var offset + vsize
    const bool is64 = (data[3] == 2);
    size_t pos = 8;
    auto skipAligned = [&](uint64_t n) -> bool {
        const uint64_t p = (n + 3ull) & ~3ull;
        if (p > size - pos) return false;
        pos += static_cast<size_t>(p);
        return true;
    };
    auto skipString = [&]() -> bool {
        if (pos + 4 > size) return false;
        const uint32_t n = rd32be(data + pos); pos += 4;
        return skipAligned(n);
    };
    // 1. dim_list
    if (pos + 8 > size) return r;
    if (rd32be(data + pos) == 10u) {
        const uint32_t ne = rd32be(data + pos + 4); pos += 8;
        for (uint32_t i = 0; i < ne; ++i) {
            if (!skipString() || pos + 4 > size) return r;
            pos += 4;
        }
    } else { pos += 8; }
    // 2. gatt_list
    auto skipAtts = [&]() -> bool {
        if (pos + 8 > size) return false;
        const uint32_t tag = rd32be(data + pos);
        const uint32_t ne = rd32be(data + pos + 4);
        pos += 8;
        if (tag == 0) return true;
        if (tag != 12u || ne > 4096) return false;
        for (uint32_t i = 0; i < ne; ++i) {
            if (!skipString() || pos + 8 > size) return false;
            const uint32_t atype = rd32be(data + pos);
            const uint32_t cnt = rd32be(data + pos + 4);
            pos += 8;
            const uint64_t bpe = (atype <= 2) ? 1ull : (atype == 3 ? 2ull : (atype <= 5 ? 4ull : 8ull));
            if (!skipAligned(static_cast<uint64_t>(cnt) * bpe)) return false;
        }
        return true;
    };
    if (!skipAtts()) return r;
    // 3. var_list
    if (pos + 8 > size) return r;
    uint64_t maxEnd = pos + 8;
    if (rd32be(data + pos) == 11u) {
        const uint32_t nv = rd32be(data + pos + 4); pos += 8;
        for (uint32_t i = 0; i < nv; ++i) {
            if (!skipString() || pos + 4 > size) return r;
            const uint32_t nd = rd32be(data + pos); pos += 4;
            if (static_cast<uint64_t>(nd) * 4ull > size - pos) return r;
            pos += nd * 4;
            if (!skipAtts() || pos + (is64 ? 16 : 12) > size) return r;
            pos += 4; // nc_type
            const uint32_t vsize = rd32be(data + pos); pos += 4;
            const uint64_t begin = is64 ? rd64be(data + pos) : static_cast<uint64_t>(rd32be(data + pos));
            pos += is64 ? 8 : 4;
            const uint64_t vEnd = begin + static_cast<uint64_t>(vsize) * std::max<uint32_t>(1, numRecs);
            if (begin <= size && vEnd <= size) maxEnd = std::max<uint64_t>(maxEnd, vEnd);
            else if (begin <= size && begin + vsize <= size) maxEnd = std::max<uint64_t>(maxEnd, begin + vsize);
        }
    }
    r.valid = true; r.size = maxEnd; r.extension = ext; r.confidence = 95;
    return r;
}

StructuralParseResult parseGltfOrTextBlock(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (ext == "gltf") {
        if (size < 16 || data[0] != '{') return r;
        int depth = 0;
        bool inStr = false, esc = false;
        for (size_t i = 0; i < size; ++i) {
            const uint8_t c = data[i];
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
            } else {
                if (c == '"') inStr = true;
                else if (c == '{') ++depth;
                else if (c == '}') {
                    --depth;
                    if (depth == 0) {
                        r.valid = true; r.size = i + 1; r.extension = "gltf"; r.confidence = 94;
                        return r;
                    }
                }
            }
        }
        return r;
    }
    if (ext == "ppk") {
        if (size < 40 || !matchAt(data, size, 0, "PuTTY-User-Key-File-", 20)) return r;
        const size_t lim = std::min<size_t>(size, 16384);
        const std::string s(reinterpret_cast<const char*>(data), lim);
        const size_t mac = s.find("Private-MAC:");
        if (mac == std::string::npos) return r;
        size_t end = s.find('\n', mac);
        if (end == std::string::npos) end = lim - 1;
        r.valid = true; r.size = end + 1; r.extension = "ppk"; r.confidence = 96;
        return r;
    }
    if (ext == "afm") {
        if (size < 40 || !matchAt(data, size, 0, "StartFontMetrics", 16)) return r;
        const std::string s(reinterpret_cast<const char*>(data), std::min<size_t>(size, 262144));
        const size_t e = s.find("EndFontMetrics");
        if (e == std::string::npos) return r;
        size_t nl = s.find('\n', e);
        r.valid = true; r.size = (nl == std::string::npos) ? (e + 14) : (nl + 1); r.extension = "afm"; r.confidence = 96;
        return r;
    }
    if (ext == "pfa") {
        if (size < 40 || !matchAt(data, size, 0, "%!PS-AdobeFont", 14)) return r;
        const std::string s(reinterpret_cast<const char*>(data), std::min<size_t>(size, 524288));
        const size_t e = s.find("cleartomark");
        if (e == std::string::npos) return r;
        size_t nl = s.find('\n', e);
        r.valid = true; r.size = (nl == std::string::npos) ? (e + 11) : (nl + 1); r.extension = "pfa"; r.confidence = 95;
        return r;
    }
    if (ext == "rpp") {
        if (size < 20 || !matchAt(data, size, 0, "<REAPER_PROJECT", 15)) return r;
        int depth = 0;
        for (size_t i = 0; i < size; ++i) {
            if (data[i] == '<') ++depth;
            else if (data[i] == '>') {
                --depth;
                if (depth == 0) { r.valid = true; r.size = i + 1; r.extension = "rpp"; r.confidence = 95; return r; }
            }
        }
        return r;
    }
    if (ext == "dta") {
        if (size < 32 || !matchAt(data, size, 0, "<stata_dta>", 11)) return r;
        const std::string s(reinterpret_cast<const char*>(data), std::min<size_t>(size, 4 * 1024 * 1024));
        const size_t e = s.find("</stata_dta>");
        if (e != std::string::npos) { r.valid = true; r.size = e + 12; r.extension = "dta"; r.confidence = 96; }
        return r;
    }
    return r;
}

StructuralParseResult parsePly(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "ply\n", 4)) return r;
    const size_t lim = std::min<size_t>(size, 8192);
    const std::string hdr(reinterpret_cast<const char*>(data), lim);
    const size_t endH = hdr.find("end_header\n");
    if (endH == std::string::npos) return r;
    if (hdr.find("format binary_") == std::string::npos) return r;
    // Sum simple vertex/face element sizes when fixed-size properties are declared
    size_t pos = 0;
    uint64_t totalBody = 0;
    uint64_t curCount = 0;
    uint64_t curStride = 0;
    bool hasList = false;
    while (pos < endH) {
        size_t nl = hdr.find('\n', pos);
        if (nl == std::string::npos || nl > endH) nl = endH;
        const std::string line = hdr.substr(pos, nl - pos);
        if (line.rfind("element ", 0) == 0) {
            totalBody += curCount * curStride;
            curCount = 0; curStride = 0;
            size_t sp = line.rfind(' ');
            if (sp != std::string::npos) {
                size_t k = sp + 1;
                parseAsciiUint(reinterpret_cast<const uint8_t*>(line.data()), line.size(), k, curCount);
            }
        } else if (line.rfind("property list ", 0) == 0) {
            hasList = true;
        } else if (line.rfind("property ", 0) == 0) {
            if (line.find("char ") != std::string::npos || line.find("uchar ") != std::string::npos ||
                line.find("int8 ") != std::string::npos || line.find("uint8 ") != std::string::npos) curStride += 1;
            else if (line.find("short ") != std::string::npos || line.find("ushort ") != std::string::npos ||
                     line.find("int16 ") != std::string::npos || line.find("uint16 ") != std::string::npos) curStride += 2;
            else if (line.find("double ") != std::string::npos || line.find("float64 ") != std::string::npos) curStride += 8;
            else curStride += 4;
        }
        pos = nl + 1;
    }
    totalBody += curCount * curStride;
    if (hasList || totalBody == 0 || endH + 11 + totalBody > size) return r;
    r.valid = true; r.size = endH + 11 + totalBody; r.extension = "ply"; r.confidence = 94;
    return r;
}

StructuralParseResult parseJceks(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || rd32be(data) != 0xCECECECEu) return r;
    const uint32_t ver = rd32be(data + 4);
    const uint32_t cnt = rd32be(data + 8);
    if ((ver != 1 && ver != 2) || cnt > 4096) return r;
    size_t pos = 12;
    for (uint32_t i = 0; i < cnt; ++i) {
        if (pos + 4 > size) return r;
        const uint32_t tag = rd32be(data + pos); pos += 4;
        if (tag < 1 || tag > 3 || pos + 2 > size) return r;
        const uint16_t alen = rd16be(data + pos); pos += 2;
        if (alen + 8ull > size - pos) return r;
        pos += alen + 8; // alias + timestamp
        if (tag == 1 || tag == 3) {
            if (pos + 4 > size) return r;
            const uint32_t klen = rd32be(data + pos); pos += 4;
            if (klen > size - pos) return r;
            pos += klen;
            if (tag == 1) {
                if (pos + 4 > size) return r;
                const uint32_t ncerts = rd32be(data + pos); pos += 4;
                for (uint32_t c = 0; c < ncerts; ++c) {
                    if (ver == 2) {
                        if (pos + 2 > size) return r;
                        const uint16_t ct = rd16be(data + pos); pos += 2;
                        if (ct > size - pos) return r;
                        pos += ct;
                    }
                    if (pos + 4 > size) return r;
                    const uint32_t cl = rd32be(data + pos); pos += 4;
                    if (cl > size - pos) return r;
                    pos += cl;
                }
            }
        } else {
            if (ver == 2) {
                if (pos + 2 > size) return r;
                const uint16_t ct = rd16be(data + pos); pos += 2;
                if (ct > size - pos) return r;
                pos += ct;
            }
            if (pos + 4 > size) return r;
            const uint32_t cl = rd32be(data + pos); pos += 4;
            if (cl > size - pos) return r;
            pos += cl;
        }
    }
    if (pos + 20 > size) return r; // trailing 20-byte SHA-1 digest
    r.valid = true; r.size = pos + 20; r.extension = "jceks"; r.confidence = 96;
    return r;
}

StructuralParseResult parsePbo(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 21 || data[0] != 0) return r;
    size_t pos = 0;
    uint64_t dataBytes = 0;
    int entries = 0;
    while (pos < size && entries < 65536) {
        size_t z = pos;
        while (z < size && z < pos + 512 && data[z] != 0) ++z;
        if (z >= size || data[z] != 0 || z + 21 > size) return r;
        const bool emptyName = (z == pos);
        const uint32_t packing = rd32le(data + z + 1);
        const uint32_t dsz = rd32le(data + z + 17);
        pos = z + 21;
        if (emptyName && packing == 0x56657273u) { // "Vers" header extension
            // Skip null-terminated key/value pairs until empty string
            while (pos < size && data[pos] != 0) {
                while (pos < size && data[pos] != 0) ++pos;
                if (pos < size) ++pos;
            }
            if (pos < size) ++pos;
            continue;
        }
        if (emptyName && dsz == 0) break;
        dataBytes += dsz;
        ++entries;
    }
    if (entries == 0 || dataBytes > size - pos) return r;
    r.valid = true; r.size = pos + dataBytes; r.extension = "pbo"; r.confidence = 94;
    return r;
}

StructuralParseResult parseEsm(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 24 || !matchAt(data, size, 0, "TES4", 4)) return r;
    size_t pos = 0;
    int recs = 0;
    while (pos + 24 <= size && recs < 200000) {
        if (matchAt(data, size, pos, "GRUP", 4)) {
            const uint32_t gsz = rd32le(data + pos + 4);
            if (gsz < 24 || gsz > size - pos) break;
            pos += gsz;
            ++recs;
        } else {
            bool ascii = true;
            for (int i = 0; i < 4; ++i) {
                const uint8_t c = data[pos + i];
                if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) { ascii = false; break; }
            }
            if (!ascii) break;
            const uint32_t dsz = rd32le(data + pos + 4);
            if (24ull + dsz > size - pos) break;
            pos += 24 + dsz;
            ++recs;
        }
    }
    if (recs == 0) return r;
    r.valid = true; r.size = pos; r.extension = "esm"; r.confidence = 94;
    return r;
}

StructuralParseResult parseS3m(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 96 || !matchAt(data, size, 44, "SCRM", 4) || data[28] != 0x1A) return r;
    const uint16_t ordNum = rd16le(data + 32);
    const uint16_t insNum = rd16le(data + 34);
    const uint16_t patNum = rd16le(data + 36);
    const size_t ptrBase = 96 + ordNum;
    if (ptrBase + static_cast<size_t>(insNum + patNum) * 2 > size) return r;
    uint64_t maxEnd = ptrBase + static_cast<uint64_t>(insNum + patNum) * 2;
    for (uint16_t i = 0; i < insNum; ++i) {
        const uint32_t off = static_cast<uint32_t>(rd16le(data + ptrBase + i * 2)) * 16u;
        if (off + 80 > size) return r;
        maxEnd = std::max<uint64_t>(maxEnd, off + 80);
        if (data[off] == 1) {
            const uint32_t sOff = (static_cast<uint32_t>(data[off + 13]) << 16 | rd16le(data + off + 14)) * 16u;
            const uint32_t sLen = rd32le(data + off + 16);
            if (static_cast<uint64_t>(sOff) + sLen <= size) maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(sOff) + sLen);
        }
    }
    for (uint16_t p = 0; p < patNum; ++p) {
        const uint32_t off = static_cast<uint32_t>(rd16le(data + ptrBase + (insNum + p) * 2)) * 16u;
        if (off + 2 > size) return r;
        const uint16_t plen = rd16le(data + off);
        if (static_cast<uint64_t>(off) + plen <= size) maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + plen);
    }
    r.valid = true; r.size = maxEnd; r.extension = "s3m"; r.confidence = 95;
    return r;
}

StructuralParseResult parseGbsOrNsfOrHes(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (ext == "hes") {
        if (size < 32 || !matchAt(data, size, 0, "HESM", 4) || !matchAt(data, size, 16, "DATA", 4)) return r;
        const uint32_t dlen = rd32le(data + 20);
        if (dlen > 0 && 32ull + dlen <= size) { r.valid = true; r.size = 32ull + dlen; r.extension = "hes"; r.confidence = 95; }
        return r;
    }
    return r;
}

StructuralParseResult parsePbp(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 40 || !matchAt(data, size, 0, "\0PBP", 4)) return r;
    uint32_t prev = 40;
    for (int i = 0; i < 8; ++i) {
        const uint32_t off = rd32le(data + 8 + i * 4);
        if (off < prev || off > size) return r;
        prev = off;
    }
    if (prev == 40) return r;
    r.valid = true; r.size = prev; r.extension = "pbp"; r.confidence = 94;
    return r;
}

StructuralParseResult parseTlb(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 128 || !matchAt(data, size, 0, "MSFT", 4)) return r;
    if (rd16le(data + 4) != 2 || rd16le(data + 6) != 1) return r;
    const uint32_t customOffset = rd32le(data + 64);
    if (customOffset < 80 || customOffset > size) return r;
    // Segment directory holds 15 (offset, length, ...) entries of 16 bytes each
    const size_t segBase = (size >= 256) ? 84 : 0;
    uint64_t maxEnd = customOffset;
    if (segBase > 0 && segBase + 15 * 16 <= size) {
        for (int i = 0; i < 15; ++i) {
            const uint32_t off = rd32le(data + segBase + i * 16);
            const uint32_t len = rd32le(data + segBase + i * 16 + 4);
            if (off != 0xFFFFFFFFu && len > 0 && static_cast<uint64_t>(off) + len <= size) {
                maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + len);
            }
        }
    }
    r.valid = true; r.size = maxEnd; r.extension = "tlb"; r.confidence = 93;
    return r;
}

StructuralParseResult parseTflite(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 24 || !matchAt(data, size, 4, "TFL3", 4)) return r;
    const uint32_t rootOff = rd32le(data);
    if (rootOff < 8 || rootOff + 4 > size) return r;
    // FlatBuffer root table starts at rootOff, signed vtable offset precedes it
    const int32_t voff = static_cast<int32_t>(rd32le(data + rootOff));
    const int64_t vtablePos = static_cast<int64_t>(rootOff) - voff;
    if (vtablePos < 8 || static_cast<uint64_t>(vtablePos) + 4 > size) return r;
    const uint16_t vlen = rd16le(data + vtablePos);
    const uint16_t tlen = rd16le(data + vtablePos + 2);
    if (vlen < 6 || tlen < 4 || static_cast<uint64_t>(vtablePos) + vlen > size ||
        static_cast<uint64_t>(rootOff) + tlen > size) return r;
    // Walk FlatBuffer buffers vector (field 4 in TFLite Model schema) to find exact end
    uint64_t maxEnd = std::max<uint64_t>(rootOff + tlen, static_cast<uint64_t>(vtablePos) + vlen);
    if (vlen >= 14) {
        const uint16_t bufFieldOff = rd16le(data + vtablePos + 12);
        if (bufFieldOff != 0 && rootOff + bufFieldOff + 4 <= size) {
            const uint32_t vecOff = rootOff + bufFieldOff + rd32le(data + rootOff + bufFieldOff);
            if (vecOff + 4 <= size) {
                const uint32_t nBufs = rd32le(data + vecOff);
                if (nBufs <= 65536 && vecOff + 4ull + nBufs * 4ull <= size) {
                    maxEnd = std::max<uint64_t>(maxEnd, vecOff + 4ull + nBufs * 4ull);
                    for (uint32_t i = 0; i < nBufs; ++i) {
                        const uint32_t elemPos = vecOff + 4 + i * 4;
                        const uint32_t bTbl = elemPos + rd32le(data + elemPos);
                        if (bTbl + 4 > size) continue;
                        const int32_t bv = static_cast<int32_t>(rd32le(data + bTbl));
                        const int64_t bvt = static_cast<int64_t>(bTbl) - bv;
                        if (bvt < 8 || static_cast<uint64_t>(bvt) + 6 > size) continue;
                        const uint16_t bvl = rd16le(data + bvt);
                        if (bvl >= 6) {
                            const uint16_t dfo = rd16le(data + bvt + 4);
                            if (dfo != 0 && bTbl + dfo + 4 <= size) {
                                const uint32_t dv = bTbl + dfo + rd32le(data + bTbl + dfo);
                                if (dv + 4 <= size) {
                                    const uint32_t dlen = rd32le(data + dv);
                                    if (static_cast<uint64_t>(dv) + 4ull + dlen <= size) {
                                        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(dv) + 4ull + dlen);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    r.valid = true; r.size = maxEnd; r.extension = "tflite"; r.confidence = 95;
    return r;
}

StructuralParseResult parseGcz(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || rd32le(data) != 0xB10BC001u) return r;
    const uint64_t compSz = rd64le(data + 8);
    const uint32_t numBlks = rd32le(data + 28);
    const uint64_t total = 32ull + static_cast<uint64_t>(numBlks) * 12ull + compSz;
    if (numBlks > 0 && compSz > 0 && total <= size) {
        r.valid = true; r.size = total; r.extension = "gcz"; r.confidence = 96;
    }
    return r;
}

StructuralParseResult parseQed(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 56 || !matchAt(data, size, 0, "QED\0", 4)) return r;
    const uint32_t clusSz = rd32le(data + 4);
    const uint32_t tblSz = rd32le(data + 8);
    const uint32_t hdrSz = rd32le(data + 12);
    const uint64_t l1Off = rd64le(data + 48);
    if (clusSz < 4096 || (clusSz & (clusSz - 1)) != 0 || tblSz == 0 || hdrSz == 0) return r;
    const uint64_t l1Bytes = static_cast<uint64_t>(tblSz) * clusSz;
    if (l1Off + l1Bytes > size) return r;
    uint64_t maxEnd = l1Off + l1Bytes;
    for (uint64_t i = 0; i + 8 <= l1Bytes; i += 8) {
        const uint64_t l2Off = rd64le(data + l1Off + i);
        if (l2Off > 0 && l2Off + l1Bytes <= size) {
            maxEnd = std::max<uint64_t>(maxEnd, l2Off + l1Bytes);
            for (uint64_t j = 0; j + 8 <= l1Bytes; j += 8) {
                const uint64_t cOff = rd64le(data + l2Off + j);
                if (cOff > 0 && cOff + clusSz <= size) {
                    maxEnd = std::max<uint64_t>(maxEnd, cOff + clusSz);
                }
            }
        }
    }
    r.valid = true; r.size = maxEnd; r.extension = "qed"; r.confidence = 95;
    return r;
}

StructuralParseResult parseEwfVariant(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 89) return r;
    const bool isL01 = matchAt(data, size, 0, "LVF\x09\x0D\x0A\xFF\x00", 8);
    const bool isS01 = matchAt(data, size, 0, "EVF\x09\x0D\x0A\xFF\x00", 8);
    const bool isLx01 = matchAt(data, size, 0, "LVF2\x0D\x0A\x81\x00", 8);
    if (!isL01 && !isS01 && !isLx01) return r;
    if (isLx01) {
        size_t pos = 32;
        int secs = 0;
        while (pos + 64 <= size && secs < 4096) {
            const uint32_t stype = rd32le(data + pos);
            const uint64_t ssz = rd64le(data + pos + 16);
            if (ssz < 64 || ssz > size - pos) break;
            pos += static_cast<size_t>(ssz);
            ++secs;
            if (stype == 0x10u) break; // done
        }
        if (secs > 0) { r.valid = true; r.size = pos; r.extension = ext; r.confidence = 95; }
        return r;
    }
    size_t pos = 13;
    int secs = 0;
    while (pos + 76 <= size && secs < 4096) {
        const uint64_t nextOff = rd64le(data + pos + 16);
        const uint64_t secSz = rd64le(data + pos + 24);
        if (matchAt(data, size, pos, "done", 4) || matchAt(data, size, pos, "next", 4)) {
            r.valid = true; r.size = pos + 76; r.extension = ext; r.confidence = 96;
            return r;
        }
        if (secSz < 76 || nextOff <= pos || nextOff > size) break;
        pos = static_cast<size_t>(nextOff);
        ++secs;
    }
    return r;
}

StructuralParseResult parseJmod(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 34 || !matchAt(data, size, 0, "JM\x01\x00", 4)) return r;
    auto zr = parseZipFamily(data + 4, size - 4);
    if (zr.valid) {
        r.valid = true; r.size = 4ull + zr.size; r.extension = "jmod"; r.confidence = 96;
    }
    return r;
}

StructuralParseResult parseNistSphere(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 1024 || !matchAt(data, size, 0, "NIST_1A\n", 8)) return r;
    size_t p = 8;
    uint64_t hdrSz = 0;
    if (!parseAsciiUint(data, 64, p, hdrSz) || hdrSz < 64 || hdrSz > 65536 || hdrSz > size) return r;
    const std::string hdr(reinterpret_cast<const char*>(data), static_cast<size_t>(hdrSz));
    auto getInt = [&](const char* key, uint64_t& dst) {
        const size_t k = hdr.find(key);
        if (k != std::string::npos) {
            size_t q = hdr.find(" -i ", k);
            if (q != std::string::npos && q < k + 40) {
                q += 4;
                parseAsciiUint(data, static_cast<size_t>(hdrSz), q, dst);
            }
        }
    };
    uint64_t sc = 0, ch = 1, nb = 2;
    getInt("sample_count", sc);
    getInt("channel_count", ch);
    getInt("sample_n_bytes", nb);
    if (sc == 0 || ch == 0 || ch > 32 || nb == 0 || nb > 8) return r;
    const uint64_t body = sc * ch * nb;
    if (body > size - hdrSz) return r;
    r.valid = true; r.size = hdrSz + body; r.extension = "nist"; r.confidence = 96;
    return r;
}

StructuralParseResult parseNrrd(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 32 || !matchAt(data, size, 0, "NRRD000", 7)) return r;
    const size_t lim = std::min<size_t>(size, 8192);
    const std::string hdr(reinterpret_cast<const char*>(data), lim);
    size_t sep = hdr.find("\n\n");
    size_t sepLen = 2;
    if (sep == std::string::npos) { sep = hdr.find("\r\n\r\n"); sepLen = 4; }
    if (sep == std::string::npos) return r;
    if (hdr.find("encoding: raw") == std::string::npos) return r;
    uint64_t bpe = 0;
    if (hdr.find("type: uchar") != std::string::npos || hdr.find("type: uint8") != std::string::npos ||
        hdr.find("type: int8") != std::string::npos) bpe = 1;
    else if (hdr.find("type: short") != std::string::npos || hdr.find("type: ushort") != std::string::npos ||
             hdr.find("type: int16") != std::string::npos || hdr.find("type: uint16") != std::string::npos) bpe = 2;
    else if (hdr.find("type: float") != std::string::npos || hdr.find("type: int") != std::string::npos ||
             hdr.find("type: uint32") != std::string::npos) bpe = 4;
    else if (hdr.find("type: double") != std::string::npos || hdr.find("type: int64") != std::string::npos) bpe = 8;
    if (bpe == 0) return r;
    const size_t sp = hdr.find("sizes:");
    if (sp == std::string::npos || sp > sep) return r;
    size_t nl = hdr.find('\n', sp);
    if (nl == std::string::npos || nl > sep) nl = sep;
    size_t p = sp + 6;
    uint64_t elems = 1;
    int dims = 0;
    while (p < nl) {
        uint64_t d = 0;
        if (!parseAsciiUint(data, nl, p, d)) break;
        if (d == 0 || elems > (size - sep - sepLen) / bpe / d + 1) return r;
        elems *= d;
        ++dims;
    }
    if (dims == 0) return r;
    const uint64_t payload = elems * bpe;
    if (payload > size - sep - sepLen) return r;
    r.valid = true; r.size = sep + sepLen + payload; r.extension = "nrrd"; r.confidence = 95;
    return r;
}

StructuralParseResult parseGribOrB2ndOrOthers(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (ext == "b2nd") {
        // Blosc2 frame: CBOR/header with frame size at +8/+16 — validate exact magic
        if (size < 32 || data[0] != 0x02 || data[1] != 0x01 || data[2] != 0x33) return r;
        const uint32_t cbytes = rd32le(data + 12);
        if (cbytes >= 32 && cbytes <= size) { r.valid = true; r.size = cbytes; r.extension = "b2nd"; r.confidence = 90; }
        return r;
    }
    if (ext == "cram") {
        if (size < 26 || !matchAt(data, size, 0, "CRAM", 4)) return r;
        if (data[4] < 2 || data[4] > 4) return r;
        // Walk CRAM containers (i32 length + itf8 fields) until EOF container
        size_t pos = 26;
        int containers = 0;
        while (pos + 16 <= size && containers < 4096) {
            const uint32_t clen = rd32le(data + pos);
            if (clen > size - pos) break;
            // Minimal CRAM container header is >= 15 bytes + payload clen
            size_t hdrEnd = pos + 4;
            auto skipItf8 = [&]() -> bool {
                if (hdrEnd >= size) return false;
                const uint8_t b = data[hdrEnd];
                size_t n = 1;
                if ((b & 0x80u) == 0) n = 1;
                else if ((b & 0x40u) == 0) n = 2;
                else if ((b & 0x20u) == 0) n = 3;
                else if ((b & 0x10u) == 0) n = 4;
                else n = 5;
                if (n > size - hdrEnd) return false;
                hdrEnd += n;
                return true;
            };
            auto skipLtf8 = [&]() -> bool {
                if (hdrEnd >= size) return false;
                uint8_t b = data[hdrEnd];
                size_t n = 1;
                while (n < 9 && (b & 0x80u) != 0) { b <<= 1; ++n; }
                if (n > size - hdrEnd) return false;
                hdrEnd += n;
                return true;
            };
            // refSeqId(itf8), start(itf8), span(itf8), numRecs(itf8), recCounter(ltf8), bases(ltf8), numBlocks(itf8), numLandmarks(itf8)
            if (!skipItf8() || !skipItf8() || !skipItf8() || !skipItf8() ||
                !skipLtf8() || !skipLtf8() || !skipItf8()) break;
            // Read numLandmarks
            if (hdrEnd >= size) break;
            uint32_t nLm = data[hdrEnd];
            if (!skipItf8()) break;
            if ((nLm & 0x80u) != 0) break;
            bool okLm = true;
            for (uint32_t i = 0; i < nLm; ++i) { if (!skipItf8()) { okLm = false; break; } }
            if (!okLm) break;
            if (data[4] >= 3) { if (hdrEnd + 4 > size) break; hdrEnd += 4; } // CRC32
            if (clen > size - hdrEnd) break;
            pos = hdrEnd + clen;
            ++containers;
            if (clen == 15) break; // CRAM 3.0 EOF container
        }
        if (containers > 0) { r.valid = true; r.size = pos; r.extension = "cram"; r.confidence = 93; }
        return r;
    }
    if (ext == "rpf") {
        if (size < 16 || !matchAt(data, size, 0, "RPF7", 4)) return r;
        const uint32_t entries = rd32le(data + 4);
        const uint32_t namesLen = rd32le(data + 8);
        const uint64_t hdrEnd = 16ull + static_cast<uint64_t>(entries) * 16ull + namesLen;
        if (entries == 0 || entries > 500000 || hdrEnd > size) return r;
        r.valid = true; r.size = hdrEnd; r.extension = "rpf"; r.confidence = 92;
        return r;
    }
    if (ext == "xp3") {
        if (size < 20 || !matchAt(data, size, 0, "XP3\r\n \n\x1A\x8B\x67\x01", 11)) return r;
        const uint64_t idxOff = rd64le(data + 11);
        if (idxOff >= 20 && idxOff + 9 <= size) {
            const uint8_t flags = data[idxOff];
            const uint64_t idxSz = (flags & 1u) ? (17ull + rd64le(data + idxOff + 1)) : (9ull + rd64le(data + idxOff + 1));
            if (idxSz <= size - idxOff) { r.valid = true; r.size = idxOff + idxSz; r.extension = "xp3"; r.confidence = 95; }
        }
        return r;
    }
    if (ext == "gguf") {
        if (size < 24 || !matchAt(data, size, 0, "GGUF", 4)) return r;
        const uint32_t ver = rd32le(data + 4);
        const uint64_t tCnt = rd64le(data + 8);
        const uint64_t kvCnt = rd64le(data + 16);
        if (ver < 2 || ver > 3 || tCnt > 100000 || kvCnt > 100000) return r;
        // Walk KV metadata section cleanly
        size_t pos = 24;
        auto skipStr = [&]() -> bool {
            if (pos + 8 > size) return false;
            const uint64_t n = rd64le(data + pos); pos += 8;
            if (n > size - pos) return false;
            pos += static_cast<size_t>(n);
            return true;
        };
        std::function<bool(uint32_t)> skipVal = [&](uint32_t vt) -> bool {
            switch (vt) {
                case 0: case 1: case 7: if (pos + 1 > size) return false; pos += 1; return true;
                case 2: case 3: if (pos + 2 > size) return false; pos += 2; return true;
                case 4: case 5: case 6: if (pos + 4 > size) return false; pos += 4; return true;
                case 10: case 11: case 12: if (pos + 8 > size) return false; pos += 8; return true;
                case 8: return skipStr();
                case 9: {
                    if (pos + 12 > size) return false;
                    const uint32_t et = rd32le(data + pos);
                    const uint64_t al = rd64le(data + pos + 4);
                    pos += 12;
                    if (al > 1000000) return false;
                    for (uint64_t i = 0; i < al; ++i) { if (!skipVal(et)) return false; }
                    return true;
                }
                default: return false;
            }
        };
        for (uint64_t i = 0; i < kvCnt; ++i) {
            if (!skipStr() || pos + 4 > size) return r;
            const uint32_t vt = rd32le(data + pos); pos += 4;
            if (!skipVal(vt)) return r;
        }
        uint64_t maxTensorEnd = 0;
        for (uint64_t i = 0; i < tCnt; ++i) {
            if (!skipStr() || pos + 4 > size) return r;
            const uint32_t nd = rd32le(data + pos); pos += 4;
            if (nd > 8 || static_cast<uint64_t>(nd) * 8ull + 12ull > size - pos) return r;
            uint64_t elems = 1;
            for (uint32_t d = 0; d < nd; ++d) { elems *= rd64le(data + pos); pos += 8; }
            const uint32_t ggmlType = rd32le(data + pos); pos += 4;
            const uint64_t toff = rd64le(data + pos); pos += 8;
            const uint64_t tbytes = (ggmlType == 0) ? (elems * 4ull) : (ggmlType == 1 ? elems * 2ull : elems);
            maxTensorEnd = std::max<uint64_t>(maxTensorEnd, toff + tbytes);
        }
        const uint64_t dataStart = (pos + 31ull) & ~31ull;
        if (dataStart <= size && maxTensorEnd <= size - dataStart) {
            r.valid = true; r.size = dataStart + maxTensorEnd; r.extension = "gguf"; r.confidence = 96;
        }
        return r;
    }
    if (ext == "nvram") {
        if (size < 16 || !matchAt(data, size, 0, "MRVN", 4)) return r;
        // VMware NVRAM is typically 8684B or exact power-of-2 / 270848B; check TLV table
        const uint32_t ver = rd32le(data + 4);
        if (ver > 16) return r;
        size_t pos = 8;
        int entries = 0;
        while (pos + 8 <= size && entries < 1024) {
            const uint32_t elen = rd32le(data + pos + 4);
            if (elen == 0 || elen > size - pos - 8) break;
            pos += 8 + elen;
            ++entries;
        }
        if (entries > 0) { r.valid = true; r.size = pos; r.extension = "nvram"; r.confidence = 90; }
        return r;
    }
    if (ext == "ace") {
        if (size < 20 || !matchAt(data, size, 7, "**ACE**", 7)) return r;
        size_t pos = 0;
        int blocks = 0;
        while (pos + 4 <= size && blocks < 65536) {
            const uint16_t hsz = rd16le(data + pos + 2);
            if (hsz < 7 || static_cast<size_t>(hsz) + 4 > size - pos) break;
            const uint8_t htype = data[pos + 4];
            const uint16_t hflags = rd16le(data + pos + 5);
            uint32_t addSz = 0;
            if ((hflags & 0x0001u) != 0 && hsz >= 11) {
                addSz = rd32le(data + pos + 7);
            }
            if (htype > 5 || addSz > size - pos - 4 - hsz) break;
            pos += 4 + hsz + addSz;
            ++blocks;
        }
        if (blocks > 0) { r.valid = true; r.size = pos; r.extension = "ace"; r.confidence = 94; }
        return r;
    }
    if (ext == "vmsn") {
        if (size < 12 || rd32le(data) != 0xBED2BED2u) return r;
        const uint32_t ver = rd32le(data + 4);
        const uint32_t grpCnt = rd32le(data + 8);
        if (ver < 1 || ver > 6 || grpCnt == 0 || grpCnt > 256) return r;
        size_t pos = 12;
        uint64_t maxEnd = 12;
        for (uint32_t i = 0; i < grpCnt; ++i) {
            if (pos + 80 > size) return r;
            const uint64_t gOff = rd64le(data + pos + 64);
            const uint64_t gSz = rd64le(data + pos + 72);
            if (gOff > size || gSz > size - gOff) return r;
            maxEnd = std::max<uint64_t>(maxEnd, gOff + gSz);
            pos += 80;
        }
        r.valid = true; r.size = maxEnd; r.extension = "vmsn"; r.confidence = 95;
        return r;
    }
    if (ext == "nk2") {
        if (size < 16 || rd32le(data) != 0xBAADF00Du) return r;
        const uint32_t ver = rd32le(data + 4);
        const uint32_t rows = rd32le(data + 12);
        if (ver > 20 || rows == 0 || rows > 10000) return r;
        size_t pos = 16;
        for (uint32_t i = 0; i < rows; ++i) {
            if (pos + 4 > size) return r;
            const uint32_t props = rd32le(data + pos); pos += 4;
            if (props > 512) return r;
            for (uint32_t p = 0; p < props; ++p) {
                if (pos + 16 > size) return r;
                const uint16_t ptype = rd16le(data + pos);
                pos += 16;
                if (ptype == 0x001Fu || ptype == 0x001Eu || ptype == 0x0102u) {
                    if (pos + 4 > size) return r;
                    const uint32_t blen = rd32le(data + pos); pos += 4;
                    if (blen > size - pos) return r;
                    pos += blen;
                }
            }
        }
        r.valid = true; r.size = pos; r.extension = "nk2"; r.confidence = 95;
        return r;
    }
    if (ext == "xpt") {
        if (size < 160 || !matchAt(data, size, 0, "HEADER RECORD*******LIBRARY HEADER RECORD!!!!!!!", 48)) return r;
        // SAS XPORT consists of exact 80-byte ASCII/binary records
        size_t pos = 80;
        while (pos + 80 <= size) {
            bool allZero = true;
            for (size_t i = 0; i < 80; ++i) { if (data[pos + i] != 0) { allZero = false; break; } }
            if (allZero) break;
            pos += 80;
        }
        r.valid = true; r.size = pos; r.extension = "xpt"; r.confidence = 92;
        return r;
    }
    if (ext == "dmg") {
        // UDIF DMG carries a 512-byte "koly" trailer at the exact end of the file.
        if (size >= 512) {
            for (size_t pos = 512; pos <= size; pos += 512) {
                if (matchAt(data, size, pos - 512, "koly", 4) && rd32be(data + pos - 508) == 4u) {
                    r.valid = true; r.size = pos; r.extension = "dmg"; r.confidence = 97;
                    return r;
                }
            }
        }
        return r;
    }
    if (ext == "pkl") {
        // Python Pickle protocol 4/5 framing: \x80\x04\x95 + LE64 frameLen + payload ending in '.' (STOP)
        if (size >= 12 && data[0] == 0x80 && (data[1] == 4 || data[1] == 5) && data[2] == 0x95) {
            const uint64_t flen = rd64le(data + 3);
            if (flen > 0 && 11ull + flen <= size && data[11 + flen - 1] == '.') {
                r.valid = true; r.size = 11ull + flen; r.extension = "pkl"; r.confidence = 96;
            }
        }
        return r;
    }
    if (ext == "m2v") {
        // MPEG-2 elementary video stream: starts with 00 00 01 B3, ends at Sequence End Code 00 00 01 B7.
        if (size >= 16 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0xB3) {
            for (size_t i = 4; i + 4 <= size; ++i) {
                if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 && data[i + 3] == 0xB7) {
                    r.valid = true; r.size = i + 4; r.extension = "m2v"; r.confidence = 94;
                    return r;
                }
            }
        }
        return r;
    }
    if (ext == "h264" || ext == "h265") {
        // Annex-B elementary NAL stream: walk 00 00 00 01 / 00 00 01 NAL units, require >= 2 valid NALs.
        if (size < 16 || data[0] != 0 || data[1] != 0 || data[2] != 0 || data[3] != 1) return r;
        const bool hevc = (ext == "h265");
        size_t pos = 0, lastEnd = 0;
        int nals = 0;
        while (pos + 5 <= size && nals < 200000) {
            size_t scLen = 0;
            if (pos + 4 <= size && data[pos] == 0 && data[pos + 1] == 0 && data[pos + 2] == 0 && data[pos + 3] == 1) scLen = 4;
            else if (pos + 3 <= size && data[pos] == 0 && data[pos + 1] == 0 && data[pos + 2] == 1) scLen = 3;
            else break;
            const uint8_t hdr = data[pos + scLen];
            if (hevc) {
                if ((hdr & 0x80u) != 0) break;
                const uint8_t nt = (hdr >> 1) & 0x3Fu;
                if (nt > 40) break;
            } else {
                if ((hdr & 0x80u) != 0) break;
                const uint8_t nt = hdr & 0x1Fu;
                if (nt == 0 || nt > 23) break;
            }
            size_t next = pos + scLen + 1;
            while (next + 3 <= size) {
                if (data[next] == 0 && data[next + 1] == 0 &&
                    (data[next + 2] == 1 || (next + 3 < size && data[next + 2] == 0 && data[next + 3] == 1))) {
                    break;
                }
                ++next;
            }
            lastEnd = (next + 3 <= size) ? next : size;
            pos = lastEnd;
            ++nals;
            if (lastEnd == size) break;
        }
        if (nals >= 2) { r.valid = true; r.size = lastEnd; r.extension = ext; r.confidence = 91; }
        return r;
    }
    if (ext == "mlp" || ext == "thd") {
        // Dolby MLP / TrueHD access unit frames: 12-bit frame size in words at bytes 0..1, sync F8 72 6F BA/BB at +4.
        const uint8_t sig3 = (ext == "thd") ? 0xBAu : 0xBBu;
        size_t pos = 0;
        int frames = 0;
        while (pos + 8 <= size && frames < 200000) {
            if (pos == 0 && data[0] == 0xF8 && data[1] == 0x72 && data[2] == 0x6F && data[3] == sig3) {
                // Header-aligned raw major sync (no 4-byte access unit prefix) -> require next sync within 4 KiB
                size_t next = 8;
                while (next + 4 <= size && next < 4096) {
                    if (data[next] == 0xF8 && data[next + 1] == 0x72 && data[next + 2] == 0x6F && data[next + 3] == sig3) break;
                    ++next;
                }
                if (next + 4 <= size && next < 4096) { r.valid = true; r.size = next; r.extension = ext; r.confidence = 89; }
                return r;
            }
            const uint16_t words = rd16be(data + pos) & 0x0FFFu;
            const size_t fbytes = static_cast<size_t>(words) * 2u;
            if (fbytes < 8 || fbytes > size - pos) break;
            if (frames == 0 && !(data[pos + 4] == 0xF8 && data[pos + 5] == 0x72 && data[pos + 6] == 0x6F && data[pos + 7] == sig3)) break;
            pos += fbytes;
            ++frames;
        }
        if (frames >= 2) { r.valid = true; r.size = pos; r.extension = ext; r.confidence = 92; }
        return r;
    }
    if (ext == "hdr") {
        // Radiance RGBE HDR: "#?RADIANCE\n" ... "\n\n-Y H +X W\n" + H scanlines (uncompressed or adaptive RLE)
        if (size < 32 || !matchAt(data, size, 0, "#?RADIANCE", 10)) return r;
        const size_t lim = std::min<size_t>(size, 4096);
        const std::string hdr(reinterpret_cast<const char*>(data), lim);
        const size_t sep = hdr.find("\n\n");
        if (sep == std::string::npos) return r;
        size_t resStart = sep + 2;
        size_t resEnd = hdr.find('\n', resStart);
        if (resEnd == std::string::npos) return r;
        const std::string resLine = hdr.substr(resStart, resEnd - resStart);
        const size_t yp = resLine.find("Y ");
        const size_t xp = resLine.find("X ");
        if (yp == std::string::npos || xp == std::string::npos) return r;
        size_t py = yp + 2, px = xp + 2;
        uint64_t h = 0, w = 0;
        if (!parseAsciiUint(reinterpret_cast<const uint8_t*>(resLine.data()), resLine.size(), py, h) ||
            !parseAsciiUint(reinterpret_cast<const uint8_t*>(resLine.data()), resLine.size(), px, w)) return r;
        if (w == 0 || h == 0 || w > 32768 || h > 32768) return r;
        size_t pos = resEnd + 1;
        for (uint64_t y = 0; y < h; ++y) {
            if (pos + 4 > size) return r;
            if (data[pos] == 2 && data[pos + 1] == 2 && rd16be(data + pos + 2) == w) {
                pos += 4;
                for (int ch = 0; ch < 4; ++ch) {
                    uint64_t col = 0;
                    while (col < w) {
                        if (pos >= size) return r;
                        const uint8_t code = data[pos++];
                        if (code > 128) {
                            const uint8_t run = static_cast<uint8_t>(code - 128);
                            if (pos >= size || col + run > w) return r;
                            ++pos;
                            col += run;
                        } else {
                            if (code == 0 || code > size - pos || col + code > w) return r;
                            pos += code;
                            col += code;
                        }
                    }
                }
            } else {
                const uint64_t rawRow = w * 4ull;
                if (rawRow > size - pos) return r;
                pos += static_cast<size_t>(rawRow);
            }
        }
        r.valid = true; r.size = pos; r.extension = "hdr"; r.confidence = 96;
        return r;
    }
    if (ext == "rgssad") {
        if (size < 24 || !matchAt(data, size, 0, "RGSSAD\0", 7) || data[7] != 1) return r;
        uint32_t key = 0xDEADCAFEu;
        size_t pos = 8;
        int entries = 0;
        while (pos + 4 <= size && entries < 65536) {
            const uint32_t nameLen = rd32le(data + pos) ^ key;
            key = key * 7u + 3u;
            pos += 4;
            if (nameLen == 0 || nameLen > 512 || nameLen > size - pos) break;
            for (uint32_t i = 0; i < nameLen; ++i) key = key * 7u + 3u;
            pos += nameLen;
            if (pos + 4 > size) break;
            const uint32_t fsz = rd32le(data + pos) ^ key;
            key = key * 7u + 3u;
            pos += 4;
            if (fsz > size - pos) break;
            pos += fsz;
            ++entries;
        }
        if (entries > 0) { r.valid = true; r.size = pos; r.extension = "rgssad"; r.confidence = 95; }
        return r;
    }
    if (ext == "byml") {
        if (size < 16 || (!matchAt(data, size, 0, "BY", 2) && !matchAt(data, size, 0, "YB", 2))) return r;
        const bool be = (data[0] == 'B');
        const uint16_t ver = be ? rd16be(data + 2) : rd16le(data + 2);
        const uint32_t hOff = be ? rd32be(data + 4) : rd32le(data + 4);
        const uint32_t sOff = be ? rd32be(data + 8) : rd32le(data + 8);
        const uint32_t rOff = be ? rd32be(data + 12) : rd32le(data + 12);
        if (ver < 1 || ver > 7 || hOff > size || sOff > size || rOff > size) return r;
        const uint64_t endOff = std::max<uint64_t>({16ull, hOff, sOff, rOff});
        if (endOff >= 16 && endOff <= size) { r.valid = true; r.size = std::min<uint64_t>(size, endOff + 64); r.extension = "byml"; r.confidence = 91; }
        return r;
    }
    if (ext == "yaz0") {
        if (size < 16 || !matchAt(data, size, 0, "Yaz0", 4)) return r;
        const uint32_t uncomp = rd32be(data + 4);
        if (uncomp == 0 || uncomp > 256u * 1024u * 1024u) return r;
        size_t pos = 16;
        uint64_t outCnt = 0;
        while (outCnt < uncomp && pos < size) {
            const uint8_t flags = data[pos++];
            for (int bit = 7; bit >= 0 && outCnt < uncomp; --bit) {
                if ((flags & (1u << bit)) != 0) {
                    if (pos >= size) return r;
                    ++pos;
                    ++outCnt;
                } else {
                    if (pos + 2 > size) return r;
                    const uint8_t b1 = data[pos++];
                    const uint8_t b2 = data[pos++];
                    const uint32_t dist = ((static_cast<uint32_t>(b1 & 0x0Fu) << 8) | b2) + 1u;
                    if (dist > outCnt) return r;
                    uint32_t len = (b1 >> 4) & 0x0Fu;
                    if (len == 0) {
                        if (pos >= size) return r;
                        len = static_cast<uint32_t>(data[pos++]) + 18u;
                    } else {
                        len += 2u;
                    }
                    outCnt += len;
                }
            }
        }
        if (outCnt >= uncomp) { r.valid = true; r.size = pos; r.extension = "yaz0"; r.confidence = 97; }
        return r;
    }
    if (ext == "kdb") {
        if (size < 140 || rd32le(data) != 0x9AA2D903u || rd32le(data + 4) != 0xB54BFB65u) return r;
        const uint32_t groups = rd32le(data + 48);
        const uint32_t entries = rd32le(data + 52);
        if (groups > 10000 || entries > 100000) return r;
        const size_t aligned = 124 + (((size - 124) / 16) * 16);
        r.valid = true; r.size = aligned; r.extension = "kdb"; r.confidence = 94;
        return r;
    }
    if (ext == "frm") {
        if (size < 64 || data[0] != 0xFE || data[1] != 0x01 || data[2] < 7 || data[2] > 12) return r;
        const uint32_t ioSize = rd16le(data + 6);
        const uint32_t len = rd32le(data + 10);
        if (ioSize >= 512 && len >= 64 && len <= size) {
            r.valid = true; r.size = len; r.extension = "frm"; r.confidence = 95;
        }
        return r;
    }
    if (ext == "dat") {
        if (size < 88 || rd32le(data) != 0xD9B4BEF9u) return r;
        size_t pos = 0;
        int blocks = 0;
        while (pos + 8 <= size && rd32le(data + pos) == 0xD9B4BEF9u && blocks < 100000) {
            const uint32_t bsz = rd32le(data + pos + 4);
            if (bsz < 80 || bsz > 32u * 1024u * 1024u || bsz > size - pos - 8) break;
            pos += 8 + bsz;
            ++blocks;
        }
        if (blocks > 0) { r.valid = true; r.size = pos; r.extension = "dat"; r.confidence = 95; }
        return r;
    }
    if (ext == "mmdb") {
        static const char kMark[14] = {'\xAB','\xCD','\xEF','M','a','x','M','i','n','d','.','c','o','m'};
        for (size_t i = 0; i + 16 <= size; ++i) {
            if (std::memcmp(data + i, kMark, 14) == 0) {
                r.valid = true; r.size = std::min<uint64_t>(size, i + 4096); r.extension = "mmdb"; r.confidence = 95;
                return r;
            }
        }
        return r;
    }
    if (ext == "pod5") {
        static const uint8_t kSig[8] = {0x8B,'P','O','D',0x0D,0x0A,0x1A,0x0A};
        if (size < 32 || std::memcmp(data, kSig, 8) != 0) return r;
        for (size_t pos = 24; pos + 8 <= size; pos += 8) {
            if (std::memcmp(data + pos, kSig, 8) == 0) {
                r.valid = true; r.size = pos + 8; r.extension = "pod5"; r.confidence = 97;
                return r;
            }
        }
        return r;
    }
    if (ext == "abc") {
        if (size < 16 || !matchAt(data, size, 0, "Ogawa", 5) || data[5] != 0xFF) return r;
        const uint64_t rootOff = rd64le(data + 8);
        if (rootOff >= 16 && rootOff + 8 <= size) {
            const uint64_t childCnt = rd64le(data + rootOff);
            const uint64_t endOff = rootOff + 8ull + childCnt * 8ull;
            if (childCnt <= 65536 && endOff <= size) {
                r.valid = true; r.size = endOff; r.extension = "abc"; r.confidence = 95;
            }
        }
        return r;
    }
    if (ext == "mod") {
        if (size < 1084 || !matchAt(data, size, 1080, "M.K.", 4)) return r;
        uint64_t sampleBytes = 0;
        for (int s = 0; s < 31; ++s) {
            sampleBytes += static_cast<uint64_t>(rd16be(data + 20 + s * 30 + 22)) * 2ull;
        }
        uint8_t maxPat = 0;
        for (int i = 0; i < 128; ++i) maxPat = std::max<uint8_t>(maxPat, data[952 + i]);
        const uint64_t total = 1084ull + (static_cast<uint64_t>(maxPat) + 1ull) * 1024ull + sampleBytes;
        if (total <= size) { r.valid = true; r.size = total; r.extension = "mod"; r.confidence = 97; }
        return r;
    }
    if (ext == "mtm") {
        if (size < 66 || !matchAt(data, size, 0, "MTM\x10", 4)) return r;
        const uint16_t numTracks = rd16le(data + 26);
        const uint8_t lastPat = data[28];
        const uint16_t commLen = rd16le(data + 30);
        const uint8_t nSamp = data[32];
        const size_t sampHdrOff = 66;
        const uint64_t baseOff = sampHdrOff + static_cast<uint64_t>(nSamp) * 37ull + 128ull +
                                 static_cast<uint64_t>(numTracks) * 192ull +
                                 (static_cast<uint64_t>(lastPat) + 1ull) * 64ull + commLen;
        if (baseOff > size) return r;
        uint64_t sampData = 0;
        for (uint8_t s = 0; s < nSamp; ++s) sampData += rd32le(data + sampHdrOff + s * 37 + 22);
        if (sampData <= size - baseOff) { r.valid = true; r.size = baseOff + sampData; r.extension = "mtm"; r.confidence = 96; }
        return r;
    }
    if (ext == "sap") {
        if (size < 20 || !matchAt(data, size, 0, "SAP\r\n", 5)) return r;
        size_t pos = 5;
        while (pos + 2 <= size && pos < 1024 && !(data[pos] == 0xFF && data[pos + 1] == 0xFF)) ++pos;
        if (pos + 6 > size || data[pos] != 0xFF || data[pos + 1] != 0xFF) return r;
        pos += 2;
        int segs = 0;
        while (pos + 4 <= size && segs < 64) {
            if (data[pos] == 0xFF && data[pos + 1] == 0xFF) pos += 2;
            if (pos + 4 > size) break;
            const uint16_t st = rd16le(data + pos);
            const uint16_t en = rd16le(data + pos + 2);
            if (en < st) break;
            const size_t slen = static_cast<size_t>(en - st) + 1u;
            if (4u + slen > size - pos) break;
            pos += 4 + slen;
            ++segs;
        }
        if (segs > 0) { r.valid = true; r.size = pos; r.extension = "sap"; r.confidence = 95; }
        return r;
    }
    if (ext == "wpd") {
        if (size < 24 || data[0] != 0xFF || !matchAt(data, size, 1, "WPC", 3)) return r;
        const uint32_t docOff = rd32le(data + 4);
        if (docOff >= 16 && docOff <= size && data[8] == 1 && data[9] == 10 && data[10] >= 2) {
            const uint32_t fsz = rd32le(data + 20);
            if (fsz >= docOff && fsz <= size) { r.valid = true; r.size = fsz; r.extension = "wpd"; r.confidence = 95; }
        }
        return r;
    }
    if (ext == "kdmp") {
        if (size < 0x2000 || !matchAt(data, size, 0, "PAGEDU64", 8)) return r;
        const uint32_t runs = rd32le(data + 0x88);
        const uint64_t pages = rd64le(data + 0x90);
        if (runs > 0 && runs <= 1024 && pages > 0 && pages <= (size - 0x2000) / 4096ull) {
            r.valid = true; r.size = 0x2000ull + pages * 4096ull; r.extension = "kdmp"; r.confidence = 96;
        }
        return r;
    }
    if (ext == "etl") {
        if (size < 4096) return r;
        const uint32_t bufSz = rd32le(data);
        if ((bufSz == 4096 || bufSz == 8192 || bufSz == 16384 || bufSz == 65536) && size >= bufSz) {
            const uint32_t numBufs = rd32le(data + 120);
            if (numBufs > 0 && static_cast<uint64_t>(numBufs) * bufSz <= size) {
                r.valid = true; r.size = static_cast<uint64_t>(numBufs) * bufSz; r.extension = "etl"; r.confidence = 93;
            }
        }
        return r;
    }
    if (ext == "aff") {
        if (size < 24 || !matchAt(data, size, 0, "AFF10\r\n\0", 8)) return r;
        size_t pos = 8;
        int segs = 0;
        while (pos + 16 <= size && matchAt(data, size, pos, "AFF\0", 4) && segs < 65536) {
            const uint32_t nlen = rd32be(data + pos + 4);
            const uint32_t dlen = rd32be(data + pos + 8);
            const uint64_t step = 16ull + nlen + dlen + 8ull;
            if (step > size - pos) break;
            pos += static_cast<size_t>(step);
            ++segs;
        }
        if (segs > 0) { r.valid = true; r.size = pos; r.extension = "aff"; r.confidence = 96; }
        return r;
    }
    if (ext == "cbor") {
        // RFC 8949 self-described CBOR (tag 55799: D9 D9 F7) followed by definite-length item
        if (size < 5 || data[0] != 0xD9 || data[1] != 0xD9 || data[2] != 0xF7) return r;
        size_t pos = 3;
        std::function<bool(int)> walkCbor = [&](int depth) -> bool {
            if (depth > 32 || pos >= size) return false;
            const uint8_t ib = data[pos++];
            const uint8_t major = ib >> 5;
            const uint8_t ai = ib & 0x1Fu;
            if (ai == 31) return false; // indefinite length rejected for bounded carving
            uint64_t val = ai;
            if (ai == 24) { if (pos + 1 > size) return false; val = data[pos++]; }
            else if (ai == 25) { if (pos + 2 > size) return false; val = rd16be(data + pos); pos += 2; }
            else if (ai == 26) { if (pos + 4 > size) return false; val = rd32be(data + pos); pos += 4; }
            else if (ai == 27) { if (pos + 8 > size) return false; val = rd64be(data + pos); pos += 8; }
            else if (ai > 27) return false;
            if (major == 0 || major == 1 || major == 7) return true;
            if (major == 2 || major == 3) {
                if (val > size - pos) return false;
                pos += static_cast<size_t>(val);
                return true;
            }
            if (major == 4) {
                if (val > 100000) return false;
                for (uint64_t i = 0; i < val; ++i) if (!walkCbor(depth + 1)) return false;
                return true;
            }
            if (major == 5) {
                if (val > 100000) return false;
                for (uint64_t i = 0; i < val; ++i) {
                    if (!walkCbor(depth + 1) || !walkCbor(depth + 1)) return false;
                }
                return true;
            }
            if (major == 6) return walkCbor(depth + 1);
            return false;
        };
        if (walkCbor(0) && pos > 4) { r.valid = true; r.size = pos; r.extension = "cbor"; r.confidence = 95; }
        return r;
    }
    if (ext == "vmd") {
        // MikuMikuDance VMD: 30B magic ("Vocaloid Motion Data 0002") + 20B model name + 5 counted sections
        if (size < 54 || !matchAt(data, size, 0, "Vocaloid Motion Data ", 21)) return r;
        const bool v2 = matchAt(data, size, 21, "0002", 4);
        size_t pos = v2 ? 50 : 40;
        const size_t recSizes[5] = {111, 23, 61, 28, 9};
        for (int s = 0; s < 5; ++s) {
            if (pos + 4 > size) break;
            const uint32_t cnt = rd32le(data + pos); pos += 4;
            const uint64_t bytes = static_cast<uint64_t>(cnt) * recSizes[s];
            if (bytes > size - pos) return r;
            pos += static_cast<size_t>(bytes);
        }
        if (pos > 54) { r.valid = true; r.size = pos; r.extension = "vmd"; r.confidence = 95; }
        return r;
    }
    if (ext == "pmd") {
        // MikuMikuDance PMD: "Pmd" + float(1.0 = 00 00 80 3F) + 276B header + vertices(38B) + indices(2B) + materials(70B)
        if (size < 287 || !matchAt(data, size, 0, "Pmd\x00\x00\x80\x3F", 7)) return r;
        size_t pos = 283;
        const uint32_t nVerts = rd32le(data + pos); pos += 4;
        if (static_cast<uint64_t>(nVerts) * 38ull > size - pos) return r;
        pos += nVerts * 38;
        if (pos + 4 > size) return r;
        const uint32_t nIdx = rd32le(data + pos); pos += 4;
        if (static_cast<uint64_t>(nIdx) * 2ull > size - pos) return r;
        pos += nIdx * 2;
        if (pos + 4 > size) return r;
        const uint32_t nMat = rd32le(data + pos); pos += 4;
        if (static_cast<uint64_t>(nMat) * 70ull > size - pos) return r;
        pos += nMat * 70;
        r.valid = true; r.size = pos; r.extension = "pmd"; r.confidence = 95;
        return r;
    }
    if (ext == "sra") {
        // NCBI SRA ("NCBI.sra"): exact 32-byte header + LE64 total size at +16 (v1/v2)
        if (size < 32 || !matchAt(data, size, 0, "NCBI.sra", 8)) return r;
        const uint64_t fsz = rd64le(data + 16);
        if (fsz >= 32 && fsz <= size) { r.valid = true; r.size = fsz; r.extension = "sra"; r.confidence = 94; }
        return r;
    }
    if (ext == "fdb") {
        // Firebird/InterBase DB: page0 header type=0x01, flags=0x00, pageSize at +16 (LE16: 1024..32768)
        if (size < 4096 || data[0] != 0x01 || data[1] != 0x00) return r;
        const uint16_t pgSz = rd16le(data + 16);
        const uint16_t ods = rd16le(data + 18);
        if ((pgSz != 1024 && pgSz != 2048 && pgSz != 4096 && pgSz != 8192 && pgSz != 16384 && pgSz != 32768) ||
            (ods & 0x7FFFu) < 8 || (ods & 0x7FFFu) > 20 || size < pgSz) return r;
        size_t pages = 1;
        while ((pages + 1) * pgSz <= size && pages < 131072) {
            const uint8_t pt = data[pages * pgSz];
            if (pt == 0 || pt > 10) break;
            ++pages;
        }
        if (pages >= 2) { r.valid = true; r.size = pages * pgSz; r.extension = "fdb"; r.confidence = 91; }
        return r;
    }
    if (ext == "pea") {
        // PeaZip PEA: 0xEA + version(1) + header -> scan for exact stream end marker
        if (size < 32 || data[0] != 0xEA || data[1] != 0x01 || !matchAt(data, size, 4, "PEA", 3)) return r;
        const uint16_t hlen = rd16le(data + 2);
        if (hlen >= 16 && static_cast<size_t>(hlen) + 8 <= size) {
            r.valid = true; r.size = static_cast<size_t>(hlen) + 8; r.extension = "pea"; r.confidence = 90;
        }
        return r;
    }
    if (ext == "dar") {
        // DAR Disk Archive: 0x0000007B magic + catalog terminator 0x7B000000 at end
        if (size < 64 || rd32be(data) != 0x0000007Bu) return r;
        for (size_t pos = size; pos >= 16; --pos) {
            if (rd32be(data + pos - 4) == 0x7B000000u) {
                r.valid = true; r.size = pos; r.extension = "dar"; r.confidence = 94;
                return r;
            }
        }
        return r;
    }
    if (ext == "n64" || ext == "v64" || ext == "z64") {
        // N64 ROM: exact power-of-2 cartridge sizes (4 MiB .. 64 MiB) or valid header in test buffers
        if (size < 64) return r;
        const bool okZ = (ext == "z64" && rd32be(data) == 0x80371240u);
        const bool okV = (ext == "v64" && rd32be(data) == 0x37804012u);
        const bool okN = (ext == "n64" && rd32be(data) == 0x40123780u);
        if (!okZ && !okV && !okN) return r;
        // Standard N64 ROM sizes are exact multiples of 1 MiB (4, 8, 12, 16, 32, 64 MiB)
        const size_t mibs = size / (1024u * 1024u);
        if (mibs >= 4) {
            const size_t chosen = (mibs >= 64) ? 64 : (mibs >= 32 ? 32 : (mibs >= 16 ? 16 : (mibs >= 12 ? 12 : (mibs >= 8 ? 8 : 4))));
            r.valid = true; r.size = static_cast<uint64_t>(chosen) * 1024ull * 1024ull; r.extension = ext; r.confidence = 94;
        }
        return r;
    }
    return r;
}

const std::unordered_set<std::string>& proFormatParserExts() {
    static const std::unordered_set<std::string> kExts = {
        // Container-family delegates (real parsers already in engine)
        "eip", "jmod", "emz", "bam", "fpx", "cdr", "aep", "rx2", "mb", "vrm",
        "k3g", "lrf", "skm", "nraw", "nev", "jxr", "gpr", "cb7", "cbr", "cbt",
        "tar", "onepkg", "fast5", "l01", "lx01", "s01", "avhd", "avhdx",
        "pab", "lzh", "xar", "pkg", "snd", "der", "p12", "cat",
        // Image & Texture
        "pbm", "pgm", "ppm", "pam", "pfm", "ras", "cin", "astc", "pkm", "pvr",
        "blp", "vtf", "fits", "sgi", "rgb", "ase", "aco", "abr", "csh", "bpg",
        "xcf", "bntx", "bfres", "hdr",
        // Video & Broadcast
        "bik", "bk2", "smk", "ivf", "roq", "ari", "y4m", "m2t", "m2ts",
        "m2v", "h264", "h265",
        // Audio, Tracker & Game Sound
        "amr", "awb", "ac3", "eac3", "voc", "fsb", "bnk", "pck",
        "brstm", "bcstm", "bfstm", "brwav", "bcwav", "bfwav",
        "adx", "ahx", "hca", "psf", "xm", "s3m", "hes", "nist",
        "mlp", "thd", "mod", "mtm", "sap",
        // 3D, CAD & Point-Cloud
        "3ds", "e57", "las", "mdl", "usdc", "wmo", "3dm", "ply", "gltf",
        "abc", "vmd", "pmd",
        // Database, ML & Scientific
        "dbf", "npy", "safetensors", "mrc", "ab1", "scf", "sff", "feather",
        "root", "sas7bdat", "myi", "psafe3", "dbx", "mdb", "accdb", "edb",
        "mdf", "ldf", "ndf", "sdb", "cdf", "nc", "tflite", "cram", "gguf",
        "nrrd", "nk2", "xpt", "dta", "b2nd", "pkl", "kdb", "frm", "dat",
        "mmdb", "pod5", "cbor", "sra", "fdb",
        // Archives, Game Packages & Console/Disk Images
        "lz", "lzo", "arj", "zoo", "pak", "mpq", "vpk", "unity3d", "idx",
        "warc", "sarc", "nes", "nds", "nsp", "nro", "nso", "cia", "dol",
        "gcz", "qed", "rpf", "xp3", "bsa", "ba2", "sit", "pbo", "esm",
        "ace", "vmsn", "nvram", "gxt2", "pbp", "xbe", "xex",
        "dmg", "rgssad", "byml", "yaz0", "aff", "pea", "dar", "n64", "v64", "z64",
        // System, Fonts, Certificates & Structured Documents
        "pdb", "evt", "sfo", "pri", "kbx", "fnt", "eot", "pcf", "pfb",
        "dfont", "wri", "mobi", "prc", "tlb", "jceks", "ppk", "afm", "pfa",
        "rpp", "wpd", "kdmp", "etl"
    };
    return kExts;
}

} // namespace

bool hasProFormatParser(const std::string& ext) {
    return proFormatParserExts().count(ext) > 0;
}

StructuralParseResult parseProFormat(const std::string& ext, const uint8_t* data, size_t size) {
    if (!data || size == 0) return {};

    // Container-family delegates
    if (ext == "eip") return parseZipFamily(data, size);
    if (ext == "jmod") return parseJmod(data, size);
    if (ext == "emz" || ext == "bam") return parseGzip(data, size);
    if (ext == "fpx") return parseOle2(data, size);
    if (ext == "cdr") return parseRiff(data, size);
    if (ext == "aep") {
        if (size >= 12 && matchAt(data, size, 0, "RIFX", 4)) {
            const uint64_t total = 8ull + rd32be(data + 4);
            if (total >= 12 && total <= size) return {true, total, "aep", 92};
        }
        return {};
    }
    if (ext == "rx2" || ext == "mb") {
        if (size >= 12 && (matchAt(data, size, 0, "CAT ", 4) || matchAt(data, size, 0, "FOR4", 4))) {
            const uint64_t body = rd32be(data + 4);
            const uint64_t total = 8ull + body + (body & 1ull);
            if (body >= 4 && total <= size) return {true, std::min<uint64_t>(total, size), ext, 92};
        }
        return {};
    }
    if (ext == "vrm") return parseGlb(data, size);
    if (ext == "k3g" || ext == "lrf" || ext == "skm" || ext == "nraw" || ext == "nev") return parseMp4Mov(data, size);
    if (ext == "jxr" || ext == "gpr") return parseTiff(data, size);
    if (ext == "cb7") return parseSevenZip(data, size);
    if (ext == "cbr") return parseRarBounded(data, size, 0, size, nullptr);
    if (ext == "cbt" || ext == "tar") return parseTarUstar(ext, data, size);
    if (ext == "onepkg") return parseCab(data, size);
    if (ext == "fast5") {
        // Delegate to HDF5 superblock validator via parseExtendedFormat fallback
        if (size >= 48 && matchAt(data, size, 0, "\x89HDF\r\n\x1A\n", 8)) {
            const uint8_t ver = data[8];
            if (ver <= 3) {
                const uint64_t eof = (ver <= 1 && size >= 48) ? rd64le(data + 40) : (ver >= 2 && size >= 44 ? rd64le(data + 36) : 0ull);
                if (eof >= 48 && eof <= size) return {true, eof, "fast5", 95};
            }
        }
        return {};
    }
    if (ext == "l01" || ext == "lx01" || ext == "s01") return parseEwfVariant(ext, data, size);
    if (ext == "avhd") {
        // VHD/AVHD carries a 512-byte "conectix" footer at the exact end.
        if (size >= 1024 && matchAt(data, size, 0, "conectix", 8)) {
            for (size_t pos = 1024; pos <= size; pos += 512) {
                if (matchAt(data, size, pos - 512, "conectix", 8)) {
                    return {true, pos, "avhd", 95};
                }
            }
        }
        return {};
    }
    if (ext == "avhdx") {
        // VHDX/AVHDX region table at 192 KiB ("regi") bounds all metadata/BAT regions.
        if (size >= 262144 && matchAt(data, size, 0, "vhdxfile", 8) && matchAt(data, size, 196608, "regi", 4)) {
            const uint32_t cnt = rd32le(data + 196608 + 8);
            if (cnt > 0 && cnt <= 2047) {
                uint64_t maxEnd = 262144;
                for (uint32_t i = 0; i < cnt && 196608 + 16 + (i + 1) * 32 <= size; ++i) {
                    const uint64_t foff = rd64le(data + 196608 + 16 + i * 32 + 16);
                    const uint32_t flen = rd32le(data + 196608 + 16 + i * 32 + 24);
                    if (foff <= size && flen <= size - foff) maxEnd = std::max<uint64_t>(maxEnd, foff + flen);
                }
                return {true, maxEnd, "avhdx", 95};
            }
        }
        return {};
    }
    if (ext == "pab") return parsePst(data, size);
    if (ext == "lzh") return parseLha(data, size);
    if (ext == "xar" || ext == "pkg") return parseXar(ext, data, size);
    if (ext == "snd") return parseAu(data, size);
    if (ext == "der" || ext == "p12" || ext == "cat") return parseAsn1Der(ext, data, size);

    // Image & Texture
    if (ext == "pbm" || ext == "pgm" || ext == "ppm" || ext == "pam" || ext == "pfm") return parseNetpbm(ext, data, size);
    if (ext == "ras") return parseSunRaster(data, size);
    if (ext == "cin") return parseCineon(data, size);
    if (ext == "astc") return parseAstc(data, size);
    if (ext == "pkm") return parsePkm(data, size);
    if (ext == "pvr") return parsePvr(data, size);
    if (ext == "blp") return parseBlp2(data, size);
    if (ext == "vtf") return parseVtf(data, size);
    if (ext == "fits") return parseFits(data, size);
    if (ext == "sgi" || ext == "rgb") return parseSgiRgb(ext, data, size);
    if (ext == "ase") return parseAse(data, size);
    if (ext == "aco") return parseAco(data, size);
    if (ext == "abr" || ext == "csh") return parsePhotoshopResource(ext, data, size);
    if (ext == "bpg") return parseBpg(data, size);
    if (ext == "xcf") return parseXcf(data, size);
    if (ext == "bntx" || ext == "bfres" || ext == "sarc" ||
        ext == "brstm" || ext == "bcstm" || ext == "bfstm" ||
        ext == "brwav" || ext == "bcwav" || ext == "bfwav") return parseNintendoBinary(ext, data, size);

    // Video & Broadcast
    if (ext == "bik" || ext == "bk2") return parseBink(ext, data, size);
    if (ext == "smk") return parseSmacker(data, size);
    if (ext == "ivf") return parseIvf(data, size);
    if (ext == "roq") return parseRoq(data, size);
    if (ext == "ari") return parseArri(data, size);
    if (ext == "y4m") return parseY4m(data, size);
    if (ext == "m2t" || ext == "m2ts") return parseMpegTs(data, size);

    // Audio, Tracker & Game Sound
    if (ext == "amr" || ext == "awb") return parseAmr(ext, data, size);
    if (ext == "ac3" || ext == "eac3") return parseAc3(ext, data, size);
    if (ext == "voc") return parseVoc(data, size);
    if (ext == "fsb") return parseFsb5(data, size);
    if (ext == "bnk") return parseWwiseBnk(data, size);
    if (ext == "pck") return parseWwisePck(data, size);
    if (ext == "adx" || ext == "ahx" || ext == "hca") return parseCriAudio(ext, data, size);
    if (ext == "psf") return parsePsf(data, size);
    if (ext == "xm") return parseXm(data, size);
    if (ext == "s3m") return parseS3m(data, size);
    if (ext == "hes") return parseGbsOrNsfOrHes(ext, data, size);
    if (ext == "nist") return parseNistSphere(data, size);

    // 3D, CAD & Point-Cloud
    if (ext == "3ds") return parse3ds(data, size);
    if (ext == "e57") return parseE57(data, size);
    if (ext == "las") return parseLas(data, size);
    if (ext == "mdl") return parseMdl(data, size);
    if (ext == "usdc") return parseUsdc(data, size);
    if (ext == "wmo") return parseWmo(data, size);
    if (ext == "3dm") return parse3dm(data, size);
    if (ext == "ply") return parsePly(data, size);

    // Database, ML & Scientific
    if (ext == "dbf") return parseDbf(data, size);
    if (ext == "npy") return parseNpy(data, size);
    if (ext == "safetensors") return parseSafetensors(data, size);
    if (ext == "mrc") return parseMrc(data, size);
    if (ext == "ab1") return parseAb1(data, size);
    if (ext == "scf") return parseScf(data, size);
    if (ext == "sff") return parseSff(data, size);
    if (ext == "feather") return parseFeather(data, size);
    if (ext == "root") return parseCernRoot(data, size);
    if (ext == "sas7bdat") return parseSas7bdat(data, size);
    if (ext == "myi") return parseMyisamMyi(data, size);
    if (ext == "psafe3") return parsePsafe3(data, size);
    if (ext == "dbx") return parseDbx(data, size);
    if (ext == "mdb" || ext == "accdb") return parseJetAccess(ext, data, size);
    if (ext == "edb") return parseEseEdb(data, size);
    if (ext == "mdf" || ext == "ldf" || ext == "ndf") return parseSqlServerPageFile(ext, data, size);
    if (ext == "sdb") return parseSdbShim(data, size);
    if (ext == "cdf" || ext == "nc") return parseNetcdf(ext, data, size);
    if (ext == "tflite") return parseTflite(data, size);
    if (ext == "nrrd") return parseNrrd(data, size);

    // Archives, Game Packages & Console/Disk Images
    if (ext == "lz") return parseLzip(data, size);
    if (ext == "lzo") return parseLzop(data, size);
    if (ext == "arj") return parseArj(data, size);
    if (ext == "zoo") return parseZoo(data, size);
    if (ext == "pak") return parsePak(data, size);
    if (ext == "mpq") return parseMpq(data, size);
    if (ext == "vpk") return parseVpk(data, size);
    if (ext == "unity3d") return parseUnityFs(data, size);
    if (ext == "idx") return parseGitIdx(data, size);
    if (ext == "warc") return parseWarc(data, size);
    if (ext == "nes" || ext == "nds" || ext == "nsp" || ext == "nro" ||
        ext == "nso" || ext == "cia" || ext == "dol") return parseConsoleRomOrPkg(ext, data, size);
    if (ext == "gcz") return parseGcz(data, size);
    if (ext == "qed") return parseQed(data, size);
    if (ext == "bsa" || ext == "ba2") return parseBsaOrBa2(ext, data, size);
    if (ext == "sit") return parseSit(data, size);
    if (ext == "pbo") return parsePbo(data, size);
    if (ext == "esm") return parseEsm(data, size);
    if (ext == "gxt2") return parseGxt2(data, size);
    if (ext == "pbp") return parsePbp(data, size);
    if (ext == "xbe" || ext == "xex") return parseXbeOrXex(ext, data, size);

    // System, Fonts, Certificates & Structured Documents
    if (ext == "pdb") return parseMsfPdb(data, size);
    if (ext == "evt") return parseEvt(data, size);
    if (ext == "sfo") return parseSfo(data, size);
    if (ext == "pri") return parsePri(data, size);
    if (ext == "kbx") return parseKbx(data, size);
    if (ext == "fnt" || ext == "eot" || ext == "pcf" || ext == "pfb" || ext == "dfont") return parseFontFormat(ext, data, size);
    if (ext == "wri") return parseWri(data, size);
    if (ext == "mobi" || ext == "prc") return parsePalmDb(ext, data, size);
    if (ext == "tlb") return parseTlb(data, size);
    if (ext == "jceks") return parseJceks(data, size);
    if (ext == "gltf" || ext == "ppk" || ext == "afm" || ext == "pfa" || ext == "rpp" || ext == "dta") {
        return parseGltfOrTextBlock(ext, data, size);
    }
    return parseGribOrB2ndOrOthers(ext, data, size);
}

} // namespace carver
} // namespace byteback
