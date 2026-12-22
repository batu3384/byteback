// Spec-compliant structural size parsers for open binary, media, archive,
// scientific, database, 3D, font, and system formats (Phase J).
// Every parser enforces strict magic + structural field validation and
// overflow-safe 64-bit bounds. Header-size and stream-walker parsers stream
// via StreamWindow beyond the 1 MiB prefix up to maxDiskBytes.
#include "carver/structural_parsers.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <unordered_set>
#include <vector>

namespace byteback {
namespace carver {

namespace {

BoxHeaderReader toBoxReaderPro(const BoundedReadFn& readAt) {
    if (!readAt) return nullptr;
    return [readAt](uint64_t off, uint32_t len, uint8_t* out) {
        return readAt(off, len, out);
    };
}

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

// ITU-T T.832 / ISO 29199-2 JPEG XR (HD Photo): "II\xBC\x01" + IFD walk using
// IMAGE_OFFSET (0xBCC0), IMAGE_BYTE_COUNT (0xBCC1), ALPHA_OFFSET (0xBCC2),
// ALPHA_BYTE_COUNT (0xBCC3).
StructuralParseResult parseJxr(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 16) return r;
    if (data[0] != 0x49 || data[1] != 0x49 || data[2] != 0xBC || data[3] != 0x01) return r;
    uint32_t ifd = rd32le(data + 4);
    if (ifd < 8) return r;
    uint64_t maxEnd = 8;
    bool sawImage = false;
    for (int chain = 0; chain < 8 && ifd != 0; ++chain) {
        uint8_t cntB[2];
        if (static_cast<uint64_t>(ifd) + 2 > sw.maxBytes || !sw.read(ifd, 2, cntB)) return r;
        const uint16_t count = rd16le(cntB);
        if (count == 0 || count > 512) return r;
        const uint64_t ifdBytes = 2ull + static_cast<uint64_t>(count) * 12ull + 4ull;
        if (static_cast<uint64_t>(ifd) + ifdBytes > sw.maxBytes) return r;
        std::vector<uint8_t> ibuf(static_cast<size_t>(ifdBytes));
        if (!sw.read(ifd, static_cast<uint32_t>(ifdBytes), ibuf.data())) return r;
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(ifd) + ifdBytes);

        uint64_t imgOff = 0, imgBytes = 0, alphaOff = 0, alphaBytes = 0;
        for (uint16_t i = 0; i < count; ++i) {
            const uint8_t* e = ibuf.data() + 2 + static_cast<size_t>(i) * 12;
            const uint16_t tag = rd16le(e);
            const uint16_t type = rd16le(e + 2);
            const uint32_t cnt = rd32le(e + 4);
            if (cnt != 1 || (type != 3 && type != 4)) continue;
            const uint32_t val = (type == 3) ? rd16le(e + 8) : rd32le(e + 8);
            if (tag == 0xBCC0u) imgOff = val;
            else if (tag == 0xBCC1u) imgBytes = val;
            else if (tag == 0xBCC2u) alphaOff = val;
            else if (tag == 0xBCC3u) alphaBytes = val;
        }
        if (imgOff > 0 && imgBytes > 0) {
            if (imgOff > sw.maxBytes || imgBytes > sw.maxBytes - imgOff) return r;
            maxEnd = std::max<uint64_t>(maxEnd, imgOff + imgBytes);
            sawImage = true;
        }
        if (alphaOff > 0 && alphaBytes > 0) {
            if (alphaOff > sw.maxBytes || alphaBytes > sw.maxBytes - alphaOff) return r;
            maxEnd = std::max<uint64_t>(maxEnd, alphaOff + alphaBytes);
        }
        ifd = rd32le(ibuf.data() + 2 + static_cast<size_t>(count) * 12);
    }
    if (!sawImage || !sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = "jxr";
    r.confidence = 94;
    return r;
}

StructuralParseResult parseNetpbm(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
        if (payload > 0 && payload <= sw.maxBytes - pos && sw.verifyTailIfBeyondPrefix(pos + payload)) {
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
        if (payload <= sw.maxBytes - dataOff && sw.verifyTailIfBeyondPrefix(dataOff + payload)) {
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
        ++pos;
        const size_t scaleStart = pos;
        while (pos < size && data[pos] != '\n') ++pos;
        if (pos >= size || pos == scaleStart) return r;
        ++pos;
        const uint64_t payload = w * h * ch * 4ull;
        if (payload <= sw.maxBytes - pos && sw.verifyTailIfBeyondPrefix(pos + payload)) {
            r.valid = true; r.size = pos + payload; r.extension = "pfm"; r.confidence = 92;
        }
        return r;
    }
    return r;
}

StructuralParseResult parseSunRaster(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
    if (len == 0 || mapLen > sw.maxBytes - 32 || len > sw.maxBytes - 32 - mapLen) return r;
    const uint64_t total = 32ull + mapLen + len;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "ras"; r.confidence = 94;
    return r;
}

StructuralParseResult parseCineon(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 2048 || rd32be(data) != 0x802A5FD7u) return r;
    const uint32_t imgOff = rd32be(data + 4);
    const uint32_t total = rd32be(data + 20);
    if (imgOff < 1024 || total < imgOff || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "cin"; r.confidence = 94;
    return r;
}

StructuralParseResult parseAstc(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 16 || data[0] != 0x13 || data[1] != 0xAB || data[2] != 0xA1 || data[3] != 0x5C) return r;
    const uint32_t bx = data[4], by = data[5], bz = data[6];
    if (bx < 4 || bx > 12 || by < 4 || by > 12 || bz < 1 || bz > 6) return r;
    const uint64_t x = data[7] | (static_cast<uint64_t>(data[8]) << 8) | (static_cast<uint64_t>(data[9]) << 16);
    const uint64_t y = data[10] | (static_cast<uint64_t>(data[11]) << 8) | (static_cast<uint64_t>(data[12]) << 16);
    const uint64_t z = data[13] | (static_cast<uint64_t>(data[14]) << 8) | (static_cast<uint64_t>(data[15]) << 16);
    if (x == 0 || y == 0 || z == 0 || x > 65536 || y > 65536 || z > 2048) return r;
    const uint64_t blocks = ((x + bx - 1ull) / bx) * ((y + by - 1ull) / by) * ((z + bz - 1ull) / bz);
    if (blocks == 0 || blocks > (sw.maxBytes - 16) / 16ull) return r;
    const uint64_t total = 16ull + blocks * 16ull;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "astc"; r.confidence = 95;
    return r;
}

StructuralParseResult parsePkm(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 16 || !matchAt(data, size, 0, "PKM ", 4)) return r;
    if (!matchAt(data, size, 4, "10", 2) && !matchAt(data, size, 4, "20", 2)) return r;
    const uint16_t type = rd16be(data + 6);
    const uint16_t pw = rd16be(data + 8);
    const uint16_t ph = rd16be(data + 10);
    if (pw == 0 || ph == 0 || (pw & 3) != 0 || (ph & 3) != 0 || type > 10) return r;
    const uint64_t bpb = (type == 3 || type == 4 || type == 5 || type == 6 || type == 7) ? 16ull : 8ull;
    const uint64_t payload = (static_cast<uint64_t>(pw) / 4ull) * (static_cast<uint64_t>(ph) / 4ull) * bpb;
    if (payload > sw.maxBytes - 16 || !sw.verifyTailIfBeyondPrefix(16ull + payload)) return r;
    r.valid = true; r.size = 16ull + payload; r.extension = "pkm"; r.confidence = 93;
    return r;
}

StructuralParseResult parsePvr(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 52 || rd32le(data) != 0x03525650u) return r;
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
    if (52ull + metaSize > sw.maxBytes) return r;
    uint64_t bpp = 0;
    if ((fmt >> 32) != 0) {
        bpp = ((fmt >> 32) & 0xFF) + ((fmt >> 40) & 0xFF) + ((fmt >> 48) & 0xFF) + ((fmt >> 56) & 0xFF);
        if (bpp == 0 || bpp > 128) return r;
    } else {
        switch (fmt & 0xFFFFFFFFull) {
            case 0: case 1: bpp = 2; break;
            case 2: case 3: case 6: case 7: case 8: case 22: bpp = 4; break;
            case 9: case 10: case 11: case 23: bpp = 8; break;
            default: return r;
        }
    }
    uint64_t total = 52ull + metaSize;
    uint32_t mw = w, mh = h, md = d;
    for (uint32_t m = 0; m < mips; ++m) {
        uint64_t surfBytes = (static_cast<uint64_t>(mw) * mh * md * bpp + 7ull) / 8ull;
        if (bpp < 8 && surfBytes < 32) surfBytes = 32;
        const uint64_t levelBytes = surfBytes * surfaces * faces;
        if (levelBytes > sw.maxBytes - total) return r;
        total += levelBytes;
        mw = std::max<uint32_t>(1, mw >> 1);
        mh = std::max<uint32_t>(1, mh >> 1);
        md = std::max<uint32_t>(1, md >> 1);
    }
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "pvr"; r.confidence = 93;
    return r;
}

StructuralParseResult parseBlp2(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
        if (off < 148 || static_cast<uint64_t>(off) + len > sw.maxBytes) return r;
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + len);
        ++validMips;
    }
    if (validMips == 0 || !sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "blp"; r.confidence = 94;
    return r;
}

StructuralParseResult parseVtf(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
    if (vMaj != 7 || vMin > 5 || hdrSize < 64 || hdrSize > 1024 || hdrSize > sw.maxBytes) return r;
    if (w == 0 || h == 0 || frames == 0 || mips == 0 || mips > 16) return r;
    auto fmtBytes = [](uint32_t f, uint32_t pw, uint32_t ph) -> uint64_t {
        if (f == 13 || f == 20) return ((pw + 3ull) / 4ull) * ((ph + 3ull) / 4ull) * 8ull;
        if (f == 14 || f == 15) return ((pw + 3ull) / 4ull) * ((ph + 3ull) / 4ull) * 16ull;
        if (f == 0 || f == 1 || f == 12 || f == 16) return static_cast<uint64_t>(pw) * ph * 4ull;
        if (f == 2 || f == 3) return static_cast<uint64_t>(pw) * ph * 3ull;
        if (f == 4 || f == 21) return static_cast<uint64_t>(pw) * ph * 2ull;
        if (f == 5 || f == 8) return static_cast<uint64_t>(pw) * ph;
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
        if (add > sw.maxBytes - total) return r;
        total += add;
        mw = std::max<uint32_t>(1, mw >> 1);
        mh = std::max<uint32_t>(1, mh >> 1);
    }
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "vtf"; r.confidence = 92;
    return r;
}

StructuralParseResult parseFits(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 2880 || !matchAt(sw.prefix, sw.prefixLen, 0, "SIMPLE  =", 9)) return r;
    uint64_t pos = 0;
    int hdus = 0;
    uint8_t blk[2880];
    while (pos + 2880 <= sw.maxBytes && hdus < 256) {
        if (!sw.read(pos, 2880, blk)) break;
        if (hdus > 0 && std::memcmp(blk, "XTENSION=", 9) != 0) break;
        int64_t bitpix = 0, naxis = 0, pcount = 0, gcount = 1;
        int64_t dims[8] = {0};
        bool foundEnd = false;
        uint64_t hdrEnd = pos;
        for (int hdrBlks = 0; hdrBlks < 64 && hdrEnd + 2880 <= sw.maxBytes; ++hdrBlks) {
            if (hdrBlks > 0 && !sw.read(hdrEnd, 2880, blk)) break;
            for (size_t card = 0; card < 36; ++card) {
                const char* c = reinterpret_cast<const char*>(blk + card * 80);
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
        if (paddedData > sw.maxBytes - hdrEnd) break;
        pos = hdrEnd + paddedData;
        ++hdus;
    }
    if (hdus == 0 || !sw.verifyTailIfBeyondPrefix(pos)) return r;
    r.valid = true; r.size = pos; r.extension = "fits"; r.confidence = 95;
    return r;
}

StructuralParseResult parseSgiRgb(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 512 || rd16be(data) != 0x01DAu) return r;
    const uint8_t storage = data[2];
    const uint8_t bpc = data[3];
    const uint16_t dim = rd16be(data + 4);
    const uint16_t xsize = rd16be(data + 6);
    const uint16_t ysize = rd16be(data + 8);
    const uint16_t zsize = rd16be(data + 10);
    if (storage > 1 || (bpc != 1 && bpc != 2) || dim < 1 || dim > 3) return r;
    if (xsize == 0 || ysize == 0 || zsize == 0 || xsize > 32768 || ysize > 32768 || zsize > 8) return r;
    if (storage == 0) {
        const uint64_t payload = static_cast<uint64_t>(xsize) * ysize * zsize * bpc;
        if (payload > sw.maxBytes - 512 || !sw.verifyTailIfBeyondPrefix(512ull + payload)) return r;
        r.valid = true; r.size = 512ull + payload; r.extension = ext; r.confidence = 92;
        return r;
    }
    const uint64_t rows = static_cast<uint64_t>(ysize) * zsize;
    if (rows * 8ull > sw.maxBytes - 512) return r;
    uint64_t maxEnd = 512ull + rows * 8ull;
    for (uint64_t i = 0; i < rows; ++i) {
        uint8_t ob[4], lb[4];
        if (!sw.read(512ull + i * 4ull, 4, ob) || !sw.read(512ull + rows * 4ull + i * 4ull, 4, lb)) return r;
        const uint32_t off = rd32be(ob);
        const uint32_t len = rd32be(lb);
        if (static_cast<uint64_t>(off) + len > sw.maxBytes) return r;
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + len);
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = ext; r.confidence = 93;
    return r;
}

StructuralParseResult parseAse(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 12 || !matchAt(sw.prefix, sw.prefixLen, 0, "ASEF", 4)) return r;
    const uint32_t blockCount = rd32be(sw.prefix + 8);
    if (blockCount == 0 || blockCount > 100000) return r;
    uint64_t pos = 12;
    for (uint32_t i = 0; i < blockCount; ++i) {
        uint8_t bh[6];
        if (pos + 6 > sw.maxBytes || !sw.read(pos, 6, bh)) return r;
        const uint16_t btype = rd16be(bh);
        const uint32_t blen = rd32be(bh + 2);
        if (btype != 0x0001u && btype != 0xC001u && btype != 0xC002u) return r;
        if (blen > sw.maxBytes - pos - 6) return r;
        pos += 6ull + blen;
    }
    r.valid = true; r.size = pos; r.extension = "ase"; r.confidence = 95;
    return r;
}

StructuralParseResult parseAco(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 14) return r;
    const uint16_t ver = rd16be(data);
    const uint16_t count = rd16be(data + 2);
    if (ver != 1 || count == 0 || count > 10000) return r;
    size_t pos = 4ull + static_cast<size_t>(count) * 10ull;
    if (pos > size) return r;
    for (uint16_t i = 0; i < count; ++i) {
        if (rd16be(data + 4 + i * 10) > 10) return r;
    }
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

StructuralParseResult parsePhotoshopResource(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    uint64_t pos = 0;
    if (ext == "grd" && size >= 12 && matchAt(data, size, 0, "8BGR", 4)) pos = 4;
    else if (ext == "pat" && size >= 12 && matchAt(data, size, 0, "8BPT", 4)) pos = 4;
    else if (ext == "csh" && size >= 12 && matchAt(data, size, 0, "cush", 4)) pos = 4;
    else if (ext == "asl" && size >= 12 && matchAt(data, size, 2, "8BSL", 4)) pos = 6;
    else if (ext == "abr" && size >= 12 && matchAt(data, size, 4, "8BIM", 4)) pos = 4;
    else return r;

    if (ext == "abr") {
        int chunks = 0;
        while (pos + 12 <= sw.maxBytes && chunks < 2048) {
            uint8_t ch[12];
            if (!sw.read(pos, 12, ch) || std::memcmp(ch, "8BIM", 4) != 0) break;
            const uint32_t clen = rd32be(ch + 8);
            const uint64_t padded = (static_cast<uint64_t>(clen) + 3ull) & ~3ull;
            if (padded > sw.maxBytes - pos - 12) break;
            pos += 12ull + padded;
            ++chunks;
        }
        if (chunks > 0) { r.valid = true; r.size = pos; r.extension = "abr"; r.confidence = 91; }
        return r;
    }
    if (ext == "pat") {
        // Photoshop Pattern 8BPT: "8BPT" + u16be version(1) + u32be numPatterns + pattern entries.
        const uint16_t ver = rd16be(data + 4);
        const uint32_t count = rd32be(data + 6);
        if (ver != 1 || count == 0 || count > 4096) return r;
        uint64_t p = 10;
        for (uint32_t i = 0; i < count; ++i) {
            uint8_t ph[28];
            if (p + 28 > sw.maxBytes || !sw.read(p, 28, ph)) return r;
            const uint32_t patVer = rd32be(ph);
            const uint32_t imgMode = rd32be(ph + 4);
            const uint32_t nameChars = rd32be(ph + 12);
            if (patVer != 1 || imgMode > 9 || nameChars > 512) return r;
            p += 16ull + static_cast<uint64_t>(nameChars) * 2ull;
            uint8_t idLenB = 0;
            if (p + 1 > sw.maxBytes || !sw.read(p, 1, &idLenB)) return r;
            p += 1ull + idLenB;
            if (imgMode == 2) p += 768ull + 4ull; // indexed color table
            // Virtual memory array list: ver(4) + len(4) + payload[len]
            uint8_t vmh[8];
            if (p + 8 > sw.maxBytes || !sw.read(p, 8, vmh)) return r;
            const uint32_t vmLen = rd32be(vmh + 4);
            if (vmLen == 0 || vmLen > sw.maxBytes - p - 8) return r;
            p += 8ull + vmLen;
        }
        r.valid = true; r.size = p; r.extension = "pat"; r.confidence = 92;
        return r;
    }
    if (ext == "csh" && size >= 12) {
        const uint32_t ver = rd32be(data + 4);
        const uint32_t count = rd32be(data + 8);
        if (ver == 2 && count > 0 && count < 4096) {
            uint64_t p = 12;
            for (uint32_t i = 0; i < count && p + 4 <= sw.maxBytes; ++i) {
                uint8_t b[4];
                if (!sw.read(p, 4, b)) return r;
                const uint32_t nameChars = rd32be(b);
                if (nameChars > 256 || 4ull + nameChars * 2ull + 4ull > sw.maxBytes - p) return r;
                p += 4ull + static_cast<uint64_t>(nameChars) * 2ull;
                p = (p + 3ull) & ~3ull;
                if (p + 4 > sw.maxBytes || !sw.read(p, 4, b)) return r;
                const uint32_t shapeLen = rd32be(b);
                const uint64_t padded = (static_cast<uint64_t>(shapeLen) + 3ull) & ~3ull;
                if (padded > sw.maxBytes - p - 4) return r;
                p += 4ull + padded;
            }
            r.valid = true; r.size = p; r.extension = "csh"; r.confidence = 90;
        }
    }
    return r;
}

StructuralParseResult parseBpg(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
    if (extLen > sw.maxBytes - pos || picLen > sw.maxBytes - pos - extLen) return r;
    const uint64_t total = pos + extLen + picLen;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "bpg"; r.confidence = 95;
    return r;
}

StructuralParseResult parseXcf(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || !matchAt(data, size, 0, "gimp xcf ", 9)) return r;
    const bool is64 = (data[9] == 'v' && data[10] == '0' && ((data[11] == '1' && data[12] >= '1') || data[11] >= '2'));
    const uint32_t w = rd32be(data + 14);
    const uint32_t h = rd32be(data + 18);
    const uint32_t baseType = rd32be(data + 22);
    if (w == 0 || h == 0 || w > 65536 || h > 65536 || baseType > 2) return r;
    size_t pos = 26;
    if (data[9] == 'v' && ((data[11] == '0' && data[12] >= '4') || data[11] >= '1')) {
        pos += 4;
    }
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
    for (int listIdx = 0; listIdx < 2; ++listIdx) {
        while (pos + ptrSz <= size) {
            const uint64_t ptr = readPtr(pos);
            pos += ptrSz;
            maxEnd = std::max<uint64_t>(maxEnd, pos);
            if (ptr == 0) break;
            if (ptr >= sw.maxBytes) return r;
            maxEnd = std::max<uint64_t>(maxEnd, std::min<uint64_t>(sw.maxBytes, ptr + 16));
        }
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "xcf"; r.confidence = 90;
    return r;
}

// -----------------------------------------------------------------------------
// 2. Video & Broadcast Formats (Bink, Smacker, IVF, RoQ, ARRI, Y4M, MPEG-TS)
// -----------------------------------------------------------------------------

StructuralParseResult parseBink(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 44) return r;
    const bool isBik1 = matchAt(data, size, 0, "BIK", 3) && (data[3] >= 'b' && data[3] <= 'k');
    const bool isBik2 = matchAt(data, size, 0, "KB2", 3) && (data[3] >= 'a' && data[3] <= 'n');
    if (!isBik1 && !isBik2) return r;
    const uint64_t body = rd32le(data + 4);
    const uint32_t frames = rd32le(data + 8);
    const uint32_t w = rd32le(data + 20);
    const uint32_t h = rd32le(data + 24);
    if (frames == 0 || w == 0 || h == 0 || w > 16384 || h > 16384) return r;
    if (body < 36 || !sw.verifyTailIfBeyondPrefix(8ull + body)) return r;
    r.valid = true; r.size = 8ull + body; r.extension = ext; r.confidence = 95;
    return r;
}

StructuralParseResult parseSmacker(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 104 || (!matchAt(data, size, 0, "SMK2", 4) && !matchAt(data, size, 0, "SMK4", 4))) return r;
    const uint32_t w = rd32le(data + 4);
    const uint32_t h = rd32le(data + 8);
    const uint32_t frames = rd32le(data + 12);
    const uint32_t treesSize = rd32le(data + 52);
    if (w == 0 || h == 0 || frames == 0 || frames > 1000000 || w > 4096 || h > 4096) return r;
    const uint64_t tables = static_cast<uint64_t>(frames) * 5ull + treesSize;
    if (tables > sw.maxBytes - 104) return r;
    uint64_t total = 104ull + tables;
    for (uint32_t i = 0; i < frames; ++i) {
        uint8_t fb[4];
        if (!sw.read(104ull + static_cast<uint64_t>(i) * 4ull, 4, fb)) return r;
        const uint32_t fsz = rd32le(fb) & ~3u;
        if (fsz > sw.maxBytes - total) return r;
        total += fsz;
    }
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "smk"; r.confidence = 94;
    return r;
}

StructuralParseResult parseIvf(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || !matchAt(data, size, 0, "DKIF", 4)) return r;
    const uint16_t ver = rd16le(data + 4);
    const uint16_t hdrLen = rd16le(data + 6);
    const uint16_t w = rd16le(data + 12);
    const uint16_t h = rd16le(data + 14);
    if (ver != 0 || hdrLen != 32 || w == 0 || h == 0) return r;
    uint64_t pos = 32;
    int frames = 0;
    while (pos + 12 <= sw.maxBytes && frames < 1000000) {
        uint8_t fh[12];
        if (!sw.read(pos, 12, fh)) break;
        const uint32_t fsz = rd32le(fh);
        if (fsz == 0 || fsz > sw.maxBytes - pos - 12) break;
        pos += 12ull + fsz;
        ++frames;
    }
    if (frames == 0) return r;
    r.valid = true; r.size = pos; r.extension = "ivf"; r.confidence = 94;
    return r;
}

StructuralParseResult parseRoq(StreamWindow& sw) {
    StructuralParseResult r;
    static const uint8_t kRoqSig[6] = {0x84, 0x10, 0xFF, 0xFF, 0xFF, 0xFF};
    if (!sw.prefix || sw.prefixLen < 16 || std::memcmp(sw.prefix, kRoqSig, 6) != 0) return r;
    uint64_t pos = 8;
    int chunks = 0;
    while (pos + 8 <= sw.maxBytes && chunks < 200000) {
        uint8_t ch[8];
        if (!sw.read(pos, 8, ch)) break;
        const uint16_t cid = rd16le(ch);
        const uint32_t clen = rd32le(ch + 2);
        if (cid < 0x1000u || cid > 0x1030u) break;
        if (clen > sw.maxBytes - pos - 8) break;
        pos += 8ull + clen;
        ++chunks;
    }
    if (chunks == 0) return r;
    r.valid = true; r.size = pos; r.extension = "roq"; r.confidence = 92;
    return r;
}

StructuralParseResult parseArri(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 4096 || !matchAt(data, size, 0, "ARRI", 4)) return r;
    const uint32_t hdrSz = rd32le(data + 8);
    const uint32_t w = rd32le(data + 20);
    const uint32_t h = rd32le(data + 24);
    const uint32_t dataBytes = rd32le(data + 32);
    if (hdrSz < 256 || hdrSz > 65536 || w == 0 || h == 0 || w > 16384 || h > 16384) return r;
    const uint64_t total = static_cast<uint64_t>(hdrSz) + dataBytes;
    if (dataBytes == 0 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "ari"; r.confidence = 94;
    return r;
}

StructuralParseResult parseY4m(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || !matchAt(data, size, 0, "YUV4MPEG2 ", 10)) return r;
    size_t hdrEnd = 10;
    while (hdrEnd < size && hdrEnd < 512 && data[hdrEnd] != '\n') ++hdrEnd;
    if (hdrEnd >= size || data[hdrEnd] != '\n') return r;
    const std::string hdr(reinterpret_cast<const char*>(data), hdrEnd);
    uint64_t w = 0, h = 0;
    size_t wp = hdr.find(" W");
    size_t hp = hdr.find(" H");
    if (wp == std::string::npos || hp == std::string::npos) return r;
    wp += 2; hp += 2;
    if (!parseAsciiUint(reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size(), wp, w) ||
        !parseAsciiUint(reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size(), hp, h)) return r;
    if (w == 0 || h == 0 || w > 16384 || h > 16384) return r;
    uint64_t frameBytes = (w * h * 3ull) / 2ull;
    if (hdr.find(" C422") != std::string::npos) frameBytes = w * h * 2ull;
    else if (hdr.find(" C444") != std::string::npos) frameBytes = w * h * 3ull;
    else if (hdr.find(" Cmono") != std::string::npos) frameBytes = w * h;

    uint64_t pos = hdrEnd + 1;
    int frames = 0;
    uint8_t fh[128];
    while (pos + 6 <= sw.maxBytes && frames < 100000) {
        const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(128ull, sw.maxBytes - pos));
        if (want < 6 || !sw.read(pos, want, fh)) break;
        if (std::memcmp(fh, "FRAME", 5) != 0) break;
        uint32_t nl = 5;
        while (nl < want && fh[nl] != '\n') ++nl;
        if (nl >= want || fh[nl] != '\n') break;
        const uint64_t fStart = pos + nl + 1;
        if (frameBytes > sw.maxBytes - fStart) break;
        pos = fStart + frameBytes;
        ++frames;
    }
    if (frames == 0) return r;
    r.valid = true; r.size = pos; r.extension = "y4m"; r.confidence = 94;
    return r;
}

// -----------------------------------------------------------------------------
// 3. Audio, Tracker & Game Sound Formats
// -----------------------------------------------------------------------------

StructuralParseResult parseAmr(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const bool wb = (ext == "awb");
    const size_t magicLen = wb ? 9 : 6;
    if (!sw.prefix || sw.prefixLen < magicLen + 2) return r;
    if (wb ? !matchAt(sw.prefix, sw.prefixLen, 0, "#!AMR-WB\n", 9)
           : !matchAt(sw.prefix, sw.prefixLen, 0, "#!AMR\n", 6)) return r;
    static const uint8_t kNbSizes[16] = {12, 13, 15, 17, 19, 20, 26, 31, 5, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t kWbSizes[16] = {17, 23, 32, 36, 40, 46, 50, 58, 60, 5, 0, 0, 0, 0, 0, 0};
    uint64_t pos = magicLen;
    int frames = 0;
    while (pos < sw.maxBytes && frames < 2000000) {
        uint8_t toc = 0;
        if (!sw.read(pos, 1, &toc)) break;
        if ((toc & 0x83u) != 0) break;
        const uint8_t ft = (toc >> 3) & 0x0Fu;
        const uint8_t fsz = wb ? kWbSizes[ft] : kNbSizes[ft];
        if (ft != 15 && fsz == 0) break;
        const uint64_t step = 1ull + fsz;
        if (step > sw.maxBytes - pos) break;
        pos += step;
        ++frames;
    }
    if (frames < 2) return r;
    r.valid = true; r.size = pos; r.extension = ext; r.confidence = 93;
    return r;
}

StructuralParseResult parseAc3(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 16 || sw.prefix[0] != 0x0B || sw.prefix[1] != 0x77) return r;
    static const uint16_t kAc3FrameWords[3][38] = {
        {64,64,80,80,96,96,112,112,128,128,160,160,192,192,224,224,256,256,320,320,384,384,448,448,512,512,640,640,768,768,896,896,1024,1024,1152,1152,1280,1280},
        {69,70,87,88,104,105,121,122,139,140,174,175,208,209,243,244,278,279,348,349,417,418,487,488,557,558,696,697,835,836,975,976,1114,1115,1253,1254,1393,1394},
        {96,96,120,120,144,144,168,168,192,192,240,240,288,288,336,336,384,384,480,480,576,576,672,672,768,768,960,960,1152,1152,1344,1344,1536,1536,1728,1728,1920,1920}
    };
    uint64_t pos = 0;
    int frames = 0;
    bool sawEac3 = false;
    while (pos + 6 <= sw.maxBytes && frames < 500000) {
        uint8_t fh[6];
        if (!sw.read(pos, 6, fh)) break;
        if (fh[0] != 0x0B || fh[1] != 0x77) break;
        const uint8_t bsid = (fh[5] >> 3) & 0x1Fu;
        uint64_t fbytes = 0;
        if (bsid <= 10) {
            const uint8_t fscod = (fh[4] >> 6) & 0x03u;
            const uint8_t frmsizecod = fh[4] & 0x3Fu;
            if (fscod >= 3 || frmsizecod >= 38) break;
            fbytes = static_cast<uint64_t>(kAc3FrameWords[fscod][frmsizecod]) * 2ull;
        } else if (bsid <= 16) {
            const uint16_t frmsiz = static_cast<uint16_t>(((fh[2] & 0x07u) << 8) | fh[3]);
            fbytes = (static_cast<uint64_t>(frmsiz) + 1ull) * 2ull;
            sawEac3 = true;
        } else {
            break;
        }
        if (fbytes < 16 || fbytes > sw.maxBytes - pos) break;
        pos += fbytes;
        ++frames;
    }
    if (frames < 3) return r;
    r.valid = true;
    r.size = pos;
    r.extension = sawEac3 ? "eac3" : ext;
    r.confidence = 91;
    return r;
}

StructuralParseResult parseVoc(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 26 || !matchAt(sw.prefix, sw.prefixLen, 0, "Creative Voice File\x1A", 20)) return r;
    const uint16_t hdrSz = rd16le(sw.prefix + 20);
    const uint16_t ver = rd16le(sw.prefix + 22);
    const uint16_t chk = rd16le(sw.prefix + 24);
    if (hdrSz < 26 || hdrSz > sw.maxBytes || static_cast<uint16_t>(~ver + 0x1234u) != chk) return r;
    uint64_t pos = hdrSz;
    int blocks = 0;
    while (pos < sw.maxBytes && blocks < 65536) {
        uint8_t btype = 0;
        if (!sw.read(pos++, 1, &btype)) break;
        if (btype == 0) {
            r.valid = true; r.size = pos; r.extension = "voc"; r.confidence = 96;
            return r;
        }
        uint8_t lb[3];
        if (btype > 9 || pos + 3 > sw.maxBytes || !sw.read(pos, 3, lb)) break;
        const uint32_t blen = lb[0] | (static_cast<uint32_t>(lb[1]) << 8) |
                              (static_cast<uint32_t>(lb[2]) << 16);
        pos += 3;
        if (blen > sw.maxBytes - pos) break;
        pos += blen;
        ++blocks;
    }
    return r;
}

StructuralParseResult parseFsb5(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 60 || !matchAt(data, size, 0, "FSB5", 4)) return r;
    const uint32_t ver = rd32le(data + 4);
    const uint32_t samples = rd32le(data + 8);
    const uint64_t shSz = rd32le(data + 12);
    const uint64_t ntSz = rd32le(data + 16);
    const uint64_t dSz = rd32le(data + 20);
    if (ver > 1 || samples == 0 || samples > 65536) return r;
    const uint64_t total = 60ull + shSz + ntSz + dSz;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "fsb"; r.confidence = 95;
    return r;
}

StructuralParseResult parseWwiseBnk(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 16 || !matchAt(sw.prefix, sw.prefixLen, 0, "BKHD", 4)) return r;
    uint64_t pos = 0;
    int chunks = 0;
    while (pos + 8 <= sw.maxBytes && chunks < 256) {
        uint8_t ch[8];
        if (!sw.read(pos, 8, ch)) break;
        bool ascii = true;
        for (int i = 0; i < 4; ++i) {
            if (ch[i] < 'A' || ch[i] > 'Z') { ascii = false; break; }
        }
        if (!ascii) break;
        const uint32_t clen = rd32le(ch + 4);
        if (clen > sw.maxBytes - pos - 8) break;
        pos += 8ull + clen;
        ++chunks;
    }
    if (chunks == 0) return r;
    r.valid = true; r.size = pos; r.extension = "bnk"; r.confidence = 92;
    return r;
}

StructuralParseResult parseWwisePck(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
            if (foff <= sw.maxBytes && fsz <= sw.maxBytes - foff) {
                maxEnd = std::max<uint64_t>(maxEnd, foff + fsz);
            }
        }
    };
    scanTable(28 + langSz, bnkSz);
    scanTable(28 + langSz + bnkSz, stmSz);
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "pck"; r.confidence = 93;
    return r;
}

StructuralParseResult parseNintendoBinary(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32) return r;
    auto checkBomSize = [&](const char* magic, size_t bomOff, size_t sizeOff) -> bool {
        if (!matchAt(data, size, 0, magic, 4)) return false;
        const uint16_t bom = rd16be(data + bomOff);
        if (bom != 0xFEFFu && bom != 0xFFFEu) return false;
        const bool be = (bom == 0xFEFFu);
        const uint32_t fsz = be ? rd32be(data + sizeOff) : rd32le(data + sizeOff);
        if (fsz < 32 || !sw.verifyTailIfBeyondPrefix(fsz)) return false;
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
        if (fsz >= 64 && sw.verifyTailIfBeyondPrefix(fsz)) { r.valid = true; r.size = fsz; r.extension = "bntx"; r.confidence = 95; }
        return r;
    }
    if (ext == "bfres" && matchAt(data, size, 0, "FRES", 4)) {
        const uint32_t fsz = (data[4] == ' ' && data[5] == ' ') ? rd32le(data + 28) : rd32be(data + 12);
        if (fsz >= 64 && sw.verifyTailIfBeyondPrefix(fsz)) { r.valid = true; r.size = fsz; r.extension = "bfres"; r.confidence = 94; }
        return r;
    }
    return r;
}

StructuralParseResult parseCriAudio(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
            if (sw.verifyTailIfBeyondPrefix(total)) { r.valid = true; r.size = total; r.extension = "hca"; r.confidence = 95; }
        }
        return r;
    }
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
    if (sw.verifyTailIfBeyondPrefix(total)) { r.valid = true; r.size = total; r.extension = ext; r.confidence = 94; }
    return r;
}

StructuralParseResult parsePsf(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 16 || !matchAt(data, size, 0, "PSF", 3)) return r;
    const uint64_t resLen = rd32le(data + 4);
    const uint64_t exeLen = rd32le(data + 8);
    if (exeLen == 0 || resLen > sw.maxBytes - 16 || exeLen > sw.maxBytes - 16 - resLen) return r;
    uint64_t total = 16ull + resLen + exeLen;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    uint8_t tagH[5];
    if (total + 5 <= sw.maxBytes && sw.read(total, 5, tagH) && std::memcmp(tagH, "[TAG]", 5) == 0) {
        uint64_t t = total + 5;
        const uint64_t lim = std::min<uint64_t>(sw.maxBytes, total + 8192ull);
        while (t < lim) {
            uint8_t b = 0;
            if (!sw.read(t, 1, &b) || b == 0) break;
            ++t;
        }
        total = t;
    }
    r.valid = true; r.size = total; r.extension = "psf"; r.confidence = 95;
    return r;
}

StructuralParseResult parseXm(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 80 || !matchAt(data, size, 0, "Extended Module: ", 17) || data[37] != 0x1A) return r;
    const uint32_t hdrSz = rd32le(data + 60);
    const uint16_t numPats = rd16le(data + 70);
    const uint16_t numInst = rd16le(data + 72);
    if (hdrSz < 20 || 60ull + hdrSz > sw.maxBytes || numPats > 256 || numInst > 256) return r;
    uint64_t pos = 60ull + hdrSz;
    for (uint16_t p = 0; p < numPats; ++p) {
        uint8_t ph[9];
        if (pos + 9 > sw.maxBytes || !sw.read(pos, 9, ph)) return r;
        const uint32_t phLen = rd32le(ph);
        const uint16_t packed = rd16le(ph + 7);
        if (phLen < 9 || phLen > sw.maxBytes - pos || packed > sw.maxBytes - pos - phLen) return r;
        pos += static_cast<uint64_t>(phLen) + packed;
    }
    for (uint16_t i = 0; i < numInst; ++i) {
        uint8_t ih[33];
        const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(33ull, sw.maxBytes - pos));
        if (want < 29 || !sw.read(pos, want, ih)) return r;
        const uint32_t ihLen = rd32le(ih);
        const uint16_t nSamp = rd16le(ih + 27);
        if (ihLen < 29 || ihLen > sw.maxBytes - pos || nSamp > 128) return r;
        const uint32_t shLen = (nSamp > 0 && ihLen >= 33 && want >= 33) ? rd32le(ih + 29) : 0u;
        pos += ihLen;
        uint64_t sampDataBytes = 0;
        for (uint16_t s = 0; s < nSamp; ++s) {
            const uint32_t step = std::max<uint32_t>(40u, shLen);
            uint8_t sl[4];
            if (step > sw.maxBytes - pos || !sw.read(pos, 4, sl)) return r;
            sampDataBytes += rd32le(sl);
            pos += step;
        }
        if (sampDataBytes > sw.maxBytes - pos) return r;
        pos += sampDataBytes;
    }
    if (!sw.verifyTailIfBeyondPrefix(pos)) return r;
    r.valid = true; r.size = pos; r.extension = "xm"; r.confidence = 95;
    return r;
}

// -----------------------------------------------------------------------------
// 4. 3D, CAD & Point-Cloud Formats (3DS, 3DM, E57, LAS, PLY, USDC, MDL, WMO)
// -----------------------------------------------------------------------------

StructuralParseResult parse3ds(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 16 || rd16le(data) != 0x4D4Du) return r;
    const uint32_t total = rd32le(data + 2);
    if (total < 16 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    const uint16_t subId = rd16le(data + 6);
    if (subId != 0x0002u && subId != 0x3D3Du) return r;
    r.valid = true; r.size = total; r.extension = "3ds"; r.confidence = 95;
    return r;
}

StructuralParseResult parseE57(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 48 || !matchAt(data, size, 0, "ASTM-E57", 8)) return r;
    const uint64_t physLen = rd64le(data + 16);
    const uint64_t xmlOff = rd64le(data + 24);
    const uint64_t xmlLen = rd64le(data + 32);
    const uint64_t pageSz = rd64le(data + 40);
    if (pageSz != 1024 || physLen < 48 || xmlOff > physLen || xmlLen > physLen - xmlOff) return r;
    if (!sw.verifyTailIfBeyondPrefix(physLen)) return r;
    r.valid = true; r.size = physLen; r.extension = "e57"; r.confidence = 97;
    return r;
}

StructuralParseResult parseLas(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
    if (numPts == 0 || ptOff > sw.maxBytes || numPts > (sw.maxBytes - ptOff) / recLen) return r;
    const uint64_t total = static_cast<uint64_t>(ptOff) + numPts * recLen;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "las"; r.confidence = 96;
    return r;
}

StructuralParseResult parseMdl(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 80 || !matchAt(data, size, 0, "IDST", 4)) return r;
    const uint32_t ver = rd32le(data + 4);
    const uint32_t len = rd32le(data + 76);
    if (ver < 10 || ver > 60 || len < 80 || !sw.verifyTailIfBeyondPrefix(len)) return r;
    r.valid = true; r.size = len; r.extension = "mdl"; r.confidence = 95;
    return r;
}

StructuralParseResult parseUsdc(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 88 || !matchAt(data, size, 0, "PXR-USDC", 8)) return r;
    const uint64_t tocOff = rd64le(data + 16);
    if (tocOff < 88 || tocOff + 8 > sw.maxBytes) return r;
    uint8_t nsecB[8];
    if (!sw.read(tocOff, 8, nsecB)) return r;
    const uint64_t numSec = rd64le(nsecB);
    if (numSec == 0 || numSec > 64 || numSec * 32ull > sw.maxBytes - tocOff - 8) return r;
    std::vector<uint8_t> tocBuf(static_cast<size_t>(numSec) * 32u);
    if (!sw.read(tocOff + 8, static_cast<uint32_t>(tocBuf.size()), tocBuf.data())) return r;
    uint64_t maxEnd = tocOff + 8ull + numSec * 32ull;
    for (uint64_t i = 0; i < numSec; ++i) {
        const uint8_t* e = tocBuf.data() + static_cast<size_t>(i) * 32;
        const uint64_t sStart = rd64le(e + 16);
        const uint64_t sSize = rd64le(e + 24);
        if (sStart > sw.maxBytes || sSize > sw.maxBytes - sStart) return r;
        maxEnd = std::max<uint64_t>(maxEnd, sStart + sSize);
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "usdc"; r.confidence = 96;
    return r;
}

StructuralParseResult parseWmo(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 16 || !matchAt(sw.prefix, sw.prefixLen, 0, "REVM", 4)) return r;
    uint64_t pos = 0;
    int chunks = 0;
    while (pos + 8 <= sw.maxBytes && chunks < 4096) {
        uint8_t ch[8];
        if (!sw.read(pos, 8, ch)) break;
        bool okId = true;
        for (int i = 0; i < 4; ++i) {
            const uint8_t c = ch[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ')) { okId = false; break; }
        }
        if (!okId) break;
        const uint32_t clen = rd32le(ch + 4);
        if (clen > sw.maxBytes - pos - 8) break;
        pos += 8ull + clen;
        ++chunks;
    }
    if (chunks < 2) return r;
    r.valid = true; r.size = pos; r.extension = "wmo"; r.confidence = 93;
    return r;
}

StructuralParseResult parse3dm(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 40 || !matchAt(sw.prefix, sw.prefixLen, 0, "3D Geometry File Format ", 24)) return r;
    uint64_t pos = 32;
    int chunks = 0;
    while (pos + 8 <= sw.maxBytes && chunks < 100000) {
        uint8_t ch[8];
        if (!sw.read(pos, 8, ch)) break;
        const uint32_t tcode = rd32le(ch);
        const uint32_t len = rd32le(ch + 4);
        if (tcode == 0x7FFFu) {
            r.valid = true; r.size = pos + 8; r.extension = "3dm"; r.confidence = 95;
            return r;
        }
        if (len > sw.maxBytes - pos - 8) break;
        pos += 8ull + len;
        ++chunks;
    }
    return r;
}

// -----------------------------------------------------------------------------
// 5. Database, ML & Scientific Formats
// -----------------------------------------------------------------------------

StructuralParseResult parseDbf(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 33) return r;
    const uint8_t ver = data[0];
    if (ver != 0x03 && ver != 0x04 && ver != 0x05 && ver != 0x30 && ver != 0x31 &&
        ver != 0x83 && ver != 0x8B && ver != 0xF5) return r;
    const uint32_t numRecs = rd32le(data + 4);
    const uint16_t hdrBytes = rd16le(data + 8);
    const uint16_t recBytes = rd16le(data + 10);
    if (hdrBytes < 33 || recBytes == 0 || hdrBytes > size || data[hdrBytes - 1] != 0x0D) return r;
    const uint64_t body = static_cast<uint64_t>(numRecs) * recBytes;
    if (body > sw.maxBytes - hdrBytes) return r;
    uint64_t total = hdrBytes + body;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    uint8_t eofB = 0;
    if (total < sw.maxBytes && sw.read(total, 1, &eofB) && eofB == 0x1A) ++total;
    r.valid = true; r.size = total; r.extension = "dbf"; r.confidence = 94;
    return r;
}

StructuralParseResult parseNpy(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 16 || !matchAt(data, size, 0, "\x93NUMPY", 6)) return r;
    const uint8_t vMaj = data[6];
    uint32_t hdrLen = 0;
    size_t hdrOff = 0;
    if (vMaj == 1) { hdrLen = rd16le(data + 8); hdrOff = 10; }
    else if (vMaj == 2 || vMaj == 3) { hdrLen = rd32le(data + 8); hdrOff = 12; }
    else return r;
    if (hdrLen < 16 || hdrLen > 65536 || hdrOff + hdrLen > size) return r;
    const std::string hdr(reinterpret_cast<const char*>(data + hdrOff), hdrLen);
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
    const uint64_t availBody = sw.maxBytes - hdrOff - hdrLen;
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
        if (dim > 0 && elems > availBody / itemBytes / dim + 1) return r;
        elems *= dim;
    }
    const uint64_t payload = elems * itemBytes;
    if (payload > availBody || !sw.verifyTailIfBeyondPrefix(hdrOff + hdrLen + payload)) return r;
    r.valid = true; r.size = hdrOff + hdrLen + payload; r.extension = "npy"; r.confidence = 96;
    return r;
}

StructuralParseResult parseSafetensors(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 16) return r;
    const uint64_t hlen = rd64le(data);
    if (hlen < 2 || hlen > 64ull * 1024ull * 1024ull || 8ull + hlen > sw.maxBytes || data[8] != '{') return r;
    std::string hdr;
    if (8ull + hlen <= size) {
        hdr.assign(reinterpret_cast<const char*>(data + 8), static_cast<size_t>(hlen));
    } else {
        hdr.resize(static_cast<size_t>(hlen));
        if (!sw.read(8, static_cast<uint32_t>(hlen), reinterpret_cast<uint8_t*>(&hdr[0]))) return r;
    }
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
    if (!foundAny || maxOff > sw.maxBytes - 8 - hlen) return r;
    const uint64_t total = 8ull + hlen + maxOff;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "safetensors"; r.confidence = 96;
    return r;
}

StructuralParseResult parseMrc(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
    if (nsymbt > sw.maxBytes - 1024) return r;
    const uint64_t voxels = static_cast<uint64_t>(nx) * ny * nz;
    if (voxels > (sw.maxBytes - 1024 - nsymbt) / bps) return r;
    const uint64_t total = 1024ull + nsymbt + voxels * bps;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "mrc"; r.confidence = 96;
    return r;
}

StructuralParseResult parseAb1(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 34 || !matchAt(data, size, 0, "ABIF", 4)) return r;
    const uint32_t numElems = rd32be(data + 18);
    const uint32_t dirOff = rd32be(data + 26);
    if (numElems == 0 || numElems > 4096 || dirOff < 34) return r;
    const uint64_t dirBytes = static_cast<uint64_t>(numElems) * 28ull;
    const uint64_t dirEnd = static_cast<uint64_t>(dirOff) + dirBytes;
    if (dirEnd > sw.maxBytes) return r;
    std::vector<uint8_t> dbuf(static_cast<size_t>(dirBytes));
    if (!sw.read(dirOff, static_cast<uint32_t>(dirBytes), dbuf.data())) return r;
    uint64_t maxEnd = dirEnd;
    for (uint32_t i = 0; i < numElems; ++i) {
        const uint8_t* e = dbuf.data() + i * 28;
        const uint32_t dsize = rd32be(e + 16);
        const uint32_t doff = rd32be(e + 20);
        if (dsize > 4) {
            if (static_cast<uint64_t>(doff) + dsize > sw.maxBytes) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(doff) + dsize);
        }
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "ab1"; r.confidence = 96;
    return r;
}

StructuralParseResult parseScf(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
        if (off > sw.maxBytes || len > sw.maxBytes - off) return false;
        maxEnd = std::max<uint64_t>(maxEnd, off + len);
        return true;
    };
    if (!grow(samplesOff, static_cast<uint64_t>(samples) * 4ull * sampSz)) return r;
    if (!grow(basesOff, static_cast<uint64_t>(bases) * 12ull)) return r;
    if (!grow(commOff, commSz) || !grow(privOff, privSz)) return r;
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "scf"; r.confidence = 95;
    return r;
}

StructuralParseResult parseSff(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 31 || !matchAt(data, size, 0, ".sff", 4)) return r;
    const uint64_t idxOff = rd64be(data + 8);
    const uint32_t idxLen = rd32be(data + 16);
    if (idxOff >= 31 && idxOff <= sw.maxBytes && idxLen <= sw.maxBytes - idxOff &&
        sw.verifyTailIfBeyondPrefix(idxOff + idxLen)) {
        r.valid = true; r.size = idxOff + idxLen; r.extension = "sff"; r.confidence = 95;
    }
    return r;
}

StructuralParseResult parseFeather(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 16 || !matchAt(sw.prefix, sw.prefixLen, 0, "FEA1", 4)) return r;
    const uint64_t lim = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
    std::vector<uint8_t> buf(65536 + 8);
    uint64_t pos = 8;
    while (pos + 8 <= lim) {
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(buf.size()), lim - pos));
        if (take < 8 || !sw.read(pos, take, buf.data())) break;
        for (uint32_t off = 4; off + 4 <= take; off += 4) {
            if (std::memcmp(buf.data() + off, "FEA1", 4) == 0) {
                const uint32_t metaLen = rd32le(buf.data() + off - 4);
                const uint64_t absPos = pos + off;
                if (metaLen > 0 && metaLen <= absPos - 8) {
                    r.valid = true; r.size = absPos + 4; r.extension = "feather"; r.confidence = 95;
                    return r;
                }
            }
        }
        if (take <= 8) break;
        const uint32_t adv = ((take - 4) / 4u) * 4u;
        if (adv == 0) break;
        pos += adv;
    }
    return r;
}

StructuralParseResult parseCernRoot(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 64 || !matchAt(data, size, 0, "root", 4)) return r;
    const uint32_t ver = rd32be(data + 4);
    const uint32_t fBegin = rd32be(data + 8);
    const uint64_t fEnd = (ver >= 1000000) ? rd64be(data + 12) : static_cast<uint64_t>(rd32be(data + 12));
    if (fBegin < 64 || fEnd < fBegin || !sw.verifyTailIfBeyondPrefix(fEnd)) return r;
    r.valid = true; r.size = fEnd; r.extension = "root"; r.confidence = 94;
    return r;
}

StructuralParseResult parseSas7bdat(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    static const uint8_t kSig[8] = {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00};
    if (size < 256 || std::memcmp(data, kSig, 8) != 0) return r;
    if (data[12] != 0xC2 || data[13] != 0xEA || data[14] != 0x81 || data[15] != 0x60) return r;
    const bool u64 = (data[32] == 0x33);
    const uint32_t hdrLen = rd32le(data + 196);
    const uint32_t pageSz = rd32le(data + 200);
    const uint64_t pageCnt = u64 ? rd64le(data + 204) : static_cast<uint64_t>(rd32le(data + 204));
    if (hdrLen < 1024 || pageSz < 1024 || pageSz > 1048576 || pageCnt == 0) return r;
    if (hdrLen > sw.maxBytes || pageCnt > (sw.maxBytes - hdrLen) / pageSz) return r;
    const uint64_t total = static_cast<uint64_t>(hdrLen) + pageCnt * pageSz;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "sas7bdat"; r.confidence = 96;
    return r;
}

StructuralParseResult parseMyisamMyi(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 80 || data[0] != 0xFE || data[1] != 0xFE || data[2] != 0x07 || data[3] != 0x01) return r;
    const uint64_t keyLen = rd64be(data + 68);
    if (keyLen < 1024 || !sw.verifyTailIfBeyondPrefix(keyLen)) return r;
    r.valid = true; r.size = keyLen; r.extension = "myi"; r.confidence = 95;
    return r;
}

StructuralParseResult parsePsafe3(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 160 || !matchAt(sw.prefix, sw.prefixLen, 0, "PWS3", 4)) return r;
    const uint64_t lim = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
    std::vector<uint8_t> buf(65536 + 48);
    uint64_t pos = 112;
    while (pos + 48 <= lim) {
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(buf.size()), lim - pos));
        if (take < 48 || !sw.read(pos, take, buf.data())) break;
        for (uint32_t i = 0; i + 48 <= take; ++i) {
            if (std::memcmp(buf.data() + i, "PWS3-EOFPWS3-EOF", 16) == 0) {
                r.valid = true; r.size = pos + i + 48; r.extension = "psafe3"; r.confidence = 97;
                return r;
            }
        }
        if (take <= 48) break;
        pos += take - 47;
    }
    return r;
}

StructuralParseResult parseDbx(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 0x100 || rd32le(data) != 0xFE12ADCFu) return r;
    const uint32_t fsz = rd32le(data + 0x7C);
    if (fsz < 0x200 || !sw.verifyTailIfBeyondPrefix(fsz)) return r;
    r.valid = true; r.size = fsz; r.extension = "dbx"; r.confidence = 95;
    return r;
}

StructuralParseResult parseJetAccess(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 4096) return r;
    const bool isJet = matchAt(data, size, 4, "Standard Jet DB", 15);
    const bool isAce = matchAt(data, size, 4, "Standard ACE DB", 15);
    if (!isJet && !isAce) return r;
    const uint8_t ver = data[20];
    const uint64_t pageSz = (ver == 0) ? 2048ull : 4096ull;
    if (sw.maxBytes < pageSz) return r;
    uint64_t pages = 1;
    while ((pages + 1) * pageSz <= sw.maxBytes && pages < 524288ull) {
        uint8_t ph[2];
        if (!sw.read(pages * pageSz, 2, ph)) break;
        const uint8_t ptype = ph[0];
        const uint8_t pflag = ph[1];
        if (ptype > 0x05 || (ptype != 0 && pflag != 0x01)) break;
        ++pages;
    }
    r.valid = true; r.size = pages * pageSz; r.extension = ext; r.confidence = 91;
    return r;
}

StructuralParseResult parseEseEdb(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 512 || rd32le(data + 4) != 0x89ABCDEFu) return r;
    const uint32_t pageSz = rd32le(data + 236);
    if (pageSz != 4096 && pageSz != 8192 && pageSz != 16384 && pageSz != 32768) return r;
    if (sw.maxBytes < static_cast<uint64_t>(pageSz) * 2ull) return r;
    uint8_t shadowSig[4];
    if (!sw.read(static_cast<uint64_t>(pageSz) + 4ull, 4, shadowSig) ||
        rd32le(shadowSig) != 0x89ABCDEFu) return r;
    uint64_t pages = 2;
    while ((pages + 1) * pageSz <= sw.maxBytes && pages < 262144ull) {
        uint8_t hdr[40];
        if (!sw.read(pages * pageSz, 40, hdr)) break;
        const uint32_t dbtimeLo = rd32le(hdr + 8);
        const uint32_t flags = rd32le(hdr + 36);
        if (dbtimeLo == 0 && flags == 0) {
            uint8_t nextFlags[4];
            if ((pages + 2) * pageSz > sw.maxBytes ||
                !sw.read((pages + 1) * pageSz + 36, 4, nextFlags) ||
                rd32le(nextFlags) == 0) {
                break;
            }
        }
        ++pages;
    }
    r.valid = true; r.size = pages * pageSz; r.extension = "edb"; r.confidence = 92;
    return r;
}

StructuralParseResult parseSqlServerPageFile(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 8192 || sw.prefix[0] != 0x01 || sw.prefix[1] != 0x0F) return r;
    uint64_t pages = 1;
    while ((pages + 1) * 8192ull <= sw.maxBytes && pages < 524288ull) {
        uint8_t ph[2];
        if (!sw.read(pages * 8192ull, 2, ph)) break;
        if (ph[0] != 0x01 || ph[1] == 0 || ph[1] > 20) break;
        ++pages;
    }
    r.valid = true; r.size = pages * 8192ull; r.extension = ext; r.confidence = 90;
    return r;
}

StructuralParseResult parseSdbShim(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 18 || !matchAt(sw.prefix, sw.prefixLen, 8, "sdbf", 4)) return r;
    uint64_t pos = 12;
    int tags = 0;
    while (pos + 6 <= sw.maxBytes && tags < 8192) {
        uint8_t th[6];
        if (!sw.read(pos, 6, th)) break;
        const uint16_t tag = rd16le(th);
        const uint16_t ttype = tag & 0xF000u;
        if (ttype == 0x7000u || ttype == 0x9000u || ttype == 0x8000u) {
            const uint32_t len = rd32le(th + 2);
            if (len > sw.maxBytes - pos - 6) break;
            pos += 6ull + len;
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

StructuralParseResult parseXar(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 28 || !matchAt(data, size, 0, "xar!", 4)) return r;
    const uint16_t hdrSz = rd16be(data + 4);
    const uint16_t ver = rd16be(data + 6);
    const uint64_t tocComp = rd64be(data + 8);
    if (ver != 1 || hdrSz < 28 || hdrSz > sw.maxBytes || tocComp == 0 || tocComp > sw.maxBytes - hdrSz) return r;
    if (!sw.verifyTailIfBeyondPrefix(hdrSz + tocComp)) return r;
    r.valid = true; r.size = hdrSz + tocComp; r.extension = ext; r.confidence = 93;
    return r;
}

StructuralParseResult parseLzip(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 36 || !matchAt(sw.prefix, sw.prefixLen, 0, "LZIP", 4) || sw.prefix[4] != 1) return r;
    const uint64_t lim = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
    std::vector<uint8_t> buf(65536 + 8);
    uint64_t pos = 28;
    while (pos + 8 <= lim) {
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(buf.size()), lim - pos));
        if (take < 8 || !sw.read(pos, take, buf.data())) break;
        for (uint32_t i = 0; i + 8 <= take; ++i) {
            const uint64_t endPos = pos + i + 8;
            if (rd64le(buf.data() + i) == endPos) {
                r.valid = true; r.size = endPos; r.extension = "lz"; r.confidence = 96;
                return r;
            }
        }
        if (take <= 8) break;
        pos += take - 7;
    }
    return r;
}

StructuralParseResult parseLzop(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    static const uint8_t kSig[9] = {0x89,'L','Z','O',0x00,0x0D,0x0A,0x1A,0x0A};
    if (size < 40 || std::memcmp(data, kSig, 9) != 0) return r;
    const uint16_t ver = rd16be(data + 9);
    const uint32_t flags = rd32be(data + 17);
    uint64_t pos = (ver >= 0x0940u) ? 33 : 29;
    if ((flags & 0x00000800u) != 0) pos += 4;
    if (pos >= size) return r;
    const uint8_t nameLen = data[pos++];
    if (nameLen > size - pos) return r;
    pos += nameLen;
    if (pos + 4 > size) return r;
    pos += 4;
    if ((flags & 0x00000040u) != 0) {
        if (pos + 4 > size) return r;
        const uint32_t ex = rd32be(data + pos);
        if (static_cast<uint64_t>(ex) + 8ull > sw.maxBytes - pos) return r;
        pos += 8ull + ex;
    }
    const bool hasAdlerD = (flags & 0x00000001u) != 0;
    const bool hasAdlerC = (flags & 0x00000002u) != 0;
    const bool hasCrcD = (flags & 0x00000100u) != 0;
    const bool hasCrcC = (flags & 0x00000200u) != 0;
    int blocks = 0;
    while (pos + 4 <= sw.maxBytes && blocks < 1000000) {
        uint8_t ub[4];
        if (!sw.read(pos, 4, ub)) break;
        const uint32_t uncomp = rd32be(ub);
        pos += 4;
        if (uncomp == 0) {
            r.valid = true; r.size = pos; r.extension = "lzo"; r.confidence = 96;
            return r;
        }
        uint8_t cb[4];
        if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, cb)) break;
        const uint32_t comp = rd32be(cb);
        pos += 4;
        uint64_t chk = (hasAdlerD ? 4ull : 0ull) + (hasCrcD ? 4ull : 0ull);
        if (comp < uncomp) chk += (hasAdlerC ? 4ull : 0ull) + (hasCrcC ? 4ull : 0ull);
        if (chk > sw.maxBytes - pos || comp > sw.maxBytes - pos - chk) break;
        pos += chk + comp;
        ++blocks;
    }
    return r;
}

StructuralParseResult parseArj(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 34 || sw.prefix[0] != 0x60 || sw.prefix[1] != 0xEA) return r;
    uint64_t pos = 0;
    int entries = 0;
    while (pos + 4 <= sw.maxBytes && entries < 100000) {
        uint8_t mh[20];
        const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(20ull, sw.maxBytes - pos));
        if (want < 4 || !sw.read(pos, want, mh)) break;
        if (mh[0] != 0x60 || mh[1] != 0xEA) break;
        const uint16_t bsz = rd16le(mh + 2);
        if (bsz == 0) {
            r.valid = (entries > 0);
            r.size = pos + 4;
            r.extension = "arj";
            r.confidence = 95;
            return r;
        }
        if (bsz < 30 || bsz > 2600 || static_cast<uint64_t>(bsz) + 8ull > sw.maxBytes - pos || want < 20) break;
        const uint32_t compSz = (entries > 0) ? rd32le(mh + 16) : 0u;
        pos += 4ull + bsz + 4ull;
        while (pos + 2 <= sw.maxBytes) {
            uint8_t eb[2];
            if (!sw.read(pos, 2, eb)) return r;
            const uint16_t ex = rd16le(eb);
            pos += 2;
            if (ex == 0) break;
            if (static_cast<uint64_t>(ex) + 4ull > sw.maxBytes - pos) return r;
            pos += ex + 4ull;
        }
        if (compSz > sw.maxBytes - pos) break;
        pos += compSz;
        ++entries;
    }
    return r;
}

StructuralParseResult parseZoo(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 42 || !matchAt(sw.prefix, sw.prefixLen, 0, "ZOO ", 4) ||
        rd32le(sw.prefix + 20) != 0xFDC4A7DCu) return r;
    uint32_t cur = rd32le(sw.prefix + 24);
    uint64_t maxEnd = 42;
    int hops = 0;
    while (cur >= 42 && static_cast<uint64_t>(cur) + 56ull <= sw.maxBytes && hops < 65536) {
        uint8_t zh[28];
        if (!sw.read(cur, 28, zh) || rd32le(zh) != 0xFDC4A7DCu) return r;
        const uint32_t next = rd32le(zh + 6);
        const uint32_t doff = rd32le(zh + 10);
        const uint32_t csz = rd32le(zh + 24);
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(cur) + 56ull);
        if (csz > 0 && static_cast<uint64_t>(doff) + csz <= sw.maxBytes) {
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(doff) + csz);
        }
        if (next == 0) {
            if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
            r.valid = true; r.size = maxEnd; r.extension = "zoo"; r.confidence = 95;
            return r;
        }
        if (next <= cur) break;
        cur = next;
        ++hops;
    }
    return r;
}

StructuralParseResult parsePak(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 12 || !matchAt(data, size, 0, "PACK", 4)) return r;
    const uint32_t dirOff = rd32le(data + 4);
    const uint32_t dirSz = rd32le(data + 8);
    if (dirOff < 12 || dirSz == 0 || (dirSz % 64) != 0 || dirSz > (64u << 20) ||
        static_cast<uint64_t>(dirOff) + dirSz > sw.maxBytes) return r;
    uint64_t maxEnd = static_cast<uint64_t>(dirOff) + dirSz;
    std::vector<uint8_t> entryBuf(4096);
    for (uint32_t p = 0; p < dirSz; p += 4096) {
        const uint32_t take = std::min<uint32_t>(4096u, dirSz - p);
        if (!sw.read(static_cast<uint64_t>(dirOff) + p, take, entryBuf.data())) return r;
        for (uint32_t j = 0; j + 64 <= take; j += 64) {
            const uint32_t foff = rd32le(entryBuf.data() + j + 56);
            const uint32_t fsz = rd32le(entryBuf.data() + j + 60);
            if (static_cast<uint64_t>(foff) + fsz > sw.maxBytes) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(foff) + fsz);
        }
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "pak"; r.confidence = 95;
    return r;
}

StructuralParseResult parseMpq(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || !matchAt(data, size, 0, "MPQ\x1A", 4)) return r;
    const uint32_t hdrSz = rd32le(data + 4);
    const uint32_t arcSz = rd32le(data + 8);
    if (hdrSz < 32 || arcSz < hdrSz || !sw.verifyTailIfBeyondPrefix(arcSz)) return r;
    r.valid = true; r.size = arcSz; r.extension = "mpq"; r.confidence = 96;
    return r;
}

StructuralParseResult parseVpk(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 12 || rd32le(data) != 0x55AA1234u) return r;
    const uint32_t ver = rd32le(data + 4);
    const uint32_t treeSz = rd32le(data + 8);
    if (ver == 1) {
        if (sw.verifyTailIfBeyondPrefix(12ull + treeSz)) { r.valid = true; r.size = 12ull + treeSz; r.extension = "vpk"; r.confidence = 95; }
    } else if (ver == 2 && size >= 28) {
        const uint64_t total = 28ull + treeSz + rd32le(data + 12) + rd32le(data + 16) + rd32le(data + 20) + rd32le(data + 24);
        if (sw.verifyTailIfBeyondPrefix(total)) { r.valid = true; r.size = total; r.extension = "vpk"; r.confidence = 96; }
    }
    return r;
}

StructuralParseResult parseUnityFs(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || !matchAt(data, size, 0, "UnityFS\0", 8)) return r;
    size_t pos = 12;
    for (int s = 0; s < 2; ++s) {
        while (pos < size && pos < 128 && data[pos] != 0) ++pos;
        if (pos >= size || data[pos] != 0) return r;
        ++pos;
    }
    if (pos + 8 > size) return r;
    const uint64_t total = rd64be(data + pos);
    if (total < pos + 16 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "unity3d"; r.confidence = 96;
    return r;
}

StructuralParseResult parseGitIdx(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
    if (base > sw.maxBytes) return r;
    const uint64_t offTbl = 8ull + 1024ull + n * 24ull;
    uint64_t large = 0;
    std::vector<uint8_t> chunk(4096);
    for (uint64_t i = 0; i < n; i += 1024) {
        const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(1024ull, n - i));
        if (!sw.read(offTbl + i * 4ull, cnt * 4u, chunk.data())) return r;
        for (uint32_t j = 0; j < cnt; ++j) {
            if ((chunk[j * 4] & 0x80u) != 0) ++large;
        }
    }
    const uint64_t total = base + large * 8ull;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "idx"; r.confidence = 97;
    return r;
}

StructuralParseResult parseTarUstar(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 512) return r;
    if (!matchAt(sw.prefix, sw.prefixLen, 257, "ustar", 5)) return r;
    uint64_t pos = 0;
    int files = 0;
    uint8_t blk[512];
    while (pos + 512 <= sw.maxBytes && files < 500000) {
        if (!sw.read(pos, 512, blk)) break;
        bool zero = true;
        for (size_t i = 0; i < 512; ++i) { if (blk[i] != 0) { zero = false; break; } }
        if (zero) {
            pos += 512;
            if (pos + 512 <= sw.maxBytes && sw.read(pos, 512, blk)) {
                bool zero2 = true;
                for (size_t i = 0; i < 512; ++i) { if (blk[i] != 0) { zero2 = false; break; } }
                if (zero2) pos += 512;
            }
            break;
        }
        if (std::memcmp(blk + 257, "ustar", 5) != 0) break;
        uint64_t fsz = 0;
        if ((blk[124] & 0x80u) != 0) {
            // GNU base-256 big-endian binary size for >8 GiB members
            for (size_t i = 125; i < 136; ++i) fsz = (fsz << 8) | blk[i];
        } else {
            for (size_t i = 0; i < 12; ++i) {
                const uint8_t c = blk[124 + i];
                if (c >= '0' && c <= '7') fsz = (fsz << 3) | static_cast<uint64_t>(c - '0');
            }
        }
        const uint64_t padded = ((fsz + 511ull) / 512ull) * 512ull;
        if (padded > sw.maxBytes - pos - 512) break;
        pos += 512ull + padded;
        ++files;
    }
    if (files == 0) return r;
    r.valid = true; r.size = pos; r.extension = ext; r.confidence = 95;
    return r;
}

StructuralParseResult parseWarc(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 32 || !matchAt(sw.prefix, sw.prefixLen, 0, "WARC/1.", 7)) return r;
    uint64_t pos = 0;
    int recs = 0;
    std::vector<uint8_t> hbuf(4096);
    while (pos + 16 <= sw.maxBytes && recs < 500000) {
        const uint32_t want = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(hbuf.size()), sw.maxBytes - pos));
        if (want < 16 || !sw.read(pos, want, hbuf.data())) break;
        if (std::memcmp(hbuf.data(), "WARC/1.", 7) != 0) break;
        const std::string hdr(reinterpret_cast<const char*>(hbuf.data()), want);
        const size_t sep = hdr.find("\r\n\r\n");
        if (sep == std::string::npos) break;
        const size_t cl = hdr.find("Content-Length:");
        if (cl == std::string::npos || cl > sep) break;
        size_t p = cl + 15;
        uint64_t len = 0;
        if (!parseAsciiUint(reinterpret_cast<const uint8_t*>(hdr.data()), sep, p, len)) break;
        const uint64_t bodyStart = pos + sep + 4;
        if (len > sw.maxBytes - bodyStart) break;
        pos = bodyStart + len;
        while (pos < sw.maxBytes) {
            uint8_t c = 0;
            if (!sw.read(pos, 1, &c) || (c != '\r' && c != '\n')) break;
            ++pos;
        }
        ++recs;
    }
    if (recs == 0) return r;
    r.valid = true; r.size = pos; r.extension = "warc"; r.confidence = 95;
    return r;
}

StructuralParseResult parseConsoleRomOrPkg(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (ext == "nes") {
        if (size < 16 || !matchAt(data, size, 0, "NES\x1A", 4)) return r;
        const uint64_t prg = static_cast<uint64_t>(data[4]) * 16384ull;
        const uint64_t chr = static_cast<uint64_t>(data[5]) * 8192ull;
        const uint64_t trn = (data[6] & 0x04u) ? 512ull : 0ull;
        const uint64_t total = 16ull + trn + prg + chr;
        if (prg > 0 && sw.verifyTailIfBeyondPrefix(total)) { r.valid = true; r.size = total; r.extension = "nes"; r.confidence = 96; }
        return r;
    }
    if (ext == "nds") {
        static const uint8_t kNdsLogo[8] = {0x24, 0xFF, 0xAE, 0x51, 0x69, 0x9A, 0xA2, 0x21};
        if (size < 0x160 || std::memcmp(data + 0xC0, kNdsLogo, 8) != 0) return r;
        const uint32_t romSz = rd32le(data + 0x80);
        if (romSz >= 0x4000 && sw.verifyTailIfBeyondPrefix(romSz)) { r.valid = true; r.size = romSz; r.extension = "nds"; r.confidence = 94; }
        return r;
    }
    if (ext == "nsp") {
        if (size < 16 || !matchAt(data, size, 0, "PFS0", 4)) return r;
        const uint32_t nFiles = rd32le(data + 4);
        const uint32_t strSz = rd32le(data + 8);
        const uint64_t dataBase = 16ull + static_cast<uint64_t>(nFiles) * 24ull + strSz;
        if (nFiles == 0 || nFiles > 4096 || dataBase > sw.maxBytes || 16ull + static_cast<uint64_t>(nFiles) * 24ull > size) return r;
        uint64_t maxEnd = dataBase;
        for (uint32_t i = 0; i < nFiles; ++i) {
            const uint64_t foff = rd64le(data + 16 + i * 24);
            const uint64_t fsz = rd64le(data + 24 + i * 24);
            if (foff > sw.maxBytes - dataBase || fsz > sw.maxBytes - dataBase - foff) return r;
            maxEnd = std::max<uint64_t>(maxEnd, dataBase + foff + fsz);
        }
        if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
        r.valid = true; r.size = maxEnd; r.extension = "nsp"; r.confidence = 96;
        return r;
    }
    if (ext == "nro") {
        if (size < 0x40 || !matchAt(data, size, 0x10, "NRO0", 4)) return r;
        const uint32_t fsz = rd32le(data + 0x18);
        if (fsz >= 0x40 && sw.verifyTailIfBeyondPrefix(fsz)) { r.valid = true; r.size = fsz; r.extension = "nro"; r.confidence = 96; }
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
            if (static_cast<uint64_t>(foff) + fsz > sw.maxBytes) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(foff) + fsz);
        }
        if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
        r.valid = true; r.size = maxEnd; r.extension = "nso"; r.confidence = 95;
        return r;
    }
    if (ext == "cia") {
        if (size < 32 || rd32le(data) != 0x2020u || rd16le(data + 4) != 0) return r;
        auto a64 = [](uint64_t v) -> uint64_t { return (v + 63ull) & ~63ull; };
        const uint64_t total = a64(0x2020) + a64(rd32le(data + 8)) + a64(rd32le(data + 12)) +
                               a64(rd32le(data + 16)) + a64(rd64le(data + 24)) + a64(rd32le(data + 20));
        if (total > 0x2020 && sw.verifyTailIfBeyondPrefix(total)) { r.valid = true; r.size = total; r.extension = "cia"; r.confidence = 95; }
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
            if (off < 0x100 || static_cast<uint64_t>(off) + sz > sw.maxBytes) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + sz);
            ++secs;
        }
        if (secs > 0 && sw.verifyTailIfBeyondPrefix(maxEnd)) { r.valid = true; r.size = maxEnd; r.extension = "dol"; r.confidence = 92; }
        return r;
    }
    return r;
}

// -----------------------------------------------------------------------------
// 7. System, Executable, Font, Certificate & Document Formats
// -----------------------------------------------------------------------------

StructuralParseResult parseAsn1Der(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 6 || data[0] != 0x30) return r; // ASN.1 SEQUENCE
    uint64_t bodyLen = 0;
    size_t hdrLen = 2;
    if (data[1] == 0x81) {
        bodyLen = data[2];
        hdrLen = 3;
    } else if (data[1] == 0x82) {
        bodyLen = rd16be(data + 2);
        hdrLen = 4;
    } else if (data[1] == 0x83) {
        bodyLen = (static_cast<uint64_t>(data[2]) << 16) | (static_cast<uint64_t>(data[3]) << 8) | data[4];
        hdrLen = 5;
    } else if (data[1] == 0x84) {
        bodyLen = rd32be(data + 2);
        hdrLen = 6;
    } else {
        return r;
    }
    if (bodyLen < 16 || bodyLen > sw.maxBytes - hdrLen) return r;
    const uint64_t total = hdrLen + bodyLen;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = ext; r.confidence = 92;
    return r;
}

StructuralParseResult parseMsfPdb(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    static const char kMagic[] = "Microsoft C/C++ MSF 7.00\r\n\x1A" "DS\0\0";
    if (size < 56 || std::memcmp(data, kMagic, 32) != 0) return r;
    const uint32_t blkSz = rd32le(data + 32);
    const uint32_t numBlks = rd32le(data + 40);
    if ((blkSz != 512 && blkSz != 1024 && blkSz != 2048 && blkSz != 4096) || numBlks == 0) return r;
    const uint64_t total = static_cast<uint64_t>(blkSz) * numBlks;
    if (total > sw.maxBytes || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "pdb"; r.confidence = 97;
    return r;
}

StructuralParseResult parseEvt(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 48 || rd32le(data) != 48u || !matchAt(data, size, 4, "LfLe", 4)) return r;
    const uint32_t maxSz = rd32le(data + 36);
    const uint32_t endOff = rd32le(data + 20);
    const uint64_t chosen = (maxSz >= 4096 && maxSz <= sw.maxBytes) ? maxSz : ((endOff >= 48 && endOff <= sw.maxBytes) ? endOff : 0u);
    if (chosen == 0 || !sw.verifyTailIfBeyondPrefix(chosen)) return r;
    r.valid = true; r.size = chosen; r.extension = "evt"; r.confidence = 95;
    return r;
}

StructuralParseResult parseSfo(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 20 || !matchAt(data, size, 0, "\0PSF", 4)) return r;
    const uint32_t keyOff = rd32le(data + 8);
    const uint32_t dataOff = rd32le(data + 12);
    const uint32_t count = rd32le(data + 16);
    if (count == 0 || count > 2048 || keyOff < 20 + count * 16 || dataOff < keyOff || dataOff > sw.maxBytes) return r;
    uint64_t maxEnd = dataOff;
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t ent[16]{};
        if (!sw.read(20ull + static_cast<uint64_t>(i) * 16ull, 16, ent)) return r;
        const uint32_t maxLen = rd32le(ent + 8);
        const uint32_t doff = rd32le(ent + 12);
        if (static_cast<uint64_t>(dataOff) + doff + maxLen > sw.maxBytes) return r;
        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(dataOff) + doff + maxLen);
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "sfo"; r.confidence = 96;
    return r;
}

StructuralParseResult parsePri(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || !matchAt(data, size, 0, "mrm_pri", 7)) return r;
    const uint32_t total = rd32le(data + 12);
    if (total < 32 || total > sw.maxBytes || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "pri"; r.confidence = 96;
    return r;
}

StructuralParseResult parseKbx(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || !matchAt(data, size, 8, "KBXf", 4)) return r;
    uint64_t pos = 0;
    int blobs = 0;
    uint8_t hdr[8]{};
    while (pos + 8 <= sw.maxBytes && blobs < 65536) {
        if (!sw.read(pos, 8, hdr)) break;
        const uint32_t blen = rd32be(hdr);
        if (blen < 8 || blen > sw.maxBytes - pos) break;
        pos += blen;
        ++blobs;
    }
    if (blobs == 0) return r;
    r.valid = true; r.size = pos; r.extension = "kbx"; r.confidence = 95;
    return r;
}

StructuralParseResult parseFontFormat(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (ext == "fnt") {
        if (size < 118) return r;
        const uint16_t ver = rd16le(data);
        const uint32_t fsz = rd32le(data + 2);
        if ((ver == 0x0200u || ver == 0x0300u) && fsz >= 118 && sw.verifyTailIfBeyondPrefix(fsz)) {
            r.valid = true; r.size = fsz; r.extension = "fnt"; r.confidence = 94;
        }
        return r;
    }
    if (ext == "eot") {
        if (size < 82 || rd16le(data + 34) != 0x504Cu) return r; // "LP" magic
        const uint32_t fsz = rd32le(data);
        if (fsz >= 82 && sw.verifyTailIfBeyondPrefix(fsz)) { r.valid = true; r.size = fsz; r.extension = "eot"; r.confidence = 96; }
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
            if (static_cast<uint64_t>(toff) + tsz > sw.maxBytes) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(toff) + tsz);
        }
        if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
        r.valid = true; r.size = maxEnd; r.extension = "pcf"; r.confidence = 96;
        return r;
    }
    if (ext == "pfb") {
        if (size < 12 || data[0] != 0x80 || (data[1] != 1 && data[1] != 2)) return r;
        uint64_t pos = 0;
        int segs = 0;
        uint8_t sh[6]{};
        while (pos + 2 <= sw.maxBytes && segs < 256) {
            if (!sw.read(pos, 2, sh) || sh[0] != 0x80) break;
            const uint8_t stype = sh[1];
            if (stype == 3) {
                r.valid = (segs > 0); r.size = pos + 2; r.extension = "pfb"; r.confidence = 96;
                return r;
            }
            if ((stype != 1 && stype != 2) || pos + 6 > sw.maxBytes) break;
            if (!sw.read(pos, 6, sh)) break;
            const uint32_t slen = rd32le(sh + 2);
            if (slen > sw.maxBytes - pos - 6) break;
            pos += 6ull + slen;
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
        const uint64_t total = static_cast<uint64_t>(mapOff) + mapLen;
        if (dataOff != 256 || mapOff != dataOff + dataLen || mapLen < 30 ||
            !sw.verifyTailIfBeyondPrefix(total)) return r;
        r.valid = true; r.size = total; r.extension = "dfont"; r.confidence = 95;
        return r;
    }
    return r;
}

StructuralParseResult parseWri(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 128 || rd16le(data) != 0xBE31u || rd16le(data + 4) != 0xAB00u) return r;
    const uint16_t pnMac = rd16le(data + 0x60);
    const uint64_t total = static_cast<uint64_t>(pnMac) * 128ull;
    if (pnMac == 0 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "wri"; r.confidence = 95;
    return r;
}

StructuralParseResult parsePalmDb(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 86) return r;
    const bool ok = (ext == "mobi") ? matchAt(data, size, 60, "BOOKMOBI", 8) : matchAt(data, size, 60, "TEXtREAd", 8);
    if (!ok) return r;
    const uint16_t numRecs = rd16be(data + 76);
    if (numRecs == 0 || numRecs > 32768 || 78ull + static_cast<uint64_t>(numRecs) * 8ull > sw.maxBytes) return r;
    uint32_t lastOff = 0;
    for (uint16_t i = 0; i < numRecs; ++i) {
        uint8_t rec[4]{};
        if (!sw.read(78ull + static_cast<uint64_t>(i) * 8ull, 4, rec)) return r;
        const uint32_t off = rd32be(rec);
        if (off < lastOff || off >= sw.maxBytes) return r;
        lastOff = off;
    }
    // Bound to last record start + bounded trailing record (PalmDB records are max 64 KiB each)
    const uint64_t est = std::min<uint64_t>(sw.maxBytes, static_cast<uint64_t>(lastOff) + 65536ull);
    if (!sw.verifyTailIfBeyondPrefix(est)) return r;
    r.valid = true; r.size = est; r.extension = ext; r.confidence = 94;
    return r;
}

StructuralParseResult parseXbeOrXex(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (ext == "xbe") {
        if (size < 0x180 || !matchAt(data, size, 0, "XBEH", 4)) return r;
        const uint32_t baseAddr = rd32le(data + 0x104);
        const uint32_t numSecs = rd32le(data + 0x11C);
        const uint32_t secHdrVa = rd32le(data + 0x120);
        if (numSecs == 0 || numSecs > 64 || secHdrVa < baseAddr) return r;
        const uint32_t secOff = secHdrVa - baseAddr;
        if (static_cast<uint64_t>(secOff) + static_cast<uint64_t>(numSecs) * 56ull > sw.maxBytes) return r;
        uint64_t maxEnd = static_cast<uint64_t>(secOff) + static_cast<uint64_t>(numSecs) * 56ull;
        for (uint32_t i = 0; i < numSecs; ++i) {
            uint8_t sec[24]{};
            if (!sw.read(static_cast<uint64_t>(secOff) + static_cast<uint64_t>(i) * 56ull, 24, sec)) return r;
            const uint32_t rAddr = rd32le(sec + 12);
            const uint32_t rSize = rd32le(sec + 16);
            if (static_cast<uint64_t>(rAddr) + rSize > sw.maxBytes) return r;
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(rAddr) + rSize);
        }
        if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
        r.valid = true; r.size = maxEnd; r.extension = "xbe"; r.confidence = 95;
        return r;
    }
    if (ext == "xex") {
        if (size < 24 || !matchAt(data, size, 0, "XEX2", 4)) return r;
        const uint32_t peOff = rd32be(data + 8);
        const uint32_t secOff = rd32be(data + 16);
        if (peOff < 24 || secOff < 24 || static_cast<uint64_t>(secOff) + 8ull > sw.maxBytes || peOff > sw.maxBytes) return r;
        uint8_t sb[8]{};
        if (!sw.read(secOff, 8, sb)) return r;
        const uint32_t imgSz = rd32be(sb + 4);
        const uint64_t total = std::min<uint64_t>(sw.maxBytes, static_cast<uint64_t>(peOff) + imgSz);
        if (imgSz > 0 && total >= peOff && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true; r.size = total; r.extension = "xex"; r.confidence = 93;
        }
        return r;
    }
    return r;
}

StructuralParseResult parseGxt2(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 16 || !matchAt(data, size, 0, "GXT2", 4)) return r;
    const uint32_t count = rd32le(data + 4);
    const uint64_t tailOff = 8ull + static_cast<uint64_t>(count) * 8ull;
    if (count == 0 || count > 200000 || tailOff + 8ull > sw.maxBytes) return r;
    uint8_t tail[8]{};
    if (!sw.read(tailOff, 8, tail) || std::memcmp(tail, "GXT2", 4) != 0) return r;
    const uint32_t endOff = rd32le(tail + 4);
    if (endOff < tailOff + 8ull || !sw.verifyTailIfBeyondPrefix(endOff)) return r;
    r.valid = true; r.size = endOff; r.extension = "gxt2"; r.confidence = 96;
    return r;
}

StructuralParseResult parseBsaOrBa2(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
        const uint64_t hdrEnd = 36ull + static_cast<uint64_t>(folderCnt) * recSz +
                                totFolderName + static_cast<uint64_t>(fileCnt) * 16ull + totFileName;
        if (folderCnt == 0 || fileCnt == 0 || !sw.verifyTailIfBeyondPrefix(hdrEnd)) return r;
        r.valid = true; r.size = hdrEnd; r.extension = "bsa"; r.confidence = 93;
        return r;
    }
    if (ext == "ba2") {
        if (size < 24 || !matchAt(data, size, 0, "BTDX", 4)) return r;
        const uint32_t ver = rd32le(data + 4);
        const uint64_t nameOff = rd64le(data + 16);
        if (ver < 1 || ver > 8 || nameOff < 24 || !sw.verifyTailIfBeyondPrefix(nameOff)) return r;
        r.valid = true; r.size = nameOff; r.extension = "ba2"; r.confidence = 93;
        return r;
    }
    return r;
}

StructuralParseResult parseSit(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 22) return r;
    if (matchAt(data, size, 0, "SIT!", 4) && matchAt(data, size, 10, "rLau", 4)) {
        const uint32_t total = rd32be(data + 6);
        if (total >= 22 && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true; r.size = total; r.extension = "sit"; r.confidence = 96;
        }
        return r;
    }
    // StuffIt 5: "StuffIt (c)1997-..." 80-byte banner + version/flags + u32be archiveLength at +84
    if (size >= 100 && matchAt(data, size, 0, "StuffIt ", 8) && data[80] == 5) {
        const uint32_t total = rd32be(data + 84);
        if (total >= 100 && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true; r.size = total; r.extension = "sit"; r.confidence = 96;
        }
    }
    return r;
}

StructuralParseResult parseNetcdf(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 16 || (!matchAt(data, size, 0, "CDF\x01", 4) && !matchAt(data, size, 0, "CDF\x02", 4))) return r;
    const uint32_t numRecs = rd32be(data + 4);
    const uint32_t dimTag = rd32be(data + 8);
    if (dimTag != 0 && dimTag != 10) return r; // ABSENT or NC_DIMENSION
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
    if (pos + 8 > size) return r;
    if (rd32be(data + pos) == 10u) {
        const uint32_t ne = rd32be(data + pos + 4); pos += 8;
        for (uint32_t i = 0; i < ne; ++i) {
            if (!skipString() || pos + 4 > size) return r;
            pos += 4;
        }
    } else { pos += 8; }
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
            pos += 4;
            const uint32_t vsize = rd32be(data + pos); pos += 4;
            const uint64_t begin = is64 ? rd64be(data + pos) : static_cast<uint64_t>(rd32be(data + pos));
            pos += is64 ? 8 : 4;
            const uint64_t vEnd = begin + static_cast<uint64_t>(vsize) * std::max<uint32_t>(1, numRecs);
            if (begin <= sw.maxBytes && vEnd <= sw.maxBytes) maxEnd = std::max<uint64_t>(maxEnd, vEnd);
            else if (begin <= sw.maxBytes && begin + vsize <= sw.maxBytes) maxEnd = std::max<uint64_t>(maxEnd, begin + vsize);
        }
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = ext; r.confidence = 95;
    return r;
}

StructuralParseResult parseGltfOrTextBlock(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (ext == "gltf") {
        if (size < 16 || data[0] != '{') return r;
        const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 32ull << 20);
        int depth = 0;
        bool inStr = false, esc = false;
        uint64_t pos = 0;
        uint8_t chunk[65536];
        while (pos < limit) {
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chunk), limit - pos));
            if (!sw.read(pos, n, chunk)) break;
            for (uint32_t i = 0; i < n; ++i) {
                const uint8_t c = chunk[i];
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
                            r.valid = true; r.size = pos + i + 1; r.extension = "gltf"; r.confidence = 94;
                            return r;
                        }
                    }
                }
            }
            pos += n;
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
        const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 32ull << 20);
        int depth = 0;
        uint64_t pos = 0;
        uint8_t chunk[65536];
        while (pos < limit) {
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chunk), limit - pos));
            if (!sw.read(pos, n, chunk)) break;
            for (uint32_t i = 0; i < n; ++i) {
                if (chunk[i] == '<') ++depth;
                else if (chunk[i] == '>') {
                    --depth;
                    if (depth == 0) {
                        r.valid = true; r.size = pos + i + 1; r.extension = "rpp"; r.confidence = 95;
                        return r;
                    }
                }
            }
            pos += n;
        }
        return r;
    }
    if (ext == "dta") {
        if (size < 32 || !matchAt(data, size, 0, "<stata_dta>", 11)) return r;
        const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 32ull << 20);
        static const char kEnd[] = "</stata_dta>";
        uint64_t pos = 0;
        uint8_t chunk[65536];
        while (pos + 12 <= limit) {
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chunk), limit - pos));
            if (!sw.read(pos, n, chunk) || n < 12) break;
            for (uint32_t i = 0; i + 12 <= n; ++i) {
                if (chunk[i] == '<' && std::memcmp(chunk + i, kEnd, 12) == 0) {
                    r.valid = true; r.size = pos + i + 12; r.extension = "dta"; r.confidence = 96;
                    return r;
                }
            }
            if (pos + n >= limit) break;
            pos += n - 11;
        }
        return r;
    }
    return r;
}

StructuralParseResult parsePly(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || !matchAt(data, size, 0, "ply\n", 4)) return r;
    const size_t lim = std::min<size_t>(size, 8192);
    const std::string hdr(reinterpret_cast<const char*>(data), lim);
    const size_t endH = hdr.find("end_header\n");
    if (endH == std::string::npos) return r;
    if (hdr.find("format binary_") == std::string::npos) return r;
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
    if (hasList || totalBody == 0 || totalBody > sw.maxBytes - (endH + 11)) return r;
    const uint64_t total = endH + 11ull + totalBody;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "ply"; r.confidence = 94;
    return r;
}

StructuralParseResult parseJceks(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || rd32be(data) != 0xCECECECEu) return r;
    const uint32_t ver = rd32be(data + 4);
    const uint32_t cnt = rd32be(data + 8);
    if ((ver != 1 && ver != 2) || cnt > 4096) return r;
    uint64_t pos = 12;
    auto rdU16 = [&](uint16_t& out) -> bool {
        uint8_t b[2]{};
        if (!sw.read(pos, 2, b)) return false;
        out = rd16be(b);
        pos += 2;
        return true;
    };
    auto rdU32 = [&](uint32_t& out) -> bool {
        uint8_t b[4]{};
        if (!sw.read(pos, 4, b)) return false;
        out = rd32be(b);
        pos += 4;
        return true;
    };
    for (uint32_t i = 0; i < cnt; ++i) {
        uint32_t tag = 0;
        if (!rdU32(tag) || tag < 1 || tag > 3) return r;
        uint16_t alen = 0;
        if (!rdU16(alen) || static_cast<uint64_t>(alen) + 8ull > sw.maxBytes - pos) return r;
        pos += static_cast<uint64_t>(alen) + 8ull;
        if (tag == 1 || tag == 3) {
            uint32_t klen = 0;
            if (!rdU32(klen) || klen > sw.maxBytes - pos) return r;
            pos += klen;
            if (tag == 1) {
                uint32_t ncerts = 0;
                if (!rdU32(ncerts) || ncerts > 1024) return r;
                for (uint32_t c = 0; c < ncerts; ++c) {
                    if (ver == 2) {
                        uint16_t ct = 0;
                        if (!rdU16(ct) || ct > sw.maxBytes - pos) return r;
                        pos += ct;
                    }
                    uint32_t cl = 0;
                    if (!rdU32(cl) || cl > sw.maxBytes - pos) return r;
                    pos += cl;
                }
            }
        } else {
            if (ver == 2) {
                uint16_t ct = 0;
                if (!rdU16(ct) || ct > sw.maxBytes - pos) return r;
                pos += ct;
            }
            uint32_t cl = 0;
            if (!rdU32(cl) || cl > sw.maxBytes - pos) return r;
            pos += cl;
        }
    }
    if (pos + 20ull > sw.maxBytes || !sw.verifyTailIfBeyondPrefix(pos + 20ull)) return r;
    r.valid = true; r.size = pos + 20ull; r.extension = "jceks"; r.confidence = 96;
    return r;
}

StructuralParseResult parsePbo(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 21 || data[0] != 0) return r;
    uint64_t pos = 0;
    uint64_t dataBytes = 0;
    int entries = 0;
    uint8_t b = 0;
    while (pos < sw.maxBytes && entries < 65536) {
        uint64_t z = pos;
        while (z < sw.maxBytes && z < pos + 512) {
            if (!sw.read(z, 1, &b)) return r;
            if (b == 0) break;
            ++z;
        }
        if (z >= sw.maxBytes || b != 0 || z + 21 > sw.maxBytes) return r;
        const bool emptyName = (z == pos);
        uint8_t meta[20]{};
        if (!sw.read(z + 1, 20, meta)) return r;
        const uint32_t packing = rd32le(meta);
        const uint32_t dsz = rd32le(meta + 16);
        pos = z + 21;
        if (emptyName && packing == 0x56657273u) { // "Vers" header extension
            while (pos < sw.maxBytes) {
                if (!sw.read(pos, 1, &b)) return r;
                if (b == 0) { ++pos; break; }
                while (pos < sw.maxBytes) {
                    if (!sw.read(pos, 1, &b)) return r;
                    ++pos;
                    if (b == 0) break;
                }
            }
            continue;
        }
        if (emptyName && dsz == 0) break;
        dataBytes += dsz;
        ++entries;
    }
    if (entries == 0 || dataBytes > sw.maxBytes - pos || !sw.verifyTailIfBeyondPrefix(pos + dataBytes)) return r;
    r.valid = true; r.size = pos + dataBytes; r.extension = "pbo"; r.confidence = 94;
    return r;
}

StructuralParseResult parseEsm(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 24 || !matchAt(data, size, 0, "TES4", 4)) return r;
    uint64_t pos = 0;
    int recs = 0;
    uint8_t hdr[24]{};
    while (pos + 24 <= sw.maxBytes && recs < 200000) {
        if (!sw.read(pos, 24, hdr)) break;
        if (std::memcmp(hdr, "GRUP", 4) == 0) {
            const uint32_t gsz = rd32le(hdr + 4);
            if (gsz < 24 || gsz > sw.maxBytes - pos) break;
            pos += gsz;
            ++recs;
        } else {
            bool ascii = true;
            for (int i = 0; i < 4; ++i) {
                const uint8_t c = hdr[i];
                if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) { ascii = false; break; }
            }
            if (!ascii) break;
            const uint32_t dsz = rd32le(hdr + 4);
            if (24ull + dsz > sw.maxBytes - pos) break;
            pos += 24ull + dsz;
            ++recs;
        }
    }
    if (recs == 0) return r;
    r.valid = true; r.size = pos; r.extension = "esm"; r.confidence = 94;
    return r;
}

StructuralParseResult parseS3m(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 96 || !matchAt(data, size, 44, "SCRM", 4) || data[28] != 0x1A) return r;
    const uint16_t ordNum = rd16le(data + 32);
    const uint16_t insNum = rd16le(data + 34);
    const uint16_t patNum = rd16le(data + 36);
    const uint64_t ptrBase = 96ull + ordNum;
    if (ptrBase + static_cast<uint64_t>(insNum + patNum) * 2ull > sw.maxBytes) return r;
    uint64_t maxEnd = ptrBase + static_cast<uint64_t>(insNum + patNum) * 2ull;
    for (uint16_t i = 0; i < insNum; ++i) {
        uint8_t ptr[2]{};
        if (!sw.read(ptrBase + static_cast<uint64_t>(i) * 2ull, 2, ptr)) return r;
        const uint64_t off = static_cast<uint64_t>(rd16le(ptr)) * 16ull;
        if (off + 80 > sw.maxBytes) return r;
        maxEnd = std::max<uint64_t>(maxEnd, off + 80);
        uint8_t ihdr[20]{};
        if (!sw.read(off, 20, ihdr)) return r;
        if (ihdr[0] == 1) {
            const uint64_t sOff = (static_cast<uint64_t>(ihdr[13]) << 16 | rd16le(ihdr + 14)) * 16ull;
            const uint32_t sLen = rd32le(ihdr + 16);
            if (sOff <= sw.maxBytes && sLen <= sw.maxBytes - sOff) maxEnd = std::max<uint64_t>(maxEnd, sOff + sLen);
        }
    }
    for (uint16_t p = 0; p < patNum; ++p) {
        uint8_t ptr[2]{};
        if (!sw.read(ptrBase + static_cast<uint64_t>(insNum + p) * 2ull, 2, ptr)) return r;
        const uint64_t off = static_cast<uint64_t>(rd16le(ptr)) * 16ull;
        if (off + 2 > sw.maxBytes) return r;
        uint8_t pl[2]{};
        if (!sw.read(off, 2, pl)) return r;
        const uint16_t plen = rd16le(pl);
        if (off + plen <= sw.maxBytes) maxEnd = std::max<uint64_t>(maxEnd, off + plen);
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "s3m"; r.confidence = 95;
    return r;
}

StructuralParseResult parseGbsOrNsfOrHes(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (ext == "hes") {
        if (size < 32 || !matchAt(data, size, 0, "HESM", 4) || !matchAt(data, size, 16, "DATA", 4)) return r;
        const uint32_t dlen = rd32le(data + 20);
        if (dlen > 0 && sw.verifyTailIfBeyondPrefix(32ull + dlen)) {
            r.valid = true; r.size = 32ull + dlen; r.extension = "hes"; r.confidence = 95;
        }
        return r;
    }
    return r;
}

StructuralParseResult parsePbp(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 40 || !matchAt(data, size, 0, "\0PBP", 4)) return r;
    uint32_t prev = 40;
    for (int i = 0; i < 8; ++i) {
        const uint32_t off = rd32le(data + 8 + i * 4);
        if (off < prev || off > sw.maxBytes) return r;
        prev = off;
    }
    if (prev == 40 || !sw.verifyTailIfBeyondPrefix(prev)) return r;
    r.valid = true; r.size = prev; r.extension = "pbp"; r.confidence = 94;
    return r;
}

StructuralParseResult parseTlb(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 128 || !matchAt(data, size, 0, "MSFT", 4)) return r;
    if (rd16le(data + 4) != 2 || rd16le(data + 6) != 1) return r;
    const uint32_t customOffset = rd32le(data + 64);
    if (customOffset < 80 || customOffset > sw.maxBytes) return r;
    const size_t segBase = (size >= 256) ? 84 : 0;
    uint64_t maxEnd = customOffset;
    if (segBase > 0 && segBase + 15 * 16 <= size) {
        for (int i = 0; i < 15; ++i) {
            const uint32_t off = rd32le(data + segBase + i * 16);
            const uint32_t len = rd32le(data + segBase + i * 16 + 4);
            if (off != 0xFFFFFFFFu && len > 0 && static_cast<uint64_t>(off) + len <= sw.maxBytes) {
                maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + len);
            }
        }
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "tlb"; r.confidence = 93;
    return r;
}

StructuralParseResult parseTflite(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 24 || !matchAt(data, size, 4, "TFL3", 4)) return r;
    const uint32_t rootOff = rd32le(data);
    if (rootOff < 8 || static_cast<uint64_t>(rootOff) + 4ull > sw.maxBytes) return r;
    uint8_t b4[4]{};
    if (!sw.read(rootOff, 4, b4)) return r;
    const int32_t voff = static_cast<int32_t>(rd32le(b4));
    const int64_t vtablePos = static_cast<int64_t>(rootOff) - voff;
    if (vtablePos < 8 || static_cast<uint64_t>(vtablePos) + 4ull > sw.maxBytes) return r;
    if (!sw.read(static_cast<uint64_t>(vtablePos), 4, b4)) return r;
    const uint16_t vlen = rd16le(b4);
    const uint16_t tlen = rd16le(b4 + 2);
    if (vlen < 6 || tlen < 4 || static_cast<uint64_t>(vtablePos) + vlen > sw.maxBytes ||
        static_cast<uint64_t>(rootOff) + tlen > sw.maxBytes) return r;
    uint64_t maxEnd = std::max<uint64_t>(static_cast<uint64_t>(rootOff) + tlen,
                                         static_cast<uint64_t>(vtablePos) + vlen);
    if (vlen >= 14) {
        uint8_t bf[2]{};
        if (sw.read(static_cast<uint64_t>(vtablePos) + 12ull, 2, bf)) {
            const uint16_t bufFieldOff = rd16le(bf);
            if (bufFieldOff != 0 && static_cast<uint64_t>(rootOff) + bufFieldOff + 4ull <= sw.maxBytes &&
                sw.read(static_cast<uint64_t>(rootOff) + bufFieldOff, 4, b4)) {
                const uint64_t vecOff = static_cast<uint64_t>(rootOff) + bufFieldOff + rd32le(b4);
                if (vecOff + 4ull <= sw.maxBytes && sw.read(vecOff, 4, b4)) {
                    const uint32_t nBufs = rd32le(b4);
                    if (nBufs <= 65536 && vecOff + 4ull + static_cast<uint64_t>(nBufs) * 4ull <= sw.maxBytes) {
                        maxEnd = std::max<uint64_t>(maxEnd, vecOff + 4ull + static_cast<uint64_t>(nBufs) * 4ull);
                        for (uint32_t i = 0; i < nBufs; ++i) {
                            const uint64_t elemPos = vecOff + 4ull + static_cast<uint64_t>(i) * 4ull;
                            if (!sw.read(elemPos, 4, b4)) continue;
                            const uint64_t bTbl = elemPos + rd32le(b4);
                            if (bTbl + 4ull > sw.maxBytes || !sw.read(bTbl, 4, b4)) continue;
                            const int32_t bv = static_cast<int32_t>(rd32le(b4));
                            const int64_t bvt = static_cast<int64_t>(bTbl) - bv;
                            if (bvt < 8 || static_cast<uint64_t>(bvt) + 6ull > sw.maxBytes) continue;
                            uint8_t bvh[6]{};
                            if (!sw.read(static_cast<uint64_t>(bvt), 6, bvh)) continue;
                            const uint16_t bvl = rd16le(bvh);
                            if (bvl >= 6) {
                                const uint16_t dfo = rd16le(bvh + 4);
                                if (dfo != 0 && bTbl + dfo + 4ull <= sw.maxBytes && sw.read(bTbl + dfo, 4, b4)) {
                                    const uint64_t dv = bTbl + dfo + rd32le(b4);
                                    if (dv + 4ull <= sw.maxBytes && sw.read(dv, 4, b4)) {
                                        const uint32_t dlen = rd32le(b4);
                                        if (dv + 4ull + dlen <= sw.maxBytes) {
                                            maxEnd = std::max<uint64_t>(maxEnd, dv + 4ull + dlen);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "tflite"; r.confidence = 95;
    return r;
}

StructuralParseResult parseGcz(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 32 || rd32le(data) != 0xB10BC001u) return r;
    const uint64_t compSz = rd64le(data + 8);
    const uint32_t numBlks = rd32le(data + 28);
    const uint64_t total = 32ull + static_cast<uint64_t>(numBlks) * 12ull + compSz;
    if (numBlks > 0 && compSz > 0 && total >= 32 && sw.verifyTailIfBeyondPrefix(total)) {
        r.valid = true; r.size = total; r.extension = "gcz"; r.confidence = 96;
    }
    return r;
}

StructuralParseResult parseQed(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 56 || !matchAt(data, size, 0, "QED\0", 4)) return r;
    const uint32_t clusSz = rd32le(data + 4);
    const uint32_t tblSz = rd32le(data + 8);
    const uint32_t hdrSz = rd32le(data + 12);
    const uint64_t l1Off = rd64le(data + 48);
    if (clusSz < 4096 || clusSz > (64u << 20) || (clusSz & (clusSz - 1)) != 0 || tblSz == 0 || tblSz > 16 || hdrSz == 0) return r;
    const uint64_t l1Bytes = static_cast<uint64_t>(tblSz) * clusSz;
    if (l1Bytes > (16ull << 20) || l1Off > sw.maxBytes || l1Bytes > sw.maxBytes - l1Off) return r;
    uint64_t maxEnd = l1Off + l1Bytes;
    const uint64_t maxL1Entries = std::min<uint64_t>(l1Bytes / 8ull, 4096ull);
    for (uint64_t i = 0; i < maxL1Entries; ++i) {
        uint8_t e1[8]{};
        if (!sw.read(l1Off + i * 8ull, 8, e1)) break;
        const uint64_t l2Off = rd64le(e1);
        if (l2Off > 0 && l2Off <= sw.maxBytes && l1Bytes <= sw.maxBytes - l2Off) {
            maxEnd = std::max<uint64_t>(maxEnd, l2Off + l1Bytes);
            const uint64_t maxL2Entries = std::min<uint64_t>(l1Bytes / 8ull, 8192ull);
            for (uint64_t j = 0; j < maxL2Entries; ++j) {
                uint8_t e2[8]{};
                if (!sw.read(l2Off + j * 8ull, 8, e2)) break;
                const uint64_t cOff = rd64le(e2);
                if (cOff > 0 && cOff <= sw.maxBytes && clusSz <= sw.maxBytes - cOff) {
                    maxEnd = std::max<uint64_t>(maxEnd, cOff + clusSz);
                }
            }
        }
    }
    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true; r.size = maxEnd; r.extension = "qed"; r.confidence = 95;
    return r;
}

StructuralParseResult parseEwfVariant(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 89) return r;
    const bool isL01 = matchAt(data, size, 0, "LVF\x09\x0D\x0A\xFF\x00", 8);
    const bool isS01 = matchAt(data, size, 0, "EVF\x09\x0D\x0A\xFF\x00", 8);
    const bool isLx01 = matchAt(data, size, 0, "LVF2\x0D\x0A\x81\x00", 8);
    if (!isL01 && !isS01 && !isLx01) return r;
    if (isLx01) {
        uint64_t pos = 32;
        int secs = 0;
        uint8_t sec[64]{};
        while (pos + 64 <= sw.maxBytes && secs < 65536) {
            if (!sw.read(pos, 64, sec)) break;
            const uint32_t stype = rd32le(sec);
            const uint64_t ssz = rd64le(sec + 16);
            if (ssz < 64 || ssz > sw.maxBytes - pos) break;
            pos += ssz;
            ++secs;
            if (stype == 0x10u) break; // done
        }
        if (secs > 0) { r.valid = true; r.size = pos; r.extension = ext; r.confidence = 95; }
        return r;
    }
    uint64_t pos = 13;
    int secs = 0;
    uint8_t sec[76]{};
    while (pos + 76 <= sw.maxBytes && secs < 65536) {
        if (!sw.read(pos, 76, sec)) break;
        const uint64_t nextOff = rd64le(sec + 16);
        const uint64_t secSz = rd64le(sec + 24);
        if (std::memcmp(sec, "done", 4) == 0 || std::memcmp(sec, "next", 4) == 0) {
            r.valid = true; r.size = pos + 76; r.extension = ext; r.confidence = 96;
            return r;
        }
        if (secSz < 76 || nextOff <= pos || nextOff > sw.maxBytes) break;
        pos = nextOff;
        ++secs;
    }
    return r;
}

StructuralParseResult parseJmod(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (size < 34 || !matchAt(data, size, 0, "JM\x01\x00", 4)) return r;
    auto zr = parseZipFamily(data + 4, size - 4);
    if (zr.valid) {
        r.valid = true; r.size = 4ull + zr.size; r.extension = "jmod"; r.confidence = 96;
    }
    return r;
}

StructuralParseResult parseNistSphere(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
    if (sc > (sw.maxBytes - hdrSz) / (ch * nb)) return r;
    const uint64_t total = hdrSz + sc * ch * nb;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true; r.size = total; r.extension = "nist"; r.confidence = 96;
    return r;
}

StructuralParseResult parseNrrd(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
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
    const uint64_t availBody = sw.maxBytes - sep - sepLen;
    while (p < nl) {
        uint64_t d = 0;
        if (!parseAsciiUint(data, nl, p, d)) break;
        if (d == 0 || elems > availBody / bpe / d + 1) return r;
        elems *= d;
        ++dims;
    }
    if (dims == 0) return r;
    const uint64_t payload = elems * bpe;
    if (payload > availBody || !sw.verifyTailIfBeyondPrefix(sep + sepLen + payload)) return r;
    r.valid = true; r.size = sep + sepLen + payload; r.extension = "nrrd"; r.confidence = 95;
    return r;
}

uint64_t ggmlTensorByteSize(uint32_t ggmlType, uint64_t elems) {
    // Official GGML block layouts (ggml.h): {block_elems, type_bytes}
    uint64_t blck = 1;
    uint64_t bsz = 1;
    switch (ggmlType) {
        case 0:  blck = 1;   bsz = 4;   break; // F32
        case 1:  blck = 1;   bsz = 2;   break; // F16
        case 2:  blck = 32;  bsz = 18;  break; // Q4_0
        case 3:  blck = 32;  bsz = 20;  break; // Q4_1
        case 6:  blck = 32;  bsz = 22;  break; // Q5_0
        case 7:  blck = 32;  bsz = 24;  break; // Q5_1
        case 8:  blck = 32;  bsz = 34;  break; // Q8_0
        case 9:  blck = 32;  bsz = 36;  break; // Q8_1
        case 10: blck = 256; bsz = 84;  break; // Q2_K
        case 11: blck = 256; bsz = 110; break; // Q3_K
        case 12: blck = 256; bsz = 144; break; // Q4_K
        case 13: blck = 256; bsz = 176; break; // Q5_K
        case 14: blck = 256; bsz = 210; break; // Q6_K
        case 15: blck = 256; bsz = 292; break; // Q8_K
        case 16: blck = 256; bsz = 66;  break; // IQ2_XXS
        case 17: blck = 256; bsz = 74;  break; // IQ2_XS
        case 18: blck = 256; bsz = 98;  break; // IQ3_XXS
        case 19: blck = 256; bsz = 50;  break; // IQ1_S
        case 20: blck = 32;  bsz = 18;  break; // IQ4_NL
        case 21: blck = 256; bsz = 110; break; // IQ3_S
        case 22: blck = 256; bsz = 82;  break; // IQ2_S
        case 23: blck = 256; bsz = 136; break; // IQ4_XS
        case 24: blck = 1;   bsz = 1;   break; // I8
        case 25: blck = 1;   bsz = 2;   break; // I16
        case 26: blck = 1;   bsz = 4;   break; // I32
        case 27: blck = 1;   bsz = 8;   break; // I64
        case 28: blck = 1;   bsz = 8;   break; // F64
        case 29: blck = 256; bsz = 56;  break; // IQ1_M
        case 30: blck = 1;   bsz = 2;   break; // BF16
        default: blck = 1;   bsz = 1;   break;
    }
    const uint64_t blocks = (elems + blck - 1ull) / blck;
    if (bsz > 0 && blocks > UINT64_MAX / bsz) return UINT64_MAX;
    return blocks * bsz;
}

StructuralParseResult parseGribOrB2ndOrOthers(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (ext == "b2nd") {
        if (size < 32 || data[0] != 0x02 || data[1] != 0x01 || data[2] != 0x33) return r;
        const uint32_t cbytes = rd32le(data + 12);
        if (cbytes >= 32 && sw.verifyTailIfBeyondPrefix(cbytes)) { r.valid = true; r.size = cbytes; r.extension = "b2nd"; r.confidence = 90; }
        return r;
    }
    if (ext == "cram") {
        if (size < 26 || !matchAt(data, size, 0, "CRAM", 4)) return r;
        if (data[4] < 2 || data[4] > 4) return r;
        const uint8_t major = data[4];
        uint64_t pos = 26;
        int containers = 0;
        while (pos + 16 <= sw.maxBytes && containers < 65536) {
            uint8_t chdr[128]{};
            const uint32_t avail = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chdr), sw.maxBytes - pos));
            if (avail < 16 || !sw.read(pos, avail, chdr)) break;
            const uint32_t clen = rd32le(chdr);
            if (clen > sw.maxBytes - pos) break;
            size_t h = 4;
            auto skipItf8 = [&]() -> bool {
                if (h >= avail) return false;
                const uint8_t b = chdr[h];
                size_t n = 1;
                if ((b & 0x80u) == 0) n = 1;
                else if ((b & 0x40u) == 0) n = 2;
                else if ((b & 0x20u) == 0) n = 3;
                else if ((b & 0x10u) == 0) n = 4;
                else n = 5;
                if (n > avail - h) return false;
                h += n;
                return true;
            };
            auto skipLtf8 = [&]() -> bool {
                if (h >= avail) return false;
                uint8_t b = chdr[h];
                size_t n = 1;
                while (n < 9 && (b & 0x80u) != 0) { b <<= 1; ++n; }
                if (n > avail - h) return false;
                h += n;
                return true;
            };
            if (!skipItf8() || !skipItf8() || !skipItf8() || !skipItf8() ||
                !skipLtf8() || !skipLtf8() || !skipItf8()) break;
            if (h >= avail) break;
            uint32_t nLm = chdr[h];
            if (!skipItf8() || (nLm & 0x80u) != 0) break;
            bool okLm = true;
            for (uint32_t i = 0; i < nLm; ++i) { if (!skipItf8()) { okLm = false; break; } }
            if (!okLm) break;
            if (major >= 3) { if (h + 4 > avail) break; h += 4; }
            if (clen > sw.maxBytes - (pos + h)) break;
            pos += h + clen;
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
        if (entries == 0 || entries > 500000 || !sw.verifyTailIfBeyondPrefix(hdrEnd)) return r;
        r.valid = true; r.size = hdrEnd; r.extension = "rpf"; r.confidence = 92;
        return r;
    }
    if (ext == "xp3") {
        if (size < 20 || !matchAt(data, size, 0, "XP3\r\n \n\x1A\x8B\x67\x01", 11)) return r;
        const uint64_t idxOff = rd64le(data + 11);
        if (idxOff >= 20 && idxOff + 9 <= sw.maxBytes) {
            uint8_t ih[17]{};
            const uint32_t need = static_cast<uint32_t>(std::min<uint64_t>(17ull, sw.maxBytes - idxOff));
            if (need >= 9 && sw.read(idxOff, need, ih)) {
                const uint8_t flags = ih[0];
                const uint64_t idxSz = (flags & 1u) ? (17ull + rd64le(ih + 1)) : (9ull + rd64le(ih + 1));
                if (idxSz <= sw.maxBytes - idxOff && sw.verifyTailIfBeyondPrefix(idxOff + idxSz)) {
                    r.valid = true; r.size = idxOff + idxSz; r.extension = "xp3"; r.confidence = 95;
                }
            }
        }
        return r;
    }
    if (ext == "gguf") {
        if (size < 24 || !matchAt(data, size, 0, "GGUF", 4)) return r;
        const uint32_t ver = rd32le(data + 4);
        const uint64_t tCnt = rd64le(data + 8);
        const uint64_t kvCnt = rd64le(data + 16);
        if (ver < 2 || ver > 3 || tCnt > 200000 || kvCnt > 200000) return r;
        uint64_t pos = 24;
        uint64_t alignment = 32;
        auto rdU32 = [&](uint32_t& out) -> bool {
            uint8_t b[4]{};
            if (!sw.read(pos, 4, b)) return false;
            out = rd32le(b);
            pos += 4;
            return true;
        };
        auto rdU64 = [&](uint64_t& out) -> bool {
            uint8_t b[8]{};
            if (!sw.read(pos, 8, b)) return false;
            out = rd64le(b);
            pos += 8;
            return true;
        };
        auto readKeyStr = [&](std::string& keyOut, bool capture) -> bool {
            uint64_t n = 0;
            if (!rdU64(n) || n > sw.maxBytes - pos || n > (64ull << 20)) return false;
            if (capture && n <= 64) {
                keyOut.resize(static_cast<size_t>(n));
                if (n > 0 && !sw.read(pos, static_cast<uint32_t>(n), reinterpret_cast<uint8_t*>(&keyOut[0]))) return false;
            }
            pos += n;
            return true;
        };
        std::function<bool(uint32_t, int)> skipVal = [&](uint32_t vt, int depth) -> bool {
            if (depth > 8) return false;
            switch (vt) {
                case 0: case 1: case 7: if (pos + 1 > sw.maxBytes) return false; pos += 1; return true;
                case 2: case 3: if (pos + 2 > sw.maxBytes) return false; pos += 2; return true;
                case 4: case 5: case 6: if (pos + 4 > sw.maxBytes) return false; pos += 4; return true;
                case 10: case 11: case 12: if (pos + 8 > sw.maxBytes) return false; pos += 8; return true;
                case 8: { std::string dummy; return readKeyStr(dummy, false); }
                case 9: {
                    uint32_t et = 0;
                    uint64_t al = 0;
                    if (!rdU32(et) || !rdU64(al) || al > 2000000) return false;
                    // Fast path for fixed-width primitive arrays (e.g. tokenizer scores/types)
                    uint64_t elemSz = 0;
                    if (et == 0 || et == 1 || et == 7) elemSz = 1;
                    else if (et == 2 || et == 3) elemSz = 2;
                    else if (et == 4 || et == 5 || et == 6) elemSz = 4;
                    else if (et == 10 || et == 11 || et == 12) elemSz = 8;
                    if (elemSz > 0) {
                        if (al > (sw.maxBytes - pos) / elemSz) return false;
                        pos += al * elemSz;
                        return true;
                    }
                    for (uint64_t i = 0; i < al; ++i) { if (!skipVal(et, depth + 1)) return false; }
                    return true;
                }
                default: return false;
            }
        };
        for (uint64_t i = 0; i < kvCnt; ++i) {
            std::string key;
            if (!readKeyStr(key, true)) return r;
            uint32_t vt = 0;
            if (!rdU32(vt)) return r;
            if (key == "general.alignment" && vt == 4) {
                uint32_t a = 0;
                if (!rdU32(a)) return r;
                if (a >= 1 && a <= 65536 && (a & (a - 1)) == 0) alignment = a;
            } else {
                if (!skipVal(vt, 0)) return r;
            }
        }
        uint64_t maxTensorEnd = 0;
        for (uint64_t i = 0; i < tCnt; ++i) {
            std::string dummy;
            if (!readKeyStr(dummy, false)) return r;
            uint32_t nd = 0;
            if (!rdU32(nd) || nd > 8) return r;
            uint64_t elems = 1;
            for (uint32_t d = 0; d < nd; ++d) {
                uint64_t dim = 0;
                if (!rdU64(dim) || dim == 0) return r;
                if (elems > UINT64_MAX / dim) return r;
                elems *= dim;
            }
            uint32_t ggmlType = 0;
            uint64_t toff = 0;
            if (!rdU32(ggmlType) || !rdU64(toff)) return r;
            const uint64_t tbytes = ggmlTensorByteSize(ggmlType, elems);
            if (tbytes == UINT64_MAX || toff > sw.maxBytes || tbytes > sw.maxBytes - toff) return r;
            maxTensorEnd = std::max<uint64_t>(maxTensorEnd, toff + tbytes);
        }
        const uint64_t dataStart = (pos + alignment - 1ull) & ~(alignment - 1ull);
        if (dataStart <= sw.maxBytes && maxTensorEnd <= sw.maxBytes - dataStart) {
            const uint64_t total = dataStart + maxTensorEnd;
            if (sw.verifyTailIfBeyondPrefix(total)) {
                r.valid = true; r.size = total; r.extension = "gguf"; r.confidence = 96;
            }
        }
        return r;
    }
    if (ext == "nvram") {
        if (size < 16 || !matchAt(data, size, 0, "MRVN", 4)) return r;
        const uint32_t ver = rd32le(data + 4);
        if (ver > 16) return r;
        uint64_t pos = 8;
        int entries = 0;
        uint8_t eh[8]{};
        while (pos + 8 <= sw.maxBytes && entries < 1024) {
            if (!sw.read(pos, 8, eh)) break;
            const uint32_t elen = rd32le(eh + 4);
            if (elen == 0 || elen > sw.maxBytes - pos - 8) break;
            pos += 8ull + elen;
            ++entries;
        }
        if (entries > 0) { r.valid = true; r.size = pos; r.extension = "nvram"; r.confidence = 90; }
        return r;
    }
    if (ext == "ace") {
        if (size < 20 || !matchAt(data, size, 7, "**ACE**", 7)) return r;
        uint64_t pos = 0;
        int blocks = 0;
        uint8_t bh[16]{};
        while (pos + 4 <= sw.maxBytes && blocks < 65536) {
            const uint32_t avail = static_cast<uint32_t>(std::min<uint64_t>(sizeof(bh), sw.maxBytes - pos));
            if (avail < 7 || !sw.read(pos, avail, bh)) break;
            const uint16_t hsz = rd16le(bh + 2);
            if (hsz < 7 || static_cast<uint64_t>(hsz) + 4ull > sw.maxBytes - pos) break;
            const uint8_t htype = bh[4];
            const uint16_t hflags = rd16le(bh + 5);
            uint32_t addSz = 0;
            if ((hflags & 0x0001u) != 0 && hsz >= 11 && avail >= 11) {
                addSz = rd32le(bh + 7);
            }
            if (htype > 5 || addSz > sw.maxBytes - pos - 4 - hsz) break;
            pos += 4ull + hsz + addSz;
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
        uint64_t pos = 12;
        uint64_t maxEnd = 12;
        for (uint32_t i = 0; i < grpCnt; ++i) {
            uint8_t g[80]{};
            if (pos + 80 > sw.maxBytes || !sw.read(pos, 80, g)) return r;
            const uint64_t gOff = rd64le(g + 64);
            const uint64_t gSz = rd64le(g + 72);
            if (gOff > sw.maxBytes || gSz > sw.maxBytes - gOff) return r;
            maxEnd = std::max<uint64_t>(maxEnd, gOff + gSz);
            pos += 80;
        }
        if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
        r.valid = true; r.size = maxEnd; r.extension = "vmsn"; r.confidence = 95;
        return r;
    }
    if (ext == "nk2") {
        if (size < 16 || rd32le(data) != 0xBAADF00Du) return r;
        const uint32_t ver = rd32le(data + 4);
        const uint32_t rows = rd32le(data + 12);
        if (ver > 20 || rows == 0 || rows > 10000) return r;
        uint64_t pos = 16;
        uint8_t buf[16]{};
        for (uint32_t i = 0; i < rows; ++i) {
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, buf)) return r;
            const uint32_t props = rd32le(buf); pos += 4;
            if (props > 512) return r;
            for (uint32_t p = 0; p < props; ++p) {
                if (pos + 16 > sw.maxBytes || !sw.read(pos, 16, buf)) return r;
                const uint16_t ptype = rd16le(buf);
                pos += 16;
                if (ptype == 0x001Fu || ptype == 0x001Eu || ptype == 0x0102u) {
                    if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, buf)) return r;
                    const uint32_t blen = rd32le(buf); pos += 4;
                    if (blen > sw.maxBytes - pos) return r;
                    pos += blen;
                }
            }
        }
        r.valid = true; r.size = pos; r.extension = "nk2"; r.confidence = 95;
        return r;
    }
    if (ext == "xpt") {
        if (size < 160 || !matchAt(data, size, 0, "HEADER RECORD*******LIBRARY HEADER RECORD!!!!!!!", 48)) return r;
        uint64_t pos = 80;
        uint8_t rec[80]{};
        while (pos + 80 <= sw.maxBytes && pos < (128ull << 20)) {
            if (!sw.read(pos, 80, rec)) break;
            bool allZero = true;
            for (size_t i = 0; i < 80; ++i) { if (rec[i] != 0) { allZero = false; break; } }
            if (allZero) break;
            pos += 80;
        }
        r.valid = true; r.size = pos; r.extension = "xpt"; r.confidence = 92;
        return r;
    }
    if (ext == "dmg") {
        // UDIF DMG carries a 512-byte "koly" trailer at the exact end of the file.
        const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
        if (limit >= 512) {
            uint8_t sec[8]{};
            for (uint64_t pos = 512; pos <= limit; pos += 512) {
                if (!sw.read(pos - 512, 8, sec)) break;
                if (std::memcmp(sec, "koly", 4) == 0 && rd32be(sec + 4) == 4u) {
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
            if (flen > 0 && flen <= sw.maxBytes - 11ull) {
                uint8_t stopByte = 0;
                if (sw.read(11ull + flen - 1ull, 1, &stopByte) && stopByte == '.') {
                    r.valid = true; r.size = 11ull + flen; r.extension = "pkl"; r.confidence = 96;
                }
            }
        }
        return r;
    }
    if (ext == "m2v") {
        // MPEG-2 elementary video stream: starts with 00 00 01 B3, ends at Sequence End Code 00 00 01 B7.
        if (size >= 16 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0xB3) {
            const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
            uint64_t pos = 4;
            uint8_t chunk[65536];
            while (pos + 4 <= limit) {
                const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chunk), limit - pos));
                if (n < 4 || !sw.read(pos, n, chunk)) break;
                for (uint32_t i = 0; i + 4 <= n; ++i) {
                    if (chunk[i] == 0 && chunk[i + 1] == 0 && chunk[i + 2] == 1 && chunk[i + 3] == 0xB7) {
                        r.valid = true; r.size = pos + i + 4; r.extension = "m2v"; r.confidence = 94;
                        return r;
                    }
                }
                if (pos + n >= limit) break;
                pos += n - 3;
            }
        }
        return r;
    }
    if (ext == "h264" || ext == "h265") {
        if (size < 16 || data[0] != 0 || data[1] != 0 || data[2] != 0 || data[3] != 1) return r;
        const bool hevc = (ext == "h265");
        const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
        uint64_t pos = 0, lastEnd = 0;
        int nals = 0;
        uint8_t chunk[65536];
        while (pos + 5 <= limit && nals < 200000) {
            uint8_t nh[5]{};
            if (!sw.read(pos, 5, nh)) break;
            size_t scLen = 0;
            if (nh[0] == 0 && nh[1] == 0 && nh[2] == 0 && nh[3] == 1) scLen = 4;
            else if (nh[0] == 0 && nh[1] == 0 && nh[2] == 1) scLen = 3;
            else break;
            const uint8_t hdr = nh[scLen];
            if (hevc) {
                if ((hdr & 0x80u) != 0) break;
                const uint8_t nt = (hdr >> 1) & 0x3Fu;
                if (nt > 40) break;
            } else {
                if ((hdr & 0x80u) != 0) break;
                const uint8_t nt = hdr & 0x1Fu;
                if (nt == 0 || nt > 23) break;
            }
            uint64_t scan = pos + scLen + 1;
            uint64_t foundNext = limit;
            while (scan + 3 <= limit) {
                const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chunk), limit - scan));
                if (n < 3 || !sw.read(scan, n, chunk)) { foundNext = scan; break; }
                bool hit = false;
                for (uint32_t i = 0; i + 3 <= n; ++i) {
                    if (chunk[i] == 0 && chunk[i + 1] == 0 &&
                        (chunk[i + 2] == 1 || (i + 3 < n && chunk[i + 2] == 0 && chunk[i + 3] == 1))) {
                        foundNext = scan + i;
                        hit = true;
                        break;
                    }
                }
                if (hit || scan + n >= limit) break;
                scan += n - 3;
            }
            lastEnd = foundNext;
            pos = lastEnd;
            ++nals;
            if (lastEnd >= limit) break;
        }
        if (nals >= 2) { r.valid = true; r.size = lastEnd; r.extension = ext; r.confidence = 91; }
        return r;
    }
    if (ext == "mlp" || ext == "thd") {
        const uint8_t sig3 = (ext == "thd") ? 0xBAu : 0xBBu;
        uint64_t pos = 0;
        int frames = 0;
        uint8_t fh[8]{};
        while (pos + 8 <= sw.maxBytes && frames < 200000) {
            if (!sw.read(pos, 8, fh)) break;
            if (pos == 0 && fh[0] == 0xF8 && fh[1] == 0x72 && fh[2] == 0x6F && fh[3] == sig3) {
                size_t next = 8;
                while (next + 4 <= size && next < 4096) {
                    if (data[next] == 0xF8 && data[next + 1] == 0x72 && data[next + 2] == 0x6F && data[next + 3] == sig3) break;
                    ++next;
                }
                if (next + 4 <= size && next < 4096) { r.valid = true; r.size = next; r.extension = ext; r.confidence = 89; }
                return r;
            }
            const uint16_t words = rd16be(fh) & 0x0FFFu;
            const uint64_t fbytes = static_cast<uint64_t>(words) * 2ull;
            if (fbytes < 8 || fbytes > sw.maxBytes - pos) break;
            if (frames == 0 && !(fh[4] == 0xF8 && fh[5] == 0x72 && fh[6] == 0x6F && fh[7] == sig3)) break;
            pos += fbytes;
            ++frames;
        }
        if (frames >= 2) { r.valid = true; r.size = pos; r.extension = ext; r.confidence = 92; }
        return r;
    }
    if (ext == "hdr") {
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
        uint64_t pos = resEnd + 1;
        for (uint64_t y = 0; y < h; ++y) {
            uint8_t sh[4]{};
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, sh)) return r;
            if (sh[0] == 2 && sh[1] == 2 && rd16be(sh + 2) == w) {
                pos += 4;
                for (int ch = 0; ch < 4; ++ch) {
                    uint64_t col = 0;
                    while (col < w) {
                        uint8_t code = 0;
                        if (pos >= sw.maxBytes || !sw.read(pos++, 1, &code)) return r;
                        if (code > 128) {
                            const uint8_t run = static_cast<uint8_t>(code - 128);
                            if (pos >= sw.maxBytes || col + run > w) return r;
                            ++pos;
                            col += run;
                        } else {
                            if (code == 0 || code > sw.maxBytes - pos || col + code > w) return r;
                            pos += code;
                            col += code;
                        }
                    }
                }
            } else {
                const uint64_t rawRow = w * 4ull;
                if (rawRow > sw.maxBytes - pos) return r;
                pos += rawRow;
            }
        }
        if (!sw.verifyTailIfBeyondPrefix(pos)) return r;
        r.valid = true; r.size = pos; r.extension = "hdr"; r.confidence = 96;
        return r;
    }
    if (ext == "rgssad") {
        if (size < 24 || !matchAt(data, size, 0, "RGSSAD\0", 7) || data[7] != 1) return r;
        uint32_t key = 0xDEADCAFEu;
        uint64_t pos = 8;
        int entries = 0;
        uint8_t b4[4]{};
        while (pos + 4 <= sw.maxBytes && entries < 65536) {
            if (!sw.read(pos, 4, b4)) break;
            const uint32_t nameLen = rd32le(b4) ^ key;
            key = key * 7u + 3u;
            pos += 4;
            if (nameLen == 0 || nameLen > 512 || nameLen > sw.maxBytes - pos) break;
            for (uint32_t i = 0; i < nameLen; ++i) key = key * 7u + 3u;
            pos += nameLen;
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, b4)) break;
            const uint32_t fsz = rd32le(b4) ^ key;
            key = key * 7u + 3u;
            pos += 4;
            if (fsz > sw.maxBytes - pos) break;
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
        if (ver < 1 || ver > 7 || hOff > sw.maxBytes || sOff > sw.maxBytes || rOff > sw.maxBytes) return r;
        const uint64_t endOff = std::max<uint64_t>({16ull, hOff, sOff, rOff});
        const uint64_t total = std::min<uint64_t>(sw.maxBytes, endOff + 64ull);
        if (endOff >= 16 && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true; r.size = total; r.extension = "byml"; r.confidence = 91;
        }
        return r;
    }
    if (ext == "yaz0") {
        if (size < 16 || !matchAt(data, size, 0, "Yaz0", 4)) return r;
        const uint32_t uncomp = rd32be(data + 4);
        if (uncomp == 0 || uncomp > 256u * 1024u * 1024u) return r;
        uint64_t pos = 16;
        uint64_t outCnt = 0;
        uint8_t b1 = 0, b2 = 0, flags = 0;
        while (outCnt < uncomp && pos < sw.maxBytes) {
            if (!sw.read(pos++, 1, &flags)) return r;
            for (int bit = 7; bit >= 0 && outCnt < uncomp; --bit) {
                if ((flags & (1u << bit)) != 0) {
                    if (pos >= sw.maxBytes) return r;
                    ++pos;
                    ++outCnt;
                } else {
                    uint8_t pair[2]{};
                    if (pos + 2 > sw.maxBytes || !sw.read(pos, 2, pair)) return r;
                    b1 = pair[0]; b2 = pair[1];
                    pos += 2;
                    const uint32_t dist = ((static_cast<uint32_t>(b1 & 0x0Fu) << 8) | b2) + 1u;
                    if (dist > outCnt) return r;
                    uint32_t len = (b1 >> 4) & 0x0Fu;
                    if (len == 0) {
                        uint8_t extLen = 0;
                        if (pos >= sw.maxBytes || !sw.read(pos++, 1, &extLen)) return r;
                        len = static_cast<uint32_t>(extLen) + 18u;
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
        if (ioSize >= 512 && len >= 64 && sw.verifyTailIfBeyondPrefix(len)) {
            r.valid = true; r.size = len; r.extension = "frm"; r.confidence = 95;
        }
        return r;
    }
    if (ext == "dat") {
        if (size < 88 || rd32le(data) != 0xD9B4BEF9u) return r;
        uint64_t pos = 0;
        int blocks = 0;
        uint8_t bh[8]{};
        while (pos + 8 <= sw.maxBytes && blocks < 100000) {
            if (!sw.read(pos, 8, bh) || rd32le(bh) != 0xD9B4BEF9u) break;
            const uint32_t bsz = rd32le(bh + 4);
            if (bsz < 80 || bsz > 32u * 1024u * 1024u || bsz > sw.maxBytes - pos - 8) break;
            pos += 8ull + bsz;
            ++blocks;
        }
        if (blocks > 0) { r.valid = true; r.size = pos; r.extension = "dat"; r.confidence = 95; }
        return r;
    }
    if (ext == "mmdb") {
        static const char kMark[14] = {'\xAB','\xCD','\xEF','M','a','x','M','i','n','d','.','c','o','m'};
        const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
        uint64_t pos = 0;
        uint8_t chunk[65536];
        while (pos + 16 <= limit) {
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chunk), limit - pos));
            if (n < 16 || !sw.read(pos, n, chunk)) break;
            for (uint32_t i = 0; i + 16 <= n; ++i) {
                if (chunk[i] == 0xAB && std::memcmp(chunk + i, kMark, 14) == 0) {
                    const uint64_t est = std::min<uint64_t>(sw.maxBytes, pos + i + 4096ull);
                    r.valid = true; r.size = est; r.extension = "mmdb"; r.confidence = 95;
                    return r;
                }
            }
            if (pos + n >= limit) break;
            pos += n - 15;
        }
        return r;
    }
    if (ext == "pod5") {
        static const uint8_t kSig[8] = {0x8B,'P','O','D',0x0D,0x0A,0x1A,0x0A};
        if (size < 32 || std::memcmp(data, kSig, 8) != 0) return r;
        const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
        uint64_t pos = 24;
        uint8_t chunk[65536];
        while (pos + 8 <= limit) {
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chunk), limit - pos));
            if (n < 8 || !sw.read(pos, n, chunk)) break;
            for (uint32_t i = 0; i + 8 <= n; i += 8) {
                if (std::memcmp(chunk + i, kSig, 8) == 0) {
                    r.valid = true; r.size = pos + i + 8; r.extension = "pod5"; r.confidence = 97;
                    return r;
                }
            }
            if (pos + n >= limit) break;
            pos += (n & ~7u);
        }
        return r;
    }
    if (ext == "abc") {
        if (size < 16 || !matchAt(data, size, 0, "Ogawa", 5) || data[5] != 0xFF) return r;
        const uint64_t rootOff = rd64le(data + 8);
        if (rootOff >= 16 && rootOff + 8 <= sw.maxBytes) {
            uint8_t rc[8]{};
            if (sw.read(rootOff, 8, rc)) {
                const uint64_t childCnt = rd64le(rc);
                const uint64_t endOff = rootOff + 8ull + childCnt * 8ull;
                if (childCnt <= 65536 && sw.verifyTailIfBeyondPrefix(endOff)) {
                    r.valid = true; r.size = endOff; r.extension = "abc"; r.confidence = 95;
                }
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
        if (sw.verifyTailIfBeyondPrefix(total)) { r.valid = true; r.size = total; r.extension = "mod"; r.confidence = 97; }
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
        if (sampHdrOff + static_cast<size_t>(nSamp) * 37 > size || baseOff > sw.maxBytes) return r;
        uint64_t sampData = 0;
        for (uint8_t s = 0; s < nSamp; ++s) sampData += rd32le(data + sampHdrOff + s * 37 + 22);
        if (sampData <= sw.maxBytes - baseOff && sw.verifyTailIfBeyondPrefix(baseOff + sampData)) {
            r.valid = true; r.size = baseOff + sampData; r.extension = "mtm"; r.confidence = 96;
        }
        return r;
    }
    if (ext == "sap") {
        if (size < 20 || !matchAt(data, size, 0, "SAP\r\n", 5)) return r;
        uint64_t pos = 5;
        while (pos + 2 <= size && pos < 1024 && !(data[pos] == 0xFF && data[pos + 1] == 0xFF)) ++pos;
        if (pos + 6 > size || data[pos] != 0xFF || data[pos + 1] != 0xFF) return r;
        pos += 2;
        int segs = 0;
        uint8_t sh[4]{};
        while (pos + 4 <= sw.maxBytes && segs < 64) {
            if (!sw.read(pos, 2, sh)) break;
            if (sh[0] == 0xFF && sh[1] == 0xFF) pos += 2;
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, sh)) break;
            const uint16_t st = rd16le(sh);
            const uint16_t en = rd16le(sh + 2);
            if (en < st) break;
            const uint64_t slen = static_cast<uint64_t>(en - st) + 1ull;
            if (4ull + slen > sw.maxBytes - pos) break;
            pos += 4ull + slen;
            ++segs;
        }
        if (segs > 0) { r.valid = true; r.size = pos; r.extension = "sap"; r.confidence = 95; }
        return r;
    }
    if (ext == "wpd") {
        if (size < 24 || data[0] != 0xFF || !matchAt(data, size, 1, "WPC", 3)) return r;
        const uint32_t docOff = rd32le(data + 4);
        if (docOff >= 16 && docOff <= sw.maxBytes && data[8] == 1 && data[9] == 10 && data[10] >= 2) {
            const uint32_t fsz = rd32le(data + 20);
            if (fsz >= docOff && sw.verifyTailIfBeyondPrefix(fsz)) {
                r.valid = true; r.size = fsz; r.extension = "wpd"; r.confidence = 95;
            }
        }
        return r;
    }
    if (ext == "kdmp") {
        if (size < 0x2000 || !matchAt(data, size, 0, "PAGEDU64", 8)) return r;
        const uint32_t runs = rd32le(data + 0x88);
        const uint64_t pages = rd64le(data + 0x90);
        if (runs > 0 && runs <= 1024 && pages > 0 && pages <= (sw.maxBytes - 0x2000ull) / 4096ull) {
            const uint64_t total = 0x2000ull + pages * 4096ull;
            if (sw.verifyTailIfBeyondPrefix(total)) {
                r.valid = true; r.size = total; r.extension = "kdmp"; r.confidence = 96;
            }
        }
        return r;
    }
    if (ext == "etl") {
        if (size < 4096) return r;
        const uint32_t bufSz = rd32le(data);
        if ((bufSz == 4096 || bufSz == 8192 || bufSz == 16384 || bufSz == 32768 || bufSz == 65536) && size >= bufSz) {
            const uint32_t numBufs = rd32le(data + 120);
            const uint64_t total = static_cast<uint64_t>(numBufs) * bufSz;
            if (numBufs > 0 && total <= sw.maxBytes && sw.verifyTailIfBeyondPrefix(total)) {
                r.valid = true; r.size = total; r.extension = "etl"; r.confidence = 93;
            }
        }
        return r;
    }
    if (ext == "aff") {
        if (size < 24 || !matchAt(data, size, 0, "AFF10\r\n\0", 8)) return r;
        uint64_t pos = 8;
        int segs = 0;
        uint8_t sh[16]{};
        while (pos + 16 <= sw.maxBytes && segs < 65536) {
            if (!sw.read(pos, 16, sh) || std::memcmp(sh, "AFF\0", 4) != 0) break;
            const uint32_t nlen = rd32be(sh + 4);
            const uint32_t dlen = rd32be(sh + 8);
            const uint64_t step = 16ull + nlen + dlen + 8ull;
            if (step > sw.maxBytes - pos) break;
            pos += step;
            ++segs;
        }
        if (segs > 0) { r.valid = true; r.size = pos; r.extension = "aff"; r.confidence = 96; }
        return r;
    }
    if (ext == "cbor") {
        if (size < 5 || data[0] != 0xD9 || data[1] != 0xD9 || data[2] != 0xF7) return r;
        uint64_t pos = 3;
        std::function<bool(int)> walkCbor = [&](int depth) -> bool {
            if (depth > 32 || pos >= sw.maxBytes) return false;
            uint8_t ib = 0;
            if (!sw.read(pos++, 1, &ib)) return false;
            const uint8_t major = ib >> 5;
            const uint8_t ai = ib & 0x1Fu;
            if (ai == 31) return false;
            uint64_t val = ai;
            uint8_t nb[8]{};
            if (ai == 24) { if (!sw.read(pos, 1, nb)) return false; val = nb[0]; pos += 1; }
            else if (ai == 25) { if (!sw.read(pos, 2, nb)) return false; val = rd16be(nb); pos += 2; }
            else if (ai == 26) { if (!sw.read(pos, 4, nb)) return false; val = rd32be(nb); pos += 4; }
            else if (ai == 27) { if (!sw.read(pos, 8, nb)) return false; val = rd64be(nb); pos += 8; }
            else if (ai > 27) return false;
            if (major == 0 || major == 1 || major == 7) return true;
            if (major == 2 || major == 3) {
                if (val > sw.maxBytes - pos) return false;
                pos += val;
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
        if (walkCbor(0) && pos > 4 && sw.verifyTailIfBeyondPrefix(pos)) {
            r.valid = true; r.size = pos; r.extension = "cbor"; r.confidence = 95;
        }
        return r;
    }
    if (ext == "vmd") {
        if (size < 54 || !matchAt(data, size, 0, "Vocaloid Motion Data ", 21)) return r;
        const bool v2 = matchAt(data, size, 21, "0002", 4);
        uint64_t pos = v2 ? 50 : 40;
        const uint64_t recSizes[5] = {111, 23, 61, 28, 9};
        for (int s = 0; s < 5; ++s) {
            uint8_t cb[4]{};
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, cb)) break;
            const uint32_t cnt = rd32le(cb); pos += 4;
            const uint64_t bytes = static_cast<uint64_t>(cnt) * recSizes[s];
            if (bytes > sw.maxBytes - pos) return r;
            pos += bytes;
        }
        if (pos > 54 && sw.verifyTailIfBeyondPrefix(pos)) { r.valid = true; r.size = pos; r.extension = "vmd"; r.confidence = 95; }
        return r;
    }
    if (ext == "pmd") {
        if (size < 287 || !matchAt(data, size, 0, "Pmd\x00\x00\x80\x3F", 7)) return r;
        uint64_t pos = 283;
        uint8_t cb[4]{};
        if (!sw.read(pos, 4, cb)) return r;
        const uint32_t nVerts = rd32le(cb); pos += 4;
        if (static_cast<uint64_t>(nVerts) * 38ull > sw.maxBytes - pos) return r;
        pos += static_cast<uint64_t>(nVerts) * 38ull;
        if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, cb)) return r;
        const uint32_t nIdx = rd32le(cb); pos += 4;
        if (static_cast<uint64_t>(nIdx) * 2ull > sw.maxBytes - pos) return r;
        pos += static_cast<uint64_t>(nIdx) * 2ull;
        if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, cb)) return r;
        const uint32_t nMat = rd32le(cb); pos += 4;
        if (static_cast<uint64_t>(nMat) * 70ull > sw.maxBytes - pos) return r;
        pos += static_cast<uint64_t>(nMat) * 70ull;
        if (!sw.verifyTailIfBeyondPrefix(pos)) return r;
        r.valid = true; r.size = pos; r.extension = "pmd"; r.confidence = 95;
        return r;
    }
    if (ext == "sra") {
        if (size < 32 || !matchAt(data, size, 0, "NCBI.sra", 8)) return r;
        const uint64_t fsz = rd64le(data + 16);
        if (fsz >= 32 && sw.verifyTailIfBeyondPrefix(fsz)) { r.valid = true; r.size = fsz; r.extension = "sra"; r.confidence = 94; }
        return r;
    }
    if (ext == "fdb") {
        if (size < 4096 || data[0] != 0x01 || data[1] != 0x00) return r;
        const uint16_t pgSz = rd16le(data + 16);
        const uint16_t ods = rd16le(data + 18);
        if ((pgSz != 1024 && pgSz != 2048 && pgSz != 4096 && pgSz != 8192 && pgSz != 16384 && pgSz != 32768) ||
            (ods & 0x7FFFu) < 8 || (ods & 0x7FFFu) > 20 || size < pgSz) return r;
        uint64_t pages = 1;
        uint8_t pt = 0;
        while ((pages + 1) * pgSz <= sw.maxBytes && pages < 131072) {
            if (!sw.read(pages * pgSz, 1, &pt)) break;
            if (pt == 0 || pt > 10) break;
            ++pages;
        }
        if (pages >= 2) { r.valid = true; r.size = pages * pgSz; r.extension = "fdb"; r.confidence = 91; }
        return r;
    }
    if (ext == "pea") {
        if (size < 32 || data[0] != 0xEA || data[1] != 0x01 || !matchAt(data, size, 4, "PEA", 3)) return r;
        const uint16_t hlen = rd16le(data + 2);
        if (hlen >= 16 && static_cast<uint64_t>(hlen) + 8ull <= sw.maxBytes) {
            r.valid = true; r.size = static_cast<uint64_t>(hlen) + 8ull; r.extension = "pea"; r.confidence = 90;
        }
        return r;
    }
    if (ext == "dar") {
        if (size < 64 || rd32be(data) != 0x0000007Bu) return r;
        const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
        uint64_t lastHit = 0;
        uint64_t pos = 12;
        uint8_t chunk[65536];
        while (pos + 4 <= limit) {
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(sizeof(chunk), limit - pos));
            if (n < 4 || !sw.read(pos, n, chunk)) break;
            for (uint32_t i = 0; i + 4 <= n; ++i) {
                if (chunk[i] == 0x7B && chunk[i + 1] == 0x00 && chunk[i + 2] == 0x00 && chunk[i + 3] == 0x00) {
                    lastHit = pos + i + 4;
                }
            }
            if (pos + n >= limit) break;
            pos += n - 3;
        }
        if (lastHit >= 16) { r.valid = true; r.size = lastHit; r.extension = "dar"; r.confidence = 94; }
        return r;
    }
    if (ext == "n64" || ext == "v64" || ext == "z64") {
        if (size < 64) return r;
        const bool okZ = (ext == "z64" && rd32be(data) == 0x80371240u);
        const bool okV = (ext == "v64" && rd32be(data) == 0x37804012u);
        const bool okN = (ext == "n64" && rd32be(data) == 0x40123780u);
        if (!okZ && !okV && !okN) return r;
        // Standard N64 ROM sizes are exact multiples of 1 MiB (4, 8, 12, 16, 32, 64 MiB)
        const uint64_t mibs = sw.maxBytes / (1024ull * 1024ull);
        if (mibs >= 4) {
            const uint64_t chosen = (mibs >= 64) ? 64 : (mibs >= 32 ? 32 : (mibs >= 16 ? 16 : (mibs >= 12 ? 12 : (mibs >= 8 ? 8 : 4))));
            const uint64_t total = chosen * 1024ull * 1024ull;
            if (sw.verifyTailIfBeyondPrefix(total)) {
                r.valid = true; r.size = total; r.extension = ext; r.confidence = 94;
            }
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
        "blp", "vtf", "fits", "sgi", "rgb", "ase", "aco", "abr", "csh", "pat",
        "bpg", "xcf", "bntx", "bfres", "hdr",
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

StructuralParseResult parseProFormatStreaming(const std::string& ext,
                                              const uint8_t* prefix,
                                              size_t prefixLen,
                                              uint64_t maxDiskBytes,
                                              const BoundedReadFn& readAt) {
    if (!prefix || prefixLen == 0) return {};
    StreamWindow sw(prefix, prefixLen, maxDiskBytes, readAt);
    const uint8_t* data = prefix;
    const size_t size = prefixLen;

    // Container-family delegates
    if (ext == "eip") return parseZipFamily(data, size);
    if (ext == "jmod") return parseJmod(sw);
    if (ext == "emz" || ext == "bam") return parseGzipStreaming(prefix, prefixLen, maxDiskBytes, readAt);
    if (ext == "fpx") return parseOle2(data, size);
    if (ext == "cdr") return parseRiff(data, size);
    if (ext == "aep") {
        if (size >= 12 && matchAt(data, size, 0, "RIFX", 4)) {
            const uint64_t total = 8ull + rd32be(data + 4);
            if (total >= 12 && sw.verifyTailIfBeyondPrefix(total)) return {true, total, "aep", 92};
        }
        return {};
    }
    if (ext == "rx2" || ext == "mb") {
        if (size >= 12 && (matchAt(data, size, 0, "CAT ", 4) || matchAt(data, size, 0, "FOR4", 4))) {
            const uint64_t body = rd32be(data + 4);
            const uint64_t total = 8ull + body + (body & 1ull);
            if (body >= 4 && sw.verifyTailIfBeyondPrefix(total)) {
                return {true, std::min<uint64_t>(total, sw.maxBytes), ext, 92};
            }
        }
        return {};
    }
    if (ext == "vrm") return parseGlb(data, size);
    if (ext == "k3g" || ext == "lrf" || ext == "skm" || ext == "nraw" || ext == "nev") {
        if (readAt) return parseIsobmffBounded(prefix, prefixLen, 0, sw.maxBytes, toBoxReaderPro(readAt));
        return parseMp4Mov(data, size);
    }
    if (ext == "jxr") return parseJxr(sw);
    if (ext == "gpr") return parseTiff(data, size);
    if (ext == "cb7") return parseSevenZip(data, size);
    if (ext == "cbr") return parseRarBounded(prefix, prefixLen, 0, sw.maxBytes, toBoxReaderPro(readAt));
    if (ext == "cbt" || ext == "tar") return parseTarUstar(ext, sw);
    if (ext == "onepkg") return parseCab(data, size);
    if (ext == "fast5") {
        if (size >= 48 && matchAt(data, size, 0, "\x89HDF\r\n\x1A\n", 8)) {
            const uint8_t ver = data[8];
            if (ver <= 3) {
                const uint64_t eof = (ver <= 1 && size >= 48) ? rd64le(data + 40) : (ver >= 2 && size >= 44 ? rd64le(data + 36) : 0ull);
                if (eof >= 48 && sw.verifyTailIfBeyondPrefix(eof)) return {true, eof, "fast5", 95};
            }
        }
        return {};
    }
    if (ext == "l01" || ext == "lx01" || ext == "s01") return parseEwfVariant(ext, sw);
    if (ext == "avhd") {
        if (size >= 1024 && matchAt(data, size, 0, "conectix", 8)) {
            const uint64_t limit = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
            uint8_t foot[8]{};
            for (uint64_t pos = 1024; pos <= limit; pos += 512) {
                if (!sw.read(pos - 512, 8, foot)) break;
                if (std::memcmp(foot, "conectix", 8) == 0) {
                    return {true, pos, "avhd", 95};
                }
            }
        }
        return {};
    }
    if (ext == "avhdx") {
        auto vr = parseExtendedFormatStreaming("vhdx", prefix, prefixLen, maxDiskBytes, readAt);
        if (vr.valid) vr.extension = "avhdx";
        return vr;
    }
    if (ext == "pab") return parsePst(data, size);
    if (ext == "lzh") return parseLhaStreaming(prefix, prefixLen, maxDiskBytes, readAt);
    if (ext == "xar" || ext == "pkg") return parseXar(ext, sw);
    if (ext == "snd") return parseAu(data, size);
    if (ext == "der" || ext == "p12" || ext == "cat") return parseAsn1Der(ext, sw);

    // Image & Texture
    if (ext == "pbm" || ext == "pgm" || ext == "ppm" || ext == "pam" || ext == "pfm") return parseNetpbm(ext, sw);
    if (ext == "ras") return parseSunRaster(sw);
    if (ext == "cin") return parseCineon(sw);
    if (ext == "astc") return parseAstc(sw);
    if (ext == "pkm") return parsePkm(sw);
    if (ext == "pvr") return parsePvr(sw);
    if (ext == "blp") return parseBlp2(sw);
    if (ext == "vtf") return parseVtf(sw);
    if (ext == "fits") return parseFits(sw);
    if (ext == "sgi" || ext == "rgb") return parseSgiRgb(ext, sw);
    if (ext == "ase") return parseAse(sw);
    if (ext == "aco") return parseAco(sw);
    if (ext == "abr" || ext == "csh" || ext == "pat") return parsePhotoshopResource(ext, sw);
    if (ext == "bpg") return parseBpg(sw);
    if (ext == "xcf") return parseXcf(sw);
    if (ext == "bntx" || ext == "bfres" || ext == "sarc" ||
        ext == "brstm" || ext == "bcstm" || ext == "bfstm" ||
        ext == "brwav" || ext == "bcwav" || ext == "bfwav") return parseNintendoBinary(ext, sw);

    // Video & Broadcast
    if (ext == "bik" || ext == "bk2") return parseBink(ext, sw);
    if (ext == "smk") return parseSmacker(sw);
    if (ext == "ivf") return parseIvf(sw);
    if (ext == "roq") return parseRoq(sw);
    if (ext == "ari") return parseArri(sw);
    if (ext == "y4m") return parseY4m(sw);
    if (ext == "m2t" || ext == "m2ts") return parseMpegTsStreaming(prefix, prefixLen, maxDiskBytes, readAt);

    // Audio, Tracker & Game Sound
    if (ext == "amr" || ext == "awb") return parseAmr(ext, sw);
    if (ext == "ac3" || ext == "eac3") return parseAc3(ext, sw);
    if (ext == "voc") return parseVoc(sw);
    if (ext == "fsb") return parseFsb5(sw);
    if (ext == "bnk") return parseWwiseBnk(sw);
    if (ext == "pck") return parseWwisePck(sw);
    if (ext == "adx" || ext == "ahx" || ext == "hca") return parseCriAudio(ext, sw);
    if (ext == "psf") return parsePsf(sw);
    if (ext == "xm") return parseXm(sw);
    if (ext == "s3m") return parseS3m(sw);
    if (ext == "hes") return parseGbsOrNsfOrHes(ext, sw);
    if (ext == "nist") return parseNistSphere(sw);

    // 3D, CAD & Point-Cloud
    if (ext == "3ds") return parse3ds(sw);
    if (ext == "e57") return parseE57(sw);
    if (ext == "las") return parseLas(sw);
    if (ext == "mdl") return parseMdl(sw);
    if (ext == "usdc") return parseUsdc(sw);
    if (ext == "wmo") return parseWmo(sw);
    if (ext == "3dm") return parse3dm(sw);
    if (ext == "ply") return parsePly(sw);

    // Database, ML & Scientific
    if (ext == "dbf") return parseDbf(sw);
    if (ext == "npy") return parseNpy(sw);
    if (ext == "safetensors") return parseSafetensors(sw);
    if (ext == "mrc") return parseMrc(sw);
    if (ext == "ab1") return parseAb1(sw);
    if (ext == "scf") return parseScf(sw);
    if (ext == "sff") return parseSff(sw);
    if (ext == "feather") return parseFeather(sw);
    if (ext == "root") return parseCernRoot(sw);
    if (ext == "sas7bdat") return parseSas7bdat(sw);
    if (ext == "myi") return parseMyisamMyi(sw);
    if (ext == "psafe3") return parsePsafe3(sw);
    if (ext == "dbx") return parseDbx(sw);
    if (ext == "mdb" || ext == "accdb") return parseJetAccess(ext, sw);
    if (ext == "edb") return parseEseEdb(sw);
    if (ext == "mdf" || ext == "ldf" || ext == "ndf") return parseSqlServerPageFile(ext, sw);
    if (ext == "sdb") return parseSdbShim(sw);
    if (ext == "cdf" || ext == "nc") return parseNetcdf(ext, sw);
    if (ext == "tflite") return parseTflite(sw);
    if (ext == "nrrd") return parseNrrd(sw);

    // Archives, Game Packages & Console/Disk Images
    if (ext == "lz") return parseLzip(sw);
    if (ext == "lzo") return parseLzop(sw);
    if (ext == "arj") return parseArj(sw);
    if (ext == "zoo") return parseZoo(sw);
    if (ext == "pak") return parsePak(sw);
    if (ext == "mpq") return parseMpq(sw);
    if (ext == "vpk") return parseVpk(sw);
    if (ext == "unity3d") return parseUnityFs(sw);
    if (ext == "idx") return parseGitIdx(sw);
    if (ext == "warc") return parseWarc(sw);
    if (ext == "nes" || ext == "nds" || ext == "nsp" || ext == "nro" ||
        ext == "nso" || ext == "cia" || ext == "dol") return parseConsoleRomOrPkg(ext, sw);
    if (ext == "gcz") return parseGcz(sw);
    if (ext == "qed") return parseQed(sw);
    if (ext == "bsa" || ext == "ba2") return parseBsaOrBa2(ext, sw);
    if (ext == "sit") return parseSit(sw);
    if (ext == "pbo") return parsePbo(sw);
    if (ext == "esm") return parseEsm(sw);
    if (ext == "gxt2") return parseGxt2(sw);
    if (ext == "pbp") return parsePbp(sw);
    if (ext == "xbe" || ext == "xex") return parseXbeOrXex(ext, sw);

    // System, Fonts, Certificates & Structured Documents
    if (ext == "pdb") return parseMsfPdb(sw);
    if (ext == "evt") return parseEvt(sw);
    if (ext == "sfo") return parseSfo(sw);
    if (ext == "pri") return parsePri(sw);
    if (ext == "kbx") return parseKbx(sw);
    if (ext == "fnt" || ext == "eot" || ext == "pcf" || ext == "pfb" || ext == "dfont") return parseFontFormat(ext, sw);
    if (ext == "wri") return parseWri(sw);
    if (ext == "mobi" || ext == "prc") return parsePalmDb(ext, sw);
    if (ext == "tlb") return parseTlb(sw);
    if (ext == "jceks") return parseJceks(sw);
    if (ext == "gltf" || ext == "ppk" || ext == "afm" || ext == "pfa" || ext == "rpp" || ext == "dta") {
        return parseGltfOrTextBlock(ext, sw);
    }
    return parseGribOrB2ndOrOthers(ext, sw);
}

StructuralParseResult parseProFormat(const std::string& ext, const uint8_t* data, size_t size) {
    return parseProFormatStreaming(ext, data, size, size, nullptr);
}

} // namespace carver
} // namespace byteback
