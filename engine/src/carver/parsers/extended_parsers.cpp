// Extended size-bounding structural parsers for container, archive, forensic,
// media, scientific, CAD, executable, and self-describing binary formats.
// Every parser enforces strict magic + header validation and overflow-safe
// 64-bit bounds. All header-size and stream-walker parsers stream via
// StreamWindow beyond the 1 MiB prefix up to maxDiskBytes.
#include "carver/structural_parsers.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <unordered_set>
#include <vector>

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

// Adapt carve-relative BoundedReadFn to BoxHeaderReader (probeAbsOffset = 0).
BoxHeaderReader toBoxReader(const BoundedReadFn& readAt) {
    if (!readAt) return nullptr;
    return [readAt](uint64_t off, uint32_t len, uint8_t* out) {
        return readAt(off, len, out);
    };
}

// IFF / EA-IFF-85 / DjVu / BEAM / DSDIFF FRM8 container parser.
StructuralParseResult parseIffFamily(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 12) return r;
    // DjVu: "AT&TFORM" + BE32 len
    if (matchAt(data, size, 0, "AT&TFORM", 8)) {
        const uint64_t body = rd32be(data + 8);
        const uint64_t total = 12ull + body;
        if (body >= 4 && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true;
            r.size = total;
            r.extension = "djvu";
            r.confidence = 90;
        }
        return r;
    }
    // DSDIFF: "FRM8" + BE64 size + "DSD "
    if (matchAt(data, size, 0, "FRM8", 4) && size >= 16 && matchAt(data, size, 12, "DSD ", 4)) {
        const uint64_t body = rd64be(data + 4);
        if (body >= 4 && body <= sw.maxBytes - 12 && sw.verifyTailIfBeyondPrefix(12ull + body)) {
            r.valid = true;
            r.size = 12ull + body;
            r.extension = "dff";
            r.confidence = 92;
        }
        return r;
    }
    // Standard IFF ("FORM", "CAT ", "LIST", "FOR1" Erlang BEAM)
    if (matchAt(data, size, 0, "FORM", 4) || matchAt(data, size, 0, "CAT ", 4) ||
        matchAt(data, size, 0, "LIST", 4) || matchAt(data, size, 0, "FOR1", 4)) {
        const uint64_t body = rd32be(data + 4);
        const uint64_t total = 8ull + body + (body & 1ull);
        if (body >= 4 && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true;
            r.size = std::min<uint64_t>(total, sw.maxBytes);
            r.confidence = 85;
            if (matchAt(data, size, 0, "FOR1", 4) && matchAt(data, size, 8, "BEAM", 4)) {
                r.extension = "beam";
                r.confidence = 92;
            }
        }
        return r;
    }
    // RIFX big-endian RIFF
    if (matchAt(data, size, 0, "RIFX", 4)) {
        const uint64_t body = rd32be(data + 4);
        const uint64_t total = 8ull + body;
        if (body >= 4 && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true;
            r.size = total;
            r.confidence = 85;
        }
        return r;
    }
    return r;
}

// Sonic Foundry Wave64: 16-byte RIFF GUID + LE64 total size.
StructuralParseResult parseW64(StreamWindow& sw) {
    StructuralParseResult r;
    static const uint8_t kGuid[16] = {
        0x72, 0x69, 0x66, 0x66, 0x2E, 0x91, 0xCF, 0x11,
        0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00
    };
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 40 || std::memcmp(data, kGuid, 16) != 0) return r;
    const uint64_t total = rd64le(data + 16);
    if (total < 40 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "w64";
    r.confidence = 92;
    return r;
}

// Apple Binary Property List ("bplist00" / "bplist01"): 32-byte trailer at end.
StructuralParseResult parseBinaryPlist(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 40 || !matchAt(data, size, 0, "bplist0", 7)) return r;
    auto checkTrailer = [](const uint8_t* tr, uint64_t fileEnd) -> bool {
        if (tr[0] != 0 || tr[1] != 0 || tr[2] != 0 || tr[3] != 0 || tr[4] != 0 || tr[5] != 0) return false;
        const uint8_t offSz = tr[6];
        const uint8_t refSz = tr[7];
        if (offSz == 0 || offSz > 8 || refSz == 0 || refSz > 8) return false;
        const uint64_t numObj = rd64be(tr + 8);
        const uint64_t topObj = rd64be(tr + 16);
        const uint64_t offTbl = rd64be(tr + 24);
        if (numObj == 0 || numObj > 10000000ull || topObj >= numObj) return false;
        if (offTbl < 8 || offTbl >= fileEnd - 32) return false;
        if (numObj > (fileEnd - 32 - offTbl) / offSz) return false;
        return offTbl + numObj * offSz + 32 == fileEnd;
    };
    // Scan backward from prefix end first (fast path for <=1 MiB plists).
    for (size_t pos = size; pos >= 40; --pos) {
        if (checkTrailer(data + pos - 32, pos)) {
            r.valid = true;
            r.size = pos;
            r.confidence = 92;
            return r;
        }
        if (pos == 40) break;
    }
    // Streaming scan beyond prefix up to 16 MiB for large plists.
    if (sw.readAt && sw.maxBytes > size) {
        const uint64_t scanCap = std::min<uint64_t>(sw.maxBytes, 16ull << 20);
        std::vector<uint8_t> buf(65536 + 32);
        uint64_t base = size > 32 ? static_cast<uint64_t>(size - 32) : 8ull;
        while (base + 32 <= scanCap) {
            const uint32_t take = static_cast<uint32_t>(
                std::min<uint64_t>(static_cast<uint64_t>(buf.size()), scanCap - base));
            if (take < 32 || !sw.read(base, take, buf.data())) break;
            for (uint32_t off = 0; off + 32 <= take; ++off) {
                if (checkTrailer(buf.data() + off, base + off + 32)) {
                    r.valid = true;
                    r.size = base + off + 32;
                    r.confidence = 92;
                    return r;
                }
            }
            if (take <= 32) break;
            base += take - 31;
        }
    }
    return r;
}

// WebAssembly binary (\0asm + version 1 + LEB128 section chain).
StructuralParseResult parseWasm(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 8) return r;
    if (data[0] != 0x00 || data[1] != 'a' || data[2] != 's' || data[3] != 'm') return r;
    if (rd32le(data + 4) != 1u) return r;
    uint64_t off = 8;
    int sections = 0;
    while (off < sw.maxBytes && sections < 1024) {
        uint8_t hdr[10];
        const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(10ull, sw.maxBytes - off));
        if (want < 2 || !sw.read(off, want, hdr)) break;
        const uint8_t secId = hdr[0];
        if (secId > 12) break;
        uint32_t p = 1;
        uint64_t secLen = 0;
        int shift = 0;
        bool ok = false;
        while (p < want && shift < 35) {
            const uint8_t b = hdr[p++];
            secLen |= static_cast<uint64_t>(b & 0x7Fu) << shift;
            if ((b & 0x80u) == 0) { ok = true; break; }
            shift += 7;
        }
        if (!ok || secLen > sw.maxBytes - (off + p)) break;
        off += p + secLen;
        ++sections;
    }
    if (sections == 0 || off <= 8) return r;
    r.valid = true;
    r.size = off;
    r.extension = "wasm";
    r.confidence = 90;
    return r;
}

// Mach-O 32/64 LE/BE: load command walk -> max(fileoff + filesize).
StructuralParseResult parseMachO(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 32) return r;
    const uint32_t magic = rd32le(data);
    bool is64 = false, le = true;
    if (magic == 0xFEEDFACEu) { is64 = false; le = true; }
    else if (magic == 0xFEEDFACFu) { is64 = true; le = true; }
    else if (magic == 0xCEFAEDFEu) { is64 = false; le = false; }
    else if (magic == 0xCFFAEDFEu) { is64 = true; le = false; }
    else return r;

    auto r32 = [le](const uint8_t* p) { return le ? rd32le(p) : rd32be(p); };
    auto r64 = [le](const uint8_t* p) { return le ? rd64le(p) : rd64be(p); };
    const uint32_t ncmds = r32(data + 16);
    const uint32_t sizeofcmds = r32(data + 20);
    const size_t hdrSz = is64 ? 32u : 28u;
    if (ncmds == 0 || ncmds > 4096 || sizeofcmds > size - hdrSz) return r;
    uint64_t maxEnd = hdrSz + sizeofcmds;
    size_t pos = hdrSz;
    for (uint32_t i = 0; i < ncmds && pos + 8 <= hdrSz + sizeofcmds; ++i) {
        const uint32_t cmd = r32(data + pos);
        const uint32_t cmdsize = r32(data + pos + 4);
        if (cmdsize < 8 || cmdsize > (hdrSz + sizeofcmds) - pos) return r;
        if (cmd == 0x1u && cmdsize >= 56) { // LC_SEGMENT
            const uint64_t foff = r32(data + pos + 32);
            const uint64_t fsz = r32(data + pos + 36);
            if (foff <= sw.maxBytes && fsz <= sw.maxBytes - foff) maxEnd = std::max<uint64_t>(maxEnd, foff + fsz);
        } else if (cmd == 0x19u && cmdsize >= 72) { // LC_SEGMENT_64
            const uint64_t foff = r64(data + pos + 40);
            const uint64_t fsz = r64(data + pos + 48);
            if (foff <= sw.maxBytes && fsz <= sw.maxBytes - foff) maxEnd = std::max<uint64_t>(maxEnd, foff + fsz);
        } else if ((cmd == 0x1Du || cmd == 0x26u || cmd == 0x29u || cmd == 0x2Bu) && cmdsize >= 16) {
            const uint64_t foff = r32(data + pos + 8);
            const uint64_t fsz = r32(data + pos + 12);
            if (foff <= sw.maxBytes && fsz <= sw.maxBytes - foff) maxEnd = std::max<uint64_t>(maxEnd, foff + fsz);
        }
        pos += cmdsize;
    }
    if (maxEnd <= hdrSz || !sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true;
    r.size = maxEnd;
    r.confidence = 90;
    return r;
}

// Java .class (CAFEBABE + major 45..80) or Mach-O Fat binary (CAFEBABE + nfat_arch 1..16).
StructuralParseResult parseJavaClassOrFat(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 16 || rd32be(data) != 0xCAFEBABEu) return r;
    const uint32_t nfat = rd32be(data + 4);
    if (nfat >= 1 && nfat <= 16 && size >= 8 + static_cast<size_t>(nfat) * 20) {
        uint64_t maxEnd = 8 + static_cast<uint64_t>(nfat) * 20;
        bool fatOk = true;
        for (uint32_t i = 0; i < nfat; ++i) {
            const uint8_t* a = data + 8 + i * 20;
            const uint64_t off = rd32be(a + 8);
            const uint64_t sz = rd32be(a + 12);
            if (off < 8 + static_cast<uint64_t>(nfat) * 20 || sz == 0 ||
                off > sw.maxBytes || sz > sw.maxBytes - off) {
                fatOk = false;
                break;
            }
            maxEnd = std::max<uint64_t>(maxEnd, off + sz);
        }
        if (fatOk && sw.verifyTailIfBeyondPrefix(maxEnd)) {
            r.valid = true;
            r.size = maxEnd;
            r.extension = "macho";
            r.confidence = 88;
            return r;
        }
    }
    const uint16_t major = rd16be(data + 6);
    if (major < 45 || major > 80) return r;
    const uint16_t cpCount = rd16be(data + 8);
    if (cpCount < 2) return r;
    size_t pos = 10;
    for (uint16_t i = 1; i < cpCount; ++i) {
        if (pos >= size) return r;
        const uint8_t tag = data[pos++];
        switch (tag) {
            case 1: { // Utf8
                if (pos + 2 > size) return r;
                const uint16_t len = rd16be(data + pos);
                pos += 2;
                if (len > size - pos) return r;
                pos += len;
                break;
            }
            case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18:
                if (4 > size - pos) return r;
                pos += 4;
                break;
            case 5: case 6: // Long / Double take 2 slots
                if (8 > size - pos) return r;
                pos += 8;
                ++i;
                break;
            case 7: case 8: case 16: case 19: case 20:
                if (2 > size - pos) return r;
                pos += 2;
                break;
            case 15:
                if (3 > size - pos) return r;
                pos += 3;
                break;
            default:
                return r;
        }
    }
    if (8 > size - pos) return r;
    const uint16_t ifaceCount = rd16be(data + pos + 6);
    pos += 8;
    if (static_cast<size_t>(ifaceCount) * 2 > size - pos) return r;
    pos += static_cast<size_t>(ifaceCount) * 2;
    auto skipMembers = [&]() -> bool {
        if (2 > size - pos) return false;
        const uint16_t cnt = rd16be(data + pos);
        pos += 2;
        for (uint16_t m = 0; m < cnt; ++m) {
            if (8 > size - pos) return false;
            const uint16_t ac = rd16be(data + pos + 6);
            pos += 8;
            for (uint16_t a = 0; a < ac; ++a) {
                if (6 > size - pos) return false;
                const uint32_t alen = rd32be(data + pos + 2);
                pos += 6;
                if (alen > size - pos) return false;
                pos += alen;
            }
        }
        return true;
    };
    if (!skipMembers() || !skipMembers()) return r;
    if (2 > size - pos) return r;
    const uint16_t attrCount = rd16be(data + pos);
    pos += 2;
    for (uint16_t a = 0; a < attrCount; ++a) {
        if (6 > size - pos) return r;
        const uint32_t alen = rd32be(data + pos + 2);
        pos += 6;
        if (alen > size - pos) return r;
        pos += alen;
    }
    r.valid = true;
    r.size = pos;
    r.extension = "class";
    r.confidence = 94;
    return r;
}

// Android DEX ("dex\n03x\0") & Dalvik ODEX ("dey\n036\0").
StructuralParseResult parseDex(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data) return r;
    if (size >= 0x70 && matchAt(data, size, 0, "dex\n", 4)) {
        const uint32_t fileSize = rd32le(data + 0x20);
        const uint32_t hdrSize = rd32le(data + 0x24);
        if (hdrSize != 0x70 || fileSize < 0x70 || !sw.verifyTailIfBeyondPrefix(fileSize)) return r;
        r.valid = true;
        r.size = fileSize;
        r.extension = "dex";
        r.confidence = 94;
        return r;
    }
    if (size >= 40 && matchAt(data, size, 0, "dey\n", 4)) {
        const uint64_t dexOff = rd32le(data + 8);
        const uint64_t dexLen = rd32le(data + 12);
        const uint64_t depsOff = rd32le(data + 16);
        const uint64_t depsLen = rd32le(data + 20);
        const uint64_t optOff = rd32le(data + 24);
        const uint64_t optLen = rd32le(data + 28);
        if (dexOff < 40 || dexLen < 0x70) return r;
        uint64_t maxEnd = dexOff + dexLen;
        if (depsLen > 0) maxEnd = std::max<uint64_t>(maxEnd, depsOff + depsLen);
        if (optLen > 0) maxEnd = std::max<uint64_t>(maxEnd, optOff + optLen);
        if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
        r.valid = true;
        r.size = maxEnd;
        r.extension = "odex";
        r.confidence = 94;
    }
    return r;
}

// Unix AR / Debian .deb / static .lib/.a: "!<arch>\n" + 60-byte ASCII headers.
StructuralParseResult parseAr(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 68 || !matchAt(sw.prefix, sw.prefixLen, 0, "!<arch>\n", 8)) return r;
    uint64_t pos = 8;
    int members = 0;
    bool isDeb = false;
    while (pos + 60 <= sw.maxBytes && members < 16384) {
        uint8_t mh[60];
        if (!sw.read(pos, 60, mh)) break;
        if (mh[58] != 0x60 || mh[59] != 0x0A) break;
        if (members == 0 && std::memcmp(mh, "debian-binary", 13) == 0) isDeb = true;
        uint64_t msz = 0;
        bool anyDigit = false;
        for (int i = 48; i < 58; ++i) {
            const uint8_t c = mh[i];
            if (c >= '0' && c <= '9') {
                msz = msz * 10 + (c - '0');
                anyDigit = true;
            } else if (c != ' ') {
                anyDigit = false;
                break;
            }
        }
        if (!anyDigit) break;
        const uint64_t padded = msz + (msz & 1ull);
        if (60ull + padded > sw.maxBytes - pos) break;
        pos += 60ull + padded;
        ++members;
    }
    if (members == 0) return r;
    r.valid = true;
    r.size = pos;
    if (isDeb) r.extension = "deb";
    r.confidence = 92;
    return r;
}

// CPIO newc/crc ("070701"/"070702") walk to "TRAILER!!!".
StructuralParseResult parseCpio(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 110) return r;
    if (!matchAt(sw.prefix, sw.prefixLen, 0, "070701", 6) &&
        !matchAt(sw.prefix, sw.prefixLen, 0, "070702", 6)) return r;
    auto hex8 = [](const uint8_t* p, uint32_t& out) -> bool {
        out = 0;
        for (int i = 0; i < 8; ++i) {
            const uint8_t c = p[i];
            uint32_t v = 0;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') v = 10 + (c - 'A');
            else return false;
            out = (out << 4) | v;
        }
        return true;
    };
    uint64_t pos = 0;
    for (int entries = 0; entries < 200000 && pos + 110 <= sw.maxBytes; ++entries) {
        uint8_t ch[122];
        const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(122ull, sw.maxBytes - pos));
        if (want < 110 || !sw.read(pos, want, ch)) break;
        if (std::memcmp(ch, "070701", 6) != 0 && std::memcmp(ch, "070702", 6) != 0) break;
        uint32_t fsz = 0, nsz = 0;
        if (!hex8(ch + 54, fsz) || !hex8(ch + 94, nsz) || nsz == 0 || nsz > 4096) break;
        const uint64_t nameEnd = (pos + 110ull + nsz + 3ull) & ~uint64_t{3};
        if (nameEnd > sw.maxBytes) break;
        const bool isTrailer = (nsz >= 10 && want >= 120 && std::memcmp(ch + 110, "TRAILER!!!", 10) == 0);
        const uint64_t dataPadded = (static_cast<uint64_t>(fsz) + 3ull) & ~uint64_t{3};
        if (dataPadded > sw.maxBytes - nameEnd) break;
        pos = nameEnd + dataPadded;
        if (isTrailer) {
            r.valid = true;
            r.size = pos;
            r.extension = "cpio";
            r.confidence = 94;
            return r;
        }
    }
    return r;
}

// RPM package (ED AB EE DB lead + signature header + main header + payload).
StructuralParseResult parseRpm(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 112 || rd32be(data) != 0xEDABEEDBu) return r;
    uint64_t pos = 96;
    for (int hdr = 0; hdr < 2; ++hdr) {
        uint8_t hh[16];
        if (pos + 16 > sw.maxBytes || !sw.read(pos, 16, hh)) return r;
        if (hh[0] != 0x8E || hh[1] != 0xAD || hh[2] != 0xE8) return r;
        const uint32_t nindex = rd32be(hh + 8);
        const uint32_t hsize = rd32be(hh + 12);
        const uint64_t step = 16ull + static_cast<uint64_t>(nindex) * 16ull + hsize;
        if (nindex > 65536 || step > sw.maxBytes - pos) return r;
        pos += step;
        if (hdr == 0) pos = (pos + 7ull) & ~uint64_t{7};
    }
    if (pos < sw.maxBytes) {
        uint8_t magic[6] = {};
        const uint32_t mlen = static_cast<uint32_t>(std::min<uint64_t>(6ull, sw.maxBytes - pos));
        if (mlen < 3 || !sw.read(pos, mlen, magic)) return r;
        // Build shifted sub-reader for the payload starting at `pos`.
        const uint64_t payMax = sw.maxBytes - pos;
        const uint8_t* payPrefix = (pos < size) ? (data + static_cast<size_t>(pos)) : nullptr;
        size_t payPrefixLen = (pos < size) ? static_cast<size_t>(size - pos) : 0;
        std::vector<uint8_t> headBuf;
        if (!payPrefix) {
            const uint32_t grab = static_cast<uint32_t>(std::min<uint64_t>(4096ull, payMax));
            headBuf.resize(grab);
            if (!sw.read(pos, grab, headBuf.data())) return r;
            payPrefix = headBuf.data();
            payPrefixLen = grab;
        }
        BoundedReadFn subRead;
        if (sw.readAt) {
            BoundedReadFn baseFn = sw.readAt;
            subRead = [baseFn, pos, payMax](uint64_t relOff, uint32_t len, uint8_t* out) -> bool {
                if (relOff > payMax || len > payMax - relOff) return false;
                return baseFn(pos + relOff, len, out);
            };
        }
        StructuralParseResult pay;
        if (magic[0] == 0x1F && magic[1] == 0x8B) {
            pay = parseGzipStreaming(payPrefix, payPrefixLen, payMax, subRead);
        } else if (mlen >= 6 && std::memcmp(magic, "\xFD" "7zXZ\0", 6) == 0) {
            pay = parseXzStreaming(payPrefix, payPrefixLen, payMax, subRead);
        } else if (mlen >= 4 && rd32le(magic) == 0xFD2FB528u) {
            pay = parseZstdBounded(payPrefix, payPrefixLen, 0, payMax, toBoxReader(subRead));
        } else if (std::memcmp(magic, "BZh", 3) == 0) {
            pay = parseBz2Streaming(payPrefix, payPrefixLen, payMax, subRead);
        }
        if (pay.valid && pay.size > 0 && pay.size <= payMax) {
            r.valid = true;
            r.size = pos + pay.size;
            r.extension = "rpm";
            r.confidence = 94;
        }
    }
    return r;
}

// SquashFS ("hsqs" LE / "sqsh" BE): bytes_used at 0x28.
StructuralParseResult parseSquashFs(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 96) return r;
    const bool le = matchAt(data, size, 0, "hsqs", 4);
    const bool be = matchAt(data, size, 0, "sqsh", 4);
    if (!le && !be) return r;
    const uint64_t used = le ? rd64le(data + 0x28) : rd64be(data + 0x28);
    if (used < 96 || !sw.verifyTailIfBeyondPrefix(used)) return r;
    r.valid = true;
    r.size = used;
    r.confidence = 92;
    return r;
}

// CramFS (0x28CD3D45): size at 0x04.
StructuralParseResult parseCramFs(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 64 || rd32le(data) != 0x28CD3D45u) return r;
    if (!matchAt(data, size, 16, "Compressed ROMFS", 16)) return r;
    const uint32_t total = rd32le(data + 4);
    if (total < 64 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "cramfs";
    r.confidence = 94;
    return r;
}

// Windows WIM ("MSWIM\0\0\0"): 208-byte header with RESHDR_DISK_SHORT entries.
StructuralParseResult parseWim(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 208 || !matchAt(data, size, 0, "MSWIM\0\0\0", 8)) return r;
    const uint32_t hdrSize = rd32le(data + 8);
    if (hdrSize != 208) return r;
    uint64_t maxEnd = 208;
    const size_t offs[4] = {0x30, 0x48, 0x60, 0x7C};
    for (size_t ro : offs) {
        const uint64_t rsz = rd64le(data + ro) & 0x00FFFFFFFFFFFFFFull;
        const uint64_t roff = rd64le(data + ro + 8);
        if (rsz > 0 && roff <= sw.maxBytes && rsz <= sw.maxBytes - roff) {
            maxEnd = std::max<uint64_t>(maxEnd, roff + rsz);
        }
    }
    if (maxEnd <= 208 || !sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = "wim";
    r.confidence = 92;
    return r;
}

// CHM ("ITSF") and LIT ("ITOLITLS").
StructuralParseResult parseChmOrLit(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 96) return r;
    if (matchAt(data, size, 0, "ITSF", 4)) {
        const uint32_t ver = rd32le(data + 4);
        const uint32_t hdrLen = rd32le(data + 8);
        if ((ver != 2 && ver != 3) || hdrLen < 84 || hdrLen > size) return r;
        const uint64_t sec0Off = rd64le(data + 40);
        const uint64_t sec0Len = rd64le(data + 48);
        const uint64_t sec1Off = rd64le(data + 56);
        const uint64_t sec1Len = rd64le(data + 64);
        uint64_t maxEnd = hdrLen;
        if (sec0Off <= sw.maxBytes && sec0Len <= sw.maxBytes - sec0Off) maxEnd = std::max<uint64_t>(maxEnd, sec0Off + sec0Len);
        if (sec1Off <= sw.maxBytes && sec1Len <= sw.maxBytes - sec1Off) maxEnd = std::max<uint64_t>(maxEnd, sec1Off + sec1Len);
        if (ver == 3 && size >= 96) {
            const uint64_t contentOff = rd64le(data + 88);
            if (contentOff <= sw.maxBytes) maxEnd = std::max<uint64_t>(maxEnd, contentOff);
        }
        if (maxEnd > hdrLen && sw.verifyTailIfBeyondPrefix(maxEnd)) {
            r.valid = true;
            r.size = maxEnd;
            r.extension = "chm";
            r.confidence = 90;
        }
        return r;
    }
    if (matchAt(data, size, 0, "ITOLITLS", 8)) {
        const uint32_t hdrLen = rd32le(data + 12);
        if (hdrLen < 40 || hdrLen > size) return r;
        const uint32_t numPieces = rd32le(data + 16);
        if (numPieces == 0 || numPieces > 16 || 40ull + numPieces * 16ull > size) return r;
        uint64_t maxEnd = hdrLen;
        for (uint32_t i = 0; i < numPieces; ++i) {
            const uint64_t po = rd64le(data + 40 + i * 16);
            const uint64_t pl = rd64le(data + 48 + i * 16);
            if (po <= sw.maxBytes && pl <= sw.maxBytes - po) maxEnd = std::max<uint64_t>(maxEnd, po + pl);
        }
        if (maxEnd > hdrLen && sw.verifyTailIfBeyondPrefix(maxEnd)) {
            r.valid = true;
            r.size = maxEnd;
            r.extension = "lit";
            r.confidence = 90;
        }
    }
    return r;
}

// Windows Shell Link (.lnk): 76B header + LinkTargetIDList + LinkInfo + StringData + ExtraData.
StructuralParseResult parseLnk(StreamWindow& sw) {
    StructuralParseResult r;
    static const uint8_t kClsid[16] = {
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
    };
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 76 || rd32le(data) != 0x4Cu || std::memcmp(data + 4, kClsid, 16) != 0) return r;
    const uint32_t flags = rd32le(data + 20);
    size_t pos = 76;
    if (flags & 0x01u) {
        if (pos + 2 > size) return r;
        const uint16_t idLen = rd16le(data + pos);
        pos += 2;
        if (idLen > size - pos) return r;
        pos += idLen;
    }
    if (flags & 0x02u) {
        if (pos + 4 > size) return r;
        const uint32_t liLen = rd32le(data + pos);
        if (liLen < 4 || liLen > size - pos) return r;
        pos += liLen;
    }
    const bool isUnicode = (flags & 0x80u) != 0;
    const uint32_t strBits[5] = {0x04u, 0x08u, 0x10u, 0x20u, 0x40u};
    for (uint32_t bit : strBits) {
        if (flags & bit) {
            if (pos + 2 > size) return r;
            const uint16_t chars = rd16le(data + pos);
            pos += 2;
            const size_t bytes = static_cast<size_t>(chars) * (isUnicode ? 2u : 1u);
            if (bytes > size - pos) return r;
            pos += bytes;
        }
    }
    for (int blk = 0; blk < 128 && pos + 4 <= size; ++blk) {
        const uint32_t bsz = rd32le(data + pos);
        if (bsz < 4) { pos += 4; break; }
        if (bsz > size - pos) return r;
        pos += bsz;
    }
    r.valid = true;
    r.size = pos;
    r.extension = "lnk";
    r.confidence = 94;
    return r;
}

// Windows Minidump ("MDMP") and 32-bit Full Crash Dump ("PAGEDUMP").
StructuralParseResult parseMinidump(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 32) return r;
    if (matchAt(data, size, 0, "MDMP", 4)) {
        const uint32_t nStreams = rd32le(data + 8);
        const uint32_t dirRva = rd32le(data + 12);
        if (nStreams == 0 || nStreams > 128 || dirRva < 32 || dirRva > sw.maxBytes) return r;
        const uint64_t dirBytes = static_cast<uint64_t>(nStreams) * 12ull;
        if (dirBytes > sw.maxBytes - dirRva) return r;
        std::vector<uint8_t> dirBuf(static_cast<size_t>(dirBytes));
        if (!sw.read(dirRva, static_cast<uint32_t>(dirBytes), dirBuf.data())) return r;
        uint64_t maxEnd = static_cast<uint64_t>(dirRva) + dirBytes;
        for (uint32_t i = 0; i < nStreams; ++i) {
            const uint8_t* s = dirBuf.data() + i * 12;
            const uint32_t dsz = rd32le(s + 4);
            const uint32_t rva = rd32le(s + 8);
            if (dsz > 0 && rva <= sw.maxBytes && dsz <= sw.maxBytes - rva) {
                maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(rva) + dsz);
            }
        }
        if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
        r.valid = true;
        r.size = maxEnd;
        r.extension = "dmp";
        r.confidence = 92;
        return r;
    }
    // 32-bit Windows Full/Kernel Crash Dump ("PAGEDUMP"): 4 KiB header + PhysicalMemoryBlock @0x64
    if (size >= 0x1000 && matchAt(data, size, 0, "PAGEDUMP", 8)) {
        const uint32_t runs = rd32le(data + 0x64);
        const uint32_t pages = rd32le(data + 0x68);
        if (runs > 0 && runs <= 1024 && pages > 0 &&
            static_cast<uint64_t>(pages) <= (sw.maxBytes - 0x1000ull) / 4096ull) {
            const uint64_t total = 0x1000ull + static_cast<uint64_t>(pages) * 4096ull;
            if (sw.verifyTailIfBeyondPrefix(total)) {
                r.valid = true;
                r.size = total;
                r.extension = "dmp";
                r.confidence = 94;
            }
        }
        return r;
    }
    return r;
}

// OpenEXR (76 2F 31 01): header attributes -> chunk offset table -> last chunk.
StructuralParseResult parseExr(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 64 || rd32le(data) != 0x01312F76u) return r;
    size_t pos = 8;
    int attrs = 0;
    while (pos < size && attrs < 256) {
        if (data[pos] == 0) { ++pos; break; }
        while (pos < size && data[pos] != 0) ++pos;
        if (pos >= size) return r;
        ++pos;
        while (pos < size && data[pos] != 0) ++pos;
        if (pos + 5 > size) return r;
        ++pos;
        const uint32_t asz = rd32le(data + pos);
        pos += 4;
        if (asz > size - pos) return r;
        pos += asz;
        ++attrs;
    }
    if (attrs < 3 || pos + 8 > size) return r;
    uint64_t lastOff = 0;
    uint64_t firstOff = 0;
    uint64_t tblPos = pos;
    while (tblPos + 8 <= sw.maxBytes) {
        uint8_t ob[8];
        if (!sw.read(tblPos, 8, ob)) return r;
        const uint64_t off = rd64le(ob);
        if (firstOff == 0) {
            if (off <= tblPos || off >= sw.maxBytes) return r;
            firstOff = off;
        }
        if (tblPos >= firstOff) break;
        if (off < lastOff || off >= sw.maxBytes) return r;
        lastOff = off;
        tblPos += 8;
    }
    if (lastOff == 0 || lastOff + 8 > sw.maxBytes) return r;
    uint8_t ch[8];
    if (!sw.read(lastOff, 8, ch)) return r;
    const uint32_t csz = rd32le(ch + 4);
    if (8ull + csz > sw.maxBytes - lastOff) return r;
    const uint64_t total = lastOff + 8ull + csz;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "exr";
    r.confidence = 92;
    return r;
}

// QOI ("qoif" 14-byte header + 8-byte end marker 00 00 00 00 00 00 00 01).
StructuralParseResult parseQoi(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 22 || !matchAt(data, size, 0, "qoif", 4)) return r;
    const uint32_t w = rd32be(data + 4);
    const uint32_t h = rd32be(data + 8);
    if (w == 0 || h == 0 || w > 65536 || h > 65536) return r;
    if (data[12] != 3 && data[12] != 4) return r;
    if (data[13] > 1) return r;
    static const uint8_t kEnd[8] = {0, 0, 0, 0, 0, 0, 0, 1};
    // Upper bound on QOI byte stream: 5 bytes per pixel + 22 bytes framing.
    const uint64_t maxStream = std::min<uint64_t>(
        sw.maxBytes, 22ull + static_cast<uint64_t>(w) * h * 5ull);
    std::vector<uint8_t> buf(65536 + 8);
    uint64_t pos = 14;
    while (pos + 8 <= maxStream) {
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(buf.size()), maxStream - pos));
        if (take < 8 || !sw.read(pos, take, buf.data())) break;
        for (uint32_t i = 0; i + 8 <= take; ++i) {
            if (std::memcmp(buf.data() + i, kEnd, 8) == 0) {
                r.valid = true;
                r.size = pos + i + 8;
                r.extension = "qoi";
                r.confidence = 92;
                return r;
            }
        }
        if (take <= 8) break;
        pos += take - 7;
    }
    return r;
}

// KTX1 / KTX2 Khronos GPU textures.
StructuralParseResult parseKtx(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 80) return r;
    static const uint8_t kKtx2[12] = {0xAB, 'K', 'T', 'X', ' ', '2', '0', 0xBB, 0x0D, 0x0A, 0x1A, 0x0A};
    static const uint8_t kKtx1[12] = {0xAB, 'K', 'T', 'X', ' ', '1', '1', 0xBB, 0x0D, 0x0A, 0x1A, 0x0A};
    if (std::memcmp(data, kKtx2, 12) == 0) {
        const uint32_t levels = std::max<uint32_t>(1u, rd32le(data + 40));
        if (levels > 32 || 80ull + levels * 24ull > size) return r;
        uint64_t maxEnd = 80ull + levels * 24ull;
        for (uint32_t i = 0; i < levels; ++i) {
            const uint64_t lo = rd64le(data + 80 + i * 24);
            const uint64_t ll = rd64le(data + 80 + i * 24 + 8);
            if (lo <= sw.maxBytes && ll <= sw.maxBytes - lo) maxEnd = std::max<uint64_t>(maxEnd, lo + ll);
        }
        if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
        r.valid = true;
        r.size = maxEnd;
        r.extension = "ktx2";
        r.confidence = 94;
        return r;
    }
    if (std::memcmp(data, kKtx1, 12) == 0) {
        const bool le = (rd32le(data + 12) == 0x04030201u);
        const bool be = (rd32be(data + 12) == 0x04030201u);
        if (!le && !be) return r;
        auto r32 = [le](const uint8_t* p) { return le ? rd32le(p) : rd32be(p); };
        const uint32_t mips = std::max<uint32_t>(1u, r32(data + 56));
        const uint32_t kvBytes = r32(data + 60);
        if (mips > 32 || 64ull + kvBytes > sw.maxBytes) return r;
        uint64_t pos = 64ull + kvBytes;
        for (uint32_t m = 0; m < mips; ++m) {
            uint8_t sb[4];
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, sb)) return r;
            const uint32_t imgSz = r32(sb);
            const uint64_t padded = (static_cast<uint64_t>(imgSz) + 3ull) & ~uint64_t{3};
            if (4ull + padded > sw.maxBytes - pos) return r;
            pos += 4ull + padded;
        }
        if (!sw.verifyTailIfBeyondPrefix(pos)) return r;
        r.valid = true;
        r.size = pos;
        r.extension = "ktx";
        r.confidence = 92;
    }
    return r;
}

// Minolta MRW ("\0MRM" + BE32 dataOffset + PRD block).
StructuralParseResult parseMrw(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 32 || data[0] != 0x00 || !matchAt(data, size, 1, "MRM", 3)) return r;
    const uint32_t dataOff = rd32be(data + 4);
    if (dataOff < 16 || dataOff >= sw.maxBytes) return r;
    uint64_t rawBytes = 0;
    size_t pos = 8;
    const size_t metaEnd = std::min<size_t>(size, static_cast<size_t>(8ull + dataOff));
    while (pos + 8 <= metaEnd) {
        const uint32_t blen = rd32be(data + pos + 4);
        if (8ull + blen > metaEnd - pos) break;
        if (matchAt(data, size, pos + 1, "PRD", 3) && blen >= 18) {
            const uint16_t rawH = rd16be(data + pos + 16);
            const uint16_t rawW = rd16be(data + pos + 18);
            const uint8_t bpp = data[pos + 24];
            if (rawW > 0 && rawH > 0 && bpp >= 8 && bpp <= 16) {
                rawBytes = (static_cast<uint64_t>(rawW) * rawH * bpp + 7ull) / 8ull;
            }
        }
        pos += 8 + blen;
    }
    const uint64_t total = 8ull + dataOff + rawBytes;
    if (rawBytes == 0 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "mrw";
    r.confidence = 90;
    return r;
}

// RED R3D ("RED1"/"RED2"): BE32 size-prefixed box chain.
StructuralParseResult parseR3d(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 16) return r;
    if (!matchAt(sw.prefix, sw.prefixLen, 4, "RED1", 4) &&
        !matchAt(sw.prefix, sw.prefixLen, 4, "RED2", 4)) return r;
    uint64_t pos = 0;
    int boxes = 0;
    while (pos + 8 <= sw.maxBytes && boxes < 65536) {
        uint8_t bh[8];
        if (!sw.read(pos, 8, bh)) break;
        const uint32_t bsz = rd32be(bh);
        if (bsz < 8 || bsz > sw.maxBytes - pos) break;
        pos += bsz;
        ++boxes;
    }
    if (boxes == 0 || pos < 16) return r;
    r.valid = true;
    r.size = pos;
    r.extension = "r3d";
    r.confidence = 88;
    return r;
}

// AutoCAD DWG ("AC10xx"): R13-R2000 section locator table.
StructuralParseResult parseDwg(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 64 || !matchAt(data, size, 0, "AC10", 4)) return r;
    if (!std::isdigit(data[4]) || !std::isdigit(data[5])) return r;
    const int ver = (data[4] - '0') * 10 + (data[5] - '0');
    if (ver >= 12 && ver <= 15) {
        const uint32_t nrec = rd32le(data + 21);
        if (nrec >= 3 && nrec <= 16 && 25ull + nrec * 9ull <= size) {
            uint64_t maxEnd = 25ull + nrec * 9ull;
            for (uint32_t i = 0; i < nrec; ++i) {
                const uint32_t seeker = rd32le(data + 25 + i * 9 + 1);
                const uint32_t rsz = rd32le(data + 25 + i * 9 + 5);
                if (seeker <= sw.maxBytes && rsz <= sw.maxBytes - seeker) {
                    maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(seeker) + rsz);
                }
            }
            if (maxEnd > 64 && sw.verifyTailIfBeyondPrefix(maxEnd)) {
                r.valid = true;
                r.size = maxEnd;
                r.extension = "dwg";
                r.confidence = 90;
                return r;
            }
        }
    }
    return r;
}

// Kaydara FBX Binary: 27-byte header + top-level node records with EndOffset.
StructuralParseResult parseFbx(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 40 || !matchAt(data, size, 0, "Kaydara FBX Binary  \0", 21)) return r;
    const uint32_t ver = rd32le(data + 23);
    const bool is64 = (ver >= 7500);
    const uint32_t nullSz = is64 ? 25u : 13u;
    uint64_t pos = 27;
    int nodes = 0;
    while (pos + nullSz <= sw.maxBytes && nodes < 4096) {
        uint8_t nb[8];
        if (!sw.read(pos, is64 ? 8u : 4u, nb)) return r;
        const uint64_t endOff = is64 ? rd64le(nb) : rd32le(nb);
        if (endOff == 0) {
            pos += nullSz;
            const uint64_t tail = std::min<uint64_t>(sw.maxBytes, pos + 160ull);
            r.valid = true;
            r.size = tail;
            r.extension = "fbx";
            r.confidence = 90;
            return r;
        }
        if (endOff <= pos || endOff > sw.maxBytes) return r;
        pos = endOff;
        ++nodes;
    }
    return r;
}

// Doom WAD ("IWAD"/"PWAD"): infotableofs + numlumps * 16.
StructuralParseResult parseWad(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 12) return r;
    if (!matchAt(data, size, 0, "IWAD", 4) && !matchAt(data, size, 0, "PWAD", 4)) return r;
    const uint32_t nlumps = rd32le(data + 4);
    const uint32_t dirOff = rd32le(data + 8);
    if (nlumps == 0 || nlumps > 65536 || dirOff < 12 || dirOff > sw.maxBytes) return r;
    const uint64_t dirEnd = static_cast<uint64_t>(dirOff) + static_cast<uint64_t>(nlumps) * 16ull;
    if (!sw.verifyTailIfBeyondPrefix(dirEnd)) return r;
    r.valid = true;
    r.size = dirEnd;
    r.extension = "wad";
    r.confidence = 92;
    return r;
}

// Quake IBSP: 17 lumps (fileofs, filelen).
StructuralParseResult parseBsp(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 144 || !matchAt(data, size, 0, "IBSP", 4)) return r;
    uint64_t maxEnd = 144;
    for (int i = 0; i < 17; ++i) {
        const uint32_t off = rd32le(data + 8 + i * 8);
        const uint32_t len = rd32le(data + 12 + i * 8);
        if (off <= sw.maxBytes && len <= sw.maxBytes - off) {
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + len);
        }
    }
    if (maxEnd <= 144 || !sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = "bsp";
    r.confidence = 90;
    return r;
}

// ESRI Shapefile (.shp/.shx): magic 9994 BE32, file length in 16-bit words at offset 24.
StructuralParseResult parseShapefile(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 100 || rd32be(data) != 9994u) return r;
    if (rd32le(data + 28) != 1000u) return r;
    const uint64_t bytes = static_cast<uint64_t>(rd32be(data + 24)) * 2ull;
    if (bytes < 100 || !sw.verifyTailIfBeyondPrefix(bytes)) return r;
    r.valid = true;
    r.size = bytes;
    r.extension = "shp";
    r.confidence = 94;
    return r;
}

// Garmin FIT: headerSize(1) + ".FIT" at +8 + dataSize LE32 at +4 + 2B CRC.
StructuralParseResult parseFit(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 16 || !matchAt(data, size, 8, ".FIT", 4)) return r;
    const uint8_t hdrSz = data[0];
    if (hdrSz != 12 && hdrSz != 14) return r;
    const uint32_t dataSz = rd32le(data + 4);
    const uint64_t total = static_cast<uint64_t>(hdrSz) + dataSz + 2ull;
    if (dataSz == 0 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "fit";
    r.confidence = 94;
    return r;
}

// HDF5 (\x89HDF\r\n\x1A\n): superblock v0/v1/v2/v3 eof_address.
StructuralParseResult parseHdf5(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 48 || !matchAt(data, size, 0, "\x89HDF\r\n\x1A\n", 8)) return r;
    const uint8_t ver = data[8];
    uint64_t eof = 0;
    if (ver == 0 || ver == 1) {
        const uint8_t offSz = data[13];
        if (offSz != 4 && offSz != 8) return r;
        const size_t eofPos = 24 + 2 * offSz;
        if (eofPos + offSz > size) return r;
        eof = (offSz == 8) ? rd64le(data + eofPos) : rd32le(data + eofPos);
    } else if (ver == 2 || ver == 3) {
        const uint8_t offSz = data[9];
        if (offSz != 4 && offSz != 8) return r;
        const size_t eofPos = 12 + 2 * offSz;
        if (eofPos + offSz > size) return r;
        eof = (offSz == 8) ? rd64le(data + eofPos) : rd32le(data + eofPos);
    } else {
        return r;
    }
    if (eof < 48 || !sw.verifyTailIfBeyondPrefix(eof)) return r;
    r.valid = true;
    r.size = eof;
    r.confidence = 94;
    return r;
}

// GRIB v1/v2 ("GRIB" ... "7777").
StructuralParseResult parseGrib(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 20 || !matchAt(data, size, 0, "GRIB", 4)) return r;
    const uint8_t ed = data[7];
    uint64_t total = 0;
    if (ed == 1) {
        total = (static_cast<uint64_t>(data[4]) << 16) | (static_cast<uint64_t>(data[5]) << 8) | data[6];
    } else if (ed == 2 && size >= 16) {
        total = rd64be(data + 8);
    } else {
        return r;
    }
    if (total < 16 || total > sw.maxBytes) return r;
    uint8_t tail[4];
    if (!sw.read(total - 4, 4, tail) || std::memcmp(tail, "7777", 4) != 0) return r;
    r.valid = true;
    r.size = total;
    r.extension = "grib";
    r.confidence = 95;
    return r;
}

// Snappy framed stream (\xFF\x06\x00\x00sNaPpY + chunk walk).
StructuralParseResult parseSnappy(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 10 || !matchAt(sw.prefix, sw.prefixLen, 0, "\xFF\x06\x00\x00sNaPpY", 10)) return r;
    uint64_t pos = 10;
    int chunks = 0;
    while (pos + 4 <= sw.maxBytes && chunks < 262144) {
        uint8_t ch[4];
        if (!sw.read(pos, 4, ch)) break;
        const uint8_t ct = ch[0];
        const uint32_t clen = static_cast<uint32_t>(ch[1]) |
                              (static_cast<uint32_t>(ch[2]) << 8) |
                              (static_cast<uint32_t>(ch[3]) << 16);
        if (ct != 0x00 && ct != 0x01 && ct != 0xFE && ct != 0xFF) break;
        if (4ull + clen > sw.maxBytes - pos) break;
        pos += 4ull + clen;
        ++chunks;
    }
    if (chunks == 0) return r;
    r.valid = true;
    r.size = pos;
    r.extension = "sz";
    r.confidence = 90;
    return r;
}

// RealMedia (".RMF"): BE32 chunk chain.
StructuralParseResult parseRealMedia(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 18 || !matchAt(sw.prefix, sw.prefixLen, 0, ".RMF", 4)) return r;
    uint64_t pos = 0;
    int chunks = 0;
    while (pos + 8 <= sw.maxBytes && chunks < 65536) {
        uint8_t ch[8];
        if (!sw.read(pos, 8, ch)) break;
        const uint32_t csz = rd32be(ch + 4);
        if (csz < 8 || csz > sw.maxBytes - pos) break;
        pos += csz;
        ++chunks;
    }
    if (chunks < 2) return r;
    r.valid = true;
    r.size = pos;
    r.extension = "rm";
    r.confidence = 90;
    return r;
}

// Snoop packet capture ("snoop\0\0\0" + version 2 + packet records).
StructuralParseResult parseSnoop(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 40 || !matchAt(sw.prefix, sw.prefixLen, 0, "snoop\0\0\0", 8)) return r;
    if (rd32be(sw.prefix + 8) != 2u) return r;
    uint64_t pos = 16;
    int pkts = 0;
    while (pos + 24 <= sw.maxBytes && pkts < 2000000) {
        uint8_t ph[12];
        if (!sw.read(pos, 12, ph)) break;
        const uint32_t recLen = rd32be(ph + 8);
        if (recLen < 24 || recLen > sw.maxBytes - pos) break;
        pos += recLen;
        ++pkts;
    }
    if (pkts == 0) return r;
    r.valid = true;
    r.size = pos;
    r.extension = "snoop";
    r.confidence = 92;
    return r;
}

// VGM ("Vgm "): eofOffset at +4 (relative to +4).
StructuralParseResult parseVgm(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 64 || !matchAt(data, size, 0, "Vgm ", 4)) return r;
    const uint64_t total = static_cast<uint64_t>(rd32le(data + 4)) + 4ull;
    if (total < 64 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "vgm";
    r.confidence = 92;
    return r;
}

// SNES SPC700 audio: fixed 66048 bytes + optional "xid6" chunk.
StructuralParseResult parseSpc(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 32 || sw.maxBytes < 66048 ||
        !matchAt(sw.prefix, sw.prefixLen, 0, "SNES-SPC700", 11)) return r;
    uint64_t total = 66048;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    uint8_t xh[8];
    if (sw.maxBytes >= 66056 && sw.read(66048, 8, xh) && std::memcmp(xh, "xid6", 4) == 0) {
        const uint32_t xsz = rd32le(xh + 4);
        if (8ull + xsz <= sw.maxBytes - 66048) total += 8ull + xsz;
    }
    r.valid = true;
    r.size = total;
    r.extension = "spc";
    r.confidence = 94;
    return r;
}

// Chrome CRX ("Cr24"): CRX2 or CRX3 header followed by ZIP payload.
StructuralParseResult parseCrx(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 16 || !matchAt(data, size, 0, "Cr24", 4)) return r;
    const uint32_t ver = rd32le(data + 4);
    size_t zipOff = 0;
    if (ver == 2) {
        const uint32_t pk = rd32le(data + 8);
        const uint32_t sig = rd32le(data + 12);
        if (16ull + pk + sig > size) return r;
        zipOff = 16 + pk + sig;
    } else if (ver == 3) {
        const uint32_t hlen = rd32le(data + 8);
        if (12ull + hlen > size) return r;
        zipOff = 12 + hlen;
    } else {
        return r;
    }
    auto zr = parseZipFamily(data + zipOff, size - zipOff);
    if (!zr.valid || zr.size == 0 || zr.size > size - zipOff) return r;
    r.valid = true;
    r.size = zipOff + zr.size;
    r.extension = "crx";
    r.confidence = 94;
    return r;
}

// SQLite WAL (37 7F 06 82 / 83): 32-byte header + (24 + pageSize) frames.
StructuralParseResult parseSqliteWal(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 32) return r;
    const uint32_t magic = rd32be(data);
    if (magic != 0x377F0682u && magic != 0x377F0683u) return r;
    const uint32_t pageSz = rd32be(data + 8);
    if (pageSz < 512 || pageSz > 65536 || (pageSz & (pageSz - 1)) != 0) return r;
    const uint32_t salt1 = rd32be(data + 16);
    const uint32_t salt2 = rd32be(data + 20);
    uint64_t pos = 32;
    uint64_t frames = 0;
    while (pos + 24ull + pageSz <= sw.maxBytes && frames < 1000000ull) {
        uint8_t fh[16];
        if (!sw.read(pos, 16, fh)) break;
        if (rd32be(fh + 8) != salt1 || rd32be(fh + 12) != salt2) break;
        pos += 24ull + pageSz;
        ++frames;
    }
    if (frames == 0) return r;
    r.valid = true;
    r.size = pos;
    r.extension = "wal";
    r.confidence = 92;
    return r;
}

// True Audio TTA1: 22-byte header + N*4-byte seektable + 4B CRC + sum(frameSizes).
StructuralParseResult parseTta(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 30 || !matchAt(data, size, 0, "TTA1", 4)) return r;
    const uint32_t sr = rd32le(data + 10);
    const uint32_t samples = rd32le(data + 14);
    if (sr < 8000 || sr > 384000 || samples == 0) return r;
    const uint32_t frameLen = static_cast<uint32_t>(static_cast<uint64_t>(sr) * 256ull / 245ull);
    if (frameLen == 0) return r;
    const uint32_t nframes = (samples + frameLen - 1) / frameLen;
    if (nframes == 0 || nframes > 100000 || 22ull + nframes * 4ull + 4ull > size) return r;
    uint64_t audioBytes = 0;
    for (uint32_t i = 0; i < nframes; ++i) {
        const uint32_t fs = rd32le(data + 22 + i * 4);
        if (fs == 0 || fs > sw.maxBytes) return r;
        audioBytes += fs;
    }
    const uint64_t total = 22ull + nframes * 4ull + 4ull + audioBytes;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "tta";
    r.confidence = 94;
    return r;
}

// VMDK Hosted Sparse Extent ("KDMV"): VMware Virtual Disk Format 1.1/5.0 spec.
// Walks GD -> GT -> max allocated (grainSector + grainSize) * 512.
StructuralParseResult parseVmdkSparse(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 512 || !matchAt(data, size, 0, "KDMV", 4)) return r;
    const uint32_t ver = rd32le(data + 4);
    const uint64_t capacity = rd64le(data + 12);
    const uint64_t grainSize = rd64le(data + 20);
    const uint64_t descOff = rd64le(data + 28);
    const uint64_t descSz = rd64le(data + 36);
    const uint32_t numGtes = rd32le(data + 44);
    const uint64_t rgdOff = rd64le(data + 48);
    const uint64_t gdOff = rd64le(data + 56);
    const uint64_t overHead = rd64le(data + 64);

    if (ver == 0 || ver > 3 || capacity == 0) return r;
    if (grainSize < 8 || (grainSize & (grainSize - 1)) != 0 || grainSize > (1ull << 20)) return r;
    if (numGtes == 0 || numGtes > 4096 || (numGtes & (numGtes - 1)) != 0) return r;
    if (overHead == 0 || overHead > sw.maxBytes / 512ull) return r;

    uint64_t maxEnd = overHead * 512ull;
    if (descSz > 0) {
        if (descOff > sw.maxBytes / 512ull || descSz > sw.maxBytes / 512ull - descOff) return r;
        maxEnd = std::max<uint64_t>(maxEnd, (descOff + descSz) * 512ull);
    }

    const uint64_t grainsPerGt = static_cast<uint64_t>(numGtes);
    const uint64_t sectorsPerGt = grainSize * grainsPerGt;
    if (sectorsPerGt == 0) return r;
    const uint64_t numGdes = (capacity + sectorsPerGt - 1ull) / sectorsPerGt;
    if (numGdes == 0 || numGdes > 1048576ull) return r;

    const uint64_t gdBytes = ((numGdes * 4ull + 511ull) / 512ull) * 512ull;
    const uint64_t gtBytes = static_cast<uint64_t>(numGtes) * 4ull;
    auto walkGd = [&](uint64_t gdSector) -> bool {
        if (gdSector == 0 || gdSector == 0xFFFFFFFFFFFFFFFFull) return true;
        if (gdSector > sw.maxBytes / 512ull) return false;
        const uint64_t gdOffBytes = gdSector * 512ull;
        if (gdBytes > sw.maxBytes - gdOffBytes) return false;
        maxEnd = std::max<uint64_t>(maxEnd, gdOffBytes + gdBytes);

        // Walk GD in chunks of up to 1024 entries (4 KiB).
        std::vector<uint8_t> gdChunk(4096);
        std::vector<uint8_t> gtBuf(static_cast<size_t>(gtBytes));
        uint64_t gtsWalked = 0;
        for (uint64_t idx = 0; idx < numGdes; idx += 1024) {
            const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(1024ull, numGdes - idx));
            if (!sw.read(gdOffBytes + idx * 4ull, cnt * 4u, gdChunk.data())) break;
            for (uint32_t j = 0; j < cnt; ++j) {
                const uint32_t gtSec = rd32le(gdChunk.data() + j * 4);
                if (gtSec == 0) continue;
                const uint64_t gtOffBytes = static_cast<uint64_t>(gtSec) * 512ull;
                if (gtOffBytes > sw.maxBytes || gtBytes > sw.maxBytes - gtOffBytes) continue;
                maxEnd = std::max<uint64_t>(maxEnd, gtOffBytes + gtBytes);
                if (++gtsWalked > 16384) continue;
                if (!sw.read(gtOffBytes, static_cast<uint32_t>(gtBytes), gtBuf.data())) continue;
                for (uint32_t g = 0; g < numGtes; ++g) {
                    const uint32_t grainSec = rd32le(gtBuf.data() + g * 4);
                    if (grainSec <= 1) continue; // 0=unallocated, 1=zero grain
                    const uint64_t gEnd = (static_cast<uint64_t>(grainSec) + grainSize) * 512ull;
                    if (gEnd <= sw.maxBytes) maxEnd = std::max<uint64_t>(maxEnd, gEnd);
                }
            }
        }
        return true;
    };

    if (!walkGd(rgdOff) || !walkGd(gdOff)) return r;
    if (maxEnd < 512 || !sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = "vmdk";
    r.confidence = 92;
    return r;
}

// QEMU QCOW2 ("QFI\xFB"): computes exact max physical cluster offset from
// refcount table/blocks and L1 -> L2 cluster tables (standard & compressed).
StructuralParseResult parseQcow2(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 72 || !matchAt(data, size, 0, "QFI\xFB", 4)) return r;
    const uint32_t ver = rd32be(data + 4);
    const uint64_t backingOff = rd64be(data + 8);
    const uint32_t backingSz = rd32be(data + 16);
    const uint32_t cbits = rd32be(data + 20);
    const uint64_t vSize = rd64be(data + 24);
    const uint32_t l1Size = rd32be(data + 36);
    const uint64_t l1Off = rd64be(data + 40);
    const uint64_t refOff = rd64be(data + 48);
    const uint32_t refClusters = rd32be(data + 56);

    if ((ver != 2 && ver != 3) || cbits < 9 || cbits > 21 || vSize == 0) return r;
    if (l1Size > 4194304u || refClusters > 65536u) return r;
    const uint64_t clusterSz = 1ull << cbits;
    if (clusterSz > sw.maxBytes) return r;

    uint64_t maxEnd = clusterSz;
    if (backingSz > 0 && backingOff <= sw.maxBytes && backingSz <= sw.maxBytes - backingOff) {
        maxEnd = std::max<uint64_t>(maxEnd, backingOff + backingSz);
    }
    if (refOff > 0 && refClusters > 0) {
        const uint64_t refBytes = static_cast<uint64_t>(refClusters) * clusterSz;
        if (refOff > sw.maxBytes || refBytes > sw.maxBytes - refOff) return r;
        maxEnd = std::max<uint64_t>(maxEnd, refOff + refBytes);
        const uint64_t refEntries = refBytes / 8ull;
        std::vector<uint8_t> rbuf(4096);
        for (uint64_t i = 0; i < refEntries && i < 65536ull; i += 512) {
            const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(512ull, refEntries - i));
            if (!sw.read(refOff + i * 8ull, cnt * 8u, rbuf.data())) break;
            for (uint32_t j = 0; j < cnt; ++j) {
                const uint64_t rbOff = rd64be(rbuf.data() + j * 8) & 0x00FFFFFFFFFFFE00ull;
                if (rbOff > 0 && rbOff <= sw.maxBytes && clusterSz <= sw.maxBytes - rbOff) {
                    maxEnd = std::max<uint64_t>(maxEnd, rbOff + clusterSz);
                }
            }
        }
    }
    if (l1Off > 0 && l1Size > 0) {
        const uint64_t l1Bytes = ((static_cast<uint64_t>(l1Size) * 8ull + clusterSz - 1ull) / clusterSz) * clusterSz;
        if (l1Off > sw.maxBytes || l1Bytes > sw.maxBytes - l1Off) return r;
        maxEnd = std::max<uint64_t>(maxEnd, l1Off + l1Bytes);
        const uint64_t l2Entries = clusterSz / 8ull;
        const uint32_t compShift = 62u - (cbits - 8u);
        const uint64_t compOffMask = (compShift < 64) ? ((1ull << compShift) - 1ull) : 0ull;

        std::vector<uint8_t> l1Chunk(4096);
        std::vector<uint8_t> l2Buf(static_cast<size_t>(std::min<uint64_t>(clusterSz, 2ull << 20)));
        uint64_t l2Walked = 0;
        for (uint64_t i = 0; i < l1Size; i += 512) {
            const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(512ull, l1Size - i));
            if (!sw.read(l1Off + i * 8ull, cnt * 8u, l1Chunk.data())) break;
            for (uint32_t j = 0; j < cnt; ++j) {
                const uint64_t l2Off = rd64be(l1Chunk.data() + j * 8) & 0x00FFFFFFFFFFFE00ull;
                if (l2Off == 0 || l2Off > sw.maxBytes || clusterSz > sw.maxBytes - l2Off) continue;
                maxEnd = std::max<uint64_t>(maxEnd, l2Off + clusterSz);
                if (++l2Walked > 4096 || l2Buf.size() < clusterSz) continue;
                if (!sw.read(l2Off, static_cast<uint32_t>(clusterSz), l2Buf.data())) continue;
                for (uint64_t k = 0; k < l2Entries; ++k) {
                    const uint64_t l2e = rd64be(l2Buf.data() + static_cast<size_t>(k) * 8);
                    if (l2e == 0) continue;
                    if ((l2e & (1ull << 62)) != 0) {
                        // Compressed cluster descriptor
                        const uint64_t coff = l2e & compOffMask;
                        const uint64_t nbSec = ((l2e >> compShift) & ((1ull << (62u - compShift)) - 1ull)) + 1ull;
                        const uint64_t cEnd = ((coff + nbSec * 512ull + 511ull) / 512ull) * 512ull;
                        if (coff > 0 && cEnd <= sw.maxBytes) maxEnd = std::max<uint64_t>(maxEnd, cEnd);
                    } else {
                        const uint64_t cOff = l2e & 0x00FFFFFFFFFFFE00ull;
                        if (cOff > 0 && cOff <= sw.maxBytes && clusterSz <= sw.maxBytes - cOff) {
                            maxEnd = std::max<uint64_t>(maxEnd, cOff + clusterSz);
                        }
                    }
                }
            }
        }
    }

    if (maxEnd < clusterSz || !sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = "qcow2";
    r.confidence = 92;
    return r;
}

// Hyper-V VHDX ("vhdxfile"): Region Table ("regi" at 192 KiB / 256 KiB) +
// Metadata File Parameters (BlockSize) + BAT allocated payload blocks.
StructuralParseResult parseVhdx(StreamWindow& sw, const char* extName) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 16 || sw.maxBytes < 262144 ||
        !matchAt(sw.prefix, sw.prefixLen, 0, "vhdxfile", 8)) return r;

    static const uint8_t kBatGuid[16] = {
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08
    };
    static const uint8_t kMetaGuid[16] = {
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E
    };
    static const uint8_t kFileParamsGuid[16] = {
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B
    };

    uint8_t regHdr[16];
    uint64_t regOff = 196608ull; // 192 KiB
    if (!sw.read(regOff, 16, regHdr) || std::memcmp(regHdr, "regi", 4) != 0) {
        regOff = 262144ull; // backup at 256 KiB
        if (!sw.read(regOff, 16, regHdr) || std::memcmp(regHdr, "regi", 4) != 0) return r;
    }
    const uint32_t entryCount = rd32le(regHdr + 8);
    if (entryCount == 0 || entryCount > 2047) return r;

    const uint32_t tblBytes = entryCount * 32u;
    std::vector<uint8_t> regEntries(tblBytes);
    if (!sw.read(regOff + 16, tblBytes, regEntries.data())) return r;

    uint64_t maxEnd = 1048576ull; // VHDX header section is 1 MiB
    if (maxEnd > sw.maxBytes) maxEnd = 262144ull;
    uint64_t batOff = 0, metaOff = 0;
    uint32_t batLen = 0, metaLen = 0;
    for (uint32_t i = 0; i < entryCount; ++i) {
        const uint8_t* e = regEntries.data() + i * 32;
        const uint64_t foff = rd64le(e + 16);
        const uint32_t flen = rd32le(e + 24);
        if (foff < 1048576ull || foff > sw.maxBytes || flen > sw.maxBytes - foff) continue;
        maxEnd = std::max<uint64_t>(maxEnd, foff + flen);
        if (std::memcmp(e, kBatGuid, 16) == 0) { batOff = foff; batLen = flen; }
        else if (std::memcmp(e, kMetaGuid, 16) == 0) { metaOff = foff; metaLen = flen; }
    }

    // Read BlockSize from Metadata Region's File Parameters item (default 32 MiB).
    uint64_t blockSize = 32ull * 1024ull * 1024ull;
    if (metaOff > 0 && metaLen >= 64) {
        uint8_t mh[32];
        if (sw.read(metaOff, 32, mh) && std::memcmp(mh, "metadata", 8) == 0) {
            const uint16_t mCnt = rd16le(mh + 10);
            if (mCnt > 0 && mCnt <= 2047 && 32ull + static_cast<uint64_t>(mCnt) * 32ull <= metaLen) {
                std::vector<uint8_t> mEntries(static_cast<size_t>(mCnt) * 32u);
                if (sw.read(metaOff + 32, static_cast<uint32_t>(mEntries.size()), mEntries.data())) {
                    for (uint16_t i = 0; i < mCnt; ++i) {
                        const uint8_t* me = mEntries.data() + i * 32;
                        if (std::memcmp(me, kFileParamsGuid, 16) == 0) {
                            const uint32_t itemOff = rd32le(me + 16);
                            const uint32_t itemLen = rd32le(me + 20);
                            uint8_t fp[8];
                            if (itemLen >= 8 && static_cast<uint64_t>(itemOff) + 8 <= metaLen &&
                                sw.read(metaOff + itemOff, 8, fp)) {
                                const uint32_t bs = rd32le(fp);
                                if (bs >= (1u << 20) && bs <= (256u << 20) && (bs & (bs - 1)) == 0) {
                                    blockSize = bs;
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    // Walk BAT entries to find max allocated payload block offset + blockSize.
    if (batOff > 0 && batLen >= 8) {
        const uint64_t totalEntries = batLen / 8ull;
        std::vector<uint8_t> bbuf(65536);
        for (uint64_t i = 0; i < totalEntries && i < 1048576ull; i += 8192) {
            const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(8192ull, totalEntries - i));
            if (!sw.read(batOff + i * 8ull, cnt * 8u, bbuf.data())) break;
            for (uint32_t j = 0; j < cnt; ++j) {
                const uint64_t entry = rd64le(bbuf.data() + j * 8);
                const uint32_t state = static_cast<uint32_t>(entry & 0x7u);
                if (state == 6u || state == 7u) { // PAYLOAD_BLOCK_FULLY/PARTIALLY_PRESENT
                    const uint64_t fileOffMb = entry >> 20;
                    if (fileOffMb > 0 && fileOffMb <= (sw.maxBytes >> 20)) {
                        const uint64_t blkEnd = (fileOffMb << 20) + blockSize;
                        if (blkEnd <= sw.maxBytes) maxEnd = std::max<uint64_t>(maxEnd, blkEnd);
                    }
                }
            }
        }
    }

    if (!sw.verifyTailIfBeyondPrefix(maxEnd)) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = extName;
    r.confidence = 94;
    return r;
}

// Virtual disk / forensic image / firmware self-bounding formats.
StructuralParseResult parseVirtualOrFirmware(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 64) return r;
    // UF2 firmware: 512-byte blocks starting with 0x0A324655, 0x9E5D5157, ending 0x0AB16F30
    if (rd32le(data) == 0x0A324655u && rd32le(data + 4) == 0x9E5D5157u && size >= 512 &&
        rd32le(data + 508) == 0x0AB16F30u) {
        const uint32_t numBlocks = rd32le(data + 24);
        const uint64_t total = static_cast<uint64_t>(numBlocks) * 512ull;
        if (numBlocks > 0 && total <= sw.maxBytes) {
            uint8_t lastHdr[8];
            if (sw.read(total - 512ull, 8, lastHdr) &&
                rd32le(lastHdr) == 0x0A324655u && rd32le(lastHdr + 4) == 0x9E5D5157u) {
                r.valid = true;
                r.size = total;
                r.extension = "uf2";
                r.confidence = 95;
            }
        }
        return r;
    }
    // Android Sparse Image (0xED26FF3A)
    if (rd32le(data) == 0xED26FF3Au && size >= 28) {
        const uint16_t hdrSz = rd16le(data + 8);
        const uint16_t chunkHdrSz = rd16le(data + 10);
        const uint32_t totalChunks = rd32le(data + 20);
        if (hdrSz < 28 || chunkHdrSz < 12 || totalChunks == 0) return r;
        uint64_t pos = hdrSz;
        for (uint32_t c = 0; c < totalChunks; ++c) {
            uint8_t ch[12];
            if (pos + chunkHdrSz > sw.maxBytes || !sw.read(pos, 12, ch)) return r;
            const uint32_t csz = rd32le(ch + 8);
            if (csz < chunkHdrSz || csz > sw.maxBytes - pos) return r;
            pos += csz;
        }
        r.valid = true;
        r.size = pos;
        r.extension = "img";
        r.confidence = 92;
        return r;
    }
    // ISO 9660 PVD at offset 0 ("\x01CD001\x01"): volume_space_size @80, logical_block_size @128
    if (size >= 2048 && matchAt(data, size, 0, "\x01" "CD001\x01", 7)) {
        const uint32_t blocks = rd32le(data + 80);
        const uint16_t lbs = rd16le(data + 128);
        const uint64_t total = static_cast<uint64_t>(blocks) * lbs;
        if (lbs == 2048 && blocks >= 16 && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true;
            r.size = total;
            r.extension = "iso";
            r.confidence = 90;
        }
        return r;
    }
    // CISO PSP image ("CISO"): total_bytes at +8, block_size at +16
    if (matchAt(data, size, 0, "CISO", 4) && size >= 24) {
        const uint32_t hdrSz = rd32le(data + 4);
        const uint64_t totalBytes = rd64le(data + 8);
        const uint32_t blkSz = rd32le(data + 16);
        if (blkSz >= 512 && totalBytes >= blkSz) {
            const uint64_t nblks = totalBytes / blkSz;
            const uint64_t idxOff = hdrSz ? hdrSz : 24ull;
            if (nblks > 0 && nblks < 10000000ull && idxOff + (nblks + 1) * 4ull <= sw.maxBytes) {
                uint8_t lastEntry[4];
                if (sw.read(idxOff + nblks * 4ull, 4, lastEntry)) {
                    const uint8_t align = data[21];
                    const uint32_t last = rd32le(lastEntry) & 0x7FFFFFFFu;
                    const uint64_t end = static_cast<uint64_t>(last) << align;
                    if (end >= idxOff && sw.verifyTailIfBeyondPrefix(end)) {
                        r.valid = true;
                        r.size = end;
                        r.extension = "cso";
                        r.confidence = 90;
                    }
                }
            }
        }
        return r;
    }
    // EWF1 E01 ("EVF\x09\x0D\x0A\xFF\x00"): section chain walk to "done" / "next"
    if (matchAt(data, size, 0, "EVF\x09\x0D\x0A\xFF\x00", 8) && size >= 89) {
        uint64_t pos = 13;
        for (int sec = 0; sec < 4096 && pos + 76 <= sw.maxBytes; ++sec) {
            uint8_t sh[32];
            if (!sw.read(pos, 32, sh)) break;
            const uint64_t nextOff = rd64le(sh + 16);
            const uint64_t secSz = rd64le(sh + 24);
            if (std::memcmp(sh, "done", 4) == 0 || std::memcmp(sh, "next", 4) == 0) {
                r.valid = true;
                r.size = pos + 76;
                r.extension = "e01";
                r.confidence = 94;
                return r;
            }
            if (nextOff <= pos || nextOff > sw.maxBytes) {
                if (secSz >= 76 && secSz <= sw.maxBytes - pos) pos += secSz;
                else break;
            } else {
                pos = nextOff;
            }
        }
        return r;
    }
    // VDI ("<<< Oracle VM VirtualBox Disk Image >>>"): offset_data + blocks_allocated * block_size
    if (size >= 512 && rd32le(data + 64) == 0xBEDA107Fu) {
        const uint32_t offData = rd32le(data + 344);
        const uint32_t blkSz = rd32le(data + 376);
        const uint32_t blkAlloc = rd32le(data + 388);
        const uint64_t total = static_cast<uint64_t>(offData) + static_cast<uint64_t>(blkAlloc) * blkSz;
        if (blkSz >= 4096 && total >= 512 && sw.verifyTailIfBeyondPrefix(total)) {
            r.valid = true;
            r.size = total;
            r.extension = "vdi";
            r.confidence = 92;
        }
        return r;
    }
    if (matchAt(data, size, 0, "KDMV", 4)) return parseVmdkSparse(sw);
    if (matchAt(data, size, 0, "QFI\xFB", 4)) return parseQcow2(sw);
    if (matchAt(data, size, 0, "vhdxfile", 8)) return parseVhdx(sw, "vhdx");
    return r;
}

// Apache Avro Object Container File ("Obj\x01"): zigzag metadata map + 16B sync
// marker + streaming data block walker verifying trailing 16B sync markers.
StructuralParseResult parseAvro(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 22 || !matchAt(sw.prefix, sw.prefixLen, 0, "Obj\x01", 4)) return r;

    auto readZigZag = [&](uint64_t& pos, int64_t& out) -> bool {
        uint64_t u = 0;
        int shift = 0;
        for (int i = 0; i < 10; ++i) {
            uint8_t b = 0;
            if (!sw.read(pos, 1, &b)) return false;
            ++pos;
            u |= static_cast<uint64_t>(b & 0x7Fu) << shift;
            if ((b & 0x80u) == 0) {
                out = static_cast<int64_t>((u >> 1) ^ (~(u & 1ull) + 1ull));
                return true;
            }
            shift += 7;
        }
        return false;
    };

    uint64_t pos = 4;
    // Metadata map (map of string -> bytes)
    bool sawSchema = false;
    int mapBlocks = 0;
    while (mapBlocks < 64) {
        int64_t count = 0;
        if (!readZigZag(pos, count)) return r;
        if (count == 0) break;
        if (count < 0) {
            count = -count;
            int64_t blkBytes = 0;
            if (!readZigZag(pos, blkBytes) || blkBytes < 0) return r;
        }
        if (count > 4096) return r;
        for (int64_t i = 0; i < count; ++i) {
            int64_t klen = 0;
            if (!readZigZag(pos, klen) || klen <= 0 || klen > 65536 || static_cast<uint64_t>(klen) > sw.maxBytes - pos) return r;
            if (klen == 11) {
                uint8_t key[11];
                if (!sw.read(pos, 11, key)) return r;
                if (std::memcmp(key, "avro.schema", 11) == 0) sawSchema = true;
            }
            pos += static_cast<uint64_t>(klen);
            int64_t vlen = 0;
            if (!readZigZag(pos, vlen) || vlen < 0 || static_cast<uint64_t>(vlen) > sw.maxBytes - pos) return r;
            pos += static_cast<uint64_t>(vlen);
        }
        ++mapBlocks;
    }
    if (!sawSchema || pos + 16 > sw.maxBytes) return r;
    uint8_t syncMarker[16];
    if (!sw.read(pos, 16, syncMarker)) return r;
    pos += 16;

    // Walk data blocks: (objectCount, blockByteSize, payload[blockByteSize], sync[16])
    uint64_t lastValidEnd = pos;
    for (int blk = 0; blk < 1000000 && pos < sw.maxBytes; ++blk) {
        uint64_t probePos = pos;
        int64_t objCount = 0, byteLen = 0;
        if (!readZigZag(probePos, objCount) || objCount <= 0) break;
        if (!readZigZag(probePos, byteLen) || byteLen < 0) break;
        const uint64_t uLen = static_cast<uint64_t>(byteLen);
        if (uLen > sw.maxBytes - probePos || 16ull > sw.maxBytes - probePos - uLen) break;
        uint8_t tailSync[16];
        if (!sw.read(probePos + uLen, 16, tailSync)) break;
        if (std::memcmp(tailSync, syncMarker, 16) != 0) break;
        pos = probePos + uLen + 16ull;
        lastValidEnd = pos;
    }
    r.valid = true;
    r.size = lastValidEnd;
    r.extension = "avro";
    r.confidence = 94;
    return r;
}

// Parquet ("PAR1" ... "PAR1"), Apache Arrow ("ARROW1" ... "ARROW1"), Avro ("Obj\x01").
StructuralParseResult parseColumnarData(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 12) return r;
    if (matchAt(data, size, 0, "PAR1", 4)) {
        // Fast scan in prefix first.
        for (size_t i = size - 4; i >= 8; --i) {
            if (std::memcmp(data + i, "PAR1", 4) == 0) {
                const uint32_t flen = rd32le(data + i - 4);
                if (flen > 0 && flen <= i - 4) {
                    r.valid = true;
                    r.size = i + 4;
                    r.extension = "parquet";
                    r.confidence = 95;
                    return r;
                }
            }
            if (i == 8) break;
        }
        // Stream beyond prefix up to 64 MiB for multi-MB Parquet files.
        if (sw.readAt && sw.maxBytes > size) {
            const uint64_t lim = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
            std::vector<uint8_t> buf(65536 + 8);
            uint64_t pos = size > 8 ? static_cast<uint64_t>(size - 8) : 4ull;
            while (pos + 8 <= lim) {
                const uint32_t take = static_cast<uint32_t>(
                    std::min<uint64_t>(static_cast<uint64_t>(buf.size()), lim - pos));
                if (take < 8 || !sw.read(pos, take, buf.data())) break;
                for (uint32_t i = 4; i + 4 <= take; ++i) {
                    if (std::memcmp(buf.data() + i, "PAR1", 4) == 0) {
                        const uint32_t flen = rd32le(buf.data() + i - 4);
                        const uint64_t absPos = pos + i;
                        if (flen > 0 && flen <= absPos - 4) {
                            r.valid = true;
                            r.size = absPos + 4;
                            r.extension = "parquet";
                            r.confidence = 95;
                            return r;
                        }
                    }
                }
                if (take <= 8) break;
                pos += take - 7;
            }
        }
        return r;
    }
    if (matchAt(data, size, 0, "ARROW1\0\0", 8) && size >= 18) {
        for (size_t i = size - 6; i >= 10; --i) {
            if (std::memcmp(data + i, "ARROW1", 6) == 0) {
                r.valid = true;
                r.size = i + 6;
                r.extension = "arrow";
                r.confidence = 94;
                return r;
            }
            if (i == 10) break;
        }
        if (sw.readAt && sw.maxBytes > size) {
            const uint64_t lim = std::min<uint64_t>(sw.maxBytes, 64ull << 20);
            std::vector<uint8_t> buf(65536 + 6);
            uint64_t pos = size > 6 ? static_cast<uint64_t>(size - 6) : 10ull;
            while (pos + 6 <= lim) {
                const uint32_t take = static_cast<uint32_t>(
                    std::min<uint64_t>(static_cast<uint64_t>(buf.size()), lim - pos));
                if (take < 6 || !sw.read(pos, take, buf.data())) break;
                for (uint32_t i = 0; i + 6 <= take; ++i) {
                    if (std::memcmp(buf.data() + i, "ARROW1", 6) == 0) {
                        r.valid = true;
                        r.size = pos + i + 6;
                        r.extension = "arrow";
                        r.confidence = 94;
                        return r;
                    }
                }
                if (take <= 6) break;
                pos += take - 5;
            }
        }
        return r;
    }
    if (matchAt(data, size, 0, "Obj\x01", 4)) {
        return parseAvro(sw);
    }
    return r;
}

// KeePass 2.x KDBX v3 / v4 (03 D9 A2 9A 67 FB 4B B5): outer header TLV walk.
// KDBX 4 walks exact HMAC block stream to the zero-length terminal block;
// KDBX 3 validates all mandatory outer header fields + bounded encrypted tail.
StructuralParseResult parseKdbx(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 32) return r;
    // Real KeePass 2.x KDBX signature (and 2.x pre-release 0xB54BFB66).
    if (rd32le(data) != 0x9AA2D903u) return r;
    const uint32_t sig2 = rd32le(data + 4);
    if (sig2 != 0xB54BFB67u && sig2 != 0xB54BFB66u) return r;
    const uint16_t majorVer = rd16le(data + 10);
    if (majorVer < 2 || majorVer > 4) return r;

    const bool isV4 = (majorVer >= 4);
    uint64_t pos = 12;
    bool sawCipher = false, sawMasterSeed = false, sawEnd = false;
    for (int fields = 0; fields < 64; ++fields) {
        uint8_t fh[5];
        const uint32_t hdrBytes = isV4 ? 5u : 3u;
        if (pos + hdrBytes > sw.maxBytes || !sw.read(pos, hdrBytes, fh)) return r;
        const uint8_t fid = fh[0];
        const uint32_t flen = isV4 ? rd32le(fh + 1) : static_cast<uint32_t>(rd16le(fh + 1));
        pos += hdrBytes;
        if (flen > (16u << 20) || flen > sw.maxBytes - pos) return r;
        if (fid == 2 && flen == 16) sawCipher = true;
        else if (fid == 4 && flen == 32) sawMasterSeed = true;
        pos += flen;
        if (fid == 0) { // EndOfHeader
            sawEnd = true;
            break;
        }
    }
    if (!sawEnd || !sawCipher || !sawMasterSeed) return r;

    if (isV4) {
        // KDBX 4: 32B header SHA-256 + 32B header HMAC-SHA256 + HMAC block stream.
        // Each HMAC block is 32B HMAC + u32le blockSize + data[blockSize].
        // Terminal block has blockSize == 0.
        if (pos + 64 > sw.maxBytes) return r;
        pos += 64;
        int blocks = 0;
        while (pos + 36 <= sw.maxBytes && blocks < 65536) {
            uint8_t bh[36];
            if (!sw.read(pos, 36, bh)) return r;
            const uint32_t blkSz = rd32le(bh + 32);
            pos += 36;
            if (blkSz == 0) {
                r.valid = true;
                r.size = pos;
                r.extension = "kdbx";
                r.confidence = 96;
                return r;
            }
            if (blkSz > (16u << 20) || blkSz > sw.maxBytes - pos) return r;
            pos += blkSz;
            ++blocks;
        }
        return r;
    }

    // KDBX 3: encrypted payload follows outer header (16B AES blocks, no clear
    // length field). Stop before sustained zero slack (>= 4 KiB zeros).
    const uint64_t bodyMax = std::min<uint64_t>(sw.maxBytes, pos + (16ull << 20));
    if (bodyMax < pos + 32) return r;
    uint64_t scan = pos;
    uint64_t lastNonZeroBlock = pos;
    uint32_t zeroRun = 0;
    uint8_t blk[512];
    while (scan < bodyMax) {
        const uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(512ull, bodyMax - scan));
        if (!sw.read(scan, take, blk)) break;
        bool allZero = true;
        for (uint32_t i = 0; i < take; ++i) {
            if (blk[i] != 0) { allZero = false; break; }
        }
        if (allZero) {
            zeroRun += take;
            if (zeroRun >= 4096) break;
        } else {
            zeroRun = 0;
            lastNonZeroBlock = scan + take;
        }
        scan += take;
    }
    if (lastNonZeroBlock <= pos) return r;
    // Align body length to 16-byte cipher block boundary without crossing bodyMax.
    const uint64_t bodyLen = lastNonZeroBlock - pos;
    const uint64_t alignedBody = ((bodyLen + 15ull) / 16ull) * 16ull;
    const uint64_t finalEnd = std::min<uint64_t>(bodyMax, pos + alignedBody);
    r.valid = true;
    r.size = finalEnd;
    r.extension = "kdbx";
    r.confidence = 88;
    return r;
}

// Electron ASAR archive: Chromium Pickle header + JSON {"files":{...}} max(offset + size).
StructuralParseResult parseAsar(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 24 || rd32le(data) != 4u) return r;
    const uint32_t hdrPickleSize = rd32le(data + 4);
    const uint32_t hdrPayloadSize = rd32le(data + 8);
    const uint32_t jsonLen = rd32le(data + 12);
    if (hdrPickleSize < 16 || hdrPickleSize > (32u << 20)) return r;
    if (jsonLen < 2 || jsonLen > hdrPickleSize || 16ull + jsonLen > 8ull + hdrPickleSize) return r;
    if (hdrPayloadSize < jsonLen || data[16] != '{') return r;
    const uint64_t dataBase = 8ull + hdrPickleSize;
    if (dataBase > sw.maxBytes) return r;

    std::string hdrJson;
    if (16ull + jsonLen <= size) {
        hdrJson.assign(reinterpret_cast<const char*>(data + 16), jsonLen);
    } else {
        hdrJson.resize(jsonLen);
        if (!sw.read(16, jsonLen, reinterpret_cast<uint8_t*>(&hdrJson[0]))) return r;
    }
    if (hdrJson.find("\"files\"") == std::string::npos) return r;

    // Extract every file entry's "offset":"N" and "size":M inside each {...} leaf object.
    auto parseNumAt = [&](size_t p, uint64_t& out) -> bool {
        while (p < hdrJson.size() && (hdrJson[p] == ' ' || hdrJson[p] == ':' || hdrJson[p] == '"')) ++p;
        if (p >= hdrJson.size() || hdrJson[p] < '0' || hdrJson[p] > '9') return false;
        uint64_t v = 0;
        size_t digits = 0;
        while (p < hdrJson.size() && hdrJson[p] >= '0' && hdrJson[p] <= '9') {
            if (++digits > 18) return false;
            v = v * 10ull + static_cast<uint64_t>(hdrJson[p++] - '0');
        }
        out = v;
        return digits > 0;
    };

    uint64_t maxFileEnd = 0;
    size_t pos = 0;
    while ((pos = hdrJson.find("\"offset\"", pos)) != std::string::npos) {
        // Locate enclosing object bounds { ... } around this "offset" field.
        size_t objStart = hdrJson.rfind('{', pos);
        size_t objEnd = hdrJson.find('}', pos);
        if (objStart == std::string::npos || objEnd == std::string::npos) break;
        uint64_t fileOff = 0, fileSz = 0;
        if (parseNumAt(pos + 8, fileOff)) {
            size_t szPos = hdrJson.find("\"size\"", objStart);
            if (szPos != std::string::npos && szPos < objEnd && parseNumAt(szPos + 6, fileSz)) {
                if (fileOff <= sw.maxBytes - dataBase && fileSz <= sw.maxBytes - dataBase - fileOff) {
                    maxFileEnd = std::max<uint64_t>(maxFileEnd, fileOff + fileSz);
                } else {
                    return r;
                }
            }
        }
        pos = objEnd + 1;
    }

    const uint64_t total = dataBase + maxFileEnd;
    if (!sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "asar";
    r.confidence = 94;
    return r;
}

// Java KeyStore (.jks, 0xFEEDFEED): exact entry walk + trailing 20-byte SHA-1 digest.
StructuralParseResult parseJks(StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 32 || rd32be(sw.prefix) != 0xFEEDFEEDu) return r;
    const uint32_t ver = rd32be(sw.prefix + 4);
    const uint32_t cnt = rd32be(sw.prefix + 8);
    if ((ver != 1u && ver != 2u) || cnt > 4096) return r;
    uint64_t pos = 12;
    for (uint32_t i = 0; i < cnt; ++i) {
        uint8_t b[6];
        if (pos + 6 > sw.maxBytes || !sw.read(pos, 6, b)) return r;
        const uint32_t tag = rd32be(b);
        const uint16_t alen = rd16be(b + 4);
        pos += 6;
        if ((tag != 1u && tag != 2u) || static_cast<uint64_t>(alen) + 8ull > sw.maxBytes - pos) return r;
        pos += alen + 8ull; // alias + timestamp
        if (tag == 1u) { // PrivateKeyEntry
            uint8_t kl[4];
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, kl)) return r;
            const uint32_t klen = rd32be(kl);
            pos += 4;
            if (klen > sw.maxBytes - pos) return r;
            pos += klen;
            uint8_t nc[4];
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, nc)) return r;
            const uint32_t ncerts = rd32be(nc);
            pos += 4;
            if (ncerts > 128) return r;
            for (uint32_t c = 0; c < ncerts; ++c) {
                if (ver == 2u) {
                    uint8_t ct[2];
                    if (pos + 2 > sw.maxBytes || !sw.read(pos, 2, ct)) return r;
                    const uint16_t ctLen = rd16be(ct);
                    pos += 2;
                    if (ctLen > sw.maxBytes - pos) return r;
                    pos += ctLen;
                }
                uint8_t cl[4];
                if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, cl)) return r;
                const uint32_t cLen = rd32be(cl);
                pos += 4;
                if (cLen > sw.maxBytes - pos) return r;
                pos += cLen;
            }
        } else { // TrustedCertEntry
            if (ver == 2u) {
                uint8_t ct[2];
                if (pos + 2 > sw.maxBytes || !sw.read(pos, 2, ct)) return r;
                const uint16_t ctLen = rd16be(ct);
                pos += 2;
                if (ctLen > sw.maxBytes - pos) return r;
                pos += ctLen;
            }
            uint8_t cl[4];
            if (pos + 4 > sw.maxBytes || !sw.read(pos, 4, cl)) return r;
            const uint32_t cLen = rd32be(cl);
            pos += 4;
            if (cLen > sw.maxBytes - pos) return r;
            pos += cLen;
        }
    }
    if (pos + 20 > sw.maxBytes) return r; // trailing 20-byte SHA-1 digest
    r.valid = true;
    r.size = pos + 20;
    r.extension = "jks";
    r.confidence = 95;
    return r;
}

// Mozilla mozLz40 (.mozlz4 / .jsonlz4): "mozLz40\0" + u32le uncompSize + raw LZ4 block.
StructuralParseResult parseMozLz4(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    if (!sw.prefix || sw.prefixLen < 13 || !matchAt(sw.prefix, sw.prefixLen, 0, "mozLz40\0", 8)) return r;
    const uint32_t uncomp = rd32le(sw.prefix + 8);
    if (uncomp == 0 || uncomp > (256u << 20)) return r;

    uint64_t pos = 12;
    uint64_t outLen = 0;
    while (pos < sw.maxBytes && outLen < uncomp) {
        uint8_t tok = 0;
        if (!sw.read(pos++, 1, &tok)) return r;
        uint64_t litLen = tok >> 4;
        if (litLen == 15) {
            uint8_t b = 255;
            while (b == 255) {
                if (pos >= sw.maxBytes || !sw.read(pos++, 1, &b)) return r;
                litLen += b;
                if (litLen > uncomp) return r;
            }
        }
        if (litLen > sw.maxBytes - pos) return r;
        pos += litLen;
        outLen += litLen;
        if (outLen == uncomp) {
            r.valid = true;
            r.size = pos;
            r.extension = ext;
            r.confidence = 96;
            return r;
        }
        if (outLen > uncomp) return r;
        // Match offset (2B LE)
        uint8_t ob[2];
        if (pos + 2 > sw.maxBytes || !sw.read(pos, 2, ob)) return r;
        pos += 2;
        const uint16_t mOff = rd16le(ob);
        if (mOff == 0 || mOff > outLen) return r;
        uint64_t matchLen = static_cast<uint64_t>(tok & 0x0Fu) + 4ull;
        if ((tok & 0x0Fu) == 15) {
            uint8_t b = 255;
            while (b == 255) {
                if (pos >= sw.maxBytes || !sw.read(pos++, 1, &b)) return r;
                matchLen += b;
                if (matchLen > uncomp) return r;
            }
        }
        outLen += matchLen;
        if (outLen > uncomp) return r;
    }
    return r;
}

// ZSoft PCX: 128B header + exact RLE scanline walk + optional 769B VGA palette.
StructuralParseResult parsePcx(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 128) return r;
    if (data[0] != 0x0A || (data[1] != 0 && data[1] != 2 && data[1] != 3 && data[1] != 5) ||
        data[2] != 1) return r;
    const uint8_t bpp = data[3];
    if (bpp != 1 && bpp != 2 && bpp != 4 && bpp != 8) return r;
    const uint16_t x1 = rd16le(data + 4), y1 = rd16le(data + 6);
    const uint16_t x2 = rd16le(data + 8), y2 = rd16le(data + 10);
    const uint8_t nPlanes = data[65];
    const uint16_t bytesPerLine = rd16le(data + 66);
    if (x2 < x1 || y2 < y1 || (x2 - x1) >= 16384 || (y2 - y1) >= 16384) return r;
    if (nPlanes == 0 || nPlanes > 4 || bytesPerLine == 0) return r;

    const uint64_t height = static_cast<uint64_t>(y2 - y1) + 1ull;
    const uint64_t rowTotal = static_cast<uint64_t>(nPlanes) * bytesPerLine;
    const uint64_t totalDecoded = height * rowTotal;
    if (totalDecoded == 0 || totalDecoded > (256ull << 20)) return r;

    uint64_t pos = 128;
    uint64_t decoded = 0;
    std::vector<uint8_t> chunk(65536);
    while (decoded < totalDecoded && pos < sw.maxBytes) {
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(chunk.size()), sw.maxBytes - pos));
        if (take == 0 || !sw.read(pos, take, chunk.data())) return r;
        uint32_t i = 0;
        while (i < take && decoded < totalDecoded) {
            const uint8_t b = chunk[i];
            if ((b & 0xC0u) == 0xC0u) {
                if (i + 1 >= take) break; // need next byte from next chunk
                const uint32_t run = b & 0x3Fu;
                decoded += run;
                i += 2;
            } else {
                ++decoded;
                ++i;
            }
        }
        pos += i;
        if (i == 0) return r;
    }
    if (decoded < totalDecoded) return r;
    // Optional 256-color VGA palette (0x0C marker + 768 bytes) for 8bpp single-plane v5 PCX.
    if (data[1] == 5 && bpp == 8 && nPlanes == 1 && pos + 769 <= sw.maxBytes) {
        uint8_t palMark = 0;
        if (sw.read(pos, 1, &palMark) && palMark == 0x0C) pos += 769;
    }
    r.valid = true;
    r.size = pos;
    r.extension = "pcx";
    r.confidence = 90;
    return r;
}

// NIfTI-1 (.nii): sizeof_hdr==348, magic "n+1\0" or "ni1\0" at offset 344 ->
// exact voxel data extent = ceil(vox_offset) + prod(dim[1..ndim]) * (bitpix/8).
StructuralParseResult parseNifti1(StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 348 || rd32le(data) != 348u) return r;
    const bool singleFile = matchAt(data, size, 344, "n+1\0", 4);
    const bool headerOnly = matchAt(data, size, 344, "ni1\0", 4);
    if (!singleFile && !headerOnly) return r;
    if (headerOnly) {
        r.valid = true;
        r.size = 348;
        r.extension = "nii";
        r.confidence = 94;
        return r;
    }
    const uint16_t ndim = rd16le(data + 40);
    const uint16_t bitpix = rd16le(data + 72);
    if (ndim == 0 || ndim > 7 || bitpix == 0 || (bitpix & 7u) != 0 || bitpix > 256) return r;
    float voxOffF = 352.0f;
    std::memcpy(&voxOffF, data + 108, 4);
    uint64_t voxOff = (std::isfinite(voxOffF) && voxOffF >= 352.0f && voxOffF < 67108864.0f)
        ? static_cast<uint64_t>(std::ceil(voxOffF)) : 352ull;
    const uint64_t bytesPerVoxel = bitpix / 8u;
    uint64_t voxels = 1;
    for (uint16_t d = 1; d <= ndim; ++d) {
        const uint16_t dimVal = rd16le(data + 40 + d * 2);
        if (dimVal == 0) return r;
        if (voxels > (sw.maxBytes - voxOff) / bytesPerVoxel / dimVal + 1) return r;
        voxels *= dimVal;
    }
    const uint64_t total = voxOff + voxels * bytesPerVoxel;
    if (voxOff > sw.maxBytes || total < 352 || !sw.verifyTailIfBeyondPrefix(total)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "nii";
    r.confidence = 95;
    return r;
}

// Self-validating binary formats wired into extendedParserExts().
StructuralParseResult parseValidatedBinary(const std::string& ext, StreamWindow& sw) {
    StructuralParseResult r;
    const uint8_t* data = sw.prefix;
    const size_t size = sw.prefixLen;
    if (!data || size < 16) return r;
    if (ext == "kdbx") return parseKdbx(sw);
    if (ext == "asar") return parseAsar(sw);
    if (ext == "jks") return parseJks(sw);
    if (ext == "mozlz4" || ext == "jsonlz4") return parseMozLz4(ext, sw);
    if (ext == "pcx") return parsePcx(sw);
    if (ext == "nii") return parseNifti1(sw);

    if (ext == "ad") {
        // AppleDouble: 00 05 16 07 + version 0x00020000 + entry count
        if (rd32be(data) == 0x00051607u && size >= 26) {
            const uint16_t cnt = rd16be(data + 24);
            if (cnt > 0 && cnt <= 32 && 26ull + cnt * 12ull <= size) {
                uint64_t maxEnd = 26ull + cnt * 12ull;
                for (uint16_t i = 0; i < cnt; ++i) {
                    const uint32_t eo = rd32be(data + 26 + i * 12 + 4);
                    const uint32_t el = rd32be(data + 26 + i * 12 + 8);
                    if (eo <= sw.maxBytes && el <= sw.maxBytes - eo) {
                        maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(eo) + el);
                    }
                }
                if (sw.verifyTailIfBeyondPrefix(maxEnd)) {
                    r.valid = true; r.size = maxEnd; r.extension = "ad"; r.confidence = 92;
                }
            }
        }
        return r;
    }
    if (ext == "ds_store") {
        // Real macOS .DS_Store: 4B alignment int (0x00000001) + "Bud1" + rootOff(4) + rootSize(4) + rootOff2(4).
        // Also accept bare "Bud1" at offset 0 for compatibility.
        size_t budOff = 0;
        uint64_t baseShift = 0;
        if (size >= 36 && rd32be(data) == 0x00000001u && matchAt(data, size, 4, "Bud1", 4)) {
            budOff = 4;
            baseShift = 4;
        } else if (size >= 36 && matchAt(data, size, 0, "Bud1", 4)) {
            budOff = 0;
            baseShift = 0;
        } else {
            return r;
        }
        const uint32_t ro = rd32be(data + budOff + 4);
        const uint32_t rs = rd32be(data + budOff + 8);
        const uint32_t ro2 = rd32be(data + budOff + 12);
        if (ro == ro2 && rs > 0 && baseShift + ro <= sw.maxBytes && rs <= sw.maxBytes - baseShift - ro) {
            const uint64_t total = std::max<uint64_t>(36ull + baseShift, baseShift + static_cast<uint64_t>(ro) + rs);
            if (sw.verifyTailIfBeyondPrefix(total)) {
                r.valid = true; r.size = total; r.extension = "ds_store"; r.confidence = 92;
            }
        }
        return r;
    }
    if (ext == "assets") {
        // UnityFS bundle variant ("UnityFS " / "UnityFS\0") OR Unity serialized asset header.
        if (size >= 32 && (matchAt(data, size, 0, "UnityFS\0", 8) || matchAt(data, size, 0, "UnityFS ", 8))) {
            size_t pos = 12;
            for (int s = 0; s < 2; ++s) {
                while (pos < size && pos < 128 && data[pos] != 0) ++pos;
                if (pos >= size || data[pos] != 0) return r;
                ++pos;
            }
            if (pos + 8 <= size) {
                const uint64_t total = rd64be(data + pos);
                if (total >= pos + 16 && sw.verifyTailIfBeyondPrefix(total)) {
                    r.valid = true; r.size = total; r.extension = "assets"; r.confidence = 94;
                }
            }
            return r;
        }
        // Unity serialized asset: metadataSize(4 BE), fileSize(4 BE), version(4 BE), dataOffset(4 BE)
        const uint32_t metaSz = rd32be(data);
        const uint32_t fsz = rd32be(data + 4);
        const uint32_t ver = rd32be(data + 8);
        const uint32_t dataOff = rd32be(data + 12);
        if (metaSz > 0 && metaSz < fsz && ver >= 5 && ver <= 30 && dataOff < fsz &&
            fsz >= 64 && sw.verifyTailIfBeyondPrefix(fsz)) {
            r.valid = true; r.size = fsz; r.extension = "assets"; r.confidence = 88;
        }
        return r;
    }
    if (ext == "sid") {
        // PSID / RSID v1..v4: dataOffset is 0x76 (v1) or 0x7C (v2..4), songs 1..256.
        if ((matchAt(data, size, 0, "PSID", 4) || matchAt(data, size, 0, "RSID", 4)) && size >= 124) {
            const uint16_t ver = rd16be(data + 4);
            const uint16_t dataOff = rd16be(data + 6);
            const uint16_t songs = rd16be(data + 14);
            const uint16_t startSong = rd16be(data + 16);
            if (ver >= 1 && ver <= 4 && (dataOff == 0x76u || dataOff == 0x7Cu) &&
                songs >= 1 && songs <= 256 && startSong >= 1 && startSong <= songs) {
                // C64 RAM payload is at most 64 KiB; stop before trailing zero slack (>= 256B zeros).
                const uint64_t cap = std::min<uint64_t>(sw.maxBytes, static_cast<uint64_t>(dataOff) + 65536ull);
                uint64_t lastNonZero = dataOff;
                uint32_t zrun = 0;
                for (uint64_t p = dataOff; p < cap; ++p) {
                    uint8_t b = 0;
                    if (!sw.read(p, 1, &b)) break;
                    if (b == 0) {
                        if (++zrun >= 256) break;
                    } else {
                        zrun = 0;
                        lastNonZero = p + 1;
                    }
                }
                if (lastNonZero > dataOff) {
                    r.valid = true; r.size = lastNonZero; r.extension = "sid"; r.confidence = 86;
                }
            }
        }
        return r;
    }
    if (ext == "emf") {
        // EMR_HEADER: type=1, size>=88, signature " EMF" at offset 40, nBytes at offset 48.
        if (size >= 88 && rd32le(data) == 1u && matchAt(data, size, 40, " EMF", 4)) {
            const uint32_t nBytes = rd32le(data + 48);
            if (nBytes >= 88 && sw.verifyTailIfBeyondPrefix(nBytes)) {
                r.valid = true; r.size = nBytes; r.extension = "emf"; r.confidence = 94;
            }
        }
        return r;
    }
    return r;
}

const std::unordered_set<std::string>& extendedParserExts() {
    static const std::unordered_set<std::string> kExts = {
        // Structurally bounded binary & container formats only
        "exr", "kdbx", "fbx", "plist", "rm", "rmvb", "ra", "dff",
        "ar", "a", "lib", "deb", "udeb", "ipk", "rpm", "srpm",
        "sqsh", "sqfs", "snap", "cpio", "sz", "snappy", "snoop",
        "e01", "ex01", "vhdx", "vhd", "vmdk", "qcow2", "vdi",
        "mrw", "r3d", "jp2", "j2k", "jpm", "jpx", "mj2",
        "iso", "dwg", "wasm", "chm", "its", "lit", "macho",
        "dylib", "class", "dex", "odex", "beam", "wim", "swm",
        "esd", "cramfs", "img", "cso", "wad", "bsp", "uf2",
        "wav", "w64", "vgm", "vgz", "spc", "qoi", "ktx2", "ktx",
        "djvu", "djv", "wal", "dmp", "mdmp", "hdmp", "crx",
        "parquet", "arrow", "avro", "h5", "hdf5", "he5", "mat",
        "grib", "grb", "grb2", "shp", "shx", "fit", "tta",
        "lnk", "iff", "lbm", "ilbm", "8svx", "svx", "anim",
        "dvr-ms", "3mf", "mft", "asar",
        // Wired previously-dormant parsers (Wave 4 Track A)
        "ad", "ds_store", "assets", "jks", "sid", "mozlz4", "jsonlz4", "pcx", "emf", "nii",
        // Verified container-family delegates
        "kra", "ora", "sketch", "xd", "usdz", "spp", "sbsar", "kmz", "qgz",
        "dwfx", "apk", "aab", "ipa", "xpi", "vsix", "nupkg", "whl", "war",
        "ear", "aar", "msix", "appx", "cbz", "xps", "oxps", "oxt",
        "odg", "odf", "odb", "ott", "ots", "otp", "vsdx", "dotx", "xltx",
        "potx", "docm", "xlsm", "pptm", "xlsb", "xlam", "ppam", "dotm",
        "msi", "msp", "mst", "vsd", "pub", "mpp", "dot", "xlt", "pot", "oft",
        "dng", "nef", "nrw", "arw", "sr2", "srf", "pef", "erf", "kdc", "dcr",
        "mos", "mef", "iiq", "3fr", "fff", "rwl", "srw",
        "ogv", "oga", "ogx", "opus", "spx", "mka", "mks", "mk3d",
        "m4b", "m4p", "m4r", "3g2", "3gp2", "f4a", "f4b", "f4p", "mqv",
        "ismv", "isma", "mp4v", "insv", "lrv", "crm", "heifs", "heics", "avci", "avcs",
        "asf", "wma", "wtv", "sqlite3", "db3", "s3db", "sl3", "gpkg", "mbtiles",
        "so", "ko", "o", "efi", "ocx", "cpl", "scr", "drv", "mui", "ax",
        "tgz", "tbz2", "txz", "tzst", "xcfbz2", "xcfgz"
    };
    return kExts;
}

} // namespace

bool hasExtendedStructuralParser(const std::string& ext) {
    return extendedParserExts().count(ext) > 0 || hasProFormatParser(ext);
}

StructuralParseResult parseExtendedFormatStreaming(const std::string& ext,
                                                   const uint8_t* prefix, size_t prefixLen,
                                                   uint64_t maxDiskBytes,
                                                   const BoundedReadFn& readAt) {
    if (!prefix || prefixLen == 0) return {};
    const uint64_t limit = std::max<uint64_t>(maxDiskBytes, static_cast<uint64_t>(prefixLen));
    StreamWindow sw(prefix, prefixLen, limit, readAt);
    const uint8_t* data = prefix;
    const size_t size = prefixLen;

    if (hasProFormatParser(ext)) {
        auto pr = parseProFormatStreaming(ext, prefix, prefixLen, limit, readAt);
        if (pr.valid) return pr;
    }

    // Dispatch specialized structural parsers first.
    if (ext == "dvr-ms") return parseAsfBounded(data, size, 0, limit, toBoxReader(readAt));
    if (ext == "3mf") return parseZipFamily(data, size);
    if (ext == "mft") {
        if (size < 48 || std::memcmp(data, "FILE", 4) != 0) return {};
        const uint16_t usaOff = rd16le(data + 4);
        const uint32_t used = rd32le(data + 24);
        const uint32_t alloc = rd32le(data + 28);
        if (usaOff < 42 || usaOff >= 1024 || (alloc != 1024u && alloc != 4096u) ||
            used < 48u || used > alloc || size < alloc) return {};
        return {true, alloc, {}, 88};
    }
    if (ext == "djvu" || ext == "djv" || ext == "dff" || ext == "beam" ||
        ext == "iff" || ext == "lbm" || ext == "ilbm" || ext == "8svx" ||
        ext == "svx" || ext == "anim" || ext == "wav") {
        auto r = parseIffFamily(sw);
        if (r.valid) return r;
        if (ext == "wav") {
            auto r2 = parseRiff(data, size);
            if (r2.valid) return r2;
            auto r3 = parseRf64(data, size);
            if (r3.valid) return r3;
        }
    }
    if (ext == "w64") return parseW64(sw);
    if (ext == "plist") return parseBinaryPlist(sw);
    if (ext == "wasm") return parseWasm(sw);
    if (ext == "macho" || ext == "dylib") return parseMachO(sw);
    if (ext == "class") return parseJavaClassOrFat(sw);
    if (ext == "dex" || ext == "odex") return parseDex(sw);
    if (ext == "ar" || ext == "a" || ext == "lib" || ext == "deb" || ext == "udeb" || ext == "ipk")
        return parseAr(sw);
    if (ext == "cpio") return parseCpio(sw);
    if (ext == "rpm" || ext == "srpm") return parseRpm(sw);
    if (ext == "sqsh" || ext == "sqfs" || ext == "snap") return parseSquashFs(sw);
    if (ext == "cramfs") return parseCramFs(sw);
    if (ext == "wim" || ext == "swm" || ext == "esd") return parseWim(sw);
    if (ext == "chm" || ext == "its" || ext == "lit") return parseChmOrLit(sw);
    if (ext == "lnk") return parseLnk(sw);
    if (ext == "dmp" || ext == "mdmp" || ext == "hdmp") {
        auto r = parseMinidump(sw);
        if (r.valid) return r;
        if (size >= 8 && matchAt(data, size, 0, "PAGEDU64", 8)) {
            auto kr = parseProFormatStreaming("kdmp", prefix, prefixLen, limit, readAt);
            if (kr.valid) return kr;
        }
    }
    if (ext == "exr") return parseExr(sw);
    if (ext == "qoi") return parseQoi(sw);
    if (ext == "ktx" || ext == "ktx2") return parseKtx(sw);
    if (ext == "mrw") return parseMrw(sw);
    if (ext == "r3d") return parseR3d(sw);
    if (ext == "dwg") {
        auto r = parseDwg(sw);
        if (r.valid) return r;
    }
    if (ext == "fbx") {
        auto r = parseFbx(sw);
        if (r.valid) return r;
    }
    if (ext == "wad") return parseWad(sw);
    if (ext == "bsp") return parseBsp(sw);
    if (ext == "shp" || ext == "shx") return parseShapefile(sw);
    if (ext == "fit") return parseFit(sw);
    if (ext == "h5" || ext == "hdf5" || ext == "he5" || ext == "mat") {
        auto r = parseHdf5(sw);
        if (r.valid) return r;
    }
    if (ext == "grib" || ext == "grb" || ext == "grb2") return parseGrib(sw);
    if (ext == "sz" || ext == "snappy") return parseSnappy(sw);
    if (ext == "rm" || ext == "rmvb" || ext == "ra") return parseRealMedia(sw);
    if (ext == "snoop") return parseSnoop(sw);
    if (ext == "vgm" || ext == "vgz") return parseVgm(sw);
    if (ext == "spc") return parseSpc(sw);
    if (ext == "crx") return parseCrx(sw);
    if (ext == "wal") return parseSqliteWal(sw);
    if (ext == "tta") return parseTta(sw);
    if (ext == "parquet" || ext == "arrow" || ext == "avro") {
        auto r = parseColumnarData(sw);
        if (r.valid) return r;
    }
    if (ext == "uf2" || ext == "img" || ext == "iso" || ext == "cso" || ext == "e01" ||
        ext == "vdi" || ext == "vmdk" || ext == "qcow2" || ext == "vhdx") {
        auto r = parseVirtualOrFirmware(sw);
        if (r.valid) return r;
    }
    if (ext == "vhd") {
        // VHD carries 512B "conectix" header/footer.
        if (size >= 1024 && matchAt(data, size, 0, "conectix", 8)) {
            auto r = parseProFormatStreaming("avhd", prefix, prefixLen, limit, readAt);
            if (r.valid) { r.extension = "vhd"; return r; }
        }
    }

    // Container reuse for standard families (with streaming support!)
    if (size >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04) {
        auto r = parseZipFamily(data, size);
        if (r.valid) return r;
    }
    if (size >= 8 && data[0] == 0xD0 && data[1] == 0xCF && data[2] == 0x11 && data[3] == 0xE0) {
        auto r = parseOle2(data, size);
        if (r.valid) return r;
    }
    if (size >= 12 && matchAt(data, size, 0, "RIFF", 4)) {
        auto r = parseRiff(data, size);
        if (r.valid) return r;
    }
    if (size >= 8 && ((data[0] == 'I' && data[1] == 'I') || (data[0] == 'M' && data[1] == 'M'))) {
        auto r = parseTiff(data, size);
        if (r.valid) return r;
    }
    if (size >= 12 && matchAt(data, size, 4, "ftyp", 4)) {
        auto r = parseIsobmffBounded(data, size, 0, limit, toBoxReader(readAt));
        if (r.valid) return r;
    }
    if (size >= 4 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3) {
        auto r = parseMkvBounded(data, size, 0, limit, toBoxReader(readAt));
        if (r.valid) return r;
    }
    if (size >= 27 && matchAt(data, size, 0, "OggS", 4)) {
        auto r = parseOggBounded(data, size, 0, limit, toBoxReader(readAt));
        if (r.valid) return r;
    }
    if (size >= 16 && data[0] == 0x30 && data[1] == 0x26 && data[2] == 0xB2 && data[3] == 0x75) {
        auto r = parseAsfBounded(data, size, 0, limit, toBoxReader(readAt));
        if (r.valid) return r;
    }
    if (size >= 16 && matchAt(data, size, 0, "SQLite format 3\0", 16)) {
        auto r = parseSqliteDb(data, size);
        if (r.valid) return r;
    }
    if (size >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
        auto r = parseElf(data, size);
        if (r.valid) return r;
    }
    if (size >= 64 && data[0] == 'M' && data[1] == 'Z') {
        auto r = parsePe(data, size);
        if (r.valid) return r;
    }
    if (size >= 10 && data[0] == 0x1F && data[1] == 0x8B) {
        auto r = parseGzipStreaming(data, size, limit, readAt);
        if (r.valid) return r;
    }
    if (size >= 4 && rd32le(data) == 0xFD2FB528u) {
        auto r = parseZstdBounded(data, size, 0, limit, toBoxReader(readAt));
        if (r.valid) return r;
    }
    if (size >= 6 && matchAt(data, size, 0, "\xFD" "7zXZ\0", 6)) {
        auto r = parseXzStreaming(data, size, limit, readAt);
        if (r.valid) return r;
    }
    if (size >= 4 && matchAt(data, size, 0, "BZh", 3)) {
        auto r = parseBz2Streaming(data, size, limit, readAt);
        if (r.valid) return r;
    }
    if (size >= 12 && matchAt(data, size, 0, "\x00\x00\x00\x0C" "jP  ", 8)) {
        // JPEG 2000 box walk via StreamWindow
        uint64_t pos = 0;
        int boxes = 0;
        while (pos + 8 <= limit && boxes < 4096) {
            uint8_t bh[16];
            const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(16ull, limit - pos));
            if (want < 8 || !sw.read(pos, want, bh)) break;
            uint64_t blen = rd32be(bh);
            if (blen == 0) { pos = std::min<uint64_t>(limit, static_cast<uint64_t>(size)); ++boxes; break; }
            if (blen == 1) {
                if (want < 16) break;
                blen = rd64be(bh + 8);
            }
            if (blen < 8 || blen > limit - pos) break;
            pos += blen;
            ++boxes;
        }
        if (boxes >= 2) {
            StructuralParseResult r;
            r.valid = true;
            r.size = pos;
            r.extension = ext;
            r.confidence = 90;
            return r;
        }
    }
    return parseValidatedBinary(ext, sw);
}

StructuralParseResult parseExtendedFormat(const std::string& ext, const uint8_t* data, size_t size) {
    return parseExtendedFormatStreaming(ext, data, size, size, nullptr);
}

} // namespace carver
} // namespace byteback
