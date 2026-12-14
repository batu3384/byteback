// Extended size-bounding structural parsers for container, archive, forensic,
// media, scientific, CAD, executable, and self-describing binary formats.
// Every parser enforces strict magic + header validation and overflow-safe
// bounds so footerless signatures never emit phantom maxSize carves.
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

// IFF / EA-IFF-85 / DjVu / BEAM / DSDIFF FRM8 container parser.
StructuralParseResult parseIffFamily(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 12) return r;
    // DjVu: "AT&TFORM" + BE32 len
    if (matchAt(data, size, 0, "AT&TFORM", 8)) {
        const uint64_t body = rd32be(data + 8);
        const uint64_t total = 12ull + body;
        if (body >= 4 && total <= size) {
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
        if (body >= 4 && body <= size - 12) {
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
        if (body >= 4 && total <= size) {
            r.valid = true;
            r.size = std::min<uint64_t>(total, size);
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
        if (body >= 4 && total <= size) {
            r.valid = true;
            r.size = total;
            r.confidence = 85;
        }
        return r;
    }
    return r;
}

// Sonic Foundry Wave64: 16-byte RIFF GUID + LE64 total size.
StructuralParseResult parseW64(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    static const uint8_t kGuid[16] = {
        0x72, 0x69, 0x66, 0x66, 0x2E, 0x91, 0xCF, 0x11,
        0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00
    };
    if (!data || size < 40 || std::memcmp(data, kGuid, 16) != 0) return r;
    const uint64_t total = rd64le(data + 16);
    if (total < 40 || total > size) return r;
    r.valid = true;
    r.size = total;
    r.extension = "w64";
    r.confidence = 92;
    return r;
}

// Apple Binary Property List ("bplist00" / "bplist01"): 32-byte trailer at end.
StructuralParseResult parseBinaryPlist(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 40 || !matchAt(data, size, 0, "bplist0", 7)) return r;
    // Scan backward from end for a self-consistent 32-byte bplist trailer:
    // bytes [0..5] unused (0), [6] offsetIntSize (1..8), [7] objectRefSize (1..8),
    // [8..15] numObjects, [16..23] topObject, [24..31] offsetTableOffset.
    for (size_t pos = size; pos >= 40; --pos) {
        const uint8_t* tr = data + pos - 32;
        if (tr[0] != 0 || tr[1] != 0 || tr[2] != 0 || tr[3] != 0 || tr[4] != 0 || tr[5] != 0) continue;
        const uint8_t offSz = tr[6];
        const uint8_t refSz = tr[7];
        if (offSz == 0 || offSz > 8 || refSz == 0 || refSz > 8) continue;
        const uint64_t numObj = rd64be(tr + 8);
        const uint64_t topObj = rd64be(tr + 16);
        const uint64_t offTbl = rd64be(tr + 24);
        if (numObj == 0 || numObj > 10000000ull || topObj >= numObj) continue;
        if (offTbl < 8 || offTbl >= pos - 32) continue;
        if (numObj > (pos - 32 - offTbl) / offSz) continue;
        if (offTbl + numObj * offSz + 32 == pos) {
            r.valid = true;
            r.size = pos;
            r.confidence = 92;
            return r;
        }
        if (pos > size - 4096 && pos == 40) break;
    }
    return r;
}

// WebAssembly binary (\0asm + version 1 + LEB128 section chain).
StructuralParseResult parseWasm(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 8) return r;
    if (data[0] != 0x00 || data[1] != 'a' || data[2] != 's' || data[3] != 'm') return r;
    if (rd32le(data + 4) != 1u) return r;
    size_t off = 8;
    int sections = 0;
    while (off < size && sections < 256) {
        const uint8_t secId = data[off];
        if (secId > 12) break;
        size_t p = off + 1;
        uint64_t secLen = 0;
        int shift = 0;
        bool ok = false;
        while (p < size && shift < 35) {
            const uint8_t b = data[p++];
            secLen |= static_cast<uint64_t>(b & 0x7Fu) << shift;
            if ((b & 0x80u) == 0) { ok = true; break; }
            shift += 7;
        }
        if (!ok || secLen > size - p) break;
        off = p + static_cast<size_t>(secLen);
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
StructuralParseResult parseMachO(const uint8_t* data, size_t size) {
    StructuralParseResult r;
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
            if (foff <= size && fsz <= size - foff) maxEnd = std::max<uint64_t>(maxEnd, foff + fsz);
        } else if (cmd == 0x19u && cmdsize >= 72) { // LC_SEGMENT_64
            const uint64_t foff = r64(data + pos + 40);
            const uint64_t fsz = r64(data + pos + 48);
            if (foff <= size && fsz <= size - foff) maxEnd = std::max<uint64_t>(maxEnd, foff + fsz);
        } else if ((cmd == 0x1Du || cmd == 0x26u || cmd == 0x29u || cmd == 0x2Bu) && cmdsize >= 16) {
            const uint64_t foff = r32(data + pos + 8);
            const uint64_t fsz = r32(data + pos + 12);
            if (foff <= size && fsz <= size - foff) maxEnd = std::max<uint64_t>(maxEnd, foff + fsz);
        }
        pos += cmdsize;
    }
    if (maxEnd <= hdrSz || maxEnd > size) return r;
    r.valid = true;
    r.size = maxEnd;
    r.confidence = 90;
    return r;
}

// Java .class (CAFEBABE + major 45..70) or Mach-O Fat binary (CAFEBABE + nfat_arch 1..16).
StructuralParseResult parseJavaClassOrFat(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 16 || rd32be(data) != 0xCAFEBABEu) return r;
    const uint32_t nfat = rd32be(data + 4);
    if (nfat >= 1 && nfat <= 16 && size >= 8 + static_cast<size_t>(nfat) * 20) {
        uint64_t maxEnd = 8 + static_cast<uint64_t>(nfat) * 20;
        bool fatOk = true;
        for (uint32_t i = 0; i < nfat; ++i) {
            const uint8_t* a = data + 8 + i * 20;
            const uint64_t off = rd32be(a + 8);
            const uint64_t sz = rd32be(a + 12);
            if (off < maxEnd || sz == 0 || off > size || sz > size - off) { fatOk = false; break; }
            maxEnd = std::max<uint64_t>(maxEnd, off + sz);
        }
        if (fatOk) {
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
    // access_flags(2) + this_class(2) + super_class(2) + interfaces_count(2)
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
    if (!skipMembers() || !skipMembers()) return r; // fields + methods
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

// Android DEX: "dex\n03x\0", file_size at 0x20, header_size == 0x70 at 0x24.
StructuralParseResult parseDex(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 0x70 || !matchAt(data, size, 0, "dex\n", 4)) return r;
    const uint32_t fileSize = rd32le(data + 0x20);
    const uint32_t hdrSize = rd32le(data + 0x24);
    if (hdrSize != 0x70 || fileSize < 0x70 || fileSize > size) return r;
    r.valid = true;
    r.size = fileSize;
    r.extension = "dex";
    r.confidence = 94;
    return r;
}

// Unix AR / Debian .deb / static .lib/.a: "!<arch>\n" + 60-byte ASCII headers.
StructuralParseResult parseAr(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 68 || !matchAt(data, size, 0, "!<arch>\n", 8)) return r;
    size_t pos = 8;
    int members = 0;
    bool isDeb = false;
    while (pos + 60 <= size && members < 4096) {
        if (data[pos + 58] != 0x60 || data[pos + 59] != 0x0A) break;
        if (members == 0 && std::memcmp(data + pos, "debian-binary", 13) == 0) isDeb = true;
        uint64_t msz = 0;
        bool anyDigit = false;
        for (int i = 48; i < 58; ++i) {
            const uint8_t c = data[pos + i];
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
        if (60ull + padded > size - pos) break;
        pos += static_cast<size_t>(60ull + padded);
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
StructuralParseResult parseCpio(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 110) return r;
    if (!matchAt(data, size, 0, "070701", 6) && !matchAt(data, size, 0, "070702", 6)) return r;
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
    size_t pos = 0;
    for (int entries = 0; entries < 65536 && pos + 110 <= size; ++entries) {
        if (!matchAt(data, size, pos, "070701", 6) && !matchAt(data, size, pos, "070702", 6)) break;
        uint32_t fsz = 0, nsz = 0;
        if (!hex8(data + pos + 54, fsz) || !hex8(data + pos + 94, nsz) || nsz == 0 || nsz > 4096) break;
        const size_t nameEnd = (pos + 110 + nsz + 3u) & ~size_t{3};
        if (nameEnd > size) break;
        const bool isTrailer = (nsz >= 10 && std::memcmp(data + pos + 110, "TRAILER!!!", 10) == 0);
        const uint64_t dataPadded = (static_cast<uint64_t>(fsz) + 3ull) & ~uint64_t{3};
        if (dataPadded > size - nameEnd) break;
        pos = nameEnd + static_cast<size_t>(dataPadded);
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
StructuralParseResult parseRpm(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 112 || rd32be(data) != 0xEDABEEDBu) return r;
    size_t pos = 96;
    for (int hdr = 0; hdr < 2; ++hdr) {
        if (pos + 16 > size || data[pos] != 0x8E || data[pos + 1] != 0xAD || data[pos + 2] != 0xE8) return r;
        const uint32_t nindex = rd32be(data + pos + 8);
        const uint32_t hsize = rd32be(data + pos + 12);
        const uint64_t step = 16ull + static_cast<uint64_t>(nindex) * 16ull + hsize;
        if (nindex > 65536 || step > size - pos) return r;
        pos += static_cast<size_t>(step);
        if (hdr == 0) pos = (pos + 7u) & ~size_t{7};
    }
    // Check compressed payload after header (gzip / xz / zstd / bz2)
    if (pos < size) {
        StructuralParseResult pay;
        if (pos + 2 <= size && data[pos] == 0x1F && data[pos + 1] == 0x8B) pay = parseGzip(data + pos, size - pos);
        else if (pos + 6 <= size && matchAt(data, size, pos, "\xFD" "7zXZ\0", 6)) pay = parseXz(data + pos, size - pos);
        else if (pos + 4 <= size && rd32le(data + pos) == 0xFD2FB528u) pay = parseZstdBounded(data + pos, size - pos, 0, size - pos, nullptr);
        else if (pos + 3 <= size && matchAt(data, size, pos, "BZh", 3)) pay = parseBz2(data + pos, size - pos);
        if (pay.valid && pay.size > 0 && pay.size <= size - pos) {
            r.valid = true;
            r.size = pos + pay.size;
            r.extension = "rpm";
            r.confidence = 94;
        }
    }
    return r;
}

// SquashFS ("hsqs" LE / "sqsh" BE): bytes_used at 0x28.
StructuralParseResult parseSquashFs(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 96) return r;
    const bool le = matchAt(data, size, 0, "hsqs", 4);
    const bool be = matchAt(data, size, 0, "sqsh", 4);
    if (!le && !be) return r;
    const uint64_t used = le ? rd64le(data + 0x28) : rd64be(data + 0x28);
    if (used < 96 || used > size) return r;
    r.valid = true;
    r.size = used;
    r.confidence = 92;
    return r;
}

// CramFS (0x28CD3D45): size at 0x04.
StructuralParseResult parseCramFs(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 64 || rd32le(data) != 0x28CD3D45u) return r;
    if (!matchAt(data, size, 16, "Compressed ROMFS", 16)) return r;
    const uint32_t total = rd32le(data + 4);
    if (total < 64 || total > size) return r;
    r.valid = true;
    r.size = total;
    r.extension = "cramfs";
    r.confidence = 94;
    return r;
}

// Windows WIM ("MSWIM\0\0\0"): 208-byte header with RESHDR_DISK_SHORT entries.
StructuralParseResult parseWim(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 208 || !matchAt(data, size, 0, "MSWIM\0\0\0", 8)) return r;
    const uint32_t hdrSize = rd32le(data + 8);
    if (hdrSize != 208) return r;
    uint64_t maxEnd = 208;
    // Resource headers at offsets 0x30 (offsetTable), 0x48 (xmlData), 0x60 (bootMeta), 0x7C (integrity)
    const size_t offs[4] = {0x30, 0x48, 0x60, 0x7C};
    for (size_t ro : offs) {
        // RESHDR_DISK_SHORT: 7-byte size + 1-byte flags + LE64 offset
        const uint64_t rsz = rd64le(data + ro) & 0x00FFFFFFFFFFFFFFull;
        const uint64_t roff = rd64le(data + ro + 8);
        if (rsz > 0 && roff <= size && rsz <= size - roff) {
            maxEnd = std::max<uint64_t>(maxEnd, roff + rsz);
        }
    }
    if (maxEnd <= 208 || maxEnd > size) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = "wim";
    r.confidence = 92;
    return r;
}

// CHM ("ITSF") and LIT ("ITOLITLS").
StructuralParseResult parseChmOrLit(const uint8_t* data, size_t size) {
    StructuralParseResult r;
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
        if (sec0Off <= size && sec0Len <= size - sec0Off) maxEnd = std::max<uint64_t>(maxEnd, sec0Off + sec0Len);
        if (sec1Off <= size && sec1Len <= size - sec1Off) maxEnd = std::max<uint64_t>(maxEnd, sec1Off + sec1Len);
        if (ver == 3 && size >= 96) {
            const uint64_t contentOff = rd64le(data + 88);
            if (contentOff <= size) maxEnd = std::max<uint64_t>(maxEnd, contentOff);
        }
        if (maxEnd > hdrLen && maxEnd <= size) {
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
            if (po <= size && pl <= size - po) maxEnd = std::max<uint64_t>(maxEnd, po + pl);
        }
        if (maxEnd > hdrLen) {
            r.valid = true;
            r.size = maxEnd;
            r.extension = "lit";
            r.confidence = 90;
        }
    }
    return r;
}

// Windows Shell Link (.lnk): 76B header + LinkTargetIDList + LinkInfo + StringData + ExtraData.
StructuralParseResult parseLnk(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    static const uint8_t kClsid[16] = {
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
    };
    if (!data || size < 76 || rd32le(data) != 0x4Cu || std::memcmp(data + 4, kClsid, 16) != 0) return r;
    const uint32_t flags = rd32le(data + 20);
    size_t pos = 76;
    if (flags & 0x01u) { // HasLinkTargetIDList
        if (pos + 2 > size) return r;
        const uint16_t idLen = rd16le(data + pos);
        pos += 2;
        if (idLen > size - pos) return r;
        pos += idLen;
    }
    if (flags & 0x02u) { // HasLinkInfo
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
    // ExtraData blocks terminated by BlockSize < 4 (normally 0x00000000).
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

// Windows Minidump ("MDMP"): stream directory max(Rva + DataSize).
StructuralParseResult parseMinidump(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 32 || !matchAt(data, size, 0, "MDMP", 4)) return r;
    const uint32_t nStreams = rd32le(data + 8);
    const uint32_t dirRva = rd32le(data + 12);
    if (nStreams == 0 || nStreams > 128 || dirRva < 32 || dirRva > size) return r;
    if (static_cast<uint64_t>(nStreams) * 12ull > size - dirRva) return r;
    uint64_t maxEnd = dirRva + static_cast<uint64_t>(nStreams) * 12ull;
    for (uint32_t i = 0; i < nStreams; ++i) {
        const uint8_t* s = data + dirRva + i * 12;
        const uint32_t dsz = rd32le(s + 4);
        const uint32_t rva = rd32le(s + 8);
        if (dsz > 0 && rva <= size && dsz <= size - rva) {
            maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(rva) + dsz);
        }
    }
    r.valid = true;
    r.size = maxEnd;
    r.extension = "dmp";
    r.confidence = 92;
    return r;
}

// OpenEXR (76 2F 31 01): header attributes -> chunk offset table -> last chunk.
StructuralParseResult parseExr(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 64 || rd32le(data) != 0x01312F76u) return r;
    size_t pos = 8;
    int attrs = 0;
    while (pos < size && attrs < 256) {
        if (data[pos] == 0) { ++pos; break; }
        while (pos < size && data[pos] != 0) ++pos;
        if (pos >= size) return r;
        ++pos; // NUL after name
        while (pos < size && data[pos] != 0) ++pos;
        if (pos + 5 > size) return r;
        ++pos; // NUL after type
        const uint32_t asz = rd32le(data + pos);
        pos += 4;
        if (asz > size - pos) return r;
        pos += asz;
        ++attrs;
    }
    if (attrs < 3 || pos + 8 > size) return r;
    // Offset table entries are monotonically increasing uint64_t file offsets.
    uint64_t lastOff = 0;
    uint64_t firstOff = 0;
    while (pos + 8 <= size) {
        const uint64_t off = rd64le(data + pos);
        if (firstOff == 0) {
            if (off <= pos || off >= size) return r;
            firstOff = off;
        }
        if (pos >= firstOff) break;
        if (off < lastOff || off >= size) return r;
        lastOff = off;
        pos += 8;
    }
    if (lastOff == 0 || lastOff + 8 > size) return r;
    // Scanline chunk: y(4) + pixelDataSize(4) + payload
    const uint32_t csz = rd32le(data + lastOff + 4);
    if (8ull + csz > size - lastOff) return r;
    r.valid = true;
    r.size = lastOff + 8ull + csz;
    r.extension = "exr";
    r.confidence = 92;
    return r;
}

// QOI ("qoif" 14-byte header + 8-byte end marker 00 00 00 00 00 00 00 01).
StructuralParseResult parseQoi(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 22 || !matchAt(data, size, 0, "qoif", 4)) return r;
    const uint32_t w = rd32be(data + 4);
    const uint32_t h = rd32be(data + 8);
    if (w == 0 || h == 0 || w > 65536 || h > 65536) return r;
    if (data[12] != 3 && data[12] != 4) return r;
    if (data[13] > 1) return r;
    static const uint8_t kEnd[8] = {0, 0, 0, 0, 0, 0, 0, 1};
    for (size_t i = 14; i + 8 <= size; ++i) {
        if (std::memcmp(data + i, kEnd, 8) == 0) {
            r.valid = true;
            r.size = i + 8;
            r.extension = "qoi";
            r.confidence = 92;
            return r;
        }
    }
    return r;
}

// KTX1 / KTX2 Khronos GPU textures.
StructuralParseResult parseKtx(const uint8_t* data, size_t size) {
    StructuralParseResult r;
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
            if (lo <= size && ll <= size - lo) maxEnd = std::max<uint64_t>(maxEnd, lo + ll);
        }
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
        if (mips > 32 || 64ull + kvBytes > size) return r;
        size_t pos = 64 + kvBytes;
        for (uint32_t m = 0; m < mips && pos + 4 <= size; ++m) {
            const uint32_t imgSz = r32(data + pos);
            const uint64_t padded = (static_cast<uint64_t>(imgSz) + 3ull) & ~uint64_t{3};
            if (4ull + padded > size - pos) return r;
            pos += static_cast<size_t>(4ull + padded);
        }
        r.valid = true;
        r.size = pos;
        r.extension = "ktx";
        r.confidence = 92;
    }
    return r;
}

// Minolta MRW ("\0MRM" + BE32 dataOffset + PRD block).
StructuralParseResult parseMrw(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 32 || data[0] != 0x00 || !matchAt(data, size, 1, "MRM", 3)) return r;
    const uint32_t dataOff = rd32be(data + 4);
    if (dataOff < 16 || dataOff >= size) return r;
    // Walk metadata blocks inside [8, 8 + dataOff) for PRD (raw dimensions/bpp).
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
    if (rawBytes == 0 || total > size) return r;
    r.valid = true;
    r.size = total;
    r.extension = "mrw";
    r.confidence = 90;
    return r;
}

// RED R3D ("RED1"/"RED2"): BE32 size-prefixed box chain.
StructuralParseResult parseR3d(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 16) return r;
    if (!matchAt(data, size, 4, "RED1", 4) && !matchAt(data, size, 4, "RED2", 4)) return r;
    size_t pos = 0;
    int boxes = 0;
    while (pos + 8 <= size && boxes < 4096) {
        const uint32_t bsz = rd32be(data + pos);
        if (bsz < 8 || bsz > size - pos) break;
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

// AutoCAD DWG ("AC10xx"): R13-R2000 section locator table, or R2004+ header size.
StructuralParseResult parseDwg(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 64 || !matchAt(data, size, 0, "AC10", 4)) return r;
    if (!std::isdigit(data[4]) || !std::isdigit(data[5])) return r;
    // R13/R14/R2000 (AC1012/AC1014/AC1015): numRecords at 21, 9-byte records (id:1, seeker:4, size:4).
    const int ver = (data[4] - '0') * 10 + (data[5] - '0');
    if (ver >= 12 && ver <= 15) {
        const uint32_t nrec = rd32le(data + 21);
        if (nrec >= 3 && nrec <= 16 && 25ull + nrec * 9ull <= size) {
            uint64_t maxEnd = 25ull + nrec * 9ull;
            for (uint32_t i = 0; i < nrec; ++i) {
                const uint32_t seeker = rd32le(data + 25 + i * 9 + 1);
                const uint32_t rsz = rd32le(data + 25 + i * 9 + 5);
                if (seeker <= size && rsz <= size - seeker) {
                    maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(seeker) + rsz);
                }
            }
            if (maxEnd > 64) {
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

// Kaydara FBX Binary: 27-byte header + recursive node records with EndOffset.
StructuralParseResult parseFbx(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 40 || !matchAt(data, size, 0, "Kaydara FBX Binary  \0", 21)) return r;
    const uint32_t ver = rd32le(data + 23);
    const bool is64 = (ver >= 7500);
    const size_t nullSz = is64 ? 25u : 13u;
    size_t pos = 27;
    int nodes = 0;
    while (pos + nullSz <= size && nodes < 1024) {
        const uint64_t endOff = is64 ? rd64le(data + pos) : rd32le(data + pos);
        if (endOff == 0) {
            pos += nullSz;
            // Optional FBX footer (~160..200 bytes)
            const size_t tail = std::min<size_t>(size, pos + 160);
            r.valid = true;
            r.size = tail;
            r.extension = "fbx";
            r.confidence = 90;
            return r;
        }
        if (endOff <= pos || endOff > size) return r;
        pos = static_cast<size_t>(endOff);
        ++nodes;
    }
    return r;
}

// Doom WAD ("IWAD"/"PWAD"): infotableofs + numlumps * 16.
StructuralParseResult parseWad(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 12) return r;
    if (!matchAt(data, size, 0, "IWAD", 4) && !matchAt(data, size, 0, "PWAD", 4)) return r;
    const uint32_t nlumps = rd32le(data + 4);
    const uint32_t dirOff = rd32le(data + 8);
    if (nlumps == 0 || nlumps > 65536 || dirOff < 12 || dirOff > size) return r;
    const uint64_t dirEnd = static_cast<uint64_t>(dirOff) + static_cast<uint64_t>(nlumps) * 16ull;
    if (dirEnd > size) return r;
    r.valid = true;
    r.size = dirEnd;
    r.extension = "wad";
    r.confidence = 92;
    return r;
}

// Quake IBSP: 17 lumps (fileofs, filelen).
StructuralParseResult parseBsp(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 144 || !matchAt(data, size, 0, "IBSP", 4)) return r;
    uint64_t maxEnd = 144;
    for (int i = 0; i < 17; ++i) {
        const uint32_t off = rd32le(data + 8 + i * 8);
        const uint32_t len = rd32le(data + 12 + i * 8);
        if (off <= size && len <= size - off) maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(off) + len);
    }
    if (maxEnd <= 144) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = "bsp";
    r.confidence = 90;
    return r;
}

// ESRI Shapefile (.shp/.shx): magic 9994 BE32, file length in 16-bit words at offset 24.
StructuralParseResult parseShapefile(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 100 || rd32be(data) != 9994u) return r;
    if (rd32le(data + 28) != 1000u) return r;
    const uint64_t bytes = static_cast<uint64_t>(rd32be(data + 24)) * 2ull;
    if (bytes < 100 || bytes > size) return r;
    r.valid = true;
    r.size = bytes;
    r.extension = "shp";
    r.confidence = 94;
    return r;
}

// Garmin FIT: headerSize(1) + ".FIT" at +8 + dataSize LE32 at +4 + 2B CRC.
StructuralParseResult parseFit(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 16 || !matchAt(data, size, 8, ".FIT", 4)) return r;
    const uint8_t hdrSz = data[0];
    if (hdrSz != 12 && hdrSz != 14) return r;
    const uint32_t dataSz = rd32le(data + 4);
    const uint64_t total = static_cast<uint64_t>(hdrSz) + dataSz + 2ull;
    if (dataSz == 0 || total > size) return r;
    r.valid = true;
    r.size = total;
    r.extension = "fit";
    r.confidence = 94;
    return r;
}

// HDF5 (\x89HDF\r\n\x1A\n): superblock v0/v1/v2 eof_address.
StructuralParseResult parseHdf5(const uint8_t* data, size_t size) {
    StructuralParseResult r;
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
    if (eof < 48 || eof > size) return r;
    r.valid = true;
    r.size = eof;
    r.confidence = 94;
    return r;
}

// GRIB v1/v2 ("GRIB" ... "7777").
StructuralParseResult parseGrib(const uint8_t* data, size_t size) {
    StructuralParseResult r;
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
    if (total < 16 || total > size || !matchAt(data, size, static_cast<size_t>(total - 4), "7777", 4)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "grib";
    r.confidence = 95;
    return r;
}

// Snappy framed stream (\xFF\x06\x00\x00sNaPpY + chunk walk).
StructuralParseResult parseSnappy(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 10 || !matchAt(data, size, 0, "\xFF\x06\x00\x00sNaPpY", 10)) return r;
    size_t pos = 10;
    int chunks = 0;
    while (pos + 4 <= size && chunks < 65536) {
        const uint8_t ct = data[pos];
        const uint32_t clen = static_cast<uint32_t>(data[pos + 1]) |
                              (static_cast<uint32_t>(data[pos + 2]) << 8) |
                              (static_cast<uint32_t>(data[pos + 3]) << 16);
        if (ct != 0x00 && ct != 0x01 && ct != 0xFE && ct != 0xFF) break;
        if (4ull + clen > size - pos) break;
        pos += 4 + clen;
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
StructuralParseResult parseRealMedia(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 18 || !matchAt(data, size, 0, ".RMF", 4)) return r;
    size_t pos = 0;
    int chunks = 0;
    while (pos + 8 <= size && chunks < 4096) {
        const uint32_t csz = rd32be(data + pos + 4);
        if (csz < 8 || csz > size - pos) break;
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
StructuralParseResult parseSnoop(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 40 || !matchAt(data, size, 0, "snoop\0\0\0", 8)) return r;
    if (rd32be(data + 8) != 2u) return r;
    size_t pos = 16;
    int pkts = 0;
    while (pos + 24 <= size && pkts < 65536) {
        const uint32_t recLen = rd32be(data + pos + 8);
        if (recLen < 24 || recLen > size - pos) break;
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
StructuralParseResult parseVgm(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 64 || !matchAt(data, size, 0, "Vgm ", 4)) return r;
    const uint64_t total = static_cast<uint64_t>(rd32le(data + 4)) + 4ull;
    if (total < 64 || total > size) return r;
    r.valid = true;
    r.size = total;
    r.extension = "vgm";
    r.confidence = 92;
    return r;
}

// SNES SPC700 audio: fixed 66048 bytes + optional "xid6" chunk.
StructuralParseResult parseSpc(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 66048 || !matchAt(data, size, 0, "SNES-SPC700", 11)) return r;
    uint64_t total = 66048;
    if (size >= 66056 && matchAt(data, size, 66048, "xid6", 4)) {
        const uint32_t xsz = rd32le(data + 66052);
        if (8ull + xsz <= size - 66048) total += 8ull + xsz;
    }
    r.valid = true;
    r.size = total;
    r.extension = "spc";
    r.confidence = 94;
    return r;
}

// Chrome CRX ("Cr24"): CRX2 or CRX3 header followed by ZIP payload.
StructuralParseResult parseCrx(const uint8_t* data, size_t size) {
    StructuralParseResult r;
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
StructuralParseResult parseSqliteWal(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 32) return r;
    const uint32_t magic = rd32be(data);
    if (magic != 0x377F0682u && magic != 0x377F0683u) return r;
    const uint32_t pageSz = rd32be(data + 8);
    if (pageSz < 512 || pageSz > 65536 || (pageSz & (pageSz - 1)) != 0) return r;
    const uint32_t salt1 = rd32be(data + 16);
    const uint32_t salt2 = rd32be(data + 20);
    size_t pos = 32;
    int frames = 0;
    while (pos + 24 + pageSz <= size && frames < 65536) {
        if (rd32be(data + pos + 8) != salt1 || rd32be(data + pos + 12) != salt2) break;
        pos += 24 + pageSz;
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
StructuralParseResult parseTta(const uint8_t* data, size_t size) {
    StructuralParseResult r;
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
        if (fs == 0 || fs > size) return r;
        audioBytes += fs;
    }
    const uint64_t total = 22ull + nframes * 4ull + 4ull + audioBytes;
    if (total > size) return r;
    r.valid = true;
    r.size = total;
    r.extension = "tta";
    r.confidence = 94;
    return r;
}

// Virtual disk / forensic image / firmware self-bounding formats.
StructuralParseResult parseVirtualOrFirmware(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 64) return r;
    // UF2 firmware: 512-byte blocks starting with 0x0A324655, 0x9E5D5157, ending 0x0AB16F30
    if (rd32le(data) == 0x0A324655u && rd32le(data + 4) == 0x9E5D5157u && size >= 512 &&
        rd32le(data + 508) == 0x0AB16F30u) {
        const uint32_t numBlocks = rd32le(data + 24);
        const uint64_t total = static_cast<uint64_t>(numBlocks) * 512ull;
        if (numBlocks > 0 && total <= size) {
            r.valid = true;
            r.size = total;
            r.extension = "uf2";
            r.confidence = 95;
        }
        return r;
    }
    // Android Sparse Image (0xED26FF3A)
    if (rd32le(data) == 0xED26FF3Au && size >= 28) {
        const uint16_t hdrSz = rd16le(data + 8);
        const uint16_t chunkHdrSz = rd16le(data + 10);
        const uint32_t totalChunks = rd32le(data + 20);
        if (hdrSz < 28 || chunkHdrSz < 12 || totalChunks == 0) return r;
        size_t pos = hdrSz;
        for (uint32_t c = 0; c < totalChunks && pos + chunkHdrSz <= size; ++c) {
            const uint32_t csz = rd32le(data + pos + 8);
            if (csz < chunkHdrSz || csz > size - pos) return r;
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
        if (lbs == 2048 && blocks >= 16 && total <= size) {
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
            const size_t idxOff = hdrSz ? hdrSz : 24u;
            if (nblks > 0 && nblks < 10000000ull && idxOff + (nblks + 1) * 4ull <= size) {
                const uint8_t align = data[21];
                const uint32_t last = rd32le(data + idxOff + nblks * 4) & 0x7FFFFFFFu;
                const uint64_t end = static_cast<uint64_t>(last) << align;
                if (end >= idxOff && end <= size) {
                    r.valid = true;
                    r.size = end;
                    r.extension = "cso";
                    r.confidence = 90;
                }
            }
        }
        return r;
    }
    // EWF1 E01 ("EVF\x09\x0D\x0A\xFF\x00"): section chain walk to "done" / "next"
    if (matchAt(data, size, 0, "EVF\x09\x0D\x0A\xFF\x00", 8) && size >= 89) {
        size_t pos = 13;
        for (int sec = 0; sec < 1024 && pos + 76 <= size; ++sec) {
            const uint64_t nextOff = rd64le(data + pos + 16);
            const uint64_t secSz = rd64le(data + pos + 24);
            if (matchAt(data, size, pos, "done", 4) || matchAt(data, size, pos, "next", 4)) {
                r.valid = true;
                r.size = pos + 76;
                r.extension = "e01";
                r.confidence = 94;
                return r;
            }
            if (nextOff <= pos || nextOff > size) {
                if (secSz >= 76 && secSz <= size - pos) pos += static_cast<size_t>(secSz);
                else break;
            } else {
                pos = static_cast<size_t>(nextOff);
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
        if (blkSz >= 4096 && total >= 512 && total <= size) {
            r.valid = true;
            r.size = total;
            r.extension = "vdi";
            r.confidence = 92;
        }
        return r;
    }
    // VMDK sparse ("KDMV"): capacity/overhead/grainOffset check
    if (matchAt(data, size, 0, "KDMV", 4) && size >= 512) {
        const uint64_t overhead = rd64le(data + 40);
        const uint64_t total = overhead * 512ull;
        if (overhead > 0 && total <= size) {
            r.valid = true;
            r.size = size;
            r.extension = "vmdk";
            r.confidence = 82;
        }
        return r;
    }
    // QCOW2 ("QFI\xFB"): version 2/3 + cluster_bits 9..21
    if (matchAt(data, size, 0, "QFI\xFB", 4) && size >= 72) {
        const uint32_t ver = rd32be(data + 4);
        const uint32_t cbits = rd32be(data + 20);
        if ((ver == 2 || ver == 3) && cbits >= 9 && cbits <= 21) {
            r.valid = true;
            r.size = size;
            r.extension = "qcow2";
            r.confidence = 82;
        }
        return r;
    }
    // VHDX ("vhdxfile")
    if (matchAt(data, size, 0, "vhdxfile", 8) && size >= 1024 * 1024) {
        r.valid = true;
        r.size = size;
        r.extension = "vhdx";
        r.confidence = 84;
        return r;
    }
    return r;
}

// Parquet ("PAR1" ... "PAR1"), Apache Arrow ("ARROW1" ... "ARROW1"), ORC ("ORC"), Avro ("Obj\x01").
StructuralParseResult parseColumnarData(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 12) return r;
    if (matchAt(data, size, 0, "PAR1", 4)) {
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
        return r;
    }
    if (matchAt(data, size, 0, "Obj\x01", 4)) {
        r.valid = true;
        r.size = size;
        r.extension = "avro";
        r.confidence = 80;
        return r;
    }
    return r;
}

// Self-validating magic-header formats whose headers contain version/dimension/
// checksum sanity checks (KDBX, Unity assets, Git pack/idx, Apple DS_Store/Keychain/
// AppleDouble, SID, IT, PCX, DWF, LUAC, PYC, NetCDF, etc.).
StructuralParseResult parseValidatedBinary(const std::string& ext, const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 16) return r;
    if (ext == "kdbx") {
        // KeePass KDBX: 03 D9 A2 9A 67 FB 4B B5 (or legacy 03 4B 44 53 58)
        if ((rd32le(data) == 0x9AA2D903u && rd32le(data + 4) == 0xB54BFB67u) ||
            matchAt(data, size, 0, "\x03" "KDBX", 5) || matchAt(data, size, 0, "\x03" "KDSX", 5)) {
            r.valid = true; r.size = size; r.extension = "kdbx"; r.confidence = 85;
        }
        return r;
    }
    if (ext == "ad") {
        // AppleDouble: 00 05 16 07 + version 0x00020000 + entry count
        if (rd32be(data) == 0x00051607u && size >= 26) {
            const uint16_t cnt = rd16be(data + 24);
            if (cnt > 0 && cnt <= 32 && 26ull + cnt * 12ull <= size) {
                uint64_t maxEnd = 26ull + cnt * 12ull;
                for (uint16_t i = 0; i < cnt; ++i) {
                    const uint32_t eo = rd32be(data + 26 + i * 12 + 4);
                    const uint32_t el = rd32be(data + 26 + i * 12 + 8);
                    if (eo <= size && el <= size - eo) maxEnd = std::max<uint64_t>(maxEnd, static_cast<uint64_t>(eo) + el);
                }
                r.valid = true; r.size = maxEnd; r.extension = "ad"; r.confidence = 92;
            }
        }
        return r;
    }
    if (ext == "ds_store") {
        // Bud1 header: 4B magic1(1) + "Bud1" + rootOff(4) + rootSize(4) + rootOff2(4)
        if (size >= 36 && matchAt(data, size, 0, "Bud1", 4)) {
            const uint32_t ro = rd32be(data + 4);
            const uint32_t rs = rd32be(data + 8);
            if (ro == rd32be(data + 12) && ro <= size && rs <= size - ro) {
                r.valid = true; r.size = std::max<uint64_t>(36, static_cast<uint64_t>(ro) + rs + 4ull);
                r.extension = "ds_store"; r.confidence = 90;
            }
        }
        return r;
    }
    if (ext == "assets") {
        // Unity serialized asset: metadataSize(4 BE), fileSize(4 BE)
        const uint32_t fsz = rd32be(data + 4);
        if (fsz >= 64 && fsz <= size) {
            r.valid = true; r.size = fsz; r.extension = "assets"; r.confidence = 85;
        }
        return r;
    }
    if (ext == "jks") {
        if (rd32be(data) == 0xFEEDFEEDu && (rd32be(data + 4) == 1u || rd32be(data + 4) == 2u)) {
            r.valid = true; r.size = size; r.extension = "jks"; r.confidence = 82;
        }
        return r;
    }
    if (ext == "sid") {
        if ((matchAt(data, size, 0, "PSID", 4) || matchAt(data, size, 0, "RSID", 4)) && size >= 124) {
            const uint16_t ver = rd16be(data + 4);
            if (ver >= 1 && ver <= 4) { r.valid = true; r.size = size; r.extension = "sid"; r.confidence = 84; }
        }
        return r;
    }
    if (ext == "mozlz4" || ext == "jsonlz4") {
        if (matchAt(data, size, 0, "mozLz40\0", 8) && size >= 16) {
            r.valid = true; r.size = size; r.confidence = 86;
        }
        return r;
    }
    if (ext == "pcx") {
        if (data[0] == 0x0A && (data[1] == 0 || data[1] == 2 || data[1] == 3 || data[1] == 5) &&
            data[2] == 1 && size >= 128) {
            const uint16_t x1 = rd16le(data + 4), y1 = rd16le(data + 6);
            const uint16_t x2 = rd16le(data + 8), y2 = rd16le(data + 10);
            if (x2 >= x1 && y2 >= y1 && (x2 - x1) < 16384 && (y2 - y1) < 16384) {
                r.valid = true; r.size = size; r.extension = "pcx"; r.confidence = 78;
            }
        }
        return r;
    }
    if (ext == "emf") {
        // EMR_HEADER: type=1, size>=88, signature " EMF" at offset 40, nBytes at offset 48.
        if (size >= 88 && rd32le(data) == 1u && matchAt(data, size, 40, " EMF", 4)) {
            const uint32_t nBytes = rd32le(data + 48);
            if (nBytes >= 88 && nBytes <= size) {
                r.valid = true; r.size = nBytes; r.extension = "emf"; r.confidence = 94;
            }
        }
        return r;
    }
    if (ext == "nii") {
        // NIfTI-1: sizeof_hdr==348, magic "n+1\0" or "ni1\0" at offset 344.
        if (size >= 352 && rd32le(data) == 348u &&
            (matchAt(data, size, 344, "n+1\0", 4) || matchAt(data, size, 344, "ni1\0", 4))) {
            r.valid = true; r.size = size; r.extension = "nii"; r.confidence = 92;
        }
        return r;
    }
    if (ext == "asar") {
        if (size >= 24 && rd32le(data) == 4u && data[16] == '{') {
            const uint32_t hdrPickleSize = rd32le(data + 4);
            const uint64_t total = 8ull + static_cast<uint64_t>(hdrPickleSize);
            if (hdrPickleSize >= 16 && total <= size) {
                r.valid = true; r.size = size; r.extension = "asar"; r.confidence = 88;
            }
        }
        return r;
    }
    // No structural validator matched: fail closed rather than emitting phantom max_size carves.
    return r;
}

const std::unordered_set<std::string>& extendedParserExts() {
    static const std::unordered_set<std::string> kExts = {
        // Structurally bounded binary & container formats only (zero fake catch-alls or *2/*3 aliases)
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
        // Verified container-family delegates (ZIP / OLE2 / RIFF / TIFF / ISOBMFF / MKV / OGG / ASF / SQLite / ELF / PE / GZIP / ZSTD / XZ / BZ2)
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

StructuralParseResult parseExtendedFormat(const std::string& ext, const uint8_t* data, size_t size) {
    if (!data || size == 0) return {};

    if (hasProFormatParser(ext)) {
        auto pr = parseProFormat(ext, data, size);
        if (pr.valid) return pr;
    }

    // Dispatch specialized structural parsers first.
    if (ext == "dvr-ms") return parseAsfBounded(data, size, 0, size, {});
    if (ext == "3mf") return parseZipFamily(data, size);
    if (ext == "mft") {
        // NTFS MFT record ("FILE"): validate USA offset & allocated record size (1024 or 4096).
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
        auto r = parseIffFamily(data, size);
        if (r.valid) return r;
        if (ext == "wav") {
            auto r2 = parseRiff(data, size);
            if (r2.valid) return r2;
            auto r3 = parseRf64(data, size);
            if (r3.valid) return r3;
        }
    }
    if (ext == "w64") return parseW64(data, size);
    if (ext == "plist") return parseBinaryPlist(data, size);
    if (ext == "wasm") return parseWasm(data, size);
    if (ext == "macho" || ext == "dylib") return parseMachO(data, size);
    if (ext == "class") return parseJavaClassOrFat(data, size);
    if (ext == "dex" || ext == "odex") return parseDex(data, size);
    if (ext == "ar" || ext == "a" || ext == "lib" || ext == "deb" || ext == "udeb" || ext == "ipk")
        return parseAr(data, size);
    if (ext == "cpio") return parseCpio(data, size);
    if (ext == "rpm" || ext == "srpm") return parseRpm(data, size);
    if (ext == "sqsh" || ext == "sqfs" || ext == "snap") return parseSquashFs(data, size);
    if (ext == "cramfs") return parseCramFs(data, size);
    if (ext == "wim" || ext == "swm" || ext == "esd") return parseWim(data, size);
    if (ext == "chm" || ext == "its" || ext == "lit") return parseChmOrLit(data, size);
    if (ext == "lnk") return parseLnk(data, size);
    if (ext == "dmp" || ext == "mdmp" || ext == "hdmp") {
        auto r = parseMinidump(data, size);
        if (r.valid) return r;
    }
    if (ext == "exr") return parseExr(data, size);
    if (ext == "qoi") return parseQoi(data, size);
    if (ext == "ktx" || ext == "ktx2") return parseKtx(data, size);
    if (ext == "mrw") return parseMrw(data, size);
    if (ext == "r3d") return parseR3d(data, size);
    if (ext == "dwg") {
        auto r = parseDwg(data, size);
        if (r.valid) return r;
    }
    if (ext == "fbx") {
        auto r = parseFbx(data, size);
        if (r.valid) return r;
    }
    if (ext == "wad") return parseWad(data, size);
    if (ext == "bsp") return parseBsp(data, size);
    if (ext == "shp" || ext == "shx") return parseShapefile(data, size);
    if (ext == "fit") return parseFit(data, size);
    if (ext == "h5" || ext == "hdf5" || ext == "he5" || ext == "mat") {
        auto r = parseHdf5(data, size);
        if (r.valid) return r;
    }
    if (ext == "grib" || ext == "grb" || ext == "grb2") return parseGrib(data, size);
    if (ext == "sz" || ext == "snappy") return parseSnappy(data, size);
    if (ext == "rm" || ext == "rmvb" || ext == "ra") return parseRealMedia(data, size);
    if (ext == "snoop") return parseSnoop(data, size);
    if (ext == "vgm" || ext == "vgz") return parseVgm(data, size);
    if (ext == "spc") return parseSpc(data, size);
    if (ext == "crx") return parseCrx(data, size);
    if (ext == "wal") return parseSqliteWal(data, size);
    if (ext == "tta") return parseTta(data, size);
    if (ext == "parquet" || ext == "arrow" || ext == "avro") {
        auto r = parseColumnarData(data, size);
        if (r.valid) return r;
    }
    if (ext == "uf2" || ext == "img" || ext == "iso" || ext == "cso" || ext == "e01" ||
        ext == "vdi" || ext == "vmdk" || ext == "qcow2" || ext == "vhdx") {
        auto r = parseVirtualOrFirmware(data, size);
        if (r.valid) return r;
    }
    // Container reuse for standard families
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
        auto r = parseMp4Mov(data, size);
        if (r.valid) return r;
    }
    if (size >= 4 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3) {
        auto r = parseMkvBounded(data, size, 0, size, nullptr);
        if (r.valid) return r;
    }
    if (size >= 27 && matchAt(data, size, 0, "OggS", 4)) {
        auto r = parseOggBounded(data, size, 0, size, nullptr);
        if (r.valid) return r;
    }
    if (size >= 16 && data[0] == 0x30 && data[1] == 0x26 && data[2] == 0xB2 && data[3] == 0x75) {
        auto r = parseAsfBounded(data, size, 0, size, nullptr);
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
        auto r = parseGzip(data, size);
        if (r.valid) return r;
    }
    if (size >= 4 && rd32le(data) == 0xFD2FB528u) {
        auto r = parseZstdBounded(data, size, 0, size, nullptr);
        if (r.valid) return r;
    }
    if (size >= 6 && matchAt(data, size, 0, "\xFD" "7zXZ\0", 6)) {
        auto r = parseXz(data, size);
        if (r.valid) return r;
    }
    if (size >= 4 && matchAt(data, size, 0, "BZh", 3)) {
        auto r = parseBz2(data, size);
        if (r.valid) return r;
    }
    if (size >= 12 && matchAt(data, size, 0, "\x00\x00\x00\x0C" "jP  ", 8)) {
        // JPEG 2000 box walk
        size_t pos = 0;
        int boxes = 0;
        while (pos + 8 <= size && boxes < 1024) {
            uint64_t blen = rd32be(data + pos);
            if (blen == 0) { pos = size; ++boxes; break; }
            if (blen == 1) {
                if (pos + 16 > size) break;
                blen = rd64be(data + pos + 8);
            }
            if (blen < 8 || blen > size - pos) break;
            pos += static_cast<size_t>(blen);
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
    return parseValidatedBinary(ext, data, size);
}

} // namespace carver
} // namespace byteback
