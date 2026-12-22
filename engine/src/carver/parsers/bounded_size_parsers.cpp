// Size-bounding structural parsers for footer-less formats.
//
// CA-001 policy: a footer-less carve candidate may only be emitted when one
// of these parsers derives a real file end from its own structure. Anything
// unbounded would otherwise be emitted at the signature's maxSize — the
// phantom-record generator that flooded results.
#include "carver/structural_parsers.h"
#include "zlib.h"
#include <algorithm>
#include <cstring>
#include <cctype>
#include <vector>

namespace byteback {
namespace carver {

namespace {

// W2: real-disk fetch budget shared by the targeted parsers — a crafted
// stream must not turn a bounded walk into millions of sector reads.
constexpr uint64_t kFetchBudget = 65536;

// Fetch `len` bytes at absolute offset `abs`, serving from the probe window
// when possible, otherwise through the caller's readAt (budgeted).
bool fetchAt(const uint8_t* probe, size_t probeSize, uint64_t probeAbsOffset,
             const BoxHeaderReader& readAt, uint64_t& budget,
             uint64_t abs, uint32_t len, uint8_t* out) {
    if (abs >= probeAbsOffset && len <= probeSize && (abs - probeAbsOffset) <= probeSize - len) {
        std::memcpy(out, probe + static_cast<size_t>(abs - probeAbsOffset), len);
        return true;
    }
    if (budget == 0 || !readAt) return false;
    --budget;
    return readAt(abs, len, out);
}

uint16_t rd16(const uint8_t* p, bool le) {
    return le ? static_cast<uint16_t>(p[0] | (p[1] << 8))
              : static_cast<uint16_t>((p[0] << 8) | p[1]);
}
uint32_t rd32(const uint8_t* p, bool le) {
    if (le) return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
uint64_t rd64le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

} // namespace

// BigTIFF (variant magic 0x2B): same IFD walk as classic TIFF but with
// 8-byte offsets, an 8-byte entry count, 20-byte entries and an 8-byte
// inline-value threshold. Strip/Tile values may additionally use LONG8 (16).
namespace {

uint64_t rd64at(const uint8_t* p, bool le) {
    uint64_t v = 0;
    if (le) {
        for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    } else {
        for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    }
    return v;
}

StructuralParseResult parseBigTiff(const uint8_t* data, size_t size, bool le) {
    StructuralParseResult r;
    // bytesize-of-offsets must be 8, the reserved word 0.
    if (rd16(data + 4, le) != 8 || rd16(data + 6, le) != 0) return r;
    uint64_t end = 0;
    uint64_t ifd = rd64at(data + 8, le);
    int chain = 0;
    bool sawStrips = false;
    while (ifd != 0 && ifd <= size && size - ifd >= 8 && chain < 8) {
        const uint64_t count = rd64at(data + ifd, le);
        const uint64_t need = 8ull + 20ull * count + 8ull;
        if (count == 0 || count > 4096 || need > size - ifd) return r;
        end = std::max<uint64_t>(end, ifd + need);
        const uint8_t* ent = data + ifd + 8;
        for (uint64_t i = 0; i < count; ++i, ent += 20) {
            const uint16_t tag = rd16(ent, le);
            const uint16_t type = rd16(ent + 2, le);
            const uint64_t cnt = rd64at(ent + 4, le);
            const size_t vsz = (type == 3) ? 2u : (type == 4) ? 4u : (type == 16) ? 8u : 0u;
            if (vsz == 0) continue; // strips only ever use SHORT/LONG/LONG8
            if (tag != 273 && tag != 324 && tag != 279 && tag != 325) continue;
            if (cnt > 4096) return r;
            const uint64_t total = vsz * cnt;
            if (total > size) return r;
            const uint8_t* val = nullptr;
            if (total <= 8) {
                val = ent + 12;
            } else {
                const uint64_t valOff = rd64at(ent + 12, le);
                if (valOff > size || total > size - valOff) return r;
                val = data + valOff;
            }
            // Offset tags pair with the matching byte-count tag by index.
            if (tag == 273 || tag == 324) {
                // Locate the sibling byte-count entry in this IFD.
                uint64_t counts[4096];
                uint64_t ncounts = 0;
                const uint16_t countTag = (tag == 273) ? 279 : 325;
                const uint8_t* e2 = data + ifd + 8;
                for (uint64_t j = 0; j < count; ++j, e2 += 20) {
                    if (rd16(e2, le) != countTag) continue;
                    const uint16_t ty2 = rd16(e2 + 2, le);
                    const size_t vsz2 = (ty2 == 3) ? 2u : (ty2 == 4) ? 4u : (ty2 == 16) ? 8u : 0u;
                    if (vsz2 == 0) continue;
                    const uint64_t c2 = rd64at(e2 + 4, le);
                    if (c2 > 4096) continue;
                    const uint64_t total2 = vsz2 * c2;
                    if (total2 > size) continue;
                    const uint8_t* v2 = nullptr;
                    if (total2 <= 8) {
                        v2 = e2 + 12;
                    } else {
                        const uint64_t off2 = rd64at(e2 + 12, le);
                        if (off2 > size || total2 > size - off2) continue;
                        v2 = data + off2;
                    }
                    for (uint64_t k = 0; k < c2; ++k) {
                        counts[k] = (vsz2 == 2) ? rd16(v2 + 2 * k, le)
                                    : (vsz2 == 4) ? rd32(v2 + 4 * k, le)
                                                  : rd64at(v2 + 8 * k, le);
                    }
                    ncounts = c2;
                    break;
                }
                sawStrips = true;
                for (uint64_t k = 0; k < cnt && k < 4096; ++k) {
                    const uint64_t off = (vsz == 2) ? rd16(val + 2 * k, le)
                                         : (vsz == 4) ? rd32(val + 4 * k, le)
                                                      : rd64at(val + 8 * k, le);
                    const uint64_t len = k < ncounts ? counts[k] : 0;
                    if (off > (100ull << 30) || len > (100ull << 30)) return r;
                    end = std::max(end, off + len);
                }
            }
        }
        ifd = rd64at(data + ifd + 8 + 20ull * count, le);
        ++chain;
    }
    if (ifd != 0 && chain >= 8) return r;
    if (!sawStrips) return r;
    if (end < 16 || end > (100ull << 30)) return r;
    r.valid = true;
    r.size = end;
    r.confidence = 85;
    return r;
}

} // namespace

// TIFF: walk the IFD chain; the max StripOffsets[i]+StripByteCounts[i] is the
// true end for non-fragmented camera files (the dominant recovery case).
// CA-038: TIFF-variant camera RAWs share the exact IFD layout with a variant
// magic at 0 — Olympus ORF "IIRO"/"IIRS" and Panasonic RW2 "IIU\0" — so the
// walker accepts them too; only the RAW signatures dispatch here with those
// extensions.
StructuralParseResult parseTiff(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 8) return r;
    // BigTIFF: II/MM + 0x2B. The header alone is 16 bytes, so size < 16
    // cannot hold one.
    if ((data[0] == 0x49 && data[1] == 0x49 && data[2] == 0x2B && data[3] == 0x00) ||
        (data[0] == 0x4D && data[1] == 0x4D && data[2] == 0x00 && data[3] == 0x2B)) {
        if (size < 16) return r;
        return parseBigTiff(data, size, data[0] == 0x49);
    }
    const bool le = data[0] == 0x49 && data[1] == 0x49 &&
                    ((data[2] == 0x2A && data[3] == 0x00) ||
                     (data[2] == 0x52 && (data[3] == 0x4F || data[3] == 0x53)) ||
                     (data[2] == 0x55 && data[3] == 0x00));
    const bool be = data[0] == 0x4D && data[1] == 0x4D && data[2] == 0x00 && data[3] == 0x2A;
    if (!le && !be) return r;

    uint64_t end = 0;
    uint32_t ifd = rd32(data + 4, le);
    int chain = 0;
    bool sawStrips = false;
    bool dngVersion = false;
    std::string makeAscii;
    auto startsI = [](const std::string& s, const char* pfx) {
        const size_t n = std::strlen(pfx);
        if (s.size() < n) return false;
        for (size_t i = 0; i < n; ++i) {
            if (std::toupper(static_cast<unsigned char>(s[i])) !=
                std::toupper(static_cast<unsigned char>(pfx[i])))
                return false;
        }
        return true;
    };
    while (ifd != 0 && ifd + 2 <= size && chain < 8) {
        const uint16_t count = rd16(data + ifd, le);
        if (count == 0 || count > 4096 || ifd + 2 + 12ull * count + 4 > size) return r;
        end = std::max(end, static_cast<uint64_t>(ifd) + 2 + 12 * static_cast<uint64_t>(count) + 4);
        const uint8_t* ent = data + ifd + 2;
        for (uint16_t i = 0; i < count; ++i, ent += 12) {
            const uint16_t tag = rd16(ent, le);
            const uint16_t type = rd16(ent + 2, le);
            const uint32_t cnt = rd32(ent + 4, le);
            if (tag == 271 && type == 2 && cnt > 0 && cnt < 256) { // Make ASCII
                const uint8_t* val = (cnt <= 4) ? ent + 8 : data + rd32(ent + 8, le);
                if (val + cnt <= data + size) {
                    size_t n = 0;
                    while (n < cnt && val[n] != 0) ++n;
                    makeAscii.assign(reinterpret_cast<const char*>(val), n);
                }
            }
            if (tag == 0xC612 && type == 1 && cnt >= 4) dngVersion = true;
            if (type != 3 && type != 4) continue; // SHORT / LONG only for strips
            const size_t vsz = (type == 3) ? 2u : 4u;
            // TIFF 6.0: the value is stored inline in bytes 8..11 when it fits
            // in 4 bytes — for SHORT that means count <= 2, not count <= 1.
            const uint64_t total = vsz * 1ull * cnt;
            if (total > size) return r;
            const uint8_t* val = (total <= 4) ? ent + 8 : data + rd32(ent + 8, le);
            if (val + total > data + size) return r;
            auto valueAt = [&](uint32_t k) -> uint64_t {
                return (vsz == 2) ? rd16(val + 2 * k, le) : rd32(val + 4 * k, le);
            };
            if ((tag == 273 || tag == 324) && cnt > 0) { // StripOffsets / TileOffsets
                sawStrips = true;
                // Pair with StripByteCounts/TileByteCounts by index when present.
                uint64_t counts[4096];
                uint32_t ncounts = 0;
                for (uint16_t j = 0; j < count; ++j) {
                    const uint8_t* e2 = data + ifd + 2 + 12ull * j;
                    const uint16_t t2 = rd16(e2, le);
                    if (t2 != 279 && t2 != 325) continue;
                    const uint16_t ty2 = rd16(e2 + 2, le);
                    if (ty2 != 3 && ty2 != 4) continue;
                    const uint32_t c2 = rd32(e2 + 4, le);
                    if (c2 > 4096) continue;
                    const size_t vsz2 = (ty2 == 3) ? 2u : 4u;
                    const uint8_t* v2 = (vsz2 * 1ull * c2 <= 4) ? e2 + 8 : data + rd32(e2 + 8, le);
                    if (v2 + vsz2 * 1ull * c2 > data + size) continue;
                    for (uint32_t k = 0; k < c2; ++k)
                        counts[k] = (vsz2 == 2) ? rd16(v2 + 2 * k, le) : rd32(v2 + 4 * k, le);
                    ncounts = c2;
                }
                for (uint32_t k = 0; k < cnt && k < 4096; ++k) {
                    const uint64_t off = valueAt(k);
                    const uint64_t len = k < ncounts ? counts[k] : 0;
                    // Strip data in >1 MiB TIFF/RAW files legitimately begins past the
                    // probe window; only reject impossible (>100 GiB) offsets.
                    if (off > (100ull << 30) || len > (100ull << 30)) return r;
                    end = std::max(end, off + len);
                }
            }
        }
        const uint8_t* after = data + ifd + 2 + 12ull * count;
        ifd = rd32(after, le);
        ++chain;
    }
    if (ifd != 0 && chain >= 8) return r; // runaway chain in probe
    if (!sawStrips) return r;             // no strip extent -> unbounded -> not carveable
    if (end < 8 || end > (100ull << 30)) return r;

    r.valid = true;
    r.size = end;
    r.confidence = 85;
    if (startsI(makeAscii, "GoPro")) r.extension = "gpr";
    else if (dngVersion || startsI(makeAscii, "Adobe")) r.extension = "dng";
    else if (startsI(makeAscii, "Nikon")) r.extension = "nef";
    else if (startsI(makeAscii, "Sony")) r.extension = "arw";
    return r;
}

StructuralParseResult parseRiff(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 12) return r;
    if (!(data[0] == 'R' && data[1] == 'I' && data[2] == 'F' && data[3] == 'F')) return r;
    const uint64_t declared = rd32(data + 4, true) + 8ull; // size field excludes the 8-byte RIFF header
    if (declared < 12) return r;
    r.valid = true;
    r.size = declared;
    if (std::memcmp(data + 8, "WAVE", 4) == 0) r.extension = "wav";
    else if (std::memcmp(data + 8, "AVI ", 4) == 0) r.extension = "avi";
    else if (std::memcmp(data + 8, "WEBP", 4) == 0) r.extension = "webp";
    r.confidence = r.extension.empty() ? 65 : 80;
    return r;
}

StructuralParseResult parseRtfBounded(const uint8_t* prefix, size_t prefixLen,
                                      uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    if (!prefix || prefixLen < 6) return r;
    if (prefix[0] != '{' || prefix[1] != '\\' || prefix[2] != 'r' ||
        prefix[3] != 't' || prefix[4] != 'f') {
        return r;
    }
    const uint8_t c5 = prefix[5];
    if (!((c5 >= '0' && c5 <= '9') || c5 == '\\' || c5 == '{' || c5 == '}' ||
          c5 == ' ' || c5 == '\r' || c5 == '\n' || c5 == '\t')) {
        return r;
    }

    const uint64_t limit = std::min<uint64_t>(
        std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen)), 64ull << 20);
    StreamWindow sw(prefix, prefixLen, limit, readAt);

    int depth = 0;
    uint64_t pos = 0;
    uint64_t binSkip = 0;
    uint32_t nulRun = 0;
    // Escape parsing states across chunk boundaries:
    // 0 = normal, 1 = saw '\', 2 = saw "\b", 3 = saw "\bi", 4 = saw "\bin",
    // 5 = reading \bin decimal digits (optional leading '-')
    int escState = 0;
    bool binNeg = false;
    bool binHasDigit = false;
    uint64_t binVal = 0;

    std::vector<uint8_t> chunk(65536);
    while (pos < limit) {
        if (binSkip > 0) {
            if (binSkip > limit - pos) return r;
            pos += binSkip;
            binSkip = 0;
            nulRun = 0;
            if (pos >= limit) break;
        }
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(chunk.size()), limit - pos));
        if (take == 0 || !sw.read(pos, take, chunk.data())) break;

        for (uint32_t i = 0; i < take; ++i) {
            const uint8_t b = chunk[i];
            const uint64_t absPos = pos + i;

            if (binSkip > 0) {
                --binSkip;
                continue;
            }

            if (b == 0) {
                if (++nulRun >= 16) return r; // corrupt/binary slack
            } else {
                nulRun = 0;
            }

            if (escState != 0) {
                if (escState == 1) {
                    if (b == '\\' || b == '{' || b == '}') {
                        escState = 0; // literal escaped brace or backslash
                        continue;
                    }
                    if (b == 'b') {
                        escState = 2;
                        continue;
                    }
                    escState = 0;
                    // Fall through only if b is unescaped delimiter? No, control symbol consumed.
                    continue;
                } else if (escState == 2) {
                    if (b == 'i') { escState = 3; continue; }
                    escState = 0;
                } else if (escState == 3) {
                    if (b == 'n') {
                        escState = 4;
                        binNeg = false;
                        binHasDigit = false;
                        binVal = 0;
                        continue;
                    }
                    escState = 0;
                } else if (escState == 4) {
                    if (b == '-') {
                        binNeg = true;
                        escState = 5;
                        continue;
                    }
                    if (b >= '0' && b <= '9') {
                        binHasDigit = true;
                        binVal = static_cast<uint64_t>(b - '0');
                        escState = 5;
                        continue;
                    }
                    escState = 0;
                } else if (escState == 5) {
                    if (b >= '0' && b <= '9') {
                        binHasDigit = true;
                        if (binVal <= (limit >> 3)) binVal = binVal * 10ull + static_cast<uint64_t>(b - '0');
                        continue;
                    }
                    escState = 0;
                    if (binHasDigit && !binNeg && binVal > 0) {
                        // A single space delimiter after \binN is consumed before the N raw bytes;
                        // any other delimiter byte IS the first byte of the binary payload.
                        if (b == ' ') {
                            binSkip = binVal;
                            continue;
                        }
                        binSkip = binVal - 1;
                        continue;
                    }
                    // Otherwise fall through to process `b` normally (e.g. '{', '}', '\\').
                }
            }

            if (b == '\\') {
                escState = 1;
            } else if (b == '{') {
                if (++depth > 4096) return r;
            } else if (b == '}') {
                --depth;
                if (depth < 0) return r;
                if (depth == 0) {
                    if (absPos < 6) return r;
                    r.valid = true;
                    r.size = absPos + 1;
                    r.extension = "rtf";
                    r.confidence = 92;
                    return r;
                }
            }
        }
        pos += take;
    }
    return r;
}

StructuralParseResult parseRtf(const uint8_t* data, size_t size) {
    return parseRtfBounded(data, size, size, nullptr);
}

StructuralParseResult parseMpegTsStreaming(const uint8_t* prefix, size_t prefixLen,
                                           uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 4 * 188 || limit < 4 * 188) return r;
    StreamWindow sw(prefix, prefixLen, limit, readAt);

    for (uint32_t stride : {188u, 192u}) {
        const uint64_t off = (stride == 192u) ? 4ull : 0ull;
        if (off + 4 > prefixLen || prefix[off] != 0x47) continue;
        // Quick prefix sanity: require >= 4 valid sync packets in prefix before streaming.
        uint64_t packets = 0;
        uint32_t bad = 0;
        uint64_t pos = off;
        while (pos + 188 <= limit) {
            uint8_t sync = 0;
            if (!sw.read(pos, 1, &sync)) break;
            if (sync == 0x47) {
                ++packets;
                bad = 0;
            } else if (++bad >= 3) {
                break;
            }
            pos += stride;
            if (packets >= (4ull << 30) / stride) break;
        }
        if (packets >= 4) {
            r.valid = true;
            r.size = packets * stride;
            r.confidence = 65;
            return r;
        }
    }
    return r;
}

StructuralParseResult parseMpegTs(const uint8_t* data, size_t size) {
    return parseMpegTsStreaming(data, size, size, nullptr);
}

StructuralParseResult parseSevenZip(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    static const uint8_t kMagic[6] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};
    if (!data || size < 32 || memcmp(data, kMagic, 6) != 0) return r;
    const uint64_t nho = rd64le(data + 12);
    const uint64_t nhs = rd64le(data + 20);
    if (nhs == 0 || nho > (64ull << 30) || nhs > (64ull << 30) - nho) return r;
    r.valid = true;
    r.size = 32 + nho + nhs;
    r.confidence = 70;
    return r;
}

StructuralParseResult parseCab(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 24) return r;
    if (!(data[0] == 'M' && data[1] == 'S' && data[2] == 'C' && data[3] == 'F')) return r;
    const uint64_t declared = rd32(data + 8, true);
    if (declared < 24) return r;
    r.valid = true;
    r.size = declared;
    r.confidence = 70;
    return r;
}

// X3F ("FOVb"): last 4 bytes are a little-endian pointer to SECd
// (kalpanika/x3f x3f_new_from_file). Bound = directory + entries + pointer.
// Targeted readAt fetches the tail when the probe is only the header.
StructuralParseResult parseX3fBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    if (!probe || probeSize < 4 || maxBytes < 8) return r;
    if (std::memcmp(probe, "FOVb", 4) != 0) return r;

    uint64_t budget = kFetchBudget;

    auto loadRel = [&](uint64_t rel, uint32_t len, uint8_t* out) -> bool {
        if (rel + len > maxBytes) return false;
        return fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                       probeAbsOffset + rel, len, out);
    };

    auto tryDir = [&](uint32_t dirOff) -> bool {
        if (dirOff < 32 || static_cast<uint64_t>(dirOff) + 12 > maxBytes) return false;
        uint8_t sh[12];
        if (!loadRel(dirOff, 12, sh)) return false;
        if (std::memcmp(sh, "SECd", 4) != 0) return false;
        const uint32_t count = rd32(sh + 8, true);
        if (count == 0 || count > 256) return false;
        const uint64_t entriesOff = static_cast<uint64_t>(dirOff) + 12;
        const uint64_t entriesBytes = static_cast<uint64_t>(count) * 12;
        if (entriesOff + entriesBytes + 4 > maxBytes) return false;
        std::vector<uint8_t> ents(static_cast<size_t>(entriesBytes));
        if (!loadRel(entriesOff, static_cast<uint32_t>(entriesBytes), ents.data())) return false;
        const uint64_t bound = entriesOff + entriesBytes + 4;
        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t off = rd32(ents.data() + i * 12, true);
            const uint32_t sz = rd32(ents.data() + i * 12 + 4, true);
            if (sz > bound || static_cast<uint64_t>(off) + sz > bound) return false;
        }
        uint8_t tail[4];
        if (!loadRel(bound - 4, 4, tail)) return false;
        if (rd32(tail, true) != dirOff) return false;
        r.valid = true;
        r.size = bound;
        r.extension = "x3f";
        r.confidence = 70;
        return true;
    };

    auto tryPtrAt = [&](uint64_t rel) -> bool {
        if (rel + 4 > maxBytes) return false;
        uint8_t p[4];
        if (!loadRel(rel, 4, p)) return false;
        return tryDir(rd32(p, true));
    };

    if (tryPtrAt(maxBytes - 4)) return r;
    if (probeSize >= 4 && probeSize != maxBytes && tryPtrAt(probeSize - 4)) return r;
    // Small X3F fully inside a larger probe: find SECd then verify tail pointer.
    const uint8_t secd[4] = {'S', 'E', 'C', 'd'};
    for (size_t i = 32; i + 12 <= probeSize; ++i) {
        if (std::memcmp(probe + i, secd, 4) == 0 && tryDir(static_cast<uint32_t>(i))) return r;
    }
    return r;
}

namespace {

// EBML variable-length integer: leading zero bits give the length; all value
// bits set means "unknown size" (unboundable). Returns false on truncation.
bool readEbmlVint(const uint8_t* p, uint32_t avail, uint64_t& value, uint32_t& len, bool& unknown) {
    unknown = false;
    if (avail == 0 || p[0] == 0) return false;
    uint32_t length = 1;
    while (length <= 8 && !(p[0] & (0x80u >> (length - 1)))) ++length;
    if (length > 8 || length > avail) return false;
    value = p[0] & (0xFFu >> length);
    for (uint32_t i = 1; i < length; ++i) value = (value << 8) | p[i];
    const uint64_t allBits = (1ull << (7 * length)) - 1;
    unknown = (value == allBits);
    len = length;
    return true;
}

} // namespace

// Matroska/WebM: the Segment element's vint size bounds the whole file from
// the first ~30 bytes, so even a multi-GB movie bounds from the 1MB probe.
StructuralParseResult parseMkvBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    uint8_t hdr[16];
    if (!probe || probeSize < 8) return r;
    uint64_t budget = kFetchBudget;
    if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset, 12, hdr)) return r;
    static const uint8_t kEbml[4] = {0x1A, 0x45, 0xDF, 0xA3};
    if (std::memcmp(hdr, kEbml, 4) != 0) return r;

    uint64_t hdrSize = 0;
    uint32_t hdrLen = 0;
    bool unknown = false;
    if (!readEbmlVint(hdr + 4, 8, hdrSize, hdrLen, unknown) || unknown) return r;

    // Segment ID follows the whole EBML header element: ID + vint + payload.
    const uint64_t segIdOff = 4 + hdrLen + hdrSize;
    uint8_t seg[16];
    if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + segIdOff, 12, seg)) return r;
    static const uint8_t kSegment[4] = {0x18, 0x53, 0x80, 0x67};
    if (std::memcmp(seg, kSegment, 4) != 0) return r;

    uint64_t segSize = 0;
    uint32_t segLen = 0;
    if (!readEbmlVint(seg + 4, 8, segSize, segLen, unknown) || unknown || segSize == 0) return r;

    const uint64_t total = segIdOff + 4 + segLen + segSize;
    if (total > maxBytes) return r;
    r.valid = true;
    r.size = total;
    r.confidence = 80;
    return r;
}

// OGG page CRC: poly 0x04c11db7, init 0, unreflected, no final xor.
uint32_t oggCrc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]) << 24;
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 0x80000000u) ? ((crc << 1) ^ 0x04c11db7u) : (crc << 1);
        }
    }
    return crc;
}

// OGG: walk pages until the EOS flag or a broken capture. Every page's CRC
// is verified — junk after a magic must not validate as a "page walk".
// W2: at most three bulk fetches per page (header, lacing, body in separate
// exact-size reads) under a global fetch budget — per-byte lacing reads
// turned a large stream into millions of sector reads. NB: the header and
// lacing are fetched separately so a valid page flush against the image end
// never needs an overfetch past the end (past-end reads fail on raw/physical
// backends and would drop the trailing page).
StructuralParseResult parseOggBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    if (!probe || probeSize < 27) return r;

    uint64_t budget = kFetchBudget;
    std::vector<uint8_t> page;
    page.reserve(27 + 255 + 65025);
    uint64_t off = 0;
    uint64_t end = 0;
    while (off + 27 <= maxBytes) {
        // Header, then lacing table, in exact-size fetches.
        uint8_t head[27 + 255];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                     probeAbsOffset + off, 27, head)) break;
        const uint8_t* hdr = head;
        if (std::memcmp(hdr, "OggS", 4) != 0) break; // slack or garbage after the stream
        if (hdr[4] != 0) break;                      // stream structure version
        if (hdr[5] & 0xF8) break;                    // reserved flag bits set
        const uint32_t nseg = hdr[26];
        if (nseg == 0) break;
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                     probeAbsOffset + off + 27, nseg, head + 27)) break;
        uint64_t body = 0;
        for (uint32_t i = 0; i < nseg; ++i) body += head[27 + i];
        const uint64_t pageLen = 27 + nseg + body;
        if (off + pageLen > maxBytes) break;

        // CRC covers header + lacing + payload with the checksum zeroed.
        page.assign(head, head + 27 + nseg);
        if (body > 0) {
            page.resize(static_cast<size_t>(pageLen));
            if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                         probeAbsOffset + off + 27 + nseg, static_cast<uint32_t>(body),
                         page.data() + 27 + nseg)) break;
        }
        std::memset(page.data() + 22, 0, 4);
        if (oggCrc32(page.data(), static_cast<size_t>(pageLen)) != rd32(hdr + 22, true)) {
            break; // checksum mismatch: not a real OGG page
        }
        off += pageLen;
        end = off;
        if (hdr[5] & 0x04) break; // EOS page: stream ends here
    }
    if (end < 28) return r;
    r.valid = true;
    r.size = end;
    r.confidence = 80;
    return r;
}

namespace {

// MPEG audio frame header tables (ISO/IEC 11172-3 / 13818-3).
struct Mp3FrameInfo {
    uint32_t frameLen;
    uint8_t version;  // 3=MPEG1, 2=MPEG2, 0=MPEG2.5
    uint8_t layer;    // 3=L1... 1=L3
    uint8_t sampIdx;
};

// Returns false unless the 4 bytes are a plausible MPEG audio frame header.
bool parseMp3Header(const uint8_t* h, Mp3FrameInfo& out) {
    if (h[0] != 0xFF || (h[1] & 0xE0) != 0xE0) return false; // sync
    const uint8_t version = (h[1] >> 3) & 3;
    const uint8_t layer = (h[1] >> 1) & 3;
    if (version == 1 || layer == 0) return false; // reserved
    const uint8_t bitrateIdx = h[2] >> 4;
    const uint8_t sampIdx = (h[2] >> 2) & 3;
    const uint8_t padding = (h[2] >> 1) & 1;
    if (bitrateIdx == 0 || bitrateIdx == 15 || sampIdx == 3) return false;

    static const uint16_t kSampling[4][4] = {
        {11025, 12000, 8000, 0},  // MPEG2.5
        {0, 0, 0, 0},             // reserved
        {22050, 24000, 16000, 0}, // MPEG2
        {44100, 48000, 32000, 0}, // MPEG1
    };
    // kbps tables; idx 0 and 15 are invalid.
    static const uint16_t kBitrateMpeg1[4][16] = {
        {}, // reserved layer
        {0,32,40,48,56,64,80,96,112,128,160,192,224,256,320,0},  // L3
        {0,32,48,56,64,80,96,112,128,160,192,224,256,320,384,0}, // L2
        {0,32,64,96,128,160,192,224,256,288,320,352,384,416,448,0}, // L1
    };
    static const uint16_t kBitrateMpeg2[4][16] = {
        {}, // reserved
        {0,8,16,24,32,40,48,56,64,80,96,112,128,144,160,0},      // L3
        {0,8,16,24,32,40,48,56,64,80,96,112,128,144,160,0},      // L2
        {0,32,48,56,64,80,96,112,128,144,160,176,192,224,256,0}, // L1
    };
    const uint16_t bitrate = (version == 3) ? kBitrateMpeg1[layer][bitrateIdx]
                                            : kBitrateMpeg2[layer][bitrateIdx];
    const uint16_t sampling = kSampling[version][sampIdx];
    if (bitrate == 0 || sampling == 0) return false;

    // Samples per frame via the standard length formulas:
    //   L1: (12*bit*1000/samp + pad) * 4
    //   L2 (all): 144*bit*1000/samp + pad ; L3 MPEG1: 144..., MPEG2/2.5: 72...
    uint64_t n;
    if (layer == 3) { // Layer I
        n = 12ull * bitrate * 1000 / sampling;
        out.frameLen = static_cast<uint32_t>(n + padding) * 4;
    } else {
        n = (layer == 2 || version == 3) ? 144ull : 72ull;
        out.frameLen = static_cast<uint32_t>(n * bitrate * 1000 / sampling + padding);
    }
    out.version = version;
    out.layer = layer;
    out.sampIdx = sampIdx;
    if (out.frameLen < 24 || out.frameLen > 2048) return false;
    return true;
}

} // namespace

StructuralParseResult parseMp3Bounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    if (!probe || probeSize < 16) return r;
    uint64_t budget = kFetchBudget;

    uint64_t off = 0;
    // Skip ID3v2: 'ID3' + ver/rev + flags + 4 syncsafe size bytes (+footer).
    uint8_t hdr[10];
    if (probe[0] == 'I' && probe[1] == 'D' && probe[2] == '3' && probeSize >= 10) {
        std::memcpy(hdr, probe, 10);
        const uint64_t tagSize = (static_cast<uint64_t>(hdr[6] & 0x7F) << 21) |
                                 (static_cast<uint64_t>(hdr[7] & 0x7F) << 14) |
                                 (static_cast<uint64_t>(hdr[8] & 0x7F) << 7) |
                                 static_cast<uint64_t>(hdr[9] & 0x7F);
        off = 10 + tagSize + ((hdr[5] & 0x10) ? 10 : 0);
        if (off + 4 > maxBytes) return r;
        // Reload bytes at the frame start if the tag ran past the probe.
        uint8_t tmp[4];
        if (off + 4 <= probeSize) {
            std::memcpy(tmp, probe + off, 4);
        } else if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                            probeAbsOffset + off, 4, tmp)) {
            return r;
        }
        if (tmp[0] != 0xFF || (tmp[1] & 0xE0) != 0xE0) return r;
    }

    // Require a consistent run before accepting the walk.
    Mp3FrameInfo first{};
    uint64_t pos = off;
    int consistent = 0;
    for (int i = 0; i < 4; ++i) {
        if (pos + 4 > maxBytes) break;
        uint8_t h[4];
        if (pos + 4 <= probeSize) {
            std::memcpy(h, probe + pos, 4);
        } else if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                            probeAbsOffset + pos, 4, h)) {
            break;
        }
        Mp3FrameInfo fi{};
        if (!parseMp3Header(h, fi)) break;
        if (consistent == 0) first = fi;
        else if (fi.version != first.version || fi.layer != first.layer ||
                 fi.sampIdx != first.sampIdx) break;
        pos += fi.frameLen;
        ++consistent;
    }
    if (consistent < 4) return r;

    // Walk the rest of the stream.
    int frames = consistent;
    while (pos + 4 <= maxBytes) {
        uint8_t h[4];
        if (pos + 4 <= probeSize) {
            std::memcpy(h, probe + pos, 4);
        } else if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                            probeAbsOffset + pos, 4, h)) {
            break;
        }
        Mp3FrameInfo fi{};
        if (!parseMp3Header(h, fi) || fi.version != first.version ||
            fi.layer != first.layer || fi.sampIdx != first.sampIdx ||
            fi.frameLen > maxBytes - pos) {
            break;
        }
        pos += fi.frameLen;
        ++frames;
    }

    // ~20 frames at 128 kbps is ~0.6 s of audio — below that, a chain of
    // coincidental headers is too cheap for an attacker to be worth keeping.
    if (frames < 20 || pos < 4) return r;
    r.valid = true;
    r.size = pos;
    r.confidence = 85;
    return r;
}

namespace {

uint64_t rd64be(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

bool readRarVint(const uint8_t* p, size_t avail, uint64_t& val, size_t& used) {
    val = 0;
    used = 0;
    for (size_t i = 0; i < avail && i < 10; ++i) {
        val |= static_cast<uint64_t>(p[i] & 0x7Fu) << (7 * i);
        used = i + 1;
        if ((p[i] & 0x80u) == 0) return true;
    }
    return false;
}

bool ole2EntryNameEquals(const uint8_t* entry, const char* ascii) {
    const uint16_t nameLen = rd16(entry + 64, true);
    const size_t wantLen = std::strlen(ascii);
    if (nameLen < (wantLen + 1) * 2 || nameLen > 64) return false;
    for (size_t i = 0; i < wantLen; ++i) {
        if (entry[i * 2] != static_cast<uint8_t>(ascii[i]) || entry[i * 2 + 1] != 0) return false;
    }
    return entry[wantLen * 2] == 0 && entry[wantLen * 2 + 1] == 0;
}

bool ole2EntryNameStartsWith(const uint8_t* entry, const char* ascii) {
    const uint16_t nameLen = rd16(entry + 64, true);
    const size_t wantLen = std::strlen(ascii);
    if (nameLen < wantLen * 2 || nameLen > 64) return false;
    for (size_t i = 0; i < wantLen; ++i) {
        if (entry[i * 2] != static_cast<uint8_t>(ascii[i]) || entry[i * 2 + 1] != 0) return false;
    }
    return true;
}

} // namespace

StructuralParseResult parseOle2(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    static const uint8_t kOle2[8] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1};
    if (!data || size < 512 || std::memcmp(data, kOle2, 8) != 0) return r;
    if (rd16(data + 28, true) != 0xFFFEu) return r;
    const uint16_t secShift = rd16(data + 30, true);
    if (secShift != 9 && secShift != 12) return r;
    const uint64_t secSize = 1ull << secShift;
    if (size < secSize) return r;

    const uint32_t numFatSectors = rd32(data + 44, true);
    const uint32_t firstDirSec = rd32(data + 48, true);
    if (numFatSectors == 0 || numFatSectors > 65536) return r;

    constexpr uint32_t kFreeSect = 0xFFFFFFFFu;
    constexpr uint32_t kMaxRegSect = 0xFFFFFFFAu;
    uint64_t maxSec = 0;
    const uint32_t entriesPerFat = static_cast<uint32_t>(secSize / 4);
    uint32_t difatCount = std::min<uint32_t>(numFatSectors, 109u);
    bool sawValidFat = false;
    for (uint32_t i = 0; i < difatCount; ++i) {
        const uint32_t fatSec = rd32(data + 76 + static_cast<size_t>(i) * 4, true);
        if (fatSec > kMaxRegSect) continue;
        sawValidFat = true;
        maxSec = std::max<uint64_t>(maxSec, fatSec);
        const uint64_t fatOff = (static_cast<uint64_t>(fatSec) + 1) * secSize;
        if (fatOff + secSize <= size) {
            for (uint32_t j = 0; j < entriesPerFat; ++j) {
                const uint32_t v = rd32(data + fatOff + static_cast<size_t>(j) * 4, true);
                if (v != kFreeSect) {
                    maxSec = std::max<uint64_t>(maxSec, static_cast<uint64_t>(i) * entriesPerFat + j);
                }
            }
        }
    }
    if (!sawValidFat) return r;
    if (firstDirSec <= kMaxRegSect) {
        maxSec = std::max<uint64_t>(maxSec, firstDirSec);
        // Inspect first directory sector (and up to 7 adjacent) for Office subtype.
        const uint64_t dirOff = (static_cast<uint64_t>(firstDirSec) + 1) * secSize;
        if (dirOff + secSize <= size) {
            const size_t nEnt = static_cast<size_t>(secSize / 128);
            for (size_t e = 0; e < nEnt; ++e) {
                const uint8_t* ent = data + dirOff + e * 128;
                const uint8_t objType = ent[66];
                if (objType != 1 && objType != 2 && objType != 5) continue;
                if (ole2EntryNameEquals(ent, "WordDocument")) r.extension = "doc";
                else if (ole2EntryNameEquals(ent, "Workbook") || ole2EntryNameEquals(ent, "Book")) r.extension = "xls";
                else if (ole2EntryNameEquals(ent, "PowerPoint Document")) r.extension = "ppt";
                else if (ole2EntryNameStartsWith(ent, "__substg1.0")) r.extension = "msg";
            }
        }
    }
    const uint64_t total = (maxSec + 2) * secSize;
    if (total < secSize * 2 || total > (100ull << 20)) return r;
    r.valid = true;
    r.size = total;
    r.confidence = 85;
    return r;
}

StructuralParseResult parseRarBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    static const uint8_t kRar4[7] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00};
    static const uint8_t kRar5[8] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00};
    if (!probe || probeSize < 14) return r;

    uint64_t budget = kFetchBudget;
    if (std::memcmp(probe, kRar5, 8) == 0) {
        uint64_t off = 8;
        int blocks = 0;
        bool sawEnd = false;
        while (off + 8 <= maxBytes && blocks < 100000) {
            uint8_t buf[64];
            const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(64ull, maxBytes - off));
            if (want < 8 || !fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                                     probeAbsOffset + off, want, buf)) break;
            size_t pos = 4; // skip header CRC32
            uint64_t hdrSize = 0, hdrType = 0, hdrFlags = 0, extraSize = 0, dataSize = 0;
            size_t u = 0;
            if (!readRarVint(buf + pos, want - pos, hdrSize, u) || hdrSize == 0 || hdrSize > (1u << 24)) break;
            const size_t hdrStart = pos + u;
            pos = hdrStart;
            if (!readRarVint(buf + pos, want - pos, hdrType, u) || hdrType > 5) break;
            pos += u;
            if (!readRarVint(buf + pos, want - pos, hdrFlags, u)) break;
            pos += u;
            if (hdrFlags & 0x01u) {
                if (!readRarVint(buf + pos, want - pos, extraSize, u)) break;
                pos += u;
            }
            if (hdrFlags & 0x02u) {
                if (!readRarVint(buf + pos, want - pos, dataSize, u)) break;
                pos += u;
            }
            const uint64_t blkTotal = static_cast<uint64_t>(hdrStart) + hdrSize + dataSize;
            if (blkTotal == 0 || blkTotal > maxBytes - off) break;
            off += blkTotal;
            ++blocks;
            if (hdrType == 5) { sawEnd = true; break; } // ENDARC
        }
        if (sawEnd || blocks >= 2) {
            r.valid = true;
            r.size = off;
            r.extension = "rar";
            r.confidence = sawEnd ? 90 : 70;
        }
        return r;
    }

    if (std::memcmp(probe, kRar4, 7) == 0) {
        uint64_t off = 7;
        int blocks = 0;
        bool sawEnd = false;
        while (off + 7 <= maxBytes && blocks < 100000) {
            uint8_t h[11];
            const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(11ull, maxBytes - off));
            if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                         probeAbsOffset + off, want, h)) break;
            const uint8_t type = h[2];
            const uint16_t flags = rd16(h + 3, true);
            const uint16_t hsize = rd16(h + 5, true);
            if (hsize < 7 || type < 0x72 || type > 0x7B) break;
            uint64_t addSize = 0;
            if ((flags & 0x8000u) != 0 || type == 0x74) {
                if (want < 11 || hsize < 11) break;
                addSize = rd32(h + 7, true);
            }
            const uint64_t blkTotal = static_cast<uint64_t>(hsize) + addSize;
            if (blkTotal > maxBytes - off) break;
            off += blkTotal;
            ++blocks;
            if (type == 0x7B) { sawEnd = true; break; } // ENDARC
        }
        if (sawEnd || blocks >= 2) {
            r.valid = true;
            r.size = off;
            r.extension = "rar";
            r.confidence = sawEnd ? 90 : 70;
        }
    }
    return r;
}

StructuralParseResult parseGzipStreaming(const uint8_t* prefix, size_t prefixLen,
                                         uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 18 || limit < 18) return r;
    if (prefix[0] != 0x1F || prefix[1] != 0x8B || prefix[2] != 0x08 || (prefix[3] & 0xE0u) != 0) return r;

    StreamWindow sw(prefix, prefixLen, limit, readAt);
    uint64_t consumed = 0;
    // Cap uncompressed sink bytes against zip bombs while permitting real multi-MB archives.
    const uint64_t outLimit = std::min<uint64_t>(
        2ull << 30, std::max<uint64_t>(64ull << 20, limit * 16ull));
    uint64_t totalOut = 0;
    std::vector<uint8_t> inBuf(65536);
    uint8_t sink[16384];

    while (consumed + 18 <= limit) {
        uint8_t mhdr[4];
        if (!sw.read(consumed, 4, mhdr)) break;
        if (mhdr[0] != 0x1F || mhdr[1] != 0x8B || mhdr[2] != 0x08 || (mhdr[3] & 0xE0u) != 0) break;

        z_stream zs{};
        if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) break;
        uint64_t inPos = consumed;
        uint64_t memberIn = 0;
        int ret = Z_OK;
        while (ret == Z_OK) {
            if (zs.avail_in == 0) {
                if (inPos >= limit) break;
                const uint32_t want = static_cast<uint32_t>(
                    std::min<uint64_t>(static_cast<uint64_t>(inBuf.size()), limit - inPos));
                if (want == 0 || !sw.read(inPos, want, inBuf.data())) break;
                zs.next_in = inBuf.data();
                zs.avail_in = want;
                inPos += want;
            }
            const uInt beforeIn = zs.avail_in;
            zs.next_out = sink;
            zs.avail_out = sizeof(sink);
            ret = inflate(&zs, Z_NO_FLUSH);
            memberIn += static_cast<uint64_t>(beforeIn - zs.avail_in);
            totalOut += static_cast<uint64_t>(sizeof(sink) - zs.avail_out);
            if (totalOut > outLimit) { ret = Z_DATA_ERROR; break; }
            if (zs.avail_in == 0 && inPos >= limit && ret == Z_OK) break;
        }
        inflateEnd(&zs);
        if (ret != Z_STREAM_END || memberIn < 18) break;
        consumed += memberIn;
    }
    if (consumed >= 18) {
        r.valid = true;
        r.size = consumed;
        r.extension = "gz";
        r.confidence = 90;
    }
    return r;
}

StructuralParseResult parseGzip(const uint8_t* data, size_t size) {
    return parseGzipStreaming(data, size, size, nullptr);
}

StructuralParseResult parseBz2Streaming(const uint8_t* prefix, size_t prefixLen,
                                        uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    const uint64_t limit = std::min<uint64_t>(
        std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen)), 256ull << 20);
    if (!prefix || prefixLen < 14 || limit < 14) return r;
    if (prefix[0] != 'B' || prefix[1] != 'Z' || prefix[2] != 'h' || prefix[3] < '1' || prefix[3] > '9') return r;
    static const uint8_t kBlkMagic[6] = {0x31, 0x41, 0x59, 0x26, 0x53, 0x59};
    if (std::memcmp(prefix + 4, kBlkMagic, 6) != 0) return r;

    // Locate bit-aligned 48-bit EOS magic 0x177245385090 + 32-bit combined CRC.
    constexpr uint64_t kEosMagic = 0x177245385090ull;
    StreamWindow sw(prefix, prefixLen, limit, readAt);
    std::vector<uint8_t> buf(65536 + 10);
    uint64_t pos = 10;
    while (pos + 10 <= limit) {
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(buf.size()), limit - pos));
        if (take < 10 || !sw.read(pos, take, buf.data())) break;
        const uint32_t scanEnd = take - 10;
        for (uint32_t i = 0; i <= scanEnd; ++i) {
            const uint64_t w = (static_cast<uint64_t>(buf[i]) << 56) |
                               (static_cast<uint64_t>(buf[i + 1]) << 48) |
                               (static_cast<uint64_t>(buf[i + 2]) << 40) |
                               (static_cast<uint64_t>(buf[i + 3]) << 32) |
                               (static_cast<uint64_t>(buf[i + 4]) << 24) |
                               (static_cast<uint64_t>(buf[i + 5]) << 16) |
                               (static_cast<uint64_t>(buf[i + 6]) << 8) |
                               static_cast<uint64_t>(buf[i + 7]);
            for (int shift = 0; shift < 8; ++shift) {
                const uint64_t cand = (w >> (16 - shift)) & 0xFFFFFFFFFFFFull;
                if (cand == kEosMagic) {
                    const uint64_t totalBits = (pos + i) * 8ull + static_cast<uint64_t>(shift) + 48ull + 32ull;
                    const uint64_t totalBytes = (totalBits + 7ull) / 8ull;
                    if (totalBytes <= limit) {
                        r.valid = true;
                        r.size = totalBytes;
                        r.extension = "bz2";
                        r.confidence = 85;
                        return r;
                    }
                }
            }
        }
        if (take <= 10) break;
        pos += take - 9; // keep 9-byte overlap for straddling EOS magic
    }
    return r;
}

StructuralParseResult parseBz2(const uint8_t* data, size_t size) {
    return parseBz2Streaming(data, size, size, nullptr);
}

StructuralParseResult parseXzStreaming(const uint8_t* prefix, size_t prefixLen,
                                       uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    static const uint8_t kXzMagic[6] = {0xFD, '7', 'z', 'X', 'Z', 0x00};
    const uint64_t limit = std::min<uint64_t>(
        std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen)), 256ull << 20);
    if (!prefix || prefixLen < 32 || limit < 32 || std::memcmp(prefix, kXzMagic, 6) != 0) return r;
    if (prefix[6] != 0 || (prefix[7] & 0xF0u) != 0) return r;
    const uint32_t hdrCrc = static_cast<uint32_t>(crc32(0, prefix + 6, 2));
    if (hdrCrc != rd32(prefix + 8, true)) return r;

    StreamWindow sw(prefix, prefixLen, limit, readAt);
    std::vector<uint8_t> buf(65536 + 12);
    uint64_t pos = 12;
    while (pos + 12 <= limit) {
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(buf.size()), limit - pos));
        if (take < 12 || !sw.read(pos, take, buf.data())) break;
        for (uint32_t off = 0; off + 12 <= take; off += 4) {
            if (buf[off + 10] != 'Y' || buf[off + 11] != 'Z') continue;
            if (buf[off + 8] != prefix[6] || buf[off + 9] != prefix[7]) continue;
            const uint32_t ftrCrc = static_cast<uint32_t>(crc32(0, buf.data() + off + 4, 6));
            if (ftrCrc == rd32(buf.data() + off, true)) {
                const uint64_t backwardBytes = (static_cast<uint64_t>(rd32(buf.data() + off + 4, true)) + 1ull) * 4ull;
                const uint64_t absPos = pos + off;
                if (backwardBytes > absPos - 12) continue;
                r.valid = true;
                r.size = absPos + 12;
                r.extension = "xz";
                r.confidence = 92;
                return r;
            }
        }
        if (take <= 12) break;
        // Advance on a 4-byte boundary keeping 8-byte overlap.
        const uint32_t advance = ((take - 8) / 4u) * 4u;
        if (advance == 0) break;
        pos += advance;
    }
    return r;
}

StructuralParseResult parseXz(const uint8_t* data, size_t size) {
    return parseXzStreaming(data, size, size, nullptr);
}

StructuralParseResult parseZstdBounded(const uint8_t* probe, size_t probeSize,
                                       uint64_t probeAbsOffset, uint64_t maxBytes,
                                       const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    static const uint8_t kZstd[4] = {0x28, 0xB5, 0x2F, 0xFD};
    if (!probe || probeSize < 8 || std::memcmp(probe, kZstd, 4) != 0) return r;

    uint64_t budget = kFetchBudget;
    const uint8_t fhd = probe[4];
    if ((fhd & 0x08u) != 0) return r; // reserved bit must be 0
    const uint8_t fcsFlag = (fhd >> 6) & 3u;
    const bool singleSeg = (fhd & 0x20u) != 0;
    const bool hasChecksum = (fhd & 0x04u) != 0;
    const uint8_t didFlag = fhd & 3u;

    uint64_t off = 5;
    if (!singleSeg) off += 1; // Window_Descriptor
    static const uint8_t kDidSizes[4] = {0, 1, 2, 4};
    off += kDidSizes[didFlag];
    uint8_t fcsSize = 0;
    if (fcsFlag == 0) fcsSize = singleSeg ? 1 : 0;
    else if (fcsFlag == 1) fcsSize = 2;
    else if (fcsFlag == 2) fcsSize = 4;
    else fcsSize = 8;
    off += fcsSize;
    if (off + 3 > maxBytes) return r;

    int blocks = 0;
    bool sawLast = false;
    while (off + 3 <= maxBytes && blocks < 65536) {
        uint8_t bh[3];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                     probeAbsOffset + off, 3, bh)) break;
        const uint32_t raw = static_cast<uint32_t>(bh[0]) | (static_cast<uint32_t>(bh[1]) << 8) |
                             (static_cast<uint32_t>(bh[2]) << 16);
        const bool last = (raw & 1u) != 0;
        const uint32_t btype = (raw >> 1) & 3u;
        const uint32_t bsize = raw >> 3;
        if (btype == 3 || bsize > 131072u) return r; // reserved block type or >128KiB
        const uint64_t payload = (btype == 1) ? 1ull : static_cast<uint64_t>(bsize);
        if (3ull + payload > maxBytes - off) return r;
        off += 3ull + payload;
        ++blocks;
        if (last) { sawLast = true; break; }
    }
    if (!sawLast) return r;
    if (hasChecksum) {
        if (off + 4 > maxBytes) return r;
        off += 4;
    }
    r.valid = true;
    r.size = off;
    r.extension = "zst";
    r.confidence = 90;
    return r;
}

StructuralParseResult parsePsdBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    if (!probe || probeSize < 26) return r;
    if (std::memcmp(probe, "8BPS", 4) != 0) return r;
    const uint16_t ver = rd16(probe + 4, false);
    if (ver != 1 && ver != 2) return r;
    for (int i = 6; i < 12; ++i) if (probe[i] != 0) return r; // reserved zeros
    const uint16_t channels = rd16(probe + 12, false);
    const uint32_t height = rd32(probe + 14, false);
    const uint32_t width = rd32(probe + 18, false);
    const uint16_t depth = rd16(probe + 22, false);
    const uint16_t mode = rd16(probe + 24, false);
    if (channels == 0 || channels > 56 || height == 0 || width == 0 || height > 300000 || width > 300000)
        return r;
    if (depth != 1 && depth != 8 && depth != 16 && depth != 32) return r;
    if (mode > 9) return r;

    uint64_t budget = kFetchBudget;
    auto rdU32BeAt = [&](uint64_t rel, uint32_t& out) -> bool {
        if (rel + 4 > maxBytes) return false;
        uint8_t b[4];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + rel, 4, b)) return false;
        out = rd32(b, false);
        return true;
    };
    auto rdU64BeAt = [&](uint64_t rel, uint64_t& out) -> bool {
        if (rel + 8 > maxBytes) return false;
        uint8_t b[8];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + rel, 8, b)) return false;
        out = rd64be(b);
        return true;
    };

    uint64_t off = 26;
    uint32_t secLen32 = 0;
    // 1. Color Mode Data
    if (!rdU32BeAt(off, secLen32) || 4ull + secLen32 > maxBytes - off) return r;
    off += 4ull + secLen32;
    // 2. Image Resources
    if (!rdU32BeAt(off, secLen32) || 4ull + secLen32 > maxBytes - off) return r;
    off += 4ull + secLen32;
    // 3. Layer and Mask Information (u32 for PSD, u64 for PSB)
    if (ver == 2) {
        uint64_t secLen64 = 0;
        if (!rdU64BeAt(off, secLen64) || 8ull + secLen64 > maxBytes - off) return r;
        off += 8ull + secLen64;
    } else {
        if (!rdU32BeAt(off, secLen32) || 4ull + secLen32 > maxBytes - off) return r;
        off += 4ull + secLen32;
    }
    // 4. Image Data
    if (off + 2 > maxBytes) return r;
    uint8_t compB[2];
    if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off, 2, compB)) return r;
    const uint16_t comp = rd16(compB, false);
    off += 2;
    const uint64_t rowCount = static_cast<uint64_t>(channels) * height;
    if (comp == 0) {
        const uint64_t rowBytes = (static_cast<uint64_t>(width) * depth + 7) / 8;
        if (rowCount > (maxBytes - off) / std::max<uint64_t>(1ull, rowBytes)) return r;
        off += rowCount * rowBytes;
    } else if (comp == 1) {
        // PackBits RLE: rowCount entries of u16 (PSD) or u32 (PSB) byte counts.
        const uint32_t entryBytes = (ver == 2) ? 4u : 2u;
        if (rowCount > 4000000ull || rowCount * entryBytes > maxBytes - off) return r;
        uint64_t dataBytes = 0;
        uint64_t tblOff = off;
        off += rowCount * entryBytes;
        constexpr uint32_t kChunkRows = 1024;
        std::vector<uint8_t> tblBuf(kChunkRows * entryBytes);
        for (uint64_t row = 0; row < rowCount; row += kChunkRows) {
            const uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(kChunkRows, rowCount - row));
            if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget,
                         probeAbsOffset + tblOff + row * entryBytes, take * entryBytes, tblBuf.data()))
                return r;
            for (uint32_t j = 0; j < take; ++j) {
                dataBytes += (ver == 2) ? rd32(tblBuf.data() + j * 4, false)
                                        : rd16(tblBuf.data() + j * 2, false);
            }
            if (dataBytes > maxBytes - off) return r;
        }
        off += dataBytes;
    } else {
        return r;
    }

    r.valid = true;
    r.size = off;
    r.extension = (ver == 2) ? "psb" : "psd";
    r.confidence = 90;
    return r;
}

StructuralParseResult parsePe(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 128 || data[0] != 'M' || data[1] != 'Z') return r;
    const uint32_t peOff = rd32(data + 0x3C, true);
    if (peOff < 0x40 || peOff > 65536 || static_cast<size_t>(peOff) + 24 > size) return r;
    if (std::memcmp(data + peOff, "PE\0\0", 4) != 0) return r;
    const uint16_t numSections = rd16(data + peOff + 6, true);
    const uint16_t optSize = rd16(data + peOff + 20, true);
    const uint16_t chars = rd16(data + peOff + 22, true);
    if (numSections == 0 || numSections > 96 || optSize < 2) return r;
    const size_t optOff = static_cast<size_t>(peOff) + 24;
    if (optOff + optSize > size) return r;
    const uint16_t optMagic = rd16(data + optOff, true);
    if (optMagic != 0x010Bu && optMagic != 0x020Bu) return r;

    const size_t secTableOff = optOff + optSize;
    if (secTableOff + static_cast<size_t>(numSections) * 40 > size) return r;

    uint64_t maxEnd = secTableOff + static_cast<uint64_t>(numSections) * 40;
    for (uint16_t i = 0; i < numSections; ++i) {
        const uint8_t* sh = data + secTableOff + static_cast<size_t>(i) * 40;
        const uint32_t rawSize = rd32(sh + 16, true);
        const uint32_t rawPtr = rd32(sh + 20, true);
        if (rawSize > 0) {
            const uint64_t end = static_cast<uint64_t>(rawPtr) + rawSize;
            if (end > (512ull << 20)) return r;
            maxEnd = std::max<uint64_t>(maxEnd, end);
        }
    }
    // Include Authenticode security directory if present (DataDirectory[4] uses file offset).
    const size_t ddOff = optOff + ((optMagic == 0x020Bu) ? 112u : 96u);
    const size_t numRvaOff = optOff + ((optMagic == 0x020Bu) ? 108u : 92u);
    if (numRvaOff + 4 <= optOff + optSize && ddOff + 40 <= optOff + optSize) {
        const uint32_t numRva = rd32(data + numRvaOff, true);
        if (numRva > 4) {
            const uint32_t certOff = rd32(data + ddOff + 32, true);
            const uint32_t certSize = rd32(data + ddOff + 36, true);
            if (certOff > 0 && certSize > 0 && certOff >= maxEnd &&
                static_cast<uint64_t>(certOff) + certSize <= (512ull << 20)) {
                maxEnd = static_cast<uint64_t>(certOff) + certSize;
            }
        }
    }

    r.valid = true;
    r.size = maxEnd;
    r.extension = (chars & 0x2000u) ? "dll" : "exe";
    r.confidence = 90;
    return r;
}

StructuralParseResult parseElf(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 64) return r;
    if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return r;
    const uint8_t cls = data[4]; // 1 = 32-bit, 2 = 64-bit
    const uint8_t enc = data[5]; // 1 = LE, 2 = BE
    if ((cls != 1 && cls != 2) || (enc != 1 && enc != 2) || data[6] != 1) return r;
    const bool le = (enc == 1);
    auto r64 = [&](const uint8_t* p) { return le ? rd64le(p) : rd64be(p); };

    uint64_t phoff = 0, shoff = 0;
    uint16_t phentsize = 0, phnum = 0, shentsize = 0, shnum = 0;
    if (cls == 1) {
        phoff = rd32(data + 28, le);
        shoff = rd32(data + 32, le);
        phentsize = rd16(data + 42, le);
        phnum = rd16(data + 44, le);
        shentsize = rd16(data + 46, le);
        shnum = rd16(data + 48, le);
    } else {
        phoff = r64(data + 32);
        shoff = r64(data + 40);
        phentsize = rd16(data + 54, le);
        phnum = rd16(data + 56, le);
        shentsize = rd16(data + 58, le);
        shnum = rd16(data + 60, le);
    }

    uint64_t maxEnd = (cls == 1) ? 52 : 64;
    bool sawSegmentOrSection = false;
    if (phoff > 0 && phnum > 0 && phnum <= 256 && phentsize >= (cls == 1 ? 32 : 56)) {
        const uint64_t phBytes = static_cast<uint64_t>(phnum) * phentsize;
        if (phoff <= UINT64_MAX - phBytes) {
            const uint64_t phEnd = phoff + phBytes;
            if (phEnd <= (512ull << 20)) maxEnd = std::max<uint64_t>(maxEnd, phEnd);
            if (phoff <= size && phBytes <= size - phoff) {
                for (uint16_t i = 0; i < phnum; ++i) {
                    const uint8_t* ph = data + phoff + static_cast<size_t>(i) * phentsize;
                    const uint64_t pOff = (cls == 1) ? rd32(ph + 4, le) : r64(ph + 8);
                    const uint64_t pFilesz = (cls == 1) ? rd32(ph + 16, le) : r64(ph + 32);
                    if (pFilesz > 0 && pOff <= (512ull << 20) && pFilesz <= (512ull << 20)) {
                        maxEnd = std::max<uint64_t>(maxEnd, pOff + pFilesz);
                        sawSegmentOrSection = true;
                    }
                }
            }
        }
    }
    if (shoff > 0 && shnum > 0 && shnum <= 4096 && shentsize >= (cls == 1 ? 40 : 64)) {
        const uint64_t shBytes = static_cast<uint64_t>(shnum) * shentsize;
        if (shoff <= UINT64_MAX - shBytes) {
            const uint64_t shEnd = shoff + shBytes;
            if (shEnd <= (512ull << 20)) {
                maxEnd = std::max<uint64_t>(maxEnd, shEnd);
                sawSegmentOrSection = true;
            }
            if (shoff <= size && shBytes <= size - shoff) {
                for (uint16_t i = 0; i < shnum; ++i) {
                    const uint8_t* sh = data + shoff + static_cast<size_t>(i) * shentsize;
                    const uint32_t shType = rd32(sh + 4, le);
                    if (shType == 8) continue; // SHT_NOBITS (.bss) occupies no file bytes
                    const uint64_t sOff = (cls == 1) ? rd32(sh + 16, le) : r64(sh + 24);
                    const uint64_t sSize = (cls == 1) ? rd32(sh + 20, le) : r64(sh + 32);
                    if (sSize > 0 && sOff <= (512ull << 20) && sSize <= (512ull << 20)) {
                        maxEnd = std::max<uint64_t>(maxEnd, sOff + sSize);
                    }
                }
            }
        }
    }
    if (!sawSegmentOrSection) return r;
    r.valid = true;
    r.size = maxEnd;
    r.extension = "elf";
    r.confidence = 88;
    return r;
}

StructuralParseResult parsePcapStreaming(const uint8_t* prefix, size_t prefixLen,
                                         uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 40 || limit < 40) return r;
    // Microsecond magics plus the nanosecond variants 0xA1B23C4D (same
    // header layout; only the timestamp resolution differs).
    const bool le = (prefix[0] == 0xD4 && prefix[1] == 0xC3 && prefix[2] == 0xB2 && prefix[3] == 0xA1) ||
                    (prefix[0] == 0x4D && prefix[1] == 0x3C && prefix[2] == 0xB2 && prefix[3] == 0xA1);
    const bool be = (prefix[0] == 0xA1 && prefix[1] == 0xB2 && prefix[2] == 0xC3 && prefix[3] == 0xD4) ||
                    (prefix[0] == 0xA1 && prefix[1] == 0xB2 && prefix[2] == 0x3C && prefix[3] == 0x4D);
    if (!le && !be) return r;
    const uint16_t vMaj = rd16(prefix + 4, le);
    const uint16_t vMin = rd16(prefix + 6, le);
    const uint32_t snaplen = rd32(prefix + 16, le);
    if (vMaj != 2 || vMin != 4 || snaplen == 0 || snaplen > (16u << 20)) return r;

    StreamWindow sw(prefix, prefixLen, limit, readAt);
    uint64_t pos = 24;
    uint64_t packets = 0;
    while (pos + 16 <= limit && packets < 2000000ull) {
        uint8_t ph[16];
        if (!sw.read(pos, 16, ph)) break;
        const uint32_t incl = rd32(ph + 8, le);
        const uint32_t orig = rd32(ph + 12, le);
        if (incl == 0 || incl > snaplen || incl > orig || 16ull + incl > limit - pos) break;
        pos += 16ull + incl;
        ++packets;
    }
    if (packets == 0) return r;
    r.valid = true;
    r.size = pos;
    r.extension = "pcap";
    r.confidence = 85;
    return r;
}

StructuralParseResult parsePcap(const uint8_t* data, size_t size) {
    return parsePcapStreaming(data, size, size, nullptr);
}

StructuralParseResult parsePcapngStreaming(const uint8_t* prefix, size_t prefixLen,
                                           uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 28 || limit < 28) return r;
    if (prefix[0] != 0x0A || prefix[1] != 0x0D || prefix[2] != 0x0D || prefix[3] != 0x0A) return r;
    const uint32_t bom = rd32(prefix + 8, true);
    const bool le = (bom == 0x1A2B3C4Du);
    const bool be = (bom == 0x4D3C2B1Au);
    if (!le && !be) return r;

    StreamWindow sw(prefix, prefixLen, limit, readAt);
    uint64_t pos = 0;
    uint64_t blocks = 0;
    while (pos + 12 <= limit && blocks < 2000000ull) {
        uint8_t bh[8];
        if (!sw.read(pos, 8, bh)) break;
        const uint32_t totalLen = rd32(bh + 4, le);
        if (totalLen < 12 || (totalLen & 3u) != 0 || totalLen > limit - pos) break;
        uint8_t bt[4];
        if (!sw.read(pos + totalLen - 4, 4, bt)) break;
        if (rd32(bt, le) != totalLen) break;
        pos += totalLen;
        ++blocks;
    }
    if (blocks == 0) return r;
    r.valid = true;
    r.size = pos;
    r.extension = "pcapng";
    r.confidence = 88;
    return r;
}

StructuralParseResult parsePcapng(const uint8_t* data, size_t size) {
    return parsePcapngStreaming(data, size, size, nullptr);
}

StructuralParseResult parseEvtx(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 128 || std::memcmp(data, "ElfFile\0", 8) != 0) return r;
    const uint16_t hdrSize = rd16(data + 40, true);
    const uint16_t minorVer = rd16(data + 36, true);
    const uint16_t majorVer = rd16(data + 38, true);
    const uint16_t numChunks = rd16(data + 42, true);
    if (majorVer != 3 || minorVer > 2 || hdrSize != 128 || numChunks == 0) return r;
    const uint64_t total = 4096ull + static_cast<uint64_t>(numChunks) * 65536ull;
    if (total > (100ull << 20)) return r;
    r.valid = true;
    r.size = total;
    r.extension = "evtx";
    r.confidence = 88;
    return r;
}

StructuralParseResult parseAiff(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 12 || std::memcmp(data, "FORM", 4) != 0) return r;
    if (std::memcmp(data + 8, "AIFF", 4) != 0 && std::memcmp(data + 8, "AIFC", 4) != 0) return r;
    const uint64_t declared = static_cast<uint64_t>(rd32(data + 4, false)) + 8ull;
    if (declared < 12 || declared > (512ull << 20)) return r;
    r.valid = true;
    r.size = declared;
    r.extension = "aiff";
    r.confidence = 82;
    return r;
}

StructuralParseResult parseMidiStreaming(const uint8_t* prefix, size_t prefixLen,
                                         uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 22 || limit < 22 || std::memcmp(prefix, "MThd", 4) != 0) return r;
    if (rd32(prefix + 4, false) != 6u) return r;
    const uint16_t ntrks = rd16(prefix + 10, false);
    if (ntrks == 0 || ntrks > 256) return r;
    StreamWindow sw(prefix, prefixLen, limit, readAt);
    uint64_t pos = 14;
    for (uint16_t t = 0; t < ntrks; ++t) {
        uint8_t th[8];
        if (pos + 8 > limit || !sw.read(pos, 8, th) || std::memcmp(th, "MTrk", 4) != 0) return r;
        const uint32_t tlen = rd32(th + 4, false);
        if (8ull + tlen > limit - pos) return r;
        pos += 8ull + tlen;
    }
    r.valid = true;
    r.size = pos;
    r.extension = "mid";
    r.confidence = 88;
    return r;
}

StructuralParseResult parseMidi(const uint8_t* data, size_t size) {
    return parseMidiStreaming(data, size, size, nullptr);
}

StructuralParseResult parseWoff(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 44) return r;
    const bool v1 = std::memcmp(data, "wOFF", 4) == 0;
    const bool v2 = std::memcmp(data, "wOF2", 4) == 0;
    if (!v1 && !v2) return r;
    const uint32_t declared = rd32(data + 8, false);
    if (declared < 44 || declared > (32u << 20)) return r;
    r.valid = true;
    r.size = declared;
    r.extension = v2 ? "woff2" : "woff";
    r.confidence = 82;
    return r;
}

StructuralParseResult parseFlvBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    if (!probe || probeSize < 13 || std::memcmp(probe, "FLV\x01", 4) != 0) return r;
    const uint32_t dataOff = rd32(probe + 5, false);
    if (dataOff < 9 || dataOff + 4 > maxBytes) return r;
    uint64_t budget = kFetchBudget;
    uint64_t off = dataOff;
    int tags = 0;
    while (off + 4 <= maxBytes && tags < 200000) {
        uint8_t prevB[4];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off, 4, prevB)) break;
        off += 4;
        if (off + 11 > maxBytes) break;
        uint8_t th[11];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off, 11, th)) break;
        const uint8_t ttype = th[0] & 0x1Fu;
        if (ttype != 8 && ttype != 9 && ttype != 18) { off -= 4; break; }
        const uint32_t dlen = (static_cast<uint32_t>(th[1]) << 16) |
                              (static_cast<uint32_t>(th[2]) << 8) | th[3];
        if (11ull + dlen > maxBytes - off) { off -= 4; break; }
        off += 11ull + dlen;
        ++tags;
    }
    if (tags == 0) return r;
    // Include trailing PreviousTagSize if present.
    if (off + 4 <= maxBytes) off += 4;
    r.valid = true;
    r.size = off;
    r.extension = "flv";
    r.confidence = 82;
    return r;
}

StructuralParseResult parseAsfBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    static const uint8_t kAsfHdr[16] = {
        0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11,
        0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C
    };
    static const uint8_t kAsfData[16] = {
        0x36, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11,
        0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C
    };
    if (!probe || probeSize < 30 || std::memcmp(probe, kAsfHdr, 16) != 0) return r;
    uint64_t budget = kFetchBudget;
    uint64_t off = 0;
    bool sawData = false;
    for (int obj = 0; obj < 16 && off + 24 <= maxBytes; ++obj) {
        uint8_t oh[24];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off, 24, oh)) break;
        const uint64_t objSize = rd64le(oh + 16);
        if (objSize < 24 || objSize > maxBytes - off) break;
        if (obj == 0 && std::memcmp(oh, kAsfHdr, 16) != 0) break;
        if (std::memcmp(oh, kAsfData, 16) == 0) sawData = true;
        off += objSize;
        if (sawData && obj >= 2) break;
    }
    if (!sawData || off < 54) return r;
    r.valid = true;
    r.size = off;
    r.extension = "wmv";
    r.confidence = 85;
    return r;
}


StructuralParseResult parseRaf(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 0x6C) return r;
    if (std::memcmp(data, "FUJIFILMCCD-RAW ", 16) != 0) return r;
    auto be32 = [&](size_t at) -> uint32_t {
        return (static_cast<uint32_t>(data[at]) << 24) | (static_cast<uint32_t>(data[at + 1]) << 16) |
               (static_cast<uint32_t>(data[at + 2]) << 8) | static_cast<uint32_t>(data[at + 3]);
    };
    uint64_t end = 0;
    bool sawBlock = false;
    for (size_t base : {0x54u, 0x5Cu, 0x64u}) { // jpeg / meta / cfa offset+len pairs
        const uint64_t off = be32(base);
        const uint64_t len = be32(base + 4);
        if (off == 0 && len == 0) continue;
        if (off == 0 || len == 0 || off > (100ull << 30) || len > (100ull << 30)) return r;
        sawBlock = true;
        end = std::max(end, off + len);
    }
    if (!sawBlock || end < 0x70) return r;
    r.valid = true;
    r.size = end;
    r.extension = "raf";
    r.confidence = 85;
    return r;
}

StructuralParseResult parseMlvBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    if (!probe || probeSize < 52) return r;
    if (std::memcmp(probe, "MLVI", 4) != 0) return r;
    const uint32_t hdrSize = rd32(probe + 4, true);
    if (hdrSize < 52 || hdrSize > 4096) return r;
    if (std::memcmp(probe + 8, "v2.0", 4) != 0) return r;

    uint64_t budget = 32;
    uint64_t off = hdrSize;
    size_t walked = 0;
    while (walked < 65536 && off + 16 <= maxBytes) {
        uint8_t bh[16];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off, 16, bh)) {
            break; // unreadable past this point: the walk end bounds the file
        }
        const uint32_t blkSize = rd32(bh + 4, true);
        bool typeOk = true;
        for (int i = 0; i < 4; ++i) {
            const uint8_t c = bh[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) typeOk = false;
        }
        if (!typeOk || blkSize < 16 || blkSize > maxBytes - off) break;
        off += blkSize;
        ++walked;
    }
    if (walked == 0) return r;
    r.valid = true;
    r.size = off;
    r.extension = "mlv";
    r.confidence = 85;
    return r;
}

StructuralParseResult parseMxfBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    if (!probe || probeSize < 25) return r;
    static const uint8_t partPrefix[14] = {0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01,
                                           0x0D, 0x01, 0x02, 0x01, 0x01, 0x02};
    if (std::memcmp(probe, partPrefix, 14) != 0) return r;
    if (probe[14] < 2 || probe[14] > 4) return r;

    uint64_t budget = 48;
    uint64_t off = 0;
    size_t klvs = 0;
    while (klvs < 100000 && off + 17 <= maxBytes) {
        uint8_t kh[17];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off, 17, kh)) break;
        if (kh[0] != 0x06 || kh[1] != 0x0E || kh[2] != 0x2B || kh[3] != 0x34) break;
        uint64_t len = 0;
        uint32_t lenBytes = 1;
        const uint8_t ber = kh[16];
        if (ber < 0x80) {
            len = ber;
        } else {
            const uint32_t n = ber & 0x7F;
            if (n == 0 || n > 8) break;
            lenBytes = 1 + n;
            uint8_t tmp[8] = {0};
            if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off + 17, n, tmp)) break;
            for (uint32_t i = 0; i < n; ++i) len = (len << 8) | tmp[i];
        }
        const uint64_t klvTotal = 16 + lenBytes + len;
        if (len > maxBytes || klvTotal > maxBytes - off) break;
        off += klvTotal;
        ++klvs;
        if (off >= maxBytes) break;
    }
    if (klvs == 0 || off < 25) return r;
    r.valid = true;
    r.size = off;
    r.extension = "mxf";
    r.confidence = 85;
    return r;
}

StructuralParseResult parseIco(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 6) return r;
    // Type 1 = ICO, type 2 = CUR (cursor). The directory layout is identical;
    // only the per-entry planes/bitcount pair reinterprets as hotspot x/y.
    if (data[0] != 0 || data[1] != 0 || (data[2] != 1 && data[2] != 2) || data[3] != 0) return r;
    const bool isCur = data[2] == 2;
    const uint16_t count = rd16(data + 4, true);
    if (count == 0 || count > 256) return r;
    if (6ull + 16ull * count > size) return r;
    uint64_t end = 6 + 16ull * count;
    for (uint16_t i = 0; i < count; ++i) {
        const uint8_t* ent = data + 6 + 16ull * i;
        const uint32_t resLen = rd32(ent + 8, true);
        const uint32_t resOff = rd32(ent + 12, true);
        if (resLen == 0 || resOff < 6 + 16ull * count) return r;
        if (resOff > (1u << 30) || resLen > (1u << 30)) return r;
        end = std::max(end, static_cast<uint64_t>(resOff) + resLen);
    }
    r.valid = true;
    r.size = end;
    r.extension = isCur ? "cur" : "ico";
    r.confidence = 85;
    return r;
}

StructuralParseResult parseIcns(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 8) return r;
    if (std::memcmp(data, "icns", 4) != 0) return r;
    const uint32_t total = (static_cast<uint32_t>(data[4]) << 24) | (static_cast<uint32_t>(data[5]) << 16) |
                           (static_cast<uint32_t>(data[6]) << 8) | static_cast<uint32_t>(data[7]);
    if (total < 8 || total > (64u << 20)) return r;
    r.valid = true;
    r.size = total;
    r.confidence = 85;
    return r;
}

StructuralParseResult parseDpx(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 20) return r;
    bool be;
    if (std::memcmp(data, "SDPX", 4) == 0) be = true;
    else if (std::memcmp(data, "XPDS", 4) == 0) be = false;
    else return r;
    uint32_t total;
    if (be) {
        total = (static_cast<uint32_t>(data[16]) << 24) | (static_cast<uint32_t>(data[17]) << 16) |
                (static_cast<uint32_t>(data[18]) << 8) | static_cast<uint32_t>(data[19]);
    } else {
        total = rd32(data + 16, true);
    }
    if (total < 2048 || total > (1ull << 31)) return r; // DPX file+image headers alone are 8 KiB
    r.valid = true;
    r.size = total;
    r.confidence = 85;
    return r;
}

StructuralParseResult parseSfnt(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (!data || size < 12) return r;
    auto be32 = [](const uint8_t* p) -> uint32_t {
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    };
    auto be16 = [](const uint8_t* p) -> uint16_t {
        return static_cast<uint16_t>((p[0] << 8) | p[1]);
    };
    const uint32_t version = be32(data);
    if (std::memcmp(data, "ttcf", 4) == 0) {
        if (size < 12) return r;
        const uint32_t numFonts = be32(data + 8);
        const uint64_t tableEnd = 12ull + 4ull * numFonts;
        if (numFonts == 0 || numFonts > 64 || tableEnd > size) return r;
        uint64_t end = tableEnd;
        for (uint32_t f = 0; f < numFonts; ++f) {
            const uint32_t fontOff = be32(data + 12 + 4ull * f);
            // Reject offsets pointing back into the TTC header or nested 'ttcf' (prevents infinite recursion).
            if (fontOff < tableEnd || fontOff >= size || size - fontOff < 12) return r;
            if (std::memcmp(data + fontOff, "ttcf", 4) == 0) return r;
            auto sub = parseSfnt(data + fontOff, size - fontOff);
            if (!sub.valid) return r;
            end = std::max<uint64_t>(end, static_cast<uint64_t>(fontOff) + sub.size);
        }
        r.valid = true;
        r.size = end;
        r.extension = "ttc";
        r.confidence = 85;
        return r;
    }
    const bool isTtf = version == 0x00010000 || version == 0x74727565; // 1.0 or the 'true' tag
    const bool isOtf = std::memcmp(data, "OTTO", 4) == 0;
    if (!isTtf && !isOtf) return r;
    const uint16_t numTables = be16(data + 4);
    if (numTables == 0 || numTables > 128) return r;
    if (12ull + 16ull * numTables > size) return r;
    uint64_t end = 12 + 16ull * numTables;
    for (uint16_t i = 0; i < numTables; ++i) {
        const uint8_t* rec = data + 12 + 16ull * i;
        const uint32_t off = be32(rec + 8);
        const uint32_t len = be32(rec + 12);
        if (len > 0 && off < end) return r; // table overlapping the directory is corrupt
        if (off > (1u << 30) || len > (1u << 30)) return r;
        end = std::max(end, static_cast<uint64_t>(off) + len);
    }
    r.valid = true;
    r.size = end;
    r.extension = isOtf ? "otf" : "ttf";
    r.confidence = 85;
    return r;
}

StructuralParseResult parseLhaStreaming(const uint8_t* prefix, size_t prefixLen,
                                        uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult r;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 24 || limit < 24) return r;
    StreamWindow sw(prefix, prefixLen, limit, readAt);
    uint64_t pos = 0;
    int members = 0;
    for (;;) {
        if (pos >= limit) break;
        uint8_t b0 = 0;
        if (!sw.read(pos, 1, &b0)) break;
        if (b0 == 0) { // archive terminator
            if (members > 0) ++pos;
            break;
        }
        if (pos + 24 > limit) break;
        uint8_t mh[24];
        if (!sw.read(pos, 24, mh)) break;
        const uint8_t hdrLen = mh[0];
        if (mh[2] != 0x2D || mh[3] != 0x6C || mh[6] != 0x2D) break;
        if (mh[4] != 'h' || !((mh[5] >= '0' && mh[5] <= '7') || mh[5] == 'd')) break;
        if (1ull + hdrLen > limit - pos) break;
        const uint32_t packed = rd32(mh + 7, true);
        const uint32_t orig = rd32(mh + 11, true);
        if (packed == 0 && orig == 0) break;
        if (packed > (512u << 20)) break;
        const uint8_t level = mh[20];
        if (level > 2) break;
        const uint64_t memberEnd = pos + 1ull + hdrLen + packed;
        if (memberEnd > (2ull << 30)) break;
        pos = memberEnd;
        ++members;
        if (members >= 65536) break;
    }
    if (members == 0) return r;
    r.valid = true;
    r.size = pos;
    r.extension = "lha";
    r.confidence = 80;
    return r;
}

StructuralParseResult parseLha(const uint8_t* data, size_t size) {
    return parseLhaStreaming(data, size, size, nullptr);
}

StructuralParseResult parseJxlBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    static const uint8_t kSig[12] = {0x00, 0x00, 0x00, 0x0C, 'J', 'X', 'L', ' ', 0x0D, 0x0A, 0x87, 0x0A};
    if (!probe || probeSize < 12 || std::memcmp(probe, kSig, 12) != 0) return r;
    uint64_t budget = 16;
    uint64_t off = 12;
    size_t boxes = 0;
    while (boxes < 4096 && off + 8 <= maxBytes) {
        uint8_t bh[8];
        if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off, 8, bh)) break;
        uint64_t boxLen = (static_cast<uint32_t>(bh[0]) << 24) | (static_cast<uint32_t>(bh[1]) << 16) |
                          (static_cast<uint32_t>(bh[2]) << 8) | static_cast<uint32_t>(bh[3]);
        uint32_t hdrLen = 8;
        if (boxLen == 1) { // 64-bit length follows
            uint8_t xl[8];
            if (!fetchAt(probe, probeSize, probeAbsOffset, readAt, budget, probeAbsOffset + off + 8, 8, xl)) break;
            boxLen = 0;
            for (int i = 0; i < 8; ++i) boxLen = (boxLen << 8) | xl[i];
            hdrLen = 16;
        } else if (boxLen == 0) {
            boxLen = maxBytes - off; // last box extends to EOF
        }
        if (boxLen < hdrLen || boxLen > maxBytes - off) break;
        off += boxLen;
        ++boxes;
        if (boxLen == maxBytes) break;
    }
    if (boxes == 0) return r;
    r.valid = true;
    r.size = off;
    r.extension = "jxl";
    r.confidence = 85;
    return r;
}
#include "batch1_parsers.inc"
#include "batch2_parsers.inc"
#include "batch3_parsers.inc"
#include "batch4_parsers.inc"
} // namespace carver
} // namespace byteback
