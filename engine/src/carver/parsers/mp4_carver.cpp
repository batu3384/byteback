#include "carver/structural_parsers.h"
#include "carver/video_reconstructor.h"
#include "carver/avc_utils.h"
#include <algorithm>
#include <cstring>

namespace byteback {
namespace carver {

namespace {

uint32_t readBe32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

uint64_t readBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | uint64_t(p[i]);
    return v;
}

bool isPrintableFourcc(const uint8_t* p) {
    for (int i = 0; i < 4; ++i) {
        if (p[i] < 0x20 || p[i] > 0x7E) return false;
    }
    return true;
}

bool payloadLooksLikeCameraMedia(const uint8_t* p, size_t n) {
    if (!p || n < 6) return false;
    // MJPEG SOI + marker
    if (p[0] == 0xFF && p[1] == 0xD8 && p[2] == 0xFF) return true;
    // Apple ProRes icpf frame header
    if (n >= 20 && std::memcmp(p + 4, "icpf", 4) == 0) {
        const uint32_t fsz = readBe32(p);
        if (fsz >= 48 && fsz <= (64u << 20)) return true;
    }
    // Canon Cinema RAW Light (CMP1 box/chunk or CRX 0xFF01 header)
    if (n >= 16 && (std::memcmp(p, "CMP1", 4) == 0 || std::memcmp(p + 4, "CMP1", 4) == 0)) return true;
    if (n >= 12 && p[0] == 0xFF && p[1] == 0x01) {
        const uint16_t hdrLen = static_cast<uint16_t>((p[2] << 8) | p[3]);
        if (hdrLen >= 8 && hdrLen <= 256) return true;
    }
    // Leading camera telemetry / ADTS audio
    if (std::memcmp(p, "DEVC", 4) == 0 || std::memcmp(p, "djmd", 4) == 0 ||
        std::memcmp(p, "rtmd", 4) == 0 ||
        (p[0] == 0x06 && p[1] == 0x0E && p[2] == 0x2B && p[3] == 0x34)) return true;
    if (p[0] == 0xFF && (p[1] & 0xF6) == 0xF0 && ((p[2] >> 2) & 0xF) != 15) return true;
    // Length-prefixed H.264 / AVC or H.265 / HEVC NAL unit
    const uint32_t nalLen = readBe32(p);
    if (nalLen >= 2 && nalLen <= (64u << 20)) {
        const uint8_t h0 = p[4];
        if ((h0 & 0x80) == 0) {
            const uint8_t avcType = h0 & 0x1F;
            if (avcType >= 1 && avcType <= 12) return true;
            if (n >= 6 && (p[5] & 0x07) != 0) {
                const uint8_t hevcType = (h0 >> 1) & 0x3F;
                if (hevcType <= 21 || (hevcType >= 32 && hevcType <= 40)) return true;
            }
        }
    }
    // AV1 OBU temporal unit
    if (looksLikeAv1ObuStream(p, n)) return true;
    return false;
}

struct AtomWalk {
    uint64_t endOffset = 0;
    bool hasFtyp = false;
    bool hasMoov = false;
    bool hasMdat = false;
    uint64_t mdatEnd = 0;
};

bool walkAtoms(const uint8_t* data, size_t size, AtomWalk& out) {
    size_t i = 0;
    while (i + 8 <= size) {
        uint64_t atomSize = readBe32(data + i);
        const char* type = reinterpret_cast<const char*>(data + i + 4);
        uint64_t headerSize = 8;
        bool openEnded = false;
        if (atomSize == 1) {
            if (i + 16 > size) break;
            atomSize = readBe64(data + i + 8);
            headerSize = 16;
            if (atomSize == 0) {
                atomSize = size - i;
                openEnded = true;
            }
        } else if (atomSize == 0) {
            atomSize = size - i;
            openEnded = true;
        }
        if (atomSize < headerSize) break;
        const bool truncated = atomSize > (size - i);
        uint64_t atomEnd = truncated ? size : (i + atomSize);

        if (std::memcmp(type, "ftyp", 4) == 0) out.hasFtyp = true;
        if (std::memcmp(type, "moov", 4) == 0) out.hasMoov = true;
        if (std::memcmp(type, "mdat", 4) == 0) {
            out.hasMdat = true;
            out.mdatEnd = atomEnd;
        }
        out.endOffset = std::max<uint64_t>(out.endOffset, atomEnd);

        if (openEnded || atomSize == 0 || truncated) break;
        i += static_cast<size_t>(atomSize);
    }
    return out.hasFtyp;
}

std::string extensionForIsobmffBrand(const uint8_t* data, size_t size) {
    if (!data || size < 12 || std::memcmp(data + 4, "ftyp", 4) != 0) return "mp4";
    const char* b = reinterpret_cast<const char*>(data + 8);
    if (std::memcmp(b, "qt  ", 4) == 0) return "mov";
    if (std::memcmp(b, "heic", 4) == 0 || std::memcmp(b, "heix", 4) == 0 ||
        std::memcmp(b, "hevc", 4) == 0 || std::memcmp(b, "mif1", 4) == 0 ||
        std::memcmp(b, "msf1", 4) == 0) return "heic";
    if (std::memcmp(b, "avif", 4) == 0 || std::memcmp(b, "avis", 4) == 0) return "avif";
    if (std::memcmp(b, "M4A ", 4) == 0 || std::memcmp(b, "M4B ", 4) == 0) return "m4a";
    if (std::memcmp(b, "M4V ", 4) == 0) return "m4v";
    if (std::memcmp(b, "crx ", 4) == 0) return "cr3";
    if (std::memcmp(b, "3gp", 3) == 0 || std::memcmp(b, "3g2", 3) == 0) return "3gp";
    return "mp4";
}

bool findTailMoov(const uint8_t* data, size_t size) {
    if (size < 16) return false;
    size_t scanStart = size > 65536 ? size - 65536 : 0;
    for (size_t i = size - 8; i >= scanStart; --i) {
        if (std::memcmp(data + i + 4, "moov", 4) == 0 && i >= 4) {
            uint32_t atomSize = readBe32(data + i);
            if (atomSize >= 8 && i + atomSize <= size) return true;
        }
        if (i == 0) break;
    }
    return false;
}

} // namespace

StructuralParseResult parseMp4Mov(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 12) return r;

    AtomWalk walk;
    if (!walkAtoms(data, size, walk)) return r;

    r.valid = true;
    r.extension = extensionForIsobmffBrand(data, size);
    r.confidence = 55;
    if (walk.hasMoov) r.confidence = 80;
    else if (findTailMoov(data, size)) r.confidence = 70;
    if (walk.hasMdat) r.confidence = std::max(r.confidence, 75);

    if (walk.hasMdat && walk.mdatEnd > 0) {
        r.size = walk.mdatEnd;
    } else {
        r.size = walk.endOffset;
    }
    if (r.size == 0) r.size = size;

    if (walk.hasMoov && walk.hasMdat && r.size <= size) r.confidence = 90;
    return r;
}

// CA-018: box walk with targeted reads. The old probe-only walk clamped mdat
// to the 1MB window, so a 2GB movie carved as "1MB valid" (moov in probe) or
// not at all (moov beyond probe). Only box headers are fetched here; the
// payload is never read.
StructuralParseResult parseIsobmffBounded(const uint8_t* probe, size_t probeSize,
                                          uint64_t probeAbsOffset, uint64_t maxBytes,
                                          const BoxHeaderReader& readAt) {
    StructuralParseResult r;
    if (!probe || probeSize < 8) return r;

    bool hasFtyp = false, hasMoov = false, hasMdat = false;
    uint64_t walkEnd = 0; // bytes from carve start
    uint64_t off = 0;
    const uint64_t limit = maxBytes;
    // W2: crafted 8-byte-box chains must not turn the walk into millions of
    // sector reads. Real files have well under 8k top-level boxes.
    uint64_t fetchBudget = 8192;
    uint8_t hdr[16];

    while (off + 8 <= limit) {
        const uint64_t abs = probeAbsOffset + off;
        const size_t inProbe = (off + 16 <= probeSize) ? 16 : (off + 8 <= probeSize ? 8 : 0);
        if (inProbe > 0) {
            std::memcpy(hdr, probe + off, inProbe);
        } else if (!readAt || fetchBudget == 0) {
            break;
        } else {
            --fetchBudget;
            if (!readAt(abs, 8, hdr)) break;
        }

        uint64_t atomSize = readBe32(hdr);
        const char* type = reinterpret_cast<const char*>(hdr + 4);
        const bool isMdat = std::memcmp(type, "mdat", 4) == 0;
        uint64_t headerSize = 8;
        if (atomSize == 1) {
            if (inProbe >= 16) {
                std::memcpy(hdr, probe + off, 16);
            } else if (!readAt || fetchBudget == 0) {
                break;
            } else {
                --fetchBudget;
                if (!readAt(abs, 16, hdr)) break;
            }
            atomSize = readBe64(hdr + 8);
            headerSize = 16;
        }
        if (atomSize == 0) {
            // Size 0 = "extends to end of file" — legal in unfinalized
            // recordings (power-loss dashcam/phone clips: mdat size 0), which
            // have no discoverable end for raw signature carving (left to
            // VideoReconstructor). Drop as unbounded rather than truncating to
            // a 24-byte ftyp phantom or emitting an arbitrary disk tail.
            if (isMdat || std::memcmp(type, "moov", 4) == 0) {
                return StructuralParseResult{};
            }
            break;
        }
        if (atomSize < headerSize) break;

        if (std::memcmp(type, "ftyp", 4) == 0) hasFtyp = true;
        else if (std::memcmp(type, "moov", 4) == 0) hasMoov = true;
        else if (isMdat) hasMdat = true;

        if (atomSize > limit - off) {
            // Truncated at the carve bound: the movie payload itself ending
            // here still bounds the file; anything else stops at the last
            // complete box.
            if (isMdat) {
                walkEnd = limit;
                off = limit;
            }
            break;
        }
        off += atomSize;
        walkEnd = off;
    }

    // BRAW: QuickTime-derived but carries no ftyp. The opener is the 8-byte
    // "wide" placeholder atom followed directly by mdat (Blackmagic layout).
    const bool brawOpener = probeSize >= 16 &&
        readBe32(probe) == 8 && std::memcmp(probe + 4, "wide", 4) == 0 &&
        std::memcmp(probe + 12, "mdat", 4) == 0;
    if (!hasFtyp && !(brawOpener && hasMdat)) return r;
    r.valid = true;
    r.extension = brawOpener ? "braw" : extensionForIsobmffBrand(probe, probeSize);
    r.confidence = brawOpener ? 80 : 65;
    if (!brawOpener && hasMdat) r.confidence = 80;
    if (hasMoov) r.confidence = 90;
    r.size = walkEnd > 0 ? walkEnd : off;
    return r;
}

bool probeUnfinalizedCameraMp4(const uint8_t* data, size_t len, UnfinalizedMp4Probe& out) {
    out = UnfinalizedMp4Probe{};
    if (!data || len < 16) return false;

    bool hasFtyp = false;
    bool brawOpener = false;
    size_t pos = 0;
    int boxes = 0;

    if (readBe32(data) == 8 && std::memcmp(data + 4, "wide", 4) == 0 &&
        std::memcmp(data + 12, "mdat", 4) == 0) {
        brawOpener = true;
    }

    while (pos + 8 <= len && boxes < 64) {
        ++boxes;
        const uint32_t size32 = readBe32(data + pos);
        const uint8_t* type = data + pos + 4;
        if (!isPrintableFourcc(type)) return false;

        uint64_t atomSize = size32;
        uint64_t headerSize = 8;
        bool wide64 = false;
        if (size32 == 1) {
            if (pos + 16 > len) return false;
            atomSize = readBe64(data + pos + 8);
            headerSize = 16;
            wide64 = true;
        }

        if (std::memcmp(type, "moov", 4) == 0) {
            // Already has moov — finalized container, not an unfinalized battery-pull clip.
            return false;
        }

        if (std::memcmp(type, "ftyp", 4) == 0) {
            if (atomSize < 12 || atomSize > 4096 || pos + atomSize > len) return false;
            if (!isPrintableFourcc(data + pos + 8)) return false;
            hasFtyp = true;
            out.brand.assign(reinterpret_cast<const char*>(data + pos + 8), 4);
            out.extension = extensionForIsobmffBrand(data + pos, static_cast<size_t>(atomSize));
            pos += static_cast<size_t>(atomSize);
            continue;
        }

        if (std::memcmp(type, "mdat", 4) == 0) {
            if (!hasFtyp && !brawOpener) return false;
            // Unfinalized camera mdat has 32-bit size == 0 OR 64-bit largesize == 0.
            if (atomSize != 0) return false;
            out.valid = true;
            out.mdatPayloadOffset = pos + headerSize;
            out.wide64Mdat = wide64;
            if (brawOpener && out.extension.empty()) {
                out.brand = "braw";
                out.extension = "braw";
            }
            return true;
        }

        if (atomSize < headerSize || atomSize > len - pos) return false;
        pos += static_cast<size_t>(atomSize);
    }
    return false;
}

bool isUnfinalizedCameraMp4(const uint8_t* data, size_t len) {
    UnfinalizedMp4Probe p;
    return probeUnfinalizedCameraMp4(data, len, p);
}

UnfinalizedMp4Probe scanUnfinalizedCameraMp4(
    const uint8_t* probe, size_t probeSize,
    uint64_t probeAbsOffset, uint64_t maxBytes,
    const std::function<bool(uint64_t offset, uint32_t len, uint8_t* out)>& readAt) {
    UnfinalizedMp4Probe out;
    if (!probe || probeSize < 16 || maxBytes < 24) return out;

    auto readWindow = [&](uint64_t relOff, uint32_t want, uint8_t* dst) -> bool {
        if (relOff > maxBytes || want > maxBytes - relOff) return false;
        if (relOff + want <= probeSize) {
            std::memcpy(dst, probe + static_cast<size_t>(relOff), want);
            return true;
        }
        if (!readAt) return false;
        return readAt(probeAbsOffset + relOff, want, dst);
    };

    bool hasFtyp = false;
    bool brawOpener = (readBe32(probe) == 8 && std::memcmp(probe + 4, "wide", 4) == 0 &&
                       std::memcmp(probe + 12, "mdat", 4) == 0);
    uint64_t off = 0;
    uint8_t hdr[16]{};

    for (int boxes = 0; boxes < 64 && off + 8 <= maxBytes; ++boxes) {
        if (!readWindow(off, 8, hdr)) return UnfinalizedMp4Probe{};
        const uint32_t size32 = readBe32(hdr);
        if (!isPrintableFourcc(hdr + 4)) return UnfinalizedMp4Probe{};

        uint64_t atomSize = size32;
        uint64_t headerSize = 8;
        bool wide64 = false;
        if (size32 == 1) {
            if (!readWindow(off, 16, hdr)) return UnfinalizedMp4Probe{};
            atomSize = readBe64(hdr + 8);
            headerSize = 16;
            wide64 = true;
        }

        if (std::memcmp(hdr + 4, "moov", 4) == 0) return UnfinalizedMp4Probe{};

        if (std::memcmp(hdr + 4, "ftyp", 4) == 0) {
            if (atomSize < 12 || atomSize > 4096 || atomSize > maxBytes - off) return UnfinalizedMp4Probe{};
            uint8_t ftypHdr[12]{};
            if (!readWindow(off, 12, ftypHdr)) return UnfinalizedMp4Probe{};
            if (!isPrintableFourcc(ftypHdr + 8)) return UnfinalizedMp4Probe{};
            hasFtyp = true;
            out.brand.assign(reinterpret_cast<const char*>(ftypHdr + 8), 4);
            out.extension = extensionForIsobmffBrand(ftypHdr, 12);
            off += atomSize;
            continue;
        }

        if (std::memcmp(hdr + 4, "mdat", 4) == 0) {
            if (!hasFtyp && !brawOpener) return UnfinalizedMp4Probe{};
            if (atomSize != 0) return UnfinalizedMp4Probe{};
            const uint64_t payOff = off + headerSize;
            if (payOff >= maxBytes) return UnfinalizedMp4Probe{};
            const uint32_t sniffLen = static_cast<uint32_t>(std::min<uint64_t>(64ull, maxBytes - payOff));
            uint8_t sniff[64]{};
            if (sniffLen < 6 || !readWindow(payOff, sniffLen, sniff)) return UnfinalizedMp4Probe{};
            if (!payloadLooksLikeCameraMedia(sniff, sniffLen)) return UnfinalizedMp4Probe{};
            out.valid = true;
            out.mdatPayloadOffset = payOff;
            out.wide64Mdat = wide64;
            if (brawOpener && out.extension.empty()) {
                out.brand = "braw";
                out.extension = "braw";
            }
            return out;
        }

        if (atomSize < headerSize || atomSize > maxBytes - off) return UnfinalizedMp4Probe{};
        off += atomSize;
    }
    return UnfinalizedMp4Probe{};
}

} // namespace carver
} // namespace byteback
