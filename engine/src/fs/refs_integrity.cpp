#include "fs/refs_integrity.h"
#include <cstring>

namespace byteback {

namespace {

uint32_t crc32cTable[256];
bool crc32cReady = false;

void initCrc32cTable() {
    if (crc32cReady) return;
    constexpr uint32_t kCrc32cPolyRef = 0x82F63B78u;
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t crc = i;
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? (kCrc32cPolyRef ^ (crc >> 1)) : (crc >> 1);
        }
        crc32cTable[i] = crc;
    }
    crc32cReady = true;
}

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

uint32_t crc32cZeroRange(const uint8_t* data, size_t len, size_t zeroStart, size_t zeroLen) {
    initCrc32cTable();
    uint32_t crc = 0xFFFFFFFFu;
    if (data) {
        for (size_t i = 0; i < len; ++i) {
            const uint8_t b = (i >= zeroStart && i < zeroStart + zeroLen) ? uint8_t{0} : data[i];
            crc = crc32cTable[(crc ^ b) & 0xFFu] ^ (crc >> 8);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

uint64_t crc64EcmaZeroRange(const uint8_t* data, size_t len, size_t zeroStart, size_t zeroLen) {
    constexpr uint64_t kPoly = 0x42F0E1EBA9EA3693ULL;
    uint64_t crc = 0;
    if (data) {
        for (size_t i = 0; i < len; ++i) {
            const uint8_t b = (i >= zeroStart && i < zeroStart + zeroLen) ? uint8_t{0} : data[i];
            crc ^= static_cast<uint64_t>(b) << 56;
            for (int bit = 0; bit < 8; ++bit) {
                crc = (crc & 0x8000000000000000ULL) ? ((crc << 1) ^ kPoly) : (crc << 1);
            }
        }
    }
    return crc;
}

} // namespace

uint32_t refsCrc32c(const uint8_t* data, size_t len) {
    initCrc32cTable();
    uint32_t crc = 0xFFFFFFFFu;
    if (data) {
        for (size_t i = 0; i < len; ++i) {
            crc = crc32cTable[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

uint32_t refsCrc32cSkip4(const uint8_t* data, size_t len, size_t skipOff) {
    initCrc32cTable();
    uint32_t crc = 0xFFFFFFFFu;
    if (data) {
        for (size_t i = 0; i < len; ++i) {
            if (i >= skipOff && i < skipOff + 4) continue;
            crc = crc32cTable[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

bool refsCrc32cSkip4MatchesLe(const uint8_t* data, size_t len, size_t skipOff) {
    if (!data || skipOff + 4 > len) return false;
    const uint32_t stored = static_cast<uint32_t>(data[skipOff]) |
                            (static_cast<uint32_t>(data[skipOff + 1]) << 8) |
                            (static_cast<uint32_t>(data[skipOff + 2]) << 16) |
                            (static_cast<uint32_t>(data[skipOff + 3]) << 24);
    return refsCrc32cSkip4(data, len, skipOff) == stored;
}

uint64_t refsCrc64Ecma(const uint8_t* data, size_t len) {
    constexpr uint64_t kPoly = 0x42F0E1EBA9EA3693ULL;
    uint64_t crc = 0;
    if (data) {
        for (size_t i = 0; i < len; ++i) {
            crc ^= static_cast<uint64_t>(data[i]) << 56;
            for (int b = 0; b < 8; ++b) {
                crc = (crc & 0x8000000000000000ULL) ? ((crc << 1) ^ kPoly) : (crc << 1);
            }
        }
    }
    return crc;
}

bool verifyRefsChecksum(RefsChecksumType type, const uint8_t* data, size_t len,
                        size_t start, size_t end, uint64_t stored) {
    if (!data || start > end || end > len) return false;
    if (type == RefsChecksumType::Crc32C) {
        const uint32_t got = refsCrc32c(data + start, end - start);
        return got == static_cast<uint32_t>(stored);
    }
    if (type == RefsChecksumType::Crc64Ecma) {
        return refsCrc64Ecma(data + start, end - start) == stored;
    }
    return false;
}

bool tryVerifyRefsMetadataPage(const uint8_t* page, size_t pageSize, int& confidenceOut) {
    // Real ReFS v3 metadata page self-reference checksum verification (libfsrefs spec):
    //   - 80-byte metadata block header ("SUPB" / "CHKP" / "MSB+"):
    //       +0x00 sig(4), +0x20..+0x3F blk[0..3](32) — note +0x30 (48) is blk[2], NOT a checksum!
    //   - SUPB body at +80: selfRefOffset (u32 @ +80+40 = +120), selfRefSize (u32 @ +80+44 = +124)
    //   - CHKP body at +80: selfRefOffset (u32 @ +80+8  = +88),  selfRefSize (u32 @ +80+12 = +92)
    //   - Self metadata_block_reference at page + selfRefOffset:
    //       v3 (size >= 48): RefsPageChecksum descriptor at +32:
    //         +2 checksumType (1 = CRC32C, 2 = CRC64-ECMA), +3 checksumDataOff, +4 checksumDataSize (4/8)
    //       v1 (size >= 24): RefsPageChecksum descriptor at +8 (same layout).
    //   - Checksum covers the full metadata page [0, pageSize) with the stored checksum field zeroed.
    if (!page || pageSize < 128) return false;

    uint32_t selfRefOff = 0;
    uint32_t selfRefSize = 0;
    if (std::memcmp(page, "SUPB", 4) == 0) {
        selfRefOff = readLe32(page + 80 + 40);
        selfRefSize = readLe32(page + 80 + 44);
    } else if (std::memcmp(page, "CHKP", 4) == 0) {
        selfRefOff = readLe32(page + 80 + 8);
        selfRefSize = readLe32(page + 80 + 12);
    } else if (std::memcmp(page, "MSB+", 4) == 0) {
        // Optional MSB+ self-reference descriptor when embedded at +80+40/+80+44.
        selfRefOff = readLe32(page + 80 + 40);
        selfRefSize = readLe32(page + 80 + 44);
    } else {
        return false;
    }

    if (selfRefOff < 80u || selfRefSize < 24u) return false;
    if (selfRefOff > pageSize || selfRefSize > pageSize - selfRefOff) return false;

    const size_t descRel = (selfRefSize >= 48u) ? 32u : 8u;
    if (descRel + 8u > selfRefSize) return false;

    const uint8_t* desc = page + selfRefOff + descRel;
    const uint8_t csumType = desc[2];
    const uint8_t csumDataOff = desc[3];
    const uint16_t csumDataSize = readLe16(desc + 4);

    if (csumDataOff < 6u) return false;
    if (static_cast<size_t>(descRel) + static_cast<size_t>(csumDataOff) + csumDataSize > selfRefSize) {
        return false;
    }

    const size_t csumFieldOff = static_cast<size_t>(selfRefOff) + descRel + csumDataOff;
    if (csumFieldOff + csumDataSize > pageSize) return false;

    if (csumType == static_cast<uint8_t>(RefsChecksumType::Crc32C) && csumDataSize == 4u) {
        const uint32_t stored = readLe32(page + csumFieldOff);
        if (stored == 0) return false;
        const uint32_t got = crc32cZeroRange(page, pageSize, csumFieldOff, 4u);
        confidenceOut = (got == stored) ? 95 : 35;
        return true;
    }
    if (csumType == static_cast<uint8_t>(RefsChecksumType::Crc64Ecma) && csumDataSize == 8u) {
        const uint64_t stored = readLe64(page + csumFieldOff);
        if (stored == 0) return false;
        const uint64_t got = crc64EcmaZeroRange(page, pageSize, csumFieldOff, 8u);
        confidenceOut = (got == stored) ? 95 : 35;
        return true;
    }
    return false;
}

} // namespace byteback
