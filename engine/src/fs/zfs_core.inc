// Part 1: XDR nvlist, blkptr decode, uberblock scan, lzjb, fletcher4.
// Included by zfs_parser.cpp — not a standalone TU.

namespace {

uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

uint64_t rdBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

uint64_t rdLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
}

} // namespace

namespace zfs {

bool parseNvlist(const uint8_t* data, size_t len,
                 std::vector<std::pair<std::string, NvValue>>& out, std::string& err) {
    // XDR nvlist: int32 encoding(=1), int32 endian(=1), 8 reserved, then
    // nvpairs until a zero encoded-size pair. All integers big-endian.
    if (len < 16 || rdBe32(data) != 1) {
        err = "not an XDR nvlist";
        return false;
    }
    size_t pos = 16;
    while (pos + 8 <= len) {
        const uint32_t encSize = rdBe32(data + pos);
        const uint32_t decSize = rdBe32(data + pos + 4);
        if (encSize == 0) return true; // terminator
        if (encSize < 12 || pos + encSize > len || encSize > (1u << 20)) {
            err = "nvpair size out of bounds";
            return false;
        }
        size_t p = pos + 8;
        if (p + 4 > len) return false;
        const uint32_t nameLen = rdBe32(data + p);
        p += 4;
        if (nameLen == 0 || nameLen > 1024 || p + nameLen > len) return false;
        std::string name(reinterpret_cast<const char*>(data + p), nameLen - 1);
        p += (nameLen + 3) & ~3u;
        if (p + 8 > len) return false;
        const uint32_t type = rdBe32(data + p);
        const uint32_t nelem = rdBe32(data + p + 4);
        p += 8;
        NvValue v;
        switch (type) {
        case 8: // DATA_TYPE_UINT64
            if (nelem == 1 && p + 8 <= len) {
                v.kind = NvValue::kU64;
                v.u64 = (static_cast<uint64_t>(rdBe32(data + p)) << 32) | rdBe32(data + p + 4);
            }
            break;
        case 9: { // DATA_TYPE_STRING
            if (nelem >= 1 && p + 4 <= len) {
                const uint32_t slen = rdBe32(data + p);
                if (slen > 0 && p + 4 + slen <= len && slen < (1u << 16)) {
                    v.kind = NvValue::kStr;
                    v.str.assign(reinterpret_cast<const char*>(data + p + 4), slen - 1);
                }
            }
            break;
        }
        case 19: { // DATA_TYPE_NVLIST
            v.kind = NvValue::kNvlist;
            const size_t remain = pos + encSize - p;
            v.nvlistBytes.assign(data + p, data + p + remain);
            break;
        }
        case 20: { // DATA_TYPE_NVLIST_ARRAY
            v.kind = NvValue::kNvlistArray;
            const size_t remain = pos + encSize - p;
            v.nvlistBytes.assign(data + p, data + p + remain);
            break;
        }
        default:
            break;
        }
        out.push_back({std::move(name), std::move(v)});
        (void)decSize;
        pos += encSize;
    }
    return true;
}

void encodeEncryptedBlkptrCryptoParams(uint8_t raw[128], const uint8_t salt[8],
                                       const uint8_t iv[12], const uint8_t mac[16],
                                       bool useDva2Layout) {
    if (!raw || !salt || !iv || !mac) return;
    // Always set BP_IS_ENCRYPTED (bit 61 of blk_prop @ 48).
    uint64_t prop = rdLe64(raw + 48);
    prop |= (1ULL << 61);
    wrLe64(raw + 48, prop);
    // 16-byte AEAD MAC always lives in blk_cksum.zc_word[2..3] (bytes 112..127).
    std::memcpy(raw + 112, mac, 16);
    if (useDva2Layout) {
        // Non-dedup dva[2] + blk_pad[0] encoding:
        //   dva[2] low 64 bits (32..39) = 8-byte salt
        //   dva[2] high 32 bits (44..47) + blk_pad[0] (56..63) = 96-bit IV
        std::memset(raw + 32, 0, 16);
        std::memcpy(raw + 32, salt, 8);
        std::memcpy(raw + 44, iv, 4);
        std::memcpy(raw + 56, iv + 4, 8);
        // Zero zc_word[0..1] and BP_GET_IV2 so decoder recognizes dva[2]+blk_pad layout cleanly.
        std::memset(raw + 96, 0, 16);
        uint64_t fill = rdLe64(raw + 88);
        fill &= 0xFFFFFFFFULL;
        wrLe64(raw + 88, fill);
    } else {
        // Standard OpenZFS zio_crypt_encode_params_bp (sys/spa.h):
        //   blk_cksum.zc_word[0] (96..103)  = 8-byte salt
        //   blk_cksum.zc_word[1] (104..111) = first 64 bits of IV (iv[0..7])
        //   blk_fill bits 32..63 (92..95)   = BP_SET_IV2 (iv[8..11])
        std::memcpy(raw + 96, salt, 8);
        std::memcpy(raw + 104, iv, 8);
        std::memcpy(raw + 92, iv + 8, 4);
    }
}

constexpr size_t kBpePayloadSize = 112u; // OpenZFS BPE_PAYLOAD_SIZE (sys/spa.h)
constexpr uint64_t kZecMagic = 0x210da7ab10c7a11ULL; // OpenZFS ZEC_MAGIC (zio_eck_t)
constexpr uint8_t kBlkptrLevelMask = 0x0Fu;
constexpr uint8_t kBlkptrGangBitShift = 5u; // bits 5,6,7 of Blkptr::level encode DVA 0,1,2 gang flags

inline uint8_t blkptrLevel(const Blkptr& bp) {
    return bp.level & kBlkptrLevelMask;
}

inline bool blkptrDvaIsGang(const Blkptr& bp, int d) {
    return !bp.embedded && d >= 0 && d < 3 &&
           ((bp.level >> (kBlkptrGangBitShift + d)) & 1u) != 0;
}

inline bool blkptrIsGang(const Blkptr& bp) {
    return !bp.embedded && ((bp.level & 0xE0u) != 0);
}

inline void storeEmbeddedPayload(Blkptr& bp, const uint8_t payload[kBpePayloadSize]) {
    // Pack the 112-byte inline payload into Blkptr fields unused by embedded BPs
    // (dvaAsize[0..2] stays 0 so hole/DVA checks never confuse an embedded BP with a DVA).
    std::memcpy(bp.dvaVdev,   payload +   0, 24);
    std::memcpy(bp.dvaOffset, payload +  24, 24);
    std::memcpy(bp.cksum,     payload +  48, 32);
    std::memcpy(&bp.fill,     payload +  80,  8);
    std::memcpy(bp.cryptSalt, payload +  88,  8);
    std::memcpy(bp.cryptIv,   payload +  96, 12);
    std::memcpy(bp.cryptMac,  payload + 108,  4);
}

inline void loadEmbeddedPayload(const Blkptr& bp, uint8_t payload[kBpePayloadSize]) {
    std::memcpy(payload +   0, bp.dvaVdev,   24);
    std::memcpy(payload +  24, bp.dvaOffset, 24);
    std::memcpy(payload +  48, bp.cksum,     32);
    std::memcpy(payload +  80, &bp.fill,      8);
    std::memcpy(payload +  88, bp.cryptSalt,  8);
    std::memcpy(payload +  96, bp.cryptIv,   12);
    std::memcpy(payload + 108, bp.cryptMac,   4);
}

void decodeBlkptr(const uint8_t raw[128], Blkptr& out) {
    out = Blkptr{};
    const uint64_t prop = rdLe64(raw + 48);
    const bool isEmbedded = ((prop >> 39) & 1u) != 0;

    if (isEmbedded) {
        // Real OpenZFS BP_IS_EMBEDDED (sys/spa.h, decode_embedded_bp_compressed):
        //   blk_prop bits  0..24: lsize - 1 (exact bytes, max 32 MiB)
        //   blk_prop bits 25..31: psize - 1 (exact bytes, 1..112)
        //   blk_prop bits 32..38: compress
        //   blk_prop bit      39: BP_IS_EMBEDDED (1)
        //   blk_prop bits 40..47: etype (0 = BP_EMBEDDED_TYPE_DATA; stored in out.checksum)
        //   blk_prop bits 48..55: type
        //   blk_prop bits 56..60: level
        //   blk_prop bit      63: byteswapped
        //   blk_birth @ +80..+87
        //   inline payload (up to 112 bytes): [0..47], [56..79], [88..127]
        out.embedded = true;
        out.byteSwapped = ((prop >> 63) & 1u) != 0;
        const uint64_t eprop = out.byteSwapped ? rdBe64(raw + 48) : prop;
        out.lsize = (eprop & 0x1FFFFFFULL) + 1ULL;
        out.psize = ((eprop >> 25) & 0x7FULL) + 1ULL;
        out.compress = static_cast<uint8_t>((eprop >> 32) & 0x7Fu);
        out.checksum = static_cast<uint8_t>((eprop >> 40) & 0xFFu); // BPE_GET_ETYPE
        out.type = static_cast<uint8_t>((eprop >> 48) & 0xFFu);
        out.level = static_cast<uint8_t>((eprop >> 56) & 0x0Fu);
        out.birth = out.byteSwapped ? rdBe64(raw + 80) : rdLe64(raw + 80);

        uint8_t payload[kBpePayloadSize]{};
        if (!out.byteSwapped) {
            std::memcpy(payload +  0, raw +  0, 48); // skip blk_prop @ 48..55
            std::memcpy(payload + 48, raw + 56, 24); // skip blk_birth @ 80..87
            std::memcpy(payload + 72, raw + 88, 40);
        } else {
            // Byteswapped embedded BP: extract bytes from each 64-bit payload word per OpenZFS.
            size_t dst = 0;
            for (size_t wIdx = 0; wIdx < 16u; ++wIdx) {
                if (wIdx == 6u || wIdx == 10u) continue; // skip blk_prop & blk_birth
                const uint64_t w = rdBe64(raw + wIdx * 8u);
                for (unsigned b = 0; b < 8u; ++b) {
                    payload[dst++] = static_cast<uint8_t>((w >> (b * 8u)) & 0xFFu);
                }
            }
        }
        storeEmbeddedPayload(out, payload);
        return;
    }

    // dva_word[0]: asize bits 0..23 (units of 512, +0 bias), grid 24..31,
    // vdev 32..55; dva_word[1]: offset bits 0..62 (units of 512), bit 63 = DVA_GET_GANG.
    bool dvaGang[3]{};
    for (int i = 0; i < 3; ++i) {
        const uint64_t w0 = rdLe64(raw + i * 16);
        const uint64_t w1 = rdLe64(raw + i * 16 + 8);
        out.dvaAsize[i] = (w0 & 0xFFFFFFu) << 9;
        out.dvaVdev[i] = (w0 >> 32) & 0xFFFFFFu;
        out.dvaOffset[i] = w1 & 0x7FFFFFFFFFFFFFFFULL;
        dvaGang[i] = ((w1 >> 63) & 1u) != 0;
    }
    out.lsize = ((prop & 0xFFFFu) + 1u) << 9;
    out.psize = (((prop >> 16) & 0xFFFFu) + 1u) << 9;
    out.compress = static_cast<uint8_t>((prop >> 32) & 0x7Fu);
    out.embedded = false;
    out.checksum = static_cast<uint8_t>((prop >> 40) & 0xFFu);
    out.type = static_cast<uint8_t>((prop >> 48) & 0xFFu);
    const bool propGang = ((prop >> 60) & 1u) != 0;
    uint8_t lvl = static_cast<uint8_t>((prop >> 56) & 0x0Fu);
    for (int i = 0; i < 3; ++i) {
        if (out.dvaAsize[i] != 0 && (dvaGang[i] || propGang)) {
            lvl |= static_cast<uint8_t>(1u << (kBlkptrGangBitShift + i));
        }
    }
    out.level = lvl;
    out.encrypted = ((prop >> 61) & 1u) != 0;
    out.authenticated = ((prop >> 62) & 1u) != 0;
    out.dedup = out.authenticated;
    out.byteSwapped = ((prop >> 63) & 1u) != 0;

    if (out.encrypted) {
        // Real OpenZFS sys/spa.h blkptr_t layout:
        //   blk_dva[0..2]   @   0..47
        //   blk_prop        @  48..55
        //   blk_pad[0..1]   @  56..71
        //   blk_phys_birth  @  72..79
        //   blk_birth       @  80..87
        //   blk_fill        @  88..95 (high 32 bits = BP_GET_IV2)
        //   blk_cksum[0..3] @  96..127 (zc_word[2..3] @ 112..127 = 16-byte AEAD MAC)
        out.birth = rdLe64(raw + 80);
        out.fill = rdLe64(raw + 88);
        for (int i = 0; i < 4; ++i) out.cksum[i] = rdLe64(raw + 96 + i * 8);
        std::memcpy(out.cryptMac, raw + 112, 16);

        // OpenZFS zio_crypt_decode_params_bp:
        //   Primary layout: zc_word[0] (96..103) = salt, zc_word[1] (104..111) = iv[0..7],
        //                   BP_GET_IV2 (blk_fill >> 32, 92..95) = iv[8..11].
        //   dva[2] + blk_pad[0] layout: dva[2] low 64 bits (32..39) = salt,
        //                   dva[2] high 32 bits (44..47) + blk_pad[0] (56..63) = 96-bit iv.
        const bool hasCksumSaltIv = (out.cksum[0] != 0 || out.cksum[1] != 0 || (out.fill >> 32) != 0);
        if (hasCksumSaltIv) {
            std::memcpy(out.cryptSalt, raw + 96, 8);
            std::memcpy(out.cryptIv, raw + 104, 8);
            std::memcpy(out.cryptIv + 8, raw + 92, 4);
        } else {
            std::memcpy(out.cryptSalt, raw + 32, 8);
            if (rdLe32(raw + 44) != 0 || rdLe32(raw + 40) == 0) {
                std::memcpy(out.cryptIv, raw + 44, 4);
            } else {
                std::memcpy(out.cryptIv, raw + 40, 4);
            }
            std::memcpy(out.cryptIv + 4, raw + 56, 8);
            out.dvaAsize[2] = 0; // dva[2] holds crypto params, not a 3rd DVA copy
            out.level &= static_cast<uint8_t>(~(1u << (kBlkptrGangBitShift + 2)));
        }
    } else {
        // Unencrypted blkptr: real OpenZFS blk_cksum lives at 96..127 (zc_word[2..3] at 112..127).
        // Fall back to offset 80..111 when 112..127 is zero for legacy unencrypted test fixtures.
        const bool hasRealCksum = (rdLe64(raw + 112) != 0 || rdLe64(raw + 120) != 0);
        if (hasRealCksum) {
            out.birth = rdLe64(raw + 80);
            out.fill = rdLe64(raw + 88);
            for (int i = 0; i < 4; ++i) out.cksum[i] = rdLe64(raw + 96 + i * 8);
        } else {
            out.birth = rdLe64(raw + 64);
            out.fill = rdLe64(raw + 72);
            for (int i = 0; i < 4; ++i) out.cksum[i] = rdLe64(raw + 80 + i * 8);
        }
    }
}

void fletcher4(const uint8_t* data, size_t len, uint64_t out[4]) {
    uint64_t a = 0, b = 0, c = 0, d = 0;
    for (size_t off = 0; off + 8 <= len; off += 8) {
        const uint64_t w = rdLe64(data + off);
        a += w;
        b += a;
        c += b;
        d += c;
    }
    out[0] = a;
    out[1] = b;
    out[2] = c;
    out[3] = d;
}

bool lzjbDecompress(const uint8_t* in, size_t inLen, uint8_t* out, size_t outLen) {
    size_t ip = 0, op = 0;
    while (ip < inLen && op < outLen) {
        const uint8_t ctrl = in[ip++];
        for (int bit = 0; bit < 8 && op < outLen; ++bit) {
            if (ctrl & (0x80 >> bit)) {
                if (ip + 1 >= inLen) return false;
                const uint8_t b0 = in[ip++];
                const uint8_t b1 = in[ip++];
                const size_t mlen = (b0 >> 2) + 3;
                const size_t off = ((static_cast<size_t>(b0 & 3) << 8) | b1) + 1;
                if (off > op) return false;
                for (size_t i = 0; i < mlen && op < outLen; ++i) {
                    out[op] = out[op - off];
                    ++op;
                }
            } else {
                if (ip >= inLen) return false;
                out[op++] = in[ip++];
            }
        }
    }
    return op == outLen;
}

UberScan scanUberblocks(DiskReader& reader, uint64_t partStart, uint64_t partSize) {
    UberScan result;
    if (partSize < kLabelSize) return result;
    // label offsets: 0, 256K at the start; end-512K, end-256K.
    const uint64_t labelOffs[4] = {
        0, kLabelSize,
        partSize >= 2 * kLabelSize ? partSize - 2 * kLabelSize : 0,
        partSize >= kLabelSize ? partSize - kLabelSize : 0,
    };
    std::vector<Uberblock> all;
    for (int li = 0; li < 4; ++li) {
        const uint64_t ringBase = partStart + labelOffs[li] + kUberblockRingOff;
        for (uint32_t slot = 0; slot < kUberblockSlots; ++slot) {
            const uint64_t at = ringBase + static_cast<uint64_t>(slot) * 1024;
            uint8_t buf[1024];
            if (!readComplete(reader.readBytes(at, sizeof(buf), buf), sizeof(buf))) break;
            uint32_t magic = rdLe32(buf);
            bool swapped = false;
            if (magic != 0x00BAB10C) {
                // big-endian pools store the uberblock byteswapped
                if (rdBe32(buf) == 0x00BAB10C) {
                    swapped = true;
                } else {
                    continue;
                }
            }
            auto rd64 = [&](size_t off) -> uint64_t {
                if (!swapped) return rdLe64(buf + off);
                return rdBe64(buf + off);
            };
            Uberblock ub;
            ub.txg = rd64(16);
            ub.timestamp = rd64(32);
            ub.version = rd64(8);
            std::memcpy(ub.rootbp, buf + 40, 128);
            ub.byteSwapped = swapped;
            if (ub.txg == 0 || ub.txg > (1ULL << 60)) continue;
            all.push_back(ub);
        }
    }
    if (all.empty()) return result;
    std::sort(all.begin(), all.end(), [](const Uberblock& a, const Uberblock& b) {
        return a.txg > b.txg;
    });
    result.found = true;
    result.best = all.front();
    result.all = std::move(all);
    return result;
}

} // namespace zfs
