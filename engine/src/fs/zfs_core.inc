// Part 1: XDR nvlist, blkptr decode, uberblock scan, lzjb, fletcher4.
// Included by zfs_parser.cpp — not a standalone TU.

namespace {

uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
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

void decodeBlkptr(const uint8_t raw[128], Blkptr& out) {
    // dva_word[0]: asize bits 0..23 (units of 512, +0 bias), grid 24..31,
    // vdev 32..55; dva_word[1]: offset bits 0..62 (units of 512).
    for (int i = 0; i < 3; ++i) {
        const uint64_t w0 = rdLe64(raw + i * 16);
        const uint64_t w1 = rdLe64(raw + i * 16 + 8);
        out.dvaAsize[i] = (w0 & 0xFFFFFF) << 9;
        out.dvaVdev[i] = (w0 >> 32) & 0xFFFFFF;
        out.dvaOffset[i] = w1 & 0x7FFFFFFFFFFFFFFFULL;
    }
    const uint64_t prop = rdLe64(raw + 48);
    out.lsize = ((prop & 0xFFFF) + 1) << 9;
    out.psize = (((prop >> 16) & 0xFFFF) + 1) << 9;
    out.compress = static_cast<uint8_t>((prop >> 32) & 0x7F);
    out.embedded = ((prop >> 39) & 1) != 0;
    out.checksum = static_cast<uint8_t>((prop >> 40) & 0xFF);
    out.type = static_cast<uint8_t>((prop >> 48) & 0xFF);
    out.level = static_cast<uint8_t>((prop >> 56) & 0x1F);
    out.encrypted = ((prop >> 61) & 1) != 0;
    out.authenticated = ((prop >> 62) & 1) != 0;
    out.byteSwapped = ((prop >> 63) & 1) != 0;
    std::memcpy(out.cryptSalt, raw + 56, 8);
    if (out.encrypted) {
        // OpenZFS zio_crypt_decode_params_bp: 12-byte IV stored in blk_dva[2] (bytes 32..43).
        std::memcpy(out.cryptIv, raw + 32, 12);
        out.dvaAsize[2] = 0; // dva[2] holds IV, not a 3rd DVA copy
    } else {
        std::memset(out.cryptIv, 0, sizeof(out.cryptIv));
    }
    out.birth = rdLe64(raw + 64);
    out.fill = rdLe64(raw + 72);
    for (int i = 0; i < 4; ++i) out.cksum[i] = rdLe64(raw + 80 + i * 8);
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
                // back-reference: 2 bytes — high 6 bits len-1.. actually:
                // byte1: mlen in low bits? canonical lzjb:
                // copy byte pair: b0 = (matchlen-1 high) | offset high bits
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
                uint64_t v = 0;
                for (int i = 0; i < 8; ++i) v = (v << 8) | buf[off + i];
                return v;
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
