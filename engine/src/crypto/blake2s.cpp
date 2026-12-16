#include "crypto/byteback_blake2s.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace byteback {
namespace crypto {
namespace {

constexpr uint32_t kIv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

constexpr uint8_t kSigma[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0}
};

inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

inline uint32_t load32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store32le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

struct Blake2sCtx {
    uint32_t h[8]{};
    uint8_t buf[64]{};
    size_t bufLen = 0;
    uint64_t count = 0;
};

inline void g(uint32_t v[16], unsigned a, unsigned b, unsigned c, unsigned d,
              uint32_t x, uint32_t y) {
    v[a] = v[a] + v[b] + x;
    v[d] = rotr32(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y;
    v[d] = rotr32(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 7);
}

void compress(Blake2sCtx& ctx, const uint8_t block[64], bool last) {
    uint32_t m[16];
    for (unsigned i = 0; i < 16; ++i) m[i] = load32le(block + i * 4);

    uint32_t v[16];
    for (unsigned i = 0; i < 8; ++i) v[i] = ctx.h[i];
    for (unsigned i = 0; i < 8; ++i) v[i + 8] = kIv[i];
    v[12] ^= static_cast<uint32_t>(ctx.count);
    v[13] ^= static_cast<uint32_t>(ctx.count >> 32);
    if (last) v[14] = ~v[14];

    for (unsigned r = 0; r < 10; ++r) {
        const uint8_t* s = kSigma[r];
        g(v, 0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
        g(v, 1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
        g(v, 2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
        g(v, 3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
        g(v, 0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
        g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
        g(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
    }

    for (unsigned i = 0; i < 8; ++i) ctx.h[i] ^= v[i] ^ v[i + 8];
}

void init(Blake2sCtx& ctx) {
    std::memcpy(ctx.h, kIv, sizeof(ctx.h));
    // BLAKE2s parameter block: digest length 32, key length 0, fanout 1, depth 1.
    ctx.h[0] ^= 0x01010020u;
    ctx.bufLen = 0;
    ctx.count = 0;
    std::memset(ctx.buf, 0, sizeof(ctx.buf));
}

void update(Blake2sCtx& ctx, const uint8_t* data, size_t len) {
    if (!data || len == 0) return;
    while (len > 0) {
        const size_t room = sizeof(ctx.buf) - ctx.bufLen;
        if (len <= room) {
            std::memcpy(ctx.buf + ctx.bufLen, data, len);
            ctx.bufLen += len;
            return;
        }
        std::memcpy(ctx.buf + ctx.bufLen, data, room);
        data += room;
        len -= room;
        ctx.count += sizeof(ctx.buf);
        compress(ctx, ctx.buf, false);
        ctx.bufLen = 0;
    }
}

void final(Blake2sCtx& ctx, uint8_t out[32]) {
    ctx.count += ctx.bufLen;
    std::memset(ctx.buf + ctx.bufLen, 0, sizeof(ctx.buf) - ctx.bufLen);
    compress(ctx, ctx.buf, true);
    for (unsigned i = 0; i < 8; ++i) store32le(out + i * 4, ctx.h[i]);
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(ctx.h);
    for (size_t i = 0; i < sizeof(ctx.h); ++i) p[i] = 0;
    p = ctx.buf;
    for (size_t i = 0; i < sizeof(ctx.buf); ++i) p[i] = 0;
    ctx.bufLen = 0;
    ctx.count = 0;
}

} // namespace

void blake2s256(const uint8_t* data, size_t len, uint8_t out[32]) {
    Blake2sCtx ctx;
    init(ctx);
    update(ctx, data, len);
    final(ctx, out);
}

void hmacBlake2s256(const uint8_t* key, size_t keyLen,
                    const uint8_t* data, size_t len, uint8_t out[32]) {
    uint8_t keyBlock[64] = {};
    uint8_t keyHash[32];
    if (keyLen > sizeof(keyBlock)) {
        blake2s256(key, keyLen, keyHash);
        std::memcpy(keyBlock, keyHash, sizeof(keyHash));
        volatile uint8_t* p = keyHash;
        for (size_t i = 0; i < sizeof(keyHash); ++i) p[i] = 0;
    } else if (key && keyLen != 0) {
        std::memcpy(keyBlock, key, keyLen);
    }

    uint8_t pad[64];
    Blake2sCtx inner;
    init(inner);
    for (size_t i = 0; i < sizeof(pad); ++i) pad[i] = static_cast<uint8_t>(keyBlock[i] ^ 0x36);
    update(inner, pad, sizeof(pad));
    update(inner, data, len);
    uint8_t innerDigest[32];
    final(inner, innerDigest);

    Blake2sCtx outer;
    init(outer);
    for (size_t i = 0; i < sizeof(pad); ++i) pad[i] = static_cast<uint8_t>(keyBlock[i] ^ 0x5c);
    update(outer, pad, sizeof(pad));
    update(outer, innerDigest, sizeof(innerDigest));
    final(outer, out);

    volatile uint8_t* p = keyBlock;
    for (size_t i = 0; i < sizeof(keyBlock); ++i) p[i] = 0;
    p = pad;
    for (size_t i = 0; i < sizeof(pad); ++i) p[i] = 0;
    p = innerDigest;
    for (size_t i = 0; i < sizeof(innerDigest); ++i) p[i] = 0;
}

void pbkdf2HmacBlake2s256(const uint8_t* pass, size_t passLen,
                          const uint8_t* salt, size_t saltLen, uint32_t iterations,
                          uint8_t* out, size_t outLen) {
    if (!out || iterations == 0) return;
    uint32_t blockIndex = 1;
    size_t produced = 0;
    while (produced < outLen) {
        std::vector<uint8_t> first(saltLen + 4);
        if (saltLen != 0) std::memcpy(first.data(), salt, saltLen);
        first[saltLen] = static_cast<uint8_t>(blockIndex >> 24);
        first[saltLen + 1] = static_cast<uint8_t>(blockIndex >> 16);
        first[saltLen + 2] = static_cast<uint8_t>(blockIndex >> 8);
        first[saltLen + 3] = static_cast<uint8_t>(blockIndex);
        uint8_t u[32];
        uint8_t t[32];
        hmacBlake2s256(pass, passLen, first.data(), first.size(), u);
        std::memcpy(t, u, sizeof(t));
        for (uint32_t i = 1; i < iterations; ++i) {
            hmacBlake2s256(pass, passLen, u, sizeof(u), u);
            for (size_t k = 0; k < sizeof(t); ++k) t[k] = static_cast<uint8_t>(t[k] ^ u[k]);
        }
        const size_t n = std::min<size_t>(outLen - produced, sizeof(t));
        std::memcpy(out + produced, t, n);
        produced += n;
        ++blockIndex;
        volatile uint8_t* p = u;
        for (size_t i = 0; i < sizeof(u); ++i) p[i] = 0;
        p = t;
        for (size_t i = 0; i < sizeof(t); ++i) p[i] = 0;
    }
}

} // namespace crypto
} // namespace byteback
