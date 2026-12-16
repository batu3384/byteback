#include "crypto/byteback_sha256.h"
#include <algorithm>
#include <cstring>
#include <vector>

namespace byteback {
namespace crypto {

namespace {

constexpr uint32_t kK[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
inline uint32_t ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
inline uint32_t maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
inline uint32_t s0(uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
inline uint32_t s1(uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
inline uint32_t g0(uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
inline uint32_t g1(uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }

void transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) w[i] = g1(w[i - 2]) + w[i - 7] + g0(w[i - 15]) + w[i - 16];
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = h + s1(e) + ch(e, f, g) + kK[i] + w[i];
        uint32_t t2 = s0(a) + maj(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

std::string digestToHex(const uint8_t digest[32]) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (int i = 0; i < 32; ++i) {
        out[i * 2] = kHex[digest[i] >> 4];
        out[i * 2 + 1] = kHex[digest[i] & 0x0F];
    }
    return out;
}

void scrubCryptoBuf(void* p, size_t len) {
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < len; ++i) vp[i] = 0;
}

} // namespace

Sha256::Sha256()
    : state_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19},
      buf_{},
      bufLen_(0),
      totalBytes_(0) {}

void Sha256::update(const uint8_t* data, size_t len) {
    if (!data || len == 0) return;
    totalBytes_ += len;
    size_t off = 0;
    if (bufLen_ > 0) {
        const size_t take = std::min<size_t>(64 - bufLen_, len);
        std::memcpy(buf_ + bufLen_, data, take);
        bufLen_ += take;
        off += take;
        if (bufLen_ == 64) {
            transform(state_, buf_);
            bufLen_ = 0;
        }
    }
    while (off + 64 <= len) {
        transform(state_, data + off);
        off += 64;
    }
    if (off < len) {
        bufLen_ = len - off;
        std::memcpy(buf_, data + off, bufLen_);
    }
}

void Sha256::final(uint8_t out[32]) {
    uint8_t pad[64];
    std::memset(pad, 0, sizeof(pad));
    if (bufLen_ > 0) std::memcpy(pad, buf_, bufLen_);
    pad[bufLen_] = 0x80;
    if (bufLen_ >= 56) {
        transform(state_, pad);
        std::memset(pad, 0, sizeof(pad));
    }
    const uint64_t bits = totalBytes_ * 8;
    for (int i = 0; i < 8; ++i) pad[63 - i] = static_cast<uint8_t>(bits >> (8 * i));
    transform(state_, pad);
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = static_cast<uint8_t>(state_[i] >> 24);
        out[i * 4 + 1] = static_cast<uint8_t>(state_[i] >> 16);
        out[i * 4 + 2] = static_cast<uint8_t>(state_[i] >> 8);
        out[i * 4 + 3] = static_cast<uint8_t>(state_[i]);
    }
    scrubCryptoBuf(pad, sizeof(pad));
    scrubCryptoBuf(buf_, sizeof(buf_));
    scrubCryptoBuf(state_, sizeof(state_));
    bufLen_ = 0;
    totalBytes_ = 0;
}

std::string Sha256::finalHex() {
    uint8_t digest[32];
    final(digest);
    std::string hex = digestToHex(digest);
    scrubCryptoBuf(digest, sizeof(digest));
    return hex;
}

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    Sha256 ctx;
    ctx.update(data, len);
    ctx.final(out);
}

std::string sha256Hex(const uint8_t* data, size_t len) {
    Sha256 ctx;
    ctx.update(data, len);
    return ctx.finalHex();
}

void hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t out[32]) {
    uint8_t kh[32]{};
    const uint8_t* k = key;
    size_t kn = keyLen;
    if (kn > 64) {
        sha256(key, keyLen, kh);
        k = kh;
        kn = 32;
    }
    uint8_t ipad[64];
    uint8_t opad[64];
    std::memset(ipad, 0x36, 64);
    std::memset(opad, 0x5c, 64);
    for (size_t i = 0; i < kn; ++i) {
        ipad[i] = static_cast<uint8_t>(ipad[i] ^ k[i]);
        opad[i] = static_cast<uint8_t>(opad[i] ^ k[i]);
    }
    Sha256 inner;
    inner.update(ipad, 64);
    if (data && dataLen) inner.update(data, dataLen);
    uint8_t idig[32];
    inner.final(idig);
    Sha256 outer;
    outer.update(opad, 64);
    outer.update(idig, 32);
    outer.final(out);
    scrubCryptoBuf(kh, sizeof(kh));
    scrubCryptoBuf(ipad, sizeof(ipad));
    scrubCryptoBuf(opad, sizeof(opad));
    scrubCryptoBuf(idig, sizeof(idig));
    scrubCryptoBuf(&inner, sizeof(inner));
    scrubCryptoBuf(&outer, sizeof(outer));
}

void pbkdf2HmacSha256(const uint8_t* pass, size_t passLen, const uint8_t* salt, size_t saltLen,
                      uint32_t iter, uint8_t* out, size_t outLen) {
    if (!out || outLen == 0 || iter == 0) return;
    uint32_t block = 1;
    size_t done = 0;
    while (done < outLen) {
        uint8_t u[32];
        std::vector<uint8_t> msg(saltLen + 4);
        if (salt && saltLen) std::memcpy(msg.data(), salt, saltLen);
        msg[saltLen] = static_cast<uint8_t>(block >> 24);
        msg[saltLen + 1] = static_cast<uint8_t>(block >> 16);
        msg[saltLen + 2] = static_cast<uint8_t>(block >> 8);
        msg[saltLen + 3] = static_cast<uint8_t>(block);
        hmacSha256(pass, passLen, msg.data(), msg.size(), u);
        uint8_t t[32];
        std::memcpy(t, u, 32);
        for (uint32_t i = 1; i < iter; ++i) {
            hmacSha256(pass, passLen, u, 32, u);
            for (int b = 0; b < 32; ++b) t[b] = static_cast<uint8_t>(t[b] ^ u[b]);
        }
        const size_t n = std::min<size_t>(outLen - done, 32);
        std::memcpy(out + done, t, n);
        scrubCryptoBuf(u, sizeof(u));
        scrubCryptoBuf(t, sizeof(t));
        done += n;
        ++block;
    }
}

} // namespace crypto
} // namespace byteback
