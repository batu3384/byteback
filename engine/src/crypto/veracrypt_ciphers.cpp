#include "crypto/veracrypt_ciphers.h"
#include "crypto/byteback_aes.h"

#include <mbedtls/camellia.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace byteback {
namespace crypto {
namespace {

inline void scrubLocal(void* p, size_t n) {
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) vp[i] = 0;
}

inline uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

inline uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

// ============================================================================
// Serpent-256 (Anderson, Biham, Knudsen — AES finalist standard bit-slice)
// ============================================================================

// Canonical Serpent S-boxes and inverse S-boxes (official Anderson/Biham/Knudsen spec)
constexpr uint8_t kSerpentSbox[8][16] = {
    { 3, 8,15, 1,10, 6, 5,11,14,13, 4, 2, 7, 0, 9,12},
    {15,12, 2, 7, 9, 0, 5,10, 1,11,14, 8, 6,13, 3, 4},
    { 8, 6, 7, 9, 3,12,10,15,13, 1,14, 4, 0,11, 5, 2},
    { 0,15,11, 8,12, 9, 6, 3,13, 1, 2, 4,10, 7, 5,14},
    { 1,15, 8, 3,12, 0,11, 6, 2, 5, 4,10, 9,14, 7,13},
    {15, 5, 2,11, 4,10, 9,12, 0, 3,14, 8,13, 6, 7, 1},
    { 7, 2,12, 5, 8, 4, 6,11,14, 9, 1,15,13, 3,10, 0},
    { 1,13,15, 0,14, 8, 2,11, 7, 4,12,10, 9, 3, 5, 6}
};

constexpr uint8_t kSerpentInvSbox[8][16] = {
    {13, 3,11, 0,10, 6, 5,12, 1,14, 4, 7,15, 9, 8, 2},
    { 5, 8, 2,14,15, 6,12, 3,11, 4, 7, 9, 1,13,10, 0},
    {12, 9,15, 4,11,14, 1, 2, 0, 3, 6,13, 5, 8,10, 7},
    { 0, 9,10, 7,11,14, 6,13, 3, 5,12, 2, 4, 8,15, 1},
    { 5, 0, 8, 3,10, 9, 7,14, 2,12,11, 6, 4,15,13, 1},
    { 8,15, 2, 9, 4, 1,13,14,11, 6, 5, 3, 7,12,10, 0},
    {15,10, 1,13, 5, 3, 6, 0, 4, 9,14, 7, 2,12, 8,11},
    { 3, 0, 6,13, 9,14,15, 8, 5,12,11, 7,10, 1, 4, 2}
};

inline void applySerpentSbox(int box, uint32_t& x0, uint32_t& x1, uint32_t& x2, uint32_t& x3, bool inv) {
    const uint8_t* sb = inv ? kSerpentInvSbox[box & 7] : kSerpentSbox[box & 7];
    uint32_t o0 = 0, o1 = 0, o2 = 0, o3 = 0;
    for (int bit = 0; bit < 32; ++bit) {
        const unsigned idx = ((x0 >> bit) & 1u) | (((x1 >> bit) & 1u) << 1) |
                             (((x2 >> bit) & 1u) << 2) | (((x3 >> bit) & 1u) << 3);
        const uint8_t v = sb[idx];
        o0 |= static_cast<uint32_t>(v & 1u) << bit;
        o1 |= static_cast<uint32_t>((v >> 1) & 1u) << bit;
        o2 |= static_cast<uint32_t>((v >> 2) & 1u) << bit;
        o3 |= static_cast<uint32_t>((v >> 3) & 1u) << bit;
    }
    x0 = o0; x1 = o1; x2 = o2; x3 = o3;
}

inline void serpentLinearTransform(uint32_t& x0, uint32_t& x1, uint32_t& x2, uint32_t& x3) {
    x0 = rotl32(x0, 13);
    x2 = rotl32(x2, 3);
    x1 = x1 ^ x0 ^ x2;
    x3 = x3 ^ x2 ^ (x0 << 3);
    x1 = rotl32(x1, 1);
    x3 = rotl32(x3, 7);
    x0 = x0 ^ x1 ^ x3;
    x2 = x2 ^ x3 ^ (x1 << 7);
    x0 = rotl32(x0, 5);
    x2 = rotl32(x2, 22);
}

inline void serpentInvLinearTransform(uint32_t& x0, uint32_t& x1, uint32_t& x2, uint32_t& x3) {
    x2 = rotr32(x2, 22);
    x0 = rotr32(x0, 5);
    x2 = x2 ^ x3 ^ (x1 << 7);
    x0 = x0 ^ x1 ^ x3;
    x3 = rotr32(x3, 7);
    x1 = rotr32(x1, 1);
    x3 = x3 ^ x2 ^ (x0 << 3);
    x1 = x1 ^ x0 ^ x2;
    x2 = rotr32(x2, 3);
    x0 = rotr32(x0, 13);
}

void serpentKeySchedule256(const uint8_t key[32], uint32_t subkeys[33][4]) {
    uint32_t w[140]{};
    for (int i = 0; i < 8; ++i) w[i] = rdLe32(key + i * 4);
    constexpr uint32_t kPhi = 0x9E3779B9u;
    for (int i = 8; i < 140; ++i) {
        w[i] = rotl32(w[i - 8] ^ w[i - 5] ^ w[i - 3] ^ w[i - 1] ^ kPhi ^ static_cast<uint32_t>(i - 8), 11);
    }
    for (int r = 0; r < 33; ++r) {
        uint32_t a = w[8 + 4 * r + 0];
        uint32_t b = w[8 + 4 * r + 1];
        uint32_t c = w[8 + 4 * r + 2];
        uint32_t d = w[8 + 4 * r + 3];
        const int sbox = (35 - r) & 7; // S3, S2, S1, S0, S7, S6, S5, S4, ...
        applySerpentSbox(sbox, a, b, c, d, false);
        subkeys[r][0] = a;
        subkeys[r][1] = b;
        subkeys[r][2] = c;
        subkeys[r][3] = d;
    }
    scrubLocal(w, sizeof(w));
}

// ============================================================================
// Twofish-256 (Schneier et al. — AES finalist standard)
// ============================================================================

constexpr uint8_t kTfQ0T[4][16] = {
    {0x8,0x1,0x7,0xD,0x6,0xF,0x3,0x2,0x0,0xB,0x5,0x9,0xE,0xC,0xA,0x4},
    {0xE,0xC,0xB,0x8,0x1,0x2,0x3,0x5,0xF,0x4,0xA,0x6,0x7,0x0,0x9,0xD},
    {0xB,0xA,0x5,0xE,0x6,0xD,0x9,0x0,0xC,0x8,0xF,0x3,0x2,0x4,0x7,0x1},
    {0xD,0x7,0xF,0x4,0x1,0x2,0x6,0xE,0x9,0xB,0x3,0x0,0x8,0x5,0xC,0xA}
};

constexpr uint8_t kTfQ1T[4][16] = {
    {0x2,0x8,0xB,0xD,0xF,0x7,0x6,0xE,0x3,0x1,0x9,0x4,0x0,0xA,0xC,0x5},
    {0x1,0xE,0x2,0xB,0x4,0xC,0x3,0x7,0x6,0xD,0xA,0x5,0xF,0x9,0x0,0x8},
    {0x4,0xC,0x7,0x5,0x1,0x6,0x9,0xA,0x0,0xE,0xD,0x8,0x2,0xB,0x3,0xF},
    {0xB,0x9,0x5,0x1,0xC,0x3,0xD,0xE,0x6,0x4,0x7,0xF,0x2,0x0,0x8,0xA}
};

inline uint8_t tfQ(const uint8_t t[4][16], uint8_t x) {
    uint8_t a0 = static_cast<uint8_t>(x >> 4);
    uint8_t b0 = static_cast<uint8_t>(x & 0xFu);
    uint8_t a1 = static_cast<uint8_t>(a0 ^ b0);
    uint8_t b1 = static_cast<uint8_t>(a0 ^ ((b0 >> 1) | ((b0 << 3) & 0xFu)) ^ ((8u * a0) & 0xFu));
    uint8_t a2 = t[0][a1];
    uint8_t b2 = t[1][b1];
    uint8_t a3 = static_cast<uint8_t>(a2 ^ b2);
    uint8_t b3 = static_cast<uint8_t>(a2 ^ ((b2 >> 1) | ((b2 << 3) & 0xFu)) ^ ((8u * a2) & 0xFu));
    uint8_t a4 = t[2][a3];
    uint8_t b4 = t[3][b3];
    return static_cast<uint8_t>((b4 << 4) | a4);
}

inline uint8_t tfGfMul(uint8_t a, uint8_t b, uint16_t poly) {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) r ^= a;
        const bool hi = (a & 0x80u) != 0;
        a <<= 1;
        if (hi) a ^= static_cast<uint8_t>(poly & 0xFFu);
        b >>= 1;
    }
    return r;
}

// MDS matrix multiplication over GF(2^8) with primitive polynomial 0x169
inline uint32_t tfMdsMul(uint8_t y0, uint8_t y1, uint8_t y2, uint8_t y3) {
    constexpr uint16_t kMdsPoly = 0x169u;
    constexpr uint8_t kMds[4][4] = {
        {0x01, 0xEF, 0x5B, 0x5B},
        {0x5B, 0xEF, 0xEF, 0x01},
        {0xEF, 0x5B, 0x01, 0xEF},
        {0xEF, 0x01, 0xEF, 0x5B}
    };
    uint8_t y[4] = {y0, y1, y2, y3};
    uint8_t z[4]{};
    for (int r = 0; r < 4; ++r) {
        uint8_t acc = 0;
        for (int c = 0; c < 4; ++c) acc ^= tfGfMul(kMds[r][c], y[c], kMdsPoly);
        z[r] = acc;
    }
    return static_cast<uint32_t>(z[0]) | (static_cast<uint32_t>(z[1]) << 8) |
           (static_cast<uint32_t>(z[2]) << 16) | (static_cast<uint32_t>(z[3]) << 24);
}

// RS matrix multiplication over GF(2^8) with primitive polynomial 0x14D
inline uint32_t tfRsMul(const uint8_t m[8]) {
    constexpr uint16_t kRsPoly = 0x14Du;
    constexpr uint8_t kRs[4][8] = {
        {0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E},
        {0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5},
        {0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19},
        {0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03}
    };
    uint8_t s[4]{};
    for (int r = 0; r < 4; ++r) {
        uint8_t acc = 0;
        for (int c = 0; c < 8; ++c) acc ^= tfGfMul(kRs[r][c], m[c], kRsPoly);
        s[r] = acc;
    }
    return static_cast<uint32_t>(s[0]) | (static_cast<uint32_t>(s[1]) << 8) |
           (static_cast<uint32_t>(s[2]) << 16) | (static_cast<uint32_t>(s[3]) << 24);
}

inline uint32_t tfH256(uint32_t x, const uint32_t L[4]) {
    uint8_t y0 = static_cast<uint8_t>(x);
    uint8_t y1 = static_cast<uint8_t>(x >> 8);
    uint8_t y2 = static_cast<uint8_t>(x >> 16);
    uint8_t y3 = static_cast<uint8_t>(x >> 24);

    // k = 4 (256-bit key): stage 3 -> 2 -> 1 -> 0
    y0 = tfQ(kTfQ1T, y0) ^ static_cast<uint8_t>(L[3]);
    y1 = tfQ(kTfQ0T, y1) ^ static_cast<uint8_t>(L[3] >> 8);
    y2 = tfQ(kTfQ0T, y2) ^ static_cast<uint8_t>(L[3] >> 16);
    y3 = tfQ(kTfQ1T, y3) ^ static_cast<uint8_t>(L[3] >> 24);

    y0 = tfQ(kTfQ1T, y0) ^ static_cast<uint8_t>(L[2]);
    y1 = tfQ(kTfQ1T, y1) ^ static_cast<uint8_t>(L[2] >> 8);
    y2 = tfQ(kTfQ0T, y2) ^ static_cast<uint8_t>(L[2] >> 16);
    y3 = tfQ(kTfQ0T, y3) ^ static_cast<uint8_t>(L[2] >> 24);

    y0 = tfQ(kTfQ0T, y0) ^ static_cast<uint8_t>(L[1]);
    y1 = tfQ(kTfQ1T, y1) ^ static_cast<uint8_t>(L[1] >> 8);
    y2 = tfQ(kTfQ0T, y2) ^ static_cast<uint8_t>(L[1] >> 16);
    y3 = tfQ(kTfQ1T, y3) ^ static_cast<uint8_t>(L[1] >> 24);

    y0 = tfQ(kTfQ0T, y0) ^ static_cast<uint8_t>(L[0]);
    y1 = tfQ(kTfQ0T, y1) ^ static_cast<uint8_t>(L[0] >> 8);
    y2 = tfQ(kTfQ1T, y2) ^ static_cast<uint8_t>(L[0] >> 16);
    y3 = tfQ(kTfQ1T, y3) ^ static_cast<uint8_t>(L[0] >> 24);

    y0 = tfQ(kTfQ1T, y0);
    y1 = tfQ(kTfQ0T, y1);
    y2 = tfQ(kTfQ1T, y2);
    y3 = tfQ(kTfQ0T, y3);

    return tfMdsMul(y0, y1, y2, y3);
}

struct TwofishKey256 {
    uint32_t K[40]{};
    uint32_t S[4]{};
};

void twofishInit256(const uint8_t key[32], TwofishKey256& ctx) {
    uint32_t Me[4]{}, Mo[4]{};
    for (int i = 0; i < 4; ++i) {
        Me[i] = rdLe32(key + i * 8);
        Mo[i] = rdLe32(key + i * 8 + 4);
        ctx.S[3 - i] = tfRsMul(key + i * 8);
    }
    constexpr uint32_t kRho = 0x01010101u;
    for (int i = 0; i < 20; ++i) {
        const uint32_t A = tfH256(static_cast<uint32_t>(2 * i) * kRho, Me);
        const uint32_t B = rotl32(tfH256(static_cast<uint32_t>(2 * i + 1) * kRho, Mo), 8);
        ctx.K[2 * i] = A + B;
        ctx.K[2 * i + 1] = rotl32(A + 2u * B, 9);
    }
    scrubLocal(Me, sizeof(Me));
    scrubLocal(Mo, sizeof(Mo));
}

// ============================================================================
// XTS-GF(2^128) helper for arbitrary 128-bit block cipher
// ============================================================================

inline void xtsMulAlpha(uint8_t t[16]) {
    uint8_t carry = 0;
    for (int i = 0; i < 16; ++i) {
        const uint8_t next = static_cast<uint8_t>(t[i] >> 7);
        t[i] = static_cast<uint8_t>((t[i] << 1) | carry);
        carry = next;
    }
    if (carry) t[0] ^= 0x87u;
}

template <typename EncBlockFn, typename CryptBlockFn>
void xtsGenericCryptAtBlock(const uint8_t key[64], const uint8_t tweak[16],
                            uint32_t cipherBlock, const uint8_t* in, uint8_t* out,
                            size_t len, EncBlockFn encTweak, CryptBlockFn cryptData) {
    if (!key || !tweak || !in || !out || len == 0 || (len % 16) != 0) return;
    uint8_t T[16]{};
    encTweak(key + 32, tweak, T);
    for (uint32_t b = 0; b < cipherBlock; ++b) xtsMulAlpha(T);

    uint8_t tmp[16]{};
    for (size_t off = 0; off < len; off += 16) {
        for (int i = 0; i < 16; ++i) tmp[i] = static_cast<uint8_t>(in[off + i] ^ T[i]);
        cryptData(key, tmp, tmp);
        for (int i = 0; i < 16; ++i) out[off + i] = static_cast<uint8_t>(tmp[i] ^ T[i]);
        xtsMulAlpha(T);
    }
    scrubLocal(T, sizeof(T));
    scrubLocal(tmp, sizeof(tmp));
}

// ============================================================================
// Whirlpool-512 (ISO/IEC 10118-3 — Barreto & Rijmen official specification)
// ============================================================================

constexpr uint8_t kWpSbox[256] = {
    0x18,0x23,0xC6,0xE8,0x87,0xB8,0x01,0x4F,0x36,0xA6,0xD2,0xF5,0x79,0x6F,0x91,0x52,
    0x60,0xBC,0x9B,0x8E,0xA3,0x0C,0x7B,0x35,0x1D,0xE0,0xD7,0xC2,0x2E,0x4B,0xFE,0x57,
    0x15,0x77,0x37,0xE5,0x9F,0xF0,0x4A,0xDA,0x58,0xC9,0x29,0x0A,0xB1,0xA0,0x6B,0x85,
    0xBD,0x5D,0x10,0xF4,0xCB,0x3E,0x05,0x67,0xE4,0x27,0x41,0x8B,0xA7,0x7D,0x95,0xD8,
    0xFB,0xEE,0x7C,0x66,0xDD,0x17,0x47,0x9E,0xCA,0x2D,0xBF,0x07,0xAD,0x5A,0x83,0x33,
    0x63,0x02,0xAA,0x71,0xC8,0x19,0x49,0xD9,0xF2,0xE3,0x5B,0x88,0x9A,0x26,0x32,0xB0,
    0xE9,0x0F,0xD5,0x80,0xBE,0xCD,0x34,0x48,0xFF,0x7A,0x90,0x5F,0x20,0x68,0x1A,0xAE,
    0xB4,0x54,0x93,0x22,0x64,0xF1,0x73,0x12,0x40,0x08,0xC3,0xEC,0xDB,0xA1,0x8D,0x3D,
    0x97,0x00,0xCF,0x2B,0x76,0x82,0xD6,0x1B,0xB5,0xAF,0x6A,0x50,0x45,0xF3,0x30,0xEF,
    0x3F,0x55,0xA2,0xEA,0x65,0xBA,0x2F,0xC0,0xDE,0x1C,0xFD,0x4D,0x92,0x75,0x06,0x8A,
    0xB2,0xE6,0x0E,0x1F,0x62,0xD4,0xA8,0x96,0xF9,0xC5,0x25,0x59,0x84,0x72,0x39,0x4C,
    0x5E,0x78,0x38,0x8C,0xD1,0xA5,0xE2,0x61,0xB3,0x21,0x9C,0x1E,0x43,0xC7,0xFC,0x04,
    0x51,0x99,0x6D,0x0D,0xFA,0xDF,0x7E,0x24,0x3B,0xAB,0xCE,0x11,0x8F,0x4E,0xB7,0xEB,
    0x3C,0x81,0x94,0xF7,0xB9,0x13,0x2C,0xD3,0xE7,0x6E,0xC4,0x03,0x56,0x44,0x7F,0xA9,
    0x2A,0xBB,0xC1,0x53,0xDC,0x0B,0x9D,0x6C,0x31,0x74,0xF6,0x46,0xAC,0x89,0x14,0xE1,
    0x16,0x3A,0x69,0x09,0x70,0xB6,0xD0,0xED,0xCC,0x42,0x98,0xA4,0x28,0x5C,0xF8,0x86
};

inline uint8_t wpGfMul(uint8_t a, uint8_t b) {
    // Primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 = 0x11D
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) r ^= a;
        const bool hi = (a & 0x80u) != 0;
        a <<= 1;
        if (hi) a ^= 0x1Du;
        b >>= 1;
    }
    return r;
}

struct WhirlpoolTables {
    uint64_t C[8][256]{};
    uint64_t rc[11]{};
    WhirlpoolTables() {
        constexpr uint8_t kCirc[8] = {1, 1, 4, 1, 8, 5, 2, 9};
        for (int x = 0; x < 256; ++x) {
            const uint8_t s = kWpSbox[x];
            uint64_t row0 = 0;
            for (int c = 0; c < 8; ++c) {
                row0 = (row0 << 8) | wpGfMul(s, kCirc[c]);
            }
            C[0][x] = row0;
            for (int k = 1; k < 8; ++k) {
                // Rotate row0 right by 8*k bits: byte c gets circ[(c - k) mod 8]
                C[k][x] = (row0 >> (8 * k)) | (row0 << (64 - 8 * k));
            }
        }
        for (int r = 1; r <= 10; ++r) {
            uint64_t v = 0;
            for (int c = 0; c < 8; ++c) v = (v << 8) | kWpSbox[8 * (r - 1) + c];
            rc[r] = v;
        }
    }
};

const WhirlpoolTables& wpTables() {
    static const WhirlpoolTables tbl;
    return tbl;
}

inline uint64_t wpRdBe64(const uint8_t* p) {
    return (static_cast<uint64_t>(p[0]) << 56) | (static_cast<uint64_t>(p[1]) << 48) |
           (static_cast<uint64_t>(p[2]) << 40) | (static_cast<uint64_t>(p[3]) << 32) |
           (static_cast<uint64_t>(p[4]) << 24) | (static_cast<uint64_t>(p[5]) << 16) |
           (static_cast<uint64_t>(p[6]) << 8)  | static_cast<uint64_t>(p[7]);
}

inline void wpWrBe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (56 - 8 * i)) & 0xFFu);
}

void wpCompressWords(uint64_t H[8], const uint64_t blk[8]) {
    const auto& tbl = wpTables();
    uint64_t K[8], S[8], L[8];
    for (int i = 0; i < 8; ++i) {
        K[i] = H[i];
        S[i] = blk[i] ^ K[i];
    }
    for (int r = 1; r <= 10; ++r) {
        for (int i = 0; i < 8; ++i) {
            L[i] = tbl.C[0][(K[(i - 0) & 7] >> 56) & 0xFFu] ^
                   tbl.C[1][(K[(i - 1) & 7] >> 48) & 0xFFu] ^
                   tbl.C[2][(K[(i - 2) & 7] >> 40) & 0xFFu] ^
                   tbl.C[3][(K[(i - 3) & 7] >> 32) & 0xFFu] ^
                   tbl.C[4][(K[(i - 4) & 7] >> 24) & 0xFFu] ^
                   tbl.C[5][(K[(i - 5) & 7] >> 16) & 0xFFu] ^
                   tbl.C[6][(K[(i - 6) & 7] >>  8) & 0xFFu] ^
                   tbl.C[7][(K[(i - 7) & 7]      ) & 0xFFu];
        }
        L[0] ^= tbl.rc[r];
        for (int i = 0; i < 8; ++i) K[i] = L[i];
        for (int i = 0; i < 8; ++i) {
            L[i] = tbl.C[0][(S[(i - 0) & 7] >> 56) & 0xFFu] ^
                   tbl.C[1][(S[(i - 1) & 7] >> 48) & 0xFFu] ^
                   tbl.C[2][(S[(i - 2) & 7] >> 40) & 0xFFu] ^
                   tbl.C[3][(S[(i - 3) & 7] >> 32) & 0xFFu] ^
                   tbl.C[4][(S[(i - 4) & 7] >> 24) & 0xFFu] ^
                   tbl.C[5][(S[(i - 5) & 7] >> 16) & 0xFFu] ^
                   tbl.C[6][(S[(i - 6) & 7] >>  8) & 0xFFu] ^
                   tbl.C[7][(S[(i - 7) & 7]      ) & 0xFFu] ^
                   K[i];
        }
        for (int i = 0; i < 8; ++i) S[i] = L[i];
    }
    for (int i = 0; i < 8; ++i) H[i] ^= S[i] ^ blk[i];
    scrubLocal(K, sizeof(K));
    scrubLocal(S, sizeof(S));
    scrubLocal(L, sizeof(L));
}

void wpCompress(uint8_t hash[64], const uint8_t block[64]) {
    uint64_t H[8], B[8];
    for (int i = 0; i < 8; ++i) {
        H[i] = wpRdBe64(hash + i * 8);
        B[i] = wpRdBe64(block + i * 8);
    }
    wpCompressWords(H, B);
    for (int i = 0; i < 8; ++i) wpWrBe64(hash + i * 8, H[i]);
    scrubLocal(H, sizeof(H));
    scrubLocal(B, sizeof(B));
}

void hmacWhirlpoolFast64(const uint64_t ipadState[8], const uint64_t opadState[8],
                         const uint8_t msg[64], uint8_t out[64]) {
    // Fixed 64-byte message block + 128-byte total length (64 ipad + 64 msg = 1024 bits = 0x400).
    static constexpr uint64_t kPadBlock1024[8] = {
        0x8000000000000000ULL, 0, 0, 0, 0, 0, 0, 1024ULL
    };
    uint64_t H[8], M[8];
    for (int i = 0; i < 8; ++i) {
        H[i] = ipadState[i];
        M[i] = wpRdBe64(msg + i * 8);
    }
    wpCompressWords(H, M);
    wpCompressWords(H, kPadBlock1024);

    uint64_t O[8];
    for (int i = 0; i < 8; ++i) O[i] = opadState[i];
    wpCompressWords(O, H);
    wpCompressWords(O, kPadBlock1024);
    for (int i = 0; i < 8; ++i) wpWrBe64(out + i * 8, O[i]);
    scrubLocal(H, sizeof(H));
    scrubLocal(M, sizeof(M));
    scrubLocal(O, sizeof(O));
}

void hmacWhirlpool(const uint8_t* key, size_t keyLen,
                   const uint8_t* msg, size_t msgLen, uint8_t out[64]) {
    uint8_t kBlock[64]{};
    if (keyLen > 64) {
        whirlpool512(key, keyLen, kBlock);
    } else if (key && keyLen > 0) {
        std::memcpy(kBlock, key, keyLen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x5Cu);
    }
    std::vector<uint8_t> inner(64 + msgLen);
    std::memcpy(inner.data(), ipad, 64);
    if (msg && msgLen > 0) std::memcpy(inner.data() + 64, msg, msgLen);
    uint8_t innerHash[64]{};
    whirlpool512(inner.data(), inner.size(), innerHash);

    uint8_t outer[128];
    std::memcpy(outer, opad, 64);
    std::memcpy(outer + 64, innerHash, 64);
    whirlpool512(outer, sizeof(outer), out);

    scrubLocal(kBlock, sizeof(kBlock));
    scrubLocal(ipad, sizeof(ipad));
    scrubLocal(opad, sizeof(opad));
    scrubLocal(inner.data(), inner.size());
    scrubLocal(innerHash, sizeof(innerHash));
    scrubLocal(outer, sizeof(outer));
}

} // namespace

void serpent256EncryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint32_t subkeys[33][4];
    serpentKeySchedule256(key, subkeys);
    uint32_t x0 = rdLe32(in + 0);
    uint32_t x1 = rdLe32(in + 4);
    uint32_t x2 = rdLe32(in + 8);
    uint32_t x3 = rdLe32(in + 12);
    for (int r = 0; r < 31; ++r) {
        x0 ^= subkeys[r][0]; x1 ^= subkeys[r][1]; x2 ^= subkeys[r][2]; x3 ^= subkeys[r][3];
        applySerpentSbox(r & 7, x0, x1, x2, x3, false);
        serpentLinearTransform(x0, x1, x2, x3);
    }
    x0 ^= subkeys[31][0]; x1 ^= subkeys[31][1]; x2 ^= subkeys[31][2]; x3 ^= subkeys[31][3];
    applySerpentSbox(7, x0, x1, x2, x3, false);
    x0 ^= subkeys[32][0]; x1 ^= subkeys[32][1]; x2 ^= subkeys[32][2]; x3 ^= subkeys[32][3];
    wrLe32(out + 0, x0);
    wrLe32(out + 4, x1);
    wrLe32(out + 8, x2);
    wrLe32(out + 12, x3);
    scrubLocal(subkeys, sizeof(subkeys));
}

void serpent256DecryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint32_t subkeys[33][4];
    serpentKeySchedule256(key, subkeys);
    uint32_t x0 = rdLe32(in + 0) ^ subkeys[32][0];
    uint32_t x1 = rdLe32(in + 4) ^ subkeys[32][1];
    uint32_t x2 = rdLe32(in + 8) ^ subkeys[32][2];
    uint32_t x3 = rdLe32(in + 12) ^ subkeys[32][3];
    applySerpentSbox(7, x0, x1, x2, x3, true);
    x0 ^= subkeys[31][0]; x1 ^= subkeys[31][1]; x2 ^= subkeys[31][2]; x3 ^= subkeys[31][3];
    for (int r = 30; r >= 0; --r) {
        serpentInvLinearTransform(x0, x1, x2, x3);
        applySerpentSbox(r & 7, x0, x1, x2, x3, true);
        x0 ^= subkeys[r][0]; x1 ^= subkeys[r][1]; x2 ^= subkeys[r][2]; x3 ^= subkeys[r][3];
    }
    wrLe32(out + 0, x0);
    wrLe32(out + 4, x1);
    wrLe32(out + 8, x2);
    wrLe32(out + 12, x3);
    scrubLocal(subkeys, sizeof(subkeys));
}

void twofish256EncryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    TwofishKey256 ctx;
    twofishInit256(key, ctx);
    uint32_t R0 = rdLe32(in + 0) ^ ctx.K[0];
    uint32_t R1 = rdLe32(in + 4) ^ ctx.K[1];
    uint32_t R2 = rdLe32(in + 8) ^ ctx.K[2];
    uint32_t R3 = rdLe32(in + 12) ^ ctx.K[3];
    for (int r = 0; r < 16; ++r) {
        const uint32_t t0 = tfH256(R0, ctx.S);
        const uint32_t t1 = tfH256(rotl32(R1, 8), ctx.S);
        const uint32_t f0 = t0 + t1 + ctx.K[2 * r + 8];
        const uint32_t f1 = t0 + 2u * t1 + ctx.K[2 * r + 9];
        const uint32_t n2 = rotr32(R2 ^ f0, 1);
        const uint32_t n3 = rotl32(R3, 1) ^ f1;
        R2 = R0;
        R3 = R1;
        R0 = n2;
        R1 = n3;
    }
    // Undo last swap + output whitening
    wrLe32(out + 0, R2 ^ ctx.K[4]);
    wrLe32(out + 4, R3 ^ ctx.K[5]);
    wrLe32(out + 8, R0 ^ ctx.K[6]);
    wrLe32(out + 12, R1 ^ ctx.K[7]);
    scrubLocal(&ctx, sizeof(ctx));
}

void twofish256DecryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    TwofishKey256 ctx;
    twofishInit256(key, ctx);
    uint32_t R2 = rdLe32(in + 0) ^ ctx.K[4];
    uint32_t R3 = rdLe32(in + 4) ^ ctx.K[5];
    uint32_t R0 = rdLe32(in + 8) ^ ctx.K[6];
    uint32_t R1 = rdLe32(in + 12) ^ ctx.K[7];
    for (int r = 15; r >= 0; --r) {
        const uint32_t t0 = tfH256(R2, ctx.S);
        const uint32_t t1 = tfH256(rotl32(R3, 8), ctx.S);
        const uint32_t f0 = t0 + t1 + ctx.K[2 * r + 8];
        const uint32_t f1 = t0 + 2u * t1 + ctx.K[2 * r + 9];
        const uint32_t prev2 = rotl32(R0, 1) ^ f0;
        const uint32_t prev3 = rotr32(R1 ^ f1, 1);
        R0 = R2;
        R1 = R3;
        R2 = prev2;
        R3 = prev3;
    }
    wrLe32(out + 0, R0 ^ ctx.K[0]);
    wrLe32(out + 4, R1 ^ ctx.K[1]);
    wrLe32(out + 8, R2 ^ ctx.K[2]);
    wrLe32(out + 12, R3 ^ ctx.K[3]);
    scrubLocal(&ctx, sizeof(ctx));
}

void xtsSerpent256CryptAtBlock(const uint8_t key[64], const uint8_t tweak[16],
                               uint32_t cipherBlock, const uint8_t* in, uint8_t* out,
                               size_t len, bool encrypt) {
    if (encrypt) {
        xtsGenericCryptAtBlock(key, tweak, cipherBlock, in, out, len,
                               serpent256EncryptBlock, serpent256EncryptBlock);
    } else {
        xtsGenericCryptAtBlock(key, tweak, cipherBlock, in, out, len,
                               serpent256EncryptBlock, serpent256DecryptBlock);
    }
}

void xtsTwofish256CryptAtBlock(const uint8_t key[64], const uint8_t tweak[16],
                               uint32_t cipherBlock, const uint8_t* in, uint8_t* out,
                               size_t len, bool encrypt) {
    if (encrypt) {
        xtsGenericCryptAtBlock(key, tweak, cipherBlock, in, out, len,
                               twofish256EncryptBlock, twofish256EncryptBlock);
    } else {
        xtsGenericCryptAtBlock(key, tweak, cipherBlock, in, out, len,
                               twofish256EncryptBlock, twofish256DecryptBlock);
    }
}

void camellia256EncryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    mbedtls_camellia_context ctx;
    mbedtls_camellia_init(&ctx);
    mbedtls_camellia_setkey_enc(&ctx, key, 256);
    mbedtls_camellia_crypt_ecb(&ctx, MBEDTLS_CAMELLIA_ENCRYPT, in, out);
    mbedtls_camellia_free(&ctx);
}

void camellia256DecryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    mbedtls_camellia_context ctx;
    mbedtls_camellia_init(&ctx);
    mbedtls_camellia_setkey_dec(&ctx, key, 256);
    mbedtls_camellia_crypt_ecb(&ctx, MBEDTLS_CAMELLIA_DECRYPT, in, out);
    mbedtls_camellia_free(&ctx);
}

void xtsCamellia256CryptAtBlock(const uint8_t key[64], const uint8_t tweak[16],
                                uint32_t cipherBlock, const uint8_t* in, uint8_t* out,
                                size_t len, bool encrypt) {
    if (encrypt) {
        xtsGenericCryptAtBlock(key, tweak, cipherBlock, in, out, len,
                               camellia256EncryptBlock, camellia256EncryptBlock);
    } else {
        xtsGenericCryptAtBlock(key, tweak, cipherBlock, in, out, len,
                               camellia256EncryptBlock, camellia256DecryptBlock);
    }
}

bool veraCryptXtsCryptAtBlock(VeraCryptCipher cipher, const uint8_t* key, size_t keyLen,
                              const uint8_t tweak[16], uint32_t cipherBlock,
                              const uint8_t* in, uint8_t* out, size_t len, bool encrypt) {
    const size_t need = veraCryptKeyBytes(cipher);
    if (!key || keyLen < need || !tweak || !in || !out || len == 0 || (len % 16) != 0) return false;

    auto runSingle = [&](int kind, const uint8_t* k1, const uint8_t* k2,
                         const uint8_t* src, uint8_t* dst, bool enc) {
        uint8_t pair[64];
        std::memcpy(pair, k1, 32);
        std::memcpy(pair + 32, k2, 32);
        if (kind == 0) {
            xtsAes256CryptAtBlock(pair, tweak, cipherBlock, src, dst, len, enc);
        } else if (kind == 1) {
            xtsSerpent256CryptAtBlock(pair, tweak, cipherBlock, src, dst, len, enc);
        } else if (kind == 2) {
            xtsTwofish256CryptAtBlock(pair, tweak, cipherBlock, src, dst, len, enc);
        } else {
            xtsCamellia256CryptAtBlock(pair, tweak, cipherBlock, src, dst, len, enc);
        }
        scrubLocal(pair, sizeof(pair));
    };

    // VeraCrypt cipher-cascade ordering (0=AES, 1=Serpent, 2=Twofish, 3=Camellia):
    // Each cascade specifies stages in encrypt order (innermost first); decrypt runs reverse.
    int stages[3]{};
    int count = 1;
    switch (cipher) {
        case VeraCryptCipher::Aes:               stages[0] = 0; count = 1; break;
        case VeraCryptCipher::Serpent:           stages[0] = 1; count = 1; break;
        case VeraCryptCipher::Twofish:           stages[0] = 2; count = 1; break;
        case VeraCryptCipher::Camellia:          stages[0] = 3; count = 1; break;
        case VeraCryptCipher::AesTwofish:        stages[0] = 0; stages[1] = 2; count = 2; break;
        case VeraCryptCipher::SerpentAes:        stages[0] = 1; stages[1] = 0; count = 2; break;
        case VeraCryptCipher::TwofishSerpent:    stages[0] = 2; stages[1] = 1; count = 2; break;
        case VeraCryptCipher::CamelliaSerpent:   stages[0] = 3; stages[1] = 1; count = 2; break;
        case VeraCryptCipher::AesTwofishSerpent: stages[0] = 0; stages[1] = 2; stages[2] = 1; count = 3; break;
        case VeraCryptCipher::SerpentTwofishAes: stages[0] = 1; stages[1] = 2; stages[2] = 0; count = 3; break;
    }

    const size_t half = static_cast<size_t>(count) * 32u;
    if (in != out) std::memcpy(out, in, len);
    if (encrypt) {
        for (int s = 0; s < count; ++s) {
            // VeraCrypt key layout: primary keys for stages are stored in reverse-encrypt order
            // (outermost stage at offset 0), matching VeraCrypt VolumeHeader.c / Crypto.c.
            const size_t keyOff = static_cast<size_t>(count - 1 - s) * 32u;
            runSingle(stages[s], key + keyOff, key + half + keyOff, out, out, true);
        }
    } else {
        for (int s = count - 1; s >= 0; --s) {
            const size_t keyOff = static_cast<size_t>(count - 1 - s) * 32u;
            runSingle(stages[s], key + keyOff, key + half + keyOff, out, out, false);
        }
    }
    return true;
}

void whirlpool512(const uint8_t* data, size_t len, uint8_t out[64]) {
    uint8_t hash[64]{};
    size_t pos = 0;
    while (pos + 64 <= len) {
        wpCompress(hash, data + pos);
        pos += 64;
    }
    uint8_t tail[128]{};
    const size_t rem = len - pos;
    if (rem > 0) std::memcpy(tail, data + pos, rem);
    tail[rem] = 0x80u;
    const size_t totalBlocks = (rem < 32) ? 1u : 2u;
    const uint64_t bitLen = static_cast<uint64_t>(len) * 8ull;
    const size_t lenPos = totalBlocks * 64u - 8u;
    for (int i = 0; i < 8; ++i) {
        tail[lenPos + i] = static_cast<uint8_t>(bitLen >> (56 - i * 8));
    }
    for (size_t b = 0; b < totalBlocks; ++b) {
        wpCompress(hash, tail + b * 64u);
    }
    std::memcpy(out, hash, 64);
    scrubLocal(hash, sizeof(hash));
    scrubLocal(tail, sizeof(tail));
}

void pbkdf2HmacWhirlpool(const uint8_t* password, size_t passwordLen,
                         const uint8_t* salt, size_t saltLen,
                         uint32_t iterations, uint8_t* out, size_t outLen) {
    if (!out || outLen == 0 || iterations == 0) return;

    // Precompute ipad/opad Whirlpool state once for the entire PBKDF2 loop.
    uint8_t keyBlock[64]{};
    if (password && passwordLen > 0) {
        if (passwordLen > 64) {
            whirlpool512(password, passwordLen, keyBlock);
        } else {
            std::memcpy(keyBlock, password, passwordLen);
        }
    }
    uint64_t ipadState[8]{}, opadState[8]{};
    uint64_t ipadBlk[8]{}, opadBlk[8]{};
    uint8_t ipadBytes[64]{}, opadBytes[64]{};
    for (int i = 0; i < 64; ++i) {
        ipadBytes[i] = static_cast<uint8_t>(keyBlock[i] ^ 0x36u);
        opadBytes[i] = static_cast<uint8_t>(keyBlock[i] ^ 0x5Cu);
    }
    for (int i = 0; i < 8; ++i) {
        ipadBlk[i] = wpRdBe64(ipadBytes + i * 8);
        opadBlk[i] = wpRdBe64(opadBytes + i * 8);
    }
    wpCompressWords(ipadState, ipadBlk);
    wpCompressWords(opadState, opadBlk);

    std::vector<uint8_t> saltBlock(saltLen + 4);
    if (salt && saltLen > 0) std::memcpy(saltBlock.data(), salt, saltLen);

    size_t produced = 0;
    uint32_t blockIndex = 1;
    uint8_t u[64]{}, t[64]{};
    while (produced < outLen) {
        saltBlock[saltLen + 0] = static_cast<uint8_t>(blockIndex >> 24);
        saltBlock[saltLen + 1] = static_cast<uint8_t>(blockIndex >> 16);
        saltBlock[saltLen + 2] = static_cast<uint8_t>(blockIndex >> 8);
        saltBlock[saltLen + 3] = static_cast<uint8_t>(blockIndex);
        hmacWhirlpool(password, passwordLen, saltBlock.data(), saltBlock.size(), u);
        std::memcpy(t, u, 64);
        for (uint32_t it = 1; it < iterations; ++it) {
            hmacWhirlpoolFast64(ipadState, opadState, u, u);
            for (int i = 0; i < 64; ++i) t[i] ^= u[i];
        }
        const size_t take = std::min<size_t>(64u, outLen - produced);
        std::memcpy(out + produced, t, take);
        produced += take;
        ++blockIndex;
    }
    scrubLocal(keyBlock, sizeof(keyBlock));
    scrubLocal(ipadBytes, sizeof(ipadBytes));
    scrubLocal(opadBytes, sizeof(opadBytes));
    scrubLocal(ipadBlk, sizeof(ipadBlk));
    scrubLocal(opadBlk, sizeof(opadBlk));
    scrubLocal(ipadState, sizeof(ipadState));
    scrubLocal(opadState, sizeof(opadState));
    scrubLocal(u, sizeof(u));
    scrubLocal(t, sizeof(t));
    scrubLocal(saltBlock.data(), saltBlock.size());
}

} // namespace crypto
} // namespace byteback
