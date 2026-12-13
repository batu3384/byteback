#include "crypto/byteback_aes.h"
#include <atomic>
#include <cstring>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#include <wmmintrin.h>
#define BB_HAVE_AESNI 1
#elif defined(__AES__) && defined(__x86_64__)
#include <wmmintrin.h>
#define BB_HAVE_AESNI 1
#else
#define BB_HAVE_AESNI 0
#endif

namespace byteback {
namespace crypto {

namespace {

const uint8_t kSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

const uint8_t kInvSbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

const uint8_t kRcon[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

inline uint8_t xtime(uint8_t x) {
    return static_cast<uint8_t>((x << 1) ^ ((x >> 7) * 0x1b));
}

inline void addRoundKey(uint8_t s[16], const uint8_t* rk) {
    for (int i = 0; i < 16; ++i) s[i] ^= rk[i];
}

inline void subBytes(uint8_t s[16]) {
    for (int i = 0; i < 16; ++i) s[i] = kSbox[s[i]];
}

inline void invSubBytes(uint8_t s[16]) {
    for (int i = 0; i < 16; ++i) s[i] = kInvSbox[s[i]];
}

inline void shiftRows(uint8_t s[16]) {
    uint8_t t;
    t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

inline void invShiftRows(uint8_t s[16]) {
    uint8_t t;
    t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
}

inline void mixColumns(uint8_t s[16]) {
    for (int c = 0; c < 4; ++c) {
        uint8_t* p = s + c * 4;
        const uint8_t a = p[0], b = p[1], c1 = p[2], d = p[3];
        p[0] = static_cast<uint8_t>(xtime(a) ^ xtime(b) ^ b ^ c1 ^ d);
        p[1] = static_cast<uint8_t>(a ^ xtime(b) ^ xtime(c1) ^ c1 ^ d);
        p[2] = static_cast<uint8_t>(a ^ b ^ xtime(c1) ^ xtime(d) ^ d);
        p[3] = static_cast<uint8_t>(xtime(a) ^ a ^ b ^ c1 ^ xtime(d));
    }
}

// Fast constant-time InvMixColumns using xtime powers (no 8-bit loop).
inline void invMixColumns(uint8_t s[16]) {
    for (int c = 0; c < 4; ++c) {
        uint8_t* p = s + c * 4;
        const uint8_t a = p[0], b = p[1], c1 = p[2], d = p[3];
        const uint8_t a2 = xtime(a), a4 = xtime(a2), a8 = xtime(a4);
        const uint8_t b2 = xtime(b), b4 = xtime(b2), b8 = xtime(b4);
        const uint8_t c2 = xtime(c1), c4 = xtime(c2), c8 = xtime(c4);
        const uint8_t d2 = xtime(d), d4 = xtime(d2), d8 = xtime(d4);
        p[0] = static_cast<uint8_t>((a8 ^ a4 ^ a2) ^ (b8 ^ b2 ^ b) ^ (c8 ^ c4 ^ c1) ^ (d8 ^ d));
        p[1] = static_cast<uint8_t>((a8 ^ a) ^ (b8 ^ b4 ^ b2) ^ (c8 ^ c2 ^ c1) ^ (d8 ^ d4 ^ d));
        p[2] = static_cast<uint8_t>((a8 ^ a4 ^ a) ^ (b8 ^ b) ^ (c8 ^ c4 ^ c2) ^ (d8 ^ d2 ^ d));
        p[3] = static_cast<uint8_t>((a8 ^ a2 ^ a) ^ (b8 ^ b4 ^ b) ^ (c8 ^ c1) ^ (d8 ^ d4 ^ d2));
    }
}

void expandKey(const uint8_t key[16], uint8_t rk[176]) {
    std::memcpy(rk, key, 16);
    for (int i = 4; i < 44; ++i) {
        uint8_t t[4] = {rk[(i - 1) * 4], rk[(i - 1) * 4 + 1], rk[(i - 1) * 4 + 2], rk[(i - 1) * 4 + 3]};
        if (i % 4 == 0) {
            uint8_t tmp = t[0];
            t[0] = static_cast<uint8_t>(kSbox[t[1]] ^ kRcon[i / 4]);
            t[1] = kSbox[t[2]];
            t[2] = kSbox[t[3]];
            t[3] = kSbox[tmp];
        }
        for (int j = 0; j < 4; ++j) rk[i * 4 + j] = static_cast<uint8_t>(rk[(i - 4) * 4 + j] ^ t[j]);
    }
}

void expandKey256(const uint8_t key[32], uint8_t rk[240]) {
    std::memcpy(rk, key, 32);
    for (int i = 8; i < 60; ++i) {
        uint8_t t[4] = {rk[(i - 1) * 4], rk[(i - 1) * 4 + 1], rk[(i - 1) * 4 + 2], rk[(i - 1) * 4 + 3]};
        if (i % 8 == 0) {
            uint8_t tmp = t[0];
            t[0] = static_cast<uint8_t>(kSbox[t[1]] ^ kRcon[i / 8]);
            t[1] = kSbox[t[2]];
            t[2] = kSbox[t[3]];
            t[3] = kSbox[tmp];
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; ++j) t[j] = kSbox[t[j]];
        }
        for (int j = 0; j < 4; ++j) rk[i * 4 + j] = static_cast<uint8_t>(rk[(i - 8) * 4 + j] ^ t[j]);
    }
}

void aesBlockCrypt(const uint8_t* rk, int rounds, const uint8_t in[16], uint8_t out[16], bool decrypt) {
    uint8_t s[16];
    std::memcpy(s, in, 16);
    if (!decrypt) {
        addRoundKey(s, rk);
        for (int r = 1; r < rounds; ++r) {
            subBytes(s);
            shiftRows(s);
            mixColumns(s);
            addRoundKey(s, rk + r * 16);
        }
        subBytes(s);
        shiftRows(s);
        addRoundKey(s, rk + rounds * 16);
    } else {
        addRoundKey(s, rk + rounds * 16);
        for (int r = rounds - 1; r >= 1; --r) {
            invShiftRows(s);
            invSubBytes(s);
            addRoundKey(s, rk + r * 16);
            invMixColumns(s);
        }
        invShiftRows(s);
        invSubBytes(s);
        addRoundKey(s, rk);
    }
    std::memcpy(out, s, 16);
}

inline void scrubBytes(void* p, size_t n) {
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) vp[i] = 0;
}

inline void xtsGfMul(uint8_t t[16]) {
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 8; ++i) {
        lo |= static_cast<uint64_t>(t[i]) << (8 * i);
        hi |= static_cast<uint64_t>(t[8 + i]) << (8 * i);
    }
    const uint64_t carryLo = lo >> 63;
    const uint64_t carryHi = hi >> 63;
    lo = (lo << 1) ^ (carryHi ? 0x87ULL : 0ULL);
    hi = (hi << 1) | carryLo;
    for (int i = 0; i < 8; ++i) {
        t[i] = static_cast<uint8_t>(lo >> (8 * i));
        t[8 + i] = static_cast<uint8_t>(hi >> (8 * i));
    }
}

#if BB_HAVE_AESNI
bool cpuHasAesNi() {
    static std::atomic<int> cached{-1};
    int v = cached.load(std::memory_order_relaxed);
    if (v >= 0) return v != 0;
#if defined(_MSC_VER) && defined(_M_X64)
    int regs[4] = {0, 0, 0, 0};
    __cpuid(regs, 1);
    v = (regs[2] & (1 << 25)) != 0 ? 1 : 0;
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    v = __builtin_cpu_supports("aes") ? 1 : 0;
#else
    v = 0;
#endif
    cached.store(v, std::memory_order_relaxed);
    return v != 0;
}

inline __m128i aesNiEncryptBlock(const __m128i* rk, int rounds, __m128i m) {
    m = _mm_xor_si128(m, rk[0]);
    for (int r = 1; r < rounds; ++r) {
        m = _mm_aesenc_si128(m, rk[r]);
    }
    return _mm_aesenclast_si128(m, rk[rounds]);
}

inline __m128i aesNiDecryptBlock(const __m128i* drk, int rounds, __m128i m) {
    m = _mm_xor_si128(m, drk[0]);
    for (int r = 1; r < rounds; ++r) {
        m = _mm_aesdec_si128(m, drk[r]);
    }
    return _mm_aesdeclast_si128(m, drk[rounds]);
}

void buildAesNiSchedule(const uint8_t* rkBytes, int rounds, __m128i* encRk, __m128i* decRk) {
    for (int r = 0; r <= rounds; ++r) {
        encRk[r] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rkBytes + r * 16));
    }
    if (decRk) {
        decRk[0] = encRk[rounds];
        for (int r = 1; r < rounds; ++r) {
            decRk[r] = _mm_aesimc_si128(encRk[rounds - r]);
        }
        decRk[rounds] = encRk[0];
    }
}
#endif

// Expand data & tweak keys ONCE per call (not once per 16-byte block) and use
// AES-NI when the CPU supports it.
bool xtsAesCryptScheduled(const uint8_t* dataKey, const uint8_t* tweakKey, int rounds,
                          const uint8_t tweak[16], const uint8_t* in, uint8_t* out,
                          size_t len, bool encrypt, uint32_t startCipherBlock) {
    if (!dataKey || !tweakKey || !tweak || !in || !out) return false;
    if (len == 0) return true;
    if (len % 16 != 0) return false;

    uint8_t dataRk[240];
    uint8_t tweakRk[240];
    if (rounds == 10) {
        expandKey(dataKey, dataRk);
        expandKey(tweakKey, tweakRk);
    } else {
        expandKey256(dataKey, dataRk);
        expandKey256(tweakKey, tweakRk);
    }

#if BB_HAVE_AESNI
    if (cpuHasAesNi()) {
        __m128i encDataRk[15];
        __m128i decDataRk[15];
        __m128i encTweakRk[15];
        buildAesNiSchedule(dataRk, rounds, encDataRk, encrypt ? nullptr : decDataRk);
        buildAesNiSchedule(tweakRk, rounds, encTweakRk, nullptr);

        __m128i tv = aesNiEncryptBlock(encTweakRk, rounds,
                                       _mm_loadu_si128(reinterpret_cast<const __m128i*>(tweak)));
        uint8_t t[16];
        _mm_storeu_si128(reinterpret_cast<__m128i*>(t), tv);
        for (uint32_t i = 0; i < startCipherBlock; ++i) xtsGfMul(t);

        for (size_t off = 0; off < len; off += 16) {
            const __m128i curT = _mm_loadu_si128(reinterpret_cast<const __m128i*>(t));
            const __m128i src = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off));
            const __m128i x = _mm_xor_si128(src, curT);
            const __m128i y = encrypt ? aesNiEncryptBlock(encDataRk, rounds, x)
                                      : aesNiDecryptBlock(decDataRk, rounds, x);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off), _mm_xor_si128(y, curT));
            xtsGfMul(t);
        }
        scrubBytes(t, sizeof(t));
        scrubBytes(encDataRk, sizeof(encDataRk));
        scrubBytes(decDataRk, sizeof(decDataRk));
        scrubBytes(encTweakRk, sizeof(encTweakRk));
        scrubBytes(dataRk, sizeof(dataRk));
        scrubBytes(tweakRk, sizeof(tweakRk));
        return true;
    }
#endif

    uint8_t t[16];
    aesBlockCrypt(tweakRk, rounds, tweak, t, false);
    for (uint32_t i = 0; i < startCipherBlock; ++i) xtsGfMul(t);
    for (size_t off = 0; off < len; off += 16) {
        uint8_t block[16];
        for (int i = 0; i < 16; ++i) block[i] = static_cast<uint8_t>(in[off + i] ^ t[i]);
        uint8_t xf[16];
        aesBlockCrypt(dataRk, rounds, block, xf, !encrypt);
        for (int i = 0; i < 16; ++i) out[off + i] = static_cast<uint8_t>(xf[i] ^ t[i]);
        scrubBytes(block, sizeof(block));
        scrubBytes(xf, sizeof(xf));
        xtsGfMul(t);
    }
    scrubBytes(t, sizeof(t));
    scrubBytes(dataRk, sizeof(dataRk));
    scrubBytes(tweakRk, sizeof(tweakRk));
    return true;
}

} // namespace

void aes128EncryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[176];
    expandKey(key, rk);
    aesBlockCrypt(rk, 10, in, out, false);
    scrubBytes(rk, sizeof(rk));
}

void aes128DecryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[176];
    expandKey(key, rk);
    aesBlockCrypt(rk, 10, in, out, true);
    scrubBytes(rk, sizeof(rk));
}

void aes256EncryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[240];
    expandKey256(key, rk);
    aesBlockCrypt(rk, 14, in, out, false);
    scrubBytes(rk, sizeof(rk));
}

void aes256DecryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[240];
    expandKey256(key, rk);
    aesBlockCrypt(rk, 14, in, out, true);
    scrubBytes(rk, sizeof(rk));
}

bool xtsAes128Crypt(const uint8_t key32[32], const uint8_t tweak[16],
                    const uint8_t* in, uint8_t* out, size_t len, bool encrypt) {
    if (!key32) return false;
    return xtsAesCryptScheduled(key32, key32 + 16, 10, tweak, in, out, len, encrypt, 0);
}

bool xtsAes256Crypt(const uint8_t key64[64], const uint8_t tweak[16],
                    const uint8_t* in, uint8_t* out, size_t len, bool encrypt) {
    if (!key64) return false;
    return xtsAesCryptScheduled(key64, key64 + 32, 14, tweak, in, out, len, encrypt, 0);
}

bool xtsAes128CryptAtBlock(const uint8_t key32[32], const uint8_t tweak[16], uint32_t startCipherBlock,
                           const uint8_t* in, uint8_t* out, size_t len, bool encrypt) {
    if (!key32) return false;
    return xtsAesCryptScheduled(key32, key32 + 16, 10, tweak, in, out, len, encrypt, startCipherBlock);
}

bool xtsAes256CryptAtBlock(const uint8_t key64[64], const uint8_t tweak[16], uint32_t startCipherBlock,
                           const uint8_t* in, uint8_t* out, size_t len, bool encrypt) {
    if (!key64) return false;
    return xtsAesCryptScheduled(key64, key64 + 32, 14, tweak, in, out, len, encrypt, startCipherBlock);
}

} // namespace crypto
} // namespace byteback
