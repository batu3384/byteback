// GF(2^8) arithmetic and SIMD split-nibble erasure-coding primitives for
// RAID-6 Q-syndrome (Reed-Solomon), separated from virtual_raid.cpp so the
// math can be unit-tested without linking the disk I/O layer. Field polynomial:
// 0x11D (x^8 + x^4 + x^3 + x^2 + 1), generator g = 2 — the standard field used
// by Linux md, ATA/SCSI RAID-6, SNIA DDF, and OpenZFS RAID-Z.
#include "fs/raid6_math.h"

#include <cstring>
#include <stdexcept>

#if defined(_MSC_VER) && defined(_M_X64)
#include <immintrin.h>
#include <intrin.h>
#define BB_RAID6_X64_SIMD 1
#define BB_RAID6_AVX2_ATTR
#define BB_RAID6_SSSE3_ATTR
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define BB_RAID6_X64_SIMD 1
#define BB_RAID6_AVX2_ATTR __attribute__((target("avx2")))
#define BB_RAID6_SSSE3_ATTR __attribute__((target("ssse3")))
#else
#define BB_RAID6_X64_SIMD 0
#define BB_RAID6_AVX2_ATTR
#define BB_RAID6_SSSE3_ATTR
#endif

#if !BB_RAID6_X64_SIMD && (defined(__aarch64__) || defined(_M_ARM64))
#if defined(_MSC_VER)
#include <arm64_neon.h>
#else
#include <arm_neon.h>
#endif
#define BB_RAID6_ARM64_NEON 1
#else
#define BB_RAID6_ARM64_NEON 0
#endif

namespace byteback {
namespace raid6_math {
namespace {

struct GfTables {
    uint8_t exp[512];
    uint16_t log[256];
    // Split-nibble multiplication tables for every GF(2^8) coefficient c:
    //   gfMul(x, c) == mulLo[c][x & 0x0F] ^ mulHi[c][x >> 4]
    // 8 KiB total — fits comfortably in L1 data cache.
    alignas(32) uint8_t mulLo[256][16];
    alignas(32) uint8_t mulHi[256][16];

    GfTables() {
        int x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint16_t>(i);
            x <<= 1;
            if (x & 0x100) x ^= 0x11D;
        }
        for (int i = 255; i < 512; ++i) exp[i] = exp[i - 255];
        log[0] = 0xFFFF; // sentinel: log of zero undefined

        for (int c = 0; c < 256; ++c) {
            for (int n = 0; n < 16; ++n) {
                if (c == 0 || n == 0) {
                    mulLo[c][n] = 0;
                    mulHi[c][n] = 0;
                } else {
                    mulLo[c][n] = exp[log[c] + log[n]];
                    mulHi[c][n] = exp[log[c] + log[n << 4]];
                }
            }
        }
    }
};

const GfTables& gf() {
    static const GfTables t;
    return t;
}

#if BB_RAID6_X64_SIMD
enum CpuSimdLevel {
    kSimdSse2 = 0,
    kSimdSsse3 = 1,
    kSimdAvx2 = 2,
};

CpuSimdLevel detectX64Simd() {
#if defined(_MSC_VER) && defined(_M_X64)
    int leaf0[4] = {0, 0, 0, 0};
    __cpuid(leaf0, 0);
    if (leaf0[0] < 1) return kSimdSse2;
    int leaf1[4] = {0, 0, 0, 0};
    __cpuid(leaf1, 1);
    const bool hasSsse3 = (leaf1[2] & (1 << 9)) != 0;
    const bool hasOsxsave = (leaf1[2] & (1 << 27)) != 0;
    const bool hasAvx = (leaf1[2] & (1 << 28)) != 0;
    if (leaf0[0] >= 7 && hasOsxsave && hasAvx && ((_xgetbv(0) & 0x6) == 0x6)) {
        int leaf7[4] = {0, 0, 0, 0};
        __cpuidex(leaf7, 7, 0);
        if ((leaf7[1] & (1 << 5)) != 0) return kSimdAvx2;
    }
    return hasSsse3 ? kSimdSsse3 : kSimdSse2;
#else
    if (__builtin_cpu_supports("avx2")) return kSimdAvx2;
    if (__builtin_cpu_supports("ssse3")) return kSimdSsse3;
    return kSimdSse2;
#endif
}

CpuSimdLevel cpuSimdLevel() {
    static const CpuSimdLevel kLevel = detectX64Simd();
    return kLevel;
}

BB_RAID6_AVX2_ATTR size_t gfMulAvx2(uint8_t* dst, const uint8_t* src,
                                    const uint8_t lo[16], const uint8_t hi[16],
                                    size_t len, bool accumulateXor) {
    const __m128i lo128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(lo));
    const __m128i hi128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hi));
    const __m256i vlo = _mm256_broadcastsi128_si256(lo128);
    const __m256i vhi = _mm256_broadcastsi128_si256(hi128);
    const __m256i mask = _mm256_set1_epi8(0x0F);

    size_t i = 0;
    if (accumulateXor) {
        for (; i + 32 <= len; i += 32) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
            const __m256i l = _mm256_and_si256(v, mask);
            const __m256i h = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask);
            const __m256i prod = _mm256_xor_si256(_mm256_shuffle_epi8(vlo, l),
                                                  _mm256_shuffle_epi8(vhi, h));
            const __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(d, prod));
        }
    } else {
        for (; i + 32 <= len; i += 32) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
            const __m256i l = _mm256_and_si256(v, mask);
            const __m256i h = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask);
            const __m256i prod = _mm256_xor_si256(_mm256_shuffle_epi8(vlo, l),
                                                  _mm256_shuffle_epi8(vhi, h));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), prod);
        }
    }
    _mm256_zeroupper();
    return i;
}

BB_RAID6_SSSE3_ATTR size_t gfMulSsse3(uint8_t* dst, const uint8_t* src,
                                      const uint8_t lo[16], const uint8_t hi[16],
                                      size_t len, bool accumulateXor) {
    const __m128i vlo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(lo));
    const __m128i vhi = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hi));
    const __m128i mask = _mm_set1_epi8(0x0F);

    size_t i = 0;
    if (accumulateXor) {
        for (; i + 16 <= len; i += 16) {
            const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
            const __m128i l = _mm_and_si128(v, mask);
            const __m128i h = _mm_and_si128(_mm_srli_epi16(v, 4), mask);
            const __m128i prod = _mm_xor_si128(_mm_shuffle_epi8(vlo, l),
                                               _mm_shuffle_epi8(vhi, h));
            const __m128i d = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), _mm_xor_si128(d, prod));
        }
    } else {
        for (; i + 16 <= len; i += 16) {
            const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
            const __m128i l = _mm_and_si128(v, mask);
            const __m128i h = _mm_and_si128(_mm_srli_epi16(v, 4), mask);
            const __m128i prod = _mm_xor_si128(_mm_shuffle_epi8(vlo, l),
                                               _mm_shuffle_epi8(vhi, h));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), prod);
        }
    }
    return i;
}

BB_RAID6_AVX2_ATTR size_t xorAvx2(uint8_t* dst, const uint8_t* src, size_t len) {
    size_t i = 0;
    for (; i + 32 <= len; i += 32) {
        const __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        const __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(a, b));
    }
    _mm256_zeroupper();
    return i;
}

size_t xorSse2(uint8_t* dst, const uint8_t* src, size_t len) {
    size_t i = 0;
    for (; i + 16 <= len; i += 16) {
        const __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        const __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), _mm_xor_si128(a, b));
    }
    return i;
}
#elif BB_RAID6_ARM64_NEON
size_t gfMulNeon(uint8_t* dst, const uint8_t* src,
                 const uint8_t lo[16], const uint8_t hi[16],
                 size_t len, bool accumulateXor) {
    const uint8x16_t vlo = vld1q_u8(lo);
    const uint8x16_t vhi = vld1q_u8(hi);
    const uint8x16_t mask = vdupq_n_u8(0x0F);

    size_t i = 0;
    if (accumulateXor) {
        for (; i + 16 <= len; i += 16) {
            const uint8x16_t v = vld1q_u8(src + i);
            const uint8x16_t l = vandq_u8(v, mask);
            const uint8x16_t h = vshrq_n_u8(v, 4);
            const uint8x16_t prod = veorq_u8(vqtbl1q_u8(vlo, l), vqtbl1q_u8(vhi, h));
            const uint8x16_t d = vld1q_u8(dst + i);
            vst1q_u8(dst + i, veorq_u8(d, prod));
        }
    } else {
        for (; i + 16 <= len; i += 16) {
            const uint8x16_t v = vld1q_u8(src + i);
            const uint8x16_t l = vandq_u8(v, mask);
            const uint8x16_t h = vshrq_n_u8(v, 4);
            const uint8x16_t prod = veorq_u8(vqtbl1q_u8(vlo, l), vqtbl1q_u8(vhi, h));
            vst1q_u8(dst + i, prod);
        }
    }
    return i;
}

size_t xorNeon(uint8_t* dst, const uint8_t* src, size_t len) {
    size_t i = 0;
    for (; i + 16 <= len; i += 16) {
        const uint8x16_t a = vld1q_u8(dst + i);
        const uint8x16_t b = vld1q_u8(src + i);
        vst1q_u8(dst + i, veorq_u8(a, b));
    }
    return i;
}
#endif

void gfMulRegionImpl(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len, bool accumulateXor) {
    if (!dst || !src || len == 0) return;
    if (coeff == 0) {
        if (!accumulateXor) std::memset(dst, 0, len);
        return;
    }
    if (coeff == 1) {
        if (accumulateXor) {
            xorRegion(dst, src, len);
        } else if (dst != src) {
            std::memcpy(dst, src, len);
        }
        return;
    }

    const GfTables& t = gf();
    const uint8_t* lo = t.mulLo[coeff];
    const uint8_t* hi = t.mulHi[coeff];
    size_t i = 0;

#if BB_RAID6_X64_SIMD
    const CpuSimdLevel lvl = cpuSimdLevel();
    if (lvl == kSimdAvx2 && len >= 32) {
        i = gfMulAvx2(dst, src, lo, hi, len, accumulateXor);
        if (len - i >= 16) {
            i += gfMulSsse3(dst + i, src + i, lo, hi, len - i, accumulateXor);
        }
    } else if (lvl >= kSimdSsse3 && len >= 16) {
        i = gfMulSsse3(dst, src, lo, hi, len, accumulateXor);
    }
#elif BB_RAID6_ARM64_NEON
    if (len >= 16) {
        i = gfMulNeon(dst, src, lo, hi, len, accumulateXor);
    }
#endif

    // Portable split-nibble scalar fallback (and tail handling).
    if (accumulateXor) {
        for (; i < len; ++i) {
            const uint8_t v = src[i];
            dst[i] ^= static_cast<uint8_t>(lo[v & 0x0Fu] ^ hi[v >> 4]);
        }
    } else {
        for (; i < len; ++i) {
            const uint8_t v = src[i];
            dst[i] = static_cast<uint8_t>(lo[v & 0x0Fu] ^ hi[v >> 4]);
        }
    }
}

} // namespace

uint8_t gfMul(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    return gf().exp[gf().log[a] + gf().log[b]];
}

uint8_t gfPow(int exponent) {
    int e = exponent % 255;
    if (e < 0) e += 255;
    return gf().exp[e];
}

uint8_t gfDiv(uint8_t a, uint8_t b) {
    if (b == 0) throw std::invalid_argument("GF division by zero");
    if (a == 0) return 0;
    // log[a] and log[b] are in [0, 254], so log[a] + 255 - log[b] is in [1, 509],
    // which indexes the doubled exp[512] table directly without modulo division.
    return gf().exp[gf().log[a] + 255 - gf().log[b]];
}

void gfMulRegion(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len) {
    gfMulRegionImpl(dst, src, coeff, len, false);
}

void gfMulXorRegion(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len) {
    gfMulRegionImpl(dst, src, coeff, len, true);
}

void xorRegion(uint8_t* dst, const uint8_t* src, size_t len) {
    if (!dst || !src || len == 0) return;
    size_t i = 0;

#if BB_RAID6_X64_SIMD
    if (len >= 32 && cpuSimdLevel() == kSimdAvx2) {
        i = xorAvx2(dst, src, len);
    }
    if (len - i >= 16) {
        i += xorSse2(dst + i, src + i, len - i);
    }
#elif BB_RAID6_ARM64_NEON
    if (len >= 16) {
        i = xorNeon(dst, src, len);
    }
#endif

    for (; i + 8 <= len; i += 8) {
        uint64_t a = 0, b = 0;
        std::memcpy(&a, dst + i, 8);
        std::memcpy(&b, src + i, 8);
        a ^= b;
        std::memcpy(dst + i, &a, 8);
    }
    for (; i < len; ++i) {
        dst[i] ^= src[i];
    }
}

} // namespace raid6_math
} // namespace byteback
