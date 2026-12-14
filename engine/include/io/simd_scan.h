#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(_MSC_VER) && defined(_M_X64)
#include <immintrin.h>
#include <intrin.h>
#define BB_HAVE_X64_SIMD 1
#define BB_AVX2_TARGET
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define BB_HAVE_X64_SIMD 1
#define BB_AVX2_TARGET __attribute__((target("avx2")))
#else
#define BB_HAVE_X64_SIMD 0
#define BB_AVX2_TARGET
#endif

namespace byteback {
namespace simd {

inline bool cpuHasAvx2() {
#if BB_HAVE_X64_SIMD
    static std::atomic<int> cached{-1};
    int v = cached.load(std::memory_order_relaxed);
    if (v >= 0) return v != 0;
#if defined(_MSC_VER) && defined(_M_X64)
    int info[4] = {0, 0, 0, 0};
    __cpuid(info, 0);
    if (info[0] >= 7) {
        int ex[4] = {0, 0, 0, 0};
        __cpuidex(ex, 7, 0);
        // AVX2 = EBX bit 5, plus OSXSAVE check via leaf 1 ECX bit 27
        int leaf1[4] = {0, 0, 0, 0};
        __cpuid(leaf1, 1);
        const bool osxsave = (leaf1[2] & (1 << 27)) != 0;
        const bool avx2 = (ex[1] & (1 << 5)) != 0;
        v = (osxsave && avx2 && ((_xgetbv(0) & 0x6) == 0x6)) ? 1 : 0;
    } else {
        v = 0;
    }
#elif defined(__GNUC__) || defined(__clang__)
    v = __builtin_cpu_supports("avx2") ? 1 : 0;
#else
    v = 0;
#endif
    cached.store(v, std::memory_order_relaxed);
    return v != 0;
#else
    return false;
#endif
}

#if BB_HAVE_X64_SIMD
BB_AVX2_TARGET inline bool isAllZeroAvx2(const uint8_t* p, size_t n, size_t& outIdx) {
    size_t i = 0;
    for (; i + 128 <= n; i += 128) {
        __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + i));
        __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + i + 32));
        __m256i c = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + i + 64));
        __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + i + 96));
        __m256i m = _mm256_or_si256(_mm256_or_si256(a, b), _mm256_or_si256(c, d));
        if (!_mm256_testz_si256(m, m)) {
            _mm256_zeroupper();
            return false;
        }
    }
    for (; i + 32 <= n; i += 32) {
        __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + i));
        if (!_mm256_testz_si256(v, v)) {
            _mm256_zeroupper();
            return false;
        }
    }
    _mm256_zeroupper();
    outIdx = i;
    return true;
}

BB_AVX2_TARGET inline size_t xorBuffersAvx2(uint8_t* dst, const uint8_t* src, size_t n) {
    size_t i = 0;
    for (; i + 32 <= n; i += 32) {
        __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(a, b));
    }
    _mm256_zeroupper();
    return i;
}
#endif

inline bool isAllZeroBlock(const uint8_t* p, size_t n) {
    if (!p || n == 0) return true;
    size_t i = 0;
#if BB_HAVE_X64_SIMD
    if (n >= 32 && cpuHasAvx2()) {
        if (!isAllZeroAvx2(p, n, i)) return false;
    }
#endif
    uint64_t acc = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t w = 0;
        std::memcpy(&w, p + i, 8);
        acc |= w;
        if (acc != 0) return false;
    }
    for (; i < n; ++i) {
        if (p[i] != 0) return false;
    }
    return true;
}

inline void xorBuffers(uint8_t* dst, const uint8_t* src, size_t n) {
    if (!dst || !src || n == 0) return;
    size_t i = 0;
#if BB_HAVE_X64_SIMD
    if (n >= 32 && cpuHasAvx2()) {
        i = xorBuffersAvx2(dst, src, n);
    }
#endif
    for (; i + 8 <= n; i += 8) {
        uint64_t a = 0, b = 0;
        std::memcpy(&a, dst + i, 8);
        std::memcpy(&b, src + i, 8);
        a ^= b;
        std::memcpy(dst + i, &a, 8);
    }
    for (; i < n; ++i) dst[i] ^= src[i];
}

} // namespace simd
} // namespace byteback
