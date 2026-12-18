#pragma once

// GF(2^8) Reed-Solomon arithmetic and SIMD-accelerated region primitives for
// RAID-6 Q-syndrome and erasure reconstruction. Field polynomial: 0x11D
// (x^8 + x^4 + x^3 + x^2 + 1), generator g = 2.

#include <cstddef>
#include <cstdint>

namespace byteback {
namespace raid6_math {

// Multiply two GF(2^8) elements.
uint8_t gfMul(uint8_t a, uint8_t b);

// Raise the generator (2) to the given power (wraps modulo 255).
uint8_t gfPow(int exponent);

// Divide in GF(2^8) (b must be nonzero; throws std::invalid_argument on b == 0).
uint8_t gfDiv(uint8_t a, uint8_t b);

// Split-nibble SIMD-accelerated GF(2^8) multiply over a byte region:
//   dst[i] = gfMul(src[i], coeff) for i in [0, len).
// Supports in-place operation (dst == src) and arbitrary alignment/length.
void gfMulRegion(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len);

// Split-nibble SIMD-accelerated GF(2^8) multiply-accumulate (XOR) over a byte region:
//   dst[i] ^= gfMul(src[i], coeff) for i in [0, len).
// Supports arbitrary alignment/length.
void gfMulXorRegion(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len);

// SIMD-accelerated XOR over a byte region:
//   dst[i] ^= src[i] for i in [0, len).
void xorRegion(uint8_t* dst, const uint8_t* src, size_t len);

} // namespace raid6_math
} // namespace byteback
