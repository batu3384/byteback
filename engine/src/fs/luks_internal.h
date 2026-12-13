#pragma once

#include <cstddef>
#include <cstdint>

namespace byteback {
namespace luksdetail {

uint16_t rdBe16(const uint8_t* p);
uint32_t rdBe32(const uint8_t* p);
void wrBe16(uint8_t* p, uint16_t v);
void wrBe32(uint8_t* p, uint32_t v);
void xorBlock(uint8_t* dst, const uint8_t* src, size_t n);
void diffuse(uint8_t* p, size_t size);
void afMerge(const uint8_t* src, uint8_t* dst, size_t block, unsigned stripes);
void afSplitZeros(const uint8_t* src, uint8_t* dst, size_t block, unsigned stripes);
void xtsSector(const uint8_t* key, size_t keyBytes, uint64_t sector, uint8_t* sec, bool enc);

} // namespace luksdetail
} // namespace byteback
