#pragma once

#include <cstddef>
#include <cstdint>

namespace byteback {
namespace crypto {

void blake2s256(const uint8_t* data, size_t len, uint8_t out[32]);
void hmacBlake2s256(const uint8_t* key, size_t keyLen,
                    const uint8_t* data, size_t len, uint8_t out[32]);
void pbkdf2HmacBlake2s256(const uint8_t* pass, size_t passLen,
                          const uint8_t* salt, size_t saltLen, uint32_t iterations,
                          uint8_t* out, size_t outLen);

} // namespace crypto
} // namespace byteback
