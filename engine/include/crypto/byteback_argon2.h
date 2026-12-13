#pragma once

#include <cstddef>
#include <cstdint>

namespace byteback {
namespace crypto {

// RFC 9106 Argon2 version 1.3. Memory is in KiB, as in Argon2 and LUKS2.
bool argon2Kdf(const uint8_t* password, size_t passwordLen,
               const uint8_t* salt, size_t saltLen,
               uint32_t timeCost, uint32_t memoryKiB, uint32_t parallelism,
               uint8_t* out, size_t outLen, bool argon2id);

// Test-vector hook for the optional RFC 9106 secret and associated-data inputs.
bool argon2KdfEx(const uint8_t* password, size_t passwordLen,
                 const uint8_t* salt, size_t saltLen,
                 const uint8_t* secret, size_t secretLen,
                 const uint8_t* associatedData, size_t associatedDataLen,
                 uint32_t timeCost, uint32_t memoryKiB, uint32_t parallelism,
                 uint8_t* out, size_t outLen, bool argon2id);

} // namespace crypto
} // namespace byteback
