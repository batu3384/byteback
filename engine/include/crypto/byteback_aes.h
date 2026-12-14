#pragma once

#include <cstddef>
#include <cstdint>

namespace byteback {
namespace crypto {

// AES-128/256 (FIPS-197) + XTS (IEEE 1619 / NIST SP 800-38E).
void aes128EncryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void aes128DecryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void aes256EncryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
void aes256DecryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
bool xtsAes128Crypt(const uint8_t key32[32], const uint8_t tweak[16],
                    const uint8_t* in, uint8_t* out, size_t len, bool encrypt);
bool xtsAes256Crypt(const uint8_t key64[64], const uint8_t tweak[16],
                    const uint8_t* in, uint8_t* out, size_t len, bool encrypt);
// Same XTS transformation, positioned at a 16-byte cipher block inside the data unit.
bool xtsAes128CryptAtBlock(const uint8_t key32[32], const uint8_t tweak[16], uint32_t startCipherBlock,
                           const uint8_t* in, uint8_t* out, size_t len, bool encrypt);
bool xtsAes256CryptAtBlock(const uint8_t key64[64], const uint8_t tweak[16], uint32_t startCipherBlock,
                           const uint8_t* in, uint8_t* out, size_t len, bool encrypt);

// AES-128/256 CBC (NIST SP 800-38A); AES-NI accelerated when available.
bool aesCbcCrypt(const uint8_t* key, size_t keyBytes, const uint8_t iv[16],
                 const uint8_t* in, uint8_t* out, size_t len, bool encrypt);

// BitLocker legacy Elephant Diffuser (Ferguson 2006 / Vista-Win7 0x8000 & 0x8001).
void bitlockerElephantDiffuse(uint8_t* sector, size_t sectorBytes, bool encrypt);

// Full BitLocker AES-CBC / AES-CBC-Elephant sector transform.
// aesKeyBytes must be 16 or 32; when withElephant is true, fvekBytes must hold
// the 32-byte tweak key at fvek+32 (64-byte FVEK) or 16-byte key at fvek+16 (32-byte compact).
bool bitlockerCbcSectorCrypt(const uint8_t* fvek, size_t fvekBytes, size_t aesKeyBytes,
                             bool withElephant, uint64_t volumeSectorByteOffset,
                             const uint8_t* in, uint8_t* out, size_t sectorBytes, bool encrypt);

} // namespace crypto
} // namespace byteback
