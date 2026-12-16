#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

namespace byteback {
namespace crypto {

// VeraCrypt cipher suite identifiers (single ciphers and 2-/3-cipher XTS cascades).
// Matches official VeraCrypt Common/Crypto.c: A-B-C encrypts E(P) = A(B(C(P))),
// with innermost stage keyed at key+0, middle at key+32, outermost at key+(count-1)*32.
enum class VeraCryptCipher : uint8_t {
    Aes = 0,               // 64-byte XTS key (32 data + 32 tweak)
    Serpent = 1,           // 64-byte XTS key
    Twofish = 2,           // 64-byte XTS key
    AesTwofish = 3,        // 128-byte XTS key (encrypt: AES(Twofish(x)))
    SerpentAes = 4,        // 128-byte XTS key (encrypt: Serpent(AES(x)))
    TwofishSerpent = 5,    // 128-byte XTS key (encrypt: Twofish(Serpent(x)))
    AesTwofishSerpent = 6, // 192-byte XTS key (encrypt: AES(Twofish(Serpent(x))))
    SerpentTwofishAes = 7, // 192-byte XTS key (encrypt: Serpent(Twofish(AES(x))))
    Camellia = 8,          // 64-byte XTS key (RFC 3713 Camellia-256)
    CamelliaSerpent = 9,   // 128-byte XTS key (encrypt: Camellia(Serpent(x)))
};

// Required XTS key length (primary + secondary keys) in bytes for a VeraCrypt cipher suite.
inline size_t veraCryptKeyBytes(VeraCryptCipher cipher) {
    switch (cipher) {
        case VeraCryptCipher::Aes:
        case VeraCryptCipher::Serpent:
        case VeraCryptCipher::Twofish:
        case VeraCryptCipher::Camellia:
            return 64u;
        case VeraCryptCipher::AesTwofish:
        case VeraCryptCipher::SerpentAes:
        case VeraCryptCipher::TwofishSerpent:
        case VeraCryptCipher::CamelliaSerpent:
            return 128u;
        case VeraCryptCipher::AesTwofishSerpent:
        case VeraCryptCipher::SerpentTwofishAes:
            return 192u;
    }
    return 64u;
}

// Standard 256-bit block ciphers (16-byte blocks, little-endian byte order matching AES/VeraCrypt).
void serpent256EncryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
void serpent256DecryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);

void twofish256EncryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
void twofish256DecryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);

void camellia256EncryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
void camellia256DecryptBlock(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);

// IEEE P1619 XTS mode for Serpent-256, Twofish-256, Camellia-256, and VeraCrypt cascades.
// `dataLen` must be a multiple of 16 bytes; `cipherBlock` is the 16-byte block offset
// within the 512-byte XTS data unit (0 for full-sector operations).
void xtsSerpent256CryptAtBlock(const uint8_t key[64], const uint8_t tweak[16],
                               uint32_t cipherBlock, const uint8_t* in, uint8_t* out,
                               size_t len, bool encrypt);
void xtsTwofish256CryptAtBlock(const uint8_t key[64], const uint8_t tweak[16],
                               uint32_t cipherBlock, const uint8_t* in, uint8_t* out,
                               size_t len, bool encrypt);
void xtsCamellia256CryptAtBlock(const uint8_t key[64], const uint8_t tweak[16],
                                uint32_t cipherBlock, const uint8_t* in, uint8_t* out,
                                size_t len, bool encrypt);

// VeraCrypt multi-cipher / single-cipher XTS unit encryption/decryption.
// Key layout matches VeraCrypt standard (primary keys concatenated, then secondary tweak keys):
// - 1 cipher:  [K1(32) | K2(32)]
// - 2 ciphers: [K1_a(32) | K1_b(32) | K2_a(32) | K2_b(32)]
// - 3 ciphers: [K1_a(32) | K1_b(32) | K1_c(32) | K2_a(32) | K2_b(32) | K2_c(32)]
bool veraCryptXtsCryptAtBlock(VeraCryptCipher cipher, const uint8_t* key, size_t keyLen,
                              const uint8_t tweak[16], uint32_t cipherBlock,
                              const uint8_t* in, uint8_t* out, size_t len, bool encrypt);

// Pre-expanded persistent VeraCrypt XTS cipher/cascade schedule (avoids per-block and
// per-sector key expansion across AES, Serpent, Twofish, Camellia, and 2-/3-cipher cascades).
// Destructor scrubs all expanded key schedules.
class VeraCryptXtsSchedule {
public:
    VeraCryptXtsSchedule();
    ~VeraCryptXtsSchedule();
    VeraCryptXtsSchedule(const VeraCryptXtsSchedule&) = delete;
    VeraCryptXtsSchedule& operator=(const VeraCryptXtsSchedule&) = delete;
    VeraCryptXtsSchedule(VeraCryptXtsSchedule&&) noexcept;
    VeraCryptXtsSchedule& operator=(VeraCryptXtsSchedule&&) noexcept;

    bool init(VeraCryptCipher cipher, const uint8_t* key, size_t keyLen);
    void clear();
    bool valid() const;
    bool cryptAtBlock(const uint8_t tweak[16], uint32_t cipherBlock,
                      const uint8_t* in, uint8_t* out, size_t len, bool encrypt) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Whirlpool-512 (ISO/IEC 10118-3) and PBKDF2-HMAC-Whirlpool for VeraCrypt header KDF.
void whirlpool512(const uint8_t* data, size_t len, uint8_t out[64]);
void pbkdf2HmacWhirlpool(const uint8_t* password, size_t passwordLen,
                         const uint8_t* salt, size_t saltLen,
                         uint32_t iterations, uint8_t* out, size_t outLen);

} // namespace crypto
} // namespace byteback
