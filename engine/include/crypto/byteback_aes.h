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

// LUKS1 AES-CBC with ESSIV:SHA-256 (dm-crypt cbc-essiv:sha256).
// keyBytes must be 16 (AES-128-CBC) or 32 (AES-256-CBC).
bool luksCbcEssivSha256SectorCrypt(const uint8_t* key, size_t keyBytes, uint64_t sectorNumber,
                                   const uint8_t* in, uint8_t* out, size_t sectorBytes, bool encrypt);

// Pre-expanded AES-128/256 key schedule (software + optional AES-NI round keys).
// All methods after init() are const and thread-safe; destructor scrubs key material.
class AesKeySchedule {
public:
    AesKeySchedule() = default;
    ~AesKeySchedule() { clear(); }
    AesKeySchedule(const AesKeySchedule&) = delete;
    AesKeySchedule& operator=(const AesKeySchedule&) = delete;

    bool init(const uint8_t* key, size_t keyBytes, bool needDecrypt = true);
    void clear();
    bool valid() const { return rounds_ == 10 || rounds_ == 14; }
    int rounds() const { return rounds_; }

    void encryptBlock(const uint8_t in[16], uint8_t out[16]) const;
    void decryptBlock(const uint8_t in[16], uint8_t out[16]) const;
    bool cbcCrypt(const uint8_t iv[16], const uint8_t* in, uint8_t* out,
                  size_t len, bool encrypt) const;

private:
    friend class AesXtsSchedule;
    uint8_t rk_[240]{};
    alignas(16) uint8_t encNi_[15 * 16]{};
    alignas(16) uint8_t decNi_[15 * 16]{};
    int rounds_ = 0;
    bool hasNi_ = false;
    bool hasDec_ = false;
};

// Pre-expanded AES-128/256 XTS schedule (primary data key + secondary tweak key).
class AesXtsSchedule {
public:
    AesXtsSchedule() = default;
    ~AesXtsSchedule() { clear(); }
    AesXtsSchedule(const AesXtsSchedule&) = delete;
    AesXtsSchedule& operator=(const AesXtsSchedule&) = delete;

    bool init(const uint8_t* key, size_t keyBytes, bool needDecrypt = true);
    void clear();
    bool valid() const { return dataKey_.valid() && tweakKey_.valid(); }

    bool cryptAtBlock(const uint8_t tweak[16], uint32_t startCipherBlock,
                      const uint8_t* in, uint8_t* out, size_t len, bool encrypt) const;

    // Decrypt/encrypt multiple consecutive unit-aligned data units in one pass,
    // loading AES-NI round keys and scrubbing scratch registers once per buffer.
    bool cryptUnits(uint64_t firstTweakNumber, uint64_t tweakStep, uint32_t unitBytes,
                    const uint8_t* in, uint8_t* out, size_t numUnits, bool encrypt) const;

private:
    AesKeySchedule dataKey_;
    AesKeySchedule tweakKey_;
};

// Pre-expanded BitLocker AES-CBC / AES-CBC-Elephant schedule.
class BitLockerCbcSchedule {
public:
    BitLockerCbcSchedule() = default;
    ~BitLockerCbcSchedule() { clear(); }
    BitLockerCbcSchedule(const BitLockerCbcSchedule&) = delete;
    BitLockerCbcSchedule& operator=(const BitLockerCbcSchedule&) = delete;

    bool init(const uint8_t* fvek, size_t fvekBytes, size_t aesKeyBytes, bool withElephant);
    void clear();
    bool valid() const { return dataKey_.valid() && (!withElephant_ || tweakKey_.valid()); }

    bool cryptSector(uint64_t volumeSectorByteOffset, const uint8_t* in, uint8_t* out,
                     size_t sectorBytes, bool encrypt) const;

private:
    AesKeySchedule dataKey_;
    AesKeySchedule tweakKey_;
    bool withElephant_ = false;
};

// Pre-expanded LUKS1 AES-CBC + ESSIV:SHA-256 schedule.
class LuksCbcEssivSchedule {
public:
    LuksCbcEssivSchedule() = default;
    ~LuksCbcEssivSchedule() { clear(); }
    LuksCbcEssivSchedule(const LuksCbcEssivSchedule&) = delete;
    LuksCbcEssivSchedule& operator=(const LuksCbcEssivSchedule&) = delete;

    bool init(const uint8_t* key, size_t keyBytes);
    void clear();
    bool valid() const { return dataKey_.valid() && essivKey_.valid(); }

    bool cryptSector(uint64_t sectorNumber, const uint8_t* in, uint8_t* out,
                     size_t sectorBytes, bool encrypt) const;

private:
    AesKeySchedule dataKey_;
    AesKeySchedule essivKey_;
};

} // namespace crypto
} // namespace byteback
