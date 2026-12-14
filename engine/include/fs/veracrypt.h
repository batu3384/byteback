#pragma once

#include "byteback_io.h"
#include "crypto/veracrypt_ciphers.h"

#include <cstdint>
#include <string>
#include <vector>

namespace byteback {

enum class VeraCryptPrf {
    Sha512,
    Sha256,
    Blake2s,
    Whirlpool
};

struct VeraCryptUnlockResult {
    bool success = false;
    std::string error;
    std::vector<uint8_t> masterKey; // 64 (single), 128 (2-cipher cascade), or 192 (3-cipher cascade) bytes
    crypto::VeraCryptCipher cipher = crypto::VeraCryptCipher::Aes;
    uint64_t payloadOffsetBytes = 0;
    uint64_t payloadSizeBytes = 0;
    uint64_t tweakOriginBytes = 0;
    bool hidden = false;
    bool systemEncryption = false;
    uint32_t pimUsed = 0;
};

struct VeraCryptUnlockOptions {
    uint32_t pim = 0;                       // 0 = standard default (500k non-sys, 200k sys); max 65535
    std::vector<std::string> keyfilePaths;  // optional keyfiles mixed via VeraCrypt 64-byte CRC-32 pool
    bool trySystemPartition = true;         // also check MBR sector-62 & EFI system encryption
    bool tryCascades = true;                // also probe Serpent, Twofish, and 2-/3-cipher cascades
};

// Apply VeraCrypt's official 64-byte CRC-32 keyfile pool mixing to `passwordUtf8`.
bool mixVeraCryptKeyfiles(const std::string& passwordUtf8,
                          const std::vector<std::string>& keyfilePaths,
                          std::vector<uint8_t>& effectivePasswordOut);

// VeraCrypt volumes (AES, Serpent, Twofish, and 2-/3-cipher XTS cascades) with
// SHA-512/SHA-256/BLAKE2s/Whirlpool, PIM, keyfiles, system encryption (sector 62 & EFI),
// backup headers, and normal/hidden header locations.
VeraCryptUnlockResult unlockVeraCryptWithPassword(DiskReader& reader, const std::string& passwordUtf8,
                                                  uint64_t volumeOffsetBytes = 0);

VeraCryptUnlockResult unlockVeraCryptWithOptions(DiskReader& reader, const std::string& passwordUtf8,
                                                 const VeraCryptUnlockOptions& opts,
                                                 uint64_t volumeOffsetBytes = 0);

bool applyVeraCryptMasterKey(DiskReader& reader, const VeraCryptUnlockResult& unlocked);

std::vector<uint8_t> wrapVeraCrypt(const std::vector<uint8_t>& payload, const std::string& passwordUtf8,
                                   VeraCryptPrf prf = VeraCryptPrf::Sha512, bool hidden = false,
                                   uint32_t pim = 0, const std::vector<std::string>& keyfilePaths = {},
                                   crypto::VeraCryptCipher cipher = crypto::VeraCryptCipher::Aes,
                                   bool systemMbrHeader = false);

} // namespace byteback
