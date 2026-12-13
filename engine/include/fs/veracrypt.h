#pragma once

#include "byteback_io.h"

#include <cstdint>
#include <string>
#include <vector>

namespace byteback {

enum class VeraCryptPrf {
    Sha512,
    Sha256,
    Blake2s
};

struct VeraCryptUnlockResult {
    bool success = false;
    std::string error;
    std::vector<uint8_t> masterKey; // AES-256-XTS: 32-byte data key + 32-byte tweak key
    uint64_t payloadOffsetBytes = 0;
    uint64_t payloadSizeBytes = 0;
    uint64_t tweakOriginBytes = 0;
    bool hidden = false;
};

// AES-256-XTS VeraCrypt volumes using the standard non-system 500k-iteration
// PBKDF2 PRFs. Both normal and hidden volume header locations are tried.
VeraCryptUnlockResult unlockVeraCryptWithPassword(DiskReader& reader, const std::string& passwordUtf8,
                                                  uint64_t volumeOffsetBytes = 0);

bool applyVeraCryptMasterKey(DiskReader& reader, const VeraCryptUnlockResult& unlocked);

std::vector<uint8_t> wrapVeraCrypt(const std::vector<uint8_t>& payload, const std::string& passwordUtf8,
                                   VeraCryptPrf prf = VeraCryptPrf::Sha512, bool hidden = false);

} // namespace byteback
