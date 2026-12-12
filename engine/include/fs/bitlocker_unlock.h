#pragma once

#include "byteback_io.h"
#include <cstdint>
#include <string>
#include <vector>

namespace byteback {

struct BitLockerUnlockResult {
    bool success = false;
    std::string error;
    std::vector<uint8_t> fvek; // 32 or 64 bytes when success
};

// Password protector (0x2000 stretch key + AES-CCM VMK).
BitLockerUnlockResult unlockBitLockerWithPassword(DiskReader& reader,
                                                  const std::string& passwordUtf8,
                                                  uint64_t volumeOffsetBytes = 0);

// Recovery password (0x0800 clear-key) → VMK → FVEK.
BitLockerUnlockResult unlockBitLockerWithRecoveryPassword(DiskReader& reader,
                                                          const std::string& passwordUtf8,
                                                          uint64_t volumeOffsetBytes = 0);

// libbde-compatible password stretch (SHA256×2 + 0x100000 struct iterations).
void deriveBitLockerPasswordKey(const std::string& passwordUtf8, const uint8_t salt[16],
                                uint8_t out[32]);

// MS-BITLOCKER / libbde recovery-password KDF: decodes 8×6-digit groups
// (each divisible by 11, value/11 as LE uint16 -> 16-byte key), SHA-256,
// then 0x100000 salted PasswordKeyData stretch iterations.
bool deriveBitLockerRecoveryKey(const std::string& recoveryDigits, const uint8_t salt[16],
                                uint8_t out[32]);

// Legacy unsalted recovery-password stretch kept for compatibility with
// pre-stretch synthetic fixtures.
void stretchBitLockerRecoveryKey(const std::string& recoveryDigits, uint8_t out[32]);

// Strip non-digits from a typed recovery password (groups are joined by
// hyphens/spaces in the UI but the KDF hashes the bare digit string).
std::string normalizeBitLockerRecoveryPassword(const std::string& typed);

} // namespace byteback
