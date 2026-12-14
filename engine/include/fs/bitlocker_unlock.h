#pragma once

#include "byteback_io.h"
#include <cstdint>
#include <string>
#include <vector>

namespace byteback {

struct BitLockerUnlockResult {
    bool success = false;
    std::string error;
    std::vector<uint8_t> fvek; // 16, 32, or 64 bytes when success
    uint32_t encryptionMethod = 0; // FVE method (0x8000..0x8007)
    // Decrypted original NTFS boot sectors (typically 16 sectors = 8 KiB) recovered
    // from FVE_ENTRY_VOLUME_HEADER_BLOCK (0x0007), overlaid at volumeOffsetBytes.
    std::vector<uint8_t> volumeHeaderOverlay;
};

// Password protector (0x2000 stretch key + AES-CCM VMK).
BitLockerUnlockResult unlockBitLockerWithPassword(DiskReader& reader,
                                                  const std::string& passwordUtf8,
                                                  uint64_t volumeOffsetBytes = 0);

// Recovery password (0x0800 clear-key) → VMK → FVEK.
BitLockerUnlockResult unlockBitLockerWithRecoveryPassword(DiskReader& reader,
                                                          const std::string& passwordUtf8,
                                                          uint64_t volumeOffsetBytes = 0);

// External startup key (.BEK file, 0x0200 protector) → VMK → FVEK.
BitLockerUnlockResult unlockBitLockerWithBekFile(DiskReader& reader,
                                                 const std::string& bekFilePath,
                                                 uint64_t volumeOffsetBytes = 0);

// Suspended / clear-key BitLocker (0x0000 unencrypted VMK) → FVEK.
BitLockerUnlockResult unlockBitLockerWithClearKey(DiskReader& reader,
                                                  uint64_t volumeOffsetBytes = 0);

// Configure reader with the exact BitLocker cipher mode (CBC, CBC+Elephant, or XTS)
// and volume offset from a successful BitLockerUnlockResult.
bool applyBitLockerFvek(DiskReader& reader, const BitLockerUnlockResult& unlocked,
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
