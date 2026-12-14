#pragma once

// Western Digital MyBook / MyPassport USB-SATA Hardware Bridge Decryption.
//
// Supports the 4 major WD bridge encryption chips encountered on dead enclosures:
//   - Initio INIC-1607E (AES-256-ECB with 16-byte block byte-reversal)
//   - JMicron JMS538S   (AES-256-ECB with 32-bit word byte-swap)
//   - Symwave SW6316    (AES-128-ECB)
//   - Oxford OXUF943SE  (AES-128/256-CBC with per-sector zero IV)
//
// Reads the WD keyblock stored near end-of-disk ("WD\0\0" / "WDC " / 0x00010203)
// and unwraps the DEK using either a user password (iterated SHA-256) or raw hex DEK.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace byteback {

class DiskReader;

namespace wd_bridge {

enum class Chip : uint8_t {
    None = 0,
    Initio1607 = 1,
    JMicron538 = 2,
    Symwave6316 = 3,
    Oxford943 = 4,
};

struct KeyblockInfo {
    Chip chip = Chip::None;
    uint64_t keyblockOffset = 0;
    uint8_t salt[8]{};
    uint32_t iterations = 1000;
    std::vector<uint8_t> encryptedDek; // 16 or 32 bytes
};

struct UnlockResult {
    bool success = false;
    Chip chip = Chip::None;
    std::vector<uint8_t> dek; // 16 or 32 bytes
    std::string error;
};

// Probe end-of-disk keyblock sectors to detect a WD hardware-encrypted drive.
bool detectWdKeyblock(DiskReader& reader, KeyblockInfo& out);

// Derive KEK via iterated SHA-256 (UTF-16LE password + salt, per WD SmartWare/Initio spec)
// and unwrap DEK, or accept raw 32/64-char hex DEK (optional "initio:"/"jmicron:"/"symwave:"/"oxford:").
UnlockResult unlockWdBridge(DiskReader& reader, const std::string& secret);

// Apply unlocked WD bridge DEK & chip mode to DiskReader for transparent sector decryption.
bool applyWdBridgeKey(DiskReader& reader, const UnlockResult& res);

// Sector-level encrypt/decrypt (512-byte sectors) for all 4 WD bridge chips.
bool cryptSector(Chip chip, const uint8_t* key, size_t keyLen,
                 const uint8_t* in, uint8_t* out, size_t sectorBytes, bool encrypt);

} // namespace wd_bridge
} // namespace byteback
