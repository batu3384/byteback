#pragma once

// Western Digital MyBook / MyPassport USB-SATA Hardware Bridge Decryption.
//
// Follows public WD USB-SATA bridge hardware specs (reallymine / wdpassport-utils / WOOT '15)
// for the 4 major bridge encryption controllers encountered on dead enclosures:
//   - JMicron JMS538S   ("WDv1" keyblock, SHA-256x1000 UTF-16LE("WDC."+pw), AES-256-ECB DEK unwrap,
//                        32-bit word byte-swapped AES-256-ECB sector cipher)
//   - Symwave SW6316    ("SYMW" keyblock, SHA-256x1000 UTF-16LE("WDC."+pw), AES-256-CBC DEK unwrap,
//                        AES-128/256-ECB sector cipher)
//   - Initio INIC-1607E ("WD\x01\x14" keyblock, SHA-256x1000 UTF-16LE("WDC."+pw), AES-128/256-ECB
//                        DEK unwrap + CRC32/SHA-256 verify, 16-byte reversed AES-256-ECB sectors)
//   - Oxford OXUF943SE  ("OXFD" keyblock, SHA-256x1000 UTF-16LE("WDC."+pw), AES-256-CBC DEK unwrap,
//                        AES-128/256-CBC per-sector zero-IV cipher)
//
// Supports factory-default passwordless drives (password == "" runs the "WDC." KDF) and fails
// closed whenever outer keyblock CRC32 or unwrapped DEK verification fails.

#include "crypto/byteback_aes.h"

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

using WdBridgeChip = Chip;

constexpr uint32_t kDefaultWdIterations = 1000u;

struct KeyblockInfo {
    Chip chip = Chip::None;
    uint64_t keyblockOffset = 0;
    uint32_t version = 1;
    uint32_t iterations = kDefaultWdIterations;
    uint32_t dekBytes = 32; // 16 or 32
    uint8_t salt[8]{};
    uint8_t unwrapIv[16]{}; // Used by Symwave / Oxford AES-CBC DEK unwrap
    std::vector<uint8_t> wrappedDekBlock; // 48-byte encrypted [DEK(32) || verify(16)] envelope
};

struct UnlockResult {
    bool success = false;
    Chip chip = Chip::None;
    std::vector<uint8_t> dek; // 16 or 32 bytes (scrubbed in destructor)
    std::string error;

    UnlockResult() = default;
    UnlockResult(const UnlockResult&) = default;
    UnlockResult& operator=(const UnlockResult&) = default;
    UnlockResult(UnlockResult&& other) noexcept
        : success(other.success), chip(other.chip), dek(std::move(other.dek)),
          error(std::move(other.error)) {
        other.success = false;
        other.chip = Chip::None;
    }
    UnlockResult& operator=(UnlockResult&& other) noexcept {
        if (this != &other) {
            scrub();
            success = other.success;
            chip = other.chip;
            dek = std::move(other.dek);
            error = std::move(other.error);
            other.success = false;
            other.chip = Chip::None;
        }
        return *this;
    }
    ~UnlockResult() { scrub(); }

    void scrub() {
        if (!dek.empty()) {
            volatile uint8_t* p = dek.data();
            for (size_t i = 0; i < dek.size(); ++i) p[i] = 0;
            dek.clear();
        }
    }
};

// Derive the 32-byte WD hardware bridge KEK:
// SHA-256 iterated `iterations` times (default 1000) over UTF-16LE("WDC." + password)
// (+ 8-byte keyblock salt when non-zero). Empty password "" produces the factory-default KEK.
void deriveWdKek(const std::string& password, const uint8_t salt[8],
                 uint32_t iterations, uint8_t kekOut[32]);

// Probe end-of-disk keyblock sectors to detect an authentic WD hardware bridge keyblock
// ("WDv1", "SYMW", "WD\x01\x14", or "OXFD") with valid CRC32 integrity.
bool detectWdKeyblock(DiskReader& reader, KeyblockInfo& out);

// Unlock a WD hardware bridge drive using a user password ("" for factory-default passwordless
// drives) or raw 32/64-char hex DEK (optional "initio:"/"jmicron:"/"symwave:"/"oxford:" prefix).
// Always fails closed on wrong password or corrupted keyblock verification bytes.
UnlockResult unlockWdBridge(DiskReader& reader, const std::string& secret);

// Apply unlocked WD bridge DEK & chip mode to DiskReader for transparent sector decryption.
bool applyWdBridgeKey(DiskReader& reader, const UnlockResult& res);

// Pre-expanded AES-NI-accelerated WD hardware bridge sector cipher schedule.
// Reuses expanded round keys across all sectors of a read instead of re-expanding
// per 512B sector; destructor scrubs key material via AesKeySchedule.
class WdBridgeSchedule {
public:
    WdBridgeSchedule() = default;
    ~WdBridgeSchedule() { clear(); }
    WdBridgeSchedule(const WdBridgeSchedule&) = delete;
    WdBridgeSchedule& operator=(const WdBridgeSchedule&) = delete;

    bool init(Chip chip, const uint8_t* key, size_t keyLen, bool needDecrypt = true);
    void clear();
    bool valid() const { return chip_ != Chip::None && aes_.valid(); }

    bool cryptSector(const uint8_t* in, uint8_t* out, size_t sectorBytes, bool encrypt) const;

private:
    Chip chip_ = Chip::None;
    crypto::AesKeySchedule aes_;
};

// Sector-level encrypt/decrypt (512-byte sectors) for all 4 WD bridge chips.
bool cryptSector(Chip chip, const uint8_t* key, size_t keyLen,
                 const uint8_t* in, uint8_t* out, size_t sectorBytes, bool encrypt);

// Encode an authentic 512-byte WD hardware bridge keyblock sector (WDv1 / SYMW / WD\x01\x14 / OXFD)
// wrapping `dek` (16 or 32 bytes) under `password` ("" = factory default) with full inner DEK
// verification bytes and outer sector CRC32.
bool buildWdKeyblock(Chip chip, const std::string& password, const uint8_t salt[8],
                     uint32_t iterations, const uint8_t* dek, size_t dekLen,
                     uint8_t sectorOut[512], const uint8_t ivOpt[16] = nullptr);

} // namespace wd_bridge
} // namespace byteback
