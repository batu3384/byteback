#include "byteback_io.h"
#include "crypto/byteback_aes.h"
#include "crypto/veracrypt_ciphers.h"
#include "crypto/wd_bridge.h"

#include <algorithm>
#include <cstring>

namespace byteback {

namespace {

bool mapVeraCryptMode(DiskReader::DiskCipherMode mode, crypto::VeraCryptCipher& out) {
    switch (mode) {
        case DiskReader::DiskCipherMode::VeraCryptSerpent:          out = crypto::VeraCryptCipher::Serpent; return true;
        case DiskReader::DiskCipherMode::VeraCryptTwofish:          out = crypto::VeraCryptCipher::Twofish; return true;
        case DiskReader::DiskCipherMode::VeraCryptAesTwofish:       out = crypto::VeraCryptCipher::AesTwofish; return true;
        case DiskReader::DiskCipherMode::VeraCryptSerpentAes:       out = crypto::VeraCryptCipher::SerpentAes; return true;
        case DiskReader::DiskCipherMode::VeraCryptTwofishSerpent:   out = crypto::VeraCryptCipher::TwofishSerpent; return true;
        case DiskReader::DiskCipherMode::VeraCryptAesTwofishSerpent:out = crypto::VeraCryptCipher::AesTwofishSerpent; return true;
        case DiskReader::DiskCipherMode::VeraCryptSerpentTwofishAes:out = crypto::VeraCryptCipher::SerpentTwofishAes; return true;
        case DiskReader::DiskCipherMode::VeraCryptCamellia:         out = crypto::VeraCryptCipher::Camellia; return true;
        case DiskReader::DiskCipherMode::VeraCryptCamelliaSerpent:  out = crypto::VeraCryptCipher::CamelliaSerpent; return true;
        default: return false;
    }
}

} // namespace

void DiskReader::maybeDecryptXts(uint64_t offsetBytes, uint32_t sizeBytes, uint8_t* buffer) {
    if (!buffer || sizeBytes == 0) return;

    auto applyOverlay = [&]() {
        if (volumeOverlayData_.empty()) return;
        const uint64_t ovStart = volumeOverlayStart_;
        const uint64_t ovEnd = ovStart + volumeOverlayData_.size();
        const uint64_t rdStart = offsetBytes;
        const uint64_t rdEnd = offsetBytes + sizeBytes;
        if (rdEnd <= ovStart || rdStart >= ovEnd) return;
        const uint64_t lo = std::max<uint64_t>(ovStart, rdStart);
        const uint64_t hi = std::min<uint64_t>(ovEnd, rdEnd);
        if (hi > lo) {
            std::memcpy(buffer + static_cast<size_t>(lo - rdStart),
                        volumeOverlayData_.data() + static_cast<size_t>(lo - ovStart),
                        static_cast<size_t>(hi - lo));
        }
    };

    if (xtsKeyLen_ != 16 && xtsKeyLen_ != 32 && xtsKeyLen_ != 64 &&
        xtsKeyLen_ != 128 && xtsKeyLen_ != 192) {
        applyOverlay();
        return;
    }

    const uint32_t unitBytes = xtsUnitBytes_ ? xtsUnitBytes_ : (sectorSize_ ? sectorSize_ : 512);
    const uint32_t tweakUnitBytes = xtsTweakUnitBytes_ ? xtsTweakUnitBytes_ : unitBytes;
    if (unitBytes == 0 || unitBytes % 16 != 0 || tweakUnitBytes == 0 || tweakUnitBytes % 16 != 0) {
        applyOverlay();
        return;
    }

    crypto::VeraCryptCipher vcCipher = crypto::VeraCryptCipher::Aes;
    const bool isVeraCryptCustom = mapVeraCryptMode(cipherMode_, vcCipher);
    const bool isWdBridge = (cipherMode_ == DiskCipherMode::WdInitio1607 ||
                             cipherMode_ == DiskCipherMode::WdJMicron538 ||
                             cipherMode_ == DiskCipherMode::WdSymwave6316 ||
                             cipherMode_ == DiskCipherMode::WdOxford943);
    const bool isBitLockerCbc = (cipherMode_ == DiskCipherMode::BitLockerAes128Cbc ||
                                 cipherMode_ == DiskCipherMode::BitLockerAes256Cbc ||
                                 cipherMode_ == DiskCipherMode::BitLockerAes128CbcElephant ||
                                 cipherMode_ == DiskCipherMode::BitLockerAes256CbcElephant);
    const bool withElephant = (cipherMode_ == DiskCipherMode::BitLockerAes128CbcElephant ||
                               cipherMode_ == DiskCipherMode::BitLockerAes256CbcElephant);
    const size_t cbcAesKeyBytes = (cipherMode_ == DiskCipherMode::BitLockerAes128Cbc ||
                                   cipherMode_ == DiskCipherMode::BitLockerAes128CbcElephant)
                                      ? 16u : 32u;

    uint32_t pos = 0;
    while (pos < sizeBytes) {
        const uint64_t abs = offsetBytes + pos;
        if (abs < xtsFromBytes_) {
            const uint64_t skip64 = std::min<uint64_t>(xtsFromBytes_ - abs, sizeBytes - pos);
            pos += static_cast<uint32_t>(skip64);
            continue;
        }

        const uint64_t rel = abs - xtsFromBytes_;
        const uint64_t unitOff64 = rel % unitBytes;
        if (isWdBridge) {
            if (unitOff64 != 0 || sizeBytes - pos < unitBytes) {
                const uint32_t skip = static_cast<uint32_t>(
                    std::min<uint64_t>(unitBytes - unitOff64, sizeBytes - pos));
                pos += skip;
                continue;
            }
            wd_bridge::Chip chip = wd_bridge::Chip::None;
            if (cipherMode_ == DiskCipherMode::WdInitio1607) chip = wd_bridge::Chip::Initio1607;
            else if (cipherMode_ == DiskCipherMode::WdJMicron538) chip = wd_bridge::Chip::JMicron538;
            else if (cipherMode_ == DiskCipherMode::WdSymwave6316) chip = wd_bridge::Chip::Symwave6316;
            else if (cipherMode_ == DiskCipherMode::WdOxford943) chip = wd_bridge::Chip::Oxford943;
            wd_bridge::cryptSector(chip, xtsKey_, xtsKeyLen_, buffer + pos, buffer + pos, unitBytes, false);
            pos += unitBytes;
            continue;
        }
        if (isBitLockerCbc) {
            // BitLocker AES-CBC / Elephant transforms full sector units.
            if (unitOff64 != 0 || sizeBytes - pos < unitBytes) {
                const uint32_t skip = static_cast<uint32_t>(
                    std::min<uint64_t>(unitBytes - unitOff64, sizeBytes - pos));
                pos += skip;
                continue;
            }
            crypto::bitlockerCbcSectorCrypt(xtsKey_, xtsKeyLen_, cbcAesKeyBytes, withElephant,
                                            rel, buffer + pos, buffer + pos, unitBytes, false);
            pos += unitBytes;
            continue;
        }

        if (!isVeraCryptCustom && xtsKeyLen_ != 32 && xtsKeyLen_ != 64) break;
        if (unitOff64 % 16 != 0) {
            const uint32_t skip = static_cast<uint32_t>(
                std::min<uint64_t>(16 - (unitOff64 % 16), sizeBytes - pos));
            pos += skip;
            continue;
        }

        uint64_t chunk64 = std::min<uint64_t>(unitBytes - unitOff64, sizeBytes - pos);
        chunk64 -= chunk64 % 16;
        if (chunk64 == 0) break;
        const uint32_t chunk = static_cast<uint32_t>(chunk64);
        const uint64_t unitStartRel = rel - unitOff64;
        const uint64_t tweakNumber = unitStartRel / tweakUnitBytes;
        const uint32_t cipherBlock = static_cast<uint32_t>(unitOff64 / 16);

        uint8_t tweak[16] = {};
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(tweakNumber >> (8 * i));
        if (isVeraCryptCustom) {
            crypto::veraCryptXtsCryptAtBlock(vcCipher, xtsKey_, xtsKeyLen_, tweak, cipherBlock,
                                             buffer + pos, buffer + pos, chunk, false);
        } else if (xtsKeyLen_ == 32) {
            crypto::xtsAes128CryptAtBlock(xtsKey_, tweak, cipherBlock,
                                          buffer + pos, buffer + pos, chunk, false);
        } else {
            crypto::xtsAes256CryptAtBlock(xtsKey_, tweak, cipherBlock,
                                          buffer + pos, buffer + pos, chunk, false);
        }
        pos += chunk;
    }
    applyOverlay();
}

} // namespace byteback
