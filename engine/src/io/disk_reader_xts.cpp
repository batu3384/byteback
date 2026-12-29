#include "byteback_io.h"
#include "crypto/byteback_aes.h"
#include "crypto/veracrypt_ciphers.h"
#include "crypto/wd_bridge.h"

#include <algorithm>
#include <cstring>

namespace byteback {

namespace crypto {

struct XtsCipherContext {
    DiskReader::DiskCipherMode mode = DiskReader::DiskCipherMode::Xts;
    uint8_t keyLen = 0;
    bool luksEssiv = false;
    uint8_t keySnapshot[192]{};

    AesXtsSchedule aesXts;
    BitLockerCbcSchedule blCbc;
    LuksCbcEssivSchedule luksEssivSched;
    VeraCryptXtsSchedule vcXts;
    wd_bridge::WdBridgeSchedule wdBridge;

    ~XtsCipherContext() {
        volatile uint8_t* p = keySnapshot;
        for (size_t i = 0; i < sizeof(keySnapshot); ++i) p[i] = 0;
    }

    bool matches(DiskReader::DiskCipherMode m, const uint8_t* k, uint8_t len, bool essiv) const {
        return mode == m && keyLen == len && luksEssiv == essiv &&
               std::memcmp(keySnapshot, k, len) == 0;
    }
};

using XtsKeyCache = XtsCipherContext;

} // namespace crypto

namespace {

constexpr uint32_t kLuksEssivSha256TweakMarker = 32u;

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

void DiskReader::setXtsDecryptEnd(uint64_t endBytes) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    xtsEndBytes_ = endBytes;
}

void DiskReader::setXtsBounds(uint64_t startBytes, uint64_t endBytes) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    xtsFromBytes_ = startBytes;
    xtsEndBytes_ = endBytes;
}

void DiskReader::setXtsRange(uint64_t startBytes, uint64_t endBytes) {
    setXtsBounds(startBytes, endBytes);
}

uint64_t DiskReader::xtsDecryptEndBytes() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return xtsEndBytes_;
}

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
        xtsCtx_.reset();
        xtsEndBytes_ = 0;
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
    const bool isLuksEssiv =
        (cipherMode_ == DiskCipherMode::BitLockerAes128Cbc ||
         cipherMode_ == DiskCipherMode::BitLockerAes256Cbc) &&
        xtsTweakUnitBytes_ == kLuksEssivSha256TweakMarker;
    const bool isBitLockerCbc =
        !isLuksEssiv &&
        (cipherMode_ == DiskCipherMode::BitLockerAes128Cbc ||
         cipherMode_ == DiskCipherMode::BitLockerAes256Cbc ||
         cipherMode_ == DiskCipherMode::BitLockerAes128CbcElephant ||
         cipherMode_ == DiskCipherMode::BitLockerAes256CbcElephant);
    const bool withElephant = (cipherMode_ == DiskCipherMode::BitLockerAes128CbcElephant ||
                               cipherMode_ == DiskCipherMode::BitLockerAes256CbcElephant);
    const size_t cbcAesKeyBytes = (cipherMode_ == DiskCipherMode::BitLockerAes128Cbc ||
                                   cipherMode_ == DiskCipherMode::BitLockerAes128CbcElephant)
                                      ? 16u : 32u;

    if (!xtsCtx_ || !xtsCtx_->matches(cipherMode_, xtsKey_, xtsKeyLen_, isLuksEssiv)) {
        auto ctx = std::make_shared<crypto::XtsCipherContext>();
        ctx->mode = cipherMode_;
        ctx->keyLen = xtsKeyLen_;
        ctx->luksEssiv = isLuksEssiv;
        std::memcpy(ctx->keySnapshot, xtsKey_, xtsKeyLen_);
        bool ok = false;
        if (isWdBridge) {
            wd_bridge::Chip chip = wd_bridge::Chip::None;
            if (cipherMode_ == DiskCipherMode::WdInitio1607) chip = wd_bridge::Chip::Initio1607;
            else if (cipherMode_ == DiskCipherMode::WdJMicron538) chip = wd_bridge::Chip::JMicron538;
            else if (cipherMode_ == DiskCipherMode::WdSymwave6316) chip = wd_bridge::Chip::Symwave6316;
            else if (cipherMode_ == DiskCipherMode::WdOxford943) chip = wd_bridge::Chip::Oxford943;
            ok = ctx->wdBridge.init(chip, xtsKey_, xtsKeyLen_, true);
        } else if (isLuksEssiv) {
            ok = ctx->luksEssivSched.init(xtsKey_, xtsKeyLen_);
        } else if (isBitLockerCbc) {
            ok = ctx->blCbc.init(xtsKey_, xtsKeyLen_, cbcAesKeyBytes, withElephant);
        } else if (isVeraCryptCustom) {
            ok = ctx->vcXts.init(vcCipher, xtsKey_, xtsKeyLen_);
        } else if (xtsKeyLen_ == 32 || xtsKeyLen_ == 64) {
            ok = ctx->aesXts.init(xtsKey_, xtsKeyLen_, true);
        }
        if (ok) {
            xtsCtx_ = std::move(ctx);
        } else {
            xtsCtx_.reset();
            applyOverlay();
            return;
        }
    }

    const bool hasEndBound = (xtsEndBytes_ > xtsFromBytes_);
    uint32_t pos = 0;
    while (pos < sizeBytes) {
        const uint64_t abs = offsetBytes + pos;
        if (abs < xtsFromBytes_) {
            const uint64_t skip64 = std::min<uint64_t>(xtsFromBytes_ - abs, sizeBytes - pos);
            pos += static_cast<uint32_t>(skip64);
            continue;
        }
        if (hasEndBound && abs >= xtsEndBytes_) {
            break;
        }

        const uint64_t remaining = hasEndBound
            ? std::min<uint64_t>(static_cast<uint64_t>(sizeBytes - pos), xtsEndBytes_ - abs)
            : static_cast<uint64_t>(sizeBytes - pos);
        const uint64_t rel = abs - xtsFromBytes_;
        const uint64_t unitOff64 = rel % unitBytes;

        if (isWdBridge) {
            if (unitOff64 != 0 || remaining < unitBytes) {
                const uint32_t skip = static_cast<uint32_t>(
                    std::min<uint64_t>(unitBytes - unitOff64, remaining));
                pos += skip;
                continue;
            }
            const size_t fullBytes = static_cast<size_t>((remaining / unitBytes) * unitBytes);
            xtsCtx_->wdBridge.cryptSector(buffer + pos, buffer + pos, fullBytes, false);
            pos += static_cast<uint32_t>(fullBytes);
            continue;
        }
        if (isLuksEssiv) {
            if (unitOff64 != 0 || remaining < unitBytes) {
                const uint32_t skip = static_cast<uint32_t>(
                    std::min<uint64_t>(unitBytes - unitOff64, remaining));
                pos += skip;
                continue;
            }
            xtsCtx_->luksEssivSched.cryptSector(rel / unitBytes, buffer + pos, buffer + pos, unitBytes, false);
            pos += unitBytes;
            continue;
        }
        if (isBitLockerCbc) {
            // BitLocker AES-CBC / Elephant transforms full sector units.
            if (unitOff64 != 0 || remaining < unitBytes) {
                const uint32_t skip = static_cast<uint32_t>(
                    std::min<uint64_t>(unitBytes - unitOff64, remaining));
                pos += skip;
                continue;
            }
            xtsCtx_->blCbc.cryptSector(rel, buffer + pos, buffer + pos, unitBytes, false);
            pos += unitBytes;
            continue;
        }

        if (!isVeraCryptCustom && xtsKeyLen_ != 32 && xtsKeyLen_ != 64) break;
        if (unitOff64 % 16 != 0) {
            const uint32_t skip = static_cast<uint32_t>(
                std::min<uint64_t>(16 - (unitOff64 % 16), remaining));
            pos += skip;
            continue;
        }

        if (!isVeraCryptCustom && unitOff64 == 0 && remaining >= unitBytes &&
            (unitBytes % tweakUnitBytes) == 0) {
            const size_t numUnits = static_cast<size_t>(remaining / unitBytes);
            const uint64_t firstTweak = rel / tweakUnitBytes;
            const uint64_t tweakStep = static_cast<uint64_t>(unitBytes / tweakUnitBytes);
            xtsCtx_->aesXts.cryptUnits(firstTweak, tweakStep, unitBytes,
                                       buffer + pos, buffer + pos, numUnits, false);
            pos += static_cast<uint32_t>(numUnits * static_cast<size_t>(unitBytes));
            continue;
        }

        uint64_t chunk64 = std::min<uint64_t>(unitBytes - unitOff64, remaining);
        chunk64 -= chunk64 % 16;
        if (chunk64 == 0) break;
        const uint32_t chunk = static_cast<uint32_t>(chunk64);
        const uint64_t unitStartRel = rel - unitOff64;
        const uint64_t tweakNumber = unitStartRel / tweakUnitBytes;
        const uint32_t cipherBlock = static_cast<uint32_t>(unitOff64 / 16);

        uint8_t tweak[16] = {};
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(tweakNumber >> (8 * i));
        if (isVeraCryptCustom) {
            xtsCtx_->vcXts.cryptAtBlock(tweak, cipherBlock, buffer + pos, buffer + pos, chunk, false);
        } else {
            xtsCtx_->aesXts.cryptAtBlock(tweak, cipherBlock, buffer + pos, buffer + pos, chunk, false);
        }
        pos += chunk;
    }
    applyOverlay();
}

} // namespace byteback
