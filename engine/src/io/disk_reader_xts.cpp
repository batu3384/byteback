#include "byteback_io.h"
#include "crypto/byteback_aes.h"

#include <algorithm>

namespace byteback {

void DiskReader::maybeDecryptXts(uint64_t offsetBytes, uint32_t sizeBytes, uint8_t* buffer) {
    if (xtsKeyLen_ != 32 && xtsKeyLen_ != 64) return;
    if (!buffer || sizeBytes == 0) return;

    const uint32_t unitBytes = xtsUnitBytes_ ? xtsUnitBytes_ : (sectorSize_ ? sectorSize_ : 512);
    const uint32_t tweakUnitBytes = xtsTweakUnitBytes_ ? xtsTweakUnitBytes_ : unitBytes;
    if (unitBytes == 0 || unitBytes % 16 != 0 || tweakUnitBytes == 0 || tweakUnitBytes % 16 != 0)
        return;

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
        if (unitOff64 % 16 != 0) {
            const uint32_t skip = static_cast<uint32_t>(
                std::min<uint64_t>(16 - (unitOff64 % 16), sizeBytes - pos));
            pos += skip;
            continue;
        }

        uint64_t chunk64 = std::min<uint64_t>(unitBytes - unitOff64, sizeBytes - pos);
        chunk64 -= chunk64 % 16;
        if (chunk64 == 0) return;
        const uint32_t chunk = static_cast<uint32_t>(chunk64);
        const uint64_t unitStartRel = rel - unitOff64;
        const uint64_t tweakNumber = unitStartRel / tweakUnitBytes;
        const uint32_t cipherBlock = static_cast<uint32_t>(unitOff64 / 16);

        uint8_t tweak[16] = {};
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(tweakNumber >> (8 * i));
        if (xtsKeyLen_ == 32) {
            crypto::xtsAes128CryptAtBlock(xtsKey_, tweak, cipherBlock,
                                          buffer + pos, buffer + pos, chunk, false);
        } else {
            crypto::xtsAes256CryptAtBlock(xtsKey_, tweak, cipherBlock,
                                          buffer + pos, buffer + pos, chunk, false);
        }
        pos += chunk;
    }
}

} // namespace byteback
