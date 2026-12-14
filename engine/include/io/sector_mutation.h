#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>

namespace byteback {

// Enterprise SAS 520/524/528-byte sectors carry 512 data bytes plus an
// 8/12/16-byte metadata trailer. The engine exposes only the data bytes.
inline bool isMutatedSectorSize(uint32_t physicalSectorSize) {
    return physicalSectorSize == 520 || physicalSectorSize == 524 || physicalSectorSize == 528;
}

inline uint64_t mutatedLogicalSize(uint64_t physicalBytes, uint32_t physicalSectorSize) {
    if (!isMutatedSectorSize(physicalSectorSize)) return physicalBytes;
    return (physicalBytes / physicalSectorSize) * 512ull;
}

struct MutatedSectorReadPlan {
    uint64_t physicalOffset = 0;
    uint64_t physicalSize = 0;
};

inline bool planMutatedSectorRead(uint64_t logicalOffset, uint64_t logicalSize,
                                  uint32_t physicalSectorSize,
                                  MutatedSectorReadPlan& plan) {
    if (!isMutatedSectorSize(physicalSectorSize)) return false;
    if (logicalSize == 0) {
        plan = {};
        return true;
    }
    if (logicalOffset > UINT64_MAX - (logicalSize - 1)) return false;

    const uint64_t firstSector = logicalOffset / 512ull;
    const uint64_t lastSector = (logicalOffset + logicalSize - 1) / 512ull;
    const uint64_t sectorCount = lastSector - firstSector + 1;
    if (firstSector > UINT64_MAX / physicalSectorSize ||
        sectorCount > UINT64_MAX / physicalSectorSize)
        return false;

    plan.physicalOffset = firstSector * physicalSectorSize;
    plan.physicalSize = sectorCount * physicalSectorSize;
    return plan.physicalOffset <= UINT64_MAX - plan.physicalSize;
}

// `physical` starts at plan.physicalOffset. Copy the requested logical window,
// stepping over each physical sector's metadata trailer. Returns the contiguous
// logical byte count available from the front of the window.
inline uint64_t copyMutatedSectorWindow(const uint8_t* physical, uint64_t physicalBytes,
                                        uint64_t logicalOffset, uint64_t logicalSize,
                                        uint32_t physicalSectorSize,
                                        uint8_t* logicalOut) {
    if (!physical || !logicalOut || !isMutatedSectorSize(physicalSectorSize) || logicalSize == 0)
        return 0;
    if (logicalOffset > UINT64_MAX - (logicalSize - 1)) return 0;

    const uint64_t windowFirstSector = logicalOffset / 512ull;
    uint64_t done = 0;
    while (done < logicalSize) {
        const uint64_t absolute = logicalOffset + done;
        const uint64_t sectorIndex = absolute / 512ull;
        const uint64_t inSector = absolute % 512ull;
        const uint64_t sectorsIn = sectorIndex - windowFirstSector;
        if (sectorsIn > (UINT64_MAX - inSector) / physicalSectorSize) break;
        const uint64_t src = sectorsIn * physicalSectorSize + inSector;
        if (src >= physicalBytes) break;

        const uint64_t chunk = std::min<uint64_t>(512ull - inSector, logicalSize - done);
        const uint64_t avail = physicalBytes - src;
        const uint64_t n = std::min<uint64_t>(chunk, avail);
        std::memcpy(logicalOut + done, physical + src, static_cast<size_t>(n));
        done += n;
        if (n < chunk) break;
    }
    return done;
}

} // namespace byteback
