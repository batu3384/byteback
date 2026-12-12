#include "search/hex_search.h"
#include "byteback_io.h"
#include <algorithm>
#include <cstring>
#include <vector>

namespace byteback {

std::vector<HexSearchHit> searchRawBytes(DiskReader& reader,
                                         const uint8_t* needle, size_t needleLen,
                                         uint64_t maxHits,
                                         std::atomic<bool>* isRunning,
                                         bool* unread) {
    if (unread) *unread = false;
    std::vector<HexSearchHit> out;
    if (!needle || needleLen == 0 || needleLen > kHexSearchMaxNeedle) return out;
    if (!reader.isOpen() && !reader.hasRaidBackend()) return out;

    uint32_t ss = reader.getSectorSize();
    if (ss == 0) ss = 512;
    const uint64_t disk = reader.getDiskSize();
    if (disk < needleLen) return out;
    const uint64_t cap = maxHits == 0 ? kHexSearchMaxHits : std::min<uint64_t>(maxHits, kHexSearchMaxHits);

    // Single reusable [overlap + chunk] buffer: eliminates per-chunk 4 MiB allocation & copy.
    const size_t overlap = needleLen - 1;
    std::vector<uint8_t> hay(overlap + kHexSearchChunk);
    size_t carryN = 0;
    uint64_t pos = 0;
    const uint8_t firstByte = needle[0];

    while (pos < disk && out.size() < cap) {
        if (isRunning && !(*isRunning)) break;
        uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(kHexSearchChunk, disk - pos));
        ReadResult res;
        if (want >= ss && (want % ss) == 0) {
            res = reader.readSectors(pos, want, hay.data() + carryN);
        } else if (want >= ss) {
            want = (want / ss) * ss;
            res = reader.readSectors(pos, want, hay.data() + carryN);
        } else {
            // Unaligned tail (< sectorSize) on image files.
            res = reader.readBytes(pos, want, hay.data() + carryN);
        }
        if (ioUnread(res, want)) {
            if (unread) *unread = true;
            carryN = 0;
            pos += want;
            continue;
        }
        const size_t totalLen = carryN + want;
        const uint8_t* begin = hay.data();
        const uint8_t* scanEnd = begin + totalLen - needleLen + 1;
        const uint8_t* cur = begin;

        // memchr accelerates first-byte scanning via SIMD on MSVC/glibc.
        while (cur < scanEnd && out.size() < cap) {
            const void* found = std::memchr(cur, firstByte, static_cast<size_t>(scanEnd - cur));
            if (!found) break;
            const auto* p = static_cast<const uint8_t*>(found);
            if (needleLen == 1 || std::memcmp(p + 1, needle + 1, needleLen - 1) == 0) {
                out.push_back({pos - carryN + static_cast<uint64_t>(p - begin)});
            }
            cur = p + 1;
        }

        if (overlap == 0) {
            carryN = 0;
        } else if (totalLen >= overlap) {
            std::memmove(hay.data(), hay.data() + totalLen - overlap, overlap);
            carryN = overlap;
        } else {
            carryN = 0;
        }
        pos += want;
    }
    return out;
}

} // namespace byteback
