#pragma once

// Selective I/O Error-Code Skipping & Retry Policy (DMDE 4.4 / UFS Explorer parity).
//
// Allows callers to configure which OS I/O error codes (e.g., Win32 ERROR_CRC=23,
// ERROR_SECTOR_NOT_FOUND=27, ERROR_SEM_TIMEOUT=121, ERROR_IO_DEVICE=1117) should
// skip immediately instead of retrying on degrading physical drives.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <vector>

#ifdef _WIN32
#include <malloc.h>
#else
#include <stdlib.h>
#endif

namespace byteback {
namespace io_policy {

struct IoErrorPolicy {
    std::vector<uint32_t> skipCodes;
    int maxRetries = 0;

    bool shouldSkip(uint32_t osErrorCode) const {
        for (uint32_t c : skipCodes) {
            if (c == osErrorCode) return true;
        }
        return false;
    }
};

inline std::mutex& policyMutex() {
    static std::mutex mu;
    return mu;
}

inline std::vector<uint32_t>& skipCodesStore() {
    static std::vector<uint32_t> codes;
    return codes;
}

inline int& maxRetriesStore() {
    static int retries = 0;
    return retries;
}

inline void setErrorPolicy(const uint32_t* skipCodes, uint32_t count, int maxRetries) {
    std::lock_guard<std::mutex> lock(policyMutex());
    auto& s = skipCodesStore();
    s.clear();
    if (skipCodes && count > 0) {
        const uint32_t capped = count > 64u ? 64u : count;
        s.assign(skipCodes, skipCodes + capped);
    }
    maxRetriesStore() = (maxRetries < 0) ? 0 : (maxRetries > 10 ? 10 : maxRetries);
}

inline void clearErrorPolicy() {
    setErrorPolicy(nullptr, 0, 0);
}

inline IoErrorPolicy getIoErrorPolicy() {
    std::lock_guard<std::mutex> lock(policyMutex());
    IoErrorPolicy p;
    p.skipCodes = skipCodesStore();
    p.maxRetries = maxRetriesStore();
    return p;
}

inline bool shouldSkipErrorCode(uint32_t osErrorCode) {
    std::lock_guard<std::mutex> lock(policyMutex());
    for (uint32_t c : skipCodesStore()) {
        if (c == osErrorCode) return true;
    }
    return false;
}

inline int maxErrorRetries() {
    std::lock_guard<std::mutex> lock(policyMutex());
    return maxRetriesStore();
}

// SBC-3 Section 5.14 READ (16) CDB (opcode 0x88):
//   Byte  0:    0x88 (READ(16))
//   Byte  1:    RDPROTECT/DPO/FUA/RARC/DLD2 = 0x00 (widest bridge compatibility)
//   Bytes 2..9: 64-bit Logical Block Address (big-endian; supports >2 TiB)
//   Bytes 10..13: 32-bit Transfer Length in logical blocks (big-endian)
//   Byte  14:   Group Number / DLD = 0x00
//   Byte  15:   Control = 0x00
inline void buildScsiRead16Cdb(uint64_t lba, uint32_t blockCount, uint8_t cdb[16]) {
    if (!cdb) return;
    std::memset(cdb, 0, 16);
    cdb[0] = 0x88u;
    cdb[2] = static_cast<uint8_t>((lba >> 56) & 0xFFu);
    cdb[3] = static_cast<uint8_t>((lba >> 48) & 0xFFu);
    cdb[4] = static_cast<uint8_t>((lba >> 40) & 0xFFu);
    cdb[5] = static_cast<uint8_t>((lba >> 32) & 0xFFu);
    cdb[6] = static_cast<uint8_t>((lba >> 24) & 0xFFu);
    cdb[7] = static_cast<uint8_t>((lba >> 16) & 0xFFu);
    cdb[8] = static_cast<uint8_t>((lba >> 8) & 0xFFu);
    cdb[9] = static_cast<uint8_t>(lba & 0xFFu);
    cdb[10] = static_cast<uint8_t>((blockCount >> 24) & 0xFFu);
    cdb[11] = static_cast<uint8_t>((blockCount >> 16) & 0xFFu);
    cdb[12] = static_cast<uint8_t>((blockCount >> 8) & 0xFFu);
    cdb[13] = static_cast<uint8_t>(blockCount & 0xFFu);
}

// ATA8-ACS / ACS-3 Section 8.3.3 SCT Error Recovery Control 512-byte command payload
// sent to Log Address 0xE0 (SCT Command/Status):
//   Word 0 (bytes 0..1): 0x0003 = SCT Error Recovery Control action code
//   Word 1 (bytes 2..3): 0x0001 = Set new value (volatile, resets on power cycle)
//   Word 2 (bytes 4..5): 0x0001 = Read Command Timer selection code
//   Word 3 (bytes 6..7): Recovery Time Limit in 100 ms units (LE); 0 = disabled
//   Words 4..255:        Reserved (0)
inline void buildAtaSctErcReadPayload(uint16_t readTimeoutMs, uint8_t payload[512]) {
    if (!payload) return;
    std::memset(payload, 0, 512);
    payload[0] = 0x03u;
    payload[1] = 0x00u;
    payload[2] = 0x01u;
    payload[3] = 0x00u;
    payload[4] = 0x01u;
    payload[5] = 0x00u;
    uint16_t deciseconds = 0;
    if (readTimeoutMs > 0) {
        const uint32_t rounded = (static_cast<uint32_t>(readTimeoutMs) + 99u) / 100u;
        deciseconds = static_cast<uint16_t>((std::min<uint32_t>)(rounded, 0xFFFFu));
    }
    payload[6] = static_cast<uint8_t>(deciseconds & 0xFFu);
    payload[7] = static_cast<uint8_t>((deciseconds >> 8) & 0xFFu);
}

// Sector-aligned direct-I/O bounce-buffer window description & slicer.
struct AlignedReadWindow {
    uint64_t alignedOffset = 0; // floor(requestedOffset / sectorAlignment) * sectorAlignment
    uint64_t alignedLength = 0; // ceil((requestedEnd - alignedOffset) / sectorAlignment) * sectorAlignment
    uint64_t sliceOffset = 0;   // requestedOffset - alignedOffset
    uint64_t sliceLength = 0;   // requestedLength
};

inline bool planAlignedBounceRead(uint64_t requestedOffset, uint64_t requestedLength,
                                  uint32_t sectorAlignment, AlignedReadWindow& out) {
    out = {};
    if (sectorAlignment == 0) return false;
    if (requestedLength == 0) return true;
    const uint64_t kMaxU64 = (std::numeric_limits<uint64_t>::max)();
    if (requestedOffset > kMaxU64 - requestedLength) return false;

    const uint64_t align = static_cast<uint64_t>(sectorAlignment);
    const uint64_t alignedOffset = (requestedOffset / align) * align;
    const uint64_t sliceOffset = requestedOffset - alignedOffset;
    const uint64_t end = requestedOffset + requestedLength;
    const uint64_t span = end - alignedOffset;
    if (span > kMaxU64 - (align - 1u)) return false;

    const uint64_t alignedLength = ((span + align - 1u) / align) * align;
    if (alignedOffset > kMaxU64 - alignedLength) return false;

    out.alignedOffset = alignedOffset;
    out.alignedLength = alignedLength;
    out.sliceOffset = sliceOffset;
    out.sliceLength = requestedLength;
    return true;
}

inline uint64_t copyAlignedBounceSlice(const uint8_t* bounceBuf, uint64_t bytesTransferred,
                                       const AlignedReadWindow& win, uint8_t* dstOut) {
    if (!bounceBuf || !dstOut || win.sliceLength == 0) return 0;
    if (bytesTransferred <= win.sliceOffset) return 0;
    const uint64_t avail = bytesTransferred - win.sliceOffset;
    const uint64_t n = (std::min<uint64_t>)(avail, win.sliceLength);
    std::memcpy(dstOut, bounceBuf + win.sliceOffset, static_cast<size_t>(n));
    return n;
}

// Reusable 4096-byte-aligned heap buffer for FILE_FLAG_NO_BUFFERING / O_DIRECT
// and DMA-safe SCSI/ATA pass-through transfers.
class AlignedBounceBuffer {
public:
    static constexpr size_t kAlignment = 4096u;

    AlignedBounceBuffer() = default;
    ~AlignedBounceBuffer() { reset(); }

    AlignedBounceBuffer(const AlignedBounceBuffer&) = delete;
    AlignedBounceBuffer& operator=(const AlignedBounceBuffer&) = delete;

    AlignedBounceBuffer(AlignedBounceBuffer&& other) noexcept
        : data_(other.data_), capacity_(other.capacity_) {
        other.data_ = nullptr;
        other.capacity_ = 0;
    }

    AlignedBounceBuffer& operator=(AlignedBounceBuffer&& other) noexcept {
        if (this != &other) {
            reset();
            data_ = other.data_;
            capacity_ = other.capacity_;
            other.data_ = nullptr;
            other.capacity_ = 0;
        }
        return *this;
    }

    bool ensureCapacity(size_t minBytes) {
        if (minBytes == 0) return true;
        if (data_ && capacity_ >= minBytes) return true;
        const size_t kMaxSize = (std::numeric_limits<size_t>::max)();
        if (minBytes > kMaxSize - (kAlignment - 1u)) return false;
        const size_t alignedBytes = (minBytes + (kAlignment - 1u)) & ~(kAlignment - 1u);
        void* p = nullptr;
#ifdef _WIN32
        p = _aligned_malloc(alignedBytes, kAlignment);
#else
        if (posix_memalign(&p, kAlignment, alignedBytes) != 0) p = nullptr;
#endif
        if (!p) return false;
        reset();
        data_ = static_cast<uint8_t*>(p);
        capacity_ = alignedBytes;
        return true;
    }

    void reset() noexcept {
        if (data_) {
#ifdef _WIN32
            _aligned_free(data_);
#else
            ::free(data_);
#endif
            data_ = nullptr;
            capacity_ = 0;
        }
    }

    uint8_t* data() noexcept { return data_; }
    const uint8_t* data() const noexcept { return data_; }
    size_t capacity() const noexcept { return capacity_; }

private:
    uint8_t* data_ = nullptr;
    size_t capacity_ = 0;
};

} // namespace io_policy

using io_policy::AlignedBounceBuffer;
using io_policy::AlignedReadWindow;
using io_policy::buildAtaSctErcReadPayload;
using io_policy::buildScsiRead16Cdb;
using io_policy::copyAlignedBounceSlice;
using io_policy::planAlignedBounceRead;

} // namespace byteback
