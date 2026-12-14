#pragma once

// Selective I/O Error-Code Skipping & Retry Policy (DMDE 4.4 / UFS Explorer parity).
//
// Allows callers to configure which OS I/O error codes (e.g., Win32 ERROR_CRC=23,
// ERROR_SECTOR_NOT_FOUND=27, ERROR_SEM_TIMEOUT=121, ERROR_IO_DEVICE=1117) should
// skip immediately instead of retrying on degrading physical drives.

#include <cstdint>
#include <mutex>
#include <vector>

namespace byteback {
namespace io_policy {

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

} // namespace io_policy
} // namespace byteback
