#pragma once

// Internal helpers shared by the facade translation units. Not installed,
// not part of the public ABI — the public surface is include/byteback_api.h.
// Must stay POSIX-compilable (native/scripts/posix-syntax-check.sh).

#include <cstddef>
#include <cstring>
#include <string>

namespace byteback::api {

// Thread-local error slot backing bb_last_error. Defined in api_scan.cpp;
// overwritten only by failing bb_* calls, per the header contract.
void setError(const std::string& msg);
const char* errorSlot();

// String contract: fixed-size char arrays are always NUL-terminated;
// overlong input is truncated, never unterminated.
inline void copyTruncated(char* dst, std::size_t cap, const std::string& s) {
    if (cap == 0) return;
    const std::size_t n = s.size() < cap - 1 ? s.size() : cap - 1;
    std::memcpy(dst, s.data(), n);
    dst[n] = '\0';
}

} // namespace byteback::api
