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

// ASCII-only lowercase. std::tolower with the default C locale is
// locale-dependent in practice ('I'→'ı' under Turkish/Azeri locales), which
// would make type tags and prefix matching unstable across user machines.
inline char asciiLower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

// Length of the longest byte prefix of [data, data+n) that does not split a
// UTF-8 multi-byte sequence. Input is UTF-8 per the facade contract; stray
// continuation bytes (already-invalid input) pass through as single bytes —
// the guarantee is that a VALID sequence is never cut in the middle.
inline std::size_t utf8CompletePrefixBytes(const char* data, std::size_t n) {
    std::size_t len = 0;
    while (len < n) {
        const unsigned char c = static_cast<unsigned char>(data[len]);
        std::size_t seq = 1;
        if (c >= 0xC2 && c <= 0xDF)      seq = 2;
        else if (c >= 0xE0 && c <= 0xEF) seq = 3;
        else if (c >= 0xF0 && c <= 0xF4) seq = 4;
        if (len + seq > n) break;
        len += seq;
    }
    return len;
}

// String contract: fixed-size char arrays are always NUL-terminated;
// overlong input is truncated, never unterminated, and truncation backs off
// to the last complete UTF-8 codepoint boundary so the output stays valid
// UTF-8.
inline void copyTruncated(char* dst, std::size_t cap, const std::string& s) {
    if (cap == 0) return;
    std::size_t n = s.size() < cap - 1 ? s.size() : cap - 1;
    n = utf8CompletePrefixBytes(s.data(), n);
    std::memcpy(dst, s.data(), n);
    dst[n] = '\0';
}

} // namespace byteback::api
