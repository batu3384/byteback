#include "io/byte_source.h"
#include "recovery/path_util.h"

#include <fstream>
#include <algorithm>
#include <cstring>
#include <cctype>
#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace byteback {

// Range-read status gate: 206 proves the server honored Range. A 200 carries
// the object from byte 0, which equals the requested bytes only when the
// request spans the whole resource.
bool httpRangeReadStatusOk(unsigned status, uint64_t offset, uint64_t len, uint64_t totalSize) {
    if (status == 206) return true;
    return status == 200 && offset == 0 && len == totalSize;
}

bool httpProbeStatusOk(unsigned status) {
    return status == 200 || status == 206;
}

bool httpProbeNeedsRangeGetFallback(unsigned status) {
    return status == 405 || status == 501;
}

bool httpParseContentRangeTotal(const std::string& header, uint64_t& total) {
    total = 0;
    const auto slash = header.find_last_of('/');
    if (slash == std::string::npos || slash + 1 >= header.size()) return false;
    if (header[slash + 1] == '*') return false;
    char* end = nullptr;
    total = std::strtoull(header.c_str() + slash + 1, &end, 10);
    return total > 0 && end != header.c_str() + slash + 1;
}

namespace {

class FileByteSource final : public ByteSource {
public:
    explicit FileByteSource(const std::string& path) {
        file_.open(utf8Path(path), std::ios::binary);
        if (!file_.is_open()) {
            err_ = "could not open file";
            return;
        }
        file_.seekg(0, std::ios::end);
        const std::streampos endPos = file_.tellg();
        if (endPos < 0) {
            err_ = "could not determine file size";
            file_.close();
            return;
        }
        size_ = static_cast<uint64_t>(endPos);
        file_.seekg(0, std::ios::beg);
    }

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (!file_.is_open() || !buf) return false;
        if (offset > size_ || len > size_ - offset) {
            err_ = "read past end";
            return false;
        }
        file_.clear();
        file_.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
        file_.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(len));
        if (!file_) {
            file_.clear();
            err_ = "file read failed";
            return false;
        }
        return true;
    }

    uint64_t size() const override { return size_; }
    std::string lastError() const override { return err_; }

private:
    std::ifstream file_;
    uint64_t size_ = 0;
    std::string err_;
};

bool parseSplitNumericExt(const std::string& path, std::string& stem, int& n) {
    const auto dot = path.find_last_of('.');
    if (dot == std::string::npos || dot + 4 != path.size()) return false;
    for (size_t i = 1; i <= 3; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(path[dot + i]))) return false;
    }
    n = (path[dot + 1] - '0') * 100 + (path[dot + 2] - '0') * 10 + (path[dot + 3] - '0');
    stem = path.substr(0, dot);
    return true;
}

std::string splitSegmentPath(const std::string& stem, int n) {
    char ext[8];
    std::snprintf(ext, sizeof(ext), ".%03d", n);
    return stem + ext;
}

std::vector<std::string> collectSplitRawSegments(const std::string& first) {
    std::string stem;
    int start = 0;
    if (!parseSplitNumericExt(first, stem, start) || (start != 0 && start != 1)) return {first};
    std::vector<std::string> out;
    out.reserve(8);
    for (int i = start; i < start + 256; ++i) {
        const std::string p = splitSegmentPath(stem, i);
        std::error_code ec;
        if (!std::filesystem::is_regular_file(utf8Path(p), ec) || ec) break;
        out.push_back(p);
    }
    if (out.size() < 2) return {first};
    return out;
}

class SplitByteSource final : public ByteSource {
public:
    explicit SplitByteSource(const std::vector<std::string>& paths) {
        uint64_t base = 0;
        for (const auto& p : paths) {
            auto src = std::make_unique<FileByteSource>(p);
            if (!src->lastError().empty()) {
                err_ = src->lastError();
                parts_.clear();
                size_ = 0;
                return;
            }
            Part part;
            part.size = src->size();
            part.base = base;
            part.src = std::move(src);
            base += part.size;
            parts_.push_back(std::move(part));
        }
        size_ = base;
    }

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (parts_.empty() || !buf) return false;
        if (len == 0) return true;
        if (offset > size_ || len > size_ - offset) {
            err_ = "read past end";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t at = offset + done;
            const Part* part = nullptr;
            for (const auto& p : parts_) {
                if (at >= p.base && at < p.base + p.size) {
                    part = &p;
                    break;
                }
            }
            if (!part || !part->src) return false;
            const uint64_t local = at - part->base;
            const size_t n = static_cast<size_t>(
                std::min<uint64_t>(len - done, part->size - local));
            if (!part->src->read(local, buf + done, n)) {
                err_ = part->src->lastError();
                return false;
            }
            done += n;
        }
        return true;
    }

    uint64_t size() const override { return size_; }
    std::string lastError() const override { return err_; }

private:
    struct Part {
        std::unique_ptr<FileByteSource> src;
        uint64_t size = 0;
        uint64_t base = 0;
    };
    std::vector<Part> parts_;
    uint64_t size_ = 0;
    std::string err_;
};

bool isBlockedIpv4(uint32_t ip) {
    const uint8_t o0 = static_cast<uint8_t>((ip >> 24) & 0xFFu);
    const uint8_t o1 = static_cast<uint8_t>((ip >> 16) & 0xFFu);
    if (o0 == 0) return true;                           // 0.0.0.0/8 unspecified / "this" network
    if (o0 == 10) return true;                          // 10.0.0.0/8 RFC 1918
    if (o0 == 100 && (o1 & 0xC0u) == 64u) return true;  // 100.64.0.0/10 RFC 6598 CGNAT
    if (o0 == 127) return true;                         // 127.0.0.0/8 loopback
    if (o0 == 169 && o1 == 254) return true;            // 169.254.0.0/16 link-local / IMDS
    if (o0 == 172 && o1 >= 16 && o1 <= 31) return true; // 172.16.0.0/12 RFC 1918
    if (o0 == 192 && o1 == 168) return true;            // 192.168.0.0/16 RFC 1918
    if (o0 >= 224) return true;                         // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    return false;
}

bool parseCanonicalIpv4(const std::string& s, uint32_t& ipOut) {
    uint32_t parts[4] = {};
    size_t pos = 0;
    for (int i = 0; i < 4; ++i) {
        const size_t dot = (i < 3) ? s.find('.', pos) : std::string::npos;
        if (i < 3 && dot == std::string::npos) return false;
        const size_t end = (i < 3) ? dot : s.size();
        const size_t len = end - pos;
        if (len == 0 || len > 3) return false;
        if (len > 1 && s[pos] == '0') return false; // reject octal / leading-zero decimal
        uint32_t val = 0;
        for (size_t k = pos; k < end; ++k) {
            const char c = s[k];
            if (c < '0' || c > '9') return false;
            val = val * 10u + static_cast<uint32_t>(c - '0');
        }
        if (val > 255u) return false;
        parts[i] = val;
        if (i < 3) pos = dot + 1;
    }
    ipOut = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

bool isNumericOrHexLabel(const std::string& label) {
    if (label.empty()) return false;
    if (label.size() > 2 && label[0] == '0' && label[1] == 'x') {
        for (size_t i = 2; i < label.size(); ++i) {
            const char c = label[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }
    for (char c : label) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

bool allLabelsNumericOrHex(const std::string& h) {
    if (h.empty()) return false;
    size_t pos = 0;
    while (pos <= h.size()) {
        const size_t dot = h.find('.', pos);
        const size_t end = (dot == std::string::npos) ? h.size() : dot;
        const std::string label = h.substr(pos, end - pos);
        if (!isNumericOrHexLabel(label)) return false;
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    return true;
}

bool parseIpv6Side(const std::string& part, bool allowIpv4Tail, std::vector<uint16_t>& groups) {
    if (part.empty()) return true;
    if (part.front() == ':' || part.back() == ':') return false;
    size_t pos = 0;
    while (pos <= part.size()) {
        const size_t colon = part.find(':', pos);
        const bool isLast = (colon == std::string::npos);
        const size_t end = isLast ? part.size() : colon;
        const std::string tok = part.substr(pos, end - pos);
        if (tok.empty()) return false;
        if (tok.find('.') != std::string::npos) {
            if (!isLast || !allowIpv4Tail) return false;
            uint32_t v4 = 0;
            if (!parseCanonicalIpv4(tok, v4)) return false;
            groups.push_back(static_cast<uint16_t>((v4 >> 16) & 0xFFFFu));
            groups.push_back(static_cast<uint16_t>(v4 & 0xFFFFu));
            return groups.size() <= 8;
        }
        if (tok.size() > 4) return false;
        uint16_t val = 0;
        for (char c : tok) {
            uint16_t nib = 0;
            if (c >= '0' && c <= '9') nib = static_cast<uint16_t>(c - '0');
            else if (c >= 'a' && c <= 'f') nib = static_cast<uint16_t>(c - 'a' + 10);
            else return false;
            val = static_cast<uint16_t>((val << 4) | nib);
        }
        groups.push_back(val);
        if (groups.size() > 8) return false;
        if (isLast) break;
        pos = colon + 1;
    }
    return true;
}

bool parseIpv6Bytes(const std::string& s, uint8_t out[16]) {
    if (s.empty() || s.find('%') != std::string::npos) return false;
    const size_t dc = s.find("::");
    std::vector<uint16_t> leftGroups;
    std::vector<uint16_t> rightGroups;
    uint16_t full[8] = {};
    if (dc != std::string::npos) {
        if (s.find("::", dc + 1) != std::string::npos) return false;
        const std::string left = s.substr(0, dc);
        const std::string right = s.substr(dc + 2);
        if (!parseIpv6Side(left, false, leftGroups)) return false;
        if (!parseIpv6Side(right, true, rightGroups)) return false;
        if (leftGroups.size() + rightGroups.size() >= 8) return false;
        const size_t zeros = 8 - leftGroups.size() - rightGroups.size();
        size_t idx = 0;
        for (uint16_t g : leftGroups) full[idx++] = g;
        for (size_t z = 0; z < zeros; ++z) full[idx++] = 0;
        for (uint16_t g : rightGroups) full[idx++] = g;
    } else {
        if (!parseIpv6Side(s, true, leftGroups)) return false;
        if (leftGroups.size() != 8) return false;
        for (size_t i = 0; i < 8; ++i) full[i] = leftGroups[i];
    }
    for (size_t i = 0; i < 8; ++i) {
        out[i * 2] = static_cast<uint8_t>((full[i] >> 8) & 0xFFu);
        out[i * 2 + 1] = static_cast<uint8_t>(full[i] & 0xFFu);
    }
    return true;
}

bool isBlockedIpv6(const uint8_t b[16]) {
    bool allZero12 = true;
    for (int i = 0; i < 12; ++i) {
        if (b[i] != 0) {
            allZero12 = false;
            break;
        }
    }
    // ::/128 unspecified, ::1/128 loopback, and deprecated IPv4-compatible ::/96.
    if (allZero12) return true;

    auto be32 = [](const uint8_t* p) -> uint32_t {
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    };

    // IPv4-mapped IPv6 ::ffff:0:0/96
    bool zero10 = true;
    for (int i = 0; i < 10; ++i) {
        if (b[i] != 0) {
            zero10 = false;
            break;
        }
    }
    if (zero10 && b[10] == 0xFFu && b[11] == 0xFFu) {
        return isBlockedIpv4(be32(b + 12));
    }

    // IPv4-translated ::ffff:0:0:0/96
    bool zero8 = true;
    for (int i = 0; i < 8; ++i) {
        if (b[i] != 0) {
            zero8 = false;
            break;
        }
    }
    if (zero8 && b[8] == 0xFFu && b[9] == 0xFFu && b[10] == 0x00u && b[11] == 0x00u) {
        return isBlockedIpv4(be32(b + 12));
    }

    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (b[0] == 0x00u && b[1] == 0x64u && b[2] == 0xFFu && b[3] == 0x9Bu) {
        if (b[4] == 0x00u && b[5] == 0x01u) return true;
        bool midZero = true;
        for (int i = 4; i < 12; ++i) {
            if (b[i] != 0) {
                midZero = false;
                break;
            }
        }
        if (midZero) return isBlockedIpv4(be32(b + 12));
    }

    // 6to4 2002::/16 embeds IPv4 in bytes 2..5
    if (b[0] == 0x20u && b[1] == 0x02u) {
        return isBlockedIpv4(be32(b + 2));
    }

    // Teredo 2001:0000::/32
    if (b[0] == 0x20u && b[1] == 0x01u && b[2] == 0x00u && b[3] == 0x00u) {
        if (isBlockedIpv4(be32(b + 4)) || isBlockedIpv4(~be32(b + 12))) return true;
    }

    // Discard-only 100::/64
    if (b[0] == 0x01u && b[1] == 0x00u && b[2] == 0x00u && b[3] == 0x00u &&
        b[4] == 0x00u && b[5] == 0x00u && b[6] == 0x00u && b[7] == 0x00u) {
        return true;
    }

    // Unique local fc00::/7
    if ((b[0] & 0xFEu) == 0xFCu) return true;
    // Link-local fe80::/10 and deprecated site-local fec0::/10
    if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u) return true;
    if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0xC0u) return true;
    // Multicast ff00::/8
    if (b[0] == 0xFFu) return true;
    return false;
}

bool parseValidPort(const std::string& portStr) {
    if (portStr.empty() || portStr.size() > 5) return false;
    uint32_t val = 0;
    for (char c : portStr) {
        if (c < '0' || c > '9') return false;
        val = val * 10u + static_cast<uint32_t>(c - '0');
    }
    return val >= 1u && val <= 65535u;
}

bool parseHttpHost(const std::string& url, std::string& hostOut) {
    for (unsigned char c : url) {
        if (c <= 0x20u || c == 0x7Fu) return false;
    }
    const size_t scheme = url.find("://");
    if (scheme == std::string::npos) return false;
    const size_t start = scheme + 3;
    if (start >= url.size()) return false;
    const size_t authEnd = url.find_first_of("/?#\\", start);
    if (authEnd != std::string::npos && url[authEnd] == '\\') return false;
    const std::string authority =
        (authEnd == std::string::npos) ? url.substr(start) : url.substr(start, authEnd - start);
    if (authority.empty()) return false;
    if (authority.find('@') != std::string::npos) return false;

    if (authority[0] == '[') {
        const size_t close = authority.find(']');
        if (close == std::string::npos || close <= 1) return false;
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') return false;
            if (!parseValidPort(authority.substr(close + 2))) return false;
        }
        hostOut = authority.substr(1, close - 1);
        return !hostOut.empty();
    }
    if (authority.find('[') != std::string::npos || authority.find(']') != std::string::npos) {
        return false;
    }
    const size_t colon = authority.find(':');
    if (colon != std::string::npos) {
        if (authority.find(':', colon + 1) != std::string::npos) return false;
        if (!parseValidPort(authority.substr(colon + 1))) return false;
        hostOut = authority.substr(0, colon);
    } else {
        hostOut = authority;
    }
    return !hostOut.empty();
}

bool hasSuffix(const std::string& s, const char* suffix) {
    const size_t n = std::strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

bool isBlockedHostLiteral(const std::string& host) {
    if (host.empty()) return true;
    std::string h = host;
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        h = h.substr(1, h.size() - 2);
    }
    if (h.empty()) return true;
    std::transform(h.begin(), h.end(), h.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (h.size() > 1 && h.back() == '.') h.pop_back();
    if (h.empty()) return true;

    if (h.find(':') != std::string::npos) {
        uint8_t v6[16] = {};
        if (!parseIpv6Bytes(h, v6)) return true;
        return isBlockedIpv6(v6);
    }

    if (h.front() == '.' || h.back() == '.' || h.find("..") != std::string::npos) return true;
    for (unsigned char c : h) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) return true;
    }

    if (h == "localhost" || hasSuffix(h, ".localhost") ||
        h == "local" || hasSuffix(h, ".local") ||
        h == "internal" || hasSuffix(h, ".internal") ||
        h == "ip6-localhost" || h == "ip6-loopback") {
        return true;
    }

    if (allLabelsNumericOrHex(h)) {
        uint32_t ip = 0;
        if (!parseCanonicalIpv4(h, ip)) return true; // reject decimal/octal/hex/shorthand IPv4
        return isBlockedIpv4(ip);
    }

    return false;
}

#ifdef _WIN32
bool ensureWinsockForHttp() {
    static bool ok = [] {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    return ok;
}
#endif

[[maybe_unused]] bool validateResolvedHostAddresses(const std::string& host, uint16_t port,
                                                    std::string& err) {
#ifdef _WIN32
    if (!ensureWinsockForHttp()) {
        err = "socket init failed for http host validation";
        return false;
    }
#endif
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string portStr = std::to_string(port);
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
        err = "http host DNS resolution failed";
        return false;
    }
    size_t validCount = 0;
    bool blocked = false;
    for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
        if (cur->ai_family == AF_INET) {
            if (cur->ai_addrlen < sizeof(sockaddr_in)) {
                blocked = true;
                break;
            }
            const auto* sa = reinterpret_cast<const sockaddr_in*>(cur->ai_addr);
            const uint32_t ip = ntohl(sa->sin_addr.s_addr);
            if (isBlockedIpv4(ip)) {
                blocked = true;
                break;
            }
            ++validCount;
        } else if (cur->ai_family == AF_INET6) {
            if (cur->ai_addrlen < sizeof(sockaddr_in6)) {
                blocked = true;
                break;
            }
            const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(cur->ai_addr);
            uint8_t bytes[16] = {};
            std::memcpy(bytes, &sa6->sin6_addr, sizeof(bytes));
            if (isBlockedIpv6(bytes)) {
                blocked = true;
                break;
            }
            ++validCount;
        } else {
            blocked = true;
            break;
        }
    }
    freeaddrinfo(res);
    if (blocked) {
        err = "http url host resolved to blocked address";
        return false;
    }
    if (validCount == 0) {
        err = "http host resolved to no addresses";
        return false;
    }
    return true;
}

#ifdef _WIN32
class HttpRangeByteSource final : public ByteSource {
public:
    explicit HttpRangeByteSource(const std::string& url) {
        parseUrl(url);
        if (err_.empty()) probeSize();
    }

    ~HttpRangeByteSource() override {
        if (hConnect_) WinHttpCloseHandle(hConnect_);
        if (hSession_) WinHttpCloseHandle(hSession_);
    }

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (!buf || len == 0) return true;
        if (offset > size_ || len > size_ - offset) {
            err_ = "http read past end";
            return false;
        }
        if (!hSession_) return false;

        // One retry: a stalled/flaky link kills only this range, not the job.
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (readAttempt(offset, buf, len)) {
                err_.clear();
                return true;
            }
        }
        return false;
    }

    uint64_t size() const override { return size_; }
    std::string lastError() const override { return err_; }

private:
    HINTERNET openRequest(const wchar_t* verb) {
        if (!hConnect_) return nullptr;
        HINTERNET hRequest = WinHttpOpenRequest(hConnect_, verb, path_.c_str(), nullptr,
                                                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                useTls_ ? WINHTTP_FLAG_SECURE : 0);
        if (!hRequest) return nullptr;
        DWORD disableRedirects = WINHTTP_DISABLE_REDIRECTS;
        if (!WinHttpSetOption(hRequest, WINHTTP_OPTION_DISABLE_FEATURE,
                              &disableRedirects, sizeof(disableRedirects))) {
            WinHttpCloseHandle(hRequest);
            return nullptr;
        }
        return hRequest;
    }

    bool readAttempt(uint64_t offset, uint8_t* buf, size_t len) {
        HINTERNET hRequest = openRequest(L"GET");
        if (!hRequest) {
            err_ = "WinHttpOpenRequest failed";
            return false;
        }

        wchar_t rangeHdr[128];
        swprintf_s(rangeHdr, L"Range: bytes=%llu-%llu",
                   static_cast<unsigned long long>(offset),
                   static_cast<unsigned long long>(offset + len - 1));
        WinHttpAddRequestHeaders(hRequest, rangeHdr, static_cast<DWORD>(-1),
                                 WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);

        BOOL ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                     WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
        if (!ok || !WinHttpReceiveResponse(hRequest, nullptr)) {
            err_ = "http range request failed";
            WinHttpCloseHandle(hRequest);
            return false;
        }

        // A 200 to a ranged GET means the server ignored Range and sent the
        // object from byte 0 — data would be silently wrong at offset > 0.
        DWORD status = 0, statusSize = sizeof(status);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                            WINHTTP_NO_HEADER_INDEX);
        if (!httpRangeReadStatusOk(status, offset, len, size_)) {
            err_ = "http range not honored (status " + std::to_string(status) + ")";
            WinHttpCloseHandle(hRequest);
            return false;
        }

        size_t written = 0;
        while (written < len) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0) break;
            DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - written, avail));
            DWORD got = 0;
            if (!WinHttpReadData(hRequest, buf + written, chunk, &got) || got == 0) break;
            written += got;
        }
        WinHttpCloseHandle(hRequest);
        if (written != len) {
            err_ = "short http range read";
            return false;
        }
        return true;
    }

    void parseUrl(const std::string& url) {
        if (!httpUrlHostAllowed(url)) {
            err_ = "http url host not allowed";
            return;
        }
        std::wstring w(url.begin(), url.end());
        URL_COMPONENTS uc{};
        uc.dwStructSize = sizeof(uc);
        wchar_t host[256] = {};
        wchar_t path[2048] = {};
        wchar_t user[64] = {};
        wchar_t pass[64] = {};
        uc.lpszHostName = host;
        uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
        uc.lpszUrlPath = path;
        uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
        uc.lpszUserName = user;
        uc.dwUserNameLength = static_cast<DWORD>(std::size(user));
        uc.lpszPassword = pass;
        uc.dwPasswordLength = static_cast<DWORD>(std::size(pass));
        if (!WinHttpCrackUrl(w.c_str(), 0, 0, &uc)) {
            err_ = "invalid http url";
            return;
        }
        if (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS) {
            err_ = "not an http(s) url";
            return;
        }
        if (uc.dwUserNameLength > 0 || uc.dwPasswordLength > 0) {
            err_ = "http url credentials not allowed";
            return;
        }
        host_ = host;
        path_ = path;
        port_ = uc.nPort ? uc.nPort : (uc.nScheme == INTERNET_SCHEME_HTTPS ? 443 : 80);
        useTls_ = uc.nScheme == INTERNET_SCHEME_HTTPS;

        std::string narrowHost;
        narrowHost.reserve(host_.size());
        for (wchar_t wc : host_) {
            if (wc == 0 || wc > 0x7F) {
                err_ = "http url host not allowed";
                return;
            }
            narrowHost.push_back(static_cast<char>(wc));
        }
        if (isBlockedHostLiteral(narrowHost)) {
            err_ = "http url host not allowed";
            return;
        }
        std::string resolveHost = narrowHost;
        if (resolveHost.size() >= 2 && resolveHost.front() == '[' && resolveHost.back() == ']') {
            resolveHost = resolveHost.substr(1, resolveHost.size() - 2);
        }
        if (!validateResolvedHostAddresses(resolveHost, static_cast<uint16_t>(port_), err_)) {
            return;
        }

        hSession_ = WinHttpOpen(L"Byteback/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession_) {
            err_ = "WinHttpOpen failed";
            return;
        }
#ifdef WINHTTP_OPTION_REDIRECT_POLICY
        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!WinHttpSetOption(hSession_, WINHTTP_OPTION_REDIRECT_POLICY,
                              &redirectPolicy, sizeof(redirectPolicy))) {
            err_ = "WinHttpSetOption(REDIRECT_POLICY) failed";
            return;
        }
#endif
        // Bound every phase so a stalled connection errors instead of hanging
        // on WinHTTP's generous defaults.
        WinHttpSetTimeouts(hSession_, 15000, 20000, 20000, 30000);
        hConnect_ = WinHttpConnect(hSession_, host_.c_str(), port_, 0);
        if (!hConnect_) err_ = "WinHttpConnect failed";
    }

    void probeSize() {
        if (!hConnect_) return;
        HINTERNET hRequest = openRequest(L"HEAD");
        if (!hRequest) {
            err_ = "http HEAD failed";
            return;
        }
        if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
            !WinHttpReceiveResponse(hRequest, nullptr)) {
            WinHttpCloseHandle(hRequest);
            err_ = "http HEAD request failed";
            return;
        }
        // Never trust a Content-Length that describes an error/redirect page.
        DWORD status = 0, statusSize = sizeof(status);
        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                                WINHTTP_NO_HEADER_INDEX) &&
            !httpProbeStatusOk(status)) {
            const unsigned headStatus = status;
            WinHttpCloseHandle(hRequest);
            if (httpProbeNeedsRangeGetFallback(headStatus)) {
                probeSizeViaRangeGet();
                return;
            }
            err_ = "http HEAD status " + std::to_string(headStatus);
            return;
        }
        wchar_t lenBuf[64] = {};
        DWORD lenSize = sizeof(lenBuf);
        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_HEADER_NAME_BY_INDEX,
                                lenBuf, &lenSize, WINHTTP_NO_HEADER_INDEX)) {
            size_ = _wcstoui64(lenBuf, nullptr, 10);
        }
        WinHttpCloseHandle(hRequest);
        if (size_ == 0) err_ = "http content-length unknown";
    }

    void probeSizeViaRangeGet() {
        if (!hConnect_) return;
        HINTERNET hRequest = openRequest(L"GET");
        if (!hRequest) {
            err_ = "http HEAD-less GET failed";
            return;
        }
        WinHttpAddRequestHeaders(hRequest, L"Range: bytes=0-0", static_cast<DWORD>(-1),
                                 WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
        if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
            !WinHttpReceiveResponse(hRequest, nullptr)) {
            WinHttpCloseHandle(hRequest);
            err_ = "http HEAD-less range request failed";
            return;
        }
        DWORD status = 0, statusSize = sizeof(status);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                            WINHTTP_NO_HEADER_INDEX);
        if (status != 206) {
            WinHttpCloseHandle(hRequest);
            err_ = "http HEAD-less range not honored (status " + std::to_string(status) + ")";
            return;
        }
        wchar_t crBuf[128] = {};
        DWORD crSize = sizeof(crBuf);
        if (!WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CONTENT_RANGE, WINHTTP_HEADER_NAME_BY_INDEX,
                                 crBuf, &crSize, WINHTTP_NO_HEADER_INDEX)) {
            WinHttpCloseHandle(hRequest);
            err_ = "http HEAD-less Content-Range missing";
            return;
        }
        std::string cr;
        for (const wchar_t* p = crBuf; *p; ++p) cr.push_back(static_cast<char>(*p));
        uint64_t total = 0;
        if (!httpParseContentRangeTotal(cr, total)) {
            WinHttpCloseHandle(hRequest);
            err_ = "http HEAD-less Content-Range unusable";
            return;
        }
        size_ = total;
        WinHttpCloseHandle(hRequest);
    }

    HINTERNET hSession_ = nullptr;
    HINTERNET hConnect_ = nullptr;
    std::wstring host_;
    std::wstring path_;
    INTERNET_PORT port_ = 80;
    bool useTls_ = false;
    uint64_t size_ = 0;
    std::string err_;
};
#endif

} // namespace

bool httpUrlHostAllowed(const std::string& url) {
    if (!isHttpUrl(url)) return false;
    std::string host;
    if (!parseHttpHost(url, host)) return false;
    return !isBlockedHostLiteral(host);
}

bool isHttpUrl(const std::string& s) {
    return s.rfind("http://", 0) == 0 || s.rfind("https://", 0) == 0;
}

std::unique_ptr<ByteSource> openFileByteSource(const std::string& path, std::string& err) {
    const auto segs = collectSplitRawSegments(path);
    std::unique_ptr<ByteSource> src;
    if (segs.size() >= 2) {
        src = std::make_unique<SplitByteSource>(segs);
    } else {
        src = std::make_unique<FileByteSource>(path);
    }
    if (!src->lastError().empty()) {
        err = src->lastError();
        return nullptr;
    }
    return src;
}

std::unique_ptr<ByteSource> openHttpByteSource(const std::string& url, std::string& err) {
#ifndef _WIN32
    (void)url;
    err = "http range source requires Windows WinHTTP";
    return nullptr;
#else
    if (!isHttpUrl(url)) {
        err = "not an http(s) url";
        return nullptr;
    }
    if (!httpUrlHostAllowed(url)) {
        err = "http url host not allowed";
        return nullptr;
    }
    auto src = std::make_unique<HttpRangeByteSource>(url);
    if (!src->lastError().empty() || src->size() == 0) {
        err = src->lastError().empty() ? "http size probe failed" : src->lastError();
        return nullptr;
    }
    return src;
#endif
}

} // namespace byteback
