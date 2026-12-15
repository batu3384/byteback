#include "io/byte_source.h"
#include <gtest/gtest.h>
#include <string>

using namespace byteback;

TEST(HttpUrl, BlocksPrivateAndLocalHosts) {
    EXPECT_FALSE(httpUrlHostAllowed("http://127.0.0.1/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://localhost/"));
    EXPECT_FALSE(httpUrlHostAllowed("https://192.168.0.1/x"));
    EXPECT_FALSE(httpUrlHostAllowed("http://10.0.0.5/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://172.16.1.1/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://169.254.169.254/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://0.0.0.0/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://100.64.0.1/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://224.0.0.1/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://255.255.255.255/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://localhost./"));
    EXPECT_FALSE(httpUrlHostAllowed("http://sub.localhost/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://nas.local/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://nas.local./"));
    EXPECT_FALSE(httpUrlHostAllowed("http://metadata.google.internal/"));
}

TEST(HttpUrl, BlocksObfuscatedIpv4Literals) {
    // Decimal integer IPv4 literals (127.0.0.1, 0.0.0.0, 169.254.169.254, 192.168.1.1)
    EXPECT_FALSE(httpUrlHostAllowed("http://2130706433/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://0/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://2852039166/latest/meta-data/"));
    EXPECT_FALSE(httpUrlHostAllowed("http://3232235777/image.e01"));
    // Octal IPv4 literals
    EXPECT_FALSE(httpUrlHostAllowed("http://0177.0.0.1/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://0177.0000.0000.0001/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://017700000001/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://012.0.0.1/image.e01"));
    // Hexadecimal IPv4 literals
    EXPECT_FALSE(httpUrlHostAllowed("http://0x7f000001/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://0X7F000001/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://0x7f.0.0.1/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://0x7f.0x00.0x00.0x01/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://0xa9fea9fe/latest/meta-data/"));
    // Shorthand IPv4 literals
    EXPECT_FALSE(httpUrlHostAllowed("http://127.1/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://127.0.1/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://10.1/image.e01"));
}

TEST(HttpUrl, BlocksIpv6PrivateAndIpv4MappedLiterals) {
    EXPECT_FALSE(httpUrlHostAllowed("http://[::1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[::]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[fe80::1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[febf::1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[fc00::1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[fd12:3456::1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[fe80::1%25eth0]/image.e01"));
    // IPv4-mapped IPv6 (dotted and hex forms)
    EXPECT_FALSE(httpUrlHostAllowed("http://[::ffff:127.0.0.1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[::ffff:7f00:1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[::FFFF:7F00:0001]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[::ffff:169.254.169.254]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[::ffff:a9fe:a9fe]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[0:0:0:0:0:ffff:127.0.0.1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[::ffff:0177.0.0.1]/image.e01"));
    // Deprecated IPv4-compatible, NAT64, and 6to4 private targets
    EXPECT_FALSE(httpUrlHostAllowed("http://[::127.0.0.1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[64:ff9b::127.0.0.1]/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://[2002:7f00:0001::1]/image.e01"));
}

TEST(HttpUrl, BlocksAuthorityConfusionAndParserBypasses) {
    EXPECT_FALSE(httpUrlHostAllowed("http://example.com@127.0.0.1/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://example.com:80@127.0.0.1/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://127.0.0.1?example.com"));
    EXPECT_FALSE(httpUrlHostAllowed("http://127.0.0.1#example.com"));
    EXPECT_FALSE(httpUrlHostAllowed("http://127.0.0.1\\@example.com/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://example.com:0/image.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("http://example.com:70000/image.e01"));
}

TEST(HttpUrl, AllowsPublicHostnames) {
    EXPECT_TRUE(httpUrlHostAllowed("https://example.com/image.e01"));
    EXPECT_TRUE(httpUrlHostAllowed("http://forensics.example.org/data.raw"));
    EXPECT_TRUE(httpUrlHostAllowed("https://example.com:8443/image.e01"));
    EXPECT_TRUE(httpUrlHostAllowed("https://93.184.216.34/image.e01"));
    EXPECT_TRUE(httpUrlHostAllowed("https://[2606:2800:220:1:248:1893:25c8:1946]/image.e01"));
}

TEST(HttpUrl, RejectsNonHttpSchemes) {
    EXPECT_FALSE(httpUrlHostAllowed("file:///C:/secret.e01"));
    EXPECT_FALSE(httpUrlHostAllowed("ftp://example.com/x"));
}

TEST(HttpUrl, OpenHttpRejectsBlockedHost) {
    const char* blockedUrls[] = {
        "http://127.0.0.1/test.e01",
        "http://0.0.0.0/test.e01",
        "http://2130706433/test.e01",
        "http://0177.0.0.1/test.e01",
        "http://0x7f000001/test.e01",
        "http://[::ffff:127.0.0.1]/test.e01",
        "http://[::ffff:7f00:1]/test.e01",
        "http://[::ffff:169.254.169.254]/test.e01",
    };
    for (const char* url : blockedUrls) {
        std::string err;
        auto src = openHttpByteSource(url, err);
        EXPECT_EQ(src, nullptr) << url;
#ifdef _WIN32
        EXPECT_NE(err.find("not allowed"), std::string::npos) << url << ": " << err;
#endif
    }
}

// Range-read response validation: a server that ignores the Range header and
// replies 200 (full body from offset 0) must NOT be treated as a range read —
// silently accepting it returns wrong bytes at any non-zero offset.
TEST(HttpRange, ReadStatusValidation) {
    EXPECT_TRUE(httpRangeReadStatusOk(206, 0, 100, 1000));
    EXPECT_TRUE(httpRangeReadStatusOk(206, 500, 100, 1000));
    EXPECT_TRUE(httpRangeReadStatusOk(200, 0, 1000, 1000)); // full-object 200 == whole content
    EXPECT_FALSE(httpRangeReadStatusOk(200, 500, 100, 1000));
    EXPECT_FALSE(httpRangeReadStatusOk(200, 0, 999, 1000)); // partial object via 200
    EXPECT_FALSE(httpRangeReadStatusOk(404, 0, 100, 1000));
    EXPECT_FALSE(httpRangeReadStatusOk(302, 0, 100, 1000));
}

// Size probe: only trust Content-Length on a real success response, never on
// an error page (a 404 with Content-Length would fake a tiny image size).
TEST(HttpRange, ProbeStatusValidation) {
    EXPECT_TRUE(httpProbeStatusOk(200));
    EXPECT_TRUE(httpProbeStatusOk(206));
    EXPECT_FALSE(httpProbeStatusOk(404));
    EXPECT_FALSE(httpProbeStatusOk(302));
    EXPECT_FALSE(httpProbeStatusOk(500));
    EXPECT_FALSE(httpProbeStatusOk(405));
    EXPECT_FALSE(httpProbeStatusOk(501));
}

TEST(HttpRange, HeadMethodNotAllowedFallsBackToRangeGet) {
    EXPECT_TRUE(httpProbeNeedsRangeGetFallback(405));
    EXPECT_TRUE(httpProbeNeedsRangeGetFallback(501));
    EXPECT_FALSE(httpProbeNeedsRangeGetFallback(200));
    EXPECT_FALSE(httpProbeNeedsRangeGetFallback(404));
}

TEST(HttpRange, ParsesContentRangeTotal) {
    uint64_t n = 0;
    EXPECT_TRUE(httpParseContentRangeTotal("bytes 0-0/12345", n));
    EXPECT_EQ(n, 12345u);
    EXPECT_FALSE(httpParseContentRangeTotal("bytes 0-0/*", n));
    EXPECT_FALSE(httpParseContentRangeTotal("bytes 0-0/", n));
}
