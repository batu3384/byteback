#include "fs/luks.h"
#include "fs/partition_scanner.h"
#include "crypto/byteback_aes.h"
#include "crypto/byteback_sha256.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace byteback {
namespace luksdetail {

constexpr char kMagic[6] = {'L', 'U', 'K', 'S', '\xba', '\xbe'};
constexpr uint32_t kKeyEnabled = 0x00AC71F3;
constexpr uint32_t kKeyDisabled = 0x0000DEAD;
constexpr uint32_t kPhdr = 592;
constexpr uint32_t kSlots = 8;
constexpr uint32_t kSalt = 32;
constexpr uint32_t kDigest = 20;
constexpr uint32_t kLuksEssivSha256TweakMarker = 32u;

enum class LuksHash : uint8_t {
    Sha1 = 1,
    Sha256 = 2,
    Sha512 = 3,
};

// Forward-declared from luks2.cpp so applyLuksMasterKey honors LUKS2 segment bounds & iv-large-sectors.
bool inspectLuks2LayoutOnReader(DiskReader& reader, uint64_t payloadOffsetBytes,
                                uint32_t& unitBytesOut, uint32_t& tweakUnitBytesOut,
                                uint64_t& endBytesOut);

uint16_t rdBe16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
void wrBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}
void wrBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

void scrubMem(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) vp[i] = 0;
}

struct ScopedScrub {
    void* ptr;
    size_t len;
    ScopedScrub(void* p, size_t n) : ptr(p), len(n) {}
    ~ScopedScrub() { scrubMem(ptr, len); }
    ScopedScrub(const ScopedScrub&) = delete;
    ScopedScrub& operator=(const ScopedScrub&) = delete;
};

namespace {

inline uint32_t rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32u - n)); }
inline uint64_t rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64u - n)); }

inline uint64_t rdBe64Local(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}

inline void wrBe64Local(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

// Pure-C++ FIPS 180-4 SHA-1
struct Sha1Ctx {
    uint32_t state[5]{0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    uint8_t buf[64]{};
    size_t bufLen = 0;
    uint64_t totalBytes = 0;

    static void transform(uint32_t st[5], const uint8_t block[64]) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = rdBe32(block + i * 4);
        for (int i = 16; i < 80; ++i) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f = 0, k = 0;
            if (i < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            const uint32_t tmp = rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
        }
        st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e;
        scrubMem(w, sizeof(w));
    }

    void update(const uint8_t* data, size_t len) {
        if (!data || len == 0) return;
        totalBytes += len;
        size_t off = 0;
        if (bufLen > 0) {
            const size_t take = std::min<size_t>(64u - bufLen, len);
            std::memcpy(buf + bufLen, data, take);
            bufLen += take;
            off += take;
            if (bufLen == 64u) {
                transform(state, buf);
                bufLen = 0;
            }
        }
        while (off + 64u <= len) {
            transform(state, data + off);
            off += 64u;
        }
        if (off < len) {
            bufLen = len - off;
            std::memcpy(buf, data + off, bufLen);
        }
    }

    void final(uint8_t out[20]) {
        uint8_t pad[64]{};
        if (bufLen > 0) std::memcpy(pad, buf, bufLen);
        pad[bufLen] = 0x80u;
        if (bufLen >= 56u) {
            transform(state, pad);
            std::memset(pad, 0, sizeof(pad));
        }
        wrBe64Local(pad + 56, totalBytes * 8ull);
        transform(state, pad);
        for (int i = 0; i < 5; ++i) wrBe32(out + i * 4, state[i]);
        scrubMem(pad, sizeof(pad));
        scrubMem(buf, sizeof(buf));
        scrubMem(state, sizeof(state));
        bufLen = 0;
        totalBytes = 0;
    }
};

// Pure-C++ FIPS 180-4 SHA-512
constexpr uint64_t kSha512K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

struct Sha512Ctx {
    uint64_t state[8]{
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    uint8_t buf[128]{};
    size_t bufLen = 0;
    uint64_t totalBytes = 0;

    static void transform(uint64_t st[8], const uint8_t block[128]) {
        uint64_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = rdBe64Local(block + i * 8);
        for (int i = 16; i < 80; ++i) {
            const uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            const uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = st[0], b = st[1], c = st[2], d = st[3];
        uint64_t e = st[4], f = st[5], g = st[6], h = st[7];
        for (int i = 0; i < 80; ++i) {
            const uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            const uint64_t ch = (e & f) ^ ((~e) & g);
            const uint64_t t1 = h + S1 + ch + kSha512K[i] + w[i];
            const uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint64_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        st[0] += a; st[1] += b; st[2] += c; st[3] += d;
        st[4] += e; st[5] += f; st[6] += g; st[7] += h;
        scrubMem(w, sizeof(w));
    }

    void update(const uint8_t* data, size_t len) {
        if (!data || len == 0) return;
        totalBytes += len;
        size_t off = 0;
        if (bufLen > 0) {
            const size_t take = std::min<size_t>(128u - bufLen, len);
            std::memcpy(buf + bufLen, data, take);
            bufLen += take;
            off += take;
            if (bufLen == 128u) {
                transform(state, buf);
                bufLen = 0;
            }
        }
        while (off + 128u <= len) {
            transform(state, data + off);
            off += 128u;
        }
        if (off < len) {
            bufLen = len - off;
            std::memcpy(buf, data + off, bufLen);
        }
    }

    void final(uint8_t out[64]) {
        uint8_t pad[128]{};
        if (bufLen > 0) std::memcpy(pad, buf, bufLen);
        pad[bufLen] = 0x80u;
        if (bufLen >= 112u) {
            transform(state, pad);
            std::memset(pad, 0, sizeof(pad));
        }
        wrBe64Local(pad + 112, totalBytes >> 61);
        wrBe64Local(pad + 120, totalBytes << 3);
        transform(state, pad);
        for (int i = 0; i < 8; ++i) wrBe64Local(out + i * 8, state[i]);
        scrubMem(pad, sizeof(pad));
        scrubMem(buf, sizeof(buf));
        scrubMem(state, sizeof(state));
        bufLen = 0;
        totalBytes = 0;
    }
};

} // namespace

bool parseLuksHashName(const std::string& name, LuksHash& out) {
    if (name == "sha1") { out = LuksHash::Sha1; return true; }
    if (name == "sha256") { out = LuksHash::Sha256; return true; }
    if (name == "sha512") { out = LuksHash::Sha512; return true; }
    return false;
}

size_t luksHashDigestSize(LuksHash h) {
    switch (h) {
        case LuksHash::Sha1:   return 20u;
        case LuksHash::Sha256: return 32u;
        case LuksHash::Sha512: return 64u;
    }
    return 32u;
}

void sha1(const uint8_t* data, size_t len, uint8_t out[20]) {
    Sha1Ctx ctx;
    ctx.update(data, len);
    ctx.final(out);
}

void sha512(const uint8_t* data, size_t len, uint8_t out[64]) {
    Sha512Ctx ctx;
    ctx.update(data, len);
    ctx.final(out);
}

void hmacSha1(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t out[20]) {
    uint8_t kBlock[64]{};
    ScopedScrub scrubK(kBlock, sizeof(kBlock));
    if (key && keyLen > 64u) {
        sha1(key, keyLen, kBlock);
    } else if (key && keyLen > 0) {
        std::memcpy(kBlock, key, keyLen);
    }
    uint8_t ipad[64], opad[64];
    ScopedScrub scrubI(ipad, sizeof(ipad));
    ScopedScrub scrubO(opad, sizeof(opad));
    for (int i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x5Cu);
    }
    uint8_t innerDig[20]{};
    ScopedScrub scrubInner(innerDig, sizeof(innerDig));
    Sha1Ctx inner;
    inner.update(ipad, 64u);
    if (data && dataLen > 0) inner.update(data, dataLen);
    inner.final(innerDig);

    Sha1Ctx outer;
    outer.update(opad, 64u);
    outer.update(innerDig, 20u);
    outer.final(out);
}

void hmacSha512(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t out[64]) {
    uint8_t kBlock[128]{};
    ScopedScrub scrubK(kBlock, sizeof(kBlock));
    if (key && keyLen > 128u) {
        sha512(key, keyLen, kBlock);
    } else if (key && keyLen > 0) {
        std::memcpy(kBlock, key, keyLen);
    }
    uint8_t ipad[128], opad[128];
    ScopedScrub scrubI(ipad, sizeof(ipad));
    ScopedScrub scrubO(opad, sizeof(opad));
    for (int i = 0; i < 128; ++i) {
        ipad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x5Cu);
    }
    uint8_t innerDig[64]{};
    ScopedScrub scrubInner(innerDig, sizeof(innerDig));
    Sha512Ctx inner;
    inner.update(ipad, 128u);
    if (data && dataLen > 0) inner.update(data, dataLen);
    inner.final(innerDig);

    Sha512Ctx outer;
    outer.update(opad, 128u);
    outer.update(innerDig, 64u);
    outer.final(out);
}

void pbkdf2HmacSha1(const uint8_t* pass, size_t passLen, const uint8_t* salt, size_t saltLen,
                    uint32_t iter, uint8_t* out, size_t outLen) {
    if (!out || outLen == 0 || iter == 0) return;
    uint8_t kBlock[64]{};
    ScopedScrub scrubK(kBlock, sizeof(kBlock));
    if (pass && passLen > 64u) {
        sha1(pass, passLen, kBlock);
    } else if (pass && passLen > 0) {
        std::memcpy(kBlock, pass, passLen);
    }
    uint8_t ipad[64], opad[64];
    ScopedScrub scrubI(ipad, sizeof(ipad));
    ScopedScrub scrubO(opad, sizeof(opad));
    for (int i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x5Cu);
    }
    Sha1Ctx ipadBase, opadBase;
    ipadBase.update(ipad, 64u);
    opadBase.update(opad, 64u);
    ScopedScrub scrubIB(&ipadBase, sizeof(ipadBase));
    ScopedScrub scrubOB(&opadBase, sizeof(opadBase));

    std::vector<uint8_t> saltMsg(saltLen + 4u);
    ScopedScrub scrubSalt(saltMsg.data(), saltMsg.size());
    if (salt && saltLen > 0) std::memcpy(saltMsg.data(), salt, saltLen);

    uint32_t block = 1;
    size_t done = 0;
    uint8_t u[20]{}, t[20]{}, innerDig[20]{};
    ScopedScrub scrubU(u, sizeof(u));
    ScopedScrub scrubT(t, sizeof(t));
    ScopedScrub scrubID(innerDig, sizeof(innerDig));
    while (done < outLen) {
        wrBe32(saltMsg.data() + saltLen, block);
        {
            Sha1Ctx in = ipadBase;
            in.update(saltMsg.data(), saltMsg.size());
            in.final(innerDig);
            Sha1Ctx ou = opadBase;
            ou.update(innerDig, 20u);
            ou.final(u);
        }
        std::memcpy(t, u, 20u);
        for (uint32_t it = 1; it < iter; ++it) {
            Sha1Ctx in = ipadBase;
            in.update(u, 20u);
            in.final(innerDig);
            Sha1Ctx ou = opadBase;
            ou.update(innerDig, 20u);
            ou.final(u);
            for (int b = 0; b < 20; ++b) t[b] = static_cast<uint8_t>(t[b] ^ u[b]);
        }
        const size_t n = std::min<size_t>(outLen - done, 20u);
        std::memcpy(out + done, t, n);
        done += n;
        ++block;
    }
}

void pbkdf2HmacSha512(const uint8_t* pass, size_t passLen, const uint8_t* salt, size_t saltLen,
                      uint32_t iter, uint8_t* out, size_t outLen) {
    if (!out || outLen == 0 || iter == 0) return;
    uint8_t kBlock[128]{};
    ScopedScrub scrubK(kBlock, sizeof(kBlock));
    if (pass && passLen > 128u) {
        sha512(pass, passLen, kBlock);
    } else if (pass && passLen > 0) {
        std::memcpy(kBlock, pass, passLen);
    }
    uint8_t ipad[128], opad[128];
    ScopedScrub scrubI(ipad, sizeof(ipad));
    ScopedScrub scrubO(opad, sizeof(opad));
    for (int i = 0; i < 128; ++i) {
        ipad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x5Cu);
    }
    Sha512Ctx ipadBase, opadBase;
    ipadBase.update(ipad, 128u);
    opadBase.update(opad, 128u);
    ScopedScrub scrubIB(&ipadBase, sizeof(ipadBase));
    ScopedScrub scrubOB(&opadBase, sizeof(opadBase));

    std::vector<uint8_t> saltMsg(saltLen + 4u);
    ScopedScrub scrubSalt(saltMsg.data(), saltMsg.size());
    if (salt && saltLen > 0) std::memcpy(saltMsg.data(), salt, saltLen);

    uint32_t block = 1;
    size_t done = 0;
    uint8_t u[64]{}, t[64]{}, innerDig[64]{};
    ScopedScrub scrubU(u, sizeof(u));
    ScopedScrub scrubT(t, sizeof(t));
    ScopedScrub scrubID(innerDig, sizeof(innerDig));
    while (done < outLen) {
        wrBe32(saltMsg.data() + saltLen, block);
        {
            Sha512Ctx in = ipadBase;
            in.update(saltMsg.data(), saltMsg.size());
            in.final(innerDig);
            Sha512Ctx ou = opadBase;
            ou.update(innerDig, 64u);
            ou.final(u);
        }
        std::memcpy(t, u, 64u);
        for (uint32_t it = 1; it < iter; ++it) {
            Sha512Ctx in = ipadBase;
            in.update(u, 64u);
            in.final(innerDig);
            Sha512Ctx ou = opadBase;
            ou.update(innerDig, 64u);
            ou.final(u);
            for (int b = 0; b < 64; ++b) t[b] = static_cast<uint8_t>(t[b] ^ u[b]);
        }
        const size_t n = std::min<size_t>(outLen - done, 64u);
        std::memcpy(out + done, t, n);
        done += n;
        ++block;
    }
}

void luksHashBuffer(LuksHash h, const uint8_t* data, size_t len, uint8_t* out) {
    switch (h) {
        case LuksHash::Sha1:   sha1(data, len, out); break;
        case LuksHash::Sha256: crypto::sha256(data, len, out); break;
        case LuksHash::Sha512: sha512(data, len, out); break;
    }
}

void luksPbkdf2(LuksHash h, const uint8_t* pass, size_t passLen,
                const uint8_t* salt, size_t saltLen, uint32_t iter, uint8_t* out, size_t outLen) {
    switch (h) {
        case LuksHash::Sha1:
            pbkdf2HmacSha1(pass, passLen, salt, saltLen, iter, out, outLen);
            break;
        case LuksHash::Sha256:
            crypto::pbkdf2HmacSha256(pass, passLen, salt, saltLen, iter, out, outLen);
            break;
        case LuksHash::Sha512:
            pbkdf2HmacSha512(pass, passLen, salt, saltLen, iter, out, outLen);
            break;
    }
}

void xorBlock(uint8_t* dst, const uint8_t* src, size_t n) {
    for (size_t i = 0; i < n; ++i) dst[i] = static_cast<uint8_t>(dst[i] ^ src[i]);
}

void hashChunkHash(LuksHash h, const uint8_t* src, uint8_t* dst, uint32_t idx, size_t len) {
    std::vector<uint8_t> msg(4 + len);
    ScopedScrub scrubMsg(msg.data(), msg.size());
    msg[0] = static_cast<uint8_t>(idx >> 24);
    msg[1] = static_cast<uint8_t>(idx >> 16);
    msg[2] = static_cast<uint8_t>(idx >> 8);
    msg[3] = static_cast<uint8_t>(idx);
    if (len) std::memcpy(msg.data() + 4, src, len);
    uint8_t dig[64]{};
    ScopedScrub scrubDig(dig, sizeof(dig));
    luksHashBuffer(h, msg.data(), msg.size(), dig);
    std::memcpy(dst, dig, len);
}

void diffuseHash(LuksHash h, uint8_t* p, size_t size) {
    std::vector<uint8_t> dst(size);
    ScopedScrub scrubDst(dst.data(), dst.size());
    const size_t digSize = luksHashDigestSize(h);
    const unsigned blocks = static_cast<unsigned>(size / digSize);
    const size_t pad = size % digSize;
    for (unsigned i = 0; i < blocks; ++i) {
        hashChunkHash(h, p + static_cast<size_t>(i) * digSize,
                      dst.data() + static_cast<size_t>(i) * digSize, i, digSize);
    }
    if (pad) {
        hashChunkHash(h, p + static_cast<size_t>(blocks) * digSize,
                      dst.data() + static_cast<size_t>(blocks) * digSize, blocks, pad);
    }
    std::memcpy(p, dst.data(), size);
}

void afMergeHash(LuksHash h, const uint8_t* src, uint8_t* dst, size_t block, unsigned stripes) {
    std::vector<uint8_t> buf(block, 0);
    ScopedScrub scrubBuf(buf.data(), buf.size());
    for (unsigned i = 0; i + 1 < stripes; ++i) {
        xorBlock(buf.data(), src + static_cast<size_t>(i) * block, block);
        diffuseHash(h, buf.data(), block);
    }
    std::memcpy(dst, src + static_cast<size_t>(stripes - 1) * block, block);
    xorBlock(dst, buf.data(), block);
}

void afSplitZerosHash(LuksHash h, const uint8_t* src, uint8_t* dst, size_t block, unsigned stripes) {
    std::vector<uint8_t> buf(block, 0);
    ScopedScrub scrubBuf(buf.data(), buf.size());
    std::memset(dst, 0, block * static_cast<size_t>(stripes - 1));
    for (unsigned i = 0; i + 1 < stripes; ++i) {
        xorBlock(buf.data(), dst + static_cast<size_t>(i) * block, block);
        diffuseHash(h, buf.data(), block);
    }
    std::memcpy(dst + static_cast<size_t>(stripes - 1) * block, src, block);
    xorBlock(dst + static_cast<size_t>(stripes - 1) * block, buf.data(), block);
}

void diffuse(uint8_t* p, size_t size) {
    diffuseHash(LuksHash::Sha256, p, size);
}

void afMerge(const uint8_t* src, uint8_t* dst, size_t block, unsigned stripes) {
    afMergeHash(LuksHash::Sha256, src, dst, block, stripes);
}

void afSplitZeros(const uint8_t* src, uint8_t* dst, size_t block, unsigned stripes) {
    afSplitZerosHash(LuksHash::Sha256, src, dst, block, stripes);
}

void xts128Sector(const uint8_t key32[32], uint64_t sector, uint8_t* sec, bool enc) {
    uint8_t tweak[16] = {};
    for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(sector >> (8 * i));
    crypto::xtsAes128Crypt(key32, tweak, sec, sec, 512, enc);
}

void xts256Sector(const uint8_t key64[64], uint64_t sector, uint8_t* sec, bool enc) {
    uint8_t tweak[16] = {};
    for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(sector >> (8 * i));
    crypto::xtsAes256Crypt(key64, tweak, sec, sec, 512, enc);
}

void xtsSector(const uint8_t* key, size_t keyBytes, uint64_t sector, uint8_t* sec, bool enc) {
    if (keyBytes == 64) xts256Sector(key, sector, sec, enc);
    else xts128Sector(key, sector, sec, enc);
}

} // namespace luksdetail

using namespace luksdetail;

namespace {

bool cstrField(const uint8_t* p, size_t n, const char* want) {
    const size_t w = std::strlen(want);
    if (w >= n) return false;
    return std::memcmp(p, want, w) == 0 && p[w] == 0;
}

std::string readCstrField(const uint8_t* p, size_t n) {
    size_t len = 0;
    while (len < n && p[len] != 0) ++len;
    return std::string(reinterpret_cast<const char*>(p), len);
}

bool inspectLuks1LayoutOnReader(DiskReader& reader, uint64_t payloadOffsetBytes,
                                bool& isCbcEssivOut, uint64_t& endBytesOut) {
    auto checkAt = [&](uint64_t volOff, uint64_t partEnd) -> bool {
        uint8_t hdr[kPhdr]{};
        if (!readComplete(reader.readBytes(volOff, kPhdr, hdr), kPhdr) ||
            !looksLikeLuks1(hdr, kPhdr)) {
            return false;
        }
        const uint32_t payloadSec = rdBe32(hdr + 104);
        const uint64_t payOff = volOff + static_cast<uint64_t>(payloadSec) * 512ull;
        if (payOff != payloadOffsetBytes) return false;
        isCbcEssivOut = cstrField(hdr + 8, 32, "aes") && cstrField(hdr + 40, 32, "cbc-essiv:sha256");
        endBytesOut = (partEnd > payloadOffsetBytes) ? partEnd : 0;
        return true;
    };

    if (checkAt(0, 0)) return true;

    PartitionScanner ps(&reader);
    auto gpt = ps.parseGPT();
    auto mbr = ps.parseMBR();
    auto apm = ps.parseAPM();
    const auto& parts = !gpt.empty() ? gpt : (!mbr.empty() ? mbr : apm);
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    for (const auto& p : parts) {
        if (p.startSector == 0 || p.sizeInSectors == 0) continue;
        const uint64_t startBytes = static_cast<uint64_t>(p.startSector) * ss;
        if (startBytes > payloadOffsetBytes) continue;
        const uint64_t partEnd =
            (p.sizeInSectors <= (UINT64_MAX - startBytes) / ss)
                ? (startBytes + static_cast<uint64_t>(p.sizeInSectors) * ss)
                : 0;
        if (checkAt(startBytes, partEnd)) return true;
    }
    return false;
}

} // namespace

bool looksLikeLuks1(const uint8_t* p, size_t n) {
    return p && n >= 8 && std::memcmp(p, kMagic, 6) == 0 && rdBe16(p + 6) == 1;
}

bool applyLuksMasterKey(DiskReader& reader, const LuksUnlockResult& unlocked) {
    if (!unlocked.success || unlocked.masterKey.empty()) return false;

    uint32_t unitBytes = unlocked.sectorSize ? unlocked.sectorSize : 512u;
    uint32_t tweakUnitBytes = 512u;
    uint64_t endBytes = 0;
    bool isCbcEssiv = false;

    // Inspect the plaintext LUKS2 or LUKS1 header BEFORE enabling transparent decryption.
    if (luksdetail::inspectLuks2LayoutOnReader(reader, unlocked.payloadOffsetBytes,
                                               unitBytes, tweakUnitBytes, endBytes)) {
        if (!reader.setXtsFvek(unlocked.masterKey.data(), unlocked.masterKey.size())) return false;
        reader.setXtsUnitBytes(unitBytes);
        reader.setXtsTweakUnitBytes(tweakUnitBytes);
        reader.setXtsBounds(unlocked.payloadOffsetBytes, endBytes);
        return true;
    }

    if (inspectLuks1LayoutOnReader(reader, unlocked.payloadOffsetBytes, isCbcEssiv, endBytes) &&
        isCbcEssiv) {
        if (unlocked.masterKey.size() != 16u && unlocked.masterKey.size() != 32u) return false;
        const DiskReader::DiskCipherMode mode =
            (unlocked.masterKey.size() == 16u)
                ? DiskReader::DiskCipherMode::BitLockerAes128Cbc
                : DiskReader::DiskCipherMode::BitLockerAes256Cbc;
        if (!reader.setBitLockerFvek(unlocked.masterKey.data(), unlocked.masterKey.size(), mode)) {
            return false;
        }
        reader.setXtsUnitBytes(512u);
        reader.setXtsTweakUnitBytes(kLuksEssivSha256TweakMarker);
        reader.setXtsBounds(unlocked.payloadOffsetBytes, endBytes);
        return true;
    }

    if (!reader.setXtsFvek(unlocked.masterKey.data(), unlocked.masterKey.size())) return false;
    reader.setXtsUnitBytes(unitBytes);
    reader.setXtsTweakUnitBytes(512u); // dm-crypt plain64 counts 512-byte sectors unless iv_large_sectors
    reader.setXtsBounds(unlocked.payloadOffsetBytes, endBytes);
    return true;
}

LuksUnlockResult unlockLuks1WithPassword(DiskReader& reader, const std::string& passwordUtf8,
                                         uint64_t volumeOffsetBytes) {
    LuksUnlockResult r;
    std::vector<uint8_t> hdr(kPhdr, 0);
    ScopedScrub scrubHdr(hdr.data(), hdr.size());
    if (!readComplete(reader.readBytes(volumeOffsetBytes, kPhdr, hdr.data()), kPhdr) ||
        !looksLikeLuks1(hdr.data(), hdr.size())) {
        r.error = "not LUKS1";
        if (volumeOffsetBytes != 0) return r;
        PartitionScanner ps(&reader);
        auto gpt = ps.parseGPT();
        auto mbr = ps.parseMBR();
        auto apm = ps.parseAPM();
        const auto& parts = !gpt.empty() ? gpt : (!mbr.empty() ? mbr : apm);
        const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512;
        for (const auto& p : parts) {
            if (p.startSector == 0 || p.sizeInSectors == 0) continue;
            auto u = unlockLuks1WithPassword(reader, passwordUtf8,
                                             static_cast<uint64_t>(p.startSector) * ss);
            if (u.success) return u;
        }
        return r;
    }

    const bool isAes = cstrField(hdr.data() + 8, 32, "aes");
    const bool isXts = cstrField(hdr.data() + 40, 32, "xts-plain64") ||
                       cstrField(hdr.data() + 40, 32, "xts-plain");
    const bool isCbcEssiv = cstrField(hdr.data() + 40, 32, "cbc-essiv:sha256");
    LuksHash hashAlg = LuksHash::Sha256;
    const bool validHash = parseLuksHashName(readCstrField(hdr.data() + 72, 32), hashAlg);

    if (!isAes || (!isXts && !isCbcEssiv) || !validHash) {
        r.error = "unsupported LUKS1 cipher/mode/hash";
        return r;
    }
    const uint32_t payloadSec = rdBe32(hdr.data() + 104);
    const uint32_t keyBytes = rdBe32(hdr.data() + 108);
    const bool validKeyLen = isXts ? (keyBytes == 32u || keyBytes == 64u)
                                   : (keyBytes == 16u || keyBytes == 32u);
    if (!validKeyLen || payloadSec == 0) {
        r.error = "invalid LUKS key size";
        return r;
    }
    const uint8_t* mkDig = hdr.data() + 112;
    const uint8_t* mkSalt = hdr.data() + 132;
    const uint32_t mkIter = rdBe32(hdr.data() + 164);
    if (mkIter == 0 || mkIter > 5000000) {
        r.error = "invalid LUKS digest iterations";
        return r;
    }
    const uint8_t* slots = hdr.data() + 208;
    for (uint32_t s = 0; s < kSlots; ++s) {
        const uint8_t* kb = slots + s * 48;
        if (rdBe32(kb) != kKeyEnabled) continue;
        const uint32_t pwdIter = rdBe32(kb + 4);
        const uint8_t* salt = kb + 8;
        const uint32_t kmSec = rdBe32(kb + 40);
        const uint32_t stripes = rdBe32(kb + 44);
        if (pwdIter == 0 || pwdIter > 5000000 || stripes < 2 || stripes > 4000) continue;
        const uint64_t afLen = static_cast<uint64_t>(keyBytes) * stripes;
        const uint64_t afSecs = (afLen + 511) / 512;
        if (afSecs == 0 || afSecs > 4096) continue;
        std::vector<uint8_t> pwdKey(keyBytes);
        ScopedScrub scrubPwdKey(pwdKey.data(), pwdKey.size());
        luksPbkdf2(hashAlg, reinterpret_cast<const uint8_t*>(passwordUtf8.data()),
                   passwordUtf8.size(), salt, kSalt, pwdIter, pwdKey.data(), keyBytes);
        std::vector<uint8_t> af(static_cast<size_t>(afSecs * 512), 0);
        ScopedScrub scrubAf(af.data(), af.size());
        const uint64_t kmOff = volumeOffsetBytes + static_cast<uint64_t>(kmSec) * 512;
        if (!readComplete(reader.readBytes(kmOff, static_cast<uint32_t>(af.size()), af.data()),
                          static_cast<uint32_t>(af.size())))
            continue;
        // LUKS1/cryptsetup resets the keyslot sector IV/tweak to 0 for each slot.
        if (isXts) {
            crypto::AesXtsSchedule sched;
            if (!sched.init(pwdKey.data(), keyBytes, true)) continue;
            for (uint64_t i = 0; i < afSecs; ++i) {
                uint8_t tweak[16]{};
                for (int b = 0; b < 8; ++b) tweak[b] = static_cast<uint8_t>(i >> (8 * b));
                sched.cryptAtBlock(tweak, 0, af.data() + i * 512, af.data() + i * 512, 512, false);
            }
        } else {
            crypto::LuksCbcEssivSchedule sched;
            if (!sched.init(pwdKey.data(), keyBytes)) continue;
            for (uint64_t i = 0; i < afSecs; ++i) {
                sched.cryptSector(i, af.data() + i * 512, af.data() + i * 512, 512, false);
            }
        }
        std::vector<uint8_t> mk(keyBytes);
        afMergeHash(hashAlg, af.data(), mk.data(), keyBytes, stripes);
        uint8_t dig[kDigest]{};
        ScopedScrub scrubDig(dig, sizeof(dig));
        luksPbkdf2(hashAlg, mk.data(), mk.size(), mkSalt, kSalt, mkIter, dig, kDigest);
        uint8_t diff = 0;
        for (size_t k = 0; k < kDigest; ++k) diff |= static_cast<uint8_t>(dig[k] ^ mkDig[k]);
        const bool ok = (diff == 0);
        if (!ok) {
            scrubMem(mk.data(), mk.size());
            continue;
        }
        r.success = true;
        r.masterKey = std::move(mk);
        r.payloadOffsetBytes = volumeOffsetBytes + static_cast<uint64_t>(payloadSec) * 512;
        return r;
    }
    if (r.error.empty()) r.error = "LUKS password did not open a keyslot";
    return r;
}

std::vector<uint8_t> wrapLuks1(const std::vector<uint8_t>& payload, const std::string& passwordUtf8,
                               uint32_t keyBytes) {
    if (keyBytes != 32 && keyBytes != 64) return {};
    constexpr uint32_t kStripes = 4;
    constexpr uint32_t kIter = 2;
    constexpr uint32_t kKmSec = 8;
    constexpr uint32_t kPaySec = 32;
    const uint32_t payBytes = static_cast<uint32_t>(((payload.size() + 511) / 512) * 512);
    std::vector<uint8_t> img((static_cast<size_t>(kPaySec) * 512) + payBytes, 0);
    uint8_t* h = img.data();
    std::memcpy(h, kMagic, 6);
    wrBe16(h + 6, 1);
    std::memcpy(h + 8, "aes", 4);
    std::memcpy(h + 40, "xts-plain64", 12);
    std::memcpy(h + 72, "sha256", 7);
    wrBe32(h + 104, kPaySec);
    wrBe32(h + 108, keyBytes);
    std::vector<uint8_t> mk(keyBytes);
    ScopedScrub scrubMk(mk.data(), mk.size());
    for (uint32_t i = 0; i < keyBytes; ++i) mk[i] = static_cast<uint8_t>(0xA0 + i);
    uint8_t mkSalt[kSalt];
    uint8_t slotSalt[kSalt];
    ScopedScrub scrubMkSalt(mkSalt, sizeof(mkSalt));
    ScopedScrub scrubSlotSalt(slotSalt, sizeof(slotSalt));
    std::memset(mkSalt, 0x11, kSalt);
    std::memset(slotSalt, 0x22, kSalt);
    crypto::pbkdf2HmacSha256(mk.data(), keyBytes, mkSalt, kSalt, kIter, h + 112, kDigest);
    std::memcpy(h + 132, mkSalt, kSalt);
    wrBe32(h + 164, kIter);
    std::memcpy(h + 168, "00000000-0000-0000-0000-000000000001", 36);
    uint8_t* slots = h + 208;
    for (uint32_t s = 0; s < kSlots; ++s) wrBe32(slots + s * 48, kKeyDisabled);
    uint8_t* kb = slots;
    wrBe32(kb, kKeyEnabled);
    wrBe32(kb + 4, kIter);
    std::memcpy(kb + 8, slotSalt, kSalt);
    wrBe32(kb + 40, kKmSec);
    wrBe32(kb + 44, kStripes);
    std::vector<uint8_t> pwdKey(keyBytes);
    ScopedScrub scrubPwdKey(pwdKey.data(), pwdKey.size());
    crypto::pbkdf2HmacSha256(reinterpret_cast<const uint8_t*>(passwordUtf8.data()), passwordUtf8.size(),
                             slotSalt, kSalt, kIter, pwdKey.data(), keyBytes);
    std::vector<uint8_t> af(static_cast<size_t>(keyBytes) * kStripes, 0);
    ScopedScrub scrubAf(af.data(), af.size());
    afSplitZeros(mk.data(), af.data(), keyBytes, kStripes);
    uint8_t sec[512]{};
    ScopedScrub scrubSec(sec, sizeof(sec));
    std::memcpy(sec, af.data(), af.size());
    xtsSector(pwdKey.data(), keyBytes, 0, sec, true);
    std::memcpy(img.data() + kKmSec * 512, sec, 512);
    for (size_t off = 0; off < payload.size(); off += 512) {
        std::memset(sec, 0, 512);
        const size_t n = std::min<size_t>(payload.size() - off, static_cast<size_t>(512));
        std::memcpy(sec, payload.data() + off, n);
        xtsSector(mk.data(), keyBytes, static_cast<uint64_t>(off / 512), sec, true);
        std::memcpy(img.data() + kPaySec * 512 + off, sec, 512);
    }
    return img;
}

} // namespace byteback
