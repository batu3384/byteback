#include "crypto/ecryptfs.h"

#include "byteback_io.h"
#include "recovery/path_util.h"

#include <mbedtls/aes.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha512.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>

namespace byteback {
namespace ecryptfs {

namespace {

constexpr uint32_t kIsoSector = 2048u;
// Max bytes per ISO-9660 directory extent record (aligned to 2048 B) for multi-extent >4 GiB files.
constexpr uint64_t kMaxIsoExtentBytes = 0x80000000ull; // 2 GiB per extent

uint16_t rdBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
uint64_t rdBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}
void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
}
void wrLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
void wrBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}
void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}
void wrBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}
void wrBoth16(uint8_t* p, uint16_t v) { wrLe16(p, v); wrBe16(p + 2, v); }
void wrBoth32(uint8_t* p, uint32_t v) { wrLe32(p, v); wrBe32(p + 4, v); }

void scrubMem(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* q = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) q[i] = 0;
}

void scrubVec(std::vector<uint8_t>& v) {
    if (!v.empty()) {
        scrubMem(v.data(), v.size());
        v.clear();
    }
}

bool parseHexBytes(const std::string& s, std::vector<uint8_t>& out) {
    if (s.empty() || (s.size() % 2u) != 0) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi = nib(s[i]);
        const int lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) {
            scrubVec(out);
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool parseHexKey(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() != 32 && s.size() != 48 && s.size() != 64) return false;
    return parseHexBytes(s, out);
}

// Real Linux kernel fs/ecryptfs/crypto.c portable_filename_chars (64-char alphabet).
constexpr char kPortableBase64[65] =
    "-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";

int ecryptfsBase64Val(char c) {
    if (c == '-') return 0;
    if (c >= '0' && c <= '9') return 1 + (c - '0');
    if (c >= 'A' && c <= 'Z') return 11 + (c - 'A');
    if (c == '_') return 37;
    if (c >= 'a' && c <= 'z') return 38 + (c - 'a');
    return -1;
}

bool decodeEcryptFsFilenameBase64(const std::string& in, std::vector<uint8_t>& out) {
    out.clear();
    if (in.empty() || (in.size() % 4u) == 1u) return false;
    out.reserve((in.size() * 3u) / 4u);
    uint32_t bits = 0;
    int bitCount = 0;
    for (char c : in) {
        const int v = ecryptfsBase64Val(c);
        if (v < 0) {
            out.clear();
            return false;
        }
        bits = (bits << 6) | static_cast<uint32_t>(v);
        bitCount += 6;
        if (bitCount >= 8) {
            bitCount -= 8;
            out.push_back(static_cast<uint8_t>((bits >> bitCount) & 0xFFu));
        }
    }
    return !out.empty();
}

std::string encodeEcryptFsFilenameBase64(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(((len + 2u) / 3u) * 4u);
    uint32_t bits = 0;
    int bitCount = 0;
    for (size_t i = 0; i < len; ++i) {
        bits = (bits << 8) | data[i];
        bitCount += 8;
        while (bitCount >= 6) {
            bitCount -= 6;
            out.push_back(kPortableBase64[(bits >> bitCount) & 0x3Fu]);
        }
    }
    if (bitCount > 0) {
        out.push_back(kPortableBase64[(bits << (6 - bitCount)) & 0x3Fu]);
    }
    return out;
}

size_t cipherKeyBytes(uint8_t code) {
    if (code == kCipherAes128) return 16u;
    if (code == kCipherAes192) return 24u;
    if (code == kCipherAes256) return 32u;
    return 0u;
}

uint8_t keyBytesToCipherCode(size_t keyBytes) {
    if (keyBytes == 16u) return kCipherAes128;
    if (keyBytes == 24u) return kCipherAes192;
    if (keyBytes == 32u) return kCipherAes256;
    return 0u;
}

// Parse RFC 2440 §4.2.2 packet body length (fs/ecryptfs/keystore.c ecryptfs_parse_packet_length).
bool parseRfc2440Length(const uint8_t* data, size_t avail, size_t& bodyLenOut, size_t& lenBytesOut) {
    if (!data || avail == 0) return false;
    const uint8_t b0 = data[0];
    if (b0 < 192u) {
        bodyLenOut = b0;
        lenBytesOut = 1u;
        return true;
    }
    if (b0 <= 223u) {
        if (avail < 2u) return false;
        bodyLenOut = (static_cast<size_t>(b0 - 192u) << 8) + data[1] + 192u;
        lenBytesOut = 2u;
        return true;
    }
    if (b0 == 255u) {
        if (avail < 5u) return false;
        bodyLenOut = rdBe32(data + 1);
        lenBytesOut = 5u;
        return true;
    }
    return false;
}

void appendRfc2440Length(std::vector<uint8_t>& out, size_t bodyLen) {
    if (bodyLen < 192u) {
        out.push_back(static_cast<uint8_t>(bodyLen));
    } else if (bodyLen <= 8383u) {
        const size_t adj = bodyLen - 192u;
        out.push_back(static_cast<uint8_t>((adj >> 8) + 192u));
        out.push_back(static_cast<uint8_t>(adj & 0xFFu));
    } else {
        out.push_back(255u);
        uint8_t b[4]{};
        wrBe32(b, static_cast<uint32_t>(bodyLen));
        out.insert(out.end(), b, b + 4);
    }
}

void deriveExtentIv(const uint8_t rootIv[8], uint64_t extentIndex, uint8_t ivOut[16]) {
    uint8_t buf[16]{};
    std::memcpy(buf, rootIv, 8);
    wrLe64(buf + 8, extentIndex);
    mbedtls_md5(buf, sizeof(buf), ivOut);
    scrubMem(buf, sizeof(buf));
}

bool unwrapFekFromHeader(const FileHeader& hdr, const std::string& secret,
                         uint32_t kdfRounds, std::vector<uint8_t>& fekOut,
                         std::string& errOut) {
    scrubVec(fekOut);
    if (!hdr.hasTag3) {
        if (hdr.hasTag1) {
            errOut = "eCryptFS file uses Tag-1 public-key session key (private key required)";
        } else {
            errOut = "eCryptFS file header contains no Tag-3 passphrase session key packet";
        }
        return false;
    }
    const size_t keyLen = cipherKeyBytes(hdr.cipherCode);
    if (keyLen == 0) {
        errOut = "unsupported eCryptFS cipher code";
        return false;
    }
    std::vector<uint8_t> fekek;
    if (!deriveFekek(secret, hdr.salt, keyLen, fekek, kdfRounds)) {
        errOut = "failed to derive eCryptFS wrapping key";
        return false;
    }

    // If a Tag-11 signature packet is present, verify SHA-512(FEKEK)[0..7] matches before unwrapping.
    if (hdr.hasTag11) {
        uint8_t expectedSig[8]{};
        computeKeySignature(fekek.data(), fekek.size(), expectedSig);
        const bool sigMatch = (std::memcmp(expectedSig, hdr.tag11Signature, 8) == 0);
        scrubMem(expectedSig, sizeof(expectedSig));
        if (!sigMatch) {
            scrubVec(fekek);
            errOut = "wrong eCryptFS passphrase (Tag-11 signature mismatch)";
            return false;
        }
    }

    const size_t encLen = hdr.encryptedFek.size();
    const size_t cbcPaddedLen = ((1u + keyLen + 15u) / 16u) * 16u;

    if (encLen == 0) {
        // RFC 2440 §5.3 direct S2K-key-as-session-key: only allowed when Tag-11 verified the key.
        if (!hdr.hasTag11) {
            scrubVec(fekek);
            errOut = "eCryptFS Tag-3 packet has neither encrypted FEK nor Tag-11 verification signature";
            return false;
        }
        fekOut = fekek;
        scrubVec(fekek);
        return true;
    }

    if (encLen == 1u + keyLen || encLen == 1u + keyLen + 2u) {
        // RFC 2440 §5.3 Tag-3 encrypted session key: AES-CFB-128 with zero 16-byte IV.
        // Plaintext = [1-byte cipher_code || FEK(keyLen) || optional 2-byte BE checksum].
        std::vector<uint8_t> dec(encLen, 0);
        mbedtls_aes_context wrap;
        mbedtls_aes_init(&wrap);
        const int setRc = mbedtls_aes_setkey_enc(&wrap, fekek.data(),
                                                 static_cast<unsigned int>(fekek.size() * 8u));
        uint8_t iv[16]{};
        size_t ivOff = 0;
        const int cryptRc = (setRc == 0)
            ? mbedtls_aes_crypt_cfb128(&wrap, MBEDTLS_AES_DECRYPT, encLen, &ivOff,
                                       iv, hdr.encryptedFek.data(), dec.data())
            : -1;
        mbedtls_aes_free(&wrap);
        scrubMem(iv, sizeof(iv));
        scrubVec(fekek);
        if (cryptRc != 0) {
            scrubVec(dec);
            errOut = "failed decrypting eCryptFS Tag-3 session key";
            return false;
        }
        if (dec[0] != hdr.cipherCode) {
            scrubVec(dec);
            errOut = "wrong eCryptFS passphrase (Tag-3 decrypted cipher code mismatch)";
            return false;
        }
        if (encLen == 1u + keyLen + 2u) {
            uint16_t sum = 0;
            for (size_t i = 0; i < keyLen; ++i) sum = static_cast<uint16_t>(sum + dec[1u + i]);
            if (sum != rdBe16(dec.data() + 1u + keyLen)) {
                scrubVec(dec);
                errOut = "wrong eCryptFS passphrase (Tag-3 session key checksum mismatch)";
                return false;
            }
        }
        fekOut.assign(dec.begin() + 1, dec.begin() + static_cast<std::ptrdiff_t>(1u + keyLen));
        scrubVec(dec);
        return true;
    }

    if (encLen == cbcPaddedLen) {
        // Block-aligned AES-CBC (zero 16-byte IV) Tag-3 session key:
        // Plaintext = [1-byte cipher_code || FEK(keyLen) || padding/checksum].
        std::vector<uint8_t> dec(encLen, 0);
        mbedtls_aes_context wrap;
        mbedtls_aes_init(&wrap);
        const int setRc = mbedtls_aes_setkey_dec(&wrap, fekek.data(),
                                                 static_cast<unsigned int>(fekek.size() * 8u));
        uint8_t iv[16]{};
        const int cryptRc = (setRc == 0)
            ? mbedtls_aes_crypt_cbc(&wrap, MBEDTLS_AES_DECRYPT, encLen, iv,
                                    hdr.encryptedFek.data(), dec.data())
            : -1;
        mbedtls_aes_free(&wrap);
        scrubMem(iv, sizeof(iv));
        scrubVec(fekek);
        if (cryptRc != 0) {
            scrubVec(dec);
            errOut = "failed decrypting eCryptFS Tag-3 CBC session key";
            return false;
        }
        if (dec[0] != hdr.cipherCode) {
            scrubVec(dec);
            errOut = "wrong eCryptFS passphrase (Tag-3 decrypted cipher code mismatch)";
            return false;
        }
        const size_t tailOff = 1u + keyLen;
        const size_t tailLen = encLen - tailOff;
        bool tailOk = false;
        if (tailLen > 0) {
            // Option 1: all-zero padding
            bool allZero = true;
            for (size_t i = tailOff; i < encLen; ++i) {
                if (dec[i] != 0) { allZero = false; break; }
            }
            // Option 2: PKCS#7 padding
            bool pkcs7 = (tailLen <= 16u);
            for (size_t i = tailOff; pkcs7 && i < encLen; ++i) {
                if (dec[i] != static_cast<uint8_t>(tailLen)) pkcs7 = false;
            }
            // Option 3: 2-byte BE RFC 2440 checksum followed by zeros
            bool cksumTail = false;
            if (tailLen >= 2u) {
                uint16_t sum = 0;
                for (size_t i = 0; i < keyLen; ++i) sum = static_cast<uint16_t>(sum + dec[1u + i]);
                if (sum == rdBe16(dec.data() + tailOff)) {
                    cksumTail = true;
                    for (size_t i = tailOff + 2u; i < encLen; ++i) {
                        if (dec[i] != 0) { cksumTail = false; break; }
                    }
                }
            }
            tailOk = allZero || pkcs7 || cksumTail;
        }
        if (!tailOk) {
            scrubVec(dec);
            errOut = "wrong eCryptFS passphrase (Tag-3 session key integrity check failed)";
            return false;
        }
        fekOut.assign(dec.begin() + 1, dec.begin() + static_cast<std::ptrdiff_t>(1u + keyLen));
        scrubVec(dec);
        return true;
    }

    scrubVec(fekek);
    errOut = "unsupported eCryptFS Tag-3 encrypted session key length";
    return false;
}

// ---- Multi-directory ISO-9660 / Joliet tree + streaming eCryptFS VirtualVolume ----

std::vector<uint8_t> utf8ToUtf16Be(const std::string& s, size_t maxCodeUnits) {
    std::vector<uint8_t> out;
    size_t units = 0;
    size_t i = 0;
    while (i < s.size() && units < maxCodeUnits) {
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0;
        if (b0 < 0x80u) {
            cp = b0;
            ++i;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            i += 4;
            if (cp > 0xFFFFu) cp = '_'; // UCS-2 Joliet BMP clamp
        } else {
            cp = '_';
            ++i;
        }
        out.push_back(static_cast<uint8_t>((cp >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(cp & 0xFFu));
        ++units;
    }
    return out;
}

void putIsoDate7(uint8_t out[7], int64_t unixSec) {
    std::memset(out, 0, 7);
    if (unixSec <= 0) return;
    const std::time_t tt = static_cast<std::time_t>(unixSec);
    std::tm g{};
#ifdef _WIN32
    if (gmtime_s(&g, &tt) != 0) return;
#else
    if (!gmtime_r(&tt, &g)) return;
#endif
    out[0] = static_cast<uint8_t>(std::max<int>(0, std::min<int>(255, g.tm_year)));
    out[1] = static_cast<uint8_t>(g.tm_mon + 1);
    out[2] = static_cast<uint8_t>(g.tm_mday);
    out[3] = static_cast<uint8_t>(g.tm_hour);
    out[4] = static_cast<uint8_t>(g.tm_min);
    out[5] = static_cast<uint8_t>(g.tm_sec);
    out[6] = 0;
}

int64_t fileMtimeUnix(const std::filesystem::path& p) {
    std::error_code ec;
    const auto ft = std::filesystem::last_write_time(p, ec);
    if (ec) return 0;
    const auto sysNow = std::chrono::system_clock::now();
    const auto fileNow = std::filesystem::file_time_type::clock::now();
    const auto sysTp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
        ft - fileNow + sysNow);
    return std::chrono::duration_cast<std::chrono::seconds>(sysTp.time_since_epoch()).count();
}

struct BackingExtent {
    uint64_t isoOffset = 0;
    uint64_t plaintextSize = 0;
    uint32_t headerSize = static_cast<uint32_t>(kExtentSize);
    uint32_t extentSize = static_cast<uint32_t>(kExtentSize);
    std::string hostPath;
    uint8_t fek[32]{};
    uint8_t fekLen = 0;
    uint8_t rootIv[8]{};
};

struct DirNode {
    std::string name;
    std::map<std::string, std::unique_ptr<DirNode>> dirs;
    struct FileRef {
        std::string name;
        size_t fileIdx = 0;
        uint64_t sizeBytes = 0;
        int64_t mtime = 0;
        uint32_t startLba = 0;
    };
    std::vector<FileRef> files;
    uint32_t lba = 0;
    uint32_t byteSize = 0;
    std::vector<uint8_t> serialized;
};

void collectDirsPreorder(DirNode* node, std::vector<DirNode*>& out) {
    out.push_back(node);
    for (auto& kv : node->dirs) {
        collectDirsPreorder(kv.second.get(), out);
    }
}

uint32_t serializeDirJoliet(DirNode* d, uint32_t selfLba, uint32_t parentLba,
                            const std::map<const DirNode*, uint32_t>& dirLbas,
                            const std::map<const DirNode*, uint32_t>& dirSizes) {
    std::vector<uint8_t> buf;
    auto pushRec = [&](const uint8_t* id, uint8_t idLen, uint32_t lba, uint32_t len,
                       uint8_t flags, int64_t mtime) {
        const uint8_t pad = ((idLen % 2u) == 0u) ? 1u : 0u;
        const uint8_t recLen = static_cast<uint8_t>(33u + idLen + pad);
        const size_t inSec = buf.size() % kIsoSector;
        if (inSec + recLen > kIsoSector) {
            buf.resize(buf.size() + (kIsoSector - inSec), 0);
        }
        const size_t base = buf.size();
        buf.resize(base + recLen, 0);
        uint8_t* r = buf.data() + base;
        r[0] = recLen;
        wrBoth32(r + 2, lba);
        wrBoth32(r + 10, len);
        putIsoDate7(r + 18, mtime);
        r[25] = flags;
        wrBoth16(r + 28, 1u);
        r[32] = idLen;
        if (idLen > 0) std::memcpy(r + 33, id, idLen);
    };

    const uint8_t dotId = 0x00u;
    const uint8_t dotDotId = 0x01u;
    auto selfSzIt = dirSizes.find(d);
    const uint32_t selfSz = (selfSzIt != dirSizes.end()) ? selfSzIt->second : kIsoSector;
    pushRec(&dotId, 1, selfLba, selfSz, 0x02u, 0);
    pushRec(&dotDotId, 1, parentLba, kIsoSector, 0x02u, 0);

    for (const auto& kv : d->dirs) {
        const DirNode* child = kv.second.get();
        const auto id = utf8ToUtf16Be(child->name, 100);
        auto lbaIt = dirLbas.find(child);
        auto szIt = dirSizes.find(child);
        const uint32_t cLba = (lbaIt != dirLbas.end()) ? lbaIt->second : 0u;
        const uint32_t cSz = (szIt != dirSizes.end()) ? szIt->second : kIsoSector;
        pushRec(id.data(), static_cast<uint8_t>(id.size()), cLba, cSz, 0x02u, 0);
    }

    for (const auto& f : d->files) {
        const auto id = utf8ToUtf16Be(f.name + ";1", 102);
        if (f.sizeBytes <= kMaxIsoExtentBytes) {
            pushRec(id.data(), static_cast<uint8_t>(id.size()), f.startLba,
                    static_cast<uint32_t>(f.sizeBytes), 0x00u, f.mtime);
        } else {
            // ISO-9660 multi-extent records for files > 2 GiB (flag 0x80 on non-final extents).
            uint64_t rem = f.sizeBytes;
            uint32_t curLba = f.startLba;
            while (rem > 0) {
                const uint64_t chunk = std::min<uint64_t>(rem, kMaxIsoExtentBytes);
                const bool more = (rem > chunk);
                pushRec(id.data(), static_cast<uint8_t>(id.size()), curLba,
                        static_cast<uint32_t>(chunk), more ? 0x80u : 0x00u, f.mtime);
                curLba += static_cast<uint32_t>((chunk + kIsoSector - 1u) / kIsoSector);
                rem -= chunk;
            }
        }
    }

    if (buf.empty()) buf.resize(kIsoSector, 0);
    const size_t aligned = ((buf.size() + kIsoSector - 1u) / kIsoSector) * kIsoSector;
    buf.resize(aligned, 0);
    // Patch '.' size to exact finalized byte length.
    wrBoth32(buf.data() + 10, static_cast<uint32_t>(buf.size()));
    d->serialized = std::move(buf);
    return static_cast<uint32_t>(d->serialized.size());
}

// On-demand streaming eCryptFS virtual ISO-9660/Joliet volume:
// holds NO decrypted file contents in RAM and decrypts only requested 4 KiB extents.
class EcryptFsStreamingVolume final : public VirtualVolume {
public:
    EcryptFsStreamingVolume(std::vector<uint8_t> isoMeta,
                            std::vector<BackingExtent> extents,
                            uint64_t totalBytes)
        : isoMeta_(std::move(isoMeta)),
          extents_(std::move(extents)),
          totalBytes_(totalBytes) {}

    ~EcryptFsStreamingVolume() override {
        for (auto& ex : extents_) {
            scrubMem(ex.fek, sizeof(ex.fek));
            scrubMem(ex.rootIv, sizeof(ex.rootIv));
            ex.fekLen = 0;
        }
    }

    uint64_t capacity() const override { return totalBytes_; }
    std::string resumeKey() const override { return "ecryptfs-iso"; }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        if (length == 0 || offset >= totalBytes_) return {};
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(length, totalBytes_ - offset));
        std::vector<uint8_t> out(avail, 0);
        size_t pos = 0;

        while (pos < avail) {
            const uint64_t cur = static_cast<uint64_t>(offset) + pos;
            if (cur < isoMeta_.size()) {
                const size_t take = static_cast<size_t>(
                    std::min<uint64_t>(avail - pos, isoMeta_.size() - cur));
                std::memcpy(out.data() + pos, isoMeta_.data() + cur, take);
                pos += take;
                continue;
            }

            // Binary search the backing extent whose isoOffset <= cur.
            auto it = std::upper_bound(
                extents_.begin(), extents_.end(), cur,
                [](uint64_t v, const BackingExtent& e) { return v < e.isoOffset; });
            if (it == extents_.begin()) {
                const uint64_t gap = (it != extents_.end()) ? (it->isoOffset - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, gap));
                continue;
            }
            --it;

            const uint64_t rel = cur - it->isoOffset;
            if (rel >= it->plaintextSize) {
                auto nextIt = it + 1;
                const uint64_t nextStart = (nextIt != extents_.end()) ? nextIt->isoOffset : totalBytes_;
                const uint64_t skip = (nextStart > cur) ? (nextStart - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, skip));
                continue;
            }

            const size_t take = static_cast<size_t>(
                std::min<uint64_t>(avail - pos, it->plaintextSize - rel));
            const uint32_t extSize = it->extentSize ? it->extentSize : static_cast<uint32_t>(kExtentSize);

            std::ifstream f(utf8Path(it->hostPath), std::ios::binary);
            if (f.is_open() && (it->fekLen == 16u || it->fekLen == 24u || it->fekLen == 32u)) {
                mbedtls_aes_context aes;
                mbedtls_aes_init(&aes);
                if (mbedtls_aes_setkey_dec(&aes, it->fek,
                                           static_cast<unsigned int>(it->fekLen) * 8u) == 0) {
                    std::vector<uint8_t> ctBuf(extSize, 0);
                    std::vector<uint8_t> ptBuf(extSize, 0);
                    uint64_t done = 0;
                    while (done < take) {
                        const uint64_t filePos = rel + done;
                        const uint64_t extIdx = filePos / extSize;
                        const size_t inExt = static_cast<size_t>(filePos % extSize);
                        const size_t wantFromExt = static_cast<size_t>(
                            std::min<uint64_t>(take - done, extSize - inExt));

                        const uint64_t hostOff =
                            static_cast<uint64_t>(it->headerSize) + extIdx * extSize;
                        f.clear();
                        f.seekg(static_cast<std::streamoff>(hostOff), std::ios::beg);
                        f.read(reinterpret_cast<char*>(ctBuf.data()),
                               static_cast<std::streamsize>(extSize));
                        const size_t got = static_cast<size_t>(f.gcount());
                        if (got > 0) {
                            const size_t aligned = (got / 16u) * 16u;
                            if (aligned > 0) {
                                uint8_t iv[16]{};
                                deriveExtentIv(it->rootIv, extIdx, iv);
                                mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, aligned, iv,
                                                      ctBuf.data(), ptBuf.data());
                                scrubMem(iv, sizeof(iv));
                            }
                            if (got > aligned) {
                                std::memcpy(ptBuf.data() + aligned, ctBuf.data() + aligned,
                                            got - aligned);
                            }
                            if (inExt < got) {
                                const size_t copyN = std::min<size_t>(wantFromExt, got - inExt);
                                std::memcpy(out.data() + pos + done, ptBuf.data() + inExt, copyN);
                            }
                        }
                        done += wantFromExt;
                    }
                    scrubVec(ptBuf);
                    scrubVec(ctBuf);
                }
                mbedtls_aes_free(&aes);
            }
            pos += take;
        }
        return out;
    }

private:
    std::vector<uint8_t> isoMeta_;
    std::vector<BackingExtent> extents_;
    uint64_t totalBytes_ = 0;
};

} // namespace

void deriveRootIv(const uint8_t* fek, size_t fekLen, uint8_t rootIvOut[8]) {
    std::memset(rootIvOut, 0, 8);
    if (!fek || fekLen == 0) return;
    uint8_t md5Out[16]{};
    mbedtls_md5(fek, fekLen, md5Out);
    std::memcpy(rootIvOut, md5Out, 8);
    scrubMem(md5Out, sizeof(md5Out));
}

void computeKeySignature(const uint8_t* key, size_t keyLen, uint8_t sigOut[8]) {
    std::memset(sigOut, 0, 8);
    if (!key || keyLen == 0) return;
    uint8_t digest[64]{};
    mbedtls_sha512(key, keyLen, digest, 0);
    std::memcpy(sigOut, digest, 8);
    scrubMem(digest, sizeof(digest));
}

bool isEcryptFsFileHeader(const uint8_t* data, size_t len) {
    if (!data || len < 24u) return false;
    const uint32_t m1 = rdBe32(data + 8);
    const uint32_t m2 = rdBe32(data + 12);
    if ((m1 ^ m2) != kMarkerMagic) return false;
    const uint32_t flags = rdBe32(data + 16);
    if ((flags & kFlagEncrypted) == 0u) return false;
    const uint8_t ver = static_cast<uint8_t>(flags >> 24);
    if (ver != 0x00u && ver != 0x02u && ver != 0x03u) return false;
    if ((flags & 0x00FFF800u) != 0u) return false;
    return true;
}

bool isEcryptFsDirectory(const std::string& dirPath) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = [&]() -> fs::path {
        fs::path p = utf8Path(dirPath);
#ifdef _WIN32
        std::wstring ws = p.native();
        if (ws.size() >= 3 && ws[1] == L':' && ws.rfind(L"\\\\?\\", 0) != 0) {
            std::replace(ws.begin(), ws.end(), L'/', L'\\');
            p = fs::path(L"\\\\?\\" + ws);
        }
#endif
        return p;
    }();
    if (!fs::is_directory(root, ec)) return false;
    size_t checked = 0;
    for (const auto& entry : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec)) {
        if (++checked > 256u) break;
        const std::string fname = entry.path().filename().u8string();
        if (fname.rfind(kFnekPrefix, 0) == 0) return true;
        if (entry.is_regular_file(ec)) {
            std::ifstream f(entry.path(), std::ios::binary);
            uint8_t hdr[24]{};
            if (f.read(reinterpret_cast<char*>(hdr), sizeof(hdr)) &&
                isEcryptFsFileHeader(hdr, sizeof(hdr))) {
                return true;
            }
        }
    }
    return false;
}

bool parseFileHeader(const uint8_t* data, size_t len, FileHeader& out) {
    out = FileHeader{};
    if (!isEcryptFsFileHeader(data, len) || len < 32u) return false;

    out.plaintextSize = rdBe64(data);
    out.flags = rdBe32(data + 16);
    out.fileVersion = static_cast<uint8_t>(out.flags >> 24);
    out.extentSize = static_cast<uint32_t>(kExtentSize);
    out.headerSize = static_cast<uint32_t>(kExtentSize);

    // Offset 20: either kernel v3 header_metadata (be32 extent_size + be16 num_header_extents)
    // or directly the RFC 2440 packet list (Tag-3 = 0x8C, Tag-11 = 0xED, Tag-1 = 0x85).
    size_t pos = 20u;
    const uint8_t b20 = data[20];
    const bool startsWithTag = (b20 == kTag3Packet || b20 == kTag11Packet || b20 == kTag1Packet);
    if (!startsWithTag) {
        if (len < 27u) return false;
        const uint32_t extSz = rdBe32(data + 20);
        const uint16_t numHdrExt = rdBe16(data + 24);
        const bool pow2Ext = (extSz >= 4096u && extSz <= 65536u && (extSz & (extSz - 1u)) == 0u);
        if (!pow2Ext || numHdrExt < 1u || numHdrExt > 16u) return false;
        out.extentSize = extSz;
        out.headerSize = extSz * numHdrExt;
        pos = 26u;
    }

    const size_t scanEnd = std::min<size_t>(len, out.headerSize);
    while (pos < scanEnd) {
        const uint8_t tag = data[pos];
        if (tag == 0x00u) break; // Zero padding terminates packet list

        size_t bodyLen = 0;
        size_t lenBytes = 0;
        if (!parseRfc2440Length(data + pos + 1u, scanEnd - pos - 1u, bodyLen, lenBytes)) {
            break;
        }
        const size_t bodyStart = pos + 1u + lenBytes;
        if (bodyStart + bodyLen > scanEnd) break;
        const uint8_t* body = data + bodyStart;
        pos = bodyStart + bodyLen;

        if (tag == kTag3Packet) {
            if (bodyLen < 4u) continue;
            const uint8_t ver = body[0];
            const uint8_t cipher = body[1];
            const uint8_t s2kType = body[2];
            const uint8_t hashAlg = body[3];
            if (ver != 0x04u || cipherKeyBytes(cipher) == 0u) continue;
            if (s2kType != 0x00u && s2kType != 0x01u && s2kType != 0x03u) continue;

            size_t keyOff = 4u;
            uint8_t salt[8]{};
            uint8_t countOctet = 0x60u;
            if (s2kType == 0x01u) {
                if (bodyLen < 12u) continue;
                std::memcpy(salt, body + 4, 8);
                keyOff = 12u;
            } else if (s2kType == 0x03u) {
                if (bodyLen < 13u) continue;
                std::memcpy(salt, body + 4, 8);
                countOctet = body[12];
                keyOff = 13u;
            }
            const size_t keyBytes = cipherKeyBytes(cipher);
            const size_t encKeyLen = bodyLen - keyOff;
            const size_t cbcLen = ((1u + keyBytes + 15u) / 16u) * 16u;
            const bool validKeyLen = (encKeyLen == 0u) ||
                                     (encKeyLen == 1u + keyBytes) ||
                                     (encKeyLen == 1u + keyBytes + 2u) ||
                                     (encKeyLen == cbcLen);
            if (!validKeyLen) continue;

            out.cipherCode = cipher;
            out.s2kType = s2kType;
            out.s2kHashAlg = hashAlg;
            out.s2kCountOctet = countOctet;
            std::memcpy(out.salt, salt, 8);
            out.encryptedFek.assign(body + keyOff, body + bodyLen);
            out.hasTag3 = true;
        } else if (tag == kTag11Packet) {
            // Tag-11 Literal Data Packet: format(1) + fnameLen(1) + fname + timestamp(4) + literal
            if (bodyLen < 6u) continue;
            const uint8_t fnLen = body[1];
            const size_t litOff = 2u + fnLen + 4u;
            if (litOff >= bodyLen) continue;
            const size_t litLen = bodyLen - litOff;
            if (litLen == 8u) {
                std::memcpy(out.tag11Signature, body + litOff, 8);
                out.hasTag11 = true;
            } else if (litLen == 16u) {
                std::string hexSig(reinterpret_cast<const char*>(body + litOff), 16u);
                std::vector<uint8_t> rawSig;
                if (parseHexBytes(hexSig, rawSig) && rawSig.size() == 8u) {
                    std::memcpy(out.tag11Signature, rawSig.data(), 8);
                    out.hasTag11 = true;
                }
            }
        } else if (tag == kTag1Packet) {
            // Tag-1 Public-Key Encrypted Session Key Packet: ver(1) + keySig(8) + pkAlgo(1) + MPI
            if (bodyLen < 11u || body[0] != 0x03u) continue;
            std::memcpy(out.tag1KeySig, body + 1, 8);
            out.tag1PubkeyAlgo = body[9];
            out.tag1EncryptedFek.assign(body + 10, body + bodyLen);
            out.hasTag1 = true;
        }
    }

    return out.hasTag3 || out.hasTag1;
}

bool deriveFekek(const std::string& passphrase, const uint8_t salt[8],
                 size_t keyBytes, std::vector<uint8_t>& keyOut, uint32_t rounds) {
    scrubVec(keyOut);
    if (passphrase.empty() || !salt || (keyBytes != 16u && keyBytes != 24u && keyBytes != 32u)) {
        return false;
    }
    if (parseHexKey(passphrase, keyOut)) {
        if (keyOut.size() >= keyBytes) {
            keyOut.resize(keyBytes);
            return true;
        }
        scrubVec(keyOut);
    }
    if (rounds == 0u) rounds = kDefaultKdfRounds;

    // Linux ecryptfs-utils / kernel iterated salted SHA-512 KDF:
    // H_0 = SHA512(salt[8] || passphrase); H_i = SHA512(H_{i-1})
    std::vector<uint8_t> init(8u + passphrase.size());
    std::memcpy(init.data(), salt, 8);
    std::memcpy(init.data() + 8, passphrase.data(), passphrase.size());
    uint8_t digest[64]{};
    mbedtls_sha512(init.data(), init.size(), digest, 0);
    scrubVec(init);
    for (uint32_t i = 1; i < rounds; ++i) {
        mbedtls_sha512(digest, sizeof(digest), digest, 0);
    }
    keyOut.assign(digest, digest + keyBytes);
    scrubMem(digest, sizeof(digest));
    return true;
}

bool decryptFilename(const std::string& encName, const uint8_t* fnek, size_t fnekLen,
                     std::string& plainNameOut, const uint8_t* expectedSig) {
    plainNameOut.clear();
    const size_t prefLen = std::strlen(kFnekPrefix);
    if (encName.size() <= prefLen || encName.compare(0, prefLen, kFnekPrefix) != 0) return false;
    const uint8_t expectedCipher = keyBytesToCipherCode(fnekLen);
    if (!fnek || expectedCipher == 0u) return false;

    std::vector<uint8_t> raw;
    if (!decodeEcryptFsFilenameBase64(encName.substr(prefLen), raw)) return false;

    // Must be a valid Tag-70 packet (0x70 + RFC 2440 length + body).
    if (raw.size() < 27u || raw[0] != kTag70Packet) return false;
    size_t bodyLen = 0;
    size_t lenBytes = 0;
    if (!parseRfc2440Length(raw.data() + 1u, raw.size() - 1u, bodyLen, lenBytes)) return false;
    const size_t bodyStart = 1u + lenBytes;
    if (bodyStart + bodyLen != raw.size()) return false;
    const uint8_t* body = raw.data() + bodyStart;

    // Tag-70 body:
    //   Standard versioned layout: version(0x04) + fnekSig(8B) + cipher(1B) + AES-CBC blocks(16*N)
    //   Compact kernel layout:     fnekSig(8B) + cipher(1B) + AES-CBC blocks(16*N)
    const uint8_t* pktSig = nullptr;
    uint8_t pktCipher = 0;
    size_t ctOff = 0;
    if (bodyLen >= 26u && body[0] == 0x04u && ((bodyLen - 10u) % 16u) == 0u) {
        pktSig = body + 1;
        pktCipher = body[9];
        ctOff = 10u;
    } else if (bodyLen >= 25u && ((bodyLen - 9u) % 16u) == 0u) {
        pktSig = body;
        pktCipher = body[8];
        ctOff = 9u;
    } else {
        return false;
    }

    if (pktCipher != expectedCipher) return false;

    // Verify 8-byte FNEK signature.
    uint8_t computedSig[8]{};
    if (expectedSig) {
        std::memcpy(computedSig, expectedSig, 8);
    } else {
        computeKeySignature(fnek, fnekLen, computedSig);
    }
    const bool sigOk = (std::memcmp(pktSig, computedSig, 8) == 0);
    scrubMem(computedSig, sizeof(computedSig));
    if (!sigOk) return false;

    const size_t ctLen = bodyLen - ctOff;
    if (ctLen == 0u || (ctLen % 16u) != 0u) return false;

    // Real Linux kernel Tag-70 decryption: AES-CBC with zero 16-byte IV.
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_dec(&aes, fnek, static_cast<unsigned int>(fnekLen * 8u)) != 0) {
        mbedtls_aes_free(&aes);
        return false;
    }
    uint8_t iv[16]{};
    std::vector<uint8_t> dec(ctLen, 0);
    const int rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ctLen, iv,
                                         body + ctOff, dec.data());
    mbedtls_aes_free(&aes);
    scrubMem(iv, sizeof(iv));
    if (rc != 0) {
        scrubVec(dec);
        return false;
    }

    // Linux kernel fs/ecryptfs/keystore.c block_aligned_filename format:
    //   [non-zero random prefix (>= 1 byte)] [0x00 delimiter] [plaintext filename]
    // Find the first 0x00 byte delimiter; everything after it is the filename.
    size_t delim = dec.size();
    for (size_t i = 0; i < dec.size(); ++i) {
        if (dec[i] == 0x00u) {
            delim = i;
            break;
        }
    }
    if (delim < 16u || delim + 1u >= dec.size()) {
        scrubVec(dec);
        return false;
    }
    const size_t nameStart = delim + 1u;
    const size_t nameLen = dec.size() - nameStart;
    // Validate printable, path-safe, structurally valid UTF-8 filename bytes.
    for (size_t i = nameStart; i < dec.size();) {
        const uint8_t b0 = dec[i];
        if (b0 < 0x20u || b0 == 0x7Fu || b0 == '/' || b0 == '\\') {
            scrubVec(dec);
            return false;
        }
        if (b0 < 0x80u) {
            ++i;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1u >= dec.size() || (dec[i + 1u] & 0xC0u) != 0x80u) {
                scrubVec(dec);
                return false;
            }
            i += 2u;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2u >= dec.size() ||
                (dec[i + 1u] & 0xC0u) != 0x80u || (dec[i + 2u] & 0xC0u) != 0x80u ||
                (b0 == 0xE0u && dec[i + 1u] < 0xA0u) || (b0 == 0xEDu && dec[i + 1u] >= 0xA0u)) {
                scrubVec(dec);
                return false;
            }
            i += 3u;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3u >= dec.size() ||
                (dec[i + 1u] & 0xC0u) != 0x80u || (dec[i + 2u] & 0xC0u) != 0x80u ||
                (dec[i + 3u] & 0xC0u) != 0x80u ||
                (b0 == 0xF0u && dec[i + 1u] < 0x90u) || (b0 == 0xF4u && dec[i + 1u] >= 0x90u)) {
                scrubVec(dec);
                return false;
            }
            i += 4u;
        } else {
            scrubVec(dec);
            return false;
        }
    }
    plainNameOut.assign(reinterpret_cast<const char*>(dec.data() + nameStart), nameLen);
    scrubVec(dec);
    return true;
}

bool encodeTag70Filename(const std::string& plainName, const uint8_t* fnek, size_t fnekLen,
                         std::string& encNameOut, const uint8_t* sigOverride) {
    encNameOut.clear();
    const uint8_t cipher = keyBytesToCipherCode(fnekLen);
    if (plainName.empty() || !fnek || cipher == 0u) return false;
    for (unsigned char c : plainName) {
        if (c < 0x20u || c == 0x7Fu || c == '/' || c == '\\') return false;
    }

    // Kernel block_aligned_filename: at least 16 non-zero prefix bytes + 0x00 + plainName,
    // aligned up to a 16-byte AES block multiple.
    const size_t minTotal = 16u + 1u + plainName.size();
    const size_t alignedLen = ((minTotal + 15u) / 16u) * 16u;
    const size_t prefixLen = alignedLen - plainName.size() - 1u;

    std::vector<uint8_t> pt(alignedLen, 0);
    // Deterministic non-zero prefix derived from MD5(plainName || fnek) so tests are reproducible.
    uint8_t seed[16]{};
    {
        std::vector<uint8_t> sIn(plainName.begin(), plainName.end());
        sIn.insert(sIn.end(), fnek, fnek + fnekLen);
        mbedtls_md5(sIn.data(), sIn.size(), seed);
        scrubVec(sIn);
    }
    for (size_t i = 0; i < prefixLen; ++i) {
        uint8_t b = static_cast<uint8_t>(seed[i % 16u] ^ static_cast<uint8_t>(0xA5u + i));
        if (b == 0x00u) b = 0x01u;
        pt[i] = b;
    }
    scrubMem(seed, sizeof(seed));
    pt[prefixLen] = 0x00u;
    std::memcpy(pt.data() + prefixLen + 1u, plainName.data(), plainName.size());

    std::vector<uint8_t> ct(alignedLen, 0);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_enc(&aes, fnek, static_cast<unsigned int>(fnekLen * 8u)) != 0) {
        mbedtls_aes_free(&aes);
        scrubVec(pt);
        return false;
    }
    uint8_t iv[16]{};
    const int rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, alignedLen, iv,
                                         pt.data(), ct.data());
    mbedtls_aes_free(&aes);
    scrubMem(iv, sizeof(iv));
    scrubVec(pt);
    if (rc != 0) return false;

    uint8_t sig[8]{};
    if (sigOverride) std::memcpy(sig, sigOverride, 8);
    else computeKeySignature(fnek, fnekLen, sig);

    // Tag-70 packet: 0x70 + RFC2440 length + ver(0x04) + sig(8) + cipher(1) + ct
    const size_t bodyLen = 1u + 8u + 1u + ct.size();
    std::vector<uint8_t> pkt;
    pkt.reserve(4u + bodyLen);
    pkt.push_back(kTag70Packet);
    appendRfc2440Length(pkt, bodyLen);
    pkt.push_back(0x04u);
    pkt.insert(pkt.end(), sig, sig + 8);
    pkt.push_back(cipher);
    pkt.insert(pkt.end(), ct.begin(), ct.end());
    scrubMem(sig, sizeof(sig));

    encNameOut = std::string(kFnekPrefix) + encodeEcryptFsFilenameBase64(pkt.data(), pkt.size());
    return true;
}

bool decryptFileBuffer(const uint8_t* encData, size_t encLen,
                       const std::string& secret, std::vector<uint8_t>& plainOut,
                       std::string& errOut, uint32_t kdfRounds) {
    plainOut.clear();
    FileHeader hdr;
    if (!parseFileHeader(encData, encLen, hdr)) {
        errOut = "not a valid eCryptFS file header";
        return false;
    }
    if (encLen < hdr.headerSize) {
        errOut = "eCryptFS file truncated inside header";
        return false;
    }

    std::vector<uint8_t> fek;
    if (!unwrapFekFromHeader(hdr, secret, kdfRounds, fek, errOut)) {
        return false;
    }

    // Kernel spec: root_iv = MD5(FEK)[0..7].
    uint8_t rootIv[8]{};
    deriveRootIv(fek.data(), fek.size(), rootIv);

    const size_t bodyLen = encLen - hdr.headerSize;
    if (hdr.plaintextSize > bodyLen) {
        scrubVec(fek);
        scrubMem(rootIv, sizeof(rootIv));
        errOut = "eCryptFS plaintext size exceeds encrypted body";
        return false;
    }

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_dec(&aes, fek.data(), static_cast<unsigned int>(fek.size() * 8u)) != 0) {
        mbedtls_aes_free(&aes);
        scrubVec(fek);
        scrubMem(rootIv, sizeof(rootIv));
        errOut = "failed setting eCryptFS file key";
        return false;
    }

    const size_t extSize = hdr.extentSize ? static_cast<size_t>(hdr.extentSize) : kExtentSize;
    std::vector<uint8_t> decrypted(bodyLen, 0);
    const size_t numExtents = (bodyLen + extSize - 1u) / extSize;
    for (size_t e = 0; e < numExtents; ++e) {
        const size_t off = e * extSize;
        const size_t chunk = std::min<size_t>(extSize, bodyLen - off);
        const size_t aligned = (chunk / 16u) * 16u;
        if (aligned > 0u) {
            uint8_t iv[16]{};
            deriveExtentIv(rootIv, static_cast<uint64_t>(e), iv);
            mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, aligned, iv,
                                  encData + hdr.headerSize + off, decrypted.data() + off);
            scrubMem(iv, sizeof(iv));
        }
        if (chunk > aligned) {
            std::memcpy(decrypted.data() + off + aligned,
                        encData + hdr.headerSize + off + aligned, chunk - aligned);
        }
    }

    mbedtls_aes_free(&aes);
    scrubVec(fek);
    scrubMem(rootIv, sizeof(rootIv));

    decrypted.resize(static_cast<size_t>(hdr.plaintextSize));
    plainOut = std::move(decrypted);
    return true;
}

std::shared_ptr<VirtualVolume> assembleEcryptFsVolume(const std::string& dirPath,
                                                      const std::string& secret,
                                                      std::string& errOut,
                                                      uint32_t kdfRounds) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = [&]() -> fs::path {
        fs::path p = utf8Path(dirPath);
#ifdef _WIN32
        std::wstring ws = p.native();
        if (ws.size() >= 3 && ws[1] == L':' && ws.rfind(L"\\\\?\\", 0) != 0) {
            std::replace(ws.begin(), ws.end(), L'/', L'\\');
            p = fs::path(L"\\\\?\\" + ws);
        }
#endif
        return p;
    }();
    if (!fs::is_directory(root, ec)) {
        errOut = "eCryptFS directory does not exist";
        return nullptr;
    }
    if (secret.empty()) {
        errOut = "eCryptFS unlock requires a mount passphrase or hex key";
        return nullptr;
    }

    // Standard ecryptfs-utils default salt for mount FNEK derivation (16B & 32B candidates).
    const uint8_t defaultSalt[8] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    std::vector<std::vector<uint8_t>> fnekCandidates;
    {
        std::vector<uint8_t> k16, k32;
        if (deriveFekek(secret, defaultSalt, 16u, k16, kdfRounds)) fnekCandidates.push_back(std::move(k16));
        if (deriveFekek(secret, defaultSalt, 32u, k32, kdfRounds)) fnekCandidates.push_back(std::move(k32));
    }

    auto tryDecryptComponent = [&](const std::string& comp,
                                   const std::vector<uint8_t>* fileFekek) -> std::string {
        if (comp.rfind(kFnekPrefix, 0) != 0) return comp;
        std::string plain;
        for (const auto& cand : fnekCandidates) {
            if (!cand.empty() && decryptFilename(comp, cand.data(), cand.size(), plain)) {
                return plain;
            }
        }
        if (fileFekek && !fileFekek->empty() &&
            decryptFilename(comp, fileFekek->data(), fileFekek->size(), plain)) {
            return plain;
        }
        return comp;
    };

    struct ScannedFile {
        std::string virtualRelPath;
        BackingExtent extent;
        int64_t mtime = 0;
    };
    std::vector<ScannedFile> scanned;
    size_t candidateHeaders = 0;

    for (const auto& entry : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        const uint64_t fileSize = entry.file_size(ec);
        if (ec || fileSize < 32u) continue;

        // Read ONLY the header region (<= 8192 bytes) — never load whole file contents into RAM.
        const size_t hdrReadWant = static_cast<size_t>(std::min<uint64_t>(fileSize, 8192ull));
        std::vector<uint8_t> hdrBuf(hdrReadWant, 0);
        {
            std::ifstream f(entry.path(), std::ios::binary);
            if (!f.is_open()) continue;
            f.read(reinterpret_cast<char*>(hdrBuf.data()), static_cast<std::streamsize>(hdrReadWant));
            const size_t got = static_cast<size_t>(f.gcount());
            if (got < 32u) continue;
            hdrBuf.resize(got);
        }

        FileHeader hdr;
        if (!parseFileHeader(hdrBuf.data(), hdrBuf.size(), hdr)) continue;
        if (fileSize < hdr.headerSize) continue;
        if (hdr.plaintextSize > fileSize - hdr.headerSize) continue;
        ++candidateHeaders;

        std::vector<uint8_t> fek;
        std::string unwrapErr;
        if (!unwrapFekFromHeader(hdr, secret, kdfRounds, fek, unwrapErr)) {
            continue;
        }

        // Optional file-salt FEKEK for filename decryption when FNEK used the file's salt.
        std::vector<uint8_t> fileFekek;
        deriveFekek(secret, hdr.salt, cipherKeyBytes(hdr.cipherCode), fileFekek, kdfRounds);

        // Preserve full subdirectory hierarchy, decrypting every encrypted directory & filename component.
        const fs::path rel = fs::relative(entry.path(), root, ec);
        if (ec || rel.empty()) {
            scrubVec(fek);
            scrubVec(fileFekek);
            continue;
        }
        std::string virtualPath;
        for (const auto& part : rel) {
            const std::string rawSeg = part.u8string();
            if (rawSeg.empty() || rawSeg == "." || rawSeg == "..") continue;
            const std::string decSeg = tryDecryptComponent(rawSeg, &fileFekek);
            if (!virtualPath.empty()) virtualPath.push_back('/');
            virtualPath += decSeg;
        }
        scrubVec(fileFekek);
        if (virtualPath.empty()) {
            scrubVec(fek);
            continue;
        }

        ScannedFile sf;
        sf.virtualRelPath = std::move(virtualPath);
        sf.mtime = fileMtimeUnix(entry.path());
        sf.extent.plaintextSize = hdr.plaintextSize;
        sf.extent.headerSize = hdr.headerSize;
        sf.extent.extentSize = hdr.extentSize;
        sf.extent.hostPath = pathToUtf8(entry.path());
        sf.extent.fekLen = static_cast<uint8_t>(fek.size());
        std::memcpy(sf.extent.fek, fek.data(), fek.size());
        deriveRootIv(fek.data(), fek.size(), sf.extent.rootIv);
        scrubVec(fek);

        scanned.push_back(std::move(sf));
    }

    for (auto& c : fnekCandidates) scrubVec(c);
    fnekCandidates.clear();

    if (scanned.empty()) {
        errOut = (candidateHeaders > 0)
            ? "wrong eCryptFS passphrase or key (failed to unwrap any file)"
            : "no decryptable eCryptFS files found in directory";
        return nullptr;
    }

    // Build nested directory tree from decrypted relative paths.
    auto rootDir = std::make_unique<DirNode>();
    rootDir->name = "";
    for (size_t idx = 0; idx < scanned.size(); ++idx) {
        const std::string& vp = scanned[idx].virtualRelPath;
        DirNode* cur = rootDir.get();
        size_t pos = 0;
        while (true) {
            const size_t sl = vp.find('/', pos);
            if (sl == std::string::npos) {
                std::string fname = vp.substr(pos);
                if (!fname.empty()) {
                    DirNode::FileRef ref;
                    ref.name = std::move(fname);
                    ref.fileIdx = idx;
                    ref.sizeBytes = scanned[idx].extent.plaintextSize;
                    ref.mtime = scanned[idx].mtime;
                    cur->files.push_back(std::move(ref));
                }
                break;
            }
            const std::string seg = vp.substr(pos, sl - pos);
            pos = sl + 1u;
            if (seg.empty() || seg == "." || seg == "..") continue;
            auto& child = cur->dirs[seg];
            if (!child) {
                child = std::make_unique<DirNode>();
                child->name = seg;
            }
            cur = child.get();
        }
    }

    std::vector<DirNode*> allDirs;
    collectDirsPreorder(rootDir.get(), allDirs);

    // Pass 1: measure directory byte sizes to assign exact LBAs.
    // Sectors 0..15: system area, 16: PVD, 17: Joliet SVD, 18: VDT, 19+: directories, then extents.
    std::map<const DirNode*, uint32_t> dirLbas;
    std::map<const DirNode*, uint32_t> dirSizes;
    uint32_t nextLba = 19u;
    for (DirNode* d : allDirs) {
        const uint32_t sz = serializeDirJoliet(d, 0, 0, dirLbas, dirSizes);
        dirLbas[d] = nextLba;
        dirSizes[d] = sz;
        d->lba = nextLba;
        d->byteSize = sz;
        nextLba += (sz + kIsoSector - 1u) / kIsoSector;
    }

    // Assign file payload LBAs sequentially after all directory sectors.
    std::vector<BackingExtent> extents;
    extents.reserve(scanned.size());
    for (DirNode* d : allDirs) {
        for (auto& f : d->files) {
            f.startLba = nextLba;
            if (f.sizeBytes == 0u) continue;
            BackingExtent ex = scanned[f.fileIdx].extent;
            ex.isoOffset = static_cast<uint64_t>(nextLba) * kIsoSector;
            extents.push_back(std::move(ex));
            const uint64_t secs = (f.sizeBytes + kIsoSector - 1u) / kIsoSector;
            nextLba += static_cast<uint32_t>(secs);
        }
    }
    // Scrub temporary copies of FEK in scanned.
    for (auto& sf : scanned) {
        scrubMem(sf.extent.fek, sizeof(sf.extent.fek));
        scrubMem(sf.extent.rootIv, sizeof(sf.extent.rootIv));
    }

    // Pass 2: finalize directory sectors with real child & parent LBAs.
    std::map<const DirNode*, uint32_t> parentLbaMap;
    parentLbaMap[rootDir.get()] = rootDir->lba;
    for (DirNode* d : allDirs) {
        for (const auto& kv : d->dirs) parentLbaMap[kv.second.get()] = d->lba;
    }
    const uint32_t metaSectors = allDirs.back()->lba + (allDirs.back()->byteSize / kIsoSector);
    std::vector<uint8_t> meta(static_cast<size_t>(metaSectors) * kIsoSector, 0);

    auto fillDescriptor = [&](uint8_t* desc, uint8_t type, bool joliet) {
        desc[0] = type;
        std::memcpy(desc + 1, "CD001", 5);
        desc[6] = 1;
        std::memset(desc + 8, ' ', 64);
        if (joliet) {
            const auto vbe = utf8ToUtf16Be("ECRYPTFS", 16);
            std::memset(desc + 40, 0, 32);
            if (!vbe.empty()) std::memcpy(desc + 40, vbe.data(), std::min<size_t>(vbe.size(), 32u));
            desc[88] = 0x25;
            desc[89] = 0x2F;
            desc[90] = 0x45; // Joliet UCS-2 Level 3
        } else {
            std::memcpy(desc + 40, "ECRYPTFS", 8);
        }
        wrBoth32(desc + 80, nextLba);
        wrBoth16(desc + 120, 1u);
        wrBoth16(desc + 124, 1u);
        wrBoth16(desc + 128, static_cast<uint16_t>(kIsoSector));
        uint8_t* rr = desc + 156;
        rr[0] = 34;
        wrBoth32(rr + 2, rootDir->lba);
        wrBoth32(rr + 10, rootDir->byteSize);
        putIsoDate7(rr + 18, 0);
        rr[25] = 0x02u;
        wrBoth16(rr + 28, 1u);
        rr[32] = 1;
        rr[33] = 0x00u;
        desc[881] = 1;
    };
    fillDescriptor(meta.data() + 16u * kIsoSector, 1u, false);
    fillDescriptor(meta.data() + 17u * kIsoSector, 2u, true);
    uint8_t* vdt = meta.data() + 18u * kIsoSector;
    vdt[0] = 0xFFu;
    std::memcpy(vdt + 1, "CD001", 5);
    vdt[6] = 1u;

    for (DirNode* d : allDirs) {
        serializeDirJoliet(d, d->lba, parentLbaMap[d], dirLbas, dirSizes);
        std::memcpy(meta.data() + static_cast<size_t>(d->lba) * kIsoSector,
                    d->serialized.data(), d->serialized.size());
    }

    const uint64_t totalCap = static_cast<uint64_t>(nextLba) * kIsoSector;
    return std::make_shared<EcryptFsStreamingVolume>(std::move(meta), std::move(extents), totalCap);
}

} // namespace ecryptfs
} // namespace byteback
