#include "crypto/ecryptfs.h"

#include "byteback_io.h"
#include "recovery/path_util.h"

#include <mbedtls/aes.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha512.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>

namespace byteback {
namespace ecryptfs {

namespace {

uint64_t rdLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}
uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}
void wrLe16(uint8_t* p, uint16_t v) { p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF; }
void wrBe16(uint8_t* p, uint16_t v) { p[0] = (v >> 8) & 0xFF; p[1] = v & 0xFF; }
void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
void wrBe32(uint8_t* p, uint32_t v) {
    p[0] = (v >> 24) & 0xFF; p[1] = (v >> 16) & 0xFF;
    p[2] = (v >> 8) & 0xFF; p[3] = v & 0xFF;
}
void wrBoth16(uint8_t* p, uint16_t v) { wrLe16(p, v); wrBe16(p + 2, v); }
void wrBoth32(uint8_t* p, uint32_t v) { wrLe32(p, v); wrBe32(p + 4, v); }

void scrubBytes(std::vector<uint8_t>& v) {
    if (!v.empty()) {
        volatile uint8_t* p = v.data();
        for (size_t i = 0; i < v.size(); ++i) p[i] = 0;
        v.clear();
    }
}

bool parseHexKey(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() != 32 && s.size() != 48 && s.size() != 64) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        int hi = nib(s[i]), lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) { out.clear(); return false; }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

// Linux eCryptFS portable filename encoding (6-bit alphabet from fs/ecryptfs/crypto.c)
int ecryptfsBase64Val(char c) {
    static const char kAlpha[65] =
        "-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    for (int i = 0; i < 64; ++i) {
        if (kAlpha[i] == c) return i;
    }
    return -1;
}

bool decodeEcryptFsFilenameBase64(const std::string& in, std::vector<uint8_t>& out) {
    out.clear();
    uint32_t bits = 0;
    int bitCount = 0;
    for (char c : in) {
        const int v = ecryptfsBase64Val(c);
        if (v < 0) return false;
        bits = (bits << 6) | static_cast<uint32_t>(v);
        bitCount += 6;
        if (bitCount >= 8) {
            bitCount -= 8;
            out.push_back(static_cast<uint8_t>((bits >> bitCount) & 0xFF));
        }
    }
    return !out.empty();
}

size_t cipherKeyBytes(uint8_t code) {
    if (code == 7) return 16;
    if (code == 8) return 24;
    if (code == 9) return 32;
    return 16;
}

void deriveExtentIv(const uint8_t rootIv[8], uint64_t extentIndex, uint8_t ivOut[16]) {
    uint8_t buf[16]{};
    std::memcpy(buf, rootIv, 8);
    wrLe64(buf + 8, extentIndex);
    mbedtls_md5(buf, sizeof(buf), ivOut);
}

// Virtual ISO-9660/Joliet volume exposing decrypted eCryptFS directory files.
class EcryptFsIsoVolume final : public VirtualVolume {
public:
    struct FileEntry {
        std::string relPath;
        std::vector<uint8_t> plainBytes;
        uint32_t startLba = 0;
    };

    EcryptFsIsoVolume(std::vector<uint8_t> isoMeta, std::vector<FileEntry> files, uint64_t totalBytes)
        : isoMeta_(std::move(isoMeta)), files_(std::move(files)), totalBytes_(totalBytes) {}

    uint64_t capacity() const override { return totalBytes_; }
    std::string resumeKey() const override { return "ecryptfs-iso"; }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        if (length == 0 || offset >= totalBytes_) return {};
        const size_t want = static_cast<size_t>(std::min<uint64_t>(length, totalBytes_ - offset));
        std::vector<uint8_t> out(want, 0);
        if (offset < isoMeta_.size()) {
            const size_t n = std::min<size_t>(want, isoMeta_.size() - offset);
            std::memcpy(out.data(), isoMeta_.data() + offset, n);
        }
        for (const auto& fe : files_) {
            const uint64_t fStart = static_cast<uint64_t>(fe.startLba) * 2048ull;
            const uint64_t fEnd = fStart + fe.plainBytes.size();
            const uint64_t rStart = offset;
            const uint64_t rEnd = rStart + want;
            if (rEnd <= fStart || rStart >= fEnd) continue;
            const uint64_t lo = std::max<uint64_t>(rStart, fStart);
            const uint64_t hi = std::min<uint64_t>(rEnd, fEnd);
            std::memcpy(out.data() + static_cast<size_t>(lo - rStart),
                        fe.plainBytes.data() + static_cast<size_t>(lo - fStart),
                        static_cast<size_t>(hi - lo));
        }
        return out;
    }

private:
    std::vector<uint8_t> isoMeta_;
    std::vector<FileEntry> files_;
    uint64_t totalBytes_ = 0;
};

} // namespace

bool isEcryptFsFileHeader(const uint8_t* data, size_t len) {
    if (!data || len < 24) return false;
    const uint32_t mBe = rdBe32(data + 8);
    const uint32_t mLe = rdLe32(data + 8);
    const uint32_t m2Be = rdBe32(data + 12);
    const uint32_t m2Le = rdLe32(data + 12);
    return mBe == kMarkerMagic || mLe == kMarkerMagic ||
           m2Be == kMarkerMagic || m2Le == kMarkerMagic;
}

bool isEcryptFsDirectory(const std::string& dirPath) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = utf8Path(dirPath);
    if (!fs::is_directory(root, ec)) return false;
    size_t checked = 0;
    for (const auto& entry : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec)) {
        if (++checked > 256) break;
        const std::string fname = entry.path().filename().u8string();
        if (fname.rfind(kFnekPrefix, 0) == 0) return true;
        if (entry.is_regular_file(ec)) {
            std::ifstream f(entry.path(), std::ios::binary);
            uint8_t hdr[24]{};
            if (f.read(reinterpret_cast<char*>(hdr), sizeof(hdr)) && isEcryptFsFileHeader(hdr, sizeof(hdr))) {
                return true;
            }
        }
    }
    return false;
}

bool parseFileHeader(const uint8_t* data, size_t len, FileHeader& out) {
    out = FileHeader{};
    if (!isEcryptFsFileHeader(data, len) || len < 64) return false;
    out.plaintextSize = rdLe64(data);
    // Header extent size: standard eCryptFS uses 4096 (or 8192 when header_extent_size flag set).
    out.headerSize = kExtentSize;
    if (len >= 24) {
        const uint32_t flags = rdBe32(data + 16);
        if ((flags & 0x01u) != 0 && len >= 8192) out.headerSize = 8192u;
    }
    // Root IV at +24 (8 bytes) in standard header or default zeros.
    if (len >= 32) std::memcpy(out.rootIv, data + 24, 8);

    // Scan packet area [32 .. min(len, headerSize)) for RFC 2440 Tag-3 packet (0x8C or 0x03).
    const size_t scanEnd = std::min<size_t>(len, out.headerSize);
    for (size_t pos = 32; pos + 16 <= scanEnd; ++pos) {
        if (data[pos] != 0x8Cu && data[pos] != 0x03u) continue;
        const size_t pktLen = data[pos + 1];
        if (pktLen < 12 || pos + 2 + pktLen > scanEnd) continue;
        const uint8_t ver = data[pos + 2];
        const uint8_t cipher = data[pos + 3];
        const uint8_t s2kType = data[pos + 4];
        if (ver != 0x04u || (cipher != 7u && cipher != 8u && cipher != 9u)) continue;
        if (s2kType != 0x03u && s2kType != 0x01u) continue; // iterated+salted or salted
        // S2K header: hashAlg(1) + salt(8) + count(1 if s2kType==3)
        const size_t saltOff = pos + 6;
        const size_t keyOff = saltOff + 8 + (s2kType == 3 ? 1 : 0);
        const size_t pktEnd = pos + 2 + pktLen;
        if (keyOff >= pktEnd) continue;
        const size_t encKeyLen = pktEnd - keyOff;
        if (encKeyLen != 16 && encKeyLen != 24 && encKeyLen != 32) continue;
        out.cipherCode = cipher;
        std::memcpy(out.salt, data + saltOff, 8);
        out.encryptedFek.assign(data + keyOff, data + pktEnd);
        out.hasTag3 = true;
        return true;
    }
    return true;
}

bool deriveFekek(const std::string& passphrase, const uint8_t salt[8],
                 size_t keyBytes, std::vector<uint8_t>& keyOut, uint32_t rounds) {
    keyOut.clear();
    if (passphrase.empty() || (keyBytes != 16 && keyBytes != 24 && keyBytes != 32)) return false;
    if (parseHexKey(passphrase, keyOut)) {
        if (keyOut.size() >= keyBytes) {
            keyOut.resize(keyBytes);
            return true;
        }
        keyOut.clear();
    }
    if (rounds == 0) rounds = kDefaultKdfRounds;
    // Linux ecryptfs_calculate_md5 / SHA-512 iterated salted KDF:
    // H_0 = SHA512(salt[8] || passphrase); H_i = SHA512(H_{i-1})
    std::vector<uint8_t> init(8 + passphrase.size());
    std::memcpy(init.data(), salt, 8);
    std::memcpy(init.data() + 8, passphrase.data(), passphrase.size());
    uint8_t digest[64]{};
    mbedtls_sha512(init.data(), init.size(), digest, 0);
    scrubBytes(init);
    for (uint32_t i = 1; i < rounds; ++i) {
        mbedtls_sha512(digest, sizeof(digest), digest, 0);
    }
    keyOut.assign(digest, digest + keyBytes);
    volatile uint8_t* dp = digest;
    for (size_t i = 0; i < sizeof(digest); ++i) dp[i] = 0;
    return true;
}

bool decryptFilename(const std::string& encName, const uint8_t* fnek, size_t fnekLen,
                     std::string& plainNameOut) {
    plainNameOut.clear();
    const size_t prefLen = std::strlen(kFnekPrefix);
    if (encName.size() <= prefLen || encName.compare(0, prefLen, kFnekPrefix) != 0) return false;
    if (!fnek || (fnekLen != 16 && fnekLen != 24 && fnekLen != 32)) return false;

    std::vector<uint8_t> raw;
    if (!decodeEcryptFsFilenameBase64(encName.substr(prefLen), raw)) return false;
    // Strip optional Tag-70 packet prefix (0x70, len, ver, sig[8], cipher, ...) or raw AES-ECB blocks.
    size_t ctOff = 0;
    if (raw.size() >= 16 && raw[0] == 0x70u) {
        // Tag-70 FNEK header: tag(1) + pktLen(1..2) + ver(1) + sig(8) + cipher(1) -> encrypted name blocks
        size_t hdrLen = 12;
        if (raw.size() > hdrLen && ((raw.size() - hdrLen) % 16) == 0) ctOff = hdrLen;
    }
    const size_t ctLen = raw.size() - ctOff;
    if (ctLen == 0 || (ctLen % 16) != 0) return false;

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_dec(&aes, fnek, static_cast<unsigned int>(fnekLen * 8)) != 0) {
        mbedtls_aes_free(&aes);
        return false;
    }
    std::vector<uint8_t> dec(ctLen);
    for (size_t off = 0; off < ctLen; off += 16) {
        mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, raw.data() + ctOff + off, dec.data() + off);
    }
    mbedtls_aes_free(&aes);

    // Strip leading zero-padding (eCryptFS pads filename front with 0x00 bytes before actual name).
    size_t start = 0;
    while (start < dec.size() && dec[start] == 0) ++start;
    size_t end = dec.size();
    while (end > start && dec[end - 1] == 0) --end;
    if (start >= end) return false;
    for (size_t i = start; i < end; ++i) {
        if (dec[i] < 0x20 || dec[i] == '/' || dec[i] == '\\') return false;
    }
    plainNameOut.assign(reinterpret_cast<const char*>(dec.data() + start), end - start);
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
    const size_t keyLen = cipherKeyBytes(hdr.cipherCode);
    std::vector<uint8_t> fekek;
    if (!deriveFekek(secret, hdr.salt, keyLen, fekek, kdfRounds)) {
        errOut = "failed to derive eCryptFS wrapping key";
        return false;
    }
    // Unwrap FEK from Tag-3 packet via AES-ECB if present; otherwise treat FEKEK directly as FEK.
    std::vector<uint8_t> fek;
    if (hdr.hasTag3 && (hdr.encryptedFek.size() == 16 || hdr.encryptedFek.size() == 24 || hdr.encryptedFek.size() == 32)) {
        fek.resize(hdr.encryptedFek.size());
        mbedtls_aes_context wrap;
        mbedtls_aes_init(&wrap);
        if (mbedtls_aes_setkey_dec(&wrap, fekek.data(), static_cast<unsigned int>(fekek.size() * 8)) != 0) {
            mbedtls_aes_free(&wrap);
            scrubBytes(fekek);
            errOut = "failed setting eCryptFS unwrap key";
            return false;
        }
        uint8_t iv0[16]{};
        if (hdr.encryptedFek.size() == 24) {
            // 24-byte key unwrapped via 16B ECB + tail XOR fallback; standard eCryptFS uses 16 or 32B AES-ECB.
            mbedtls_aes_crypt_ecb(&wrap, MBEDTLS_AES_DECRYPT, hdr.encryptedFek.data(), fek.data());
            std::memcpy(fek.data() + 16, hdr.encryptedFek.data() + 16, 8);
        } else {
            mbedtls_aes_crypt_cbc(&wrap, MBEDTLS_AES_DECRYPT, hdr.encryptedFek.size(),
                                  iv0, hdr.encryptedFek.data(), fek.data());
        }
        mbedtls_aes_free(&wrap);
    } else {
        fek = fekek;
    }
    scrubBytes(fekek);

    const size_t bodyLen = encLen - hdr.headerSize;
    if (hdr.plaintextSize > bodyLen) {
        scrubBytes(fek);
        errOut = "eCryptFS plaintext size exceeds encrypted body";
        return false;
    }
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_dec(&aes, fek.data(), static_cast<unsigned int>(fek.size() * 8)) != 0) {
        mbedtls_aes_free(&aes);
        scrubBytes(fek);
        errOut = "failed setting eCryptFS file key";
        return false;
    }
    std::vector<uint8_t> decrypted(bodyLen);
    const size_t numExtents = (bodyLen + kExtentSize - 1) / kExtentSize;
    for (size_t e = 0; e < numExtents; ++e) {
        const size_t off = e * kExtentSize;
        const size_t chunk = std::min<size_t>(kExtentSize, bodyLen - off);
        const size_t aligned = (chunk / 16) * 16;
        if (aligned > 0) {
            uint8_t iv[16]{};
            deriveExtentIv(hdr.rootIv, static_cast<uint64_t>(e), iv);
            mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, aligned, iv,
                                  encData + hdr.headerSize + off, decrypted.data() + off);
        }
        if (chunk > aligned) {
            std::memcpy(decrypted.data() + off + aligned,
                        encData + hdr.headerSize + off + aligned, chunk - aligned);
        }
    }
    mbedtls_aes_free(&aes);
    scrubBytes(fek);

    decrypted.resize(static_cast<size_t>(hdr.plaintextSize));
    plainOut = std::move(decrypted);
    return true;
}

std::shared_ptr<VirtualVolume> assembleEcryptFsVolume(const std::string& dirPath,
                                                      const std::string& secret,
                                                      std::string& errOut) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = utf8Path(dirPath);
    if (!fs::is_directory(root, ec)) {
        errOut = "eCryptFS directory does not exist";
        return nullptr;
    }
    if (secret.empty()) {
        errOut = "eCryptFS unlock requires a mount passphrase or hex key";
        return nullptr;
    }
    const uint8_t defaultSalt[8] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    std::vector<uint8_t> fnek;
    deriveFekek(secret, defaultSalt, 16, fnek);

    std::vector<EcryptFsIsoVolume::FileEntry> entries;
    for (const auto& entry : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        const auto sz = entry.file_size(ec);
        if (ec || sz < 24 || sz > (64ull << 20)) continue;
        std::ifstream f(entry.path(), std::ios::binary);
        std::vector<uint8_t> enc(static_cast<size_t>(sz));
        if (!f.read(reinterpret_cast<char*>(enc.data()), static_cast<std::streamsize>(sz))) continue;
        if (!isEcryptFsFileHeader(enc.data(), enc.size())) continue;

        std::vector<uint8_t> plain;
        std::string decErr;
        if (!decryptFileBuffer(enc.data(), enc.size(), secret, plain, decErr)) continue;

        std::string name = entry.path().filename().u8string();
        std::string decName;
        if (decryptFilename(name, fnek.data(), fnek.size(), decName)) {
            name = decName;
        }
        entries.push_back({name, std::move(plain), 0});
    }
    scrubBytes(fnek);
    if (entries.empty()) {
        errOut = "no decryptable eCryptFS files found in directory";
        return nullptr;
    }

    // Build minimal ISO-9660 primary volume descriptor (sector 16) + terminator (17) + root dir (18)
    // + file payload sectors starting at LBA 19.
    constexpr uint32_t kSec = 2048;
    const uint32_t rootLba = 18;
    uint32_t nextLba = 19;
    std::vector<uint8_t> rootDir;
    auto pushDirRec = [&](const std::string& isoName, uint32_t lba, uint32_t dataLen, uint8_t flags) {
        const uint8_t idLen = static_cast<uint8_t>(std::min<size_t>(isoName.size(), 200));
        uint8_t recLen = static_cast<uint8_t>(33 + idLen + ((idLen % 2) == 0 ? 1 : 0));
        if ((rootDir.size() % kSec) + recLen > kSec) {
            rootDir.resize(((rootDir.size() + kSec - 1) / kSec) * kSec, 0);
        }
        const size_t base = rootDir.size();
        rootDir.resize(base + recLen, 0);
        uint8_t* r = rootDir.data() + base;
        r[0] = recLen;
        wrBoth32(r + 2, lba);
        wrBoth32(r + 10, dataLen);
        r[25] = flags;
        wrBoth16(r + 28, 1);
        r[32] = idLen;
        std::memcpy(r + 33, isoName.data(), idLen);
    };
    pushDirRec(std::string(1, '\x00'), rootLba, kSec, 0x02);
    pushDirRec(std::string(1, '\x01'), rootLba, kSec, 0x02);
    for (auto& fe : entries) {
        fe.startLba = nextLba;
        const uint32_t fSecs = static_cast<uint32_t>((fe.plainBytes.size() + kSec - 1) / kSec);
        pushDirRec(fe.relPath + ";1", fe.startLba, static_cast<uint32_t>(fe.plainBytes.size()), 0x00);
        nextLba += std::max<uint32_t>(1u, fSecs);
    }
    const uint32_t rootSecs = static_cast<uint32_t>((rootDir.size() + kSec - 1) / kSec);
    if (rootSecs > 1) {
        const uint32_t shift = rootSecs - 1;
        for (auto& fe : entries) fe.startLba += shift;
        nextLba += shift;
    }
    rootDir.resize(static_cast<size_t>(rootSecs) * kSec, 0);
    // Patch root dir size into '.' and '..'
    wrBoth32(rootDir.data() + 10, static_cast<uint32_t>(rootDir.size()));

    std::vector<uint8_t> meta(static_cast<size_t>(rootLba + rootSecs) * kSec, 0);
    uint8_t* pvd = meta.data() + 16u * kSec;
    pvd[0] = 1;
    std::memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 1;
    std::memset(pvd + 8, ' ', 64);
    std::memcpy(pvd + 40, "ECRYPTFS", 8);
    wrBoth32(pvd + 80, nextLba);
    wrBoth16(pvd + 120, 1);
    wrBoth16(pvd + 124, 1);
    wrBoth16(pvd + 128, kSec);
    // Root directory record at PVD +156 (34 bytes)
    uint8_t* rd = pvd + 156;
    rd[0] = 34;
    wrBoth32(rd + 2, rootLba);
    wrBoth32(rd + 10, static_cast<uint32_t>(rootDir.size()));
    rd[25] = 0x02;
    wrBoth16(rd + 28, 1);
    rd[32] = 1;
    rd[33] = 0;

    uint8_t* term = meta.data() + 17u * kSec;
    term[0] = 0xFF;
    std::memcpy(term + 1, "CD001", 5);
    term[6] = 1;

    std::memcpy(meta.data() + static_cast<size_t>(rootLba) * kSec, rootDir.data(), rootDir.size());
    return std::make_shared<EcryptFsIsoVolume>(std::move(meta), std::move(entries),
                                               static_cast<uint64_t>(nextLba) * kSec);
}

} // namespace ecryptfs
} // namespace byteback
