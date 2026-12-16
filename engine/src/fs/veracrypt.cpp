#include "fs/veracrypt.h"

#include "crypto/byteback_aes.h"
#include "crypto/byteback_blake2s.h"
#include "crypto/byteback_sha256.h"
#include "crypto/veracrypt_ciphers.h"
#include "recovery/path_util.h"

#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <zlib.h>

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>

namespace byteback {
namespace {

constexpr size_t kHeaderBytes = 512;
constexpr size_t kSaltBytes = 64;
constexpr size_t kEncryptedHeaderBytes = 448;
constexpr uint64_t kHiddenHeaderOffset = 65536;
constexpr uint64_t kMbrSystemHeaderOffset = 62ull * 512ull; // Windows MBR VeraCrypt system encryption header (31744 B)
constexpr uint64_t kNormalDataOffset = 131072;
constexpr uint32_t kIterations = 500000;
constexpr uint32_t kMaxPim = 65535;
constexpr size_t kMasterKeyAreaBytes = 256;

constexpr size_t kMagicOffset = 64;
constexpr size_t kVersionOffset = 68;
constexpr size_t kKeyAreaCrcOffset = 72;
constexpr size_t kHiddenSizeOffset = 92;
constexpr size_t kVolumeSizeOffset = 100;
constexpr size_t kEncryptedStartOffset = 108;
constexpr size_t kEncryptedLengthOffset = 116;
constexpr size_t kFlagsOffset = 124;
constexpr size_t kSectorSizeOffset = 128;
constexpr size_t kHeaderCrcOffset = 252;
constexpr size_t kMasterKeyOffset = 256;

uint16_t rdBe16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
uint64_t rdBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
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
void wrBe64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v);
        v >>= 8;
    }
}

uint32_t crc32le(const uint8_t* data, size_t len) {
    return static_cast<uint32_t>(crc32(0, data, static_cast<uInt>(len)));
}

void scrubBytes(void* ptr, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < n; ++i) p[i] = 0;
}

void scrub(std::vector<uint8_t>& v) {
    if (!v.empty()) scrubBytes(v.data(), v.size());
}

void scrubStr(std::string& s) {
    if (!s.empty()) scrubBytes(&s[0], s.size());
}

uint32_t vcIterationCount(VeraCryptPrf prf, uint32_t pim, bool systemEnc) {
    if (pim > kMaxPim) pim = kMaxPim;
    if (systemEnc) {
        if (pim > 0) return pim * 2048u;
        // VeraCrypt EFI SHA-512 / Whirlpool system encryption uses 500,000;
        // MBR/EFI SHA-256 / BLAKE2s system encryption uses 200,000.
        return (prf == VeraCryptPrf::Sha512 || prf == VeraCryptPrf::Whirlpool) ? 500000u : 200000u;
    }
    return pim == 0 ? kIterations : (15000u + pim * 1000u);
}

bool deriveHeaderKey(const std::vector<uint8_t>& effectivePwd, const uint8_t salt[64],
                     VeraCryptPrf prf, uint32_t iterations, uint8_t* out, size_t outLen) {
    const uint8_t* pwd = effectivePwd.empty() ? reinterpret_cast<const uint8_t*>("") : effectivePwd.data();
    const size_t pwdLen = effectivePwd.size();
    switch (prf) {
    case VeraCryptPrf::Sha512:
        return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA512, pwd, pwdLen,
                                             salt, kSaltBytes, iterations, outLen, out) == 0;
    case VeraCryptPrf::Sha256:
        return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, pwd, pwdLen,
                                             salt, kSaltBytes, iterations, outLen, out) == 0;
    case VeraCryptPrf::Blake2s:
        crypto::pbkdf2HmacBlake2s256(pwd, pwdLen, salt, kSaltBytes, iterations, out, outLen);
        return true;
    case VeraCryptPrf::Whirlpool:
        crypto::pbkdf2HmacWhirlpool(pwd, pwdLen, salt, kSaltBytes, iterations, out, outLen);
        return true;
    }
    return false;
}

void cryptXtsUnit(crypto::VeraCryptCipher cipher, const uint8_t* key, size_t keyLen,
                  uint64_t unit, uint8_t* data, size_t len, bool encrypt) {
    uint8_t tweak[16] = {};
    for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(unit >> (8 * i));
    crypto::veraCryptXtsCryptAtBlock(cipher, key, keyLen, tweak, 0, data, data, len, encrypt);
}

bool parseValidHeaderWithKey(const uint8_t encryptedHeader[kHeaderBytes],
                             const uint8_t* derivedKey192,
                             crypto::VeraCryptCipher cipher,
                             uint32_t pim, bool systemEnc,
                             VeraCryptUnlockResult& out,
                             uint64_t volumeOffsetBytes, bool hiddenHeader) {
    const size_t keyBytes = crypto::veraCryptKeyBytes(cipher);
    uint8_t header[kHeaderBytes];
    std::memcpy(header, encryptedHeader, kHeaderBytes);
    cryptXtsUnit(cipher, derivedKey192, keyBytes, 0, header + kSaltBytes, kEncryptedHeaderBytes, false);

    auto fail = [&]() {
        scrubBytes(header, sizeof(header));
        return false;
    };

    if (std::memcmp(header + kMagicOffset, "VERA", 4) != 0) return fail();
    const uint16_t version = rdBe16(header + kVersionOffset);
    if (version != 5) return fail();
    if (rdBe32(header + kHeaderCrcOffset) != crc32le(header + kMagicOffset, kHeaderCrcOffset - kMagicOffset) ||
        rdBe32(header + kKeyAreaCrcOffset) != crc32le(header + kMasterKeyOffset, kMasterKeyAreaBytes)) {
        return fail();
    }

    const uint64_t encryptedStart = rdBe64(header + kEncryptedStartOffset);
    const uint64_t encryptedLength = rdBe64(header + kEncryptedLengthOffset);
    const uint32_t flags = rdBe32(header + kFlagsOffset);
    const uint32_t sectorSize = rdBe32(header + kSectorSizeOffset);
    const bool headerSysFlag = (flags & 0x03u) != 0; // 0x01 system encryption, 0x02 system-in-place
    if ((flags & ~0x03u) != 0 || encryptedStart == 0 || encryptedStart % 512 != 0 ||
        encryptedLength == 0 || encryptedLength % 512 != 0 ||
        sectorSize < 512 || sectorSize > 4096 || sectorSize % 512 != 0 ||
        encryptedStart > UINT64_MAX - volumeOffsetBytes) {
        return fail();
    }

    out.success = true;
    out.cipher = cipher;
    out.masterKey.assign(header + kMasterKeyOffset, header + kMasterKeyOffset + keyBytes);
    out.payloadOffsetBytes = volumeOffsetBytes + encryptedStart;
    out.payloadSizeBytes = encryptedLength;
    out.tweakOriginBytes = volumeOffsetBytes;
    out.hidden = hiddenHeader;
    out.systemEncryption = headerSysFlag || systemEnc;
    out.pimUsed = pim;

    scrubBytes(header, sizeof(header));
    return true;
}

DiskReader::DiskCipherMode cipherToDiskMode(crypto::VeraCryptCipher cipher) {
    switch (cipher) {
        case crypto::VeraCryptCipher::Aes:               return DiskReader::DiskCipherMode::Xts;
        case crypto::VeraCryptCipher::Serpent:           return DiskReader::DiskCipherMode::VeraCryptSerpent;
        case crypto::VeraCryptCipher::Twofish:           return DiskReader::DiskCipherMode::VeraCryptTwofish;
        case crypto::VeraCryptCipher::AesTwofish:        return DiskReader::DiskCipherMode::VeraCryptAesTwofish;
        case crypto::VeraCryptCipher::SerpentAes:        return DiskReader::DiskCipherMode::VeraCryptSerpentAes;
        case crypto::VeraCryptCipher::TwofishSerpent:    return DiskReader::DiskCipherMode::VeraCryptTwofishSerpent;
        case crypto::VeraCryptCipher::AesTwofishSerpent: return DiskReader::DiskCipherMode::VeraCryptAesTwofishSerpent;
        case crypto::VeraCryptCipher::SerpentTwofishAes: return DiskReader::DiskCipherMode::VeraCryptSerpentTwofishAes;
        case crypto::VeraCryptCipher::Camellia:          return DiskReader::DiskCipherMode::VeraCryptCamellia;
        case crypto::VeraCryptCipher::CamelliaSerpent:   return DiskReader::DiskCipherMode::VeraCryptCamelliaSerpent;
    }
    return DiskReader::DiskCipherMode::Xts;
}

} // namespace

bool mixVeraCryptKeyfiles(const std::string& passwordUtf8,
                          const std::vector<std::string>& keyfilePaths,
                          std::vector<uint8_t>& effectivePasswordOut) {
    effectivePasswordOut.assign(passwordUtf8.begin(), passwordUtf8.end());
    if (keyfilePaths.empty()) return true;

    // VeraCrypt official Keyfile Pool Mixing (64-byte CRC-32 pool over first 1 MiB per file).
    uint8_t pool[64]{};
    constexpr size_t kMaxKeyfileBytes = 1024u * 1024u;
    std::vector<uint8_t> buf(65536);
    bool ok = true;
    for (const std::string& kp : keyfilePaths) {
        if (kp.empty()) continue;
        std::ifstream f(utf8Path(kp), std::ios::binary);
        if (!f) { ok = false; break; }
        size_t totalRead = 0;
        uint32_t crc = 0xFFFFFFFFu;
        size_t writePos = 0;
        while (totalRead < kMaxKeyfileBytes && f) {
            const size_t want = std::min<size_t>(buf.size(), kMaxKeyfileBytes - totalRead);
            f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(want));
            const size_t got = static_cast<size_t>(f.gcount());
            if (got == 0) break;
            for (size_t i = 0; i < got; ++i) {
                crc ^= buf[i];
                for (int b = 0; b < 8; ++b) {
                    crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
                }
                pool[writePos++] += static_cast<uint8_t>(crc >> 24);
                if (writePos >= 64) writePos = 0;
                pool[writePos++] += static_cast<uint8_t>((crc >> 16) & 0xFFu);
                if (writePos >= 64) writePos = 0;
                pool[writePos++] += static_cast<uint8_t>((crc >> 8) & 0xFFu);
                if (writePos >= 64) writePos = 0;
                pool[writePos++] += static_cast<uint8_t>(crc & 0xFFu);
                if (writePos >= 64) writePos = 0;
            }
            totalRead += got;
        }
        if (totalRead == 0) { ok = false; break; }
    }
    scrub(buf);
    if (!ok) {
        scrubBytes(pool, sizeof(pool));
        scrub(effectivePasswordOut);
        effectivePasswordOut.clear();
        return false;
    }

    if (effectivePasswordOut.size() < 64) effectivePasswordOut.resize(64, 0);
    for (size_t i = 0; i < 64; ++i) {
        effectivePasswordOut[i] = static_cast<uint8_t>(effectivePasswordOut[i] + pool[i]);
    }
    scrubBytes(pool, sizeof(pool));
    return true;
}

VeraCryptUnlockResult unlockVeraCryptWithPassword(DiskReader& reader, const std::string& passwordUtf8,
                                                  uint64_t volumeOffsetBytes) {
    // Support structured option delimiter: ASCII Unit Separator '\x1F' (safe for passwords
    // containing '|') as well as legacy "<password>|pim=<N>|keyfile=<path>".
    // If legacy '|' parsing fails to unlock, fall back to trying the literal raw password
    // so legitimate passwords containing "|pim=" or "|keyfile=" are never locked out.
    const char sep = (passwordUtf8.find('\x1F') != std::string::npos) ? '\x1F' : '|';
    const std::string pimMarker = std::string(1, sep) + "pim=";
    const std::string kfMarker = std::string(1, sep) + "keyfile=";
    const bool hasOptions = (passwordUtf8.find(pimMarker) != std::string::npos ||
                             passwordUtf8.find(kfMarker) != std::string::npos);
    if (hasOptions) {
        const size_t firstPos = passwordUtf8.find(sep);
        std::string rawPwd = passwordUtf8.substr(0, firstPos);
        VeraCryptUnlockOptions opts;
        bool parseOk = true;
        size_t pos = firstPos + 1;
        while (pos < passwordUtf8.size()) {
            const size_t next = passwordUtf8.find(sep, pos);
            std::string tok = passwordUtf8.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
            if (tok.rfind("pim=", 0) == 0) {
                uint32_t parsedPim = 0;
                const char* begin = tok.data() + 4;
                const char* end = tok.data() + tok.size();
                const auto res = std::from_chars(begin, end, parsedPim);
                if (res.ec != std::errc{} || res.ptr != end || parsedPim > kMaxPim) {
                    parseOk = false;
                } else {
                    opts.pim = parsedPim;
                }
            } else if (tok.rfind("keyfile=", 0) == 0 && tok.size() > 8) {
                opts.keyfilePaths.push_back(tok.substr(8));
            }
            scrubStr(tok);
            if (next == std::string::npos) break;
            pos = next + 1;
        }
        if (parseOk) {
            VeraCryptUnlockResult optRes = unlockVeraCryptWithOptions(reader, rawPwd, opts, volumeOffsetBytes);
            scrubStr(rawPwd);
            if (optRes.success || sep == '\x1F') return optRes;
        } else {
            scrubStr(rawPwd);
            if (sep == '\x1F') {
                VeraCryptUnlockResult errRes;
                errRes.error = "invalid VeraCrypt PIM (must be 0..65535)";
                return errRes;
            }
        }
    }
    VeraCryptUnlockOptions plainOpts;
    return unlockVeraCryptWithOptions(reader, passwordUtf8, plainOpts, volumeOffsetBytes);
}

VeraCryptUnlockResult unlockVeraCryptWithOptions(DiskReader& reader, const std::string& passwordUtf8,
                                                 const VeraCryptUnlockOptions& opts,
                                                 uint64_t volumeOffsetBytes) {
    VeraCryptUnlockResult result;
    if ((passwordUtf8.empty() && opts.keyfilePaths.empty()) || passwordUtf8.size() > 128) {
        result.error = "invalid VeraCrypt password length";
        return result;
    }
    if (opts.pim > kMaxPim) {
        result.error = "invalid VeraCrypt PIM (must be 0..65535)";
        return result;
    }

    std::vector<uint8_t> effectivePwd;
    if (!mixVeraCryptKeyfiles(passwordUtf8, opts.keyfilePaths, effectivePwd)) {
        result.error = "failed reading VeraCrypt keyfile";
        return result;
    }

    constexpr crypto::VeraCryptCipher kAllCiphers[] = {
        crypto::VeraCryptCipher::Aes,
        crypto::VeraCryptCipher::Serpent,
        crypto::VeraCryptCipher::Twofish,
        crypto::VeraCryptCipher::Camellia,
        crypto::VeraCryptCipher::AesTwofish,
        crypto::VeraCryptCipher::SerpentAes,
        crypto::VeraCryptCipher::TwofishSerpent,
        crypto::VeraCryptCipher::CamelliaSerpent,
        crypto::VeraCryptCipher::AesTwofishSerpent,
        crypto::VeraCryptCipher::SerpentTwofishAes,
    };

    auto probeHeaderWithPrf = [&](const uint8_t encryptedHeader[kHeaderBytes], VeraCryptPrf prf,
                                  bool systemEnc, bool hiddenHeader, bool cascades) -> bool {
        const size_t deriveBytes = cascades ? 192u : 64u;
        std::vector<uint8_t> derivedKey(deriveBytes, 0);
        const uint32_t iters = vcIterationCount(prf, opts.pim, systemEnc);
        if (!deriveHeaderKey(effectivePwd, encryptedHeader, prf, iters, derivedKey.data(), deriveBytes)) {
            scrub(derivedKey);
            return false;
        }
        const size_t startCi = cascades ? 4u : 0u;
        const size_t endCi = cascades ? (sizeof(kAllCiphers) / sizeof(kAllCiphers[0])) : 4u;
        for (size_t ci = startCi; ci < endCi; ++ci) {
            if (parseValidHeaderWithKey(encryptedHeader, derivedKey.data(), kAllCiphers[ci],
                                        opts.pim, systemEnc, result, volumeOffsetBytes, hiddenHeader)) {
                scrub(derivedKey);
                return true;
            }
        }
        scrub(derivedKey);
        return false;
    };

    // Candidate header locations:
    // 1. Primary header at offset 0
    // 2. Hidden volume header at offset 65536
    // 3. Windows MBR system encryption header at sector 62 (31744 bytes)
    // 4. Embedded backup headers at diskSize - 131072 (normal) and diskSize - 65536 (hidden)
    struct HeaderCandidate {
        uint64_t offset;
        bool hidden;
        bool systemOnly;
        uint8_t bytes[kHeaderBytes]{};
    };
    struct RawLoc { uint64_t offset; bool hidden; bool systemOnly; };
    std::vector<RawLoc> locs = {
        {0, false, false},
        {kHiddenHeaderOffset, true, false},
    };
    if (opts.trySystemPartition) {
        locs.push_back({kMbrSystemHeaderOffset, false, true});
    }
    const uint64_t diskSize = reader.getDiskSize();
    if (diskSize >= volumeOffsetBytes + 2 * kNormalDataOffset) {
        const uint64_t relSize = diskSize - volumeOffsetBytes;
        locs.push_back({relSize - kNormalDataOffset, false, false});
        locs.push_back({relSize - kHiddenHeaderOffset, true, false});
    }

    // Filter out unreadable, all-zero (blank), and duplicate header blocks before running expensive KDFs.
    std::vector<HeaderCandidate> candidates;
    for (const RawLoc& loc : locs) {
        if (loc.offset > UINT64_MAX - volumeOffsetBytes) continue;
        HeaderCandidate hc;
        hc.offset = loc.offset;
        hc.hidden = loc.hidden;
        hc.systemOnly = loc.systemOnly;
        if (!readComplete(reader.readBytes(volumeOffsetBytes + loc.offset, kHeaderBytes, hc.bytes),
                          kHeaderBytes)) {
            continue;
        }
        bool allZero = true;
        for (size_t i = 0; i < kHeaderBytes; ++i) {
            if (hc.bytes[i] != 0) { allZero = false; break; }
        }
        if (allZero) continue;
        bool dup = false;
        for (const auto& prev : candidates) {
            if (prev.hidden == hc.hidden && prev.systemOnly == hc.systemOnly &&
                std::memcmp(prev.bytes, hc.bytes, kHeaderBytes) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) candidates.push_back(hc);
    }

    auto needsSystemProbe = [&](const HeaderCandidate& cand, VeraCryptPrf prf) -> bool {
        if (!opts.trySystemPartition || (cand.offset != 0 && !cand.systemOnly)) return false;
        // When candidate at offset 0 was already probed in non-system mode with the exact
        // same iteration count, skip redundant PBKDF2 (header flags already flag systemEnc).
        if (!cand.systemOnly &&
            vcIterationCount(prf, opts.pim, true) == vcIterationCount(prf, opts.pim, false)) {
            return false;
        }
        return true;
    };

    constexpr VeraCryptPrf kFastPrfs[] = {VeraCryptPrf::Sha512, VeraCryptPrf::Sha256, VeraCryptPrf::Blake2s};
    // Pass 1: single ciphers (64-byte derived key = 1/3 the PBKDF2 cost of 192-byte cascades).
    for (const HeaderCandidate& cand : candidates) {
        if (!cand.systemOnly) {
            for (VeraCryptPrf prf : kFastPrfs) {
                if (probeHeaderWithPrf(cand.bytes, prf, false, cand.hidden, false)) {
                    scrub(effectivePwd);
                    return result;
                }
            }
        }
        for (VeraCryptPrf prf : {VeraCryptPrf::Sha256, VeraCryptPrf::Sha512, VeraCryptPrf::Blake2s}) {
            if (needsSystemProbe(cand, prf) &&
                probeHeaderWithPrf(cand.bytes, prf, true, false, false)) {
                scrub(effectivePwd);
                return result;
            }
        }
    }
    // Pass 2: Whirlpool single ciphers (both standard and system encryption).
    for (const HeaderCandidate& cand : candidates) {
        if (!cand.systemOnly) {
            if (probeHeaderWithPrf(cand.bytes, VeraCryptPrf::Whirlpool, false, cand.hidden, false)) {
                scrub(effectivePwd);
                return result;
            }
        }
        if (needsSystemProbe(cand, VeraCryptPrf::Whirlpool) &&
            probeHeaderWithPrf(cand.bytes, VeraCryptPrf::Whirlpool, true, false, false)) {
            scrub(effectivePwd);
            return result;
        }
    }
    // Pass 3: 2- and 3-cipher XTS cascades (192-byte derived key), if enabled.
    if (opts.tryCascades) {
        for (const HeaderCandidate& cand : candidates) {
            if (!cand.systemOnly) {
                for (VeraCryptPrf prf : {VeraCryptPrf::Sha512, VeraCryptPrf::Sha256,
                                         VeraCryptPrf::Blake2s, VeraCryptPrf::Whirlpool}) {
                    if (probeHeaderWithPrf(cand.bytes, prf, false, cand.hidden, true)) {
                        scrub(effectivePwd);
                        return result;
                    }
                }
            }
            for (VeraCryptPrf prf : {VeraCryptPrf::Sha256, VeraCryptPrf::Sha512,
                                     VeraCryptPrf::Blake2s, VeraCryptPrf::Whirlpool}) {
                if (needsSystemProbe(cand, prf) &&
                    probeHeaderWithPrf(cand.bytes, prf, true, false, true)) {
                    scrub(effectivePwd);
                    return result;
                }
            }
        }
    }

    scrub(effectivePwd);
    result.error = "VeraCrypt password did not open any supported XTS volume header";
    return result;
}

bool applyVeraCryptMasterKey(DiskReader& reader, const VeraCryptUnlockResult& unlocked) {
    const size_t expected = crypto::veraCryptKeyBytes(unlocked.cipher);
    if (!unlocked.success || unlocked.masterKey.size() != expected) return false;
    const DiskReader::DiskCipherMode mode = cipherToDiskMode(unlocked.cipher);
    if (!reader.setBitLockerFvek(unlocked.masterKey.data(), unlocked.masterKey.size(), mode)) return false;
    reader.setXtsUnitBytes(512);
    reader.setXtsTweakUnitBytes(512);
    const uint64_t endBytes =
        (unlocked.payloadSizeBytes > 0 &&
         unlocked.payloadOffsetBytes <= UINT64_MAX - unlocked.payloadSizeBytes)
            ? (unlocked.payloadOffsetBytes + unlocked.payloadSizeBytes)
            : 0;
    reader.setXtsBounds(unlocked.tweakOriginBytes, endBytes);
    return true;
}

std::vector<uint8_t> wrapVeraCrypt(const std::vector<uint8_t>& payload, const std::string& passwordUtf8,
                                   VeraCryptPrf prf, bool hidden, uint32_t pim,
                                   const std::vector<std::string>& keyfilePaths,
                                   crypto::VeraCryptCipher cipher,
                                   bool systemMbrHeader) {
    const uint64_t payloadBytes = ((static_cast<uint64_t>(payload.size()) + 511) / 512) * 512;
    if (payloadBytes == 0 || payloadBytes > UINT32_MAX) return {};

    uint64_t dataOffset = kNormalDataOffset;
    uint64_t hostBytes = 0;
    uint64_t volumeSize = payloadBytes;
    uint64_t hiddenSize = 0;
    if (!hidden) {
        hostBytes = kNormalDataOffset + payloadBytes + kNormalDataOffset;
    } else {
        const uint64_t hiddenContainerBytes = payloadBytes + kNormalDataOffset;
        hiddenSize = payloadBytes;
        volumeSize = payloadBytes;
        hostBytes = hiddenContainerBytes + 3 * kNormalDataOffset;
        dataOffset = hostBytes - kNormalDataOffset - hiddenContainerBytes;
    }
    if (hostBytes == 0 || hostBytes > UINT32_MAX || dataOffset % 512 != 0) return {};

    const size_t keyBytes = crypto::veraCryptKeyBytes(cipher);
    std::vector<uint8_t> img(static_cast<size_t>(hostBytes), 0);
    std::vector<uint8_t> masterKey(keyBytes);
    for (size_t i = 0; i < masterKey.size(); ++i) masterKey[i] = static_cast<uint8_t>(0x40 + (i & 0x7F));

    uint8_t header[kHeaderBytes] = {};
    for (size_t i = 0; i < kSaltBytes; ++i) header[i] = static_cast<uint8_t>(0x70 + i);
    std::memcpy(header + kMagicOffset, "VERA", 4);
    wrBe16(header + kVersionOffset, 5);
    wrBe16(header + kVersionOffset + 2, 0x010b);
    wrBe64(header + kHiddenSizeOffset, hiddenSize);
    wrBe64(header + kVolumeSizeOffset, volumeSize);
    wrBe64(header + kEncryptedStartOffset, dataOffset);
    wrBe64(header + kEncryptedLengthOffset, payloadBytes);
    wrBe32(header + kFlagsOffset, systemMbrHeader ? 0x01u : 0x00u);
    wrBe32(header + kSectorSizeOffset, 512);
    std::memcpy(header + kMasterKeyOffset, masterKey.data(), masterKey.size());
    wrBe32(header + kKeyAreaCrcOffset, crc32le(header + kMasterKeyOffset, kMasterKeyAreaBytes));
    wrBe32(header + kHeaderCrcOffset, crc32le(header + kMagicOffset, kHeaderCrcOffset - kMagicOffset));

    std::vector<uint8_t> effectivePwd;
    if (!mixVeraCryptKeyfiles(passwordUtf8, keyfilePaths, effectivePwd)) return {};
    std::vector<uint8_t> headerKey(keyBytes, 0);
    if (!deriveHeaderKey(effectivePwd, header, prf, vcIterationCount(prf, pim, systemMbrHeader),
                         headerKey.data(), keyBytes)) {
        scrub(effectivePwd);
        return {};
    }
    scrub(effectivePwd);
    cryptXtsUnit(cipher, headerKey.data(), keyBytes, 0, header + kSaltBytes, kEncryptedHeaderBytes, true);
    scrub(headerKey);

    const uint64_t headerOffset = systemMbrHeader ? kMbrSystemHeaderOffset
                                                  : (hidden ? kHiddenHeaderOffset : 0);
    std::memcpy(img.data() + headerOffset, header, sizeof(header));
    scrubBytes(header, sizeof(header));

    crypto::VeraCryptXtsSchedule payloadSched;
    if (!payloadSched.init(cipher, masterKey.data(), keyBytes)) {
        scrub(masterKey);
        return {};
    }
    for (uint64_t off = 0; off < payloadBytes; off += 512) {
        uint8_t sec[512] = {};
        if (off < payload.size()) {
            const size_t n = std::min<size_t>(size_t{512},
                                              std::min<size_t>(static_cast<size_t>(payloadBytes - off),
                                                               payload.size() - static_cast<size_t>(off)));
            std::memcpy(sec, payload.data() + off, n);
        }
        uint8_t tweak[16] = {};
        const uint64_t unit = (dataOffset + off) / 512;
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(unit >> (8 * i));
        payloadSched.cryptAtBlock(tweak, 0, sec, sec, sizeof(sec), true);
        std::memcpy(img.data() + dataOffset + off, sec, sizeof(sec));
    }
    payloadSched.clear();
    scrub(masterKey);
    return img;
}

} // namespace byteback
