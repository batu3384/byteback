#include "fs/veracrypt.h"

#include "crypto/byteback_aes.h"
#include "crypto/byteback_blake2s.h"
#include "crypto/byteback_sha256.h"

#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace byteback {
namespace {

constexpr size_t kHeaderBytes = 512;
constexpr size_t kSaltBytes = 64;
constexpr size_t kEncryptedHeaderBytes = 448;
constexpr uint64_t kHiddenHeaderOffset = 65536;
constexpr uint64_t kNormalDataOffset = 131072;
constexpr uint32_t kIterations = 500000;
constexpr size_t kMasterKeyBytes = 64;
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

void scrub(std::vector<uint8_t>& v) {
    volatile uint8_t* p = v.data();
    for (size_t i = 0; i < v.size(); ++i) p[i] = 0;
}

bool deriveHeaderKey(const std::string& password, const uint8_t salt[64], VeraCryptPrf prf,
                     uint8_t out[64]) {
    const uint8_t* pwd = reinterpret_cast<const uint8_t*>(password.data());
    switch (prf) {
    case VeraCryptPrf::Sha512:
        return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA512, pwd, password.size(),
                                             salt, kSaltBytes, kIterations, 64, out) == 0;
    case VeraCryptPrf::Sha256:
        crypto::pbkdf2HmacSha256(pwd, password.size(), salt, kSaltBytes, kIterations, out, 64);
        return true;
    case VeraCryptPrf::Blake2s:
        crypto::pbkdf2HmacBlake2s256(pwd, password.size(), salt, kSaltBytes, kIterations, out, 64);
        return true;
    }
    return false;
}

void cryptXtsUnit(const uint8_t key[64], uint64_t unit, uint8_t* data, size_t len, bool encrypt) {
    uint8_t tweak[16] = {};
    for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(unit >> (8 * i));
    crypto::xtsAes256Crypt(key, tweak, data, data, len, encrypt);
}

bool parseValidHeader(const uint8_t encryptedHeader[kHeaderBytes], const std::string& password,
                      VeraCryptPrf prf, VeraCryptUnlockResult& out, uint64_t volumeOffsetBytes,
                      bool hiddenHeader) {
    std::vector<uint8_t> headerKey(64, 0);
    if (!deriveHeaderKey(password, encryptedHeader, prf, headerKey.data())) return false;

    uint8_t header[kHeaderBytes];
    std::memcpy(header, encryptedHeader, kHeaderBytes);
    cryptXtsUnit(headerKey.data(), 0, header + kSaltBytes, kEncryptedHeaderBytes, false);
    scrub(headerKey);

    if (std::memcmp(header + kMagicOffset, "VERA", 4) != 0) {
        volatile uint8_t* p = header;
        for (size_t i = 0; i < sizeof(header); ++i) p[i] = 0;
        return false;
    }
    const uint16_t version = rdBe16(header + kVersionOffset);
    if (version != 5) {
        volatile uint8_t* p = header;
        for (size_t i = 0; i < sizeof(header); ++i) p[i] = 0;
        return false;
    }
    if (rdBe32(header + kHeaderCrcOffset) != crc32le(header + kMagicOffset, kHeaderCrcOffset - kMagicOffset) ||
        rdBe32(header + kKeyAreaCrcOffset) != crc32le(header + kMasterKeyOffset, kMasterKeyAreaBytes)) {
        volatile uint8_t* p = header;
        for (size_t i = 0; i < sizeof(header); ++i) p[i] = 0;
        return false;
    }

    const uint64_t encryptedStart = rdBe64(header + kEncryptedStartOffset);
    const uint64_t encryptedLength = rdBe64(header + kEncryptedLengthOffset);
    const uint32_t flags = rdBe32(header + kFlagsOffset);
    const uint32_t sectorSize = rdBe32(header + kSectorSizeOffset);
    if (flags != 0 || encryptedStart == 0 || encryptedStart % 512 != 0 ||
        encryptedLength == 0 || encryptedLength % 512 != 0 ||
        sectorSize < 512 || sectorSize > 4096 || sectorSize % 512 != 0 ||
        encryptedStart > UINT64_MAX - volumeOffsetBytes) {
        volatile uint8_t* p = header;
        for (size_t i = 0; i < sizeof(header); ++i) p[i] = 0;
        return false;
    }

    out.success = true;
    out.masterKey.assign(header + kMasterKeyOffset, header + kMasterKeyOffset + kMasterKeyBytes);
    out.payloadOffsetBytes = volumeOffsetBytes + encryptedStart;
    out.payloadSizeBytes = encryptedLength;
    out.tweakOriginBytes = volumeOffsetBytes;
    out.hidden = hiddenHeader;

    volatile uint8_t* p = header;
    for (size_t i = 0; i < sizeof(header); ++i) p[i] = 0;
    return true;
}

} // namespace

VeraCryptUnlockResult unlockVeraCryptWithPassword(DiskReader& reader, const std::string& passwordUtf8,
                                                  uint64_t volumeOffsetBytes) {
    VeraCryptUnlockResult result;
    if (passwordUtf8.empty() || passwordUtf8.size() > 128) {
        result.error = "invalid VeraCrypt password length";
        return result;
    }

    constexpr VeraCryptPrf kPrfs[] = {VeraCryptPrf::Sha512, VeraCryptPrf::Sha256, VeraCryptPrf::Blake2s};
    constexpr uint64_t kHeaderOffsets[] = {0, kHiddenHeaderOffset};
    // shortcut: pure AES-XTS only, cascade and non-AES ciphers need their cipher implementations first.
    for (uint64_t headerOffset : kHeaderOffsets) {
        if (headerOffset > UINT64_MAX - volumeOffsetBytes) continue;
        uint8_t encryptedHeader[kHeaderBytes];
        if (!readComplete(reader.readBytes(volumeOffsetBytes + headerOffset, kHeaderBytes, encryptedHeader),
                          kHeaderBytes))
            continue;
        for (VeraCryptPrf prf : kPrfs) {
            if (parseValidHeader(encryptedHeader, passwordUtf8, prf, result, volumeOffsetBytes,
                                   headerOffset == kHiddenHeaderOffset))
                return result;
        }
    }
    result.error = "VeraCrypt password did not open an AES-XTS volume header";
    return result;
}

bool applyVeraCryptMasterKey(DiskReader& reader, const VeraCryptUnlockResult& unlocked) {
    if (!unlocked.success || unlocked.masterKey.size() != kMasterKeyBytes) return false;
    if (!reader.setXtsFvek(unlocked.masterKey.data(), unlocked.masterKey.size())) return false;
    reader.setXtsUnitBytes(512);
    reader.setXtsTweakUnitBytes(512);
    // VeraCrypt unit numbers are byte offsets from the start of the container,
    // not from the encrypted data area. Keeping the container as the XTS origin
    // therefore yields the required base unit (for example 256 at byte 131072).
    reader.setXtsDecryptFrom(unlocked.tweakOriginBytes);
    return true;
}

std::vector<uint8_t> wrapVeraCrypt(const std::vector<uint8_t>& payload, const std::string& passwordUtf8,
                                   VeraCryptPrf prf, bool hidden) {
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

    std::vector<uint8_t> img(static_cast<size_t>(hostBytes), 0);
    std::vector<uint8_t> masterKey(kMasterKeyBytes);
    for (size_t i = 0; i < masterKey.size(); ++i) masterKey[i] = static_cast<uint8_t>(0x40 + i);

    uint8_t header[kHeaderBytes] = {};
    for (size_t i = 0; i < kSaltBytes; ++i) header[i] = static_cast<uint8_t>(0x70 + i);
    std::memcpy(header + kMagicOffset, "VERA", 4);
    wrBe16(header + kVersionOffset, 5);
    wrBe16(header + kVersionOffset + 2, 0x010b);
    wrBe64(header + kHiddenSizeOffset, hiddenSize);
    wrBe64(header + kVolumeSizeOffset, volumeSize);
    wrBe64(header + kEncryptedStartOffset, dataOffset);
    wrBe64(header + kEncryptedLengthOffset, payloadBytes);
    wrBe32(header + kSectorSizeOffset, 512);
    std::memcpy(header + kMasterKeyOffset, masterKey.data(), masterKey.size());
    wrBe32(header + kKeyAreaCrcOffset, crc32le(header + kMasterKeyOffset, kMasterKeyAreaBytes));
    wrBe32(header + kHeaderCrcOffset, crc32le(header + kMagicOffset, kHeaderCrcOffset - kMagicOffset));

    std::vector<uint8_t> headerKey(64, 0);
    if (!deriveHeaderKey(passwordUtf8, header, prf, headerKey.data())) return {};
    cryptXtsUnit(headerKey.data(), 0, header + kSaltBytes, kEncryptedHeaderBytes, true);
    scrub(headerKey);

    const uint64_t headerOffset = hidden ? kHiddenHeaderOffset : 0;
    std::memcpy(img.data() + headerOffset, header, sizeof(header));
    volatile uint8_t* hp = header;
    for (size_t i = 0; i < sizeof(header); ++i) hp[i] = 0;

    for (uint64_t off = 0; off < payloadBytes; off += 512) {
        uint8_t sec[512] = {};
        if (off < payload.size()) {
            const size_t n = std::min(size_t{512},
                                      std::min(static_cast<size_t>(payloadBytes - off),
                                               payload.size() - static_cast<size_t>(off)));
            std::memcpy(sec, payload.data() + off, n);
        }
        cryptXtsUnit(masterKey.data(), (dataOffset + off) / 512, sec, sizeof(sec), true);
        std::memcpy(img.data() + dataOffset + off, sec, sizeof(sec));
    }
    scrub(masterKey);
    return img;
}

} // namespace byteback
