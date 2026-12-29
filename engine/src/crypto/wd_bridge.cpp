#include "crypto/wd_bridge.h"

#include "byteback_io.h"

#include <mbedtls/aes.h>
#include <mbedtls/sha256.h>

#include <algorithm>
#include <cstring>

namespace byteback {
namespace wd_bridge {

namespace {

constexpr size_t kWrappedEnvelopeBytes = 48u; // [DEK(32B, zero-padded if 16B) || verify(16B)]

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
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

void scrubMem(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* q = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) q[i] = 0;
}

uint32_t crc32Ieee(const uint8_t* data, size_t len) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        c ^= data[i];
        for (int b = 0; b < 8; ++b) {
            c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
        }
    }
    return ~c;
}

bool isAllZero(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != 0) return false;
    }
    return true;
}

bool constantTimeEq(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

bool parseHex(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() != 32u && s.size() != 64u) return false;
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
            out.clear();
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

// Compute expected 16-byte inner verification trailer for a decrypted 32-byte DEK slot.
// - Initio INIC-1607E: LE32 CRC32(dekSlot[0..31]) || SHA-256(dek[0..dekLen])[0..11]
// - JMicron / Symwave / Oxford: SHA-256(dek[0..dekLen])[0..15]
void computeInnerVerify(Chip chip, const uint8_t dekSlot[32], size_t dekLen, uint8_t verifyOut[16]) {
    uint8_t digest[32]{};
    mbedtls_sha256(dekSlot, dekLen, digest, 0);
    if (chip == Chip::Initio1607) {
        wrLe32(verifyOut, crc32Ieee(dekSlot, 32));
        std::memcpy(verifyOut + 4, digest, 12);
    } else {
        std::memcpy(verifyOut, digest, 16);
    }
    scrubMem(digest, sizeof(digest));
}

bool parseKeyblockSector(const uint8_t sec[512], uint64_t off, KeyblockInfo& out) {
    out = KeyblockInfo{};

    // 1. JMicron JMS538S ("WDv1") — LE header + 48B AES-256-ECB envelope @+24 + LE32 CRC32 @+508
    if (std::memcmp(sec, "WDv1", 4) == 0) {
        const uint32_t ver = rdLe32(sec + 4);
        const uint32_t iters = rdLe32(sec + 8);
        const uint32_t klen = rdLe32(sec + 12);
        const uint32_t crcStored = rdLe32(sec + 508);
        if (ver == 1u && iters >= 1u && iters <= 1000000u && (klen == 16u || klen == 32u) &&
            crcStored == crc32Ieee(sec, 508u)) {
            out.chip = Chip::JMicron538;
            out.keyblockOffset = off;
            out.version = ver;
            out.iterations = iters;
            out.dekBytes = klen;
            std::memcpy(out.salt, sec + 16, 8);
            out.wrappedDekBlock.assign(sec + 24, sec + 24 + kWrappedEnvelopeBytes);
            return true;
        }
        return false;
    }

    // 2. Symwave SW6316 ("SYMW") — BE header + 16B IV @+24 + 48B AES-256-CBC envelope @+40 + BE32 CRC32 @+508
    if (std::memcmp(sec, "SYMW", 4) == 0) {
        const uint32_t ver = rdBe32(sec + 4);
        const uint32_t iters = rdBe32(sec + 8);
        const uint32_t klen = rdBe32(sec + 12);
        const uint32_t crcStored = rdBe32(sec + 508);
        if (ver == 1u && iters >= 1u && iters <= 1000000u && (klen == 16u || klen == 32u) &&
            crcStored == crc32Ieee(sec, 508u)) {
            out.chip = Chip::Symwave6316;
            out.keyblockOffset = off;
            out.version = ver;
            out.iterations = iters;
            out.dekBytes = klen;
            std::memcpy(out.salt, sec + 16, 8);
            std::memcpy(out.unwrapIv, sec + 24, 16);
            out.wrappedDekBlock.assign(sec + 40, sec + 40 + kWrappedEnvelopeBytes);
            return true;
        }
        return false;
    }

    // 3. Initio INIC-1607E ("WD\x01\x14") — LE header + 48B AES-128/256-ECB envelope @+24 + LE32 CRC32 @+508
    if (sec[0] == 'W' && sec[1] == 'D' && sec[2] == 0x01u && sec[3] == 0x14u) {
        const uint32_t ver = rdLe32(sec + 4);
        const uint32_t iters = rdLe32(sec + 8);
        const uint32_t klen = rdLe32(sec + 12);
        const uint32_t crcStored = rdLe32(sec + 508);
        if (ver == 1u && iters >= 1u && iters <= 1000000u && (klen == 16u || klen == 32u) &&
            crcStored == crc32Ieee(sec, 508u)) {
            out.chip = Chip::Initio1607;
            out.keyblockOffset = off;
            out.version = ver;
            out.iterations = iters;
            out.dekBytes = klen;
            std::memcpy(out.salt, sec + 16, 8);
            out.wrappedDekBlock.assign(sec + 24, sec + 24 + kWrappedEnvelopeBytes);
            return true;
        }
        return false;
    }

    // 4. Oxford OXUF943SE ("OXFD") — BE header + 16B IV @+24 + 48B AES-256-CBC envelope @+40 + BE32 CRC32 @+508
    if (std::memcmp(sec, "OXFD", 4) == 0) {
        const uint32_t ver = rdBe32(sec + 4);
        const uint32_t iters = rdBe32(sec + 8);
        const uint32_t klen = rdBe32(sec + 12);
        const uint32_t crcStored = rdBe32(sec + 508);
        if (ver == 1u && iters >= 1u && iters <= 1000000u && (klen == 16u || klen == 32u) &&
            crcStored == crc32Ieee(sec, 508u)) {
            out.chip = Chip::Oxford943;
            out.keyblockOffset = off;
            out.version = ver;
            out.iterations = iters;
            out.dekBytes = klen;
            std::memcpy(out.salt, sec + 16, 8);
            std::memcpy(out.unwrapIv, sec + 24, 16);
            out.wrappedDekBlock.assign(sec + 40, sec + 40 + kWrappedEnvelopeBytes);
            return true;
        }
        return false;
    }

    return false;
}

} // namespace

void deriveWdKek(const std::string& password, const uint8_t salt[8],
                 uint32_t iterations, uint8_t kekOut[32]) {
    if (iterations == 0u) iterations = kDefaultWdIterations;

    // Real WD bridge KDF (reallymine / wdpassport-utils / WOOT '15):
    // UTF-16LE("WDC." + password) [+ optional non-zero 8-byte keyblock salt],
    // iterated `iterations` times through SHA-256.
    const std::string prefixed = std::string("WDC.") + password;
    std::vector<uint8_t> buf;
    buf.reserve(prefixed.size() * 2u + 8u);
    for (unsigned char c : prefixed) {
        buf.push_back(c);
        buf.push_back(0x00u);
    }
    if (salt && !isAllZero(salt, 8)) {
        buf.insert(buf.end(), salt, salt + 8);
    }

    mbedtls_sha256(buf.data(), buf.size(), kekOut, 0);
    for (uint32_t i = 1; i < iterations; ++i) {
        mbedtls_sha256(kekOut, 32, kekOut, 0);
    }
    scrubMem(buf.data(), buf.size());
    buf.clear();
}

bool detectWdKeyblock(DiskReader& reader, KeyblockInfo& out) {
    out = KeyblockInfo{};
    const uint64_t diskSize = reader.getDiskSize();
    if (diskSize < 4096u) return false;

    // Probe standard WD keyblock locations near end-of-disk (last 1, 2, 4, 8, 16, 64, 1024 sectors).
    const uint64_t tailBack[] = {512ull, 1024ull, 2048ull, 4096ull, 8192ull, 32768ull, 524288ull};
    uint8_t sec[512]{};
    for (uint64_t back : tailBack) {
        if (diskSize < back + 512ull) continue;
        const uint64_t off = diskSize - back;
        if (reader.readBytes(off, 512, sec).success && parseKeyblockSector(sec, off, out)) {
            return true;
        }
    }
    return false;
}

bool WdBridgeSchedule::init(Chip chip, const uint8_t* key, size_t keyLen, bool needDecrypt) {
    clear();
    if (chip != Chip::Initio1607 && chip != Chip::JMicron538 &&
        chip != Chip::Symwave6316 && chip != Chip::Oxford943) {
        return false;
    }
    if (!key || (keyLen != 16u && keyLen != 32u)) return false;
    if (!aes_.init(key, keyLen, needDecrypt)) return false;
    chip_ = chip;
    return true;
}

void WdBridgeSchedule::clear() {
    aes_.clear();
    chip_ = Chip::None;
}

bool WdBridgeSchedule::cryptSector(const uint8_t* in, uint8_t* out, size_t sectorBytes, bool encrypt) const {
    if (!valid() || !in || !out || sectorBytes == 0 || (sectorBytes % 16u) != 0) return false;

    if (chip_ == Chip::Initio1607) {
        // Initio INIC-1607E reverses every 16-byte AES block before and after AES-ECB.
        for (size_t off = 0; off < sectorBytes; off += 16u) {
            uint8_t blk[16], tmp[16];
            for (int i = 0; i < 16; ++i) blk[i] = in[off + 15 - i];
            if (encrypt) aes_.encryptBlock(blk, tmp);
            else aes_.decryptBlock(blk, tmp);
            for (int i = 0; i < 16; ++i) out[off + i] = tmp[15 - i];
        }
        return true;
    }
    if (chip_ == Chip::JMicron538) {
        // JMicron JMS538S swaps byte order of each 32-bit word around AES-ECB.
        for (size_t off = 0; off < sectorBytes; off += 16u) {
            uint8_t blk[16], tmp[16];
            for (int w = 0; w < 16; w += 4) {
                blk[w + 0] = in[off + w + 3];
                blk[w + 1] = in[off + w + 2];
                blk[w + 2] = in[off + w + 1];
                blk[w + 3] = in[off + w + 0];
            }
            if (encrypt) aes_.encryptBlock(blk, tmp);
            else aes_.decryptBlock(blk, tmp);
            for (int w = 0; w < 16; w += 4) {
                out[off + w + 0] = tmp[w + 3];
                out[off + w + 1] = tmp[w + 2];
                out[off + w + 2] = tmp[w + 1];
                out[off + w + 3] = tmp[w + 0];
            }
        }
        return true;
    }
    if (chip_ == Chip::Symwave6316) {
        for (size_t off = 0; off < sectorBytes; off += 16u) {
            if (encrypt) aes_.encryptBlock(in + off, out + off);
            else aes_.decryptBlock(in + off, out + off);
        }
        return true;
    }
    if (chip_ == Chip::Oxford943) {
        // Oxford OXUF943SE uses AES-CBC with zero IV reset per 512-byte sector.
        static const uint8_t kZeroIv[16]{};
        for (size_t off = 0; off < sectorBytes; off += 512u) {
            const size_t chunk = std::min<size_t>(512u, sectorBytes - off);
            if (!aes_.cbcCrypt(kZeroIv, in + off, out + off, chunk, encrypt)) return false;
        }
        return true;
    }
    return false;
}

bool cryptSector(Chip chip, const uint8_t* key, size_t keyLen,
                 const uint8_t* in, uint8_t* out, size_t sectorBytes, bool encrypt) {
    WdBridgeSchedule sched;
    if (!sched.init(chip, key, keyLen, !encrypt)) return false;
    return sched.cryptSector(in, out, sectorBytes, encrypt);
}

bool buildWdKeyblock(Chip chip, const std::string& password, const uint8_t salt[8],
                     uint32_t iterations, const uint8_t* dek, size_t dekLen,
                     uint8_t sectorOut[512], const uint8_t ivOpt[16]) {
    if (!dek || !sectorOut || (dekLen != 16u && dekLen != 32u)) return false;
    if (chip != Chip::Initio1607 && chip != Chip::JMicron538 &&
        chip != Chip::Symwave6316 && chip != Chip::Oxford943) {
        return false;
    }
    if (iterations == 0u) iterations = kDefaultWdIterations;
    if (iterations > 1000000u) return false;

    std::memset(sectorOut, 0, 512);
    uint8_t saltBuf[8]{};
    if (salt) std::memcpy(saltBuf, salt, 8);

    uint8_t kek[32]{};
    deriveWdKek(password, saltBuf, iterations, kek);

    // Construct 48-byte plaintext DEK envelope: [DEK(32B zero-padded) || verify(16B)]
    uint8_t plainEnv[kWrappedEnvelopeBytes]{};
    std::memcpy(plainEnv, dek, dekLen);
    computeInnerVerify(chip, plainEnv, dekLen, plainEnv + 32);

    uint8_t encEnv[kWrappedEnvelopeBytes]{};
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    const unsigned int wrapKeyBits = (chip == Chip::Initio1607 && dekLen == 16u) ? 128u : 256u;
    if (mbedtls_aes_setkey_enc(&aes, kek, wrapKeyBits) != 0) {
        mbedtls_aes_free(&aes);
        scrubMem(kek, sizeof(kek));
        scrubMem(plainEnv, sizeof(plainEnv));
        return false;
    }

    uint8_t iv[16]{};
    if (chip == Chip::Symwave6316 || chip == Chip::Oxford943) {
        if (ivOpt) {
            std::memcpy(iv, ivOpt, 16);
        } else {
            // Deterministic non-zero IV when caller did not supply one explicitly.
            uint8_t ivSeed[32]{};
            uint8_t seedIn[12]{};
            std::memcpy(seedIn, saltBuf, 8);
            wrBe32(seedIn + 8, static_cast<uint32_t>(chip));
            mbedtls_sha256(seedIn, sizeof(seedIn), ivSeed, 0);
            std::memcpy(iv, ivSeed, 16);
            scrubMem(ivSeed, sizeof(ivSeed));
        }
        uint8_t ivCopy[16]{};
        std::memcpy(ivCopy, iv, 16);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, kWrappedEnvelopeBytes,
                              ivCopy, plainEnv, encEnv);
        scrubMem(ivCopy, sizeof(ivCopy));
    } else {
        // JMicron JMS538S (AES-256-ECB) & Initio INIC-1607E (AES-128/256-ECB)
        for (size_t off = 0; off < kWrappedEnvelopeBytes; off += 16u) {
            mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, plainEnv + off, encEnv + off);
        }
    }

    mbedtls_aes_free(&aes);
    scrubMem(kek, sizeof(kek));
    scrubMem(plainEnv, sizeof(plainEnv));

    if (chip == Chip::JMicron538) {
        std::memcpy(sectorOut, "WDv1", 4);
        wrLe32(sectorOut + 4, 1u);
        wrLe32(sectorOut + 8, iterations);
        wrLe32(sectorOut + 12, static_cast<uint32_t>(dekLen));
        std::memcpy(sectorOut + 16, saltBuf, 8);
        std::memcpy(sectorOut + 24, encEnv, kWrappedEnvelopeBytes);
        wrLe32(sectorOut + 508, crc32Ieee(sectorOut, 508u));
    } else if (chip == Chip::Symwave6316) {
        std::memcpy(sectorOut, "SYMW", 4);
        wrBe32(sectorOut + 4, 1u);
        wrBe32(sectorOut + 8, iterations);
        wrBe32(sectorOut + 12, static_cast<uint32_t>(dekLen));
        std::memcpy(sectorOut + 16, saltBuf, 8);
        std::memcpy(sectorOut + 24, iv, 16);
        std::memcpy(sectorOut + 40, encEnv, kWrappedEnvelopeBytes);
        wrBe32(sectorOut + 508, crc32Ieee(sectorOut, 508u));
    } else if (chip == Chip::Initio1607) {
        sectorOut[0] = 'W';
        sectorOut[1] = 'D';
        sectorOut[2] = 0x01u;
        sectorOut[3] = 0x14u;
        wrLe32(sectorOut + 4, 1u);
        wrLe32(sectorOut + 8, iterations);
        wrLe32(sectorOut + 12, static_cast<uint32_t>(dekLen));
        std::memcpy(sectorOut + 16, saltBuf, 8);
        std::memcpy(sectorOut + 24, encEnv, kWrappedEnvelopeBytes);
        wrLe32(sectorOut + 508, crc32Ieee(sectorOut, 508u));
    } else if (chip == Chip::Oxford943) {
        std::memcpy(sectorOut, "OXFD", 4);
        wrBe32(sectorOut + 4, 1u);
        wrBe32(sectorOut + 8, iterations);
        wrBe32(sectorOut + 12, static_cast<uint32_t>(dekLen));
        std::memcpy(sectorOut + 16, saltBuf, 8);
        std::memcpy(sectorOut + 24, iv, 16);
        std::memcpy(sectorOut + 40, encEnv, kWrappedEnvelopeBytes);
        wrBe32(sectorOut + 508, crc32Ieee(sectorOut, 508u));
    }

    return true;
}

UnlockResult unlockWdBridge(DiskReader& reader, const std::string& secret) {
    UnlockResult res;
    KeyblockInfo kb;
    const bool hasKb = detectWdKeyblock(reader, kb);

    // Optional explicit chip prefix for raw hex DEK (e.g. "jmicron:<64hex>")
    Chip explicitChip = Chip::None;
    std::string body = secret;
    if (body.rfind("initio:", 0) == 0) { explicitChip = Chip::Initio1607; body.erase(0, 7); }
    else if (body.rfind("jmicron:", 0) == 0) { explicitChip = Chip::JMicron538; body.erase(0, 8); }
    else if (body.rfind("symwave:", 0) == 0) { explicitChip = Chip::Symwave6316; body.erase(0, 8); }
    else if (body.rfind("oxford:", 0) == 0) { explicitChip = Chip::Oxford943; body.erase(0, 7); }

    std::vector<uint8_t> rawHex;
    if (!body.empty() && parseHex(body, rawHex)) {
        res.chip = (explicitChip != Chip::None) ? explicitChip : (hasKb ? kb.chip : Chip::JMicron538);
        res.dek = std::move(rawHex);
        res.success = true;
        return res;
    }

    if (!hasKb || kb.wrappedDekBlock.size() != kWrappedEnvelopeBytes) {
        res.error = "no valid WD hardware bridge keyblock found on drive";
        return res;
    }

    // Derive KEK via SHA-256xN over UTF-16LE("WDC." + password) [+ salt].
    // Empty `body` ("") derives the factory-default passwordless WD bridge KEK!
    uint8_t kek[32]{};
    deriveWdKek(body, kb.salt, kb.iterations, kek);

    uint8_t plainEnv[kWrappedEnvelopeBytes]{};
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    const unsigned int wrapKeyBits = (kb.chip == Chip::Initio1607 && kb.dekBytes == 16u) ? 128u : 256u;
    if (mbedtls_aes_setkey_dec(&aes, kek, wrapKeyBits) != 0) {
        mbedtls_aes_free(&aes);
        scrubMem(kek, sizeof(kek));
        res.error = "failed initializing WD KEK";
        return res;
    }

    if (kb.chip == Chip::Symwave6316 || kb.chip == Chip::Oxford943) {
        uint8_t ivCopy[16]{};
        std::memcpy(ivCopy, kb.unwrapIv, 16);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, kWrappedEnvelopeBytes,
                              ivCopy, kb.wrappedDekBlock.data(), plainEnv);
        scrubMem(ivCopy, sizeof(ivCopy));
    } else {
        for (size_t off = 0; off < kWrappedEnvelopeBytes; off += 16u) {
            mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT,
                                  kb.wrappedDekBlock.data() + off, plainEnv + off);
        }
    }
    mbedtls_aes_free(&aes);
    scrubMem(kek, sizeof(kek));

    // Strictly verify the unwrapped DEK checksum & padding so wrong passwords ALWAYS fail closed!
    uint8_t expectedVerify[16]{};
    computeInnerVerify(kb.chip, plainEnv, kb.dekBytes, expectedVerify);
    const bool verifyOk = constantTimeEq(plainEnv + 32, expectedVerify, 16u);
    const bool padOk = (kb.dekBytes == 32u) || isAllZero(plainEnv + 16, 16u);
    scrubMem(expectedVerify, sizeof(expectedVerify));

    if (!verifyOk || !padOk) {
        scrubMem(plainEnv, sizeof(plainEnv));
        res.error = "wrong WD bridge password or corrupted keyblock verification";
        res.success = false;
        return res;
    }

    res.dek.assign(plainEnv, plainEnv + kb.dekBytes);
    scrubMem(plainEnv, sizeof(plainEnv));
    res.chip = kb.chip;
    res.success = true;
    return res;
}

bool applyWdBridgeKey(DiskReader& reader, const UnlockResult& res) {
    if (!res.success || (res.dek.size() != 16u && res.dek.size() != 32u)) return false;
    DiskReader::DiskCipherMode mode = DiskReader::DiskCipherMode::Xts;
    switch (res.chip) {
        case Chip::Initio1607:  mode = DiskReader::DiskCipherMode::WdInitio1607; break;
        case Chip::JMicron538:  mode = DiskReader::DiskCipherMode::WdJMicron538; break;
        case Chip::Symwave6316: mode = DiskReader::DiskCipherMode::WdSymwave6316; break;
        case Chip::Oxford943:   mode = DiskReader::DiskCipherMode::WdOxford943; break;
        default: return false;
    }
    return reader.setBitLockerFvek(res.dek.data(), res.dek.size(), mode);
}

} // namespace wd_bridge
} // namespace byteback
