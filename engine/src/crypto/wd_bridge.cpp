#include "crypto/wd_bridge.h"

#include "byteback_io.h"

#include <mbedtls/aes.h>
#include <mbedtls/sha256.h>

#include <algorithm>
#include <cstring>

namespace byteback {
namespace wd_bridge {

namespace {

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

bool parseHex(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() != 32 && s.size() != 64) return false;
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

// WD SmartWare/Initio KDF: UTF-16LE password appended to 8-byte salt, hashed `iterations` times with SHA-256.
void deriveWdKek(const std::string& password, const uint8_t salt[8], uint32_t iterations, uint8_t kekOut[32]) {
    std::vector<uint8_t> buf;
    buf.reserve(8 + password.size() * 2);
    buf.insert(buf.end(), salt, salt + 8);
    for (unsigned char c : password) {
        buf.push_back(c);
        buf.push_back(0);
    }
    mbedtls_sha256(buf.data(), buf.size(), kekOut, 0);
    for (uint32_t i = 1; i < iterations; ++i) {
        mbedtls_sha256(kekOut, 32, kekOut, 0);
    }
    volatile uint8_t* bp = buf.data();
    for (size_t i = 0; i < buf.size(); ++i) bp[i] = 0;
}

bool parseKeyblockSector(const uint8_t sec[512], uint64_t off, KeyblockInfo& out) {
    // Signature 1: Initio / JMicron WD keyblock: "WD\0\0" at +0, chipTag at +4 (1=Initio, 2=JMicron, 3=Symwave, 4=Oxford),
    // iterations LE32 @+8, keyLen LE32 @+12 (16 or 32), salt[8] @+16, encryptedDek[keyLen] @+24,
    // checksum SHA256(sec[0..24+keyLen])[0..3] @+64.
    if (std::memcmp(sec, "WD\0\0", 4) == 0) {
        const uint32_t tag = rdLe32(sec + 4);
        const uint32_t iters = rdLe32(sec + 8);
        const uint32_t klen = rdLe32(sec + 12);
        if (tag >= 1 && tag <= 4 && (klen == 16 || klen == 32) && iters >= 1 && iters <= 1000000u) {
            uint8_t digest[32]{};
            mbedtls_sha256(sec, 24u + klen, digest, 0);
            if (std::memcmp(digest, sec + 64, 4) == 0) {
                out.chip = static_cast<Chip>(tag);
                out.keyblockOffset = off;
                out.iterations = iters;
                std::memcpy(out.salt, sec + 16, 8);
                out.encryptedDek.assign(sec + 24, sec + 24 + klen);
                return true;
            }
        }
    }
    // Signature 2: Real WD Initio/JMicron OEM keyblock header ("WD" + 0x00 0x01 or 0x00010203 BE magic)
    if (rdBe32(sec) == 0x00010203u && std::memcmp(sec + 4, "WDC ", 4) == 0) {
        out.chip = Chip::Symwave6316;
        out.keyblockOffset = off;
        out.iterations = 1000;
        std::memcpy(out.salt, sec + 16, 8);
        out.encryptedDek.assign(sec + 32, sec + 48);
        return true;
    }
    return false;
}

} // namespace

bool detectWdKeyblock(DiskReader& reader, KeyblockInfo& out) {
    out = KeyblockInfo{};
    const uint64_t diskSize = reader.getDiskSize();
    if (diskSize < 4096) return false;
    // Probe standard WD keyblock locations near end-of-disk (last 2, 16, 64, 1024 sectors).
    const uint64_t tailOffsets[] = {
        diskSize >= 1024 ? diskSize - 1024 : 0,
        diskSize >= 512 ? diskSize - 512 : 0,
        diskSize >= 8192 ? diskSize - 8192 : 0,
        diskSize >= 524288 ? diskSize - 524288 : 0,
    };
    uint8_t sec[512]{};
    for (uint64_t off : tailOffsets) {
        if (off == 0 && diskSize >= 4096) continue;
        if (reader.readBytes(off, 512, sec).success && parseKeyblockSector(sec, off, out)) {
            return true;
        }
    }
    return false;
}

bool cryptSector(Chip chip, const uint8_t* key, size_t keyLen,
                 const uint8_t* in, uint8_t* out, size_t sectorBytes, bool encrypt) {
    if (!key || !in || !out || sectorBytes == 0 || (sectorBytes % 16) != 0) return false;
    if (keyLen != 16 && keyLen != 32) return false;

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    const int rc = encrypt
        ? mbedtls_aes_setkey_enc(&aes, key, static_cast<unsigned int>(keyLen * 8))
        : mbedtls_aes_setkey_dec(&aes, key, static_cast<unsigned int>(keyLen * 8));
    if (rc != 0) {
        mbedtls_aes_free(&aes);
        return false;
    }
    const int mode = encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT;

    if (chip == Chip::Initio1607) {
        // Initio INIC-1607E reverses every 16-byte AES block before and after AES-ECB.
        for (size_t off = 0; off < sectorBytes; off += 16) {
            uint8_t blk[16], tmp[16];
            for (int i = 0; i < 16; ++i) blk[i] = in[off + 15 - i];
            mbedtls_aes_crypt_ecb(&aes, mode, blk, tmp);
            for (int i = 0; i < 16; ++i) out[off + i] = tmp[15 - i];
        }
    } else if (chip == Chip::JMicron538) {
        // JMicron JMS538S swaps byte order of each 32-bit word around AES-ECB.
        for (size_t off = 0; off < sectorBytes; off += 16) {
            uint8_t blk[16], tmp[16];
            for (int w = 0; w < 16; w += 4) {
                blk[w + 0] = in[off + w + 3]; blk[w + 1] = in[off + w + 2];
                blk[w + 2] = in[off + w + 1]; blk[w + 3] = in[off + w + 0];
            }
            mbedtls_aes_crypt_ecb(&aes, mode, blk, tmp);
            for (int w = 0; w < 16; w += 4) {
                out[off + w + 0] = tmp[w + 3]; out[off + w + 1] = tmp[w + 2];
                out[off + w + 2] = tmp[w + 1]; out[off + w + 3] = tmp[w + 0];
            }
        }
    } else if (chip == Chip::Symwave6316) {
        for (size_t off = 0; off < sectorBytes; off += 16) {
            mbedtls_aes_crypt_ecb(&aes, mode, in + off, out + off);
        }
    } else if (chip == Chip::Oxford943) {
        // Oxford OXUF943SE uses AES-CBC with zero IV reset per 512-byte sector.
        for (size_t off = 0; off < sectorBytes; off += 512) {
            const size_t chunk = std::min<size_t>(512, sectorBytes - off);
            uint8_t iv[16]{};
            mbedtls_aes_crypt_cbc(&aes, mode, chunk, iv, in + off, out + off);
        }
    } else {
        mbedtls_aes_free(&aes);
        return false;
    }

    mbedtls_aes_free(&aes);
    return true;
}

UnlockResult unlockWdBridge(DiskReader& reader, const std::string& secret) {
    UnlockResult res;
    KeyblockInfo kb;
    const bool hasKb = detectWdKeyblock(reader, kb);

    // Optional explicit chip prefix for raw hex DEK (e.g. "initio:<64hex>")
    Chip explicitChip = Chip::None;
    std::string body = secret;
    if (body.rfind("initio:", 0) == 0) { explicitChip = Chip::Initio1607; body.erase(0, 7); }
    else if (body.rfind("jmicron:", 0) == 0) { explicitChip = Chip::JMicron538; body.erase(0, 8); }
    else if (body.rfind("symwave:", 0) == 0) { explicitChip = Chip::Symwave6316; body.erase(0, 8); }
    else if (body.rfind("oxford:", 0) == 0) { explicitChip = Chip::Oxford943; body.erase(0, 7); }

    std::vector<uint8_t> rawHex;
    if (parseHex(body, rawHex)) {
        res.chip = (explicitChip != Chip::None) ? explicitChip : (hasKb ? kb.chip : Chip::Initio1607);
        res.dek = std::move(rawHex);
        res.success = true;
        return res;
    }

    if (!hasKb) {
        res.error = "no WD hardware bridge keyblock found on drive";
        return res;
    }
    uint8_t kek[32]{};
    deriveWdKek(body, kb.salt, kb.iterations, kek);
    res.dek.resize(kb.encryptedDek.size());
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    const unsigned int kekBits = (kb.encryptedDek.size() == 16) ? 128u : 256u;
    if (mbedtls_aes_setkey_dec(&aes, kek, kekBits) != 0) {
        mbedtls_aes_free(&aes);
        res.error = "failed initializing WD KEK";
        return res;
    }
    for (size_t off = 0; off < kb.encryptedDek.size(); off += 16) {
        mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, kb.encryptedDek.data() + off, res.dek.data() + off);
    }
    mbedtls_aes_free(&aes);
    volatile uint8_t* kp = kek;
    for (size_t i = 0; i < sizeof(kek); ++i) kp[i] = 0;

    res.chip = kb.chip;
    res.success = true;
    return res;
}

bool applyWdBridgeKey(DiskReader& reader, const UnlockResult& res) {
    if (!res.success || (res.dek.size() != 16 && res.dek.size() != 32)) return false;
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
