#include "fs/bitlocker_unlock.h"
#include "fs/bitlocker_fve.h"
#include "fs/partition_scanner.h"
#include "crypto/byteback_aes.h"
#include "crypto/byteback_sha256.h"
#include "crypto/byteback_aes_ccm.h"
#include "recovery/path_util.h"
#include <fstream>
#include <functional>
#include <cstring>

namespace byteback {

namespace {

constexpr uint16_t kProtectClearKey = 0x0000;
constexpr uint16_t kProtectRecovery = 0x0800;
constexpr uint16_t kProtectPassword = 0x2000;
constexpr uint16_t kProtectTpm = 0x0100;
constexpr uint16_t kProtectStartup = 0x0200;
constexpr uint16_t kProtectTpmPin = 0x0500;
constexpr uint16_t kEntryFvek = 0x0003;
constexpr uint16_t kEntryVolumeHeaderBlock = 0x0007;
constexpr uint16_t kValueKey = 0x0001;
constexpr uint16_t kValueVmk = 0x0008;
constexpr uint16_t kValueExternalKey = 0x0009;
constexpr uint16_t kValueStretch = 0x0003;
constexpr uint16_t kValueAesCcm = 0x0005;
constexpr uint32_t kKeyTypeVmk = 0x00000001;
constexpr uint32_t kKeyTypeFvek = 0x00000002;
constexpr size_t kStretchIterations = 1u << 20; // 0x100000 per MS-BITLOCKER / libbde

uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint16_t le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint64_t le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

DiskReader::DiskCipherMode mapBitLockerCipherMode(uint32_t method, size_t fvekSize) {
    switch (method) {
        case 1:
        case 0x8000:
            return DiskReader::DiskCipherMode::BitLockerAes128CbcElephant;
        case 2:
        case 0x8001:
            return DiskReader::DiskCipherMode::BitLockerAes256CbcElephant;
        case 3:
        case 0x8002:
            return DiskReader::DiskCipherMode::BitLockerAes128Cbc;
        case 4:
        case 0x8003:
            return DiskReader::DiskCipherMode::BitLockerAes256Cbc;
        default:
            return (fvekSize == 16) ? DiskReader::DiskCipherMode::BitLockerAes128Cbc
                                    : DiskReader::DiskCipherMode::Xts;
    }
}

void scrubMemory(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) vp[i] = 0;
}

// Portable RFC 3629 UTF-8 -> UTF-16LE encoder (handles 1/2/3/4-byte sequences,
// including non-ASCII BMP characters such as Turkish diacritics and UTF-16 surrogate pairs).
void utf8ToUtf16Le(const std::string& passwordUtf8, std::vector<uint8_t>& wide) {
    wide.clear();
    if (passwordUtf8.empty()) return;
    wide.reserve(passwordUtf8.size() * 2);

    auto emit16 = [&](uint16_t u) {
        wide.push_back(static_cast<uint8_t>(u & 0xFFu));
        wide.push_back(static_cast<uint8_t>((u >> 8) & 0xFFu));
    };

    const size_t n = passwordUtf8.size();
    size_t i = 0;
    while (i < n) {
        const uint8_t b0 = static_cast<uint8_t>(passwordUtf8[i]);
        uint32_t cp = 0xFFFDu;
        if (b0 < 0x80u) {
            cp = b0;
            i += 1;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < n) {
            const uint8_t b1 = static_cast<uint8_t>(passwordUtf8[i + 1]);
            if ((b1 & 0xC0u) == 0x80u) {
                const uint32_t v = ((static_cast<uint32_t>(b0 & 0x1Fu)) << 6) |
                                   static_cast<uint32_t>(b1 & 0x3Fu);
                if (v >= 0x80u) {
                    cp = v;
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < n) {
            const uint8_t b1 = static_cast<uint8_t>(passwordUtf8[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(passwordUtf8[i + 2]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
                const uint32_t v = ((static_cast<uint32_t>(b0 & 0x0Fu)) << 12) |
                                   ((static_cast<uint32_t>(b1 & 0x3Fu)) << 6) |
                                   static_cast<uint32_t>(b2 & 0x3Fu);
                if (v >= 0x800u && !(v >= 0xD800u && v <= 0xDFFFu)) {
                    cp = v;
                    i += 3;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < n) {
            const uint8_t b1 = static_cast<uint8_t>(passwordUtf8[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(passwordUtf8[i + 2]);
            const uint8_t b3 = static_cast<uint8_t>(passwordUtf8[i + 3]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
                const uint32_t v = ((static_cast<uint32_t>(b0 & 0x07u)) << 18) |
                                   ((static_cast<uint32_t>(b1 & 0x3Fu)) << 12) |
                                   ((static_cast<uint32_t>(b2 & 0x3Fu)) << 6) |
                                   static_cast<uint32_t>(b3 & 0x3Fu);
                if (v >= 0x10000u && v <= 0x10FFFFu) {
                    cp = v;
                    i += 4;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }

        if (cp <= 0xFFFFu) {
            emit16(static_cast<uint16_t>(cp));
        } else {
            const uint32_t u = cp - 0x10000u;
            emit16(static_cast<uint16_t>(0xD800u | (u >> 10)));
            emit16(static_cast<uint16_t>(0xDC00u | (u & 0x3FFu)));
        }
    }
}

uint32_t detectBitLockerSectorBytes(DiskReader& reader, uint64_t volumeOffsetBytes) {
    const uint32_t fallback = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    uint8_t boot[512]{};
    if (readComplete(reader.readBytes(volumeOffsetBytes, sizeof(boot), boot), sizeof(boot)) &&
        std::memcmp(boot + 3, "-FVE-FS-", 8) == 0) {
        const uint16_t bpbSs = le16(boot + 0x0B);
        if (bpbSs == 512u || bpbSs == 4096u) {
            return static_cast<uint32_t>(bpbSs);
        }
    }
    return fallback;
}

uint64_t detectBitLockerEndBytes(DiskReader& reader, uint64_t volumeOffsetBytes, uint32_t cryptoSs) {
    const uint32_t readerSs = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    const uint64_t diskSize = reader.getDiskSize();

    // 1. If the BitLocker volume lives inside a GPT/MBR/APM partition, honor exact partition bounds.
    if (volumeOffsetBytes > 0) {
        PartitionScanner ps(&reader);
        auto gpt = ps.parseGPT();
        auto mbr = ps.parseMBR();
        auto apm = ps.parseAPM();
        const auto& parts = !gpt.empty() ? gpt : (!mbr.empty() ? mbr : apm);
        for (const auto& p : parts) {
            if (p.startSector == 0 || p.sizeInSectors == 0) continue;
            const uint64_t startBytes = static_cast<uint64_t>(p.startSector) * readerSs;
            if (startBytes == volumeOffsetBytes) {
                if (p.sizeInSectors <= (UINT64_MAX - volumeOffsetBytes) / readerSs) {
                    return volumeOffsetBytes + static_cast<uint64_t>(p.sizeInSectors) * readerSs;
                }
            }
        }
    }

    // 2. Otherwise inspect BitLocker FVE metadata encrypted_volume_size (header+0x10) or BPB total sectors.
    uint8_t boot[512]{};
    if (!readComplete(reader.readBytes(volumeOffsetBytes, sizeof(boot), boot), sizeof(boot)) ||
        std::memcmp(boot + 3, "-FVE-FS-", 8) != 0) {
        return 0;
    }

    for (size_t off : {size_t{0xB0}, size_t{0xB8}, size_t{0xC0}, size_t{0xA0}}) {
        const uint64_t metaOff = le64(boot + off);
        if (metaOff == 0 || metaOff > UINT64_MAX - volumeOffsetBytes) continue;
        uint8_t hdr64[64]{};
        if (readComplete(reader.readBytes(volumeOffsetBytes + metaOff, sizeof(hdr64), hdr64), sizeof(hdr64)) &&
            std::memcmp(hdr64, "-FVE-FS-", 8) == 0) {
            const uint64_t encVolSize = le64(hdr64 + 0x10);
            if (encVolSize >= cryptoSs && (encVolSize % cryptoSs) == 0 &&
                encVolSize <= UINT64_MAX - volumeOffsetBytes &&
                (diskSize == 0 || volumeOffsetBytes + encVolSize <= diskSize)) {
                return volumeOffsetBytes + encVolSize;
            }
            break;
        }
    }

    uint64_t totalSecs = le64(boot + 0x28);
    if (totalSecs == 0) totalSecs = le32(boot + 0x20);
    if (totalSecs > 0 && cryptoSs > 0 && totalSecs <= (UINT64_MAX - volumeOffsetBytes) / cryptoSs) {
        const uint64_t volBytes = totalSecs * cryptoSs;
        if (diskSize == 0 || volumeOffsetBytes + volBytes <= diskSize) {
            return volumeOffsetBytes + volBytes;
        }
    }
    return 0;
}

void stretchRecoveryPassword(const std::string& passwordUtf8, uint8_t out[32]) {
    std::vector<uint8_t> wide;
    utf8ToUtf16Le(passwordUtf8, wide);
    crypto::sha256(wide.data(), wide.size(), out);
    scrubMemory(wide.data(), wide.size());
    for (size_t i = 1; i < kStretchIterations; ++i) {
        crypto::sha256(out, 32, out);
    }
}


void hashPasswordUtf8(const std::string& passwordUtf8, uint8_t out[32]) {
    std::vector<uint8_t> wide;
    utf8ToUtf16Le(passwordUtf8, wide);
    crypto::sha256(wide.data(), wide.size(), out);
    scrubMemory(wide.data(), wide.size());
    crypto::sha256(out, 32, out);
}

struct PasswordKeyData {
    uint8_t lastSha256[32];
    uint8_t initialSha256[32];
    uint8_t salt[16];
    uint64_t count;
};
static_assert(sizeof(PasswordKeyData) == 88, "BitLocker PasswordKeyData must be 88 bytes");

inline bool fveEntriesStart(const std::vector<uint8_t>& meta, size_t& posOut) {
    if (meta.size() < 112) return false;
    const uint32_t headerSize = le32(meta.data() + 64 + 8);
    if (headerSize < 48 || headerSize > meta.size() - 64) return false;
    posOut = size_t{64} + static_cast<size_t>(headerSize);
    return true;
}

void stretchInitialHash(const uint8_t initialSha256[32], const uint8_t salt[16], uint8_t out[32]) {
    PasswordKeyData data{};
    std::memcpy(data.initialSha256, initialSha256, 32);
    std::memcpy(data.salt, salt, 16);
    for (uint64_t i = 0; i < 0xfffff; ++i) {
        data.count = i;
        crypto::sha256(reinterpret_cast<const uint8_t*>(&data), sizeof(data), data.lastSha256);
    }
    data.count = 0xfffff;
    crypto::sha256(reinterpret_cast<const uint8_t*>(&data), sizeof(data), out);
    scrubMemory(&data, sizeof(data));
}

bool decryptKeyBlob(const uint8_t key[32], const uint8_t* blob, size_t blobLen,
                    std::vector<uint8_t>& plain) {
    if (!blob || blobLen < 12 + 16 + 8) return false;
    uint16_t encSize = le16(blob + 4);
    if (encSize < 28 || static_cast<size_t>(8 + encSize) > blobLen) return false;
    const uint8_t* enc = blob + 8;
    size_t ctLen = encSize;
    if (ctLen <= 28) return false;
    const size_t ptLen = ctLen - 12 - 16;
    plain.resize(ptLen);
    // Real Microsoft BitLocker FVE_DATUM_AES_CCM: [nonce:12][tag:16][ct:ptLen].
    if (crypto::aesCcmDecryptDetached(key, enc, enc + 12, enc + 28, ptLen, plain.data())) {
        return true;
    }
    // Compatibility fallback for trailing-tag RFC 3610 fixtures: [nonce:12][ct:ptLen][tag:16].
    if (crypto::aesCcmDecrypt(key, enc, enc + 12, ctLen - 12, plain.data(), ptLen)) {
        return true;
    }
    plain.clear();
    return false;
}

bool decryptAesCcmValue(const uint8_t key[32], const uint8_t* val, size_t vlen,
                         std::vector<uint8_t>& plain) {
    if (!val || vlen <= 12 + 16) return false;
    const size_t ptLen = vlen - 12 - 16;
    plain.resize(ptLen);
    // Real Microsoft BitLocker FVE_DATUM_AES_CCM: [nonce:12][tag:16][ct:ptLen].
    if (crypto::aesCcmDecryptDetached(key, val, val + 12, val + 28, ptLen, plain.data())) {
        return true;
    }
    // Compatibility fallback for trailing-tag RFC 3610 fixtures.
    if (crypto::aesCcmDecrypt(key, val, val + 12, vlen - 12, plain.data(), ptLen)) {
        return true;
    }
    plain.clear();
    return false;
}

bool parseDecryptedKey(const std::vector<uint8_t>& plain, uint32_t wantType,
                       std::vector<uint8_t>& keyOut, uint32_t* methodOut = nullptr) {
    // Real Microsoft BitLocker FVE_DATUM_KEY (12-byte header):
    //   u16 datum_size, u16 entry_type, u16 value_type (0x0001 = KEY),
    //   u16 error_status, u32 encryption_method, raw key bytes at offset 12.
    if (plain.size() >= 12 + 16) {
        const uint16_t datumSize = le16(plain.data());
        const uint16_t valueType = le16(plain.data() + 4);
        if (valueType == 0x0001u && datumSize >= 12 + 16 && datumSize <= plain.size()) {
            const size_t klen = datumSize - 12u;
            if (klen == 16 || klen == 32 || klen == 64) {
                if (methodOut) *methodOut = le32(plain.data() + 8);
                keyOut.assign(plain.begin() + 12, plain.begin() + 12 + static_cast<ptrdiff_t>(klen));
                return true;
            }
        }
    }
    // Legacy synthetic fixture format: u32 keySize, u32 keyType, key @16.
    if (plain.size() < 16) return false;
    uint32_t keySize = le32(plain.data());
    uint32_t keyType = le32(plain.data() + 4);
    if (keyType != wantType) return false;
    if (keySize == 0 || keySize > 128 || 16 + keySize > plain.size()) return false;
    keyOut.assign(plain.begin() + 16, plain.begin() + 16 + keySize);
    return true;
}

bool readMetadata(DiskReader& reader, uint64_t volumeOffsetBytes, std::vector<uint8_t>& meta) {
    uint32_t ss = reader.getSectorSize();
    if (ss == 0) ss = 512;
    std::vector<uint8_t> boot(ss);
    if (!reader.readSectors(volumeOffsetBytes, ss, boot.data()).success) return false;
    if (boot.size() < 0xA8 || std::memcmp(boot.data() + 3, "-FVE-FS-", 8) != 0) return false;

    auto rdLe64 = [&](size_t off) {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(boot[off + i]) << (8 * i);
        return v;
    };
    std::vector<uint64_t> candidates;
    if (boot.size() >= 0xC8) {
        // Real Windows BitLocker boot sector stores 3 redundant metadata offsets at 0xB0, 0xB8, 0xC0.
        for (size_t off : {size_t{0xB0}, size_t{0xB8}, size_t{0xC0}}) {
            const uint64_t cand = rdLe64(off);
            if (cand != 0) candidates.push_back(cand);
        }
    }
    const uint64_t legacyOff = rdLe64(0xA0);
    if (legacyOff != 0) candidates.push_back(legacyOff);

    meta.resize(64 * 1024);
    for (uint64_t metaOff : candidates) {
        if (metaOff > UINT64_MAX - volumeOffsetBytes) continue;
        const uint64_t absOff = volumeOffsetBytes + metaOff;
        if (absOff % ss != 0) continue;
        if (!reader.readSectors(absOff, static_cast<uint32_t>(meta.size()), meta.data()).success) {
            continue;
        }
        if (std::memcmp(meta.data(), "-FVE-FS-", 8) == 0) return true;
    }
    meta.clear();
    return false;
}

bool findLegacyEntry(const std::vector<uint8_t>& meta, uint16_t entryType,
                     const uint8_t*& value, size_t& valueLen) {
    if (meta.size() < 64 + 72) return false;
    size_t pos = 64 + 72;
    while (pos + 8 <= meta.size()) {
        uint16_t type = le16(meta.data() + pos);
        uint32_t vsize = le32(meta.data() + pos + 4);
        size_t entrySize = 8 + vsize;
        if (vsize > meta.size() || pos + entrySize > meta.size()) break;
        if (type == entryType) {
            value = meta.data() + pos + 8;
            valueLen = vsize;
            return true;
        }
        pos += entrySize;
    }
    return false;
}

bool walkNestedEntries(const uint8_t* data, size_t len,
                       const std::function<bool(uint16_t valueType, const uint8_t* vdata, size_t vlen)>& fn) {
    size_t pos = 0;
    while (pos + 8 <= len) {
        uint16_t esize = le16(data + pos);
        if (esize < 8 || pos + esize > len) break;
        uint16_t vtype = le16(data + pos + 4);
        const uint8_t* vdata = data + pos + 8;
        size_t vlen = esize - 8;
        if (!fn(vtype, vdata, vlen)) return false;
        pos += esize;
    }
    return true;
}

struct ProtectorMaterial {
    const uint8_t* aesBlob = nullptr;
    size_t aesBlobLen = 0;
    const uint8_t* stretchSalt = nullptr;
    bool passwordKdf = false;
};

bool parseVmkProperties(const uint8_t* props, size_t propsLen, uint16_t protectType,
                        ProtectorMaterial& out) {
    out = ProtectorMaterial{};
    out.passwordKdf = (protectType == kProtectPassword);
    const uint8_t* stretchSalt = nullptr;
    const uint8_t* aesVal = nullptr;
    size_t aesLen = 0;

    walkNestedEntries(props, propsLen, [&](uint16_t vtype, const uint8_t* vdata, size_t vlen) -> bool {
        if (vtype == kValueStretch && vlen >= 20) {
            stretchSalt = vdata + 4;
            walkNestedEntries(vdata + 20, vlen - 20, [&](uint16_t nestedType, const uint8_t* nestedData,
                                                          size_t nestedLen) -> bool {
                if (nestedType == kValueAesCcm) {
                    aesVal = nestedData;
                    aesLen = nestedLen;
                }
                return true;
            });
        } else if (vtype == kValueAesCcm) {
            aesVal = vdata;
            aesLen = vlen;
        }
        return true;
    });

    if (!aesVal) return false;
    if (out.passwordKdf && !stretchSalt) return false;
    out.stretchSalt = stretchSalt;
    out.aesBlob = aesVal;
    out.aesBlobLen = aesLen;
    return true;
}

bool collectProtectors(const std::vector<uint8_t>& meta, uint16_t protectType,
                       std::vector<ProtectorMaterial>& out) {
    out.clear();
    size_t pos = 0;
    if (!fveEntriesStart(meta, pos)) return false;
    while (pos + 8 <= meta.size()) {
        uint16_t esize = le16(meta.data() + pos);
        if (esize < 8 || pos + esize > meta.size()) break;
        uint16_t vtype = le16(meta.data() + pos + 4);
        const uint8_t* vdata = meta.data() + pos + 8;
        size_t vlen = esize - 8;
        if (vtype == kValueVmk && vlen >= 28) {
            uint16_t prot = le16(vdata + 26);
            ProtectorMaterial mat;
            if (prot == protectType && parseVmkProperties(vdata + 28, vlen - 28, protectType, mat)) {
                out.push_back(mat);
            }
        }
        pos += esize;
    }
    if (!out.empty()) return true;

    const uint8_t* legacy = nullptr;
    size_t legacyLen = 0;
    if (findLegacyEntry(meta, protectType, legacy, legacyLen)) {
        ProtectorMaterial mat;
        mat.aesBlob = legacy;
        mat.aesBlobLen = legacyLen;
        mat.passwordKdf = (protectType == kProtectPassword);
        out.push_back(mat);
        return true;
    }
    return false;
}

std::string unsupportedProtectorHint(const std::vector<uint8_t>& meta) {
    size_t pos = 0;
    if (!fveEntriesStart(meta, pos)) return "TPM/startup-key/password unsupported";
    bool tpm = false;
    bool startup = false;
    while (pos + 8 <= meta.size()) {
        uint16_t esize = le16(meta.data() + pos);
        if (esize < 8 || pos + esize > meta.size()) break;
        uint16_t vtype = le16(meta.data() + pos + 4);
        const uint8_t* vdata = meta.data() + pos + 8;
        size_t vlen = esize - 8;
        if (vtype == kValueVmk && vlen >= 28) {
            uint16_t prot = le16(vdata + 26);
            if (prot == kProtectTpm || prot == kProtectTpmPin) tpm = true;
            if (prot == kProtectStartup) startup = true;
        }
        pos += esize;
    }
    // CA-052: machine codes — the renderer localizes them (i18n "note.*").
    if (tpm && startup) return "bitlocker.tpm_key_only";
    if (tpm) return "bitlocker.tpm_only";
    if (startup) return "bitlocker.bek_only";
    return "bitlocker.protector_unsupported";
}

bool deriveKeyFromPassword(const std::string& passwordUtf8, const ProtectorMaterial& material,
                           uint8_t out[32]) {
    if (material.passwordKdf) {
        if (!material.stretchSalt) return false;
        deriveBitLockerPasswordKey(passwordUtf8, material.stretchSalt, out);
        return true;
    }
    if (material.stretchSalt) {
        return deriveBitLockerRecoveryKey(passwordUtf8, material.stretchSalt, out);
    }
    stretchRecoveryPassword(passwordUtf8, out);
    return true;
}

bool decryptProtectorBlob(const uint8_t key[32], const ProtectorMaterial& material,
                          std::vector<uint8_t>& plain) {
    if (material.passwordKdf || material.stretchSalt != nullptr) {
        return decryptAesCcmValue(key, material.aesBlob, material.aesBlobLen, plain);
    }
    return decryptKeyBlob(key, material.aesBlob, material.aesBlobLen, plain);
}

bool finishUnwrapFvek(DiskReader& reader, uint64_t volumeOffsetBytes,
                      const std::vector<uint8_t>& meta, std::vector<uint8_t>& vmk,
                      BitLockerUnlockResult& result) {
    const uint8_t* fvekValue = nullptr;
    size_t fvekLen = 0;
    uint64_t hdrBlockOffset = 0;
    uint64_t hdrBlockSize = 0;
    uint32_t headerMethod = 0;
    if (meta.size() >= 64 + 0x28) {
        headerMethod = le32(meta.data() + 64 + 0x24);
    }
    // Standard FVE metadata walk first; fall back to legacy entry layout only if absent.
    size_t pos = 0;
    if (fveEntriesStart(meta, pos)) {
        while (pos + 8 <= meta.size()) {
            uint16_t esize = le16(meta.data() + pos);
            if (esize < 8 || pos + esize > meta.size()) break;
            uint16_t etype = le16(meta.data() + pos + 2);
            const size_t vlen = static_cast<size_t>(esize - 8);
            const uint8_t* vdata = meta.data() + pos + 8;
            if (etype == kEntryFvek && !fvekValue) {
                fvekValue = vdata;
                fvekLen = vlen;
            } else if (etype == kEntryVolumeHeaderBlock && vlen >= 16 && hdrBlockSize == 0) {
                hdrBlockOffset = le64(vdata);
                hdrBlockSize = le64(vdata + 8);
            }
            pos += esize;
        }
    }
    if (!fvekValue || fvekLen == 0) {
        findLegacyEntry(meta, kEntryFvek, fvekValue, fvekLen);
    }
    if (!fvekValue || fvekLen == 0) {
        scrubMemory(vmk.data(), vmk.size());
        result.error = "FVEK entry (0x0003) not found";
        return false;
    }

    std::vector<uint8_t> fvekPlain;
    if (!decryptKeyBlob(vmk.data(), fvekValue, fvekLen, fvekPlain) &&
        !decryptAesCcmValue(vmk.data(), fvekValue, fvekLen, fvekPlain)) {
        scrubMemory(vmk.data(), vmk.size());
        scrubMemory(fvekPlain.data(), fvekPlain.size());
        result.error = "FVEK decrypt failed";
        return false;
    }
    scrubMemory(vmk.data(), vmk.size());

    std::vector<uint8_t> fvek;
    uint32_t datumMethod = 0;
    if (!parseDecryptedKey(fvekPlain, kKeyTypeFvek, fvek, &datumMethod) ||
        (fvek.size() != 16 && fvek.size() != 32 && fvek.size() != 64)) {
        scrubMemory(fvekPlain.data(), fvekPlain.size());
        scrubMemory(fvek.data(), fvek.size());
        result.error = "FVEK parse failed";
        return false;
    }
    scrubMemory(fvekPlain.data(), fvekPlain.size());

    result.fvek = std::move(fvek);
    result.encryptionMethod = datumMethod != 0 ? datumMethod : headerMethod;

    // Extract and decrypt relocated NTFS/volume boot sectors (FVE entry 0x0007)
    // so DiskReader serves the real boot sector at volume offset 0 instead of -FVE-FS-.
    // Honor BPB bytesPerSector (4096 on 4Kn raw images even when reader sector size is 512).
    const uint32_t ss = detectBitLockerSectorBytes(reader, volumeOffsetBytes);
    if (hdrBlockOffset > 0 && hdrBlockSize >= ss && hdrBlockSize <= 65536u &&
        (hdrBlockOffset % ss) == 0 && (hdrBlockSize % ss) == 0 &&
        hdrBlockOffset <= UINT64_MAX - volumeOffsetBytes) {
        std::vector<uint8_t> raw(static_cast<size_t>(hdrBlockSize), 0);
        if (readComplete(reader.readBytes(volumeOffsetBytes + hdrBlockOffset,
                                          static_cast<uint32_t>(raw.size()), raw.data()),
                         raw.size())) {
            const DiskReader::DiskCipherMode mode =
                mapBitLockerCipherMode(result.encryptionMethod, result.fvek.size());
            const bool isCbc = (mode == DiskReader::DiskCipherMode::BitLockerAes128Cbc ||
                                mode == DiskReader::DiskCipherMode::BitLockerAes256Cbc ||
                                mode == DiskReader::DiskCipherMode::BitLockerAes128CbcElephant ||
                                mode == DiskReader::DiskCipherMode::BitLockerAes256CbcElephant);
            const bool withElephant = (mode == DiskReader::DiskCipherMode::BitLockerAes128CbcElephant ||
                                       mode == DiskReader::DiskCipherMode::BitLockerAes256CbcElephant);
            const size_t cbcAesKeyBytes = (mode == DiskReader::DiskCipherMode::BitLockerAes128Cbc ||
                                           mode == DiskReader::DiskCipherMode::BitLockerAes128CbcElephant)
                                              ? 16u : 32u;
            bool ok = true;
            for (uint64_t off = 0; off < hdrBlockSize; off += ss) {
                uint8_t* sec = raw.data() + static_cast<size_t>(off);
                const uint64_t relByteOff = hdrBlockOffset + off;
                if (isCbc) {
                    ok = crypto::bitlockerCbcSectorCrypt(result.fvek.data(), result.fvek.size(),
                                                         cbcAesKeyBytes, withElephant,
                                                         relByteOff, sec, sec, ss, false);
                } else {
                    const uint64_t tweakNum = relByteOff / ss;
                    uint8_t tweak[16] = {};
                    for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(tweakNum >> (8 * i));
                    if (result.fvek.size() == 32) {
                        ok = crypto::xtsAes128Crypt(result.fvek.data(), tweak, sec, sec, ss, false);
                    } else if (result.fvek.size() == 64) {
                        ok = crypto::xtsAes256Crypt(result.fvek.data(), tweak, sec, sec, ss, false);
                    } else {
                        ok = false;
                    }
                }
                if (!ok) break;
            }
            if (ok) {
                result.volumeHeaderOverlay = std::move(raw);
            }
        }
    }

    result.success = true;
    return true;
}

bool parseBekFile(const std::string& bekFilePath, uint8_t keyOut[32], uint8_t guidOut[16], bool& hasGuid) {
    hasGuid = false;
    std::ifstream f(utf8Path(bekFilePath), std::ios::binary);
    if (!f) return false;
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (buf.size() < 32 || buf.size() > 65536) return false;
    // Raw 32-byte key file fallback
    if (buf.size() == 32) {
        std::memcpy(keyOut, buf.data(), 32);
        scrubMemory(buf.data(), buf.size());
        return true;
    }
    // Standard Microsoft .BEK file: 48-byte header (size, version==1, headerSize==48, sizeCopy, 16B GUID, 16B meta)
    // followed by FVE datum entries (kValueExternalKey 0x0009 containing nested kValueKey 0x0001, or direct kValueKey).
    if (buf.size() >= 48) {
        const uint32_t ver = le32(buf.data() + 4);
        const uint32_t hdrSz = le32(buf.data() + 8);
        if (ver == 1 && hdrSz >= 48 && hdrSz < buf.size()) {
            std::memcpy(guidOut, buf.data() + 16, 16);
            hasGuid = true;
            bool found = false;
            auto extractKeyDatum = [&](const uint8_t* p, size_t len) -> bool {
                if (len >= 4 + 32) {
                    std::memcpy(keyOut, p + 4, 32);
                    return true;
                }
                return false;
            };
            walkNestedEntries(buf.data() + hdrSz, buf.size() - hdrSz,
                              [&](uint16_t vtype, const uint8_t* vdata, size_t vlen) -> bool {
                if (vtype == kValueKey && extractKeyDatum(vdata, vlen)) {
                    found = true;
                    return false;
                }
                if (vtype == kValueExternalKey && vlen >= 24) {
                    walkNestedEntries(vdata + 24, vlen - 24,
                                      [&](uint16_t nt, const uint8_t* nd, size_t nl) -> bool {
                        if (nt == kValueKey && extractKeyDatum(nd, nl)) {
                            found = true;
                            return false;
                        }
                        return true;
                    });
                    if (found) return false;
                }
                return true;
            });
            scrubMemory(buf.data(), buf.size());
            return found;
        }
    }
    scrubMemory(buf.data(), buf.size());
    return false;
}

BitLockerUnlockResult unlockWithProtector(DiskReader& reader, const std::string& passwordUtf8,
                                          uint16_t protectType, uint64_t volumeOffsetBytes) {
    BitLockerUnlockResult result;
    if (passwordUtf8.empty()) {
        result.error = "empty password";
        return result;
    }
    // Recovery passwords are 48 digits in 8 groups of 6; the KDF hashes the
    // digit string only. Users type (and the UI shows) groups joined by
    // hyphens/spaces — strip those separators, then validate the shape.
    std::string keyPhrase = passwordUtf8;
    if (protectType == kProtectRecovery) {
        keyPhrase = normalizeBitLockerRecoveryPassword(passwordUtf8);
        if (keyPhrase.size() != 48) {
            scrubMemory(keyPhrase.data(), keyPhrase.size());
            result.error = "recovery password must be 48 digits";
            return result;
        }
    }
    std::vector<uint8_t> meta;
    if (!readMetadata(reader, volumeOffsetBytes, meta)) {
        scrubMemory(keyPhrase.data(), keyPhrase.size());
        result.error = "FVE metadata not found";
        return result;
    }

    std::vector<ProtectorMaterial> materials;
    if (!collectProtectors(meta, protectType, materials)) {
        scrubMemory(keyPhrase.data(), keyPhrase.size());
        result.error = unsupportedProtectorHint(meta);
        return result;
    }

    std::vector<uint8_t> vmk;
    bool derivedAny = false;
    bool decryptedAny = false;
    for (const ProtectorMaterial& material : materials) {
        uint8_t derived[32];
        if (!deriveKeyFromPassword(keyPhrase, material, derived)) {
            scrubMemory(derived, sizeof(derived));
            continue;
        }
        derivedAny = true;

        std::vector<uint8_t> vmkPlain;
        const bool decOk = decryptProtectorBlob(derived, material, vmkPlain);
        scrubMemory(derived, sizeof(derived));
        if (!decOk) {
            scrubMemory(vmkPlain.data(), vmkPlain.size());
            continue;
        }
        decryptedAny = true;

        std::vector<uint8_t> candVmk;
        const bool unwrapped = parseDecryptedKey(vmkPlain, kKeyTypeVmk, candVmk) && candVmk.size() == 32;
        scrubMemory(vmkPlain.data(), vmkPlain.size());
        if (unwrapped) {
            vmk = std::move(candVmk);
            break;
        }
        scrubMemory(candVmk.data(), candVmk.size());
    }
    scrubMemory(keyPhrase.data(), keyPhrase.size());
    if (vmk.size() != 32) {
        if (!derivedAny) {
            result.error = "password key derivation failed";
        } else if (!decryptedAny) {
            result.error = protectType == kProtectPassword ? "password rejected or corrupt VMK blob"
                                                           : "recovery password rejected or corrupt clear-key blob";
        } else {
            result.error = "VMK unwrap failed";
        }
        return result;
    }

    finishUnwrapFvek(reader, volumeOffsetBytes, meta, vmk, result);
    return result;
}

} // namespace

void deriveBitLockerPasswordKey(const std::string& passwordUtf8, const uint8_t salt[16],
                                uint8_t out[32]) {
    uint8_t passwordHash[32];
    hashPasswordUtf8(passwordUtf8, passwordHash);
    stretchInitialHash(passwordHash, salt, out);
    scrubMemory(passwordHash, sizeof(passwordHash));
}

bool deriveBitLockerRecoveryKey(const std::string& recoveryDigits, const uint8_t salt[16],
                                uint8_t out[32]) {
    if (!salt || !out) return false;
    std::string digits = normalizeBitLockerRecoveryPassword(recoveryDigits);
    if (digits.size() != 48) {
        scrubMemory(digits.data(), digits.size());
        return false;
    }
    uint8_t raw16[16];
    for (int g = 0; g < 8; ++g) {
        uint32_t groupVal = 0;
        for (int d = 0; d < 6; ++d) {
            groupVal = groupVal * 10u + static_cast<uint32_t>(digits[static_cast<size_t>(g * 6 + d)] - '0');
        }
        if ((groupVal % 11u) != 0) {
            scrubMemory(raw16, sizeof(raw16));
            scrubMemory(digits.data(), digits.size());
            return false;
        }
        const uint32_t word = groupVal / 11u;
        if (word > 0xFFFFu) {
            scrubMemory(raw16, sizeof(raw16));
            scrubMemory(digits.data(), digits.size());
            return false;
        }
        raw16[g * 2] = static_cast<uint8_t>(word & 0xFFu);
        raw16[g * 2 + 1] = static_cast<uint8_t>((word >> 8) & 0xFFu);
    }
    scrubMemory(digits.data(), digits.size());
    uint8_t initialHash[32];
    crypto::sha256(raw16, sizeof(raw16), initialHash);
    scrubMemory(raw16, sizeof(raw16));
    stretchInitialHash(initialHash, salt, out);
    scrubMemory(initialHash, sizeof(initialHash));
    return true;
}

void stretchBitLockerRecoveryKey(const std::string& recoveryDigits, uint8_t out[32]) {
    stretchRecoveryPassword(recoveryDigits, out);
}

std::string normalizeBitLockerRecoveryPassword(const std::string& typed) {
    std::string digits;
    digits.reserve(typed.size());
    for (char c : typed) {
        if (c >= '0' && c <= '9') digits.push_back(c);
    }
    return digits;
}

BitLockerUnlockResult unlockBitLockerWithPassword(DiskReader& reader, const std::string& passwordUtf8,
                                                  uint64_t volumeOffsetBytes) {
    return unlockWithProtector(reader, passwordUtf8, kProtectPassword, volumeOffsetBytes);
}

BitLockerUnlockResult unlockBitLockerWithRecoveryPassword(DiskReader& reader,
                                                          const std::string& passwordUtf8,
                                                          uint64_t volumeOffsetBytes) {
    return unlockWithProtector(reader, passwordUtf8, kProtectRecovery, volumeOffsetBytes);
}

BitLockerUnlockResult unlockBitLockerWithBekFile(DiskReader& reader, const std::string& bekFilePath,
                                                 uint64_t volumeOffsetBytes) {
    BitLockerUnlockResult result;
    uint8_t bekKey[32]{};
    uint8_t bekGuid[16]{};
    bool hasGuid = false;
    if (!parseBekFile(bekFilePath, bekKey, bekGuid, hasGuid)) {
        result.error = "invalid or unreadable .BEK startup key file";
        return result;
    }
    std::vector<uint8_t> meta;
    if (!readMetadata(reader, volumeOffsetBytes, meta)) {
        scrubMemory(bekKey, sizeof(bekKey));
        result.error = "FVE metadata not found";
        return result;
    }
    std::vector<ProtectorMaterial> materials;
    if (!collectProtectors(meta, kProtectStartup, materials)) {
        // Some volumes wrap external key protectors under recovery/clear-key types too; check all VMKs.
        size_t pos = 0;
        if (fveEntriesStart(meta, pos)) {
            while (pos + 8 <= meta.size()) {
                uint16_t esize = le16(meta.data() + pos);
                if (esize < 8 || pos + esize > meta.size()) break;
                uint16_t vtype = le16(meta.data() + pos + 4);
                const uint8_t* vdata = meta.data() + pos + 8;
                size_t vlen = esize - 8;
                if (vtype == kValueVmk && vlen >= 28) {
                    ProtectorMaterial mat;
                    if (parseVmkProperties(vdata + 28, vlen - 28, kProtectStartup, mat)) {
                        materials.push_back(mat);
                    }
                }
                pos += esize;
            }
        }
    }
    std::vector<uint8_t> vmk;
    for (const ProtectorMaterial& mat : materials) {
        std::vector<uint8_t> plain;
        if (!decryptAesCcmValue(bekKey, mat.aesBlob, mat.aesBlobLen, plain) &&
            !decryptKeyBlob(bekKey, mat.aesBlob, mat.aesBlobLen, plain)) {
            scrubMemory(plain.data(), plain.size());
            continue;
        }
        std::vector<uint8_t> cand;
        const bool ok = parseDecryptedKey(plain, kKeyTypeVmk, cand) && cand.size() == 32;
        scrubMemory(plain.data(), plain.size());
        if (ok) {
            vmk = std::move(cand);
            break;
        }
        scrubMemory(cand.data(), cand.size());
    }
    scrubMemory(bekKey, sizeof(bekKey));
    if (vmk.size() != 32) {
        result.error = ".BEK startup key rejected or no matching protector";
        return result;
    }
    finishUnwrapFvek(reader, volumeOffsetBytes, meta, vmk, result);
    return result;
}

BitLockerUnlockResult unlockBitLockerWithClearKey(DiskReader& reader, uint64_t volumeOffsetBytes) {
    BitLockerUnlockResult result;
    std::vector<uint8_t> meta;
    if (!readMetadata(reader, volumeOffsetBytes, meta)) {
        result.error = "FVE metadata not found";
        return result;
    }
    std::vector<uint8_t> vmk;
    size_t pos = 0;
    if (fveEntriesStart(meta, pos)) {
        while (pos + 8 <= meta.size()) {
            uint16_t esize = le16(meta.data() + pos);
            if (esize < 8 || pos + esize > meta.size()) break;
            uint16_t vtype = le16(meta.data() + pos + 4);
            const uint8_t* vdata = meta.data() + pos + 8;
            size_t vlen = esize - 8;
            if (vtype == kValueVmk && vlen >= 28) {
                const uint16_t prot = le16(vdata + 26);
                if (prot == kProtectClearKey) {
                    walkNestedEntries(vdata + 28, vlen - 28,
                                      [&](uint16_t nt, const uint8_t* nd, size_t nl) -> bool {
                        if (nt == kValueKey && nl >= 4 + 32) {
                            vmk.assign(nd + 4, nd + 4 + 32);
                            return false;
                        }
                        if (nt == kValueAesCcm && nl >= 32) {
                            // Clear-key entry storing an unencrypted nested VMK datum directly
                            std::vector<uint8_t> nested(nd, nd + nl);
                            std::vector<uint8_t> cand;
                            const bool ok = parseDecryptedKey(nested, kKeyTypeVmk, cand) && cand.size() == 32;
                            scrubMemory(nested.data(), nested.size());
                            if (ok) {
                                vmk = std::move(cand);
                                return false;
                            }
                            scrubMemory(cand.data(), cand.size());
                        }
                        return true;
                    });
                    if (vmk.size() == 32) break;
                }
            }
            pos += esize;
        }
    }
    if (vmk.size() != 32) {
        result.error = "BitLocker clear-key protector not found";
        return result;
    }
    finishUnwrapFvek(reader, volumeOffsetBytes, meta, vmk, result);
    return result;
}

bool applyBitLockerFvek(DiskReader& reader, const BitLockerUnlockResult& unlocked,
                        uint64_t volumeOffsetBytes) {
    if (!unlocked.success || unlocked.fvek.empty()) return false;
    // Probe BPB sector size (4Kn support on 512B raw images) and partition/volume upper bound
    // BEFORE activating transparent decryption or boot-sector overlay.
    const uint32_t ss = detectBitLockerSectorBytes(reader, volumeOffsetBytes);
    const uint64_t endBytes = detectBitLockerEndBytes(reader, volumeOffsetBytes, ss);
    const DiskReader::DiskCipherMode mode =
        mapBitLockerCipherMode(unlocked.encryptionMethod, unlocked.fvek.size());
    if (!reader.setBitLockerFvek(unlocked.fvek.data(), unlocked.fvek.size(), mode)) {
        return false;
    }
    reader.setXtsBounds(volumeOffsetBytes, endBytes);
    reader.setXtsUnitBytes(ss);
    reader.setXtsTweakUnitBytes(ss);
    if (!unlocked.volumeHeaderOverlay.empty()) {
        reader.setVolumeOverlay(volumeOffsetBytes, unlocked.volumeHeaderOverlay);
    } else {
        reader.clearVolumeOverlay();
    }
    return true;
}

} // namespace byteback
