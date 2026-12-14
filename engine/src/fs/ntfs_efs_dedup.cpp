#include "fs/ntfs_efs_dedup.h"
#include "crypto/byteback_aes.h"
#include "recovery/path_util.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <mutex>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#endif

namespace byteback {
namespace ntfs {

namespace {

uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rdLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

void buildEfsSectorIv(uint64_t sectorByteOffset, uint8_t iv[16]) {
    // Microsoft NTFS EFS AES-256-CBC IV derivation for 512-byte block at sectorByteOffset:
    // Fixed 128-bit base constant XORed with 64-bit little-endian file byte offset.
    static constexpr uint64_t kEfsIvLo = 0x5816657BE9161312ULL;
    static constexpr uint64_t kEfsIvHi = 0x1989ADBE44918961ULL;
    const uint64_t lo = kEfsIvLo + sectorByteOffset;
    const uint64_t hi = kEfsIvHi + sectorByteOffset;
    for (int i = 0; i < 8; ++i) {
        iv[i]     = static_cast<uint8_t>((lo >> (8 * i)) & 0xFFu);
        iv[8 + i] = static_cast<uint8_t>((hi >> (8 * i)) & 0xFFu);
    }
}

void parseEfsFieldArray(const uint8_t* base, size_t totalLen, uint32_t arrayOff,
                        std::vector<EfsDdfEntry>& out) {
    if (arrayOff == 0 || static_cast<size_t>(arrayOff) + 4 > totalLen) return;
    const uint32_t count = rdLe32(base + arrayOff);
    if (count == 0 || count > 64) return;
    size_t pos = static_cast<size_t>(arrayOff) + 4;
    for (uint32_t i = 0; i < count && pos + 20 <= totalLen; ++i) {
        const uint32_t entryLen = rdLe32(base + pos);
        if (entryLen < 20 || pos + entryLen > totalLen) break;
        const uint32_t credOff = rdLe32(base + pos + 4);
        const uint32_t fekLen = rdLe32(base + pos + 8);
        const uint32_t fekOff = rdLe32(base + pos + 12);
        EfsDdfEntry e;
        e.algorithmId = 0x6610u; // default CALG_AES_256
        if (fekLen >= 16 && fekLen <= 1024 &&
            fekOff <= entryLen && fekLen <= entryLen - fekOff) {
            e.encryptedFek.assign(base + pos + fekOff, base + pos + fekOff + fekLen);
        }
        if (credOff >= 16 && credOff <= entryLen && 24u <= entryLen - credOff) {
            const uint8_t* cred = base + pos + credOff;
            const uint32_t certOff = rdLe32(cred + 12);
            const uint64_t certBase = static_cast<uint64_t>(credOff) + static_cast<uint64_t>(certOff);
            if (certOff > 0 && certBase <= entryLen && 24ull <= static_cast<uint64_t>(entryLen) - certBase) {
                const uint8_t* cert = cred + certOff;
                const uint32_t hashLen = rdLe32(cert + 4);
                const uint32_t hashOff = rdLe32(cert + 8);
                const uint64_t hashBase = certBase + static_cast<uint64_t>(hashOff);
                if (hashLen == 20 && hashBase <= entryLen &&
                    static_cast<uint64_t>(hashLen) <= static_cast<uint64_t>(entryLen) - hashBase) {
                    e.certThumbprintSha1.assign(cert + hashOff, cert + hashOff + hashLen);
                }
            }
        }
        if (!e.encryptedFek.empty()) out.push_back(std::move(e));
        pos += entryLen;
    }
}

void scrubBytes(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) vp[i] = 0;
}

std::string bytesToHex16(const uint8_t* p) {
    static const char* kHex = "0123456789abcdef";
    std::string out(32, '0');
    for (int i = 0; i < 16; ++i) {
        const uint8_t b = p[i];
        out[static_cast<size_t>(i * 2)] = kHex[b >> 4];
        out[static_cast<size_t>(i * 2 + 1)] = kHex[b & 0xFu];
    }
    return out;
}

std::mutex g_efsMutex;
std::vector<uint8_t> g_efsPfxBytes;
std::string g_efsPfxPassword;

} // namespace

DedupReparseInfo parseDedupReparsePoint(const uint8_t* data, size_t len) {
    DedupReparseInfo info;
    if (!data || len < 24) return info;
    const uint32_t tag = rdLe32(data);
    if (tag != kReparseTagDedup) return info;
    const uint16_t dataLen = rdLe16(data + 4);
    if (dataLen < 16 || 8u + dataLen > len) return info;

    const uint8_t* body = data + 8;
    // Real Windows Server 2012/2016/2019/2022 IO_REPARSE_TAG_DEDUP TLV format:
    //   +0 u16 version (0x0102 = v2, 0x0103 = v3), +2 u16 flags,
    //   +4 u32 dataLen/headerSize, +8 u32 tlvCount (or magic/reserved),
    //   followed by [u16 type, u16 reserved, u32 entryLen, payload...] TLV entries.
    const uint16_t ver16 = rdLe16(body + 0);
    if ((ver16 == 0x0102u || ver16 == 0x0103u) && dataLen >= 20) {
        info.version = ver16;
        info.flags = rdLe16(body + 2);
        const uint32_t tlvStart = rdLe32(body + 4);
        const uint32_t tlvCount = rdLe32(body + 8);
        size_t pos = (tlvStart >= 12 && tlvStart < dataLen) ? static_cast<size_t>(tlvStart) : 12u;
        uint32_t parsed = 0;
        while (pos + 8 <= dataLen && parsed < std::min<uint32_t>(tlvCount ? tlvCount : 64u, 64u)) {
            const uint16_t tType = rdLe16(body + pos);
            const uint32_t tLen = rdLe32(body + pos + 4);
            if (tLen < 8 || pos + tLen > dataLen) break;
            const uint8_t* tv = body + pos + 8;
            const size_t tvLen = tLen - 8u;
            if (tType == 0x0001u && tvLen >= 16) {
                info.volumeIdHex = bytesToHex16(tv);
            } else if (tType == 0x0002u && tvLen >= 20) {
                info.containerId = rdLe64(tv + 0);
                info.streamMapOffset = rdLe64(tv + 8);
                info.streamMapLength = rdLe32(tv + 16);
            } else if (tType == 0x0003u && tvLen >= 8) {
                info.logicalFileSize = rdLe64(tv);
            } else if (tType == 0x0004u && tvLen >= 16) {
                info.inlineStreamMap.assign(tv, tv + tvLen);
            }
            pos += tLen;
            ++parsed;
        }
        info.valid = (info.containerId != 0 || info.streamMapLength != 0 || !info.inlineStreamMap.empty());
        return info;
    }

    // Legacy fixed v1..v4 struct layout (kept for compatibility).
    if (dataLen < 32) return info;
    info.version = rdLe32(body + 0);
    info.flags = rdLe32(body + 4);
    info.containerId = rdLe64(body + 8);
    info.streamMapOffset = rdLe64(body + 16);
    info.streamMapLength = rdLe32(body + 24);
    if (dataLen >= 48) {
        info.volumeIdHex = bytesToHex16(body + 32);
    }
    info.valid = (info.version >= 1u && info.version <= 4u);
    return info;
}

DedupContainerHeader parseDedupContainerHeader(const uint8_t* data, size_t len) {
    DedupContainerHeader hdr;
    // Windows Server Dedup chunk-store container (.ccc) header page: "BCHP" (64-byte header).
    if (!data || len < 64) return hdr;
    if (std::memcmp(data, "BCHP", 4) != 0) return hdr;
    hdr.version = rdLe32(data + 4);
    hdr.containerId = rdLe64(data + 8);
    hdr.dataOffset = rdLe64(data + 16);
    hdr.entryCount = rdLe32(data + 24);
    hdr.valid = (hdr.version >= 1u && hdr.version <= 4u && hdr.dataOffset >= 64u);
    return hdr;
}

bool parseDedupStreamMap(const uint8_t* data, size_t len, std::vector<DedupChunkRef>& out) {
    out.clear();
    if (!data || len < 24) return false;
    // Real Windows Server Dedup stream-map header ("STMP") or legacy "DDSM":
    //   "STMP": +0 magic(4), +4 version(u32), +8 entryCount(u32), +12 headerSize(u32, >=16),
    //           followed by 32-byte chunk descriptors (containerId, offset, compSz, uncompSz, flags, crc).
    //   "DDSM": +0 magic(4), +4 entryCount(u32), +8 reserved(8), followed by 32-byte descriptors.
    size_t entriesOff = 16u;
    uint32_t count = 0;
    if (std::memcmp(data, "STMP", 4) == 0) {
        const uint32_t hdrSz = rdLe32(data + 12);
        count = rdLe32(data + 8);
        entriesOff = (hdrSz >= 16u) ? static_cast<size_t>(hdrSz) : 16u;
    } else if (std::memcmp(data, "DDSM", 4) == 0 || rdLe32(data + 0) <= 4u) {
        count = rdLe32(data + 4);
        entriesOff = 16u;
    } else {
        return false;
    }
    if (count == 0 || count > 65536u || entriesOff > len ||
        static_cast<size_t>(count) * 32u > len - entriesOff) {
        return false;
    }
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t* e = data + entriesOff + static_cast<size_t>(i) * 32u;
        DedupChunkRef ref;
        ref.containerId = rdLe64(e + 0);
        ref.offsetInContainer = rdLe64(e + 8);
        ref.compressedSize = rdLe32(e + 16);
        ref.uncompressedSize = rdLe32(e + 20);
        ref.flags = rdLe32(e + 24);
        if (ref.uncompressedSize == 0) return false;
        out.push_back(ref);
    }
    return !out.empty();
}

EfsMetadata parseEfsMetadata(const uint8_t* data, size_t len) {
    EfsMetadata meta;
    // Standard NTFS $EFS header is >= 0x6C bytes:
    //   +0x00 u32 length, +0x18 u32 version (2 or 3), +0x44 u32 ddfOffset, +0x48 u32 drfOffset
    if (!data || len < 0x50) return meta;
    const uint32_t totalLen = rdLe32(data + 0);
    if (totalLen < 0x50 || totalLen > len) return meta;
    meta.version = rdLe32(data + 0x18);
    if (meta.version < 1u || meta.version > 5u) return meta;
    const uint32_t ddfOff = rdLe32(data + 0x44);
    const uint32_t drfOff = rdLe32(data + 0x48);
    parseEfsFieldArray(data, totalLen, ddfOff, meta.ddfEntries);
    parseEfsFieldArray(data, totalLen, drfOff, meta.drfEntries);
    meta.valid = !meta.ddfEntries.empty() || !meta.drfEntries.empty();
    return meta;
}

static bool cryptEfsAes256StreamImpl(const uint8_t fek[32], uint64_t startByteOffset,
                                     const uint8_t* in, uint8_t* out, size_t len, bool encrypt) {
    if (!fek || !in || !out || len == 0 || (len % 16) != 0) return false;
    constexpr size_t kBlock = 512u;
    size_t pos = 0;
    while (pos < len) {
        const size_t chunk = std::min<size_t>(kBlock, len - pos);
        if ((chunk % 16) != 0) return false;
        uint8_t iv[16]{};
        buildEfsSectorIv(startByteOffset + pos, iv);
        if (!crypto::aesCbcCrypt(fek, 32, iv, in + pos, out + pos, chunk, encrypt)) return false;
        pos += chunk;
    }
    return true;
}

bool decryptEfsAes256Stream(const uint8_t fek[32], uint64_t startByteOffset,
                            const uint8_t* in, uint8_t* out, size_t len) {
    return cryptEfsAes256StreamImpl(fek, startByteOffset, in, out, len, false);
}

bool encryptEfsAes256Stream(const uint8_t fek[32], uint64_t startByteOffset,
                            const uint8_t* in, uint8_t* out, size_t len) {
    return cryptEfsAes256StreamImpl(fek, startByteOffset, in, out, len, true);
}

bool decryptEfsAes256File(const uint8_t fek[32], const uint8_t* cipherBytes, size_t cipherLen,
                          uint64_t realSize, std::vector<uint8_t>& plainOut) {
    plainOut.clear();
    if (!fek || !cipherBytes) return false;
    if (realSize == 0) return true;
    const size_t alignedNeed = static_cast<size_t>(((realSize + 15ull) / 16ull) * 16ull);
    if (cipherLen < alignedNeed) return false;
    plainOut.resize(alignedNeed, 0);
    if (!decryptEfsAes256Stream(fek, 0, cipherBytes, plainOut.data(), alignedNeed)) {
        scrubBytes(plainOut.data(), plainOut.size());
        plainOut.clear();
        return false;
    }
    plainOut.resize(static_cast<size_t>(realSize));
    return true;
}

bool setGlobalEfsPfx(const std::string& pfxPath, const std::string& password) {
    if (pfxPath.empty()) {
        clearGlobalEfsPfx();
        return true;
    }
    std::ifstream f(utf8Path(pfxPath), std::ios::binary | std::ios::ate);
    if (!f) return false;
    const auto sz = f.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > (4ull << 20)) return false;
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(sz));
    if (!f.read(reinterpret_cast<char*>(bytes.data()), sz)) return false;
#ifdef _WIN32
    CRYPT_DATA_BLOB blob{};
    blob.cbData = static_cast<DWORD>(bytes.size());
    blob.pbData = bytes.data();
    std::wstring wpwd;
    if (!password.empty()) {
        int wl = MultiByteToWideChar(CP_UTF8, 0, password.c_str(), -1, nullptr, 0);
        if (wl > 0) {
            wpwd.resize(static_cast<size_t>(wl));
            MultiByteToWideChar(CP_UTF8, 0, password.c_str(), -1, wpwd.data(), wl);
        }
    }
    HCERTSTORE store = PFXImportCertStore(&blob, wpwd.empty() ? nullptr : wpwd.c_str(),
                                          CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    if (!store && wpwd.empty()) {
        store = PFXImportCertStore(&blob, L"", CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    }
    if (!wpwd.empty()) scrubBytes(wpwd.data(), wpwd.size() * sizeof(wchar_t));
    if (!store) {
        scrubBytes(bytes.data(), bytes.size());
        return false;
    }
    CertCloseStore(store, 0);
#endif
    std::lock_guard<std::mutex> lk(g_efsMutex);
    scrubBytes(g_efsPfxBytes.data(), g_efsPfxBytes.size());
    if (!g_efsPfxPassword.empty()) scrubBytes(&g_efsPfxPassword[0], g_efsPfxPassword.size());
    g_efsPfxBytes = std::move(bytes);
    g_efsPfxPassword = password;
    return true;
}

void clearGlobalEfsPfx() {
    std::lock_guard<std::mutex> lk(g_efsMutex);
    scrubBytes(g_efsPfxBytes.data(), g_efsPfxBytes.size());
    g_efsPfxBytes.clear();
    if (!g_efsPfxPassword.empty()) scrubBytes(&g_efsPfxPassword[0], g_efsPfxPassword.size());
    g_efsPfxPassword.clear();
}

bool hasGlobalEfsPfx() {
    std::lock_guard<std::mutex> lk(g_efsMutex);
    return !g_efsPfxBytes.empty();
}

bool unwrapEfsFekWithGlobalPfx(const EfsMetadata& meta, std::vector<uint8_t>& fekOut) {
    fekOut.clear();
    if (!meta.valid) return false;
    std::vector<uint8_t> pfx;
    std::string pwd;
    {
        std::lock_guard<std::mutex> lk(g_efsMutex);
        if (g_efsPfxBytes.empty()) return false;
        pfx = g_efsPfxBytes;
        pwd = g_efsPfxPassword;
    }
#ifdef _WIN32
    CRYPT_DATA_BLOB blob{};
    blob.cbData = static_cast<DWORD>(pfx.size());
    blob.pbData = pfx.data();
    std::wstring wpwd;
    if (!pwd.empty()) {
        int wl = MultiByteToWideChar(CP_UTF8, 0, pwd.c_str(), -1, nullptr, 0);
        if (wl > 0) {
            wpwd.resize(static_cast<size_t>(wl));
            MultiByteToWideChar(CP_UTF8, 0, pwd.c_str(), -1, wpwd.data(), wl);
        }
    }
    HCERTSTORE store = PFXImportCertStore(&blob, wpwd.empty() ? nullptr : wpwd.c_str(),
                                          CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    if (!store && wpwd.empty()) {
        store = PFXImportCertStore(&blob, L"", CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    }
    if (!wpwd.empty()) scrubBytes(wpwd.data(), wpwd.size() * sizeof(wchar_t));
    if (!pwd.empty()) scrubBytes(&pwd[0], pwd.size());
    scrubBytes(pfx.data(), pfx.size());
    if (!store) return false;

    auto certMatchesThumbprint = [](PCCERT_CONTEXT cert, const std::vector<uint8_t>& want) -> bool {
        if (want.size() != 20) return false;
        uint8_t sha1[20]{};
        DWORD cb = sizeof(sha1);
        if (!CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, sha1, &cb) || cb != 20) {
            return false;
        }
        return std::memcmp(sha1, want.data(), 20) == 0;
    };

    auto tryCertWithEntry = [&](PCCERT_CONTEXT cert, const EfsDdfEntry& entry) -> bool {
        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE keyHandle = 0;
        DWORD keySpec = 0;
        BOOL callerFree = FALSE;
        if (!CryptAcquireCertificatePrivateKey(
                cert, CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
                nullptr, &keyHandle, &keySpec, &callerFree)) {
            return false;
        }
        std::vector<uint8_t> plain(entry.encryptedFek.size());
        DWORD outLen = static_cast<DWORD>(plain.size());
        bool ok = false;
        if (keySpec == CERT_NCRYPT_KEY_SPEC) {
            // Windows EFS RSA blobs are little-endian; NCrypt expects big-endian
            std::vector<uint8_t> be(entry.encryptedFek.rbegin(), entry.encryptedFek.rend());
            if (NCryptDecrypt(keyHandle, be.data(), static_cast<DWORD>(be.size()),
                              nullptr, plain.data(), static_cast<DWORD>(plain.size()),
                              &outLen, NCRYPT_PAD_PKCS1_FLAG) == ERROR_SUCCESS) {
                ok = true;
            }
            scrubBytes(be.data(), be.size());
            if (callerFree) NCryptFreeObject(keyHandle);
        } else {
            // Legacy CryptoAPI: keyHandle is an HCRYPTPROV, not an HCRYPTKEY.
            HCRYPTKEY hUserKey = 0;
            const DWORD resolvedSpec = (keySpec == AT_SIGNATURE || keySpec == AT_KEYEXCHANGE)
                                           ? keySpec
                                           : AT_KEYEXCHANGE;
            if (CryptGetUserKey(static_cast<HCRYPTPROV>(keyHandle), resolvedSpec, &hUserKey)) {
                std::memcpy(plain.data(), entry.encryptedFek.data(), entry.encryptedFek.size());
                if (CryptDecrypt(hUserKey, 0, TRUE, 0, plain.data(), &outLen)) {
                    ok = true;
                }
                CryptDestroyKey(hUserKey);
            }
            if (callerFree) CryptReleaseContext(static_cast<HCRYPTPROV>(keyHandle), 0);
        }
        if (ok && outLen >= 32) {
            // EFS_KEY_DATA: keyLen(u32) + entropy(u32) + algId(u32) + reserved(u32) + keyBytes
            if (outLen >= 16 + 32 && rdLe32(plain.data()) == 32u) {
                fekOut.assign(plain.begin() + 16, plain.begin() + 48);
            } else {
                fekOut.assign(plain.begin(), plain.begin() + 32);
            }
            scrubBytes(plain.data(), plain.size());
            return true;
        }
        scrubBytes(plain.data(), plain.size());
        return false;
    };

    auto tryEntries = [&](const std::vector<EfsDdfEntry>& entries) -> bool {
        for (const auto& entry : entries) {
            if (entry.encryptedFek.empty()) continue;
            // Pass 1: try matching SHA-1 thumbprint certificate first.
            if (entry.certThumbprintSha1.size() == 20) {
                PCCERT_CONTEXT cert = nullptr;
                while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
                    if (certMatchesThumbprint(cert, entry.certThumbprintSha1) &&
                        tryCertWithEntry(cert, entry)) {
                        CertFreeCertificateContext(cert);
                        return true;
                    }
                }
            }
            // Pass 2: fallback to any remaining private-key certificate in store.
            PCCERT_CONTEXT cert = nullptr;
            while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
                if (tryCertWithEntry(cert, entry)) {
                    CertFreeCertificateContext(cert);
                    return true;
                }
            }
        }
        return false;
    };

    const bool ok = tryEntries(meta.ddfEntries) || tryEntries(meta.drfEntries);
    CertCloseStore(store, 0);
    return ok;
#else
    if (!pwd.empty()) scrubBytes(&pwd[0], pwd.size());
    scrubBytes(pfx.data(), pfx.size());
    return false;
#endif
}

} // namespace ntfs
} // namespace byteback
