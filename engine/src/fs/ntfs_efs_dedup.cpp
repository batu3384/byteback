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

std::mutex g_efsMutex;
std::vector<uint8_t> g_efsPfxBytes;
std::string g_efsPfxPassword;

} // namespace

DedupReparseInfo parseDedupReparsePoint(const uint8_t* data, size_t len) {
    DedupReparseInfo info;
    if (!data || len < 40) return info;
    const uint32_t tag = rdLe32(data);
    if (tag != kReparseTagDedup) return info;
    const uint16_t dataLen = rdLe16(data + 4);
    if (dataLen < 32 || 8u + dataLen > len) return info;

    const uint8_t* body = data + 8;
    info.version = rdLe32(body + 0);
    info.flags = rdLe32(body + 4);
    // Dedup reparse v1/v2 carries container/stream map locator fields
    info.containerId = rdLe64(body + 8);
    info.streamMapOffset = rdLe64(body + 16);
    info.streamMapLength = rdLe32(body + 24);
    if (dataLen >= 48) {
        static const char* kHex = "0123456789abcdef";
        info.volumeIdHex.resize(32);
        for (int i = 0; i < 16; ++i) {
            const uint8_t b = body[32 + i];
            info.volumeIdHex[static_cast<size_t>(i * 2)] = kHex[b >> 4];
            info.volumeIdHex[static_cast<size_t>(i * 2 + 1)] = kHex[b & 0xF];
        }
    }
    info.valid = (info.version >= 1u && info.version <= 4u);
    return info;
}

bool parseDedupStreamMap(const uint8_t* data, size_t len, std::vector<DedupChunkRef>& out) {
    out.clear();
    if (!data || len < 32) return false;
    // Dedup stream-map header: u32 magic ("DDSM" / 0x4D534444 or version), u32 entryCount,
    // followed by 32-byte chunk descriptors (u64 containerId, u64 offset, u32 compSz, u32 uncompSz, u32 flags, u32 res).
    const uint32_t count = rdLe32(data + 4);
    if (count == 0 || count > 65536u || 16u + static_cast<size_t>(count) * 32u > len) return false;
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t* e = data + 16u + static_cast<size_t>(i) * 32u;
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
    HCERTSTORE store = PFXImportCertStore(&blob, wpwd.empty() ? L"" : wpwd.c_str(),
                                          CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    if (!store) return false;
    CertCloseStore(store, 0);
#endif
    std::lock_guard<std::mutex> lk(g_efsMutex);
    g_efsPfxBytes = std::move(bytes);
    g_efsPfxPassword = password;
    return true;
}

void clearGlobalEfsPfx() {
    std::lock_guard<std::mutex> lk(g_efsMutex);
    volatile uint8_t* p = g_efsPfxBytes.data();
    for (size_t i = 0; i < g_efsPfxBytes.size(); ++i) p[i] = 0;
    g_efsPfxBytes.clear();
    volatile char* q = g_efsPfxPassword.empty() ? nullptr : &g_efsPfxPassword[0];
    for (size_t i = 0; i < g_efsPfxPassword.size(); ++i) q[i] = 0;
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
    HCERTSTORE store = PFXImportCertStore(&blob, wpwd.empty() ? L"" : wpwd.c_str(),
                                          CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    if (!store) return false;

    auto tryEntries = [&](const std::vector<EfsDdfEntry>& entries) -> bool {
        for (const auto& entry : entries) {
            if (entry.encryptedFek.empty()) continue;
            PCCERT_CONTEXT cert = nullptr;
            while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
                HCRYPTPROV_OR_NCRYPT_KEY_HANDLE keyHandle = 0;
                DWORD keySpec = 0;
                BOOL callerFree = FALSE;
                if (!CryptAcquireCertificatePrivateKey(
                        cert, CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
                        nullptr, &keyHandle, &keySpec, &callerFree)) {
                    continue;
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
                    if (callerFree) NCryptFreeObject(keyHandle);
                } else {
                    std::memcpy(plain.data(), entry.encryptedFek.data(), entry.encryptedFek.size());
                    if (CryptDecrypt(static_cast<HCRYPTKEY>(keyHandle), 0, TRUE, 0,
                                     plain.data(), &outLen)) {
                        ok = true;
                    }
                    if (callerFree) CryptReleaseContext(keyHandle, 0);
                }
                if (ok && outLen >= 32) {
                    // EFS_KEY_DATA: keyLen(u32) + entropy(u32) + algId(u32) + reserved(u32) + keyBytes
                    if (outLen >= 16 + 32 && rdLe32(plain.data()) == 32u) {
                        fekOut.assign(plain.begin() + 16, plain.begin() + 48);
                    } else {
                        fekOut.assign(plain.begin(), plain.begin() + 32);
                    }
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
    return false;
#endif
}

} // namespace ntfs
} // namespace byteback
