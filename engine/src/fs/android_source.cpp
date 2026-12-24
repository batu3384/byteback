#include "fs/android_source.h"
#include "fs/ios_backup.h"
#include "recovery/path_util.h"
#include "zlib.h"
#include "mbedtls/aes.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objbase.h>
#include <PortableDeviceApi.h>
#include <PortableDevice.h>
#endif

namespace byteback {
namespace {

constexpr uint64_t kMaxAbTarBytes = 512ull << 20;
constexpr uint32_t kIsoSector = 2048u;
constexpr uint32_t kMaxIsoExtentBytes = 0xFFFFF800u;
constexpr uint64_t kMaxIsoLba = 0xFFFFFFFFull;
constexpr uint64_t kMaxIsoVolumeBytes = kMaxIsoLba * static_cast<uint64_t>(kIsoSector);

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

struct ScopedVecScrub {
    std::vector<uint8_t>& vec;
    explicit ScopedVecScrub(std::vector<uint8_t>& v) : vec(v) {}
    ~ScopedVecScrub() {
        if (!vec.empty()) scrubMem(vec.data(), vec.size());
    }
    ScopedVecScrub(const ScopedVecScrub&) = delete;
    ScopedVecScrub& operator=(const ScopedVecScrub&) = delete;
};

bool isValidAdbSerial(const std::string& serial) {
    if (serial.empty() || serial.size() > 128u) return false;
    if (serial.front() == '-') return false;
    for (unsigned char c : serial) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                        c == ':' || c == '-';
        if (!ok) return false;
    }
    return true;
}

#ifdef _WIN32
std::string wideToUtf8(const wchar_t* ws) {
    if (!ws || ws[0] == L'\0') return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring quoteWinArg(const std::wstring& arg) {
    std::wstring out;
    out.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2u + 1u, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(c);
        }
    }
    if (backslashes > 0) {
        out.append(backslashes * 2u, L'\\');
    }
    out.push_back(L'"');
    return out;
}

bool isTrustedNonReparseExecutable(const std::filesystem::path& exePath,
                                   const std::filesystem::path& trustedRoot) {
    const DWORD attrs = GetFileAttributesW(exePath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    std::filesystem::path cur = exePath.parent_path();
    while (!cur.empty()) {
        const DWORD dAttrs = GetFileAttributesW(cur.c_str());
        if (dAttrs == INVALID_FILE_ATTRIBUTES || (dAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return false;
        }
        if (cur == trustedRoot) return true;
        const auto parent = cur.parent_path();
        if (parent == cur) break;
        cur = parent;
    }
    return false;
}

// Resolve adb.exe ONLY from non-user-writable system Program Files directories.
// Never uses SearchPathW or user-writable %LOCALAPPDATA% paths (prevents binary planting).
std::wstring findTrustedAdbExecutable() {
    namespace fs = std::filesystem;
    wchar_t sysWinDir[MAX_PATH]{};
    const UINT n = GetSystemWindowsDirectoryW(sysWinDir, MAX_PATH);
    if (n < 3 || n >= MAX_PATH) return {};
    const fs::path driveRoot = fs::path(std::wstring(sysWinDir, n)).root_path();
    if (driveRoot.empty()) return {};

    const fs::path pfRoots[2] = {
        driveRoot / L"Program Files",
        driveRoot / L"Program Files (x86)"
    };
    const wchar_t* const relPaths[] = {
        L"Android\\platform-tools\\adb.exe",
        L"Android\\Android Studio\\platform-tools\\adb.exe",
        L"Android\\android-sdk\\platform-tools\\adb.exe"
    };
    for (const auto& root : pfRoots) {
        for (const wchar_t* rel : relPaths) {
            const fs::path cand = root / rel;
            if (isTrustedNonReparseExecutable(cand, root)) {
                return cand.wstring();
            }
        }
    }
    return {};
}

void enumerateWpdMtpDevices(std::vector<AndroidDeviceInfo>& out) {
    const HRESULT coHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool didInit = SUCCEEDED(coHr);
    if (FAILED(coHr) && coHr != RPC_E_CHANGED_MODE) return;

    IPortableDeviceManager* mgr = nullptr;
    const HRESULT hr = CoCreateInstance(
        CLSID_PortableDeviceManager, nullptr, CLSCTX_INPROC_SERVER,
        IID_IPortableDeviceManager, reinterpret_cast<void**>(&mgr));
    if (SUCCEEDED(hr) && mgr) {
        DWORD count = 0;
        if (SUCCEEDED(mgr->GetDevices(nullptr, &count)) && count > 0 && count <= 64) {
            std::vector<PWSTR> ids(count, nullptr);
            if (SUCCEEDED(mgr->GetDevices(ids.data(), &count))) {
                for (DWORD i = 0; i < count; ++i) {
                    if (!ids[i]) continue;
                    DWORD nameLen = 0;
                    std::wstring friendly;
                    if (SUCCEEDED(mgr->GetDeviceFriendlyName(ids[i], nullptr, &nameLen)) && nameLen > 0) {
                        friendly.resize(nameLen);
                        mgr->GetDeviceFriendlyName(ids[i], friendly.data(), &nameLen);
                    }
                    DWORD mfgLen = 0;
                    std::wstring mfg;
                    if (SUCCEEDED(mgr->GetDeviceManufacturer(ids[i], nullptr, &mfgLen)) && mfgLen > 0) {
                        mfg.resize(mfgLen);
                        mgr->GetDeviceManufacturer(ids[i], mfg.data(), &mfgLen);
                    }
                    AndroidDeviceInfo dev;
                    dev.serial = wideToUtf8(ids[i]);
                    dev.id = "android-mtp:" + dev.serial;
                    dev.transport = "MTP";
                    const std::string fStr = wideToUtf8(friendly.c_str());
                    const std::string mStr = wideToUtf8(mfg.c_str());
                    dev.displayName = !fStr.empty() ? (mStr.empty() ? fStr : (mStr + " " + fStr))
                                                    : "MTP Portable Device";
                    dev.ready = true;
                    out.push_back(std::move(dev));
                    CoTaskMemFree(ids[i]);
                }
            }
        }
        mgr->Release();
    }
    if (didInit) CoUninitialize();
}

std::shared_ptr<VirtualVolume> assembleWpdMtpVolume(
    const std::string& deviceId, std::string& errOut);
#endif

} // namespace

std::vector<AndroidDeviceInfo> discoverAndroidDevices() {
    std::vector<AndroidDeviceInfo> out;
#ifdef _WIN32
    // Keep drive discovery strictly in-process (WPD COM MTP); never auto-spawn
    // external adb.exe binaries when the app may be running elevated.
    enumerateWpdMtpDevices(out);
#endif
    return out;
}

std::shared_ptr<VirtualVolume> assembleAndroidSourceVolume(
    const std::string& uriBody, std::string& errOut) {
    if (uriBody.empty()) {
        errOut = "empty Android source path";
        return nullptr;
    }
    if (uriBody.rfind("mtp:", 0) == 0 || uriBody.rfind("android-mtp:", 0) == 0) {
        const size_t prefixLen = (uriBody.rfind("android-mtp:", 0) == 0) ? 12u : 4u;
        const std::string deviceId = uriBody.substr(prefixLen);
        if (deviceId.empty()) {
            errOut = "empty MTP device ID";
            return nullptr;
        }
#ifdef _WIN32
        return assembleWpdMtpVolume(deviceId, errOut);
#else
        errOut = "direct MTP device access requires Windows WPD; mount the device folder and scan android:<folder>";
        return nullptr;
#endif
    }
    if (uriBody.rfind("adb:", 0) == 0 || uriBody.rfind("android-adb:", 0) == 0) {
        errOut = "direct ADB live scanning is not supported in read-only mode; scan a local folder (android:<folder>) or .ab backup (androidab:<file.ab>)";
        return nullptr;
    }
    return assembleLogicalFolderVolume(uriBody, "ANDROID_BACKUP", errOut);
}

namespace {

size_t boundedStrLen(const char* s, size_t maxLen) {
    size_t n = 0;
    while (n < maxLen && s[n] != '\0') ++n;
    return n;
}

bool parseStrictUint32(const std::string& s, uint32_t& out) {
    if (s.empty() || s.size() > 10u) return false;
    uint64_t v = 0;
    for (unsigned char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10ull + static_cast<uint64_t>(c - '0');
        if (v > 0xFFFFFFFFull) return false;
    }
    out = static_cast<uint32_t>(v);
    return true;
}

bool hexDecodeAb(const std::string& hex, std::vector<uint8_t>& out) {
    out.clear();
    if ((hex.size() & 1u) != 0) return false;
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hv(hex[i]);
        const int lo = hv(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool readLineLf(std::istream& in, std::string& out) {
    out.clear();
    if (!std::getline(in, out)) return false;
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return true;
}

bool verifyPkcs7Pad(const uint8_t* data, size_t len, uint8_t& padOut) {
    if (!data || len == 0 || (len % 16u) != 0) return false;
    const uint8_t pad = data[len - 1u];
    if (pad == 0 || pad > 16u || pad > len) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < pad; ++i) {
        diff |= static_cast<uint8_t>(data[len - 1u - i] ^ pad);
    }
    if (diff != 0) return false;
    padOut = pad;
    return true;
}

bool constTimeEqual(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

// Verify Android .ab master key checksum (AOSP PasswordUtils.makeKeyChecksum).
// Supports both AOSP v2..v5 UTF-8 signed-byte char[] PBKDF2-HMAC-SHA1 and
// AOSP v1 / raw-byte PBKDF2-HMAC-SHA1.
bool verifyAbMasterKeyChecksum(const uint8_t masterKey[32],
                               const std::vector<uint8_t>& ckSalt,
                               uint32_t rounds,
                               const uint8_t* storedCk,
                               size_t ckLen) {
    if (ckLen != 32u || ckSalt.empty()) return false;

    // 1. AOSP v2..v5: Java (char)(byte)b sign-extends bytes >= 0x80 to U+FF80..U+FFFF
    //    before PBKDF2WithHmacSHA1 encodes char[] as UTF-8.
    std::vector<uint8_t> mkUtf8;
    mkUtf8.reserve(96u);
    ScopedVecScrub scrubMkUtf8(mkUtf8);
    for (size_t i = 0; i < 32u; ++i) {
        const uint8_t b = masterKey[i];
        if (b < 0x80u) {
            mkUtf8.push_back(b);
        } else {
            const uint32_t cp = 0xFF00u | static_cast<uint32_t>(b);
            mkUtf8.push_back(static_cast<uint8_t>(0xE0u | (cp >> 12)));
            mkUtf8.push_back(static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu)));
            mkUtf8.push_back(static_cast<uint8_t>(0x80u | (cp & 0x3Fu)));
        }
    }

    uint8_t ckUtf8[32]{};
    ScopedScrub scrubCkUtf8(ckUtf8, sizeof(ckUtf8));
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(
            MBEDTLS_MD_SHA1, mkUtf8.data(), mkUtf8.size(),
            ckSalt.data(), ckSalt.size(), rounds, 32u, ckUtf8) == 0 &&
        constTimeEqual(ckUtf8, storedCk, 32u)) {
        return true;
    }

    // 2. AOSP v1 (PBKDF2WithHmacSHA1And8bit) / raw-byte encoders.
    uint8_t ckRaw[32]{};
    ScopedScrub scrubCkRaw(ckRaw, sizeof(ckRaw));
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(
            MBEDTLS_MD_SHA1, masterKey, 32u,
            ckSalt.data(), ckSalt.size(), rounds, 32u, ckRaw) == 0 &&
        constTimeEqual(ckRaw, storedCk, 32u)) {
        return true;
    }

    return false;
}

// Stream-decrypt (if encrypted) and stream-inflate (if compressed) an Android .ab
// archive directly into `tarOut` in memory without writing any temporary files to disk.
bool decodeAndroidAbToTar(const std::string& abPath,
                          const std::string& password,
                          std::vector<uint8_t>& tarOut,
                          std::string& errOut) {
    tarOut.clear();
    std::ifstream f(utf8Path(abPath), std::ios::binary);
    if (!f.is_open()) {
        errOut = "cannot open Android .ab file";
        return false;
    }
    std::string magic, verStr, compStr, encStr;
    if (!readLineLf(f, magic) || magic != "ANDROID BACKUP" ||
        !readLineLf(f, verStr) || !readLineLf(f, compStr) || !readLineLf(f, encStr)) {
        errOut = "invalid Android .ab header";
        return false;
    }
    uint32_t ver = 0;
    if (!parseStrictUint32(verStr, ver) || ver < 1u || ver > 5u) {
        errOut = "unsupported Android .ab format version";
        return false;
    }
    if (compStr != "0" && compStr != "1") {
        errOut = "invalid compression flag in Android .ab header";
        return false;
    }
    const bool compressed = (compStr == "1");

    // Set up optional streaming zlib inflater.
    z_stream zs{};
    bool zInit = false;
    bool zDone = false;
    struct ZStreamGuard {
        z_stream& s;
        bool& active;
        ~ZStreamGuard() { if (active) inflateEnd(&s); }
    } zGuard{zs, zInit};

    if (compressed) {
        if (inflateInit(&zs) != Z_OK) {
            errOut = "failed to initialize zlib inflater";
            return false;
        }
        zInit = true;
    }

    uint8_t zOutChunk[65536]{};
    ScopedScrub scrubZOut(zOutChunk, sizeof(zOutChunk));

    auto feedPlain = [&](const uint8_t* p, size_t n) -> bool {
        if (n == 0) return true;
        if (!compressed) {
            if (n > kMaxAbTarBytes - tarOut.size()) {
                errOut = "Android .ab payload exceeds 512 MiB limit";
                return false;
            }
            tarOut.insert(tarOut.end(), p, p + n);
            return true;
        }
        if (zDone) {
            errOut = "unexpected trailing data after Android .ab zlib stream";
            return false;
        }
        zs.next_in = const_cast<Bytef*>(p);
        zs.avail_in = static_cast<uInt>(n);
        while (!zDone) {
            zs.next_out = zOutChunk;
            zs.avail_out = sizeof(zOutChunk);
            const int rc = inflate(&zs, Z_NO_FLUSH);
            const size_t have = sizeof(zOutChunk) - zs.avail_out;
            if (have > 0) {
                if (have > kMaxAbTarBytes - tarOut.size()) {
                    errOut = "Android .ab payload exceeds 512 MiB limit";
                    return false;
                }
                tarOut.insert(tarOut.end(), zOutChunk, zOutChunk + have);
            }
            if (rc == Z_STREAM_END) {
                zDone = true;
                break;
            }
            if (rc == Z_BUF_ERROR) {
                break;
            }
            if (rc != Z_OK) {
                errOut = "zlib decompression of Android .ab payload failed (check password)";
                return false;
            }
            if (zs.avail_in == 0 && zs.avail_out > 0) {
                break;
            }
        }
        return true;
    };

    auto finishZlib = [&]() -> bool {
        if (!compressed) return !tarOut.empty();
        while (!zDone) {
            zs.next_in = nullptr;
            zs.avail_in = 0;
            zs.next_out = zOutChunk;
            zs.avail_out = sizeof(zOutChunk);
            const int rc = inflate(&zs, Z_FINISH);
            const size_t have = sizeof(zOutChunk) - zs.avail_out;
            if (have > 0) {
                if (have > kMaxAbTarBytes - tarOut.size()) {
                    errOut = "Android .ab payload exceeds 512 MiB limit";
                    return false;
                }
                tarOut.insert(tarOut.end(), zOutChunk, zOutChunk + have);
            }
            if (rc == Z_STREAM_END) {
                zDone = true;
                break;
            }
            if (rc == Z_BUF_ERROR && !tarOut.empty()) {
                break;
            }
            if (rc != Z_OK) {
                errOut = "zlib decompression of Android .ab payload failed (check password)";
                return false;
            }
        }
        if (!zDone && tarOut.empty()) {
            errOut = "zlib decompression of Android .ab payload failed (check password)";
            return false;
        }
        return !tarOut.empty();
    };

    if (encStr == "none") {
        std::vector<uint8_t> inBuf(65536u);
        ScopedVecScrub scrubIn(inBuf);
        while (true) {
            f.read(reinterpret_cast<char*>(inBuf.data()), static_cast<std::streamsize>(inBuf.size()));
            const size_t got = static_cast<size_t>(f.gcount());
            if (got == 0) break;
            if (!feedPlain(inBuf.data(), got)) {
                scrubMem(tarOut.data(), tarOut.size());
                tarOut.clear();
                return false;
            }
        }
        if (!finishZlib()) {
            if (errOut.empty()) errOut = "empty Android .ab payload";
            scrubMem(tarOut.data(), tarOut.size());
            tarOut.clear();
            return false;
        }
        return true;
    }

    if (encStr != "AES-256") {
        errOut = "unsupported Android .ab encryption: " + encStr;
        return false;
    }

    if (password.empty()) {
        errOut = "Android .ab backup is AES-256 encrypted; password required";
        return false;
    }
    std::string userSaltHex, ckSaltHex, roundsStr, userIvHex, mkBlobHex;
    if (!readLineLf(f, userSaltHex) || !readLineLf(f, ckSaltHex) ||
        !readLineLf(f, roundsStr) || !readLineLf(f, userIvHex) || !readLineLf(f, mkBlobHex)) {
        errOut = "truncated AES-256 Android .ab header";
        return false;
    }
    std::vector<uint8_t> userSalt, ckSalt, userIv, mkBlob;
    if (!hexDecodeAb(userSaltHex, userSalt) || userSalt.empty() ||
        !hexDecodeAb(ckSaltHex, ckSalt) || ckSalt.empty() ||
        !hexDecodeAb(userIvHex, userIv) || userIv.size() != 16u ||
        !hexDecodeAb(mkBlobHex, mkBlob) || mkBlob.empty() ||
        (mkBlob.size() % 16u) != 0 || mkBlob.size() > 4096u) {
        errOut = "malformed AES-256 Android .ab crypto metadata";
        return false;
    }
    uint32_t rounds = 0;
    if (!parseStrictUint32(roundsStr, rounds) || rounds == 0 || rounds > 1000000u) {
        errOut = "invalid PBKDF2 round count in Android .ab";
        return false;
    }

    uint8_t userKey[32]{};
    ScopedScrub scrubUserKey(userKey, sizeof(userKey));
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(
            MBEDTLS_MD_SHA1,
            reinterpret_cast<const unsigned char*>(password.data()), password.size(),
            userSalt.data(), userSalt.size(), rounds, 32u, userKey) != 0) {
        errOut = "PBKDF2 key derivation failed";
        return false;
    }

    std::vector<uint8_t> mkPlain(mkBlob.size());
    ScopedVecScrub scrubMkPlain(mkPlain);
    uint8_t ivCopy[16]{};
    ScopedScrub scrubIvCopy(ivCopy, sizeof(ivCopy));
    std::memcpy(ivCopy, userIv.data(), 16);

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_dec(&aes, userKey, 256);
    const int decRc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, mkBlob.size(),
                                            ivCopy, mkBlob.data(), mkPlain.data());
    mbedtls_aes_free(&aes);
    if (decRc != 0 || mkPlain.empty()) {
        errOut = "master key blob decryption failed";
        return false;
    }

    // Strict PKCS#7 unpadding and full [ivLen][masterIv][keyLen][masterKey][ckLen][checksum] validation.
    uint8_t pad = 0;
    if (!verifyPkcs7Pad(mkPlain.data(), mkPlain.size(), pad)) {
        errOut = "wrong Android .ab password (bad PKCS#7 padding)";
        return false;
    }
    const size_t unpaddedLen = mkPlain.size() - pad;
    size_t pos = 0;
    if (pos >= unpaddedLen) {
        errOut = "wrong Android .ab password (corrupt master key blob)";
        return false;
    }
    const size_t mIvLen = mkPlain[pos++];
    if (mIvLen != 16u || pos + mIvLen >= unpaddedLen) {
        errOut = "wrong Android .ab password (bad master IV)";
        return false;
    }
    uint8_t masterIv[16]{};
    ScopedScrub scrubMasterIv(masterIv, sizeof(masterIv));
    std::memcpy(masterIv, mkPlain.data() + pos, 16);
    pos += mIvLen;

    if (pos >= unpaddedLen) {
        errOut = "wrong Android .ab password (corrupt master key blob)";
        return false;
    }
    const size_t mKeyLen = mkPlain[pos++];
    if (mKeyLen != 32u || pos + mKeyLen >= unpaddedLen) {
        errOut = "wrong Android .ab password (bad master key)";
        return false;
    }
    uint8_t masterKey[32]{};
    ScopedScrub scrubMasterKey(masterKey, sizeof(masterKey));
    std::memcpy(masterKey, mkPlain.data() + pos, 32);
    pos += mKeyLen;

    if (pos >= unpaddedLen) {
        errOut = "wrong Android .ab password (missing master key checksum)";
        return false;
    }
    const size_t ckLen = mkPlain[pos++];
    if (ckLen == 0 || pos + ckLen != unpaddedLen) {
        errOut = "wrong Android .ab password (invalid master key checksum length)";
        return false;
    }
    const uint8_t* storedCk = mkPlain.data() + pos;
    if (ckLen == 32u) {
        if (!verifyAbMasterKeyChecksum(masterKey, ckSalt, rounds, storedCk, ckLen)) {
            errOut = "wrong Android .ab password (master key checksum mismatch)";
            return false;
        }
    } else if (!(ckLen == 4u && unpaddedLen == 55u)) {
        errOut = "wrong Android .ab password (unsupported master key checksum length)";
        return false;
    }

    // Stream-decrypt AES-256-CBC payload in 64 KiB chunks while holding back the
    // final 16-byte block for strict PKCS#7 unpadding.
    constexpr size_t kReadChunk = 65536u;
    std::vector<uint8_t> ctBuf(kReadChunk + 16u);
    std::vector<uint8_t> ptBuf(kReadChunk);
    ScopedVecScrub scrubPtBuf(ptBuf);

    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_dec(&aes, masterKey, 256);
    struct AesGuard {
        mbedtls_aes_context& ctx;
        ~AesGuard() { mbedtls_aes_free(&ctx); }
    } aesGuard{aes};

    size_t buffered = 0;
    while (true) {
        f.read(reinterpret_cast<char*>(ctBuf.data() + buffered), static_cast<std::streamsize>(kReadChunk));
        const size_t got = static_cast<size_t>(f.gcount());
        buffered += got;
        if (got == 0) break;
        if (buffered > 16u) {
            const size_t fullBlocks = ((buffered - 1u) / 16u) * 16u;
            if (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, fullBlocks,
                                      masterIv, ctBuf.data(), ptBuf.data()) != 0 ||
                !feedPlain(ptBuf.data(), fullBlocks)) {
                if (errOut.empty()) errOut = "Android .ab payload decryption failed";
                scrubMem(tarOut.data(), tarOut.size());
                tarOut.clear();
                return false;
            }
            const size_t rem = buffered - fullBlocks;
            std::memmove(ctBuf.data(), ctBuf.data() + fullBlocks, rem);
            buffered = rem;
        }
    }

    if (buffered != 16u) {
        errOut = "corrupt or truncated encrypted Android .ab payload";
        scrubMem(tarOut.data(), tarOut.size());
        tarOut.clear();
        return false;
    }

    uint8_t finalPt[16]{};
    ScopedScrub scrubFinalPt(finalPt, sizeof(finalPt));
    if (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, 16u,
                              masterIv, ctBuf.data(), finalPt) != 0) {
        errOut = "Android .ab final block decryption failed";
        scrubMem(tarOut.data(), tarOut.size());
        tarOut.clear();
        return false;
    }
    uint8_t ppad = 0;
    if (!verifyPkcs7Pad(finalPt, 16u, ppad)) {
        errOut = "wrong Android .ab password or corrupt encrypted payload padding";
        scrubMem(tarOut.data(), tarOut.size());
        tarOut.clear();
        return false;
    }
    if (!feedPlain(finalPt, 16u - ppad) || !finishZlib()) {
        if (errOut.empty()) errOut = "failed to decode Android .ab payload";
        scrubMem(tarOut.data(), tarOut.size());
        tarOut.clear();
        return false;
    }
    return true;
}

struct TarEntry {
    std::string virtualPath;
    size_t tarOffset = 0;
    uint64_t sizeBytes = 0;
    int64_t modifiedAt = 0;
};

bool sanitizeTarVirtualPath(const std::string& rawName, std::string& safeOut) {
    safeOut.clear();
    if (rawName.empty()) return false;
    std::string norm = rawName;
    std::replace(norm.begin(), norm.end(), '\\', '/');
    std::istringstream ps(norm);
    std::string seg;
    while (std::getline(ps, seg, '/')) {
        if (seg.empty() || seg == ".") continue;
        if (seg == ".." || seg.find(':') != std::string::npos) return false;
        if (!safeOut.empty()) safeOut.push_back('/');
        safeOut += seg;
    }
    return !safeOut.empty();
}

bool parseTarEntries(const std::vector<uint8_t>& tar,
                     std::vector<TarEntry>& entriesOut,
                     std::string& errOut) {
    entriesOut.clear();
    size_t off = 0;
    std::string nextLongName;
    while (off + 512u <= tar.size()) {
        const uint8_t* hdr = tar.data() + off;
        bool allZero = true;
        for (size_t i = 0; i < 512u; ++i) {
            if (hdr[i] != 0) { allZero = false; break; }
        }
        if (allZero) break;

        uint64_t fsize = 0;
        for (size_t i = 124; i < 136; ++i) {
            const char c = static_cast<char>(hdr[i]);
            if (c >= '0' && c <= '7') fsize = (fsize << 3) | static_cast<uint64_t>(c - '0');
        }
        uint64_t mtime = 0;
        for (size_t i = 136; i < 148; ++i) {
            const char c = static_cast<char>(hdr[i]);
            if (c >= '0' && c <= '7') mtime = (mtime << 3) | static_cast<uint64_t>(c - '0');
        }
        const char typeFlag = static_cast<char>(hdr[156]);
        off += 512u;
        if (fsize > tar.size() - off) break;

        if (typeFlag == 'L') {
            const size_t lnLen = static_cast<size_t>(std::min<uint64_t>(fsize, 4096ull));
            const char* lnPtr = reinterpret_cast<const char*>(tar.data() + off);
            nextLongName.assign(lnPtr, boundedStrLen(lnPtr, lnLen));
        } else if (typeFlag == '0' || typeFlag == '\0') {
            std::string name;
            if (!nextLongName.empty()) {
                name = std::move(nextLongName);
                nextLongName.clear();
            } else {
                const char* namePtr = reinterpret_cast<const char*>(hdr);
                const char* prefPtr = reinterpret_cast<const char*>(hdr + 345);
                name.assign(namePtr, boundedStrLen(namePtr, 100));
                const std::string prefix(prefPtr, boundedStrLen(prefPtr, 155));
                if (!prefix.empty()) name = prefix + "/" + name;
            }
            std::string safePath;
            if (sanitizeTarVirtualPath(name, safePath)) {
                TarEntry e;
                e.virtualPath = std::move(safePath);
                e.tarOffset = off;
                e.sizeBytes = fsize;
                e.modifiedAt = static_cast<int64_t>(mtime);
                entriesOut.push_back(std::move(e));
                if (entriesOut.size() >= 500000u) break;
            }
        } else {
            nextLongName.clear();
        }

        const uint64_t padded = (fsize + 511ull) & ~511ull;
        if (padded > tar.size() - off) break;
        off += static_cast<size_t>(padded);
    }
    if (entriesOut.empty()) {
        errOut = "no files found inside Android .ab TAR payload";
        return false;
    }
    return true;
}

bool unpackTarToFolder(const std::vector<uint8_t>& tar, const std::string& destDir, std::string& errOut) {
    namespace fs = std::filesystem;
    std::vector<TarEntry> entries;
    if (!parseTarEntries(tar, entries, errOut)) return false;

    std::error_code ec;
    const fs::path root = utf8Path(destDir);
    fs::create_directories(root, ec);
    if (ec) {
        errOut = "cannot create destination directory";
        return false;
    }
    size_t extracted = 0;
    for (const auto& e : entries) {
        fs::path rel;
        std::istringstream ps(e.virtualPath);
        std::string seg;
        while (std::getline(ps, seg, '/')) {
            if (!seg.empty()) rel /= utf8Path(seg);
        }
        if (rel.empty()) continue;
        const fs::path fullPath = root / rel;
        fs::create_directories(fullPath.parent_path(), ec);
        std::ofstream out(fullPath, std::ios::binary | std::ios::trunc);
        if (out.is_open()) {
            if (e.sizeBytes > 0) {
                out.write(reinterpret_cast<const char*>(tar.data() + e.tarOffset),
                          static_cast<std::streamsize>(e.sizeBytes));
            }
            ++extracted;
        }
    }
    if (extracted == 0) {
        errOut = "no files could be written from Android .ab TAR payload";
        return false;
    }
    return true;
}

// ---- In-memory ECMA-119 + Joliet virtual ISO-9660 volume over decoded TAR ----
// Avoids writing decrypted Android backup plaintext to %TEMP% on disk.

void putBoth16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void putBoth32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[4] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[5] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[6] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[7] = static_cast<uint8_t>(v & 0xFFu);
}

void putIsoDate7(uint8_t* p, int64_t epochSec) {
    if (epochSec <= 0) {
        p[0] = 120; p[1] = 1; p[2] = 1; p[3] = 0; p[4] = 0; p[5] = 0; p[6] = 0;
        return;
    }
    std::time_t t = static_cast<std::time_t>(epochSec);
    std::tm tmv{};
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    p[0] = static_cast<uint8_t>(std::max<int>(0, std::min<int>(255, tmv.tm_year)));
    p[1] = static_cast<uint8_t>(tmv.tm_mon + 1);
    p[2] = static_cast<uint8_t>(tmv.tm_mday);
    p[3] = static_cast<uint8_t>(tmv.tm_hour);
    p[4] = static_cast<uint8_t>(tmv.tm_min);
    p[5] = static_cast<uint8_t>(tmv.tm_sec);
    p[6] = 0;
}

std::vector<uint8_t> utf8ToUtf16Be(const std::string& s, size_t maxUnits) {
    std::vector<uint8_t> out;
    size_t i = 0;
    size_t units = 0;
    while (i < s.size() && units < maxUnits) {
        uint32_t cp = 0;
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        if (b0 < 0x80u) {
            cp = b0;
            i += 1;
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
        } else {
            cp = '?';
            i += 1;
        }
        if (cp > 0xFFFFu) cp = '_';
        out.push_back(static_cast<uint8_t>((cp >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(cp & 0xFFu));
        ++units;
    }
    return out;
}

struct AbDirNode {
    std::string name;
    std::map<std::string, std::unique_ptr<AbDirNode>> dirs;
    struct FileRef {
        std::string name;
        size_t tarOffset = 0;
        uint32_t startLba = 0;
        uint32_t sizeBytes = 0;
        int64_t mtime = 0;
    };
    std::vector<FileRef> files;
    uint32_t lba = 0;
    uint32_t byteSize = 0;
    std::vector<uint8_t> serialized;
};

void appendIsoDirRecord(std::vector<uint8_t>& buf, uint32_t extentLba, uint32_t dataLen,
                        int64_t mtime, uint8_t flags, const std::vector<uint8_t>& fileId) {
    const uint8_t idLen = static_cast<uint8_t>(std::min<size_t>(fileId.size(), 210u));
    const uint8_t recLen = static_cast<uint8_t>(33u + idLen + ((idLen % 2u == 0) ? 1u : 0u));
    const size_t posInSec = buf.size() % kIsoSector;
    if (posInSec + recLen > kIsoSector) {
        buf.resize(buf.size() + (kIsoSector - posInSec), 0);
    }
    const size_t start = buf.size();
    buf.resize(start + recLen, 0);
    uint8_t* r = buf.data() + start;
    r[0] = recLen;
    r[1] = 0;
    putBoth32(r + 2, extentLba);
    putBoth32(r + 10, dataLen);
    putIsoDate7(r + 18, mtime);
    r[25] = flags;
    r[26] = 0;
    r[27] = 0;
    putBoth16(r + 28, 1u);
    r[32] = idLen;
    if (idLen > 0) std::memcpy(r + 33, fileId.data(), idLen);
}

void collectAbDirsPreorder(AbDirNode* node, std::vector<AbDirNode*>& out) {
    out.push_back(node);
    for (auto& kv : node->dirs) collectAbDirsPreorder(kv.second.get(), out);
}

uint32_t serializeAbDir(AbDirNode* node, uint32_t selfLba, uint32_t parentLba,
                        const std::map<const AbDirNode*, uint32_t>& dirLbas,
                        const std::map<const AbDirNode*, uint32_t>& dirSizes) {
    std::vector<uint8_t> buf;
    appendIsoDirRecord(buf, selfLba, dirSizes.count(node) ? dirSizes.at(node) : kIsoSector, 0, 0x02u, {0x00u});
    appendIsoDirRecord(buf, parentLba, kIsoSector, 0, 0x02u, {0x01u});
    for (const auto& kv : node->dirs) {
        const AbDirNode* child = kv.second.get();
        const uint32_t cLba = dirLbas.count(child) ? dirLbas.at(child) : 0u;
        const uint32_t cSz = dirSizes.count(child) ? dirSizes.at(child) : kIsoSector;
        appendIsoDirRecord(buf, cLba, cSz, 0, 0x02u, utf8ToUtf16Be(child->name, 64));
    }
    for (const auto& f : node->files) {
        appendIsoDirRecord(buf, f.startLba, f.sizeBytes, f.mtime, 0x00u, utf8ToUtf16Be(f.name, 64));
    }
    if (buf.size() % kIsoSector != 0) {
        buf.resize(((buf.size() + kIsoSector - 1) / kIsoSector) * kIsoSector, 0);
    }
    if (buf.empty()) buf.resize(kIsoSector, 0);
    node->serialized = std::move(buf);
    return static_cast<uint32_t>(node->serialized.size());
}

struct MemTarExtent {
    uint64_t isoOffset = 0;
    size_t tarOffset = 0;
    uint64_t byteLength = 0;
};

class MemoryTarIsoVolume final : public VirtualVolume {
public:
    MemoryTarIsoVolume(std::vector<uint8_t> meta,
                       std::vector<uint8_t> tarBytes,
                       std::vector<MemTarExtent> extents,
                       uint64_t totalCapacity,
                       std::string key)
        : meta_(std::move(meta)),
          tarBytes_(std::move(tarBytes)),
          extents_(std::move(extents)),
          capacity_(totalCapacity),
          key_(std::move(key)) {}

    ~MemoryTarIsoVolume() override {
        scrubMem(tarBytes_.data(), tarBytes_.size());
        scrubMem(meta_.data(), meta_.size());
    }

    std::vector<uint8_t> read(size_t offset, size_t len) const override {
        if (len == 0 || offset >= capacity_) return {};
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(len, capacity_ - offset));
        std::vector<uint8_t> out(avail, 0);
        size_t pos = 0;
        while (pos < avail) {
            const uint64_t cur = static_cast<uint64_t>(offset) + pos;
            if (cur < meta_.size()) {
                const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - pos, meta_.size() - cur));
                std::memcpy(out.data() + pos, meta_.data() + cur, take);
                pos += take;
                continue;
            }
            auto it = std::upper_bound(
                extents_.begin(), extents_.end(), cur,
                [](uint64_t v, const MemTarExtent& e) { return v < e.isoOffset; });
            if (it == extents_.begin()) {
                const uint64_t gap = (it != extents_.end()) ? (it->isoOffset - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, gap));
                continue;
            }
            --it;
            const uint64_t rel = cur - it->isoOffset;
            if (rel >= it->byteLength) {
                auto nextIt = it + 1;
                const uint64_t nextStart = (nextIt != extents_.end()) ? nextIt->isoOffset : capacity_;
                const uint64_t skip = (nextStart > cur) ? (nextStart - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, skip));
                continue;
            }
            const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - pos, it->byteLength - rel));
            const uint64_t srcOff = static_cast<uint64_t>(it->tarOffset) + rel;
            if (srcOff < tarBytes_.size()) {
                const size_t copyN = static_cast<size_t>(
                    std::min<uint64_t>(take, tarBytes_.size() - srcOff));
                std::memcpy(out.data() + pos, tarBytes_.data() + srcOff, copyN);
            }
            pos += take;
        }
        return out;
    }

    uint64_t capacity() const override { return capacity_; }
    std::string resumeKey() const override { return key_; }

private:
    std::vector<uint8_t> meta_;
    std::vector<uint8_t> tarBytes_;
    std::vector<MemTarExtent> extents_;
    uint64_t capacity_ = 0;
    std::string key_;
};

std::shared_ptr<VirtualVolume> buildMemoryTarIsoVolume(
    const std::string& volumeLabel,
    const std::string& resumeKey,
    std::vector<uint8_t> tarBytes,
    std::string& errOut) {
    std::vector<TarEntry> entries;
    if (!parseTarEntries(tarBytes, entries, errOut)) {
        scrubMem(tarBytes.data(), tarBytes.size());
        return nullptr;
    }

    auto root = std::make_unique<AbDirNode>();
    for (const auto& e : entries) {
        AbDirNode* cur = root.get();
        size_t pos = 0;
        while (true) {
            const size_t sl = e.virtualPath.find('/', pos);
            if (sl == std::string::npos) {
                std::string fname = e.virtualPath.substr(pos);
                if (!fname.empty()) {
                    AbDirNode::FileRef ref;
                    ref.name = std::move(fname);
                    ref.tarOffset = e.tarOffset;
                    ref.sizeBytes = static_cast<uint32_t>(std::min<uint64_t>(e.sizeBytes, 0xFFFFFF00ull));
                    ref.mtime = e.modifiedAt;
                    cur->files.push_back(std::move(ref));
                }
                break;
            }
            std::string seg = e.virtualPath.substr(pos, sl - pos);
            pos = sl + 1;
            if (seg.empty() || seg == "." || seg == "..") continue;
            auto& child = cur->dirs[seg];
            if (!child) {
                child = std::make_unique<AbDirNode>();
                child->name = seg;
            }
            cur = child.get();
        }
    }

    std::vector<AbDirNode*> allDirs;
    collectAbDirsPreorder(root.get(), allDirs);

    std::map<const AbDirNode*, uint32_t> dirLbas;
    std::map<const AbDirNode*, uint32_t> dirSizes;
    uint32_t nextLba = 19u;
    for (AbDirNode* d : allDirs) {
        const uint32_t sz = serializeAbDir(d, 0, 0, dirLbas, dirSizes);
        dirLbas[d] = nextLba;
        dirSizes[d] = sz;
        d->lba = nextLba;
        d->byteSize = sz;
        nextLba += (sz + kIsoSector - 1) / kIsoSector;
    }

    std::vector<MemTarExtent> extents;
    extents.reserve(entries.size());
    for (AbDirNode* d : allDirs) {
        for (auto& f : d->files) {
            f.startLba = nextLba;
            if (f.sizeBytes == 0) continue;
            MemTarExtent ex;
            ex.isoOffset = static_cast<uint64_t>(nextLba) * kIsoSector;
            ex.tarOffset = f.tarOffset;
            ex.byteLength = f.sizeBytes;
            extents.push_back(ex);
            nextLba += (f.sizeBytes + kIsoSector - 1) / kIsoSector;
        }
    }

    std::map<const AbDirNode*, uint32_t> parentLbaMap;
    parentLbaMap[root.get()] = root->lba;
    for (AbDirNode* d : allDirs) {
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
            const auto vbe = utf8ToUtf16Be(volumeLabel, 16);
            std::memset(desc + 40, 0, 32);
            if (!vbe.empty()) std::memcpy(desc + 40, vbe.data(), std::min<size_t>(vbe.size(), 32));
            desc[88] = 0x25; desc[89] = 0x2F; desc[90] = 0x45;
        } else {
            const size_t n = std::min<size_t>(volumeLabel.size(), 32);
            std::memcpy(desc + 40, volumeLabel.data(), n);
        }
        putBoth32(desc + 80, nextLba);
        putBoth16(desc + 120, 1u);
        putBoth16(desc + 124, 1u);
        putBoth16(desc + 128, static_cast<uint16_t>(kIsoSector));
        uint8_t* rr = desc + 156;
        rr[0] = 34;
        putBoth32(rr + 2, root->lba);
        putBoth32(rr + 10, root->byteSize);
        putIsoDate7(rr + 18, 0);
        rr[25] = 0x02u;
        putBoth16(rr + 28, 1u);
        rr[32] = 1;
        rr[33] = 0x00u;
        desc[881] = 1;
    };
    fillDescriptor(meta.data() + 16u * kIsoSector, 1u, false);
    fillDescriptor(meta.data() + 17u * kIsoSector, 2u, true);
    uint8_t* vdt = meta.data() + 18u * kIsoSector;
    vdt[0] = 255u;
    std::memcpy(vdt + 1, "CD001", 5);
    vdt[6] = 1u;

    for (AbDirNode* d : allDirs) {
        serializeAbDir(d, d->lba, parentLbaMap[d], dirLbas, dirSizes);
        std::memcpy(meta.data() + static_cast<size_t>(d->lba) * kIsoSector,
                    d->serialized.data(), d->serialized.size());
    }

    const uint64_t totalCap = static_cast<uint64_t>(nextLba) * kIsoSector;
    return std::make_shared<MemoryTarIsoVolume>(
        std::move(meta), std::move(tarBytes), std::move(extents), totalCap, resumeKey);
}

#ifdef _WIN32

template <typename T>
struct ComPtr {
    T* ptr = nullptr;
    ComPtr() = default;
    explicit ComPtr(T* p) : ptr(p) {}
    ~ComPtr() { reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ComPtr(ComPtr&& o) noexcept : ptr(o.ptr) { o.ptr = nullptr; }
    ComPtr& operator=(ComPtr&& o) noexcept {
        if (this != &o) {
            reset();
            ptr = o.ptr;
            o.ptr = nullptr;
        }
        return *this;
    }
    void reset(T* p = nullptr) {
        if (ptr) ptr->Release();
        ptr = p;
    }
    T* release() {
        T* p = ptr;
        ptr = nullptr;
        return p;
    }
    T* get() const { return ptr; }
    T* operator->() const { return ptr; }
    T** put() {
        reset();
        return &ptr;
    }
    explicit operator bool() const { return ptr != nullptr; }
};

struct CoTaskStr {
    LPWSTR ptr = nullptr;
    CoTaskStr() = default;
    ~CoTaskStr() { if (ptr) CoTaskMemFree(ptr); }
    CoTaskStr(const CoTaskStr&) = delete;
    CoTaskStr& operator=(const CoTaskStr&) = delete;
    LPWSTR* put() {
        if (ptr) {
            CoTaskMemFree(ptr);
            ptr = nullptr;
        }
        return &ptr;
    }
};

struct ScopedComInit {
    bool didInit = false;
    bool ok = false;
    ScopedComInit() {
        const HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        didInit = SUCCEEDED(hr);
        ok = didInit || (hr == RPC_E_CHANGED_MODE);
    }
    ~ScopedComInit() {
        if (didInit) CoUninitialize();
    }
    ScopedComInit(const ScopedComInit&) = delete;
    ScopedComInit& operator=(const ScopedComInit&) = delete;
};

struct ScopedMtaCookie {
    CO_MTA_USAGE_COOKIE cookie = nullptr;
    ScopedMtaCookie() = default;
    ~ScopedMtaCookie() {
        if (cookie) CoDecrementMTAUsage(cookie);
    }
    ScopedMtaCookie(const ScopedMtaCookie&) = delete;
    ScopedMtaCookie& operator=(const ScopedMtaCookie&) = delete;
    CO_MTA_USAGE_COOKIE release() {
        CO_MTA_USAGE_COOKIE c = cookie;
        cookie = nullptr;
        return c;
    }
};

std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string sanitizeMtpName(const std::string& raw, const std::wstring& fallbackId) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c == '/' || c == '\\' || c < 0x20u || c == 0x7Fu) {
            out.push_back('_');
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    if (out.empty() || out == "." || out == "..") {
        out = wideToUtf8(fallbackId.c_str());
        for (char& c : out) {
            if (c == '/' || c == '\\') c = '_';
        }
    }
    if (out.empty() || out == "." || out == "..") {
        out = "object";
    }
    return out;
}

struct MtpFileEntry {
    std::wstring objectId;
    std::string virtualPath;
    uint64_t sizeBytes = 0;
    int64_t modifiedAt = 0;
};

struct MtpDirNode {
    std::string name;
    std::map<std::string, std::unique_ptr<MtpDirNode>> dirs;
    struct FileExtent {
        uint32_t startLba = 0;
        uint32_t byteLength = 0;
    };
    struct FileRef {
        std::string name;
        size_t entryIdx = 0;
        uint64_t sizeBytes = 0;
        int64_t mtime = 0;
        std::vector<FileExtent> extents;
    };
    std::vector<FileRef> files;
    uint32_t lba = 0;
    uint32_t byteSize = 0;
    std::vector<uint8_t> serialized;
};

void collectMtpDirsPreorder(MtpDirNode* node, std::vector<MtpDirNode*>& out) {
    out.push_back(node);
    for (auto& kv : node->dirs) collectMtpDirsPreorder(kv.second.get(), out);
}

uint32_t serializeMtpDir(MtpDirNode* node, uint32_t selfLba, uint32_t parentLba,
                         const std::map<const MtpDirNode*, uint32_t>& dirLbas,
                         const std::map<const MtpDirNode*, uint32_t>& dirSizes) {
    std::vector<uint8_t> buf;
    appendIsoDirRecord(buf, selfLba, dirSizes.count(node) ? dirSizes.at(node) : kIsoSector, 0, 0x02u, {0x00u});
    appendIsoDirRecord(buf, parentLba, kIsoSector, 0, 0x02u, {0x01u});
    for (const auto& kv : node->dirs) {
        const MtpDirNode* child = kv.second.get();
        const uint32_t cLba = dirLbas.count(child) ? dirLbas.at(child) : 0u;
        const uint32_t cSz = dirSizes.count(child) ? dirSizes.at(child) : kIsoSector;
        appendIsoDirRecord(buf, cLba, cSz, 0, 0x02u, utf8ToUtf16Be(child->name, 64));
    }
    for (const auto& f : node->files) {
        const auto nameU16 = utf8ToUtf16Be(f.name, 64);
        if (f.extents.empty()) {
            appendIsoDirRecord(buf, 0u, 0u, f.mtime, 0x00u, nameU16);
        } else {
            for (size_t ei = 0; ei < f.extents.size(); ++ei) {
                const uint8_t flags = (ei + 1u < f.extents.size()) ? 0x80u : 0x00u;
                appendIsoDirRecord(buf, f.extents[ei].startLba, f.extents[ei].byteLength,
                                   f.mtime, flags, nameU16);
            }
        }
    }
    if (buf.size() % kIsoSector != 0) {
        buf.resize(((buf.size() + kIsoSector - 1) / kIsoSector) * kIsoSector, 0);
    }
    if (buf.empty()) buf.resize(kIsoSector, 0);
    node->serialized = std::move(buf);
    return static_cast<uint32_t>(node->serialized.size());
}

struct MtpBackingExtent {
    uint64_t isoOffset = 0;
    uint64_t byteLength = 0;
    uint64_t fileOffset = 0;
    std::wstring objectId;
};

class WpdMtpIsoVolume final : public VirtualVolume {
public:
    WpdMtpIsoVolume(std::vector<uint8_t> meta,
                    std::vector<MtpBackingExtent> extents,
                    uint64_t totalCapacity,
                    std::string key,
                    CO_MTA_USAGE_COOKIE mtaCookie,
                    IPortableDevice* device,
                    IPortableDeviceContent* content,
                    IPortableDeviceResources* resources)
        : meta_(std::move(meta)),
          extents_(std::move(extents)),
          capacity_(totalCapacity),
          key_(std::move(key)),
          mtaCookie_(mtaCookie),
          device_(device),
          content_(content),
          resources_(resources) {}

    ~WpdMtpIsoVolume() override {
        ScopedComInit com;
        {
            std::lock_guard<std::mutex> lk(ioMu_);
            if (cachedStream_) {
                cachedStream_->Release();
                cachedStream_ = nullptr;
            }
            cachedObjId_.clear();
            cachedStreamPos_ = 0;
            if (resources_) {
                resources_->Release();
                resources_ = nullptr;
            }
            if (content_) {
                content_->Release();
                content_ = nullptr;
            }
            if (device_) {
                device_->Close();
                device_->Release();
                device_ = nullptr;
            }
        }
        if (mtaCookie_) {
            CoDecrementMTAUsage(mtaCookie_);
            mtaCookie_ = nullptr;
        }
    }

    std::vector<uint8_t> read(size_t offset, size_t len) const override {
        if (len == 0 || offset >= capacity_) return {};
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(len, capacity_ - offset));
        std::vector<uint8_t> out(avail, 0);
        size_t pos = 0;
        while (pos < avail) {
            const uint64_t cur = static_cast<uint64_t>(offset) + static_cast<uint64_t>(pos);
            if (cur < meta_.size()) {
                const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - pos, meta_.size() - cur));
                std::memcpy(out.data() + pos, meta_.data() + cur, take);
                pos += take;
                continue;
            }
            auto it = std::upper_bound(
                extents_.begin(), extents_.end(), cur,
                [](uint64_t v, const MtpBackingExtent& e) { return v < e.isoOffset; });
            if (it == extents_.begin()) {
                const uint64_t gap = (it != extents_.end()) ? (it->isoOffset - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, gap));
                continue;
            }
            --it;
            const uint64_t rel = cur - it->isoOffset;
            if (rel >= it->byteLength) {
                auto nextIt = it + 1;
                const uint64_t nextStart = (nextIt != extents_.end()) ? nextIt->isoOffset : capacity_;
                const uint64_t skip = (nextStart > cur) ? (nextStart - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, skip));
                continue;
            }
            const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - pos, it->byteLength - rel));
            const uint64_t objOff = it->fileOffset + rel;
            readObjectRange(it->objectId, objOff, out.data() + pos, take);
            pos += take;
        }
        return out;
    }

    uint64_t capacity() const override { return capacity_; }
    std::string resumeKey() const override { return key_; }

private:
    bool openStreamUnlocked(const std::wstring& objId) const {
        if (cachedStream_) {
            cachedStream_->Release();
            cachedStream_ = nullptr;
        }
        cachedObjId_.clear();
        cachedStreamPos_ = 0;
        if (!resources_) return false;
        DWORD optimalBuf = 65536u;
        IStream* st = nullptr;
        const HRESULT hr = resources_->GetStream(
            objId.c_str(), WPD_RESOURCE_DEFAULT, STGM_READ, &optimalBuf, &st);
        if (FAILED(hr) || !st) return false;
        cachedStream_ = st;
        cachedObjId_ = objId;
        cachedStreamPos_ = 0;
        cachedOptimalBuf_ = (optimalBuf >= 4096u && optimalBuf <= 4u * 1024u * 1024u)
            ? optimalBuf
            : 65536u;
        return true;
    }

    size_t readObjectRange(const std::wstring& objId, uint64_t objOff, uint8_t* dst, size_t want) const {
        if (want == 0 || objId.empty()) return 0;
        ScopedComInit com;
        if (!com.ok) return 0;
        std::lock_guard<std::mutex> lk(ioMu_);
        if (!resources_) return 0;

        if (!cachedStream_ || cachedObjId_ != objId) {
            if (!openStreamUnlocked(objId)) return 0;
        }

        if (cachedStreamPos_ != objOff) {
            LARGE_INTEGER li{};
            li.QuadPart = static_cast<LONGLONG>(objOff);
            ULARGE_INTEGER newPos{};
            const HRESULT shr = cachedStream_->Seek(li, STREAM_SEEK_SET, &newPos);
            if (SUCCEEDED(shr)) {
                cachedStreamPos_ = newPos.QuadPart;
            } else {
                // Most Android MTP streams return E_NOTIMPL on IStream::Seek;
                // rewind by reopening if needed, then sequentially skip forward.
                if (objOff < cachedStreamPos_) {
                    if (!openStreamUnlocked(objId)) return 0;
                }
                const size_t skipChunkCap = std::min<size_t>(
                    static_cast<size_t>(cachedOptimalBuf_), 262144u);
                std::vector<uint8_t> skipBuf(skipChunkCap);
                while (cachedStreamPos_ < objOff) {
                    const ULONG toSkip = static_cast<ULONG>(
                        std::min<uint64_t>(objOff - cachedStreamPos_, static_cast<uint64_t>(skipBuf.size())));
                    ULONG got = 0;
                    const HRESULT rhr = cachedStream_->Read(skipBuf.data(), toSkip, &got);
                    if (FAILED(rhr) || got == 0) {
                        cachedStream_->Release();
                        cachedStream_ = nullptr;
                        cachedObjId_.clear();
                        cachedStreamPos_ = 0;
                        return 0;
                    }
                    cachedStreamPos_ += got;
                }
            }
        }

        size_t totalRead = 0;
        while (totalRead < want) {
            const ULONG chunk = static_cast<ULONG>(
                std::min<size_t>(want - totalRead, static_cast<size_t>(cachedOptimalBuf_)));
            ULONG got = 0;
            const HRESULT rhr = cachedStream_->Read(dst + totalRead, chunk, &got);
            if (FAILED(rhr)) {
                cachedStream_->Release();
                cachedStream_ = nullptr;
                cachedObjId_.clear();
                cachedStreamPos_ = 0;
                break;
            }
            if (got == 0) break;
            totalRead += got;
            cachedStreamPos_ += got;
        }
        return totalRead;
    }

    std::vector<uint8_t> meta_;
    std::vector<MtpBackingExtent> extents_;
    uint64_t capacity_ = 0;
    std::string key_;
    mutable std::mutex ioMu_;
    CO_MTA_USAGE_COOKIE mtaCookie_ = nullptr;
    IPortableDevice* device_ = nullptr;
    IPortableDeviceContent* content_ = nullptr;
    IPortableDeviceResources* resources_ = nullptr;
    mutable std::wstring cachedObjId_;
    mutable IStream* cachedStream_ = nullptr;
    mutable uint64_t cachedStreamPos_ = 0;
    mutable DWORD cachedOptimalBuf_ = 65536u;
};

std::shared_ptr<VirtualVolume> assembleWpdMtpVolume(
    const std::string& deviceId, std::string& errOut) {
    if (deviceId.empty()) {
        errOut = "empty MTP device ID";
        return nullptr;
    }
    const std::wstring wDeviceId = utf8ToWide(deviceId);
    if (wDeviceId.empty()) {
        errOut = "invalid MTP device ID";
        return nullptr;
    }

    ScopedComInit com;
    if (!com.ok) {
        errOut = "cannot initialize COM for MTP device access";
        return nullptr;
    }
    ScopedMtaCookie mtaGuard;
    (void)CoIncrementMTAUsage(&mtaGuard.cookie);

    ComPtr<IPortableDeviceValues> clientInfo;
    HRESULT hr = CoCreateInstance(
        CLSID_PortableDeviceValues, nullptr, CLSCTX_INPROC_SERVER,
        IID_IPortableDeviceValues, reinterpret_cast<void**>(clientInfo.put()));
    if (FAILED(hr) || !clientInfo) {
        errOut = "cannot initialize WPD client info for MTP device";
        return nullptr;
    }
    clientInfo->SetStringValue(WPD_CLIENT_NAME, L"Byteback Forensic Reader");
    clientInfo->SetUnsignedIntegerValue(WPD_CLIENT_MAJOR_VERSION, 1u);
    clientInfo->SetUnsignedIntegerValue(WPD_CLIENT_MINOR_VERSION, 0u);
    clientInfo->SetUnsignedIntegerValue(WPD_CLIENT_REVISION, 0u);
    clientInfo->SetUnsignedIntegerValue(WPD_CLIENT_DESIRED_ACCESS, GENERIC_READ);

    ComPtr<IPortableDevice> device;
    hr = CoCreateInstance(
        CLSID_PortableDeviceFTM, nullptr, CLSCTX_INPROC_SERVER,
        IID_IPortableDevice, reinterpret_cast<void**>(device.put()));
    if (FAILED(hr) || !device) {
        errOut = "cannot create WPD MTP device instance";
        return nullptr;
    }

    hr = device->Open(wDeviceId.c_str(), clientInfo.get());
    if (FAILED(hr)) {
        errOut = "cannot open MTP device (device disconnected or screen locked - unlock phone and select File Transfer / MTP)";
        return nullptr;
    }

    struct DeviceCloseGuard {
        IPortableDevice* dev = nullptr;
        ~DeviceCloseGuard() { if (dev) dev->Close(); }
    } closeGuard{device.get()};

    ComPtr<IPortableDeviceContent> content;
    hr = device->Content(content.put());
    if (FAILED(hr) || !content) {
        errOut = "cannot open MTP device content (device disconnected or screen locked - unlock phone and select File Transfer / MTP)";
        return nullptr;
    }

    ComPtr<IPortableDeviceProperties> props;
    hr = content->Properties(props.put());
    if (FAILED(hr) || !props) {
        errOut = "cannot access MTP device properties";
        return nullptr;
    }

    ComPtr<IPortableDeviceResources> resources;
    hr = content->Transfer(resources.put());
    if (FAILED(hr) || !resources) {
        errOut = "cannot access MTP device read-only transfer stream interface";
        return nullptr;
    }

    ComPtr<IPortableDeviceKeyCollection> keys;
    hr = CoCreateInstance(
        CLSID_PortableDeviceKeyCollection, nullptr, CLSCTX_INPROC_SERVER,
        IID_IPortableDeviceKeyCollection, reinterpret_cast<void**>(keys.put()));
    if (FAILED(hr) || !keys) {
        errOut = "cannot initialize WPD property key collection for MTP device";
        return nullptr;
    }
    keys->Add(WPD_OBJECT_NAME);
    keys->Add(WPD_OBJECT_ORIGINAL_FILE_NAME);
    keys->Add(WPD_OBJECT_CONTENT_TYPE);
    keys->Add(WPD_OBJECT_SIZE);

    constexpr int kMaxMtpDepth = 16;
    constexpr size_t kMaxMtpFiles = 100000u;
    constexpr size_t kMaxMtpDirs = 200000u;

    struct BfsDir {
        std::wstring objectId;
        std::string virtualPrefix;
        int depth = 0;
    };

    std::deque<BfsDir> queue;
    std::unordered_set<std::wstring> visitedIds;
    std::vector<MtpFileEntry> files;
    size_t visitedDirs = 0;

    queue.push_back({WPD_DEVICE_OBJECT_ID, "", 0});
    visitedIds.insert(WPD_DEVICE_OBJECT_ID);

    while (!queue.empty() && files.size() < kMaxMtpFiles) {
        BfsDir cur = std::move(queue.front());
        queue.pop_front();
        if (cur.depth >= kMaxMtpDepth) continue;

        ComPtr<IEnumPortableDeviceObjectIDs> enumIds;
        hr = content->EnumObjects(0, cur.objectId.c_str(), nullptr, enumIds.put());
        if (FAILED(hr) || !enumIds) continue;

        while (files.size() < kMaxMtpFiles) {
            constexpr ULONG kBatch = 64u;
            LPWSTR rawIds[kBatch]{};
            ULONG fetched = 0;
            const HRESULT nhr = enumIds->Next(kBatch, rawIds, &fetched);
            if (FAILED(nhr) || fetched == 0) {
                for (ULONG i = 0; i < fetched; ++i) {
                    if (rawIds[i]) CoTaskMemFree(rawIds[i]);
                }
                break;
            }
            for (ULONG i = 0; i < fetched; ++i) {
                if (!rawIds[i]) continue;
                std::wstring objId(rawIds[i]);
                CoTaskMemFree(rawIds[i]);
                rawIds[i] = nullptr;

                if (files.size() >= kMaxMtpFiles) continue;
                if (objId.empty() || !visitedIds.insert(objId).second) continue;

                ComPtr<IPortableDeviceValues> vals;
                if (FAILED(props->GetValues(objId.c_str(), keys.get(), vals.put())) || !vals) {
                    continue;
                }

                GUID contentType{};
                (void)vals->GetGuidValue(WPD_OBJECT_CONTENT_TYPE, &contentType);
                const bool isContainer =
                    (IsEqualGUID(contentType, WPD_CONTENT_TYPE_FOLDER) != FALSE) ||
                    (IsEqualGUID(contentType, WPD_CONTENT_TYPE_FUNCTIONAL_OBJECT) != FALSE);

                CoTaskStr wOrigName;
                CoTaskStr wObjName;
                (void)vals->GetStringValue(WPD_OBJECT_ORIGINAL_FILE_NAME, wOrigName.put());
                (void)vals->GetStringValue(WPD_OBJECT_NAME, wObjName.put());
                std::string rawName;
                if (isContainer) {
                    rawName = wObjName.ptr ? wideToUtf8(wObjName.ptr)
                                           : (wOrigName.ptr ? wideToUtf8(wOrigName.ptr) : std::string());
                } else {
                    rawName = wOrigName.ptr ? wideToUtf8(wOrigName.ptr)
                                            : (wObjName.ptr ? wideToUtf8(wObjName.ptr) : std::string());
                }
                const std::string seg = sanitizeMtpName(rawName, objId);
                const std::string childPath = cur.virtualPrefix.empty()
                    ? seg
                    : (cur.virtualPrefix + "/" + seg);

                if (isContainer) {
                    if (cur.depth + 1 < kMaxMtpDepth && visitedDirs < kMaxMtpDirs) {
                        queue.push_back({std::move(objId), childPath, cur.depth + 1});
                        ++visitedDirs;
                    }
                } else {
                    ULONGLONG objSize = 0;
                    if (FAILED(vals->GetUnsignedLargeIntegerValue(WPD_OBJECT_SIZE, &objSize))) {
                        ULONG sz32 = 0;
                        if (SUCCEEDED(vals->GetUnsignedIntegerValue(WPD_OBJECT_SIZE, &sz32))) {
                            objSize = sz32;
                        }
                    }
                    MtpFileEntry entry;
                    entry.objectId = std::move(objId);
                    entry.virtualPath = childPath;
                    entry.sizeBytes = static_cast<uint64_t>(objSize);
                    entry.modifiedAt = 0;
                    files.push_back(std::move(entry));
                }
            }
            if (nhr == S_FALSE) break;
        }
    }

    if (files.empty()) {
        errOut = "no accessible files found on MTP device (device disconnected or screen locked - unlock phone and select File Transfer / MTP)";
        return nullptr;
    }

    auto root = std::make_unique<MtpDirNode>();
    for (size_t idx = 0; idx < files.size(); ++idx) {
        const std::string& vp = files[idx].virtualPath;
        MtpDirNode* cur = root.get();
        size_t pos = 0;
        while (true) {
            const size_t sl = vp.find('/', pos);
            if (sl == std::string::npos) {
                std::string fname = vp.substr(pos);
                if (!fname.empty()) {
                    MtpDirNode::FileRef ref;
                    ref.name = std::move(fname);
                    ref.entryIdx = idx;
                    ref.sizeBytes = std::min<uint64_t>(files[idx].sizeBytes, kMaxIsoVolumeBytes);
                    ref.mtime = files[idx].modifiedAt;
                    if (ref.sizeBytes == 0) {
                        ref.extents.push_back(MtpDirNode::FileExtent{0u, 0u});
                    } else {
                        uint64_t rem = ref.sizeBytes;
                        while (rem > 0) {
                            const uint32_t chunk = static_cast<uint32_t>(
                                std::min<uint64_t>(rem, static_cast<uint64_t>(kMaxIsoExtentBytes)));
                            ref.extents.push_back(MtpDirNode::FileExtent{0u, chunk});
                            rem -= chunk;
                        }
                    }
                    cur->files.push_back(std::move(ref));
                }
                break;
            }
            std::string seg = vp.substr(pos, sl - pos);
            pos = sl + 1;
            if (seg.empty() || seg == "." || seg == "..") continue;
            auto& child = cur->dirs[seg];
            if (!child) {
                child = std::make_unique<MtpDirNode>();
                child->name = seg;
            }
            cur = child.get();
        }
    }

    std::vector<MtpDirNode*> allDirs;
    collectMtpDirsPreorder(root.get(), allDirs);

    std::map<const MtpDirNode*, uint32_t> dirLbas;
    std::map<const MtpDirNode*, uint32_t> dirSizes;
    uint64_t nextLba = 19ull;
    for (MtpDirNode* d : allDirs) {
        const uint32_t sz = serializeMtpDir(d, 0, 0, dirLbas, dirSizes);
        const uint64_t dirSectors = (static_cast<uint64_t>(sz) + kIsoSector - 1ull) / kIsoSector;
        if (nextLba > kMaxIsoLba || dirSectors > kMaxIsoLba - nextLba) {
            errOut = "MTP virtual ISO directory metadata exceeds ECMA-119 LBA limit";
            return nullptr;
        }
        dirLbas[d] = static_cast<uint32_t>(nextLba);
        dirSizes[d] = sz;
        d->lba = static_cast<uint32_t>(nextLba);
        d->byteSize = sz;
        nextLba += dirSectors;
    }

    std::vector<MtpBackingExtent> extents;
    extents.reserve(files.size());
    for (MtpDirNode* d : allDirs) {
        for (auto& f : d->files) {
            if (f.sizeBytes == 0) {
                if (!f.extents.empty()) {
                    f.extents[0].startLba = static_cast<uint32_t>(std::min<uint64_t>(nextLba, kMaxIsoLba));
                    f.extents[0].byteLength = 0u;
                }
                continue;
            }
            uint64_t fileOff = 0;
            for (auto& ext : f.extents) {
                const uint64_t extSectors =
                    (static_cast<uint64_t>(ext.byteLength) + kIsoSector - 1ull) / kIsoSector;
                if (nextLba > kMaxIsoLba || extSectors > kMaxIsoLba - nextLba) {
                    ext.startLba = static_cast<uint32_t>(kMaxIsoLba);
                    ext.byteLength = 0u;
                    continue;
                }
                ext.startLba = static_cast<uint32_t>(nextLba);
                MtpBackingExtent ex;
                ex.isoOffset = nextLba * static_cast<uint64_t>(kIsoSector);
                ex.byteLength = ext.byteLength;
                ex.fileOffset = fileOff;
                ex.objectId = files[f.entryIdx].objectId;
                extents.push_back(std::move(ex));
                fileOff += ext.byteLength;
                nextLba += extSectors;
            }
        }
    }

    const uint64_t clampedNextLba = std::min<uint64_t>(nextLba, kMaxIsoLba);

    std::map<const MtpDirNode*, uint32_t> parentLbaMap;
    parentLbaMap[root.get()] = root->lba;
    for (MtpDirNode* d : allDirs) {
        for (const auto& kv : d->dirs) parentLbaMap[kv.second.get()] = d->lba;
    }

    const uint64_t metaSectors = static_cast<uint64_t>(allDirs.back()->lba) +
                                 (static_cast<uint64_t>(allDirs.back()->byteSize) / kIsoSector);
    std::vector<uint8_t> meta(static_cast<size_t>(metaSectors) * kIsoSector, 0);

    const std::string volumeLabel = "ANDROID_MTP";
    auto fillDescriptor = [&](uint8_t* desc, uint8_t type, bool joliet) {
        desc[0] = type;
        std::memcpy(desc + 1, "CD001", 5);
        desc[6] = 1;
        std::memset(desc + 8, ' ', 64);
        if (joliet) {
            const auto vbe = utf8ToUtf16Be(volumeLabel, 16);
            std::memset(desc + 40, 0, 32);
            if (!vbe.empty()) std::memcpy(desc + 40, vbe.data(), std::min<size_t>(vbe.size(), 32));
            desc[88] = 0x25; desc[89] = 0x2F; desc[90] = 0x45;
        } else {
            const size_t n = std::min<size_t>(volumeLabel.size(), 32);
            std::memcpy(desc + 40, volumeLabel.data(), n);
        }
        putBoth32(desc + 80, static_cast<uint32_t>(clampedNextLba));
        putBoth16(desc + 120, 1u);
        putBoth16(desc + 124, 1u);
        putBoth16(desc + 128, static_cast<uint16_t>(kIsoSector));
        uint8_t* rr = desc + 156;
        rr[0] = 34;
        putBoth32(rr + 2, root->lba);
        putBoth32(rr + 10, root->byteSize);
        putIsoDate7(rr + 18, 0);
        rr[25] = 0x02u;
        putBoth16(rr + 28, 1u);
        rr[32] = 1;
        rr[33] = 0x00u;
        desc[881] = 1;
    };
    fillDescriptor(meta.data() + 16u * kIsoSector, 1u, false);
    fillDescriptor(meta.data() + 17u * kIsoSector, 2u, true);
    uint8_t* vdt = meta.data() + 18u * kIsoSector;
    vdt[0] = 255u;
    std::memcpy(vdt + 1, "CD001", 5);
    vdt[6] = 1u;

    for (MtpDirNode* d : allDirs) {
        serializeMtpDir(d, d->lba, parentLbaMap[d], dirLbas, dirSizes);
        std::memcpy(meta.data() + static_cast<size_t>(d->lba) * kIsoSector,
                    d->serialized.data(), d->serialized.size());
    }

    const uint64_t totalCap = clampedNextLba * static_cast<uint64_t>(kIsoSector);
    closeGuard.dev = nullptr; // transfer open device ownership to WpdMtpIsoVolume
    return std::make_shared<WpdMtpIsoVolume>(
        std::move(meta), std::move(extents), totalCap, "android-mtp:" + deviceId,
        mtaGuard.release(), device.release(), content.release(), resources.release());
}
#endif

} // namespace

bool isAndroidAbFile(const std::string& path) {
    std::ifstream f(utf8Path(path), std::ios::binary);
    if (!f.is_open()) return false;
    char magic[15]{};
    f.read(magic, 15);
    return f.gcount() == 15 && std::memcmp(magic, "ANDROID BACKUP\n", 15) == 0;
}

bool extractAndroidAbToFolder(const std::string& abPath,
                              const std::string& password,
                              const std::string& destDir,
                              std::string& errOut) {
    std::vector<uint8_t> tarBytes;
    ScopedVecScrub scrubTar(tarBytes);
    if (!decodeAndroidAbToTar(abPath, password, tarBytes, errOut)) {
        return false;
    }
    return unpackTarToFolder(tarBytes, destDir, errOut);
}

std::shared_ptr<VirtualVolume> assembleAndroidAbVolume(
    const std::string& abPath, const std::string& password, std::string& errOut) {
    std::vector<uint8_t> tarBytes;
    if (!decodeAndroidAbToTar(abPath, password, tarBytes, errOut)) {
        scrubMem(tarBytes.data(), tarBytes.size());
        return nullptr;
    }
    return buildMemoryTarIsoVolume("ANDROID_AB", "androidab:" + abPath, std::move(tarBytes), errOut);
}

std::vector<std::string> probeRootAdbBlockDevices(const std::string& serial) {
    std::vector<std::string> out;
    if (!isValidAdbSerial(serial)) return out;
#ifdef _WIN32
    const std::wstring adbExe = findTrustedAdbExecutable();
    if (adbExe.empty()) return out;
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE rdPipe = nullptr, wrPipe = nullptr;
    if (!CreatePipe(&rdPipe, &wrPipe, &sa, 0)) return out;
    SetHandleInformation(rdPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wrPipe;
    si.hStdError = wrPipe;

    const std::wstring wser(serial.begin(), serial.end());
    std::wstring cmd = quoteWinArg(adbExe) + L" -s " + quoteWinArg(wser) +
                       L" shell su -c " + quoteWinArg(L"ls -1 /dev/block/by-name 2>/dev/null");
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(adbExe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wrPipe);
    if (!ok) {
        CloseHandle(rdPipe);
        return out;
    }
    std::string output;
    const ULONGLONG deadline = GetTickCount64() + 2000ull;
    bool exited = false;
    auto drainPipe = [&]() {
        char buf[1024];
        DWORD avail = 0;
        while (PeekNamedPipe(rdPipe, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD got = 0;
            const DWORD toRead = static_cast<DWORD>(std::min<DWORD>(avail, static_cast<DWORD>(sizeof(buf))));
            if (!ReadFile(rdPipe, buf, toRead, &got, nullptr) || got == 0) break;
            if (output.size() < 32768u) {
                const size_t take = std::min<size_t>(got, 32768u - output.size());
                output.append(buf, take);
            }
        }
    };
    while (true) {
        drainPipe();
        const DWORD w = WaitForSingleObject(pi.hProcess, 25);
        if (w == WAIT_OBJECT_0) {
            drainPipe();
            exited = true;
            break;
        }
        if (w != WAIT_TIMEOUT || GetTickCount64() >= deadline) {
            break;
        }
    }
    if (!exited) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 500);
        output.clear();
    }
    CloseHandle(rdPipe);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line.find(' ') != std::string::npos || line.find("not found") != std::string::npos) continue;
        out.push_back("/dev/block/by-name/" + line);
    }
#endif
    return out;
}

} // namespace byteback
