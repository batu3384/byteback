#include "fs/android_source.h"
#include "fs/ios_backup.h"
#include "recovery/path_util.h"
#include "zlib.h"
#include "mbedtls/aes.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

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
#endif

namespace byteback {
namespace {

#ifdef _WIN32
std::string wideToUtf8(const wchar_t* ws) {
    if (!ws || ws[0] == L'\0') return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, out.data(), n, nullptr, nullptr);
    return out;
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

std::wstring findAdbExecutable() {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (const char* localApp = std::getenv("LOCALAPPDATA"); localApp && localApp[0] != '\0') {
        const fs::path sdkAdb = utf8Path(localApp) / "Android" / "Sdk" / "platform-tools" / "adb.exe";
        if (fs::exists(sdkAdb, ec)) return sdkAdb.wstring();
    }
    wchar_t found[MAX_PATH]{};
    if (SearchPathW(nullptr, L"adb.exe", nullptr, MAX_PATH, found, nullptr) > 0) {
        return std::wstring(found);
    }
    return {};
}

void enumerateAdbDevices(std::vector<AndroidDeviceInfo>& out) {
    const std::wstring adbExe = findAdbExecutable();
    if (adbExe.empty()) return;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE rdPipe = nullptr, wrPipe = nullptr;
    if (!CreatePipe(&rdPipe, &wrPipe, &sa, 0)) return;
    SetHandleInformation(rdPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wrPipe;
    si.hStdError = wrPipe;

    std::wstring cmd = L"\"" + adbExe + L"\" devices -l";
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(adbExe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wrPipe);
    if (!ok) {
        CloseHandle(rdPipe);
        return;
    }

    std::string output;
    if (WaitForSingleObject(pi.hProcess, 2000) == WAIT_OBJECT_0) {
        char buf[1024];
        DWORD avail = 0;
        while (PeekNamedPipe(rdPipe, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD got = 0;
            if (!ReadFile(rdPipe, buf, sizeof(buf), &got, nullptr) || got == 0) break;
            output.append(buf, got);
            if (output.size() > 65536) break;
        }
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(rdPipe);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty() || line.rfind("List of devices", 0) == 0 || line.rfind("*", 0) == 0) continue;
        std::istringstream ls(line);
        std::string serial, state;
        if (!(ls >> serial >> state)) continue;
        if (state != "device" && state != "unauthorized") continue;
        std::string model = serial;
        std::string tok;
        while (ls >> tok) {
            if (tok.rfind("model:", 0) == 0) model = tok.substr(6);
        }
        AndroidDeviceInfo dev;
        dev.serial = serial;
        dev.id = "android-adb:" + serial;
        dev.transport = "ADB";
        dev.displayName = model + (state == "unauthorized" ? " (ADB unauthorized)" : " (Android ADB)");
        dev.ready = (state == "device");
        out.push_back(std::move(dev));
    }
}
#endif

} // namespace

std::vector<AndroidDeviceInfo> discoverAndroidDevices() {
    std::vector<AndroidDeviceInfo> out;
#ifdef _WIN32
    enumerateWpdMtpDevices(out);
    enumerateAdbDevices(out);
#endif
    return out;
}

std::shared_ptr<VirtualVolume> assembleAndroidSourceVolume(
    const std::string& uriBody, std::string& errOut) {
    if (uriBody.empty()) {
        errOut = "empty Android source path";
        return nullptr;
    }
    if (uriBody.rfind("mtp:", 0) == 0 || uriBody.rfind("adb:", 0) == 0) {
        errOut = "pull or export Android storage to a local folder first, then scan android:<folder>";
        return nullptr;
    }
    return assembleLogicalFolderVolume(uriBody, "ANDROID_BACKUP", errOut);
}

namespace {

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

bool inflateZlibBuffer(const std::vector<uint8_t>& src, std::vector<uint8_t>& dst) {
    dst.clear();
    if (src.empty()) return false;
    z_stream zs{};
    if (inflateInit(&zs) != Z_OK) return false;
    zs.next_in = const_cast<Bytef*>(src.data());
    zs.avail_in = static_cast<uInt>(src.size());
    uint8_t chunk[65536];
    int rc = Z_OK;
    while (rc == Z_OK) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        const size_t have = sizeof(chunk) - zs.avail_out;
        if (have > 0) {
            dst.insert(dst.end(), chunk, chunk + have);
            if (dst.size() > (512ull << 20)) { inflateEnd(&zs); return false; }
        }
    }
    inflateEnd(&zs);
    return (rc == Z_STREAM_END || (rc == Z_BUF_ERROR && !dst.empty()));
}

bool unpackTarToFolder(const std::vector<uint8_t>& tar, const std::string& destDir, std::string& errOut) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = utf8Path(destDir);
    fs::create_directories(root, ec);
    if (ec) {
        errOut = "cannot create destination directory";
        return false;
    }
    size_t off = 0;
    size_t extracted = 0;
    while (off + 512u <= tar.size()) {
        const uint8_t* hdr = tar.data() + off;
        bool allZero = true;
        for (size_t i = 0; i < 512u; ++i) {
            if (hdr[i] != 0) { allZero = false; break; }
        }
        if (allZero) break;

        std::string name(reinterpret_cast<const char*>(hdr), strnlen(reinterpret_cast<const char*>(hdr), 100));
        std::string prefix(reinterpret_cast<const char*>(hdr + 345), strnlen(reinterpret_cast<const char*>(hdr + 345), 155));
        if (!prefix.empty()) name = prefix + "/" + name;

        uint64_t fsize = 0;
        for (size_t i = 124; i < 136; ++i) {
            const char c = static_cast<char>(hdr[i]);
            if (c >= '0' && c <= '7') fsize = (fsize << 3) | static_cast<uint64_t>(c - '0');
        }
        const char typeFlag = static_cast<char>(hdr[156]);
        off += 512u;
        if (fsize > tar.size() - off) break;

        if ((typeFlag == '0' || typeFlag == '\0') && !name.empty()) {
            // Reject path traversal components.
            std::replace(name.begin(), name.end(), '\\', '/');
            fs::path rel;
            bool safe = true;
            std::istringstream ps(name);
            std::string seg;
            while (std::getline(ps, seg, '/')) {
                if (seg.empty() || seg == ".") continue;
                if (seg == ".." || seg.find(':') != std::string::npos) { safe = false; break; }
                rel /= utf8Path(seg);
            }
            if (safe && !rel.empty()) {
                const fs::path fullPath = root / rel;
                fs::create_directories(fullPath.parent_path(), ec);
                std::ofstream out(fullPath, std::ios::binary | std::ios::trunc);
                if (out.is_open()) {
                    if (fsize > 0) {
                        out.write(reinterpret_cast<const char*>(tar.data() + off),
                                  static_cast<std::streamsize>(fsize));
                    }
                    ++extracted;
                }
            }
        }
        const uint64_t padded = (fsize + 511ull) & ~511ull;
        if (padded > tar.size() - off) break;
        off += static_cast<size_t>(padded);
    }
    if (extracted == 0) {
        errOut = "no files found inside Android .ab TAR payload";
        return false;
    }
    return true;
}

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
    const bool compressed = (compStr == "1");

    std::vector<uint8_t> payload;
    if (encStr == "none") {
        payload.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    } else if (encStr == "AES-256") {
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
        std::vector<uint8_t> userSalt, userIv, mkBlob;
        if (!hexDecodeAb(userSaltHex, userSalt) || !hexDecodeAb(userIvHex, userIv) ||
            !hexDecodeAb(mkBlobHex, mkBlob) || userIv.size() != 16u ||
            mkBlob.empty() || (mkBlob.size() % 16u) != 0) {
            errOut = "malformed AES-256 Android .ab crypto metadata";
            return false;
        }
        const uint32_t rounds = static_cast<uint32_t>(std::strtoul(roundsStr.c_str(), nullptr, 10));
        if (rounds == 0 || rounds > 1000000u) {
            errOut = "invalid PBKDF2 round count in Android .ab";
            return false;
        }
        uint8_t userKey[32]{};
        if (mbedtls_pkcs5_pbkdf2_hmac_ext(
                MBEDTLS_MD_SHA1,
                reinterpret_cast<const unsigned char*>(password.data()), password.size(),
                userSalt.data(), userSalt.size(), rounds, 32u, userKey) != 0) {
            errOut = "PBKDF2 key derivation failed";
            return false;
        }
        std::vector<uint8_t> mkPlain(mkBlob.size());
        uint8_t ivCopy[16];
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
        // Strip PKCS#7 padding and parse [ivLen][masterIv][keyLen][masterKey][ckLen][checksum]
        const uint8_t pad = mkPlain.back();
        if (pad == 0 || pad > 16u || pad > mkPlain.size()) {
            errOut = "wrong Android .ab password (bad PKCS#7 padding)";
            return false;
        }
        mkPlain.resize(mkPlain.size() - pad);
        size_t pos = 0;
        if (pos >= mkPlain.size()) { errOut = "corrupt master key blob"; return false; }
        const size_t mIvLen = mkPlain[pos++];
        if (mIvLen != 16u || pos + mIvLen >= mkPlain.size()) { errOut = "bad master IV"; return false; }
        uint8_t masterIv[16];
        std::memcpy(masterIv, mkPlain.data() + pos, 16);
        pos += mIvLen;
        const size_t mKeyLen = mkPlain[pos++];
        if (mKeyLen != 32u || pos + mKeyLen > mkPlain.size()) { errOut = "bad master key"; return false; }
        uint8_t masterKey[32];
        std::memcpy(masterKey, mkPlain.data() + pos, 32);

        std::vector<uint8_t> cipherPayload(
            (std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (cipherPayload.empty() || (cipherPayload.size() % 16u) != 0) {
            errOut = "corrupt encrypted Android .ab payload";
            return false;
        }
        payload.resize(cipherPayload.size());
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_dec(&aes, masterKey, 256);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cipherPayload.size(),
                              masterIv, cipherPayload.data(), payload.data());
        mbedtls_aes_free(&aes);
        const uint8_t ppad = payload.back();
        if (ppad > 0 && ppad <= 16u && ppad <= payload.size()) {
            payload.resize(payload.size() - ppad);
        }
    } else {
        errOut = "unsupported Android .ab encryption: " + encStr;
        return false;
    }

    std::vector<uint8_t> tarBytes;
    if (compressed) {
        if (!inflateZlibBuffer(payload, tarBytes)) {
            errOut = "zlib decompression of Android .ab payload failed (check password)";
            return false;
        }
    } else {
        tarBytes = std::move(payload);
    }
    return unpackTarToFolder(tarBytes, destDir, errOut);
}

std::shared_ptr<VirtualVolume> assembleAndroidAbVolume(
    const std::string& abPath, const std::string& password, std::string& errOut) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const auto stamp = std::hash<std::string>{}(abPath);
    const fs::path extractDir = fs::temp_directory_path(ec) / ("byteback_ab_" + std::to_string(stamp));
    fs::remove_all(extractDir, ec);
    if (!extractAndroidAbToFolder(abPath, password, pathToUtf8(extractDir), errOut)) {
        return nullptr;
    }
    return assembleLogicalFolderVolume(pathToUtf8(extractDir), "ANDROID_AB", errOut);
}

std::vector<std::string> probeRootAdbBlockDevices(const std::string& serial) {
    std::vector<std::string> out;
#ifdef _WIN32
    const std::wstring adbExe = findAdbExecutable();
    if (adbExe.empty() || serial.empty()) return out;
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

    std::wstring wser(serial.begin(), serial.end());
    std::wstring cmd = L"\"" + adbExe + L"\" -s " + wser +
                       L" shell su -c \"ls -1 /dev/block/by-name 2>/dev/null\"";
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(adbExe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wrPipe);
    if (!ok) {
        CloseHandle(rdPipe);
        return out;
    }
    std::string output;
    if (WaitForSingleObject(pi.hProcess, 2000) == WAIT_OBJECT_0) {
        char buf[1024];
        DWORD avail = 0;
        while (PeekNamedPipe(rdPipe, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD got = 0;
            if (!ReadFile(rdPipe, buf, sizeof(buf), &got, nullptr) || got == 0) break;
            output.append(buf, got);
            if (output.size() > 32768) break;
        }
    } else {
        TerminateProcess(pi.hProcess, 1);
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
#else
    (void)serial;
#endif
    return out;
}

} // namespace byteback
