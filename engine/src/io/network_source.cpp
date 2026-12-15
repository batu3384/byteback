#include "io/network_source.h"
#include "recovery/path_util.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <winnetwk.h>
#endif

namespace byteback {
namespace {

bool startsWithNoCaseNet(const std::string& s, const char* prefix) {
    for (size_t i = 0; prefix[i] != '\0'; ++i) {
        if (i >= s.size()) return false;
        if (std::tolower(static_cast<unsigned char>(s[i])) !=
            std::tolower(static_cast<unsigned char>(prefix[i]))) {
            return false;
        }
    }
    return true;
}

#ifdef _WIN32
std::string wideToUtf8Net(const wchar_t* ws) {
    if (!ws || ws[0] == L'\0') return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, out.data(), n, nullptr, nullptr);
    return out;
}
#endif

std::vector<NetworkSourceInfo> discoverNetworkImagesInDirectoryImpl(
    const std::string& scanDirPath,
    const std::string& idBasePath,
    const std::string& labelPrefix,
    bool joinWithBackslash) {
    namespace fs = std::filesystem;
    std::vector<NetworkSourceInfo> out;
    if (scanDirPath.empty()) return out;

    std::error_code ec;
    const fs::path scanRoot = utf8Path(scanDirPath);
    if (!fs::exists(scanRoot, ec) || ec || !fs::is_directory(scanRoot, ec) || ec) {
        return out;
    }

    constexpr size_t kMaxTopLevelEntries = 256u;
    size_t seen = 0;
    fs::directory_iterator it(scanRoot, fs::directory_options::skip_permission_denied, ec);
    const fs::directory_iterator end;
    while (!ec && it != end && seen < kMaxTopLevelEntries) {
        ++seen;
        std::error_code entryEc;
        const fs::directory_entry& entry = *it;
        // Use symlink_status so symlinks and directories are never emitted as scannable disk images.
        const fs::file_status st = entry.symlink_status(entryEc);
        if (!entryEc && fs::is_regular_file(st)) {
            const std::string filename = pathToUtf8(entry.path().filename());
            if (isScannableNetworkImageExtension(filename)) {
                std::error_code szEc;
                const uint64_t sz = entry.file_size(szEc);
                if (!szEc) {
                    NetworkSourceInfo info;
                    if (joinWithBackslash) {
                        std::string base = idBasePath;
                        while (!base.empty() && (base.back() == '\\' || base.back() == '/')) {
                            base.pop_back();
                        }
                        info.id = base.empty() ? filename : (base + "\\" + filename);
                    } else {
                        info.id = pathToUtf8(entry.path());
                    }
                    info.protocol = "SMB";
                    info.displayName = labelPrefix.empty() ? filename : (labelPrefix + " " + filename);
                    info.sizeBytes = sz;
                    out.push_back(std::move(info));
                }
            }
        }
        it.increment(ec);
    }
    return out;
}

} // namespace

bool isScannableNetworkImageExtension(const std::string& filename) {
    if (filename.empty()) return false;
    const size_t sep = filename.find_last_of("/\\");
    const size_t dot = filename.rfind('.');
    if (dot == std::string::npos) return false;
    if (sep != std::string::npos && dot <= sep + 1u) return false;
    if (sep == std::string::npos && dot == 0u) return false;

    std::string ext = filename.substr(dot);
    for (char& c : ext) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    static const char* const kAllowedExts[] = {
        ".dd", ".raw", ".img", ".e01", ".ex01", ".aff4",
        ".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow2", ".dmg", ".iso"
    };
    for (const char* allowed : kAllowedExts) {
        if (ext == allowed) return true;
    }
    return false;
}

std::vector<NetworkSourceInfo> discoverNetworkImagesInDirectory(
    const std::string& dirPath, const std::string& labelPrefix) {
    return discoverNetworkImagesInDirectoryImpl(dirPath, dirPath, labelPrefix, false);
}

std::string normalizeNetworkImageUri(const std::string& uri) {
    if (!startsWithNoCaseNet(uri, "smb://")) return uri;
    std::string rest = uri.substr(6);
    while (!rest.empty() && rest.front() == '/') rest.erase(rest.begin());
    if (rest.empty()) return uri;
    for (char& c : rest) {
        if (c == '/') c = '\\';
    }
    return "\\\\" + rest;
}

std::vector<NetworkSourceInfo> discoverNetworkSources() {
    std::vector<NetworkSourceInfo> out;
#ifdef _WIN32
    // 1) Windows iSCSI Initiator LUNs (BusTypeiScsi == 9)
    for (int idx = 0; idx < 32; ++idx) {
        const std::wstring dev = L"\\\\.\\PhysicalDrive" + std::to_wstring(idx);
        HANDLE h = CreateFileW(dev.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        uint8_t buf[1024]{};
        DWORD br = 0;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                            buf, sizeof(buf), &br, nullptr) &&
            br >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf);
            if (desc->BusType == BusTypeiScsi) {
                GET_LENGTH_INFORMATION li{};
                DWORD lr = 0;
                uint64_t sz = 0;
                if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0,
                                    &li, sizeof(li), &lr, nullptr)) {
                    sz = static_cast<uint64_t>(li.Length.QuadPart);
                }
                std::string prod;
                if (desc->ProductIdOffset > 0 && desc->ProductIdOffset < br) {
                    prod = reinterpret_cast<const char*>(buf + desc->ProductIdOffset);
                }
                NetworkSourceInfo info;
                info.id = "\\\\.\\PhysicalDrive" + std::to_string(idx);
                info.protocol = "iSCSI";
                info.displayName = prod.empty() ? ("iSCSI Target #" + std::to_string(idx))
                                                : ("iSCSI: " + prod);
                info.sizeBytes = sz;
                out.push_back(std::move(info));
            }
        }
        CloseHandle(h);
    }

    // 2) Mapped SMB / CIFS network shares (DRIVE_REMOTE): emit ONLY top-level
    //    scannable disk image files, never bare share directories.
    const DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        wchar_t root[4] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) != DRIVE_REMOTE) continue;
        wchar_t local[3] = {static_cast<wchar_t>(L'A' + i), L':', L'\0'};
        wchar_t remoteBuf[1024]{};
        DWORD remoteLen = 1024;
        std::string unc;
        if (WNetGetConnectionW(local, remoteBuf, &remoteLen) == NO_ERROR) {
            unc = wideToUtf8Net(remoteBuf);
        }
        const std::string localUtf8 = wideToUtf8Net(local);
        const std::string rootUtf8 = wideToUtf8Net(root);
        const std::string idBase = unc.empty() ? localUtf8 : unc;
        auto imgs = discoverNetworkImagesInDirectoryImpl(
            rootUtf8, idBase, "SMB (" + localUtf8 + ")", true);
        for (auto& img : imgs) {
            out.push_back(std::move(img));
        }
    }
#endif
    return out;
}

} // namespace byteback
