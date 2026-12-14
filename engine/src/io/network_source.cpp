#include "io/network_source.h"

#include <algorithm>
#include <cctype>
#include <cstring>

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

} // namespace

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

    // 2) Mapped SMB / CIFS network shares (DRIVE_REMOTE)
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
        NetworkSourceInfo info;
        info.id = unc.empty() ? wideToUtf8Net(local) : unc;
        info.protocol = "SMB";
        info.displayName = "SMB (" + wideToUtf8Net(local) + ") " + unc;
        ULARGE_INTEGER totalBytes{};
        if (GetDiskFreeSpaceExW(root, nullptr, &totalBytes, nullptr)) {
            info.sizeBytes = totalBytes.QuadPart;
        }
        out.push_back(std::move(info));
    }
#endif
    return out;
}

} // namespace byteback
