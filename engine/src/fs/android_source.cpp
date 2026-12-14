#include "fs/android_source.h"
#include "fs/ios_backup.h"
#include "recovery/path_util.h"

#include <cstdlib>
#include <filesystem>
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

} // namespace byteback
