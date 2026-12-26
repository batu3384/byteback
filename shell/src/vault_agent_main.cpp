#include "health_vault_service.h"

#if __has_include("app_version.h")
#include "app_version.h"
#endif
#ifndef BYTEBACK_APP_VERSION
#define BYTEBACK_APP_VERSION "2.0.0"
#endif

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFileInfo>
#include <QLockFile>
#include <QStandardPaths>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <cstdio>
#include <cstring>
#include <iterator>
#include <mutex>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winsvc.h>
#pragma comment(lib, "advapi32.lib")
#endif

namespace {

void printUsage()
{
    std::printf(
        "byteback-vault-agent %s\n"
        "Usage:\n"
        "  byteback-vault-agent --vault-daemon            Run per-user background vault agent\n"
        "  byteback-vault-agent --vault-service           Run as Windows SCM service (Session 0)\n"
        "  byteback-vault-agent --install-service         Install Windows SCM service (admin, Program Files only)\n"
        "  byteback-vault-agent --uninstall-service       Stop and remove Windows SCM service (admin)\n"
        "  byteback-vault-agent --add-vault-folder <dir>  Protect a folder and snapshot immediately\n"
        "  byteback-vault-agent --version                 Print version and exit\n"
        "  byteback-vault-agent --help                    Show this help message\n",
        BYTEBACK_APP_VERSION);
    std::fflush(stdout);
}

#ifdef _WIN32
constexpr wchar_t kVaultServiceName[] = L"BytebackVaultService";
constexpr wchar_t kVaultServiceDisplay[] = L"Byteback Recovery Vault & Health Monitor";

SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
SERVICE_STATUS g_svcStatus{};
std::mutex g_svcAppMu;
QCoreApplication* g_svcApp = nullptr;

std::wstring lowerInvariantWin(const std::wstring& s)
{
    if (s.empty()) return {};
    const DWORD flags = LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING;
    const int needed = LCMapStringEx(LOCALE_NAME_INVARIANT, flags,
                                     s.data(), static_cast<int>(s.size()),
                                     nullptr, 0, nullptr, nullptr, 0);
    if (needed <= 0) return s;
    std::wstring out(static_cast<size_t>(needed), L'\0');
    const int written = LCMapStringEx(LOCALE_NAME_INVARIANT, flags,
                                      s.data(), static_cast<int>(s.size()),
                                      out.data(), needed, nullptr, nullptr, 0);
    if (written <= 0) return s;
    out.resize(static_cast<size_t>(written));
    return out;
}

std::wstring queryTrustedProgramFilesDir(const wchar_t* regValueName, const wchar_t* envFallbackName)
{
    wchar_t buf[32768]{};
    DWORD cb = sizeof(buf);
    const LONG rc = RegGetValueW(HKEY_LOCAL_MACHINE,
                                 L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
                                 regValueName,
                                 RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                                 nullptr, buf, &cb);
    if (rc == ERROR_SUCCESS && buf[0] != L'\0') {
        std::wstring dir(buf);
        while (dir.size() > 3 && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
        return dir;
    }
    const DWORD n = GetEnvironmentVariableW(envFallbackName, buf, static_cast<DWORD>(std::size(buf)));
    if (n > 0 && n < std::size(buf)) {
        std::wstring dir(buf, n);
        while (dir.size() > 3 && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
        return dir;
    }
    return {};
}

bool isTrustedProgramFilesExecutable(const std::wstring& rawExePath,
                                     std::wstring& canonicalOut,
                                     std::string& reasonOut)
{
    if (rawExePath.empty()) {
        reasonOut = "executable path is empty";
        return false;
    }
    wchar_t fullBuf[32768]{};
    const DWORD fullLen = GetFullPathNameW(rawExePath.c_str(), static_cast<DWORD>(std::size(fullBuf)), fullBuf, nullptr);
    if (fullLen == 0 || fullLen >= std::size(fullBuf)) {
        reasonOut = "cannot resolve full executable path";
        return false;
    }
    std::wstring fullPath(fullBuf, fullLen);
    if (fullPath.rfind(L"\\\\?\\", 0) == 0) {
        fullPath.erase(0, 4);
    }
    if (fullPath.size() < 4 ||
        !((fullPath[0] >= L'A' && fullPath[0] <= L'Z') || (fullPath[0] >= L'a' && fullPath[0] <= L'z')) ||
        fullPath[1] != L':' || fullPath[2] != L'\\') {
        reasonOut = "executable must be on a local drive";
        return false;
    }

    const DWORD leafAttrs = GetFileAttributesW(fullPath.c_str());
    if (leafAttrs == INVALID_FILE_ATTRIBUTES) {
        reasonOut = "executable does not exist";
        return false;
    }
    if ((leafAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        reasonOut = "target path is a directory";
        return false;
    }
    if ((leafAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        reasonOut = "executable is a reparse point";
        return false;
    }

    size_t pos = 3;
    while (pos < fullPath.size()) {
        const size_t nextSlash = fullPath.find(L'\\', pos);
        const std::wstring prefix = (nextSlash == std::wstring::npos) ? fullPath : fullPath.substr(0, nextSlash);
        const DWORD attrs = GetFileAttributesW(prefix.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            reasonOut = "path component inaccessible";
            return false;
        }
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            reasonOut = "reparse point detected along executable path";
            return false;
        }
        if (nextSlash == std::wstring::npos) break;
        pos = nextSlash + 1;
    }

    HANDLE hFile = CreateFileW(fullPath.c_str(), 0,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        reasonOut = "cannot open executable to verify final path";
        return false;
    }
    wchar_t finalBuf[32768]{};
    const DWORD finalLen = GetFinalPathNameByHandleW(hFile, finalBuf,
                                                     static_cast<DWORD>(std::size(finalBuf)),
                                                     FILE_NAME_NORMALIZED);
    CloseHandle(hFile);
    if (finalLen == 0 || finalLen >= std::size(finalBuf)) {
        reasonOut = "cannot query final normalized path";
        return false;
    }
    std::wstring finalPath(finalBuf, finalLen);
    if (finalPath.rfind(L"\\\\?\\UNC\\", 0) == 0) {
        reasonOut = "executable cannot reside on a network share";
        return false;
    }
    if (finalPath.rfind(L"\\\\?\\", 0) == 0) {
        finalPath.erase(0, 4);
    }

    const std::wstring fullLower = lowerInvariantWin(fullPath);
    const std::wstring finalLower = lowerInvariantWin(finalPath);
    if (fullLower != finalLower) {
        reasonOut = "executable path redirects through a symlink, junction, or virtual drive";
        return false;
    }

    const std::wstring pf64 = queryTrustedProgramFilesDir(L"ProgramFilesDir", L"ProgramFiles");
    const std::wstring pf86 = queryTrustedProgramFilesDir(L"ProgramFilesDir (x86)", L"ProgramFiles(x86)");
    auto isUnderDir = [&](const std::wstring& rootDir) -> bool {
        if (rootDir.empty()) return false;
        const std::wstring rootLower = lowerInvariantWin(rootDir);
        return fullLower.size() > rootLower.size() + 1 &&
               fullLower.compare(0, rootLower.size(), rootLower) == 0 &&
               fullLower[rootLower.size()] == L'\\';
    };
    if (!isUnderDir(pf64) && !isUnderDir(pf86)) {
        reasonOut = "executable must reside under Program Files or Program Files (x86)";
        return false;
    }

    canonicalOut = finalPath;
    return true;
}

void WINAPI vaultServiceCtrlHandler(DWORD ctrlCode)
{
    if (ctrlCode == SERVICE_CONTROL_STOP || ctrlCode == SERVICE_CONTROL_SHUTDOWN) {
        g_svcStatus.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
        std::lock_guard<std::mutex> lk(g_svcAppMu);
        if (g_svcApp) {
            QMetaObject::invokeMethod(g_svcApp, &QCoreApplication::quit, Qt::QueuedConnection);
        }
    }
}

void WINAPI vaultServiceMain(DWORD /*argc*/, LPWSTR* /*argv*/)
{
    g_svcStatusHandle = RegisterServiceCtrlHandlerW(kVaultServiceName, vaultServiceCtrlHandler);
    if (!g_svcStatusHandle) return;

    g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_svcStatus.dwCurrentState = SERVICE_RUNNING;
    g_svcStatus.dwWin32ExitCode = NO_ERROR;
    SetServiceStatus(g_svcStatusHandle, &g_svcStatus);

    int fakeArgc = 1;
    char appName[] = "byteback-vault-agent";
    char* fakeArgv[] = { appName, nullptr };
    QCoreApplication svcApp(fakeArgc, fakeArgv);
    QCoreApplication::setOrganizationName(QStringLiteral("Byteback"));
    QCoreApplication::setApplicationName(QStringLiteral("Byteback"));
    QCoreApplication::setApplicationVersion(QStringLiteral(BYTEBACK_APP_VERSION));
    {
        std::lock_guard<std::mutex> lk(g_svcAppMu);
        g_svcApp = &svcApp;
    }

    byteback::shell::HealthVaultService vaultSvc(nullptr, QString(), /*daemonMode=*/true, /*serviceMode=*/true);
    svcApp.exec();

    {
        std::lock_guard<std::mutex> lk(g_svcAppMu);
        g_svcApp = nullptr;
    }

    g_svcStatus.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
}

int installWindowsVaultService()
{
    wchar_t exeBuf[32768]{};
    const DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf, static_cast<DWORD>(std::size(exeBuf)));
    if (exeLen == 0 || exeLen >= std::size(exeBuf)) {
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL cannot resolve executable path\n");
        return 1;
    }
    std::wstring trustedExe;
    std::string rejectReason;
    if (!isTrustedProgramFilesExecutable(std::wstring(exeBuf, exeLen), trustedExe, rejectReason)) {
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL %s\n", rejectReason.c_str());
        return 1;
    }

    const std::wstring binCmd = L"\"" + trustedExe + L"\" --vault-service";
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL OpenSCManager failed (admin rights required, err=%lu)\n",
                     static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    SC_HANDLE svc = CreateServiceW(
        scm, kVaultServiceName, kVaultServiceDisplay,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        binCmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, kVaultServiceName, SERVICE_CHANGE_CONFIG | SERVICE_START);
        if (svc) {
            ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                 SERVICE_ERROR_NORMAL, binCmd.c_str(),
                                 nullptr, nullptr, nullptr, nullptr, nullptr, kVaultServiceDisplay);
        }
    }
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL CreateService failed (err=%lu)\n",
                     static_cast<unsigned long>(err));
        return 1;
    }
    StartServiceW(svc, 0, nullptr);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    std::printf("SERVICE_INSTALLED=%ls\n", kVaultServiceName);
    std::fflush(stdout);
    return 0;
}

int uninstallWindowsVaultService()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        std::fprintf(stderr, "SERVICE_UNINSTALL_FAIL OpenSCManager failed (admin rights required, err=%lu)\n",
                     static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    SC_HANDLE svc = OpenServiceW(scm, kVaultServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
            std::printf("SERVICE_UNINSTALLED=%ls\n", kVaultServiceName);
            std::fflush(stdout);
            return 0;
        }
        std::fprintf(stderr, "SERVICE_UNINSTALL_FAIL OpenService failed (err=%lu)\n",
                     static_cast<unsigned long>(err));
        return 1;
    }
    SERVICE_STATUS st{};
    if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
        const ULONGLONG deadline = GetTickCount64() + 5000ULL;
        while (st.dwCurrentState != SERVICE_STOPPED && GetTickCount64() < deadline) {
            Sleep(100);
            if (!QueryServiceStatus(svc, &st)) break;
        }
    }
    const BOOL delOk = DeleteService(svc);
    const DWORD err = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!delOk && err != ERROR_SERVICE_MARKED_FOR_DELETE) {
        std::fprintf(stderr, "SERVICE_UNINSTALL_FAIL DeleteService failed (err=%lu)\n",
                     static_cast<unsigned long>(err));
        return 1;
    }
    std::printf("SERVICE_UNINSTALLED=%ls\n", kVaultServiceName);
    std::fflush(stdout);
    return 0;
}
#endif

} // namespace

int main(int argc, char* argv[])
{
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--version") == 0 || std::strcmp(argv[i], "-v") == 0) {
            std::printf("byteback-vault-agent %s\n", BYTEBACK_APP_VERSION);
            std::fflush(stdout);
            return 0;
        }
        if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            printUsage();
            return 0;
        }
#ifdef _WIN32
        if (std::strcmp(argv[i], "--install-service") == 0) {
            return installWindowsVaultService();
        }
        if (std::strcmp(argv[i], "--uninstall-service") == 0) {
            return uninstallWindowsVaultService();
        }
        if (std::strcmp(argv[i], "--vault-service") == 0) {
            SERVICE_TABLE_ENTRYW table[] = {
                { const_cast<LPWSTR>(kVaultServiceName), vaultServiceMain },
                { nullptr, nullptr }
            };
            if (!StartServiceCtrlDispatcherW(table)) {
                return 1;
            }
            return 0;
        }
#else
        if (std::strcmp(argv[i], "--install-service") == 0 ||
            std::strcmp(argv[i], "--uninstall-service") == 0 ||
            std::strcmp(argv[i], "--vault-service") == 0) {
            std::fprintf(stderr, "Windows SCM service mode is only supported on Windows.\n");
            return 1;
        }
#endif
    }

    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("Byteback"));
    QCoreApplication::setApplicationName(QStringLiteral("Byteback"));
    QCoreApplication::setApplicationVersion(QStringLiteral(BYTEBACK_APP_VERSION));

    const QStringList arguments = QCoreApplication::arguments();
    const int addVaultIdx = arguments.indexOf(QStringLiteral("--add-vault-folder"));
    if (addVaultIdx >= 0) {
        if (addVaultIdx + 1 >= arguments.size()) {
            std::fprintf(stderr, "Usage: byteback-vault-agent --add-vault-folder <directory>\n");
            return 1;
        }
        const QString folder = byteback::shell::HealthVaultService::normalizeCliFolderArgument(
            arguments.at(addVaultIdx + 1));
        byteback::shell::HealthVaultService hv(nullptr, QString(), /*daemonMode=*/false, /*serviceMode=*/false);
        hv.setVaultEnabled(true);
        if (!hv.addVaultFolder(folder)) {
            std::fprintf(stderr, "Failed to add folder to Recovery Vault: %s\n",
                         folder.toUtf8().constData());
            return 1;
        }
        if (!hv.isSnapshotInFlight()) {
            hv.snapshotVaultNow();
        }
        if (hv.isSnapshotInFlight()) {
            QEventLoop waitLoop;
            QTimer waitTimer;
            waitTimer.setSingleShot(true);
            QObject::connect(&waitTimer, &QTimer::timeout, &waitLoop, &QEventLoop::quit);
            QObject::connect(&hv, &byteback::shell::HealthVaultService::snapshotFinished,
                             &waitLoop, &QEventLoop::quit);
            waitTimer.start(15000);
            waitLoop.exec();
        }
        std::printf("VAULT_ADDED=%s\n", folder.toUtf8().constData());
        std::fflush(stdout);
        return 0;
    }

    if (arguments.contains(QStringLiteral("--vault-daemon"))) {
        const QString userTag = QString::fromUtf8(
            qgetenv("USERNAME").isEmpty() ? qgetenv("USER") : qgetenv("USERNAME"));
        const QString daemonLockName = userTag.isEmpty()
            ? QStringLiteral("byteback-vault-daemon.lock")
            : QStringLiteral("byteback-vault-daemon-%1.lock").arg(userTag);
        QLockFile daemonLock(QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation))
                                 .filePath(daemonLockName));
        daemonLock.setStaleLockTime(0);
        if (!daemonLock.tryLock(500)) {
            return 0; // daemon already running for this user
        }
        byteback::shell::HealthVaultService daemonVault(nullptr, QString(), /*daemonMode=*/true, /*serviceMode=*/false);
        return app.exec();
    }

    printUsage();
    return 0;
}
