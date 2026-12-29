#include "virtual_mount_win.h"

#include "byteback_api.h"

#include <QCoreApplication>
#include <QDir>
#include <QHash>
#include <QStringList>

#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

// Minimal WinFsp C ABI declarations (matching winfsp-x64.dll 2.x) so the shell
// loads winfsp-x64.dll dynamically without requiring the WinFsp SDK at build time.
namespace {

using NTSTATUS = LONG;
constexpr NTSTATUS kStatusSuccess = 0x00000000L;
constexpr NTSTATUS kStatusObjectNameNotFound = static_cast<NTSTATUS>(0xC0000034L);
constexpr NTSTATUS kStatusMediaWriteProtected = static_cast<NTSTATUS>(0xC00000A2L);
constexpr NTSTATUS kStatusInvalidParameter = static_cast<NTSTATUS>(0xC000000DL);
constexpr NTSTATUS kStatusEndOfFile = static_cast<NTSTATUS>(0xC0000011L);
constexpr NTSTATUS kStatusNotADirectory = static_cast<NTSTATUS>(0xC0000103L);
constexpr NTSTATUS kStatusFileIsADirectory = static_cast<NTSTATUS>(0xC00000BAL);

#pragma pack(push, 8)
struct FspFsctlVolumeParams {
    USHORT Version;
    USHORT SectorSize;
    USHORT SectorsPerAllocationUnit;
    USHORT MaxComponentLength;
    UINT64 VolumeCreationTime;
    UINT32 VolumeSerialNumber;
    UINT32 TransactTimeout;
    UINT32 IrpTimeout;
    UINT32 IrpCapacity;
    UINT32 FileInfoTimeout;
    UINT32 Flags;
    WCHAR Prefix[192];
    WCHAR FileSystemName[16];
    UINT32 Flags2;
    UINT32 Reserved32[11];
};

struct FspFsctlVolumeInfo {
    UINT64 TotalSize;
    UINT64 FreeSize;
    USHORT VolumeLabelLength;
    WCHAR VolumeLabel[32];
};

struct FspFsctlFileInfo {
    UINT32 FileAttributes;
    UINT32 ReparseTag;
    UINT64 AllocationSize;
    UINT64 FileSize;
    UINT64 CreationTime;
    UINT64 LastAccessTime;
    UINT64 LastWriteTime;
    UINT64 ChangeTime;
    UINT64 IndexNumber;
    UINT32 HardLinks;
    UINT32 EaSize;
};

struct FspFsctlDirInfo {
    USHORT Size;
    FspFsctlFileInfo FileInfo;
    UINT8 Padding[24];
    WCHAR FileNameBuf[1];
};
#pragma pack(pop)

// Compile-time WinFsp 2.x x64 ABI pins (matches winfsp/fsctl.h).
static_assert(sizeof(FspFsctlVolumeParams) == 504, "FspFsctlVolumeParams ABI mismatch");
static_assert(sizeof(FspFsctlVolumeInfo) == 88, "FspFsctlVolumeInfo ABI mismatch");
static_assert(sizeof(FspFsctlFileInfo) == 72, "FspFsctlFileInfo ABI mismatch");
static_assert(offsetof(FspFsctlDirInfo, FileNameBuf) == 104, "FspFsctlDirInfo.FileNameBuf ABI mismatch");

struct FspFileSystem;

using FspAddDirInfoFn = BOOLEAN (NTAPI*)(FspFsctlDirInfo* dirInfo, PVOID buffer, ULONG length, PULONG bytesTransferred);

struct FspFileSystemInterface {
    NTSTATUS (NTAPI* GetVolumeInfo)(FspFileSystem*, FspFsctlVolumeInfo*);
    NTSTATUS (NTAPI* SetVolumeLabel)(FspFileSystem*, PWSTR, FspFsctlVolumeInfo*);
    NTSTATUS (NTAPI* GetSecurityByName)(FspFileSystem*, PWSTR, PUINT32, PSECURITY_DESCRIPTOR, SIZE_T*);
    NTSTATUS (NTAPI* Create)(FspFileSystem*, PWSTR, UINT32, UINT32, UINT32, PSECURITY_DESCRIPTOR, UINT64, PVOID*, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* Open)(FspFileSystem*, PWSTR, UINT32, UINT32, PVOID*, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* Overwrite)(FspFileSystem*, PVOID, UINT32, BOOLEAN, UINT64, FspFsctlFileInfo*);
    VOID     (NTAPI* Cleanup)(FspFileSystem*, PVOID, PWSTR, ULONG);
    VOID     (NTAPI* Close)(FspFileSystem*, PVOID);
    NTSTATUS (NTAPI* Read)(FspFileSystem*, PVOID, PVOID, UINT64, ULONG, PULONG);
    NTSTATUS (NTAPI* Write)(FspFileSystem*, PVOID, PVOID, UINT64, ULONG, BOOLEAN, BOOLEAN, PULONG, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* Flush)(FspFileSystem*, PVOID, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* GetFileInfo)(FspFileSystem*, PVOID, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* SetBasicInfo)(FspFileSystem*, PVOID, UINT32, UINT64, UINT64, UINT64, UINT64, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* SetFileSize)(FspFileSystem*, PVOID, UINT64, BOOLEAN, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* CanDelete)(FspFileSystem*, PVOID, PWSTR);
    NTSTATUS (NTAPI* Rename)(FspFileSystem*, PVOID, PWSTR, PWSTR, BOOLEAN);
    NTSTATUS (NTAPI* GetSecurity)(FspFileSystem*, PVOID, PSECURITY_DESCRIPTOR, SIZE_T*);
    NTSTATUS (NTAPI* SetSecurity)(FspFileSystem*, PVOID, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    NTSTATUS (NTAPI* ReadDirectory)(FspFileSystem*, PVOID, PWSTR, PWSTR, PVOID, ULONG, PULONG);
    NTSTATUS (NTAPI* ResolveReparsePoints)(FspFileSystem*, PWSTR, UINT32, BOOLEAN, PVOID, PSIZE_T);
    NTSTATUS (NTAPI* GetReparsePoint)(FspFileSystem*, PVOID, PWSTR, PVOID, PSIZE_T);
    NTSTATUS (NTAPI* SetReparsePoint)(FspFileSystem*, PVOID, PWSTR, PVOID, SIZE_T);
    NTSTATUS (NTAPI* DeleteReparsePoint)(FspFileSystem*, PVOID, PWSTR, PVOID, SIZE_T);
    NTSTATUS (NTAPI* GetStreamInfo)(FspFileSystem*, PVOID, PVOID, ULONG, PULONG);
    NTSTATUS (NTAPI* GetDirInfoByName)(FspFileSystem*, PVOID, PWSTR, FspFsctlDirInfo*);
    NTSTATUS (NTAPI* Control)(FspFileSystem*, PVOID, UINT32, PVOID, ULONG, PVOID, ULONG, PULONG);
    NTSTATUS (NTAPI* SetDelete)(FspFileSystem*, PVOID, PWSTR, BOOLEAN);
    NTSTATUS (NTAPI* CreateEx)(FspFileSystem*, PWSTR, UINT32, UINT32, UINT32, PSECURITY_DESCRIPTOR, UINT64, PVOID, ULONG, BOOLEAN, PVOID*, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* OverwriteEx)(FspFileSystem*, PVOID, UINT32, BOOLEAN, UINT64, PVOID, ULONG, FspFsctlFileInfo*);
    NTSTATUS (NTAPI* GetEa)(FspFileSystem*, PVOID, PVOID, ULONG, PULONG);
    NTSTATUS (NTAPI* SetEa)(FspFileSystem*, PVOID, PVOID, ULONG, FspFsctlFileInfo*);
    VOID     (NTAPI* Reserved[32])();
};

// First 16 bytes of FSP_FILE_SYSTEM layout start with Version, UserContext.
struct FspFileSystemHead {
    USHORT Version;
    PVOID  UserContext;
};

using FspCreateFn = NTSTATUS (NTAPI*)(PWSTR, const FspFsctlVolumeParams*, const FspFileSystemInterface*, FspFileSystem**);
using FspDeleteFn = VOID (NTAPI*)(FspFileSystem*);
using FspSetMountPointFn = NTSTATUS (NTAPI*)(FspFileSystem*, PWSTR);
using FspStartDispatcherFn = NTSTATUS (NTAPI*)(FspFileSystem*, ULONG);
using FspStopDispatcherFn = VOID (NTAPI*)(FspFileSystem*);

struct VfsNode {
    bool isDir = false;
    size_t parentIdx = 0;
    uint64_t fileId = 0;
    uint64_t sizeBytes = 0;
    uint64_t createdTime = 132539328000000000ULL;
    uint64_t modifiedTime = 132539328000000000ULL;
    std::wstring name;
    std::map<std::wstring, size_t> children; // case-folded name -> node index
};

uint64_t unixToFileTime(int64_t unixSec)
{
    if (unixSec <= 0) return 132539328000000000ULL;
    return (static_cast<uint64_t>(unixSec) + 11644473600ULL) * 10000000ULL;
}

HMODULE loadWinFspDll()
{
    HMODULE mod = LoadLibraryW(L"winfsp-x64.dll");
    if (mod) return mod;
    // Standard WinFsp installation path under Program Files (x86)\WinFsp\bin
    wchar_t pf86[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"ProgramFiles(x86)", pf86, MAX_PATH) > 0) {
        std::wstring path = std::wstring(pf86) + L"\\WinFsp\\bin\\winfsp-x64.dll";
        mod = LoadLibraryW(path.c_str());
        if (mod) return mod;
    }
    wchar_t pf[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH) > 0) {
        std::wstring path = std::wstring(pf) + L"\\WinFsp\\bin\\winfsp-x64.dll";
        mod = LoadLibraryW(path.c_str());
    }
    return mod;
}

struct MountRuntime {
    bb_scan_session* session = nullptr;
    std::vector<VfsNode> nodes;
    uint64_t totalBytes = 0;
    FspAddDirInfoFn addDirInfo = nullptr;
    std::mutex ioMu;

    size_t lookup(const wchar_t* rawPath) const
    {
        if (!rawPath || rawPath[0] == L'\0' || (rawPath[0] == L'\\' && rawPath[1] == L'\0')) {
            return 0;
        }
        size_t cur = 0;
        const wchar_t* p = rawPath;
        while (*p == L'\\' || *p == L'/') ++p;
        while (*p != L'\0') {
            const wchar_t* start = p;
            while (*p != L'\0' && *p != L'\\' && *p != L'/') ++p;
            std::wstring seg(start, static_cast<size_t>(p - start));
            const auto it = nodes[cur].children.find(byteback::shell::caseFoldWin32Name(seg));
            if (it == nodes[cur].children.end()) return static_cast<size_t>(-1);
            cur = it->second;
            while (*p == L'\\' || *p == L'/') ++p;
        }
        return cur;
    }

    void fillFileInfo(size_t idx, FspFsctlFileInfo* fi) const
    {
        std::memset(fi, 0, sizeof(*fi));
        const VfsNode& n = nodes[idx];
        fi->FileAttributes = n.isDir
            ? (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY)
            : (FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY);
        fi->FileSize = n.isDir ? 0 : n.sizeBytes;
        fi->AllocationSize = n.isDir ? 0 : ((n.sizeBytes + 4095ULL) & ~4095ULL);
        fi->CreationTime = n.createdTime;
        fi->LastAccessTime = n.modifiedTime;
        fi->LastWriteTime = n.modifiedTime;
        fi->ChangeTime = n.modifiedTime;
        fi->IndexNumber = idx + 1;
    }
};

MountRuntime* rtOf(FspFileSystem* fs)
{
    return static_cast<MountRuntime*>(reinterpret_cast<FspFileSystemHead*>(fs)->UserContext);
}

NTSTATUS NTAPI cbGetVolumeInfo(FspFileSystem* fs, FspFsctlVolumeInfo* vi)
{
    auto* rt = rtOf(fs);
    std::memset(vi, 0, sizeof(*vi));
    vi->TotalSize = std::max<uint64_t>(rt->totalBytes, 64ULL * 1024 * 1024);
    vi->FreeSize = 0;
    const wchar_t label[] = L"Byteback Recovery";
    vi->VolumeLabelLength = static_cast<USHORT>(wcslen(label) * sizeof(wchar_t));
    std::memcpy(vi->VolumeLabel, label, vi->VolumeLabelLength);
    return kStatusSuccess;
}

NTSTATUS NTAPI cbGetSecurityByName(FspFileSystem* fs, PWSTR fileName, PUINT32 attrs,
                                   PSECURITY_DESCRIPTOR, SIZE_T* secSize)
{
    auto* rt = rtOf(fs);
    const size_t idx = rt->lookup(fileName);
    if (idx == static_cast<size_t>(-1)) return kStatusObjectNameNotFound;
    if (attrs) {
        *attrs = rt->nodes[idx].isDir
            ? (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY)
            : (FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY);
    }
    if (secSize) *secSize = 0;
    return kStatusSuccess;
}

NTSTATUS NTAPI cbOpen(FspFileSystem* fs, PWSTR fileName, UINT32, UINT32,
                      PVOID* fileContext, FspFsctlFileInfo* fileInfo)
{
    auto* rt = rtOf(fs);
    const size_t idx = rt->lookup(fileName);
    if (idx == static_cast<size_t>(-1)) return kStatusObjectNameNotFound;
    *fileContext = reinterpret_cast<PVOID>(idx + 1);
    rt->fillFileInfo(idx, fileInfo);
    return kStatusSuccess;
}

VOID NTAPI cbClose(FspFileSystem*, PVOID) {}

NTSTATUS NTAPI cbGetFileInfo(FspFileSystem* fs, PVOID fileContext, FspFsctlFileInfo* fileInfo)
{
    auto* rt = rtOf(fs);
    const size_t idx = reinterpret_cast<size_t>(fileContext) - 1;
    if (idx >= rt->nodes.size()) return kStatusInvalidParameter;
    rt->fillFileInfo(idx, fileInfo);
    return kStatusSuccess;
}

NTSTATUS NTAPI cbRead(FspFileSystem* fs, PVOID fileContext, PVOID buffer, UINT64 offset,
                      ULONG length, PULONG bytesTransferred)
{
    auto* rt = rtOf(fs);
    const size_t idx = reinterpret_cast<size_t>(fileContext) - 1;
    if (idx >= rt->nodes.size()) return kStatusInvalidParameter;
    const VfsNode& node = rt->nodes[idx];
    if (node.isDir) return kStatusFileIsADirectory;
    if (offset >= node.sizeBytes) {
        *bytesTransferred = 0;
        return kStatusEndOfFile;
    }
    const uint64_t avail = node.sizeBytes - offset;
    const uint32_t toRead = static_cast<uint32_t>(std::min<uint64_t>(length, avail));
    uint32_t total = 0;
    auto* dst = static_cast<uint8_t*>(buffer);
    std::lock_guard<std::mutex> lk(rt->ioMu);
    while (total < toRead) {
        const uint32_t chunk = std::min<uint32_t>(64 * 1024, toRead - total);
        uint32_t got = 0;
        if (bb_read_file_range(rt->session, node.fileId, offset + total, chunk,
                               dst + total, &got) != 0) {
            break;
        }
        if (got == 0) break;
        total += got;
    }
    *bytesTransferred = total;
    return total > 0 ? kStatusSuccess : kStatusEndOfFile;
}

NTSTATUS NTAPI cbReadDirectory(FspFileSystem* fs, PVOID fileContext, PWSTR, PWSTR marker,
                               PVOID buffer, ULONG length, PULONG bytesTransferred)
{
    auto* rt = rtOf(fs);
    if (!rt->addDirInfo) return kStatusInvalidParameter;
    const size_t idx = reinterpret_cast<size_t>(fileContext) - 1;
    if (idx >= rt->nodes.size() || !rt->nodes[idx].isDir) return kStatusNotADirectory;

    const VfsNode& dir = rt->nodes[idx];
    const std::wstring markerLower = marker ? byteback::shell::caseFoldWin32Name(marker) : std::wstring();

    std::vector<uint8_t> entryBuf(sizeof(FspFsctlDirInfo) + 512 * sizeof(wchar_t), 0);
    auto* di = reinterpret_cast<FspFsctlDirInfo*>(entryBuf.data());

    auto emitEntry = [&](size_t nodeIdx, const std::wstring& entryName) -> bool {
        const size_t nameBytes = entryName.size() * sizeof(wchar_t);
        if (nameBytes == 0 || nameBytes > 500 * sizeof(wchar_t)) return true;
        std::memset(di, 0, sizeof(FspFsctlDirInfo));
        di->Size = static_cast<USHORT>(offsetof(FspFsctlDirInfo, FileNameBuf) + nameBytes);
        rt->fillFileInfo(nodeIdx, &di->FileInfo);
        std::memcpy(di->FileNameBuf, entryName.data(), nameBytes);
        return rt->addDirInfo(di, buffer, length, bytesTransferred) != FALSE;
    };

    bool completed = true;
    // Emit "." and ".." on non-root directories before regular children.
    if (idx != 0) {
        if (markerLower.empty()) {
            if (!emitEntry(idx, L".")) completed = false;
        }
        if (completed && (markerLower.empty() || markerLower == L".")) {
            if (!emitEntry(dir.parentIdx, L"..")) completed = false;
        }
    }

    if (completed) {
        auto it = (markerLower.empty() || markerLower == L"." || markerLower == L"..")
            ? dir.children.begin()
            : dir.children.upper_bound(markerLower);
        for (; it != dir.children.end(); ++it) {
            const VfsNode& child = rt->nodes[it->second];
            if (!emitEntry(it->second, child.name)) {
                completed = false;
                break;
            }
        }
    }
    // WinFsp contract: emit the NULL EOF sentinel ONLY after all directory entries have been emitted.
    if (completed) {
        rt->addDirInfo(nullptr, buffer, length, bytesTransferred);
    }
    return kStatusSuccess;
}

NTSTATUS NTAPI cbReadOnlyRefuseCreate(FspFileSystem*, PWSTR, UINT32, UINT32, UINT32,
                                      PSECURITY_DESCRIPTOR, UINT64, PVOID*, FspFsctlFileInfo*)
{
    return kStatusMediaWriteProtected;
}

} // namespace
#endif

namespace byteback::shell {

namespace {

bool isReservedWin32DeviceName(const QString& candidate)
{
    const qsizetype firstDot = candidate.indexOf(QLatin1Char('.'));
    QString stem = (firstDot >= 0) ? candidate.left(firstDot) : candidate;
    while (stem.endsWith(QLatin1Char(' '))) {
        stem.chop(1);
    }
    const QString upper = stem.toUpper();
    if (upper == QStringLiteral("CON") || upper == QStringLiteral("PRN") ||
        upper == QStringLiteral("AUX") || upper == QStringLiteral("NUL")) {
        return true;
    }
    if (upper.size() == 4 &&
        (upper.startsWith(QStringLiteral("COM")) || upper.startsWith(QStringLiteral("LPT"))) &&
        upper[3] >= QLatin1Char('1') && upper[3] <= QLatin1Char('9')) {
        return true;
    }
    return false;
}

} // namespace

QString sanitizeWin32PathComponent(const QString& rawComponent)
{
    if (rawComponent.isEmpty() ||
        rawComponent == QStringLiteral(".") ||
        rawComponent == QStringLiteral("..")) {
        return QStringLiteral("_");
    }

    QString out;
    out.reserve(rawComponent.size() + 1);
    for (const QChar ch : rawComponent) {
        const ushort u = ch.unicode();
        if (u < 0x20u || ch == QLatin1Char(':') || ch == QLatin1Char('*') ||
            ch == QLatin1Char('?') || ch == QLatin1Char('"') || ch == QLatin1Char('<') ||
            ch == QLatin1Char('>') || ch == QLatin1Char('|') || ch == QLatin1Char('/') ||
            ch == QLatin1Char('\\')) {
            out.append(QLatin1Char('_'));
        } else {
            out.append(ch);
        }
    }

    while (!out.isEmpty() && (out.endsWith(QLatin1Char(' ')) || out.endsWith(QLatin1Char('.')))) {
        out.chop(1);
    }
    if (out.isEmpty() || out == QStringLiteral(".") || out == QStringLiteral("..")) {
        return QStringLiteral("_");
    }

    if (isReservedWin32DeviceName(out)) {
        out.prepend(QLatin1Char('_'));
    }

    constexpr qsizetype kMaxWin32ComponentUnits = 255;
    if (out.size() > kMaxWin32ComponentUnits) {
        out.truncate(kMaxWin32ComponentUnits);
        if (!out.isEmpty() && out.at(out.size() - 1).isHighSurrogate()) {
            out.chop(1);
        }
        while (!out.isEmpty() && (out.endsWith(QLatin1Char(' ')) || out.endsWith(QLatin1Char('.')))) {
            out.chop(1);
        }
        if (out.isEmpty() || out == QStringLiteral(".") || out == QStringLiteral("..")) {
            return QStringLiteral("_");
        }
        if (isReservedWin32DeviceName(out)) {
            if (out.size() >= kMaxWin32ComponentUnits) {
                out.chop(1);
            }
            out.prepend(QLatin1Char('_'));
        }
    }
    return out;
}

std::wstring caseFoldWin32Name(const std::wstring& s)
{
    if (s.empty()) return {};
#ifdef _WIN32
    const DWORD flags = LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING;
    const int needed = LCMapStringEx(
        LOCALE_NAME_INVARIANT, flags,
        s.data(), static_cast<int>(s.size()),
        nullptr, 0, nullptr, nullptr, 0);
    if (needed > 0) {
        std::wstring out(static_cast<size_t>(needed), L'\0');
        const int written = LCMapStringEx(
            LOCALE_NAME_INVARIANT, flags,
            s.data(), static_cast<int>(s.size()),
            out.data(), needed, nullptr, nullptr, 0);
        if (written > 0) {
            out.resize(static_cast<size_t>(written));
            return out;
        }
    }
    QString qs = QString::fromStdWString(s);
    // Unicode CaseFolding.txt full folding rule: U+0130 ('İ') -> "i\u0307"
    // (Qt's QString::toCaseFolded uses 1:1 simple folding and leaves U+0130 unchanged).
    qs.replace(QChar(0x0130), QStringLiteral("i\u0307"));
    return qs.toCaseFolded().toStdWString();
#else
    QString qs = QString::fromStdWString(s);
    qs.replace(QChar(0x0130), QStringLiteral("i\u0307"));
    return qs.toCaseFolded().toStdWString();
#endif
}

struct VirtualDriveMount::Impl {
#ifdef _WIN32
    HMODULE dll = nullptr;
    FspFileSystem* fs = nullptr;
    FspStopDispatcherFn stopFn = nullptr;
    FspDeleteFn deleteFn = nullptr;
    std::unique_ptr<MountRuntime> rt;
    FspFileSystemInterface iface{};
#endif
    QString mountPoint;
    int fileCount = 0;
    bool indexTruncated = false;
};

VirtualDriveMount::VirtualDriveMount() : impl_(std::make_unique<Impl>()) {}
VirtualDriveMount::~VirtualDriveMount() { unmount(); }

bool VirtualDriveMount::isRuntimeAvailable()
{
#ifdef _WIN32
    HMODULE mod = loadWinFspDll();
    if (!mod) return false;
    FreeLibrary(mod);
    return true;
#else
    return false;
#endif
}

QStringList VirtualDriveMount::availableDriveLetters()
{
    QStringList out;
#ifdef _WIN32
    const DWORD used = GetLogicalDrives();
    for (int i = 25; i >= 3; --i) { // Z: down to D:
        if ((used & (1u << i)) == 0) {
            out.append(QString(QChar('A' + i)) + QLatin1Char(':'));
        }
    }
#endif
    return out;
}

bool VirtualDriveMount::mount(bb_scan_session* session, const QString& driveLetter, QString& errorOut)
{
    unmount();
    if (!session) {
        errorOut = QCoreApplication::translate("VirtualDriveMount", "No active scan session to mount.");
        return false;
    }
#ifndef _WIN32
    Q_UNUSED(driveLetter);
    errorOut = QCoreApplication::translate("VirtualDriveMount", "Virtual drive mounting is only supported on Windows.");
    return false;
#else
    QString clean = driveLetter.trimmed().toUpper();
    if (clean.isEmpty() || clean == QStringLiteral("AUTO")) {
        const QStringList freeLetters = availableDriveLetters();
        if (freeLetters.isEmpty()) {
            errorOut = QCoreApplication::translate("VirtualDriveMount", "No free drive letters available between D: and Z:.");
            return false;
        }
        clean = freeLetters.first();
    }
    if (clean.endsWith(QLatin1Char('\\'))) clean.chop(1);
    if (clean.size() == 1 && clean[0] >= QLatin1Char('D') && clean[0] <= QLatin1Char('Z')) {
        clean.append(QLatin1Char(':'));
    }
    if (clean.size() != 2 || clean[1] != QLatin1Char(':') ||
        clean[0] < QLatin1Char('D') || clean[0] > QLatin1Char('Z')) {
        errorOut = QCoreApplication::translate("VirtualDriveMount", "Choose a free drive letter between D: and Z:.");
        return false;
    }

    HMODULE dll = loadWinFspDll();
    if (!dll) {
        errorOut = QCoreApplication::translate(
            "VirtualDriveMount",
            "WinFsp runtime (winfsp-x64.dll) is not installed. Install WinFsp from https://winfsp.dev to mount scan results as a virtual drive.");
        return false;
    }

    auto createFn = reinterpret_cast<FspCreateFn>(GetProcAddress(dll, "FspFileSystemCreate"));
    auto deleteFn = reinterpret_cast<FspDeleteFn>(GetProcAddress(dll, "FspFileSystemDelete"));
    auto mountFn = reinterpret_cast<FspSetMountPointFn>(GetProcAddress(dll, "FspFileSystemSetMountPoint"));
    auto startFn = reinterpret_cast<FspStartDispatcherFn>(GetProcAddress(dll, "FspFileSystemStartDispatcher"));
    auto stopFn = reinterpret_cast<FspStopDispatcherFn>(GetProcAddress(dll, "FspFileSystemStopDispatcher"));
    auto addDirFn = reinterpret_cast<FspAddDirInfoFn>(GetProcAddress(dll, "FspFileSystemAddDirInfo"));
    if (!createFn || !deleteFn || !mountFn || !startFn || !stopFn || !addDirFn) {
        FreeLibrary(dll);
        errorOut = QCoreApplication::translate("VirtualDriveMount", "Installed WinFsp DLL is missing required exports.");
        return false;
    }

    auto rt = std::make_unique<MountRuntime>();
    rt->session = session;
    rt->addDirInfo = addDirFn;
    VfsNode root;
    root.isDir = true;
    root.parentIdx = 0;
    root.name = L"";
    rt->nodes.push_back(std::move(root));

    // Index up to 250,000 scanned files with real timestamps via bb_query_files_ex.
    constexpr uint32_t kPage = 500;
    constexpr int kMaxIndexed = 250000;
    std::vector<bb_file_entry_ex> entries(kPage);
    bb_file_filter flt{};
    flt.status = BB_STATUS_ALL;
    uint32_t offset = 0;
    int indexed = 0;
    bool truncated = false;
    while (indexed < kMaxIndexed) {
        uint32_t got = 0;
        uint32_t gen = 0;
        if (bb_query_files_ex(session, &flt, offset, kPage, entries.data(), &got, &gen) != 0 || got == 0) {
            break;
        }
        offset += got;
        for (uint32_t i = 0; i < got; ++i) {
            if (indexed >= kMaxIndexed) {
                truncated = true;
                break;
            }
            const auto& ex = entries[i];
            const auto& e = ex.base;
            QString relPath = QString::fromUtf8(e.path).replace(QLatin1Char('\\'), QLatin1Char('/'));
            while (relPath.startsWith(QLatin1Char('/'))) relPath.remove(0, 1);
            if (relPath.isEmpty()) relPath = QString::fromUtf8(e.name);
            QStringList segs = relPath.split(QLatin1Char('/'), Qt::SkipEmptyParts);
            if (segs.isEmpty()) continue;

            size_t cur = 0;
            for (int s = 0; s + 1 < segs.size(); ++s) {
                QString cleanSeg = sanitizeWin32PathComponent(segs[s]);
                std::wstring wSeg = cleanSeg.toStdWString();
                std::wstring key = caseFoldWin32Name(wSeg);
                auto it = rt->nodes[cur].children.find(key);
                if (it != rt->nodes[cur].children.end() && !rt->nodes[it->second].isDir) {
                    // File/directory name collision: disambiguate the directory segment.
                    const QString baseSeg = cleanSeg;
                    cleanSeg = sanitizeWin32PathComponent(baseSeg.left(251) + QStringLiteral("_dir"));
                    wSeg = cleanSeg.toStdWString();
                    key = caseFoldWin32Name(wSeg);
                    it = rt->nodes[cur].children.find(key);
                    for (int suffix = 2; it != rt->nodes[cur].children.end() && !rt->nodes[it->second].isDir; ++suffix) {
                        const QString tag = QStringLiteral("_dir%1").arg(suffix);
                        cleanSeg = sanitizeWin32PathComponent(baseSeg.left(std::max<qsizetype>(1, 255 - tag.size())) + tag);
                        wSeg = cleanSeg.toStdWString();
                        key = caseFoldWin32Name(wSeg);
                        it = rt->nodes[cur].children.find(key);
                    }
                }
                if (it == rt->nodes[cur].children.end()) {
                    VfsNode dirNode;
                    dirNode.isDir = true;
                    dirNode.parentIdx = cur;
                    dirNode.name = wSeg;
                    const size_t newIdx = rt->nodes.size();
                    rt->nodes.push_back(std::move(dirNode));
                    rt->nodes[cur].children[key] = newIdx;
                    cur = newIdx;
                } else {
                    cur = it->second;
                }
            }
            QString cleanLeaf = sanitizeWin32PathComponent(segs.last());
            std::wstring leaf = cleanLeaf.toStdWString();
            std::wstring leafKey = caseFoldWin32Name(leaf);
            if (rt->nodes[cur].children.count(leafKey)) {
                const QString prefix = QString::number(e.file_id) + QLatin1Char('_');
                cleanLeaf = sanitizeWin32PathComponent(
                    prefix + cleanLeaf.left(std::max<qsizetype>(1, 255 - prefix.size())));
                leaf = cleanLeaf.toStdWString();
                leafKey = caseFoldWin32Name(leaf);
            }
            VfsNode fileNode;
            fileNode.isDir = false;
            fileNode.parentIdx = cur;
            fileNode.fileId = e.file_id;
            fileNode.sizeBytes = e.size_bytes;
            const int64_t cTs = ex.created_at > 0 ? ex.created_at : ex.modified_at;
            const int64_t mTs = ex.modified_at > 0 ? ex.modified_at : ex.created_at;
            fileNode.createdTime = unixToFileTime(cTs);
            fileNode.modifiedTime = unixToFileTime(mTs);
            fileNode.name = leaf;
            const size_t newIdx = rt->nodes.size();
            rt->nodes.push_back(std::move(fileNode));
            rt->nodes[cur].children[leafKey] = newIdx;
            rt->totalBytes += e.size_bytes;
            ++indexed;
        }
        if (truncated || got < kPage) break;
    }
    if (!truncated && indexed >= kMaxIndexed) {
        uint32_t probeGot = 0;
        uint32_t probeGen = 0;
        bb_file_entry_ex probe{};
        if (bb_query_files_ex(session, &flt, offset, 1, &probe, &probeGot, &probeGen) == 0 && probeGot > 0) {
            truncated = true;
        }
    }

    FspFsctlVolumeParams params{};
    params.Version = sizeof(FspFsctlVolumeParams);
    params.SectorSize = 512;
    params.SectorsPerAllocationUnit = 8;
    params.MaxComponentLength = 255;
    params.VolumeSerialNumber = 0x42595445u; // "BYTE"
    params.FileInfoTimeout = 1000;
    // WinFsp 2.x exact flags: CasePreservedNames (bit 1 = 0x02) | UnicodeOnDisk (bit 2 = 0x04) | ReadOnlyVolume (bit 9 = 0x0200).
    params.Flags = 0x00000002u | 0x00000004u | 0x00000200u;
    wcscpy_s(params.FileSystemName, L"BytebackFS");

    // Populate impl_->iface IN PLACE before FspFileSystemCreate: WinFsp stores
    // the interface pointer directly (passing a stack local causes UAF!).
    std::memset(&impl_->iface, 0, sizeof(impl_->iface));
    impl_->iface.GetVolumeInfo = &cbGetVolumeInfo;
    impl_->iface.GetSecurityByName = &cbGetSecurityByName;
    impl_->iface.Create = &cbReadOnlyRefuseCreate;
    impl_->iface.Open = &cbOpen;
    impl_->iface.Close = &cbClose;
    impl_->iface.Read = &cbRead;
    impl_->iface.GetFileInfo = &cbGetFileInfo;
    impl_->iface.ReadDirectory = &cbReadDirectory;

    FspFileSystem* fs = nullptr;
    wchar_t devName[] = L"WinFsp.Disk";
    NTSTATUS st = createFn(devName, &params, &impl_->iface, &fs);
    if (st != kStatusSuccess || !fs) {
        FreeLibrary(dll);
        errorOut = QCoreApplication::translate(
                       "VirtualDriveMount",
                       "WinFsp failed to create virtual filesystem (status 0x%1).")
                       .arg(static_cast<uint32_t>(st), 8, 16, QLatin1Char('0'));
        return false;
    }
    reinterpret_cast<FspFileSystemHead*>(fs)->UserContext = rt.get();

    std::wstring mp = clean.toStdWString();
    st = mountFn(fs, mp.data());
    if (st != kStatusSuccess) {
        deleteFn(fs);
        FreeLibrary(dll);
        errorOut = QCoreApplication::translate(
                       "VirtualDriveMount",
                       "Could not mount at %1 - drive letter may already be in use.")
                       .arg(clean);
        return false;
    }

    st = startFn(fs, 0);
    if (st != kStatusSuccess) {
        deleteFn(fs);
        FreeLibrary(dll);
        errorOut = QCoreApplication::translate(
            "VirtualDriveMount",
            "Could not start WinFsp virtual drive dispatcher.");
        return false;
    }

    impl_->dll = dll;
    impl_->fs = fs;
    impl_->stopFn = stopFn;
    impl_->deleteFn = deleteFn;
    impl_->rt = std::move(rt);
    impl_->mountPoint = clean;
    impl_->fileCount = indexed;
    impl_->indexTruncated = truncated;
    return true;
#endif
}

void VirtualDriveMount::unmount()
{
#ifdef _WIN32
    if (impl_->fs) {
        if (impl_->stopFn) impl_->stopFn(impl_->fs);
        if (impl_->deleteFn) impl_->deleteFn(impl_->fs);
        impl_->fs = nullptr;
    }
    impl_->rt.reset();
    if (impl_->dll) {
        FreeLibrary(impl_->dll);
        impl_->dll = nullptr;
    }
    impl_->stopFn = nullptr;
    impl_->deleteFn = nullptr;
#endif
    impl_->mountPoint.clear();
    impl_->fileCount = 0;
    impl_->indexTruncated = false;
}

bool VirtualDriveMount::isMounted() const
{
    return !impl_->mountPoint.isEmpty();
}

QString VirtualDriveMount::mountPoint() const
{
    return impl_->mountPoint;
}

int VirtualDriveMount::indexedFileCount() const
{
    return impl_->fileCount;
}

bool VirtualDriveMount::isIndexTruncated() const
{
    return impl_->indexTruncated;
}

} // namespace byteback::shell
