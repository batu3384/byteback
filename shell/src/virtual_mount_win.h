#ifndef BYTEBACK_VIRTUAL_MOUNT_WIN_H
#define BYTEBACK_VIRTUAL_MOUNT_WIN_H

#include <QString>
#include <QStringList>

#include <cstdint>
#include <memory>
#include <string>

struct bb_scan_session;

namespace byteback::shell {

// Sanitizes a single path segment for Win32 / WinFsp exposure: replaces invalid
// characters and control codes, strips trailing spaces/dots, rejects "." and
// "..", prefixes reserved DOS device names, and truncates cleanly to <= 255
// UTF-16 code units.
QString sanitizeWin32PathComponent(const QString& rawComponent);

// Full Unicode case folding for Win32 case-insensitive name lookups.
std::wstring caseFoldWin32Name(const std::wstring& s);

// Read-only virtual drive bridge backed by WinFsp (winfsp-x64.dll loaded
// dynamically at runtime — zero compile-time dependency). Mounts a completed
// scan session's recovered tree onto a Windows drive letter (e.g. "Z:") so
// any application can browse and open recovered files directly.
class VirtualDriveMount
{
public:
    VirtualDriveMount();
    ~VirtualDriveMount();

    VirtualDriveMount(const VirtualDriveMount&) = delete;
    VirtualDriveMount& operator=(const VirtualDriveMount&) = delete;

    // Returns true when winfsp-x64.dll is available on this machine.
    static bool isRuntimeAvailable();

    // Returns free Windows drive letters from Z: down to D: (e.g. ["Z:", "Y:", ...]).
    static QStringList availableDriveLetters();

    // Mounts `session` read-only at `driveLetter` (e.g. "Z:", "Z", or "" / "auto"
    // to auto-pick the highest free drive letter between Z: and D:).
    // Returns true on success; on failure populates `errorOut`.
    bool mount(bb_scan_session* session, const QString& driveLetter, QString& errorOut);

    // Unmounts the active virtual drive if mounted.
    void unmount();

    bool isMounted() const;
    QString mountPoint() const;
    int indexedFileCount() const;
    bool isIndexTruncated() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace byteback::shell

#endif // BYTEBACK_VIRTUAL_MOUNT_WIN_H
