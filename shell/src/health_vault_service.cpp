#include "health_vault_service.h"

#include "byteback_api.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QSettings>
#include <QStandardPaths>
#include <QUrl>
#include <QtConcurrent>

#include <algorithm>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

namespace byteback::shell {

namespace {

constexpr qint64 kMaxVaultFileBytes = 32LL * 1024 * 1024; // 32 MiB per protected file version
constexpr int kSmartIntervalMs = 15 * 60 * 1000;          // 15 minutes
constexpr int kMaxWatchedDirs = 512;

QString defaultVaultRootPath()
{
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    return QDir(base).filePath(QStringLiteral("Vault"));
}

QString canonicalComparePath(const QString& p)
{
    QFileInfo fi(p);
    QString canon = fi.canonicalFilePath();
    if (canon.isEmpty()) canon = QDir::cleanPath(fi.absoluteFilePath());
    canon.replace(QLatin1Char('\\'), QLatin1Char('/'));
    while (canon.size() > 3 && canon.endsWith(QLatin1Char('/'))) canon.chop(1);
#ifdef _WIN32
    canon = canon.toLower();
#endif
    return canon;
}

bool pathsOverlap(const QString& a, const QString& b)
{
    const QString ca = canonicalComparePath(a);
    const QString cb = canonicalComparePath(b);
    if (ca.isEmpty() || cb.isEmpty()) return false;
    if (ca == cb) return true;
    if (ca.startsWith(cb + QLatin1Char('/'))) return true;
    if (cb.startsWith(ca + QLatin1Char('/'))) return true;
    return false;
}

QByteArray fileSha256(const QString& path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return {};
    QCryptographicHash h(QCryptographicHash::Sha256);
    if (!h.addData(&f)) return {};
    return h.result();
}

} // namespace

QString HealthVaultService::folderTag(const QString& folderPath)
{
    const QString key = canonicalComparePath(folderPath);
    const QByteArray digest = QCryptographicHash::hash(key.toUtf8(), QCryptographicHash::Sha256).toHex();
    return QString::fromLatin1(digest.left(16));
}

HealthVaultService::HealthVaultService(QObject* parent, const QString& customVaultRoot, bool daemonMode)
    : QObject(parent)
    , vaultStorageDir_(customVaultRoot.isEmpty() ? defaultVaultRootPath() : QDir::cleanPath(customVaultRoot))
{
    if (customVaultRoot.isEmpty()) {
        QSettings settings;
        smartMonitorEnabled_ = settings.value(QStringLiteral("healthMonitor/enabled"), false).toBool();
        vaultEnabled_ = settings.value(QStringLiteral("recoveryVault/enabled"), false).toBool();
        const QStringList rawFolders = settings.value(QStringLiteral("recoveryVault/folders")).toStringList();
        for (const QString& f : rawFolders) {
            if (!pathsOverlap(f, vaultStorageDir_)) vaultFolders_.append(f);
        }
    }

    smartTimer_.setInterval(kSmartIntervalMs);
    connect(&smartTimer_, &QTimer::timeout, this, &HealthVaultService::checkSmartNow);

    connect(&smartWatcher_, &QFutureWatcher<QVariantList>::finished, this, [this] {
        smartInFlight_ = false;
        if (shuttingDown_.load()) return;
        const QVariantList alerts = smartWatcher_.result();
        driveAlerts_ = alerts;
        lastSmartCheck_ = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
        if (!alerts.isEmpty() && smartMonitorEnabled_) {
            const QVariantMap first = alerts.first().toMap();
            notifyDesktop(
                QStringLiteral("Byteback SMART Health Alert"),
                QStringLiteral("%1 reported %2 (%3 °C). Back up data immediately.")
                    .arg(first.value(QStringLiteral("label")).toString(),
                         first.value(QStringLiteral("health")).toString())
                    .arg(first.value(QStringLiteral("temperatureC")).toInt()));
        }
        emit smartChanged();
    });

    connect(&vaultWatcher_, &QFutureWatcher<VaultRunResult>::finished, this, [this] {
        vaultInFlight_ = false;
        if (shuttingDown_.load()) return;
        const VaultRunResult res = vaultWatcher_.result();
        vaultFileCount_ = res.totalFiles;
        vaultVersions_ = res.versions;
        if (res.copied > 0) {
            vaultLastEvent_ = QStringLiteral("Backed up %1 version(s) at %2")
                                  .arg(res.copied)
                                  .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
        }
        emit vaultChanged();
        if (!pendingVaultDirs_.isEmpty()) {
            const QStringList next = pendingVaultDirs_;
            pendingVaultDirs_.clear();
            enqueueSnapshot(next);
        }
    });

    connect(&watcher_, &QFileSystemWatcher::directoryChanged, this, [this](const QString& dir) {
        if (!vaultEnabled_ || shuttingDown_.load()) return;
        syncWatcher(); // pick up newly created subdirectories
        enqueueSnapshot({dir});
    });

#ifdef _WIN32
    trayDismissTimer_.setSingleShot(true);
    connect(&trayDismissTimer_, &QTimer::timeout, this, &HealthVaultService::clearTrayNotification);
#endif

    const bool headless = QGuiApplication::platformName().compare(QStringLiteral("offscreen"), Qt::CaseInsensitive) == 0;
    if (daemonMode || !headless) {
        if (smartMonitorEnabled_) {
            smartTimer_.start();
            if (daemonMode) checkSmartNow();
        }
        if (vaultEnabled_) {
            syncWatcher();
            if (daemonMode) snapshotVaultNow();
        }
    }
    const VaultRunResult initial = scanVaultIndex(vaultStorageDir_, 0);
    vaultFileCount_ = initial.totalFiles;
    vaultVersions_ = initial.versions;
}

HealthVaultService::~HealthVaultService()
{
    shuttingDown_.store(true);
    smartTimer_.stop();
    if (smartFuture_.isRunning()) smartFuture_.waitForFinished();
    if (vaultFuture_.isRunning()) vaultFuture_.waitForFinished();
    clearTrayNotification();
#ifdef _WIN32
    if (trayHwnd_) {
        DestroyWindow(static_cast<HWND>(trayHwnd_));
        trayHwnd_ = nullptr;
    }
#endif
}

void HealthVaultService::setSmartMonitorEnabled(bool enabled)
{
    if (smartMonitorEnabled_ == enabled) return;
    smartMonitorEnabled_ = enabled;
    QSettings().setValue(QStringLiteral("healthMonitor/enabled"), enabled);
    if (enabled) {
        smartTimer_.start();
        checkSmartNow();
    } else {
        smartTimer_.stop();
    }
    emit smartChanged();
}

void HealthVaultService::checkSmartNow()
{
    if (smartInFlight_ || shuttingDown_.load()) return;
    smartInFlight_ = true;
    smartFuture_ = QtConcurrent::run([]() -> QVariantList {
        struct DriveRow {
            QString id;
            QString label;
        };
        std::vector<DriveRow> drives;
        bb_list_drives([](const bb_drive_info* d, void* user) {
            auto* list = static_cast<std::vector<DriveRow>*>(user);
            list->push_back({QString::fromUtf8(d->id), QString::fromUtf8(d->label)});
        }, &drives);

        QVariantList alerts;
        for (const auto& d : drives) {
            bb_drive_health_info h{};
            if (bb_drive_health(d.id.toUtf8().constData(), &h) != 0 || h.valid == 0) continue;
            if (h.verdict == BB_DRIVE_HEALTH_WARNING || h.verdict == BB_DRIVE_HEALTH_FAILING ||
                h.temperature_c >= 65) {
                QVariantMap m;
                m.insert(QStringLiteral("driveId"), d.id);
                m.insert(QStringLiteral("label"), d.label);
                m.insert(QStringLiteral("health"), QString::fromUtf8(h.health));
                m.insert(QStringLiteral("verdict"), static_cast<int>(h.verdict));
                m.insert(QStringLiteral("temperatureC"), h.temperature_c);
                alerts.append(m);
            }
        }
        return alerts;
    });
    smartWatcher_.setFuture(smartFuture_);
}

void HealthVaultService::setVaultEnabled(bool enabled)
{
    if (vaultEnabled_ == enabled) return;
    vaultEnabled_ = enabled;
    QSettings().setValue(QStringLiteral("recoveryVault/enabled"), enabled);
    syncWatcher();
    if (enabled) {
        snapshotVaultNow();
    }
    emit vaultChanged();
}

bool HealthVaultService::addVaultFolder(const QString& folderPath)
{
    const QString clean = QDir::cleanPath(folderPath);
    if (clean.isEmpty() || !QFileInfo(clean).isDir()) return false;
    // Canonical self-exclusion guard: never watch the vault itself or an ancestor/descendant of it.
    if (pathsOverlap(clean, vaultStorageDir_)) {
        vaultLastEvent_ = QStringLiteral("Cannot add Vault storage folder or its parent.");
        emit vaultChanged();
        return false;
    }
    if (vaultFolders_.contains(clean, Qt::CaseInsensitive)) return true;
    vaultFolders_.append(clean);
    QSettings().setValue(QStringLiteral("recoveryVault/folders"), vaultFolders_);
    syncWatcher();
    if (vaultEnabled_) {
        enqueueSnapshot({clean});
    }
    emit vaultChanged();
    return true;
}

void HealthVaultService::removeVaultFolder(const QString& folderPath)
{
    const QString clean = QDir::cleanPath(folderPath);
    bool removed = false;
    for (int i = vaultFolders_.size() - 1; i >= 0; --i) {
        if (QDir::cleanPath(vaultFolders_[i]).compare(clean, Qt::CaseInsensitive) == 0) {
            vaultFolders_.removeAt(i);
            removed = true;
        }
    }
    if (removed) {
        QSettings().setValue(QStringLiteral("recoveryVault/folders"), vaultFolders_);
        syncWatcher();
        emit vaultChanged();
    }
}

void HealthVaultService::snapshotVaultNow()
{
    if (vaultFolders_.isEmpty()) return;
    enqueueSnapshot(vaultFolders_);
}

void HealthVaultService::openVaultFolder()
{
    QDir().mkpath(vaultStorageDir_);
    QDesktopServices::openUrl(QUrl::fromLocalFile(vaultStorageDir_));
}

bool HealthVaultService::runAtLogin() const
{
#ifdef _WIN32
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                      0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD cb = 0;
    const LONG rc = RegQueryValueExW(hk, L"BytebackVault", nullptr, &type, nullptr, &cb);
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && cb > sizeof(wchar_t);
#else
    return QSettings().value(QStringLiteral("recoveryVault/runAtLogin"), false).toBool();
#endif
}

void HealthVaultService::setRunAtLogin(bool enabled)
{
#ifdef _WIN32
    HKEY hk = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        0, nullptr, 0, KEY_SET_VALUE, nullptr, &hk, nullptr) == ERROR_SUCCESS) {
        if (enabled) {
            const QString exe = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
            const std::wstring cmd = (QStringLiteral("\"%1\" --vault-daemon").arg(exe)).toStdWString();
            RegSetValueExW(hk, L"BytebackVault", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(cmd.c_str()),
                           static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t)));
        } else {
            RegDeleteValueW(hk, L"BytebackVault");
        }
        RegCloseKey(hk);
    }
#else
    QSettings().setValue(QStringLiteral("recoveryVault/runAtLogin"), enabled);
#endif
    emit vaultChanged();
}

bool HealthVaultService::explorerContextMenu() const
{
#ifdef _WIN32
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Classes\\Directory\\shell\\BytebackRecoveryVault\\command",
                      0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD cb = 0;
    const LONG rc = RegQueryValueExW(hk, nullptr, nullptr, &type, nullptr, &cb);
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && cb > sizeof(wchar_t);
#else
    return QSettings().value(QStringLiteral("recoveryVault/explorerContextMenu"), false).toBool();
#endif
}

void HealthVaultService::setExplorerContextMenu(bool enabled)
{
#ifdef _WIN32
    constexpr const wchar_t* kBaseKey = L"Software\\Classes\\Directory\\shell\\BytebackRecoveryVault";
    constexpr const wchar_t* kCmdKey  = L"Software\\Classes\\Directory\\shell\\BytebackRecoveryVault\\command";
    if (enabled) {
        const QString exe = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
        const std::wstring label = L"Protect with Byteback Recovery Vault";
        const std::wstring icon = (QStringLiteral("\"%1\",0").arg(exe)).toStdWString();
        const std::wstring cmd = (QStringLiteral("\"%1\" --add-vault-folder \"%2\"").arg(exe, QStringLiteral("%1"))).toStdWString();
        HKEY hk = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kBaseKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hk, nullptr) == ERROR_SUCCESS) {
            RegSetValueExW(hk, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(label.c_str()),
                           static_cast<DWORD>((label.size() + 1) * sizeof(wchar_t)));
            RegSetValueExW(hk, L"Icon", 0, REG_SZ, reinterpret_cast<const BYTE*>(icon.c_str()),
                           static_cast<DWORD>((icon.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(hk);
        }
        HKEY ck = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kCmdKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &ck, nullptr) == ERROR_SUCCESS) {
            RegSetValueExW(ck, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(cmd.c_str()),
                           static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(ck);
        }
    } else {
        RegDeleteTreeW(HKEY_CURRENT_USER, kBaseKey);
    }
#else
    QSettings().setValue(QStringLiteral("recoveryVault/explorerContextMenu"), enabled);
#endif
    emit vaultChanged();
}

QVariantList HealthVaultService::listVaultVersions(const QString& folderPath) const
{
    if (folderPath.isEmpty()) return vaultVersions_;
    const QString tag = folderTag(folderPath);
    QVariantList filtered;
    for (const QVariant& v : vaultVersions_) {
        if (v.toMap().value(QStringLiteral("folderTag")).toString() == tag) {
            filtered.append(v);
        }
    }
    return filtered;
}

bool HealthVaultService::restoreVaultVersion(const QString& versionPath, const QString& destDir)
{
    QFileInfo srcFi(versionPath);
    if (!srcFi.exists() || !srcFi.isFile()) return false;
    if (!canonicalComparePath(versionPath).startsWith(canonicalComparePath(vaultStorageDir_) + QLatin1Char('/'))) {
        return false; // must reside inside vaultStorageDir_
    }
    QDir dst(destDir);
    if (!dst.exists() && !dst.mkpath(QStringLiteral("."))) return false;

    // Strip leading "<yyyyMMdd_HHmmss_zzz>_" prefix when restoring original filename.
    QString origName = srcFi.fileName();
    if (origName.size() > 20 && origName[8] == QLatin1Char('_') &&
        origName[15] == QLatin1Char('_') && origName[19] == QLatin1Char('_')) {
        origName = origName.mid(20);
    }
    QString targetPath = dst.filePath(origName);
    if (QFileInfo::exists(targetPath)) {
        const QString base = QFileInfo(origName).completeBaseName();
        const QString suf = QFileInfo(origName).suffix();
        const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss"));
        targetPath = dst.filePath(suf.isEmpty() ? (base + QLatin1Char('_') + stamp)
                                                : (base + QLatin1Char('_') + stamp + QLatin1Char('.') + suf));
    }
    return QFile::copy(srcFi.absoluteFilePath(), targetPath);
}

void HealthVaultService::syncWatcher()
{
    const QStringList existing = watcher_.directories();
    if (!existing.isEmpty()) watcher_.removePaths(existing);
    if (!vaultEnabled_) return;
    int watched = 0;
    for (const QString& root : vaultFolders_) {
        if (watched >= kMaxWatchedDirs) break;
        if (!QFileInfo(root).isDir() || pathsOverlap(root, vaultStorageDir_)) continue;
        watcher_.addPath(root);
        ++watched;
        QDirIterator it(root, QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks, QDirIterator::Subdirectories);
        while (it.hasNext() && watched < kMaxWatchedDirs) {
            const QString sub = it.next();
            if (!pathsOverlap(sub, vaultStorageDir_)) {
                watcher_.addPath(sub);
                ++watched;
            }
        }
    }
}

void HealthVaultService::enqueueSnapshot(const QStringList& dirs)
{
    if (shuttingDown_.load() || dirs.isEmpty()) return;
    if (vaultInFlight_) {
        for (const QString& d : dirs) {
            if (!pendingVaultDirs_.contains(d, Qt::CaseInsensitive)) pendingVaultDirs_.append(d);
        }
        return;
    }
    vaultInFlight_ = true;
    const QString vaultRoot = vaultStorageDir_;
    const QStringList roots = dirs;
    vaultFuture_ = QtConcurrent::run([this, roots, vaultRoot]() -> VaultRunResult {
        int copied = 0;
        for (const QString& dir : roots) {
            if (shuttingDown_.load()) break;
            copied += snapshotDirectoryImmutable(dir, vaultRoot, shuttingDown_);
        }
        return scanVaultIndex(vaultRoot, copied);
    });
    vaultWatcher_.setFuture(vaultFuture_);
}

int HealthVaultService::snapshotDirectoryImmutable(const QString& dirPath, const QString& vaultRoot,
                                                   const std::atomic<bool>& cancelFlag)
{
    QDir rootDir(dirPath);
    if (!rootDir.exists() || pathsOverlap(dirPath, vaultRoot)) return 0;

    const QString tag = folderTag(dirPath);
    const QString dstTagRoot = QDir(vaultRoot).filePath(tag);
    QDir().mkpath(dstTagRoot);

    int copied = 0;
    QDirIterator it(dirPath, QDir::Files | QDir::Readable | QDir::NoSymLinks, QDirIterator::Subdirectories);
    while (it.hasNext() && !cancelFlag.load()) {
        it.next();
        const QFileInfo fi = it.fileInfo();
        if (fi.size() <= 0 || fi.size() > kMaxVaultFileBytes) continue;
        if (pathsOverlap(fi.absolutePath(), vaultRoot)) continue;

        const QString relPath = rootDir.relativeFilePath(fi.absoluteFilePath());
        const QString versionBucket = QDir(dstTagRoot).filePath(relPath + QStringLiteral(".v"));
        QDir().mkpath(versionBucket);

        // Deduplicate ONLY against the latest immutable version using SHA-256 content hash
        // so modifying/encrypting a file preserves every prior healthy version intact!
        const QByteArray srcHash = fileSha256(fi.absoluteFilePath());
        if (srcHash.isEmpty()) continue;

        QDir bucketDir(versionBucket);
        const QFileInfoList existing = bucketDir.entryInfoList(QDir::Files, QDir::Name | QDir::Reversed);
        if (!existing.isEmpty()) {
            const QFileInfo& latest = existing.first();
            if (latest.size() == fi.size() && fileSha256(latest.absoluteFilePath()) == srcHash) {
                continue;
            }
        }

        const QString stamp = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd_HHmmss_zzz"));
        const QString dstPath = bucketDir.filePath(stamp + QLatin1Char('_') + fi.fileName());
        if (QFile::copy(fi.absoluteFilePath(), dstPath)) {
            ++copied;
        }
    }
    return copied;
}

HealthVaultService::VaultRunResult HealthVaultService::scanVaultIndex(const QString& vaultRoot, int copied)
{
    VaultRunResult res;
    res.copied = copied;
    if (!QDir(vaultRoot).exists()) return res;
    QDir root(vaultRoot);
    QDirIterator it(vaultRoot, QDir::Files, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        const QFileInfo fi = it.fileInfo();
        ++res.totalFiles;
        if (res.versions.size() < 500) {
            const QString rel = root.relativeFilePath(fi.absoluteFilePath());
            const QString tag = rel.section(QLatin1Char('/'), 0, 0);
            QVariantMap m;
            m.insert(QStringLiteral("folderTag"), tag);
            m.insert(QStringLiteral("fileName"), fi.fileName());
            m.insert(QStringLiteral("versionPath"), fi.absoluteFilePath());
            m.insert(QStringLiteral("sizeBytes"), static_cast<qint64>(fi.size()));
            m.insert(QStringLiteral("savedAt"), fi.lastModified().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")));
            res.versions.append(m);
        }
    }
    return res;
}

void HealthVaultService::clearTrayNotification()
{
#ifdef _WIN32
    trayDismissTimer_.stop();
    if (trayAdded_ && trayHwnd_) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = static_cast<HWND>(trayHwnd_);
        nid.uID = 0x4242u;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        trayAdded_ = false;
    }
#endif
}

void HealthVaultService::notifyDesktop(const QString& title, const QString& message)
{
    if (QGuiApplication::platformName().compare(QStringLiteral("offscreen"), Qt::CaseInsensitive) == 0) {
        return;
    }
#ifdef _WIN32
    if (!trayHwnd_) {
        trayHwnd_ = CreateWindowExW(
            0, L"STATIC", L"BytebackTrayMsg", 0, 0, 0, 0, 0,
            HWND_MESSAGE, nullptr, GetModuleHandleW(nullptr), nullptr);
    }
    if (!trayHwnd_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = static_cast<HWND>(trayHwnd_);
    nid.uID = 0x4242u;
    nid.uFlags = NIF_INFO | NIF_TIP;
    nid.dwInfoFlags = NIIF_WARNING;
    wcsncpy_s(nid.szTip, L"Byteback Health Monitor", _TRUNCATE);
    wcsncpy_s(nid.szInfoTitle, title.toStdWString().c_str(), _TRUNCATE);
    wcsncpy_s(nid.szInfo, message.toStdWString().c_str(), _TRUNCATE);
    const DWORD op = trayAdded_ ? NIM_MODIFY : NIM_ADD;
    if (Shell_NotifyIconW(op, &nid)) {
        trayAdded_ = true;
        trayDismissTimer_.start(10000);
    }
#else
    Q_UNUSED(title);
    Q_UNUSED(message);
#endif
}

} // namespace byteback::shell
