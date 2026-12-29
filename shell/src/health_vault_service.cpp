#include "health_vault_service.h"

#include "byteback_api.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QProcess>
#include <QSettings>
#include <QStandardPaths>
#include <QTimeZone>
#include <QtConcurrent>

#include <algorithm>
#include <limits>
#include <utility>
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
#pragma comment(lib, "user32.lib")
#endif

namespace byteback::shell {

namespace {

constexpr qint64 kMaxVaultFileBytes = 32LL * 1024 * 1024; // 32 MiB per protected file version
constexpr int kSmartIntervalMs = 15 * 60 * 1000;          // 15 minutes
constexpr int kMaxWatchedDirs = 512;

bool isOffscreenPlatform()
{
    return qEnvironmentVariable("QT_QPA_PLATFORM")
               .compare(QStringLiteral("offscreen"), Qt::CaseInsensitive) == 0;
}

QString defaultVaultRootPath()
{
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    return QDir::cleanPath(QDir(base).filePath(QStringLiteral("Vault")));
}

QString defaultServiceVaultRootPath()
{
    const QFileInfo cfgFi(HealthVaultService::sharedMachineConfigPath());
    return QDir::cleanPath(QDir(cfgFi.absolutePath()).filePath(QStringLiteral("Vault")));
}

QString resolveVaultAgentExecutable(bool allowShellFallback)
{
    const QDir appDir(QCoreApplication::applicationDirPath());
#ifdef _WIN32
    const QString agent = QDir::cleanPath(appDir.filePath(QStringLiteral("byteback-vault-agent.exe")));
#else
    const QString agent = QDir::cleanPath(appDir.filePath(QStringLiteral("byteback-vault-agent")));
#endif
    if (QFileInfo::exists(agent)) {
        return agent;
    }
    if (!allowShellFallback) {
        return agent;
    }
    return QDir::cleanPath(QCoreApplication::applicationFilePath());
}

#ifdef _WIN32
QString resolveShellIconExecutable(const QString& fallbackExe)
{
    const QDir appDir(QCoreApplication::applicationDirPath());
    const QString shellExe = QDir::cleanPath(appDir.filePath(QStringLiteral("byteback-shell.exe")));
    if (QFileInfo::exists(shellExe)) {
        return shellExe;
    }
    return fallbackExe;
}
#endif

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

bool isSameOrSubpath(const QString& candidate, const QString& root)
{
    const QString cc = canonicalComparePath(candidate);
    const QString cr = canonicalComparePath(root);
    if (cc.isEmpty() || cr.isEmpty()) return false;
    if (cc == cr) return true;
    if (cr.endsWith(QLatin1Char('/'))) {
        return cc.startsWith(cr);
    }
    return cc.startsWith(cr + QLatin1Char('/'));
}

bool pathsOverlap(const QString& a, const QString& b)
{
    return isSameOrSubpath(a, b) || isSameOrSubpath(b, a);
}

QByteArray fileSha256(const QString& path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return {};
    QCryptographicHash h(QCryptographicHash::Sha256);
    if (!h.addData(&f)) return {};
    return h.result();
}

void pruneBucketToLimit(const QDir& bucketDir, int maxVersionsPerFile)
{
    if (maxVersionsPerFile <= 0) return;
    const QFileInfoList entries = bucketDir.entryInfoList(QDir::Files, QDir::Name | QDir::Reversed);
    for (qsizetype i = maxVersionsPerFile; i < entries.size(); ++i) {
        QFile::remove(entries[i].absoluteFilePath());
    }
}

void writeSettingsSnapshot(QSettings& settings,
                           bool smartEnabled,
                           bool vaultEnabled,
                           const QStringList& folders,
                           const QString& storageDir,
                           int maxVersionsPerFile,
                           qint64 maxVaultBytes)
{
    settings.setValue(QStringLiteral("healthMonitor/enabled"), smartEnabled);
    settings.setValue(QStringLiteral("recoveryVault/enabled"), vaultEnabled);
    settings.setValue(QStringLiteral("recoveryVault/folders"), folders);
    settings.setValue(QStringLiteral("recoveryVault/storageDir"), storageDir);
    settings.setValue(QStringLiteral("recoveryVault/maxVersionsPerFile"), maxVersionsPerFile);
    settings.setValue(QStringLiteral("recoveryVault/maxTotalBytes"), maxVaultBytes);
    settings.sync();
}

} // namespace

QString HealthVaultService::folderTag(const QString& folderPath)
{
    const QString key = canonicalComparePath(folderPath);
    const QByteArray digest = QCryptographicHash::hash(key.toUtf8(), QCryptographicHash::Sha256).toHex();
    return QString::fromLatin1(digest.left(16));
}

QString HealthVaultService::sharedMachineConfigPath()
{
#ifdef _WIN32
    QString programData = qEnvironmentVariable("PROGRAMDATA");
    if (programData.isEmpty()) {
        programData = QStringLiteral("C:/ProgramData");
    }
    return QDir::cleanPath(QDir(programData).filePath(QStringLiteral("Byteback/vault.ini")));
#else
    return QStringLiteral("/etc/byteback/vault.ini");
#endif
}

QString HealthVaultService::normalizeCliFolderArgument(const QString& rawArg)
{
    QString s = rawArg.trimmed();
    // Strip surrounding or stray quotes (e.g. Explorer passing `"D:\"` parsed by Win32 CRT as `D:"`).
    while (s.startsWith(QLatin1Char('"'))) s.remove(0, 1);
    while (s.endsWith(QLatin1Char('"'))) s.chop(1);
    s = s.trimmed();
    if (s.isEmpty()) return s;

    // Normalize backslashes on all platforms so Windows Explorer arguments clean consistently.
    s.replace(QLatin1Char('\\'), QLatin1Char('/'));
    s = QDir::cleanPath(s);
    while (s.size() > 1 && s.endsWith(QLatin1Char('/'))) {
        if (s.size() == 3 && s[1] == QLatin1Char(':')) break;
        s.chop(1);
    }
    // Preserve Windows drive root slash even on POSIX where QDir::cleanPath("D:/") returns "D:".
    if (s.size() == 2 && s[0].isLetter() && s[1] == QLatin1Char(':')) {
        s.append(QLatin1Char('/'));
    }
    return s;
}

QString HealthVaultService::findRegisteredRootForPath(const QString& dirPath) const
{
    QString bestRoot;
    qsizetype bestLen = -1;
    for (const QString& registered : vaultFolders_) {
        if (isSameOrSubpath(dirPath, registered)) {
            const QString cr = canonicalComparePath(registered);
            if (cr.size() > bestLen) {
                bestLen = cr.size();
                bestRoot = registered;
            }
        }
    }
    return bestRoot;
}

HealthVaultService::HealthVaultService(QObject* parent,
                                       const QString& customVaultRoot,
                                       bool daemonMode,
                                       bool serviceMode)
    : QObject(parent)
    , customVaultRoot_(customVaultRoot.isEmpty() ? QString() : QDir::cleanPath(customVaultRoot))
    , serviceMode_(serviceMode)
    , vaultStorageDir_(customVaultRoot.isEmpty()
                           ? (serviceMode ? defaultServiceVaultRootPath() : defaultVaultRootPath())
                           : QDir::cleanPath(customVaultRoot))
{
    if (customVaultRoot_.isEmpty()) {
        loadConfig();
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
                tr("Byteback SMART Health Alert"),
                tr("%1 reported %2 (%3 C). Back up data immediately.")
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
        vaultUsedBytes_ = res.totalBytes;
        vaultVersions_ = res.versions;
        pendingBatchCopied_ += res.copied;
        if (res.copied > 0) {
            vaultLastEvent_ = tr("Backed up %1 version(s) at %2")
                                  .arg(res.copied)
                                  .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
        }
        emit vaultChanged();
        if (!pendingVaultDirs_.isEmpty()) {
            const QStringList next = pendingVaultDirs_;
            pendingVaultDirs_.clear();
            if (enqueueSnapshot(next)) {
                return;
            }
        }
        const int totalCopied = pendingBatchCopied_;
        pendingBatchCopied_ = 0;
        emit snapshotFinished(totalCopied);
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

    const bool headless = isOffscreenPlatform();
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
    vaultUsedBytes_ = initial.totalBytes;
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

void HealthVaultService::loadConfig()
{
    auto readFrom = [this](QSettings& settings) {
        if (serviceMode_) {
            const QString storedDir = settings.value(QStringLiteral("recoveryVault/storageDir")).toString().trimmed();
            if (!storedDir.isEmpty()) {
                vaultStorageDir_ = QDir::cleanPath(storedDir);
            }
        }
        smartMonitorEnabled_ = settings.value(QStringLiteral("healthMonitor/enabled"), false).toBool();
        vaultEnabled_ = settings.value(QStringLiteral("recoveryVault/enabled"), false).toBool();
        const int storedVersions = settings.value(QStringLiteral("recoveryVault/maxVersionsPerFile"),
                                                  kDefaultMaxVersionsPerFile).toInt();
        const qint64 storedBytes = settings.value(QStringLiteral("recoveryVault/maxTotalBytes"),
                                                  kDefaultMaxVaultTotalBytes).toLongLong();
        maxVersionsPerFile_ = storedVersions > 0 ? storedVersions : kDefaultMaxVersionsPerFile;
        maxVaultBytes_ = storedBytes > 0 ? storedBytes : kDefaultMaxVaultTotalBytes;

        vaultFolders_.clear();
        const QStringList rawFolders = settings.value(QStringLiteral("recoveryVault/folders")).toStringList();
        for (const QString& f : rawFolders) {
            const QString clean = normalizeCliFolderArgument(f);
            if (!clean.isEmpty() && !pathsOverlap(clean, vaultStorageDir_)) {
                vaultFolders_.append(clean);
            }
        }
    };

    if (serviceMode_) {
        QSettings shared(sharedMachineConfigPath(), QSettings::IniFormat);
        readFrom(shared);
    } else {
        QSettings userSettings;
        readFrom(userSettings);
    }
}

void HealthVaultService::persistConfig() const
{
    if (!customVaultRoot_.isEmpty()) return;

    if (!serviceMode_) {
        QSettings userSettings;
        writeSettingsSnapshot(userSettings,
                              smartMonitorEnabled_,
                              vaultEnabled_,
                              vaultFolders_,
                              vaultStorageDir_,
                              maxVersionsPerFile_,
                              maxVaultBytes_);
    }

    // Best-effort mirror to shared machine config so Session 0 SCM service sees user settings.
    const QString sharedPath = sharedMachineConfigPath();
    const QFileInfo fi(sharedPath);
    if (QDir().mkpath(fi.absolutePath())) {
        const bool canWrite = fi.exists() ? fi.isWritable() : QFileInfo(fi.absolutePath()).isWritable();
        if (canWrite) {
            QSettings shared(sharedPath, QSettings::IniFormat);
            writeSettingsSnapshot(shared,
                                  smartMonitorEnabled_,
                                  vaultEnabled_,
                                  vaultFolders_,
                                  vaultStorageDir_,
                                  maxVersionsPerFile_,
                                  maxVaultBytes_);
        }
    }
}

void HealthVaultService::setSmartMonitorEnabled(bool enabled)
{
    if (smartMonitorEnabled_ == enabled) return;
    smartMonitorEnabled_ = enabled;
    persistConfig();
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
    persistConfig();
    syncWatcher();
    if (enabled) {
        snapshotVaultNow();
    }
    emit vaultChanged();
}

bool HealthVaultService::addVaultFolder(const QString& folderPath)
{
    const QString clean = normalizeCliFolderArgument(folderPath);
    if (clean.isEmpty() || !QFileInfo(clean).isDir()) return false;
    // Canonical self-exclusion guard: never watch the vault itself or an ancestor/descendant of it.
    if (pathsOverlap(clean, vaultStorageDir_)) {
        vaultLastEvent_ = tr("Cannot add Vault storage folder or its parent.");
        emit vaultChanged();
        return false;
    }
    const QString canonNew = canonicalComparePath(clean);
    for (const QString& existing : vaultFolders_) {
        if (canonicalComparePath(existing) == canonNew) {
            return true;
        }
    }
    vaultFolders_.append(clean);
    persistConfig();
    syncWatcher();
    if (vaultEnabled_) {
        enqueueSnapshot({clean});
    }
    emit vaultChanged();
    return true;
}

void HealthVaultService::removeVaultFolder(const QString& folderPath)
{
    const QString clean = normalizeCliFolderArgument(folderPath);
    const QString canonTarget = canonicalComparePath(clean);
    bool removed = false;
    for (int i = vaultFolders_.size() - 1; i >= 0; --i) {
        if (canonicalComparePath(vaultFolders_[i]) == canonTarget ||
            QDir::cleanPath(vaultFolders_[i]).compare(clean, Qt::CaseInsensitive) == 0) {
            vaultFolders_.removeAt(i);
            removed = true;
        }
    }
    if (removed) {
        persistConfig();
        syncWatcher();
        emit vaultChanged();
    }
}

void HealthVaultService::setVaultLimits(int maxVersionsPerFile, qint64 maxTotalBytes)
{
    const int clampedVersions = maxVersionsPerFile > 0 ? maxVersionsPerFile : kDefaultMaxVersionsPerFile;
    const qint64 clampedBytes = maxTotalBytes > 0 ? maxTotalBytes : kDefaultMaxVaultTotalBytes;
    if (maxVersionsPerFile_ == clampedVersions && maxVaultBytes_ == clampedBytes) {
        return;
    }
    maxVersionsPerFile_ = clampedVersions;
    maxVaultBytes_ = clampedBytes;
    persistConfig();
    emit vaultChanged();
}

void HealthVaultService::snapshotVaultNow()
{
    if (vaultFolders_.isEmpty()) return;
    enqueueSnapshot(vaultFolders_);
}

bool HealthVaultService::waitForSnapshot(int timeoutMs)
{
    if (!vaultInFlight_) return true;
    QEventLoop loop;
    bool completed = false;
    QTimer timer;
    timer.setSingleShot(true);
    connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    connect(this, &HealthVaultService::snapshotFinished, &loop, [&completed, &loop](int) {
        completed = true;
        loop.quit();
    });
    timer.start(std::max<int>(1, timeoutMs));
    loop.exec();
    return completed;
}

void HealthVaultService::openVaultFolder()
{
    QDir().mkpath(vaultStorageDir_);
#ifdef _WIN32
    if (serviceMode_ || isOffscreenPlatform()) return;
    const std::wstring nativeDir = QDir::toNativeSeparators(vaultStorageDir_).toStdWString();
    ShellExecuteW(nullptr, L"open", nativeDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
#elif defined(__APPLE__)
    if (serviceMode_ || isOffscreenPlatform()) return;
    QProcess::startDetached(QStringLiteral("open"), {vaultStorageDir_});
#else
    if (serviceMode_ || isOffscreenPlatform()) return;
    QProcess::startDetached(QStringLiteral("xdg-open"), {vaultStorageDir_});
#endif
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
    const LONG rc = RegQueryValueExW(hk, L"BytebackVaultAgent", nullptr, &type, nullptr, &cb);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || cb <= sizeof(wchar_t)) {
        RegCloseKey(hk);
        return false;
    }
    std::wstring val((cb / sizeof(wchar_t)) + 1, L'\0');
    const LONG rc2 = RegQueryValueExW(hk, L"BytebackVaultAgent", nullptr, &type,
                                      reinterpret_cast<BYTE*>(val.data()), &cb);
    RegCloseKey(hk);
    if (rc2 != ERROR_SUCCESS) return false;
    const QString cmd = QString::fromWCharArray(val.c_str());
    return cmd.contains(QStringLiteral("byteback-vault-agent.exe"), Qt::CaseInsensitive) &&
           cmd.contains(QStringLiteral("--vault-daemon"), Qt::CaseInsensitive);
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
        // Always remove legacy elevated byteback-shell.exe Run entry if present.
        RegDeleteValueW(hk, L"BytebackVault");
        if (enabled) {
            // Point ONLY to lightweight non-elevated (asInvoker) byteback-vault-agent.exe!
            const QString agentExe = QDir::toNativeSeparators(resolveVaultAgentExecutable(/*allowShellFallback=*/false));
            const std::wstring cmd = (QStringLiteral("\"%1\" --vault-daemon").arg(agentExe)).toStdWString();
            RegSetValueExW(hk, L"BytebackVaultAgent", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(cmd.c_str()),
                           static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t)));
        } else {
            RegDeleteValueW(hk, L"BytebackVaultAgent");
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
        const QString exe = QDir::toNativeSeparators(resolveVaultAgentExecutable(/*allowShellFallback=*/true));
        const QString iconExe = QDir::toNativeSeparators(resolveShellIconExecutable(exe));
        const std::wstring label = tr("Protect with Byteback Recovery Vault").toStdWString();
        const std::wstring icon = (QStringLiteral("\"%1\",0").arg(iconExe)).toStdWString();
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
    if (!isSameOrSubpath(versionPath, vaultStorageDir_) ||
        canonicalComparePath(versionPath) == canonicalComparePath(vaultStorageDir_)) {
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

bool HealthVaultService::enqueueSnapshot(const QStringList& dirs)
{
    if (shuttingDown_.load() || dirs.isEmpty()) return false;
    if (vaultInFlight_) {
        for (const QString& d : dirs) {
            if (!pendingVaultDirs_.contains(d, Qt::CaseInsensitive)) pendingVaultDirs_.append(d);
        }
        return true;
    }

    std::vector<std::pair<QString, QString>> tasks;
    tasks.reserve(static_cast<size_t>(dirs.size()));
    for (const QString& dir : dirs) {
        const QString regRoot = findRegisteredRootForPath(dir);
        if (!regRoot.isEmpty()) {
            tasks.emplace_back(dir, regRoot);
        }
    }
    if (tasks.empty()) return false;

    vaultInFlight_ = true;
    const QString vaultRoot = vaultStorageDir_;
    const int maxVersions = maxVersionsPerFile_;
    const qint64 maxBytes = maxVaultBytes_;
    vaultFuture_ = QtConcurrent::run([this, tasks = std::move(tasks), vaultRoot, maxVersions, maxBytes]() -> VaultRunResult {
        int copied = 0;
        for (const auto& [scanDir, regRoot] : tasks) {
            if (shuttingDown_.load()) break;
            copied += snapshotDirectoryImmutable(scanDir, regRoot, vaultRoot, maxVersions, shuttingDown_);
        }
        if (!shuttingDown_.load()) {
            pruneVaultToQuota(vaultRoot, maxVersions, maxBytes, shuttingDown_);
        }
        return scanVaultIndex(vaultRoot, copied);
    });
    vaultWatcher_.setFuture(vaultFuture_);
    return true;
}

int HealthVaultService::snapshotDirectoryImmutable(const QString& scanDir,
                                                   const QString& registeredRoot,
                                                   const QString& vaultRoot,
                                                   int maxVersionsPerFile,
                                                   const std::atomic<bool>& cancelFlag)
{
    const QString effectiveRoot = registeredRoot.isEmpty() ? scanDir : registeredRoot;
    if (!QDir(scanDir).exists() || !QDir(effectiveRoot).exists()) return 0;
    if (pathsOverlap(scanDir, vaultRoot) || pathsOverlap(effectiveRoot, vaultRoot)) return 0;

    const QString tag = folderTag(effectiveRoot);
    const QString dstTagRoot = QDir(vaultRoot).filePath(tag);
    QDir().mkpath(dstTagRoot);

    const QString canonRoot = QFileInfo(effectiveRoot).canonicalFilePath();
    const QDir regDir(canonRoot.isEmpty() ? QDir::cleanPath(QFileInfo(effectiveRoot).absoluteFilePath()) : canonRoot);

    int copied = 0;
    QDirIterator it(scanDir, QDir::Files | QDir::Readable | QDir::NoSymLinks, QDirIterator::Subdirectories);
    while (it.hasNext() && !cancelFlag.load()) {
        it.next();
        const QFileInfo fi = it.fileInfo();
        if (fi.size() <= 0 || fi.size() > kMaxVaultFileBytes) continue;
        if (pathsOverlap(fi.absolutePath(), vaultRoot)) continue;

        const QString canonFile = fi.canonicalFilePath();
        const QString fileAbs = canonFile.isEmpty() ? QDir::cleanPath(fi.absoluteFilePath()) : canonFile;
        const QString relPath = regDir.relativeFilePath(fileAbs);
        if (relPath.isEmpty() || relPath.startsWith(QStringLiteral("..")) || QFileInfo(relPath).isAbsolute()) {
            continue;
        }

        const QString versionBucket = QDir(dstTagRoot).filePath(relPath + QStringLiteral(".v"));
        QDir().mkpath(versionBucket);

        // Deduplicate ONLY against the latest immutable version using SHA-256 content hash
        // so modifying/encrypting a file preserves every prior healthy version intact.
        const QByteArray srcHash = fileSha256(fi.absoluteFilePath());
        if (srcHash.isEmpty()) continue;

        QDir bucketDir(versionBucket);
        const QFileInfoList existing = bucketDir.entryInfoList(QDir::Files, QDir::Name | QDir::Reversed);
        if (!existing.isEmpty()) {
            const QFileInfo& latest = existing.first();
            if (latest.size() == fi.size() && fileSha256(latest.absoluteFilePath()) == srcHash) {
                if (existing.size() > maxVersionsPerFile) {
                    pruneBucketToLimit(bucketDir, maxVersionsPerFile);
                }
                continue;
            }
        }

        // Guarantee strictly monotonic UTC timestamp names even when multiple versions
        // are captured within the same millisecond.
        QDateTime nowUtc = QDateTime::currentDateTimeUtc();
        if (!existing.isEmpty()) {
            const QString latestName = existing.first().fileName();
            if (latestName.size() > 20 && latestName[8] == QLatin1Char('_') &&
                latestName[15] == QLatin1Char('_') && latestName[19] == QLatin1Char('_')) {
                const QDateTime parsed = QDateTime::fromString(
                    latestName.left(19), QStringLiteral("yyyyMMdd_HHmmss_zzz"));
                if (parsed.isValid()) {
                    const QDateTime latestUtc(parsed.date(), parsed.time(), QTimeZone::utc());
                    if (nowUtc <= latestUtc) {
                        nowUtc = latestUtc.addMSecs(1);
                    }
                }
            }
        }

        QString dstPath;
        for (int attempt = 0; attempt < 1000; ++attempt) {
            const QString stamp = nowUtc.toString(QStringLiteral("yyyyMMdd_HHmmss_zzz"));
            dstPath = bucketDir.filePath(stamp + QLatin1Char('_') + fi.fileName());
            if (!QFileInfo::exists(dstPath)) break;
            nowUtc = nowUtc.addMSecs(1);
        }

        if (!dstPath.isEmpty() && QFile::copy(fi.absoluteFilePath(), dstPath)) {
            ++copied;
            pruneBucketToLimit(bucketDir, maxVersionsPerFile);
        }
    }
    return copied;
}

void HealthVaultService::pruneVaultToQuota(const QString& vaultRoot,
                                           int maxVersionsPerFile,
                                           qint64 maxTotalBytes,
                                           const std::atomic<bool>& cancelFlag)
{
    if (!QDir(vaultRoot).exists() || cancelFlag.load()) return;

    QHash<QString, QFileInfoList> buckets;
    {
        QDirIterator it(vaultRoot, QDir::Files, QDirIterator::Subdirectories);
        while (it.hasNext() && !cancelFlag.load()) {
            it.next();
            const QFileInfo fi = it.fileInfo();
            buckets[fi.absolutePath()].append(fi);
        }
    }
    if (cancelFlag.load()) return;

    struct VersionEntry {
        QString path;
        QString sortKey;
        qint64 mtimeMs = 0;
        qint64 size = 0;
    };

    qint64 totalBytes = 0;
    std::vector<VersionEntry> nonLatest;
    std::vector<VersionEntry> latestOnly;

    for (auto it = buckets.begin(); it != buckets.end(); ++it) {
        QFileInfoList& list = it.value();
        // Sort newest-first by leading UTC timestamp filename.
        std::sort(list.begin(), list.end(), [](const QFileInfo& a, const QFileInfo& b) {
            return a.fileName() > b.fileName();
        });
        while (maxVersionsPerFile > 0 && list.size() > maxVersionsPerFile) {
            QFile::remove(list.back().absoluteFilePath());
            list.pop_back();
        }
        for (qsizetype i = 0; i < list.size(); ++i) {
            const QFileInfo& fi = list[i];
            const qint64 sz = fi.size();
            totalBytes += sz;
            VersionEntry entry;
            entry.path = fi.absoluteFilePath();
            entry.sortKey = fi.fileName().left(19);
            entry.mtimeMs = fi.lastModified().toMSecsSinceEpoch();
            entry.size = sz;
            if (i == 0) {
                latestOnly.push_back(std::move(entry));
            } else {
                nonLatest.push_back(std::move(entry));
            }
        }
    }

    auto oldestFirst = [](const VersionEntry& a, const VersionEntry& b) {
        if (a.sortKey != b.sortKey) return a.sortKey < b.sortKey;
        if (a.mtimeMs != b.mtimeMs) return a.mtimeMs < b.mtimeMs;
        return a.path < b.path;
    };

    if (maxTotalBytes > 0 && totalBytes > maxTotalBytes) {
        std::sort(nonLatest.begin(), nonLatest.end(), oldestFirst);
        for (const VersionEntry& e : nonLatest) {
            if (cancelFlag.load() || totalBytes <= maxTotalBytes) break;
            if (QFile::remove(e.path)) {
                totalBytes -= e.size;
            }
        }

        const qint64 hardCap = (maxTotalBytes > (std::numeric_limits<qint64>::max() / 2))
            ? std::numeric_limits<qint64>::max()
            : (maxTotalBytes * 2);
        if (totalBytes > hardCap) {
            std::sort(latestOnly.begin(), latestOnly.end(), oldestFirst);
            for (const VersionEntry& e : latestOnly) {
                if (cancelFlag.load() || totalBytes <= maxTotalBytes) break;
                if (QFile::remove(e.path)) {
                    totalBytes -= e.size;
                }
            }
        }
    }

    // Remove empty subdirectories bottom-up (never removing vaultRoot itself).
    QStringList subdirs;
    {
        QDirIterator it(vaultRoot, QDir::Dirs | QDir::NoDotAndDotDot, QDirIterator::Subdirectories);
        while (it.hasNext() && !cancelFlag.load()) {
            subdirs.append(it.next());
        }
    }
    std::sort(subdirs.begin(), subdirs.end(), [](const QString& a, const QString& b) {
        return a.size() > b.size();
    });
    for (const QString& dirPath : subdirs) {
        if (cancelFlag.load()) break;
        QDir().rmdir(dirPath);
    }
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
        res.totalBytes += static_cast<qint64>(fi.size());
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
    if (serviceMode_ || isOffscreenPlatform()) {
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
    wcsncpy_s(nid.szTip, tr("Byteback Health Monitor").toStdWString().c_str(), _TRUNCATE);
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
