#ifndef BYTEBACK_HEALTH_VAULT_SERVICE_H
#define BYTEBACK_HEALTH_VAULT_SERVICE_H

#include <QFileSystemWatcher>
#include <QFuture>
#include <QFutureWatcher>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVariantList>

#include <atomic>

namespace byteback::shell {

// Opt-in background SMART health monitor + immutable versioned Recovery Vault.
// Uses deterministic SHA-256 folder tagging, recursive subdirectory watch,
// off-GUI-thread snapshotting, canonical self-exclusion, and a real Win32
// message-only HWND for timed desktop balloon alerts.
class HealthVaultService : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool smartMonitorEnabled READ smartMonitorEnabled WRITE setSmartMonitorEnabled NOTIFY smartChanged)
    Q_PROPERTY(QVariantList driveAlerts READ driveAlerts NOTIFY smartChanged)
    Q_PROPERTY(QString lastSmartCheck READ lastSmartCheck NOTIFY smartChanged)
    Q_PROPERTY(bool vaultEnabled READ vaultEnabled WRITE setVaultEnabled NOTIFY vaultChanged)
    Q_PROPERTY(QStringList vaultFolders READ vaultFolders NOTIFY vaultChanged)
    Q_PROPERTY(QString vaultStorageDir READ vaultStorageDir CONSTANT)
    Q_PROPERTY(int vaultFileCount READ vaultFileCount NOTIFY vaultChanged)
    Q_PROPERTY(qint64 vaultUsedBytes READ vaultUsedBytes NOTIFY vaultChanged)
    Q_PROPERTY(int maxVersionsPerFile READ maxVersionsPerFile NOTIFY vaultChanged)
    Q_PROPERTY(qint64 maxVaultBytes READ maxVaultBytes NOTIFY vaultChanged)
    Q_PROPERTY(QString vaultLastEvent READ vaultLastEvent NOTIFY vaultChanged)
    Q_PROPERTY(QVariantList vaultVersions READ vaultVersions NOTIFY vaultChanged)
    Q_PROPERTY(bool runAtLogin READ runAtLogin WRITE setRunAtLogin NOTIFY vaultChanged)
    Q_PROPERTY(bool explorerContextMenu READ explorerContextMenu WRITE setExplorerContextMenu NOTIFY vaultChanged)

public:
    static constexpr int kDefaultMaxVersionsPerFile = 10;
    static constexpr qint64 kDefaultMaxVaultTotalBytes = 2LL * 1024 * 1024 * 1024; // 2 GiB

    explicit HealthVaultService(QObject* parent = nullptr,
                                const QString& customVaultRoot = QString(),
                                bool daemonMode = false,
                                bool serviceMode = false);
    ~HealthVaultService() override;

    bool smartMonitorEnabled() const { return smartMonitorEnabled_; }
    void setSmartMonitorEnabled(bool enabled);
    QVariantList driveAlerts() const { return driveAlerts_; }
    QString lastSmartCheck() const { return lastSmartCheck_; }

    bool vaultEnabled() const { return vaultEnabled_; }
    void setVaultEnabled(bool enabled);
    QStringList vaultFolders() const { return vaultFolders_; }
    QString vaultStorageDir() const { return vaultStorageDir_; }
    int vaultFileCount() const { return vaultFileCount_; }
    qint64 vaultUsedBytes() const { return vaultUsedBytes_; }
    int maxVersionsPerFile() const { return maxVersionsPerFile_; }
    qint64 maxVaultBytes() const { return maxVaultBytes_; }
    QString vaultLastEvent() const { return vaultLastEvent_; }
    QVariantList vaultVersions() const { return vaultVersions_; }
    bool isSnapshotInFlight() const { return vaultInFlight_; }
    bool runAtLogin() const;
    void setRunAtLogin(bool enabled);
    bool explorerContextMenu() const;
    void setExplorerContextMenu(bool enabled);

    // Deterministic 16-hex-char SHA-256 folder tag (stable across process restarts).
    static QString folderTag(const QString& folderPath);
    // Machine-wide shared configuration file so Session 0 SCM service mirrors user vault settings.
    static QString sharedMachineConfigPath();
    // Normalizes CLI / Explorer folder arguments (strips stray quotes and trailing slashes, preserves drive roots).
    static QString normalizeCliFolderArgument(const QString& rawArg);

    // Finds the registered root folder in vaultFolders_ equal to or an ancestor of dirPath.
    QString findRegisteredRootForPath(const QString& dirPath) const;

    Q_INVOKABLE void checkSmartNow();
    Q_INVOKABLE bool addVaultFolder(const QString& folderPath);
    Q_INVOKABLE void removeVaultFolder(const QString& folderPath);
    Q_INVOKABLE void setVaultLimits(int maxVersionsPerFile, qint64 maxTotalBytes);
    Q_INVOKABLE void snapshotVaultNow();
    Q_INVOKABLE bool waitForSnapshot(int timeoutMs = 15000);
    Q_INVOKABLE void openVaultFolder();
    Q_INVOKABLE QVariantList listVaultVersions(const QString& folderPath = QString()) const;
    Q_INVOKABLE bool restoreVaultVersion(const QString& versionPath, const QString& destDir);

signals:
    void smartChanged();
    void vaultChanged();
    void snapshotFinished(int copied);

private:
    struct VaultRunResult {
        int copied = 0;
        int totalFiles = 0;
        qint64 totalBytes = 0;
        QVariantList versions;
    };

    void loadConfig();
    void persistConfig() const;
    void syncWatcher();
    bool enqueueSnapshot(const QStringList& dirs);
    static int snapshotDirectoryImmutable(const QString& scanDir,
                                          const QString& registeredRoot,
                                          const QString& vaultRoot,
                                          int maxVersionsPerFile,
                                          const std::atomic<bool>& cancelFlag);
    static void pruneVaultToQuota(const QString& vaultRoot,
                                  int maxVersionsPerFile,
                                  qint64 maxTotalBytes,
                                  const std::atomic<bool>& cancelFlag);
    static VaultRunResult scanVaultIndex(const QString& vaultRoot, int copied);
    void notifyDesktop(const QString& title, const QString& message);
    void clearTrayNotification();

    QString customVaultRoot_;
    bool serviceMode_ = false;

    bool smartMonitorEnabled_ = false;
    QVariantList driveAlerts_;
    QString lastSmartCheck_;
    QTimer smartTimer_;
    QFuture<QVariantList> smartFuture_;
    QFutureWatcher<QVariantList> smartWatcher_;
    bool smartInFlight_ = false;

    bool vaultEnabled_ = false;
    QStringList vaultFolders_;
    QString vaultStorageDir_;
    int vaultFileCount_ = 0;
    qint64 vaultUsedBytes_ = 0;
    int maxVersionsPerFile_ = kDefaultMaxVersionsPerFile;
    qint64 maxVaultBytes_ = kDefaultMaxVaultTotalBytes;
    QString vaultLastEvent_;
    QVariantList vaultVersions_;
    QFileSystemWatcher watcher_;
    QFuture<VaultRunResult> vaultFuture_;
    QFutureWatcher<VaultRunResult> vaultWatcher_;
    bool vaultInFlight_ = false;
    int pendingBatchCopied_ = 0;
    QStringList pendingVaultDirs_;
    std::atomic<bool> shuttingDown_{false};

#ifdef _WIN32
    void* trayHwnd_ = nullptr; // HWND (message-only window)
    bool trayAdded_ = false;
    QTimer trayDismissTimer_;
#endif
};

} // namespace byteback::shell

#endif // BYTEBACK_HEALTH_VAULT_SERVICE_H
