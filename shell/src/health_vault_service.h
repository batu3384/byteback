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
    Q_PROPERTY(QString vaultLastEvent READ vaultLastEvent NOTIFY vaultChanged)
    Q_PROPERTY(QVariantList vaultVersions READ vaultVersions NOTIFY vaultChanged)
    Q_PROPERTY(bool runAtLogin READ runAtLogin WRITE setRunAtLogin NOTIFY vaultChanged)
    Q_PROPERTY(bool explorerContextMenu READ explorerContextMenu WRITE setExplorerContextMenu NOTIFY vaultChanged)

public:
    explicit HealthVaultService(QObject* parent = nullptr,
                                const QString& customVaultRoot = QString(),
                                bool daemonMode = false);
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
    QString vaultLastEvent() const { return vaultLastEvent_; }
    QVariantList vaultVersions() const { return vaultVersions_; }
    bool runAtLogin() const;
    void setRunAtLogin(bool enabled);
    bool explorerContextMenu() const;
    void setExplorerContextMenu(bool enabled);

    // Deterministic 16-hex-char SHA-256 folder tag (stable across process restarts).
    static QString folderTag(const QString& folderPath);

    Q_INVOKABLE void checkSmartNow();
    Q_INVOKABLE bool addVaultFolder(const QString& folderPath);
    Q_INVOKABLE void removeVaultFolder(const QString& folderPath);
    Q_INVOKABLE void snapshotVaultNow();
    Q_INVOKABLE void openVaultFolder();
    Q_INVOKABLE QVariantList listVaultVersions(const QString& folderPath = QString()) const;
    Q_INVOKABLE bool restoreVaultVersion(const QString& versionPath, const QString& destDir);

signals:
    void smartChanged();
    void vaultChanged();

private:
    struct VaultRunResult {
        int copied = 0;
        int totalFiles = 0;
        QVariantList versions;
    };

    void syncWatcher();
    void enqueueSnapshot(const QStringList& dirs);
    static int snapshotDirectoryImmutable(const QString& dirPath, const QString& vaultRoot,
                                          const std::atomic<bool>& cancelFlag);
    static VaultRunResult scanVaultIndex(const QString& vaultRoot, int copied);
    void notifyDesktop(const QString& title, const QString& message);
    void clearTrayNotification();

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
    QString vaultLastEvent_;
    QVariantList vaultVersions_;
    QFileSystemWatcher watcher_;
    QFuture<VaultRunResult> vaultFuture_;
    QFutureWatcher<VaultRunResult> vaultWatcher_;
    bool vaultInFlight_ = false;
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
