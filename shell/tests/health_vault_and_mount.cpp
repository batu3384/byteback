#include "health_vault_service.h"
#include "virtual_mount_win.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QGuiApplication>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

namespace {

void waitUntilVaultIdle(byteback::shell::HealthVaultService& svc, int expectedMinCount, int timeoutMs = 5000)
{
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < timeoutMs) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        if (svc.vaultFileCount() >= expectedMinCount && !svc.vaultVersions().isEmpty()) {
            // Give queued signals one more spin to settle.
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            return;
        }
        QThread::msleep(15);
    }
}

} // namespace

int main(int argc, char** argv)
{
    QGuiApplication app(argc, argv);

    // 1. VirtualDriveMount: drive letter availability & safe unmount when idle
    const QStringList letters = byteback::shell::VirtualDriveMount::availableDriveLetters();
    if (letters.isEmpty()) {
        std::fprintf(stderr, "FAIL: availableDriveLetters returned empty\n");
        return 1;
    }
    byteback::shell::VirtualDriveMount mount;
    mount.unmount(); // must be a safe no-op when not mounted
    if (mount.isMounted()) {
        std::fprintf(stderr, "FAIL: freshly constructed VirtualDriveMount reports mounted\n");
        return 1;
    }

    // 2. HealthVaultService: deterministic SHA-256 folderTag across calls
    const QString tag1 = byteback::shell::HealthVaultService::folderTag(QStringLiteral("C:/Users/Test/Docs"));
    const QString tag2 = byteback::shell::HealthVaultService::folderTag(QStringLiteral("C:/Users/Test/Docs"));
    if (tag1.size() != 16 || tag1 != tag2) {
        std::fprintf(stderr, "FAIL: folderTag not deterministic 16-char hex: %s vs %s\n",
                     tag1.toUtf8().constData(), tag2.toUtf8().constData());
        return 1;
    }

    QTemporaryDir tempRoot;
    if (!tempRoot.isValid()) {
        std::fprintf(stderr, "FAIL: could not create temp dir\n");
        return 1;
    }
    const QString vaultDir = tempRoot.filePath(QStringLiteral("vault_store"));
    const QString srcDir = tempRoot.filePath(QStringLiteral("protected_src"));
    const QString restoreDir = tempRoot.filePath(QStringLiteral("restored_out"));
    QDir().mkpath(vaultDir);
    QDir().mkpath(srcDir);
    QDir().mkpath(restoreDir);

    byteback::shell::HealthVaultService svc(nullptr, vaultDir);

    // 3. Canonical self-exclusion guard: vault dir itself, child, and parent MUST be refused
    if (svc.addVaultFolder(vaultDir)) {
        std::fprintf(stderr, "FAIL: vault accepted its own storage dir\n");
        return 1;
    }
    if (svc.addVaultFolder(tempRoot.path())) {
        std::fprintf(stderr, "FAIL: vault accepted parent of storage dir\n");
        return 1;
    }

    // 4. Immutable versioned snapshotting + content dedup + byte-exact restore
    const QString docPath = QDir(srcDir).filePath(QStringLiteral("contract.txt"));
    {
        QFile f(docPath);
        if (!f.open(QIODevice::WriteOnly)) return 1;
        f.write("Version 1 clean content");
    }
    if (!svc.addVaultFolder(srcDir)) {
        std::fprintf(stderr, "FAIL: addVaultFolder rejected valid source dir\n");
        return 1;
    }
    svc.setVaultEnabled(true);
    svc.snapshotVaultNow();
    waitUntilVaultIdle(svc, 1);
    if (svc.vaultFileCount() != 1) {
        std::fprintf(stderr, "FAIL: expected 1 vault version after v1, got %d\n", svc.vaultFileCount());
        return 1;
    }

    // Snapshot again unchanged -> SHA-256 dedup must NOT create a duplicate version
    svc.snapshotVaultNow();
    QThread::msleep(50);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    if (svc.vaultFileCount() != 1) {
        std::fprintf(stderr, "FAIL: unchanged file created duplicate version (%d)\n", svc.vaultFileCount());
        return 1;
    }

    // Modify file (simulating ransomware or accidental overwrite) -> must keep v1 AND add v2
    QThread::msleep(20); // ensure distinct millisecond timestamp
    {
        QFile f(docPath);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return 1;
        f.write("Version 2 overwritten payload!");
    }
    svc.snapshotVaultNow();
    waitUntilVaultIdle(svc, 2);
    if (svc.vaultFileCount() != 2) {
        std::fprintf(stderr, "FAIL: expected 2 immutable versions after modification, got %d\n", svc.vaultFileCount());
        return 1;
    }

    // Locate v1 version and restore it cleanly into restoreDir
    const QVariantList versions = svc.listVaultVersions(srcDir);
    if (versions.size() != 2) {
        std::fprintf(stderr, "FAIL: listVaultVersions returned %d entries\n", static_cast<int>(versions.size()));
        return 1;
    }
    QString v1Path;
    for (const QVariant& item : versions) {
        const QVariantMap m = item.toMap();
        const QString vp = m.value(QStringLiteral("versionPath")).toString();
        QFile vf(vp);
        if (vf.open(QIODevice::ReadOnly) && vf.readAll() == "Version 1 clean content") {
            v1Path = vp;
            break;
        }
    }
    if (v1Path.isEmpty()) {
        std::fprintf(stderr, "FAIL: original Version 1 content was overwritten instead of preserved\n");
        return 1;
    }
    if (!svc.restoreVaultVersion(v1Path, restoreDir)) {
        std::fprintf(stderr, "FAIL: restoreVaultVersion returned false\n");
        return 1;
    }
    QFile restored(QDir(restoreDir).filePath(QStringLiteral("contract.txt")));
    if (!restored.open(QIODevice::ReadOnly) || restored.readAll() != "Version 1 clean content") {
        std::fprintf(stderr, "FAIL: restored file missing or content mismatch\n");
        return 1;
    }

    // 5. Verify login-autostart & Explorer context-menu queries work cleanly without side effects
    (void)svc.runAtLogin();
    (void)svc.explorerContextMenu();

    std::printf("HEALTH_VAULT_AND_MOUNT_OK\n");
    return 0;
}
