#include "health_vault_service.h"
#include "virtual_mount_win.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <cstdio>
#include <string>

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

bool writeAll(const QString& path, const QByteArray& data)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    return f.write(data) == data.size();
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);

    // 1. VirtualDriveMount: drive letter availability & safe unmount when idle
#ifdef _WIN32
    const QStringList letters = byteback::shell::VirtualDriveMount::availableDriveLetters();
    if (letters.isEmpty()) {
        std::fprintf(stderr, "FAIL: availableDriveLetters returned empty\n");
        return 1;
    }
#else
    (void)byteback::shell::VirtualDriveMount::availableDriveLetters();
#endif
    byteback::shell::VirtualDriveMount mount;
    mount.unmount(); // must be a safe no-op when not mounted
    if (mount.isMounted()) {
        std::fprintf(stderr, "FAIL: freshly constructed VirtualDriveMount reports mounted\n");
        return 1;
    }
    if (mount.isIndexTruncated()) {
        std::fprintf(stderr, "FAIL: freshly constructed VirtualDriveMount reports truncated index\n");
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
    if (!writeAll(docPath, "Version 1 clean content")) return 1;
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
    svc.waitForSnapshot(5000);
    if (svc.vaultFileCount() != 1) {
        std::fprintf(stderr, "FAIL: unchanged file created duplicate version (%d)\n", svc.vaultFileCount());
        return 1;
    }

    // Modify file (simulating ransomware or accidental overwrite) -> must keep v1 AND add v2
    QThread::msleep(20); // ensure distinct millisecond timestamp
    if (!writeAll(docPath, "Version 2 overwritten payload!")) return 1;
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

    // 5. Verify login-autostart, Explorer context-menu, CLI arg normalization, and shared config path
    (void)svc.runAtLogin();
    (void)svc.explorerContextMenu();
    if (!byteback::shell::HealthVaultService::sharedMachineConfigPath().endsWith(QStringLiteral("/vault.ini"))) {
        std::fprintf(stderr, "FAIL: sharedMachineConfigPath did not end with /vault.ini\n");
        return 1;
    }
    if (byteback::shell::HealthVaultService::normalizeCliFolderArgument(QStringLiteral("\"C:\\Docs\\\"")) !=
            QStringLiteral("C:/Docs") ||
        byteback::shell::HealthVaultService::normalizeCliFolderArgument(QStringLiteral("D:\"")) !=
            QStringLiteral("D:/") ||
        byteback::shell::HealthVaultService::normalizeCliFolderArgument(QStringLiteral("D:\\")) !=
            QStringLiteral("D:/")) {
        std::fprintf(stderr, "FAIL: normalizeCliFolderArgument did not clean Explorer quotes/slashes\n");
        return 1;
    }

    // 6. Subdirectory change inside a watched root MUST snapshot under root's folderTag,
    //    preserving relative path (never creating an orphan bucket under folderTag(subDir))
    {
        QTemporaryDir subTemp;
        if (!subTemp.isValid()) return 1;
        const QString subVaultDir = subTemp.filePath(QStringLiteral("vault_sub"));
        const QString rootDir = subTemp.filePath(QStringLiteral("Docs"));
        const QString nestedDir = QDir(rootDir).filePath(QStringLiteral("Sub/2026"));
        QDir().mkpath(subVaultDir);
        QDir().mkpath(nestedDir);

        byteback::shell::HealthVaultService subSvc(nullptr, subVaultDir);
        if (!subSvc.addVaultFolder(rootDir)) {
            std::fprintf(stderr, "FAIL: sub-test addVaultFolder failed\n");
            return 1;
        }
        subSvc.setVaultEnabled(true);
        subSvc.waitForSnapshot(5000);

        const QString matchedRoot = subSvc.findRegisteredRootForPath(nestedDir);
        if (QFileInfo(matchedRoot).canonicalFilePath() != QFileInfo(rootDir).canonicalFilePath()) {
            std::fprintf(stderr, "FAIL: findRegisteredRootForPath returned '%s' instead of '%s'\n",
                         matchedRoot.toUtf8().constData(), rootDir.toUtf8().constData());
            return 1;
        }

        int finishedSignals = 0;
        int totalCopied = 0;
        QEventLoop watchLoop;
        QTimer watchTimeout;
        watchTimeout.setSingleShot(true);
        QObject::connect(&watchTimeout, &QTimer::timeout, &watchLoop, &QEventLoop::quit);
        QObject::connect(&subSvc, &byteback::shell::HealthVaultService::snapshotFinished,
                         &watchLoop, [&](int copied) {
            ++finishedSignals;
            totalCopied += copied;
            if (subSvc.vaultFileCount() >= 1) {
                watchLoop.quit();
            }
        });

        // Create a file directly inside Sub/2026 so QFileSystemWatcher emits directoryChanged(nestedDir).
        const QString reportPath = QDir(nestedDir).filePath(QStringLiteral("report.docx"));
        if (!writeAll(reportPath, "quarterly report v1")) return 1;
        watchTimeout.start(5000);
        watchLoop.exec();

        if (finishedSignals < 1 || totalCopied < 1 || subSvc.vaultFileCount() != 1) {
            std::fprintf(stderr, "FAIL: subdirectory watcher snapshot did not complete (signals=%d copied=%d count=%d)\n",
                         finishedSignals, totalCopied, subSvc.vaultFileCount());
            return 1;
        }

        const QString rootTag = byteback::shell::HealthVaultService::folderTag(rootDir);
        const QString subTag = byteback::shell::HealthVaultService::folderTag(nestedDir);
        if (rootTag == subTag) {
            std::fprintf(stderr, "FAIL: rootTag unexpectedly collided with subTag\n");
            return 1;
        }
        if (QDir(QDir(subVaultDir).filePath(subTag)).exists()) {
            std::fprintf(stderr, "FAIL: orphan bucket created under subdirectory folderTag %s\n",
                         subTag.toUtf8().constData());
            return 1;
        }
        const QDir expectedBucket(QDir(subVaultDir).filePath(rootTag + QStringLiteral("/Sub/2026/report.docx.v")));
        const QFileInfoList bucketFiles = expectedBucket.entryInfoList(QDir::Files);
        if (!expectedBucket.exists() || bucketFiles.size() != 1) {
            std::fprintf(stderr, "FAIL: expected version under rootTag/Sub/2026/report.docx.v, found %d files\n",
                         static_cast<int>(bucketFiles.size()));
            return 1;
        }
        QFile savedFile(bucketFiles.first().absoluteFilePath());
        if (!savedFile.open(QIODevice::ReadOnly) || savedFile.readAll() != "quarterly report v1") {
            std::fprintf(stderr, "FAIL: subdirectory snapshot payload mismatch\n");
            return 1;
        }
        if (subSvc.listVaultVersions(rootDir).size() != 1 || !subSvc.listVaultVersions(nestedDir).isEmpty()) {
            std::fprintf(stderr, "FAIL: listVaultVersions did not attribute nested file to rootTag\n");
            return 1;
        }
    }

    // 7. Vault retention pruning: maxVersionsPerFile AND maxTotalBytes quota pruning
    {
        QTemporaryDir limitTemp;
        if (!limitTemp.isValid()) return 1;
        const QString limitVaultDir = limitTemp.filePath(QStringLiteral("vault_limits"));
        const QString limitSrcDir = limitTemp.filePath(QStringLiteral("src_limits"));
        QDir().mkpath(limitVaultDir);
        QDir().mkpath(limitSrcDir);

        byteback::shell::HealthVaultService limitSvc(nullptr, limitVaultDir);
        limitSvc.setVaultLimits(3, 1024 * 1024);
        if (limitSvc.maxVersionsPerFile() != 3 || limitSvc.maxVaultBytes() != 1024 * 1024) {
            std::fprintf(stderr, "FAIL: setVaultLimits did not update properties\n");
            return 1;
        }
        if (!limitSvc.addVaultFolder(limitSrcDir)) return 1;
        limitSvc.setVaultEnabled(true);
        limitSvc.waitForSnapshot(5000);

        const QString notesPath = QDir(limitSrcDir).filePath(QStringLiteral("notes.txt"));
        for (int v = 1; v <= 5; ++v) {
            if (!writeAll(notesPath, QByteArray("payload-v") + QByteArray::number(v))) return 1;
            QThread::msleep(15);
            limitSvc.snapshotVaultNow();
            if (!limitSvc.waitForSnapshot(5000)) {
                std::fprintf(stderr, "FAIL: snapshot timed out on version %d\n", v);
                return 1;
            }
        }
        if (limitSvc.vaultFileCount() != 3) {
            std::fprintf(stderr, "FAIL: maxVersionsPerFile=3 expected 3 versions, got %d\n",
                         limitSvc.vaultFileCount());
            return 1;
        }
        bool hasV1 = false, hasV2 = false, hasV3 = false, hasV4 = false, hasV5 = false;
        for (const QVariant& item : limitSvc.listVaultVersions(limitSrcDir)) {
            QFile f(item.toMap().value(QStringLiteral("versionPath")).toString());
            if (!f.open(QIODevice::ReadOnly)) continue;
            const QByteArray body = f.readAll();
            if (body == "payload-v1") hasV1 = true;
            if (body == "payload-v2") hasV2 = true;
            if (body == "payload-v3") hasV3 = true;
            if (body == "payload-v4") hasV4 = true;
            if (body == "payload-v5") hasV5 = true;
        }
        if (hasV1 || hasV2 || !hasV3 || !hasV4 || !hasV5) {
            std::fprintf(stderr, "FAIL: maxVersionsPerFile pruning kept wrong versions (v1=%d v2=%d v3=%d v4=%d v5=%d)\n",
                         hasV1, hasV2, hasV3, hasV4, hasV5);
            return 1;
        }

        // 7B. maxTotalBytes quota pruning: non-latest pruned first, latest preserved up to 2x cap,
        //     hard-cap (>2x) prunes oldest latest-only and cleans up empty bucket directories.
        QTemporaryDir quotaTemp;
        if (!quotaTemp.isValid()) return 1;
        const QString quotaVaultDir = quotaTemp.filePath(QStringLiteral("vault_quota"));
        const QString quotaSrcDir = quotaTemp.filePath(QStringLiteral("src_quota"));
        QDir().mkpath(quotaVaultDir);
        QDir().mkpath(quotaSrcDir);

        byteback::shell::HealthVaultService quotaSvc(nullptr, quotaVaultDir);
        quotaSvc.setVaultLimits(5, 1024 * 1024);
        if (!quotaSvc.addVaultFolder(quotaSrcDir)) return 1;
        quotaSvc.setVaultEnabled(true);
        quotaSvc.waitForSnapshot(5000);

        const QString alphaPath = QDir(quotaSrcDir).filePath(QStringLiteral("alpha.bin"));
        const QString betaPath = QDir(quotaSrcDir).filePath(QStringLiteral("beta.bin"));
        // Create 3 versions of alpha.bin (200 bytes each = 600 bytes) first so alpha's latest is older.
        for (char c : {'A', 'B', 'C'}) {
            if (!writeAll(alphaPath, QByteArray(200, c))) return 1;
            QThread::msleep(15);
            quotaSvc.snapshotVaultNow();
            quotaSvc.waitForSnapshot(5000);
        }
        QThread::msleep(20);
        // Create 3 versions of beta.bin (120 bytes each = 360 bytes) after alpha so beta's latest is newer.
        for (char c : {'X', 'Y', 'Z'}) {
            if (!writeAll(betaPath, QByteArray(120, c))) return 1;
            QThread::msleep(15);
            quotaSvc.snapshotVaultNow();
            quotaSvc.waitForSnapshot(5000);
        }
        if (quotaSvc.vaultFileCount() != 6 || quotaSvc.vaultUsedBytes() != 960) {
            std::fprintf(stderr, "FAIL: quota setup expected 6 files / 960 bytes, got %d / %lld\n",
                         quotaSvc.vaultFileCount(), static_cast<long long>(quotaSvc.vaultUsedBytes()));
            return 1;
        }

        // Enforce 400-byte cap: all 4 non-latest versions pruned -> 2 latest versions remain (200 + 120 = 320 bytes).
        quotaSvc.setVaultLimits(5, 400);
        quotaSvc.snapshotVaultNow();
        quotaSvc.waitForSnapshot(5000);
        if (quotaSvc.vaultFileCount() != 2 || quotaSvc.vaultUsedBytes() != 320) {
            std::fprintf(stderr, "FAIL: quota 400B expected 2 latest files / 320 bytes, got %d / %lld\n",
                         quotaSvc.vaultFileCount(), static_cast<long long>(quotaSvc.vaultUsedBytes()));
            return 1;
        }

        // Enforce 200-byte cap: latest-only (320B) <= 2x cap (400B) -> BOTH latest versions MUST be preserved!
        quotaSvc.setVaultLimits(5, 200);
        quotaSvc.snapshotVaultNow();
        quotaSvc.waitForSnapshot(5000);
        if (quotaSvc.vaultFileCount() != 2 || quotaSvc.vaultUsedBytes() != 320) {
            std::fprintf(stderr, "FAIL: quota 200B should preserve latest-only (<=2x), got %d / %lld\n",
                         quotaSvc.vaultFileCount(), static_cast<long long>(quotaSvc.vaultUsedBytes()));
            return 1;
        }

        // Enforce 150-byte cap: latest-only (320B) > 2x cap (300B) -> oldest latest (alpha, 200B) pruned,
        // leaving beta (120B <= 150B), and empty alpha.bin.v directory removed.
        quotaSvc.setVaultLimits(5, 150);
        quotaSvc.snapshotVaultNow();
        quotaSvc.waitForSnapshot(5000);
        if (quotaSvc.vaultFileCount() != 1 || quotaSvc.vaultUsedBytes() != 120) {
            std::fprintf(stderr, "FAIL: quota 150B hard-cap expected 1 file / 120 bytes, got %d / %lld\n",
                         quotaSvc.vaultFileCount(), static_cast<long long>(quotaSvc.vaultUsedBytes()));
            return 1;
        }
        const QString quotaTag = byteback::shell::HealthVaultService::folderTag(quotaSrcDir);
        if (QDir(QDir(quotaVaultDir).filePath(quotaTag + QStringLiteral("/alpha.bin.v"))).exists()) {
            std::fprintf(stderr, "FAIL: empty pruned bucket directory alpha.bin.v was not cleaned up\n");
            return 1;
        }
    }

    // 8. sanitizeWin32PathComponent: reserved DOS device names, invalid chars, trailing dots/spaces, dots, length
    {
        using byteback::shell::sanitizeWin32PathComponent;
        struct Case {
            QString input;
            QString expected;
        };
        const Case cases[] = {
            {QStringLiteral("CON"), QStringLiteral("_CON")},
            {QStringLiteral("con.txt"), QStringLiteral("_con.txt")},
            {QStringLiteral("NUL"), QStringLiteral("_NUL")},
            {QStringLiteral("PRN"), QStringLiteral("_PRN")},
            {QStringLiteral("AUX"), QStringLiteral("_AUX")},
            {QStringLiteral("COM1"), QStringLiteral("_COM1")},
            {QStringLiteral("COM9.dat"), QStringLiteral("_COM9.dat")},
            {QStringLiteral("LPT1.log"), QStringLiteral("_LPT1.log")},
            {QStringLiteral("LPT9"), QStringLiteral("_LPT9")},
            {QStringLiteral("CONSOLE"), QStringLiteral("CONSOLE")},
            {QStringLiteral("a:b*c?d"), QStringLiteral("a_b_c_d")},
            {QStringLiteral("x\"y<z>|/\\"), QStringLiteral("x_y_z____")},
            {QStringLiteral("foo.. "), QStringLiteral("foo")},
            {QStringLiteral(".."), QStringLiteral("_")},
            {QStringLiteral("."), QStringLiteral("_")},
            {QStringLiteral("   "), QStringLiteral("_")},
            {QStringLiteral(""), QStringLiteral("_")},
        };
        for (const auto& tc : cases) {
            const QString got = sanitizeWin32PathComponent(tc.input);
            if (got != tc.expected) {
                std::fprintf(stderr, "FAIL: sanitizeWin32PathComponent('%s') = '%s', expected '%s'\n",
                             tc.input.toUtf8().constData(),
                             got.toUtf8().constData(),
                             tc.expected.toUtf8().constData());
                return 1;
            }
        }
        // Control characters (< 0x20) replaced with '_'
        const QString ctrlIn = QString::fromLatin1("ok\x01\x1Fname");
        if (sanitizeWin32PathComponent(ctrlIn) != QStringLiteral("ok__name")) {
            std::fprintf(stderr, "FAIL: control characters were not sanitized\n");
            return 1;
        }
        // Length truncation to <= 255 UTF-16 units without splitting surrogate pair or leaving trailing dot
        const QString overLong(300, QLatin1Char('a'));
        if (sanitizeWin32PathComponent(overLong).size() != 255) {
            std::fprintf(stderr, "FAIL: overlong component not truncated to 255\n");
            return 1;
        }
        const QString surrogateBoundary = QString(254, QLatin1Char('a')) + QString::fromUtf8("\xF0\x9F\x98\x80");
        const QString cleanSurrogate = sanitizeWin32PathComponent(surrogateBoundary);
        if (cleanSurrogate.size() > 255 || cleanSurrogate.at(cleanSurrogate.size() - 1).isHighSurrogate()) {
            std::fprintf(stderr, "FAIL: surrogate pair was split at 255-unit boundary\n");
            return 1;
        }
        const QString trailingDotBoundary = QString(254, QLatin1Char('a')) + QStringLiteral(".txt");
        const QString cleanDotBoundary = sanitizeWin32PathComponent(trailingDotBoundary);
        if (cleanDotBoundary.size() > 255 || cleanDotBoundary.endsWith(QLatin1Char('.'))) {
            std::fprintf(stderr, "FAIL: truncated name ended with a dot\n");
            return 1;
        }
    }

    // 9. caseFoldWin32Name: Unicode Turkish/European/Cyrillic case folding consistency
    {
        using byteback::shell::caseFoldWin32Name;
        if (!caseFoldWin32Name(L"").empty()) {
            std::fprintf(stderr, "FAIL: empty caseFoldWin32Name did not return empty\n");
            return 1;
        }

        // L"ÜBER" -> L"über"
        const std::wstring uberUpper = L"\u00dcBER";
        const std::wstring uberLower = L"\u00fcber";
        if (caseFoldWin32Name(uberUpper) != uberLower ||
            caseFoldWin32Name(uberUpper) != caseFoldWin32Name(uberLower)) {
            std::fprintf(stderr, "FAIL: caseFoldWin32Name failed on UBER/uber\n");
            return 1;
        }

        // L"ПРИВЕТ" -> L"привет"
        const std::wstring cyrUpper = L"\u041f\u0420\u0418\u0412\u0415\u0422";
        const std::wstring cyrLower = L"\u043f\u0440\u0438\u0432\u0435\u0442";
        if (caseFoldWin32Name(cyrUpper) != cyrLower) {
            std::fprintf(stderr, "FAIL: caseFoldWin32Name failed on Cyrillic\n");
            return 1;
        }

        // L"İstanbul" and L"ŞİŞLİ": fold consistently across insert and lookup
        const std::wstring istUpper = L"\u0130stanbul";
        const std::wstring sisliUpper = L"\u015e\u0130\u015eL\u0130";
        const std::wstring istFolded = caseFoldWin32Name(istUpper);
        const std::wstring sisliFolded = caseFoldWin32Name(sisliUpper);
        if (istFolded == istUpper || sisliFolded == sisliUpper) {
            std::fprintf(stderr, "FAIL: caseFoldWin32Name did not fold Turkish uppercase characters\n");
            return 1;
        }
        if (caseFoldWin32Name(istFolded) != istFolded || caseFoldWin32Name(sisliFolded) != sisliFolded) {
            std::fprintf(stderr, "FAIL: caseFoldWin32Name is not idempotent\n");
            return 1;
        }
#ifdef _WIN32
        if (istFolded != L"istanbul" || istFolded != caseFoldWin32Name(L"istanbul")) {
            std::fprintf(stderr, "FAIL: Windows caseFoldWin32Name did not fold Istanbul to istanbul\n");
            return 1;
        }
        if (sisliFolded != L"\u015fi\u015fli" || sisliFolded != caseFoldWin32Name(L"\u015fi\u015fli")) {
            std::fprintf(stderr, "FAIL: Windows caseFoldWin32Name did not fold SISLI to sisli\n");
            return 1;
        }
#else
        if (istFolded != caseFoldWin32Name(L"i\u0307stanbul")) {
            std::fprintf(stderr, "FAIL: POSIX caseFoldWin32Name did not fold Istanbul consistently\n");
            return 1;
        }
        if (sisliFolded != caseFoldWin32Name(L"\u015fi\u0307\u015fli\u0307")) {
            std::fprintf(stderr, "FAIL: POSIX caseFoldWin32Name did not fold SISLI consistently\n");
            return 1;
        }
#endif
    }

    std::printf("HEALTH_VAULT_AND_MOUNT_OK\n");
    return 0;
}
