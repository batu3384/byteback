#include "session_store.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QUuid>

#include <algorithm>
#include <string>

#include "api/api_common.h"
#include "api/api_session.h"

namespace byteback::shell {

bool diskNumberSetsOverlap(const std::vector<int>& a, const std::vector<int>& b)
{
    for (int disk : a) {
        if (std::find(b.begin(), b.end(), disk) != b.end()) {
            return true;
        }
    }
    return false;
}

QVector<QString> nonEvidenceRoots(int scannedDriveIndex,
                                  const QVector<ScanDbVolumeCandidate>& candidates)
{
    QVector<QString> roots;
    const std::vector<int> scannedDisk{scannedDriveIndex};
    for (const ScanDbVolumeCandidate& candidate : candidates) {
        if (!candidate.diskNumbers.has_value()) {
            continue;
        }
        if (!diskNumberSetsOverlap(*candidate.diskNumbers, scannedDisk)) {
            roots.push_back(candidate.rootPath);
        }
    }
    return roots;
}

std::optional<std::vector<int>> diskNumbersForDirectory(const QString& dir)
{
    const QByteArray utf8 = dir.toUtf8();
    const std::string canonical = byteback::api::canonicalizeExistingDir(
        std::string(utf8.constData(), static_cast<size_t>(utf8.size())));
    if (canonical.empty()) {
        return std::nullopt;
    }
    return byteback::api::destDiskNumbers(canonical);
}

QVector<ScanDbVolumeCandidate> mountedVolumeCandidates()
{
    QVector<ScanDbVolumeCandidate> candidates;
    const QList<QStorageInfo> volumes = QStorageInfo::mountedVolumes();
    for (const QStorageInfo& volume : volumes) {
        if (!volume.isValid() || !volume.isReady() || volume.isReadOnly()) {
            continue;
        }
        const QString rootPath = volume.rootPath();
        if (rootPath.isEmpty()) {
            continue;
        }
        candidates.push_back({rootPath, diskNumbersForDirectory(rootPath)});
    }
    return candidates;
}

std::unique_ptr<QTemporaryDir> makeScanDirIn(const QString& rootPath)
{
    auto dir = std::make_unique<QTemporaryDir>(
        QDir(rootPath).filePath(QStringLiteral("byteback-scan-XXXXXX")));
    if (!dir->isValid()) {
        return nullptr;
    }
    return dir;
}

QString sessionsRootDir()
{
    const QByteArray overrideDir = qgetenv("BYTEBACK_SESSIONS_DIR");
    if (!overrideDir.isEmpty()) {
        return QString::fromUtf8(overrideDir);
    }
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    return QDir(base.isEmpty() ? QDir::tempPath() : base).filePath(QStringLiteral("sessions"));
}

bool isValidSessionId(const QString& sessionId)
{
    static const QRegularExpression kPattern(QStringLiteral("^[A-Za-z0-9_-]{1,64}$"));
    return kPattern.match(sessionId).hasMatch();
}

ScanDbPlacement allocateScanDbLocation(bool sourceResolved, int driveIndex)
{
    ScanDbPlacement out;
    const QString sessionUuid = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString persistRoot = sessionsRootDir();
    auto makePersistentDir = [&]() -> QString {
        QDir root(persistRoot);
        if (!root.mkpath(sessionUuid)) {
            return {};
        }
        return root.filePath(sessionUuid);
    };

    if (!sourceResolved || driveIndex < 0) {
        // Evidence images are static files; host-volume metadata writes do
        // not overwrite sectors inside the image. Invalid sources fail in
        // bb_scan_create with the facade's own error.
        out.persistentDir = makePersistentDir();
        if (out.persistentDir.isEmpty()) {
            out.tempDir = std::make_unique<QTemporaryDir>();
        }
    } else {
        QDir().mkpath(persistRoot);
        const std::optional<std::vector<int>> persistDisks = diskNumbersForDirectory(persistRoot);
        const std::vector<int> scannedDisk{driveIndex};
        if (persistDisks.has_value() &&
            !diskNumberSetsOverlap(*persistDisks, scannedDisk)) {
            out.persistentDir = makePersistentDir();
        }
        if (out.persistentDir.isEmpty()) {
            const QString defaultRoot = QDir::tempPath();
            const std::optional<std::vector<int>> defaultDisks = diskNumbersForDirectory(defaultRoot);
            if (!defaultDisks.has_value()) {
                out.error = QCoreApplication::translate(
                    "ScanController", "Cannot verify where scan metadata would be written");
                return out;
            }
            if (!diskNumberSetsOverlap(*defaultDisks, scannedDisk)) {
                out.tempDir = std::make_unique<QTemporaryDir>();
            } else {
                const QVector<QString> roots = nonEvidenceRoots(driveIndex, mountedVolumeCandidates());
                for (const QString& root : roots) {
                    out.tempDir = makeScanDirIn(root);
                    if (out.tempDir) {
                        break;
                    }
                }
                if (!out.tempDir) {
                    // Accepted single-disk/no-writable-alternative tradeoff: the
                    // UI flags when scan metadata is written onto evidence media.
                    out.tempDir = std::make_unique<QTemporaryDir>();
                    out.onEvidence = true;
                }
            }
        }
    }

    if (!out.persistentDir.isEmpty()) {
        out.sessionId = sessionUuid;
        out.dbFilePath = QDir(out.persistentDir).filePath(QStringLiteral("scan.db"));
    } else if (out.tempDir && out.tempDir->isValid()) {
        out.dbFilePath = out.tempDir->filePath(QStringLiteral("scan.db"));
    } else {
        out.error = QCoreApplication::translate(
            "ScanController", "Cannot create scan metadata directory");
    }
    return out;
}

bool writeSessionMeta(const QString& sessionDir, const SessionMeta& meta)
{
    if (sessionDir.isEmpty() || meta.id.isEmpty()) {
        return false;
    }
    QJsonObject obj;
    obj.insert(QStringLiteral("id"), meta.id);
    obj.insert(QStringLiteral("sourceId"), meta.sourceId);
    obj.insert(QStringLiteral("label"), meta.label);
    obj.insert(QStringLiteral("deep"), meta.deep);
    obj.insert(QStringLiteral("state"), meta.state);
    obj.insert(QStringLiteral("filesFound"), meta.filesFound);
    obj.insert(QStringLiteral("createdAt"), static_cast<double>(meta.createdAt));
    obj.insert(QStringLiteral("updatedAt"), static_cast<double>(
        meta.updatedAt > 0 ? meta.updatedAt : QDateTime::currentSecsSinceEpoch()));
    obj.insert(QStringLiteral("partitionStart"), static_cast<double>(meta.partitionStart));
    obj.insert(QStringLiteral("partitionSize"), static_cast<double>(meta.partitionSize));
    if (meta.encryptionKind > 0) {
        obj.insert(QStringLiteral("encryptionKind"), meta.encryptionKind);
    }
    QFile file(QDir(sessionDir).filePath(QStringLiteral("meta.json")));
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }
    return file.write(QJsonDocument(obj).toJson(QJsonDocument::Compact)) >= 0;
}

RecentSessionsSnapshot loadRecentSessions(const QString& currentSessionId)
{
    RecentSessionsSnapshot snap;
    const QDir root(sessionsRootDir());
    if (!root.exists()) {
        return snap;
    }
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    constexpr qint64 kRetentionSecs = 30LL * 24 * 3600;
    QList<QVariantMap> entries;
    for (const QFileInfo& sub : root.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        const QString dirName = sub.fileName();
        if (!isValidSessionId(dirName)) {
            continue;
        }
        const QString dirPath = sub.absoluteFilePath();
        const QString metaPath = QDir(dirPath).filePath(QStringLiteral("meta.json"));
        const QString dbPath = QDir(dirPath).filePath(QStringLiteral("scan.db"));
        QFile f(metaPath);
        if (!QFileInfo::exists(dbPath) || !f.open(QIODevice::ReadOnly)) {
            continue;
        }
        const QJsonObject obj = QJsonDocument::fromJson(f.readAll()).object();
        const qint64 updatedAt = static_cast<qint64>(obj.value(QStringLiteral("updatedAt")).toDouble());
        if (updatedAt > 0 && (now - updatedAt) > kRetentionSecs && dirName != currentSessionId) {
            QDir(dirPath).removeRecursively();
            continue;
        }
        QVariantMap item;
        // Always identify sessions by their validated directory name, never meta.json's "id".
        const QString id = dirName;
        const QString st = obj.value(QStringLiteral("state")).toString(QStringLiteral("completed"));
        const bool deep = obj.value(QStringLiteral("deep")).toBool(true);
        const bool resumable = deep && (st == QStringLiteral("paused") || st == QStringLiteral("scanning"));
        item.insert(QStringLiteral("id"), id);
        item.insert(QStringLiteral("sourceId"), obj.value(QStringLiteral("sourceId")).toString());
        item.insert(QStringLiteral("label"), obj.value(QStringLiteral("label")).toString(id));
        item.insert(QStringLiteral("deep"), deep);
        item.insert(QStringLiteral("state"), st);
        item.insert(QStringLiteral("resumable"), resumable);
        item.insert(QStringLiteral("filesFound"), obj.value(QStringLiteral("filesFound")).toInt());
        item.insert(QStringLiteral("updatedAt"), updatedAt);
        item.insert(QStringLiteral("dbPath"), dbPath);
        entries.append(item);
    }
    std::sort(entries.begin(), entries.end(), [](const QVariantMap& a, const QVariantMap& b) {
        return a.value(QStringLiteral("updatedAt")).toLongLong() >
               b.value(QStringLiteral("updatedAt")).toLongLong();
    });
    for (const QVariantMap& item : entries) {
        snap.sessions.append(item);
        if (snap.interrupted.isEmpty() &&
            item.value(QStringLiteral("resumable")).toBool() &&
            item.value(QStringLiteral("id")).toString() != currentSessionId) {
            snap.interrupted = item;
        }
    }
    return snap;
}

bool readSessionMeta(const QString& sessionId, QString& dirPathOut,
                     QString& dbPathOut, QJsonObject& objOut)
{
    if (!isValidSessionId(sessionId)) {
        return false;
    }
    const QString dirPath = QDir(sessionsRootDir()).filePath(sessionId);
    const QString metaPath = QDir(dirPath).filePath(QStringLiteral("meta.json"));
    const QString dbPath = QDir(dirPath).filePath(QStringLiteral("scan.db"));
    QFile f(metaPath);
    if (!QFileInfo::exists(dbPath) || !f.open(QIODevice::ReadOnly)) {
        return false;
    }
    dirPathOut = dirPath;
    dbPathOut = dbPath;
    objOut = QJsonDocument::fromJson(f.readAll()).object();
    return true;
}

bool deleteSessionDir(const QString& sessionId, const QString& currentSessionId)
{
    if (!isValidSessionId(sessionId) || sessionId == currentSessionId) {
        return false;
    }
    const QDir root(sessionsRootDir());
    const QFileInfo fi(root.filePath(sessionId));
    if (!fi.exists() || !fi.isDir() || fi.isSymLink()) {
        return false;
    }
    QDir dir(fi.absoluteFilePath());
    return dir.removeRecursively();
}

QString canonicalCleanFolder(const QString& folder, const QString& driveId)
{
    const std::string canonical = byteback::api::canonicalizeExistingDir(folder.toUtf8().toStdString());
    if (canonical.empty() || byteback::api::destPolicyViolation(canonical)) {
        return QString();
    }
    if (!driveId.isEmpty() && !byteback::api::isRaidSourceId(driveId.toUtf8().toStdString())) {
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = 0;
        if (!byteback::api::resolveSource(driveId.toUtf8().toStdString(), drivePath, target, driveIndex) ||
            byteback::api::destEvidenceVerdict(canonical, driveIndex) != byteback::api::DestEvidenceVerdict::clean) {
            return QString();
        }
    }
    return QString::fromUtf8(canonical.data(), static_cast<qsizetype>(canonical.size()));
}

} // namespace byteback::shell
