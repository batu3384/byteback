#ifndef BYTEBACK_SESSION_STORE_H
#define BYTEBACK_SESSION_STORE_H

#include <QJsonObject>
#include <QString>
#include <QTemporaryDir>
#include <QVariantList>
#include <QVariantMap>
#include <QVector>

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace byteback::shell {

// Test-visible pure part of scan-db placement. rootPath is a volume root;
// diskNumbers is the physical-extent classification for that volume. Only
// classified roots disjoint from the scanned physical disk are returned.
struct ScanDbVolumeCandidate {
    QString rootPath;
    std::optional<std::vector<int>> diskNumbers;
};

bool diskNumberSetsOverlap(const std::vector<int>& a, const std::vector<int>& b);
QVector<QString> nonEvidenceRoots(int scannedDriveIndex,
                                  const QVector<ScanDbVolumeCandidate>& candidates);

std::optional<std::vector<int>> diskNumbersForDirectory(const QString& dir);
QVector<ScanDbVolumeCandidate> mountedVolumeCandidates();
std::unique_ptr<QTemporaryDir> makeScanDirIn(const QString& rootPath);

struct ScanDbPlacement {
    QString sessionId;
    QString persistentDir;
    std::unique_ptr<QTemporaryDir> tempDir;
    QString dbFilePath;
    bool onEvidence = false;
    QString error;
};

// Allocates a persistent or fallback temporary directory for scan.db while
// avoiding writes onto the scanned physical evidence drive whenever possible.
ScanDbPlacement allocateScanDbLocation(bool sourceResolved, int driveIndex);

QString sessionsRootDir();
bool isValidSessionId(const QString& sessionId);

struct SessionMeta {
    QString id;
    QString sourceId;
    QString label;
    bool deep = true;
    QString state;
    int filesFound = 0;
    qint64 createdAt = 0;
    qint64 updatedAt = 0;
    qint64 partitionStart = -1;
    qulonglong partitionSize = 0;
    int encryptionKind = 0;
};

bool writeSessionMeta(const QString& sessionDir, const SessionMeta& meta);

struct RecentSessionsSnapshot {
    QVariantList sessions;
    QVariantMap interrupted;
};

RecentSessionsSnapshot loadRecentSessions(const QString& currentSessionId);

bool readSessionMeta(const QString& sessionId, QString& dirPathOut,
                     QString& dbPathOut, QJsonObject& objOut);

bool deleteSessionDir(const QString& sessionId, const QString& currentSessionId);

// Canonicalizes an existing directory and verifies it violates neither the
// system-location policy nor the evidence-disk guard for driveId.
QString canonicalCleanFolder(const QString& folder, const QString& driveId);

} // namespace byteback::shell

#endif // BYTEBACK_SESSION_STORE_H
