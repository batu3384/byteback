#include "scan_controller.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QStringConverter>
#include <QTemporaryDir>
#include <QTextStream>
#include <QUuid>
#include <QtConcurrent>
#include <functional>

#include <algorithm>
#include <array>
#include <cmath>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#endif

// The shell is built in-tree against byteback-core. Reuse the facade's exact
// canonical volume-GUID/physical-extents helpers rather than duplicating
// evidence-disk classification in Qt code.
#include "api/api_common.h"
#include "api/api_session.h"
#include "diagnostics.h"
#include "expert_format.h"
#include "language_manager.h"
#include "pdf_preview.h"
#include "preview_gate.h"
#include "file_reader.h"
#include "recovery/path_util.h"
#include "unlock_policy.h"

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
    for (const ScanDbVolumeCandidate& candidate : candidates) {
        if (!candidate.diskNumbers.has_value()) {
            continue;
        }
        const std::vector<int> scannedDisk{scannedDriveIndex};
        if (!diskNumberSetsOverlap(*candidate.diskNumbers, scannedDisk)) {
            roots.push_back(candidate.rootPath);
        }
    }
    return roots;
}

} // namespace byteback::shell

namespace {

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

QVector<byteback::shell::ScanDbVolumeCandidate> mountedVolumeCandidates()
{
    QVector<byteback::shell::ScanDbVolumeCandidate> candidates;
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

QString sessionsRootPath()
{
    const QByteArray overrideDir = qgetenv("BYTEBACK_SESSIONS_DIR");
    if (!overrideDir.isEmpty()) {
        return QString::fromUtf8(overrideDir);
    }
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    return QDir(base.isEmpty() ? QDir::tempPath() : base).filePath(QStringLiteral("sessions"));
}

bool checkProcessElevated()
{
#ifdef _WIN32
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elev{};
    DWORD cb = sizeof(elev);
    const bool ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &cb) != 0;
    CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
#else
    return true;
#endif
}

bool isValidSessionId(const QString& sessionId)
{
    static const QRegularExpression kPattern(QStringLiteral("^[A-Za-z0-9_-]{1,64}$"));
    return kPattern.match(sessionId).hasMatch();
}

// Open a new output file in a canonical directory without following pre-existing
// files or symlinks (QIODevice::NewOnly). Falls back to a timestamped suffix if
// the default filename already exists.
QString openUniqueNewFile(const QString& canonicalDir, const QString& stem,
                          const QString& ext, QFile& file)
{
    const QDir dir(canonicalDir);
    QString candidate = dir.filePath(stem + ext);
    file.setFileName(candidate);
    if (file.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
        return candidate;
    }
    const QString stamp = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    for (int n = 1; n <= 999; ++n) {
        candidate = dir.filePath(QStringLiteral("%1-%2-%3%4").arg(stem, stamp).arg(n).arg(ext));
        file.setFileName(candidate);
        if (file.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
            return candidate;
        }
    }
    return QString();
}

QByteArray utf8SafePrefix(const QByteArray& buf, int maxBytes)
{
    if (buf.size() <= maxBytes) return buf;
    int len = maxBytes;
    // Back up past UTF-8 continuation bytes (10xxxxxx) so we never split a codepoint.
    while (len > 0 && (static_cast<unsigned char>(buf.at(len)) & 0xC0u) == 0x80u) {
        --len;
    }
    return buf.left(len);
}

QString formatHexLines(const QByteArray& buffer, qulonglong baseOffset)
{
    QString text;
    constexpr int kRow = 16;
    for (int i = 0; i < buffer.size(); i += kRow) {
        if (i > 0) text += QLatin1Char('\n');
        text += QString::asprintf("%08llx  ", static_cast<unsigned long long>(baseOffset + static_cast<qulonglong>(i)));
        const int end = std::min<int>(i + kRow, static_cast<int>(buffer.size()));
        for (int j = 0; j < kRow; ++j) {
            if (j == 8) text += QLatin1Char(' ');
            if (i + j < end) {
                text += QString::asprintf("%02x ", static_cast<unsigned char>(buffer.at(i + j)));
            } else {
                text += QStringLiteral("   ");
            }
        }
        text += QLatin1Char(' ');
        for (int j = i; j < end; ++j) {
            const unsigned char c = static_cast<unsigned char>(buffer.at(j));
            text += (c >= 0x20 && c <= 0x7e) ? QChar::fromLatin1(static_cast<char>(c)) : QLatin1Char('.');
        }
    }
    return text;
}

} // namespace

ScanController::ScanController(QObject* parent)
    : QObject(parent)
{
    recoveryFlushTimer_.setInterval(100);
    connect(&recoveryFlushTimer_, &QTimer::timeout, this, &ScanController::flushRecoveryBatch);
    refreshSignatureStats();
    refreshSessions();
    connect(&resultsModel_, &ResultsModel::selectionChanged,
            this, &ScanController::selectedTotalBytesChanged);
}

ScanController::~ScanController()
{
    // The engine carries this controller as its callback user pointer, so
    // teardown must join the scan workers before the object can die. That
    // join is synchronous here; asynchronous teardown could leave the facade
    // dereferencing a dangling user pointer. Scanning itself needs no extra
    // controller thread — the facade already owns the worker threads. The
    // close-time join is checkpoint-stop bounded, but can briefly block the
    // UI if the window closes while a scan is active. Replacing a completed
    // scan also joins synchronously, but that prior leg has already ended.
    destroySession();
}

ScanController::State ScanController::state() const
{
    return state_;
}

double ScanController::progress() const
{
    return progress_;
}

int ScanController::filesFound() const
{
    return filesFound_;
}

ResultsModel* ScanController::resultsModel()
{
    return &resultsModel_;
}

bool ScanController::deepScan() const
{
    return deepScan_;
}

bool ScanController::openedSessionResumable() const
{
    return openedSessionResumable_;
}

int ScanController::sessionToken() const
{
    return sessionToken_;
}

bool ScanController::scanDbOnEvidence() const
{
    return scanDbOnEvidence_;
}

QString ScanController::errorMessage() const
{
    return errorMessage_;
}

bool ScanController::signaturesLoaded_ = true;

void ScanController::setSignaturesLoaded(bool loaded)
{
    signaturesLoaded_ = loaded;
}

bool ScanController::isElevated() const
{
    static const bool elevated = checkProcessElevated();
    return elevated;
}

bool ScanController::signaturesLoaded() const { return signaturesLoaded_; }
int ScanController::activeSignatureCount() const { return activeSignatureCount_; }
int ScanController::uniqueSignatureFormats() const { return uniqueSignatureFormats_; }
QString ScanController::customSignaturePath() const { return customSignaturePath_; }

void ScanController::refreshSignatureStats()
{
    uint32_t total = 0, active = 0, uniqueExt = 0;
    if (bb_signature_stats(&total, &active, &uniqueExt) == 0) {
        activeSignatureCount_ = static_cast<int>(active);
        uniqueSignatureFormats_ = static_cast<int>(uniqueExt);
    }
}

QString ScanController::loadCustomSignatures(const QUrl& fileUrl)
{
    const QString path = fileUrl.isLocalFile() ? fileUrl.toLocalFile() : fileUrl.toString();
    if (path.trimmed().isEmpty()) {
        return tr("Choose a JSON signature file.");
    }
    const QByteArray utf8 = path.toUtf8();
    if (bb_set_signature_overlay(utf8.constData()) != 0) {
        return QString::fromUtf8(bb_last_error());
    }
    customSignaturePath_ = path;
    refreshSignatureStats();
    emit signaturesChanged();
    return QString();
}

void ScanController::clearCustomSignatures()
{
    bb_set_signature_overlay(nullptr);
    customSignaturePath_.clear();
    refreshSignatureStats();
    emit signaturesChanged();
}
qulonglong ScanController::bytesScanned() const { return bytesScanned_; }
qulonglong ScanController::bytesTotal() const { return bytesTotal_; }
int ScanController::scanElapsedSeconds() const
{
    qint64 totalMs = accumulatedScanMs_;
    if (state_ == Scanning && activeLegStartMs_ > 0) {
        totalMs += std::max<qint64>(0, QDateTime::currentMSecsSinceEpoch() - activeLegStartMs_);
    }
    return static_cast<int>(std::max<qint64>(0, totalMs / 1000));
}
double ScanController::scanRateBytesPerSec() const { return scanRateBytesPerSec_; }
int ScanController::contentProgress() const { return contentProgress_; }
int ScanController::probedEncryption() const { return probedEncryption_; }
bool ScanController::encryptionProbing() const { return encryptionProbing_; }
bool ScanController::expertBusy() const { return expertBusy_; }
QString ScanController::expertStatusText() const { return expertStatusText_; }
bool ScanController::expertStatusError() const { return expertStatusError_; }
bool ScanController::hexLoading() const { return hexLoading_; }
QString ScanController::hexDumpText() const { return hexDumpText_; }
qulonglong ScanController::hexOffset() const { return hexOffset_; }
int ScanController::hexBytesRead() const { return hexBytesRead_; }
double ScanController::hexEntropy() const { return hexEntropy_; }
QVariantList ScanController::hexSearchHits() const { return hexSearchHits_; }
QString ScanController::hexError() const { return hexError_; }
QString ScanController::hexTemplateJson() const { return hexTemplateJson_; }
bool ScanController::hexTemplateLoading() const { return hexTemplateLoading_; }
QString ScanController::textPreview() const { return textPreview_; }
bool ScanController::textPreviewLoading() const { return textPreviewLoading_; }
int ScanController::pdfPageCount() const { return pdfPageCount_; }
bool ScanController::pdfPageCountLoading() const { return pdfPageCountLoading_; }
QVariantList ScanController::timelineEvents() const { return timelineEvents_; }
qulonglong ScanController::scanBadSectorCount() const { return scanBadSectorCount_; }
QVariantList ScanController::scanBadSectorLbas() const { return scanBadSectorLbas_; }

void ScanController::pauseScanClock()
{
    if (activeLegStartMs_ > 0) {
        accumulatedScanMs_ += std::max<qint64>(0, QDateTime::currentMSecsSinceEpoch() - activeLegStartMs_);
        activeLegStartMs_ = 0;
    }
}

void ScanController::resumeScanClock()
{
    activeLegStartMs_ = QDateTime::currentMSecsSinceEpoch();
}

void ScanController::waitBackgroundFutures()
{
    if (contentStop_) {
        contentStop_->store(true);
    }
    if (contentFuture_.isRunning()) {
        contentFuture_.waitForFinished();
    }
    if (expertFuture_.isRunning()) {
        expertFuture_.waitForFinished();
    }
    if (textPreviewFuture_.isRunning()) {
        textPreviewFuture_.waitForFinished();
    }
    if (pdfPageCountFuture_.isRunning()) {
        pdfPageCountFuture_.waitForFinished();
    }
    if (audioStop_) {
        audioStop_->store(true);
    }
    if (audioFuture_.isRunning()) {
        audioFuture_.waitForFinished();
    }
    if (mountFuture_.isRunning()) {
        mountFuture_.waitForFinished();
    }
    for (auto& f : pendingDriveInfoFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingDriveInfoFutures_.clear();
    for (auto& f : pendingHexFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingHexFutures_.clear();
    for (auto& f : pendingHexTemplateFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingHexTemplateFutures_.clear();
    for (auto& f : pendingEncFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingEncFutures_.clear();
}

QStringList ScanController::imageNameFilters() const
{
    return {
        QStringLiteral("Disk images (*.img *.dd *.raw *.e01 *.vhd *.vhdx *.vmdk *.vdi *.qcow2 *.dmg)"),
        QStringLiteral("All files (*)")
    };
}

int ScanController::detectEncryption(const QString& driveId)
{
    return bb_detect_encryption(driveId.toUtf8().constData());
}

int ScanController::detectEncryptionAt(const QString& driveId, qulonglong offsetSectors)
{
    if (driveId.trimmed().isEmpty()) {
        return -1;
    }
    return bb_detect_encryption_at(driveId.toUtf8().constData(), offsetSectors);
}

void ScanController::detectEncryptionAsync(const QString& driveId, qulonglong offsetSectors)
{
    const int gen = ++encryptionProbeGeneration_;
    probedEncValid_ = false;
    if (driveId.trimmed().isEmpty()) {
        probedEncryption_ = 0;
        probedEncDriveId_.clear();
        probedEncOffset_ = 0;
        encryptionProbing_ = false;
        emit encryptionProbeChanged();
        return;
    }
    encryptionProbing_ = true;
    emit encryptionProbeChanged();
    const QByteArray idUtf8 = driveId.toUtf8();
    auto* watcher = new QFutureWatcher<int>(this);
    connect(watcher, &QFutureWatcher<int>::finished, this, [this, watcher, gen, driveId, offsetSectors] {
        const int res = watcher->result();
        watcher->deleteLater();
        if (gen != encryptionProbeGeneration_) return;
        probedEncryption_ = res > 0 ? res : 0;
        probedEncDriveId_ = driveId;
        probedEncOffset_ = offsetSectors;
        probedEncValid_ = (res >= 0);
        encryptionProbing_ = false;
        emit encryptionProbeChanged();
    });
    pendingEncFutures_.erase(
        std::remove_if(pendingEncFutures_.begin(), pendingEncFutures_.end(),
                       [](const QFuture<int>& f) { return f.isFinished(); }),
        pendingEncFutures_.end());
    QFuture<int> encFut = QtConcurrent::run([idUtf8, offsetSectors] {
        return bb_detect_encryption_at(idUtf8.constData(), offsetSectors);
    });
    pendingEncFutures_.append(encFut);
    watcher->setFuture(encFut);
}

QString ScanController::canonicalCleanFolder(const QString& folder) const
{
    const std::string canonical = byteback::api::canonicalizeExistingDir(folder.toUtf8().toStdString());
    if (canonical.empty() || byteback::api::destPolicyViolation(canonical)) {
        return QString();
    }
    if (!driveId_.isEmpty() && !byteback::api::isRaidSourceId(driveId_.toUtf8().toStdString())) {
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = 0;
        if (!byteback::api::resolveSource(driveId_.toUtf8().toStdString(), drivePath, target, driveIndex) ||
            byteback::api::destEvidenceVerdict(canonical, driveIndex) != byteback::api::DestEvidenceVerdict::clean) {
            return QString();
        }
    }
    return QString::fromUtf8(canonical.data(), static_cast<qsizetype>(canonical.size()));
}

bool ScanController::saveDiagnostics(const QUrl& destination) const
{
    if (!destination.isLocalFile()) return false;
    const QFileInfo file(destination.toLocalFile());
    if (file.suffix().compare(QStringLiteral("txt"), Qt::CaseInsensitive) != 0) return false;
    const auto name = file.fileName().toUtf8().toStdString();
    if (byteback::safeBasename(name) != name) return false;
    const std::string folder = byteback::api::canonicalizeExistingDir(file.absolutePath().toUtf8().toStdString());
    if (folder.empty() || byteback::api::destPolicyViolation(folder)) return false;
    if (!driveId_.isEmpty() && !byteback::api::isRaidSourceId(driveId_.toUtf8().toStdString())) {
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = 0;
        if (!byteback::api::resolveSource(driveId_.toUtf8().toStdString(), drivePath, target, driveIndex) ||
            byteback::api::destEvidenceVerdict(folder, driveIndex) != byteback::api::DestEvidenceVerdict::clean) {
            return false;
        }
    }
    const auto path = QDir(QString::fromUtf8(folder.data(), static_cast<qsizetype>(folder.size()))).filePath(file.fileName());
    return byteback::shell::saveDiagnostics(QUrl::fromLocalFile(path));
}

void ScanController::startScan(const QString& driveId, bool deep, const QString& secret,
                               qint64 partitionStartSector, qulonglong partitionSizeSectors,
                               const QString& label, int explicitEncryption)
{
    // A session cannot be replaced while a recovery batch still uses it.
    if (state_ == Scanning || state_ == Paused || recoveryRunning_) {
        return;
    }
    // Terminal sessions stay alive after their last event so the streamed
    // file ids remain backed by the scan db. Starting another scan is the
    // replacement point; the prior leg has already terminated, so this join
    // is normally short.
    destroySession();
    resetRecovery();

    resultsModel_.clearResults(true);
    setFilesFound(0);
    bytesScanned_ = 0;
    bytesTotal_ = 0;
    rateBaselineBytes_ = 0;
    rateBaselineCaptured_ = false;
    scanRateBytesPerSec_ = 0.0;
    openedSessionResumable_ = false;
    scanStartedMs_ = QDateTime::currentMSecsSinceEpoch();
    accumulatedScanMs_ = 0;
    activeLegStartMs_ = scanStartedMs_;
    setProgress(0.0);
    setScanDbOnEvidence(false);
    setErrorMessage(QString());

    if (driveId.trimmed().isEmpty()) {
        setErrorMessage(tr("No drive selected"));
        setState(Failed);
        return;
    }

    const QByteArray sourceId = driveId.toUtf8();
    const bool sourceChanged = (driveId_ != driveId);
    driveId_ = driveId;
    if (sourceChanged) emit sourceIdChanged();
    ++driveInfoGeneration_;
    driveInfoLoading_ = false;
    partitions_.clear();
    partitionError_.clear();
    health_.clear();
    emit driveInfoChanged();
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = byteback::kScanImageDriveIndex;
    const bool sourceResolved = byteback::api::resolveSource(
        std::string(sourceId.constData(), static_cast<size_t>(sourceId.size())),
        drivePath, target, driveIndex);

    const QString sessionUuid = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString persistRoot = sessionsRootPath();
    auto makePersistentDir = [&]() -> QString {
        QDir root(persistRoot);
        if (!root.mkpath(sessionUuid)) return {};
        return root.filePath(sessionUuid);
    };

    std::unique_ptr<QTemporaryDir> scanDir;
    QString persistentDir;
    bool scanDbOnEvidence = false;
    if (!sourceResolved || driveIndex < 0) {
        // Evidence images are static files; host-volume metadata writes do
        // not overwrite sectors inside the image. Invalid sources fail in
        // bb_scan_create below with the facade's own error.
        persistentDir = makePersistentDir();
        if (persistentDir.isEmpty()) scanDir = std::make_unique<QTemporaryDir>();
    } else {
        QDir().mkpath(persistRoot);
        const std::optional<std::vector<int>> persistDisks = diskNumbersForDirectory(persistRoot);
        const std::vector<int> scannedDisk{driveIndex};
        if (persistDisks.has_value() &&
            !byteback::shell::diskNumberSetsOverlap(*persistDisks, scannedDisk)) {
            persistentDir = makePersistentDir();
        }
        if (persistentDir.isEmpty()) {
            const QString defaultRoot = QDir::tempPath();
            const std::optional<std::vector<int>> defaultDisks = diskNumbersForDirectory(defaultRoot);
            if (!defaultDisks.has_value()) {
                setErrorMessage(tr("Cannot verify where scan metadata would be written"));
                setState(Failed);
                return;
            }
            if (!byteback::shell::diskNumberSetsOverlap(*defaultDisks, scannedDisk)) {
                scanDir = std::make_unique<QTemporaryDir>();
            } else {
                // The temp volume is backed by the scanned physical disk. Prefer
                // the first writable classified volume backed by other media.
                const QVector<QString> roots = byteback::shell::nonEvidenceRoots(
                    driveIndex, mountedVolumeCandidates());
                for (const QString& root : roots) {
                    scanDir = makeScanDirIn(root);
                    if (scanDir) {
                        break;
                    }
                }
                if (!scanDir) {
                    // Accepted single-disk/no-writable-alternative tradeoff: a
                    // scan db is small metadata, but the UI must say when it is
                    // being written onto evidence media. Do not silently pretend
                    // the placement is safe.
                    scanDir = std::make_unique<QTemporaryDir>();
                    scanDbOnEvidence = true;
                }
            }
        }
    }

    QString dbFilePath;
    if (!persistentDir.isEmpty()) {
        dbFilePath = QDir(persistentDir).filePath(QStringLiteral("scan.db"));
    } else if (scanDir && scanDir->isValid()) {
        dbFilePath = scanDir->filePath(QStringLiteral("scan.db"));
    } else {
        setErrorMessage(tr("Cannot create scan metadata directory"));
        setState(Failed);
        return;
    }

    scanDir_ = std::move(scanDir);
    currentSessionId_ = persistentDir.isEmpty() ? QString() : sessionUuid;
    currentSessionDir_ = persistentDir;
    currentSessionLabel_ = label.trimmed().isEmpty() ? QFileInfo(driveId).fileName() : label.trimmed();
    if (currentSessionLabel_.isEmpty()) currentSessionLabel_ = driveId;
    currentPartitionStart_ = partitionStartSector;
    currentPartitionSize_ = partitionSizeSectors;
    currentSessionCreatedAt_ = QDateTime::currentSecsSinceEpoch();
    setScanDbOnEvidence(scanDbOnEvidence);
    const QByteArray dbPath = dbFilePath.toUtf8();
    bb_scan_options_ex optionsEx{};
    optionsEx.base.source_id = sourceId.constData();
    // The facade deliberately rejects resume of a quick scan, so pause and
    // resume are meaningful only for deep scans.
    optionsEx.base.deep = deep ? 1 : 0;
    if (deepScan_ != deep) {
        deepScan_ = deep;
        emit deepScanChanged();
    }
    optionsEx.base.db_path = dbPath.constData();
    optionsEx.partition_start_sector = partitionStartSector;
    optionsEx.partition_size_sectors = partitionSizeSectors;
    // A failed detection is not an encrypted source: the scan reports the real error.
    // Reuse the async probe cached on ScanTypePage when source and offset match,
    // avoiding a synchronous blocking disk read on the GUI thread.
    const uint64_t encOffset = partitionStartSector > 0 ? static_cast<uint64_t>(partitionStartSector) : 0;
    const int detected = (probedEncValid_ && probedEncDriveId_ == driveId && probedEncOffset_ == encOffset)
        ? probedEncryption_
        : bb_detect_encryption_at(sourceId.constData(), encOffset);
    const int effectiveEncryption =
        detected > 0 ? detected
                     : (explicitEncryption == BB_ENCRYPTION_VERACRYPT ? BB_ENCRYPTION_VERACRYPT : BB_ENCRYPTION_NONE);
    const int unlock = unlockKindFor(effectiveEncryption, secret);
    if (unlock < 0) {
        if (!currentSessionDir_.isEmpty()) QDir(currentSessionDir_).removeRecursively();
        currentSessionDir_.clear();
        currentSessionId_.clear();
        scanDir_.reset();
        setScanDbOnEvidence(false);
        setErrorMessage(tr("Enter the password to scan this encrypted drive."));
        setState(Failed);
        return;
    }
    currentEncryptionKind_ = effectiveEncryption;
    const QByteArray secretBytes = secret.toUtf8();
    optionsEx.base.unlock_kind = unlock;
    optionsEx.base.unlock_secret = unlock != BB_UNLOCK_NONE ? secretBytes.constData() : nullptr;

    session_ = bb_scan_create_ex(&optionsEx);
    if (session_ == nullptr) {
        if (!currentSessionDir_.isEmpty()) QDir(currentSessionDir_).removeRecursively();
        currentSessionDir_.clear();
        currentSessionId_.clear();
        scanDir_.reset();
        setScanDbOnEvidence(false);
        setErrorMessage(QString::fromUtf8(bb_last_error()));
        setState(Failed);
        return;
    }

    if (thermalLimitC_ > 0) {
        bb_scan_set_thermal_limit(session_, thermalLimitC_);
    }
    if (!runtimeImagePath_.isEmpty()) {
        const QByteArray rtBytes = runtimeImagePath_.toUtf8();
        bb_scan_set_runtime_image(session_, rtBytes.constData());
    }

    terminalEventSeen_ = false;
    bindSessionReaders();
    if (bb_scan_start(session_, &ScanController::progressCallback,
                      &ScanController::resultsCallback,
                      &ScanController::eventCallback, this) != 0) {
        const QString startError = QString::fromUtf8(bb_last_error());
        const QString failedDir = currentSessionDir_;
        destroySession();
        if (!failedDir.isEmpty()) QDir(failedDir).removeRecursively();
        setScanDbOnEvidence(false);
        setErrorMessage(startError);
        setState(Failed);
        return;
    }

    writeSessionMeta(QStringLiteral("scanning"));
    setState(Scanning);
}

void ScanController::bindSessionReaders()
{
    ++sessionToken_;
    if (previewGate_) {
        std::unique_lock lock(previewGate_->mutex);
        previewGate_->session = session_;
        ++previewGate_->sessionToken;
    }
    emit sessionTokenChanged();
    resultsModel_.setPageReader([session = session_](uint64_t afterFileId, uint32_t limit,
                                                    bb_file_entry* out, uint32_t* count,
                                                    uint32_t* generation) {
        return bb_query_files(session, afterFileId, limit, out, count, generation);
    });
    resultsModel_.setExtendedReaders(
        [session = session_](const bb_file_filter* filter, uint32_t offset, uint32_t limit,
                             bb_file_entry_ex* out, uint32_t* count, uint32_t* generation) {
            return bb_query_files_ex(session, filter, offset, limit, out, count, generation);
        },
        [session = session_](const bb_file_filter* filter, uint64_t* total, uint32_t* generation) {
            return bb_count_files_ex(session, filter, total, generation);
        },
        [session = session_](bb_category_counts* out, uint32_t* generation) {
            return bb_query_category_counts(session, out, generation);
        },
        [session = session_](const bb_file_filter* filter, uint64_t* out, uint32_t maxCount,
                             uint32_t* count, uint32_t* generation) {
            return bb_query_file_ids_ex(session, filter, out, maxCount, count, generation);
        },
        [session = session_](bb_folder_entry* out, uint32_t maxCount,
                             uint32_t* count, uint32_t* generation) {
            return bb_query_folders(session, out, maxCount, count, generation);
        });
    resultsModel_.setBytesReader(
        [session = session_](const uint64_t* ids, uint32_t count,
                             uint64_t* totalOut, uint32_t* generation) {
            return bb_query_selected_bytes(session, ids, count, totalOut, generation);
        });
}

void ScanController::writeSessionMeta(const QString& statusText)
{
    if (currentSessionDir_.isEmpty() || currentSessionId_.isEmpty()) {
        return;
    }
    QJsonObject obj;
    obj.insert(QStringLiteral("id"), currentSessionId_);
    obj.insert(QStringLiteral("sourceId"), driveId_);
    obj.insert(QStringLiteral("label"), currentSessionLabel_);
    obj.insert(QStringLiteral("deep"), deepScan_);
    obj.insert(QStringLiteral("state"), statusText);
    obj.insert(QStringLiteral("filesFound"), filesFound_);
    obj.insert(QStringLiteral("createdAt"), static_cast<double>(currentSessionCreatedAt_));
    obj.insert(QStringLiteral("updatedAt"), static_cast<double>(QDateTime::currentSecsSinceEpoch()));
    obj.insert(QStringLiteral("partitionStart"), static_cast<double>(currentPartitionStart_));
    obj.insert(QStringLiteral("partitionSize"), static_cast<double>(currentPartitionSize_));
    if (currentEncryptionKind_ > 0) {
        obj.insert(QStringLiteral("encryptionKind"), currentEncryptionKind_);
    }
    QFile file(QDir(currentSessionDir_).filePath(QStringLiteral("meta.json")));
    if (file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        file.write(QJsonDocument(obj).toJson(QJsonDocument::Compact));
    }
    refreshSessions();
}

void ScanController::cancel()
{
    if (session_ == nullptr || (state_ != Scanning && state_ != Paused)) {
        return;
    }
    bb_scan_cancel(session_);
}

void ScanController::pause()
{
    if (session_ == nullptr || state_ != Scanning) {
        return;
    }
    bb_scan_pause(session_);
}

void ScanController::resume()
{
    if (session_ == nullptr || state_ != Paused) {
        return;
    }
    if (bb_scan_resume(session_) == 0) {
        openedSessionResumable_ = false;
        resumeScanClock();
        setState(Scanning);
    }
}

void ScanController::progressCallback(const bb_scan_progress* progress, void* user)
{
    if (progress == nullptr || user == nullptr) {
        return;
    }
    FacadeMessage message;
    message.type = FacadeMessage::Type::Progress;
    message.progress = *progress;
    static_cast<ScanController*>(user)->postFacadeMessage(std::move(message));
}

void ScanController::resultsCallback(const bb_file_entry* batch, uint32_t count, void* user)
{
    if (batch == nullptr || count == 0 || user == nullptr) {
        return;
    }

    // Rows stay in the scan db. The model reads them by page, so a batch
    // carries only its count.
    FacadeMessage message;
    message.type = FacadeMessage::Type::Results;
    message.streamedCount = count;
    static_cast<ScanController*>(user)->postFacadeMessage(std::move(message));
}

void ScanController::eventCallback(bb_scan_event_kind kind, const char* error, void* user)
{
    if (user == nullptr) {
        return;
    }
    FacadeMessage message;
    message.type = FacadeMessage::Type::Event;
    message.eventKind = kind;
    message.error = QString::fromUtf8(error ? error : "");
    static_cast<ScanController*>(user)->postFacadeMessage(std::move(message));
}

void ScanController::postFacadeMessage(FacadeMessage message)
{
    // Every facade callback — progress, result batch, lifecycle event — uses
    // this one queued path. The facade emits them in scan-thread order, and
    // posting them to this one receiver preserves that order in the Qt event
    // queue. In particular, batches preceding RESET are applied before the
    // reset, post-RESET batches after it, and every final batch before the
    // terminal event. The context object is this controller: if it is
    // destroyed before delivery, Qt drops the queued invocation instead of
    // calling into a dangling object. Forced queuing also covers the one
    // synchronous STOPPED emission from bb_scan_cancel on a paused scan.
    QMetaObject::invokeMethod(this, [this, message = std::move(message)]() mutable {
        deliverFacadeMessage(std::move(message));
    }, Qt::QueuedConnection);
}

void ScanController::deliverFacadeMessage(FacadeMessage message)
{
    // Once the terminal lifecycle event is consumed the scan is over. The
    // facade serializes its lifecycle state machine (pause/resume/cancel
    // against the worker transitions), so no legitimate traffic of any kind
    // follows the terminal event: results flush before it within one leg,
    // RESET belongs to a resumed leg that can only start from a genuinely
    // paused — never terminated — scan, and resurrection of a cancelled
    // scan is rejected engine-side. Anything arriving here after the
    // terminal event is therefore a contract violation or a queue-reordering
    // artifact, and it is absorbed UNIFORMLY — progress, result batches,
    // RESET, and lifecycle events alike. Half-absorption is the corruption
    // this guards against: dropping RESET while still appending post-reset
    // rows would mix two generations of file ids in one model, and stale
    // pre-reset rows would survive next to their replacement generation.
    // Freezing instead keeps exactly the generation that was current at the
    // terminal event — the last state the facade contract vouches for, with
    // file ids still backed by the retained scan database.
    if (terminalEventSeen_) {
        return;
    }

    switch (message.type) {
    case FacadeMessage::Type::Progress: {
        bytesScanned_ = static_cast<qulonglong>(message.progress.bytes_scanned);
        bytesTotal_ = static_cast<qulonglong>(message.progress.bytes_total);
        if (!rateBaselineCaptured_) {
            rateBaselineBytes_ = bytesScanned_;
            rateBaselineCaptured_ = true;
        }
        qint64 elapsedMs = accumulatedScanMs_;
        if (activeLegStartMs_ > 0) {
            elapsedMs += std::max<qint64>(0, QDateTime::currentMSecsSinceEpoch() - activeLegStartMs_);
        }
        elapsedMs = std::max<qint64>(1, elapsedMs);
        const qulonglong deltaBytes = bytesScanned_ >= rateBaselineBytes_
            ? (bytesScanned_ - rateBaselineBytes_)
            : bytesScanned_;
        scanRateBytesPerSec_ = static_cast<double>(deltaBytes) * 1000.0 / static_cast<double>(elapsedMs);
        if (message.progress.bytes_total > 0) {
            const double ratio = static_cast<double>(message.progress.bytes_scanned)
                / static_cast<double>(message.progress.bytes_total);
            const double clamped = ratio < 0.0 ? 0.0 : ratio > 1.0 ? 1.0 : ratio;
            progress_ = clamped;
        }
        emit progressChanged();
        break;
    }
    case FacadeMessage::Type::Results:
        resultsModel_.noteStreamed(static_cast<int>(message.streamedCount));
        // The visible count is the current model generation, not the facade's
        // cumulative progress counter: RESET replaces the result generation.
        setFilesFound(resultsModel_.totalCount());
        break;
    case FacadeMessage::Type::Event:
        handleScanEvent(message.eventKind, message.error);
        break;
    }
}

void ScanController::handleScanEvent(bb_scan_event_kind kind, const QString& error)
{
    // Controller state machine — every reachable transition, pinned by the
    // event-ordering lifecycle test:
    //
    //   Idle      → Scanning    startScan() success
    //   Idle      → Failed      startScan() synchronous failure (no scan
    //                           exists, so no terminal event can exist)
    //   Scanning  → Scanning    BB_SCAN_EVENT_RESET — the generation boundary
    //                           of a legitimately resumed scan re-walking
    //                           metadata; data reset, no state change
    //   Scanning  → Paused      BB_SCAN_EVENT_PAUSED
    //   Scanning  → Completed   BB_SCAN_EVENT_COMPLETED
    //   Scanning  → Idle        BB_SCAN_EVENT_STOPPED (cancel of a running
    //                           scan; no separate stopped state exists)
    //   Scanning  → Failed      BB_SCAN_EVENT_FAILED
    //   Paused    → Scanning    resume() slot success
    //   Paused    → Idle        BB_SCAN_EVENT_STOPPED (cancel of the paused
    //                           scan)
    //   Completed/Failed/stopped-Idle → Scanning   startScan() replacement
    //
    // Paused can never reach Completed/Failed directly: no scan worker
    // exists while paused, so a terminal event requires a resume first.
    // RESET can never follow a terminal event in legitimate traffic: within
    // one leg it precedes the leg's terminal event, and a new leg starts
    // only from a genuinely paused — never terminated — scan.
    //
    // Terminal lifecycle events are absorbing at the state-machine level:
    // once completion, cancellation, or failure has won, no later event may
    // reopen the state machine. deliverFacadeMessage additionally absorbs
    // the entire post-terminal stream uniformly — the state-machine
    // absorption here is defense in depth for direct reducer drives, while
    // the delivery-path absorption is what keeps the results generation
    // consistent.
    if (terminalEventSeen_) {
        return;
    }

    switch (kind) {
    case BB_SCAN_EVENT_RESET:
        // RESET is the generation boundary. Because every callback travels
        // the same queue, rows already in the model are exactly the pre-reset
        // generation and post-reset batches cannot arrive before this clear.
        resultsModel_.clearResults();
        setFilesFound(0);
        break;
    case BB_SCAN_EVENT_PAUSED:
        pauseScanClock();
        setState(Paused);
        writeSessionMeta(QStringLiteral("paused"));
        refreshForensicTelemetry();
        break;
    case BB_SCAN_EVENT_COMPLETED:
        // Completion is authoritative here — never progress reaching 1.0.
        terminalEventSeen_ = true;
        pauseScanClock();
        setProgress(1.0);
        setState(Completed);
        writeSessionMeta(QStringLiteral("completed"));
        refreshForensicTelemetry();
        break;
    case BB_SCAN_EVENT_STOPPED:
        terminalEventSeen_ = true;
        pauseScanClock();
        setState(Idle);
        writeSessionMeta(QStringLiteral("stopped"));
        break;
    case BB_SCAN_EVENT_FAILED:
        terminalEventSeen_ = true;
        pauseScanClock();
        setErrorMessage(error.isEmpty() ? tr("Scan failed") : error);
        setState(Failed);
        writeSessionMeta(QStringLiteral("failed"));
        break;
    }
}

std::shared_ptr<byteback::shell::PreviewGate> ScanController::previewGate_;

void ScanController::bindPreviewGate(std::shared_ptr<byteback::shell::PreviewGate> gate)
{
    previewGate_ = std::move(gate);
}

void ScanController::destroySession()
{
    // Always join every background worker unconditionally (even when session_
    // is already null) so raw-source hex/encryption futures cannot outlive this.
    ++contentGeneration_;
    ++expertGeneration_;
    ++hexGeneration_;
    ++hexTemplateGeneration_;
    ++textPreviewGeneration_;
    ++pdfPageCountGeneration_;
    ++driveInfoGeneration_;
    ++encryptionProbeGeneration_;
    ++recoveryGeneration_;
    stopAudioPreview();
    unmountVirtualDrive();
    recoveryFlushTimer_.stop();
    {
        std::lock_guard<std::mutex> lock(recoveryMutex_);
        pendingRecoveryItems_.clear();
        pendingRecoveryDone_ = 0;
        pendingRecoveryTotal_ = 0;
        pendingRecoveryProgressDirty_ = false;
    }
    waitBackgroundFutures();

    resultsModel_.setPageReader(nullptr);
    resultsModel_.setExtendedReaders(nullptr, nullptr, nullptr, nullptr, nullptr);
    if (previewGate_) {
        std::unique_lock lock(previewGate_->mutex);
        previewGate_->session = nullptr;
        ++previewGate_->sessionToken;
    }
    ++sessionToken_;
    openedSessionResumable_ = false;

    contentSearching_ = false;
    contentProgress_ = 0;
    contentMatches_.clear();
    contentError_.clear();
    expertBusy_ = false;
    expertStatusText_.clear();
    expertStatusError_ = false;
    hexLoading_ = false;
    hexDumpText_.clear();
    hexOffset_ = 0;
    hexBytesRead_ = 0;
    hexEntropy_ = 0.0;
    hexSearchHits_.clear();
    hexError_.clear();
    hexTemplateJson_.clear();
    hexTemplateLoading_ = false;
    textPreview_.clear();
    textPreviewLoading_ = false;
    timelineEvents_.clear();
    scanBadSectorCount_ = 0;
    scanBadSectorLbas_.clear();

    if (session_ != nullptr) {
        bb_scan_destroy(session_);
        session_ = nullptr;
    }
    scanDir_.reset();
    currentSessionId_.clear();
    currentSessionDir_.clear();
    emit contentChanged();
    emit expertBusyChanged();
    emit hexChanged();
    emit hexTemplateChanged();
    emit textPreviewChanged();
    emit forensicTelemetryChanged();
    emit sessionTokenChanged();
}

namespace {

struct DriveInfo {
    QVariantList partitions;
    QString partitionError;
    QVariantMap health;
};

void collectPartition(const bb_partition_info* part, void* user)
{
    QVariantMap row;
    row.insert(QStringLiteral("number"), part->index + 1);
    row.insert(QStringLiteral("type"), QString::fromUtf8(part->type));
    row.insert(QStringLiteral("startSector"), static_cast<qulonglong>(part->start_sector));
    row.insert(QStringLiteral("sizeSectors"), static_cast<qulonglong>(part->size_sectors));
    row.insert(QStringLiteral("offset"), static_cast<qulonglong>(part->start_sector));
    row.insert(QStringLiteral("sizeBlocks"), static_cast<qulonglong>(part->size_sectors));
    row.insert(QStringLiteral("sizeBytes"), static_cast<qulonglong>(part->size_sectors * 512ULL));
    row.insert(QStringLiteral("label"), QString::fromUtf8(part->label));
    row.insert(QStringLiteral("active"), part->is_active != 0);
    static_cast<QVariantList*>(user)->append(row);
}

// Runs on a worker thread; bb_last_error is thread-local, so it reads this thread's error.
DriveInfo readDriveInfo(const QByteArray driveId)
{
    DriveInfo info;
    if (bb_list_partitions(driveId.constData(), collectPartition, &info.partitions) < 0) {
        info.partitionError = QString::fromUtf8(bb_last_error());
    }
    bb_drive_health_info h{};
    if (bb_drive_health(driveId.constData(), &h) != 0) {
        info.health.insert(QStringLiteral("error"), QString::fromUtf8(bb_last_error()));
        return info;
    }
    info.health.insert(QStringLiteral("valid"), h.valid != 0);
    info.health.insert(QStringLiteral("model"), QString::fromUtf8(h.model));
    info.health.insert(QStringLiteral("health"), QString::fromUtf8(h.health));
    info.health.insert(QStringLiteral("temperatureC"), h.temperature_c);
    info.health.insert(QStringLiteral("powerOnHours"), h.power_on_hours);
    info.health.insert(QStringLiteral("reallocatedSectors"), h.reallocated_sectors);
    info.health.insert(QStringLiteral("pendingSectors"), h.pending_sectors);
    info.health.insert(QStringLiteral("isSsd"), h.is_ssd);
    info.health.insert(QStringLiteral("isNvme"), h.is_nvme != 0);
    info.health.insert(QStringLiteral("percentageUsed"), h.percentage_used);
    info.health.insert(QStringLiteral("verdict"), static_cast<int>(h.verdict));
    info.health.insert(QStringLiteral("availableSpare"), h.available_spare);
    info.health.insert(QStringLiteral("availableSpareThreshold"), h.available_spare_threshold);
    info.health.insert(QStringLiteral("criticalWarning"), h.critical_warning);
    info.health.insert(QStringLiteral("unsafeShutdowns"), static_cast<qulonglong>(h.unsafe_shutdowns));
    info.health.insert(QStringLiteral("mediaErrors"), static_cast<qulonglong>(h.media_errors));
    info.health.insert(QStringLiteral("totalBytesWritten"), static_cast<qulonglong>(h.total_bytes_written));

    QVariantList attributes;
    const uint32_t attributeCount = std::min<uint32_t>(h.attribute_count, static_cast<uint32_t>(BB_SMART_MAX_ATTRIBUTES));
    for (uint32_t i = 0; i < attributeCount; ++i) {
        const bb_smart_attribute_info& attr = h.attributes[i];
        QVariantMap row;
        row.insert(QStringLiteral("id"), attr.id);
        row.insert(QStringLiteral("idHex"), QStringLiteral("%1").arg(static_cast<int>(attr.id), 2, 16, QLatin1Char('0')).toUpper());
        row.insert(QStringLiteral("name"), QString::fromUtf8(attr.name));
        row.insert(QStringLiteral("value"), attr.value);
        row.insert(QStringLiteral("worst"), attr.worst);
        row.insert(QStringLiteral("threshold"), attr.threshold);
        row.insert(QStringLiteral("flags"), attr.flags);
        row.insert(QStringLiteral("preFailure"), attr.is_prefailure != 0);
        row.insert(QStringLiteral("rawValue"), static_cast<qulonglong>(attr.raw_value));
        attributes.append(row);
    }
    info.health.insert(QStringLiteral("attributes"), attributes);
    return info;
}

} // namespace

namespace {

struct ContentCtx {
    ScanController* self;
    int generation;
    std::atomic<bool>* stop;
    std::atomic<int> lastPct{-1};
    QVariantList matches;
};

int contentContinue(uint64_t current, uint64_t total, void* user)
{
    auto* ctx = static_cast<ContentCtx*>(user);
    if (total > 0) {
        const int pct = static_cast<int>(std::min<uint64_t>(100, current * 100 / total));
        if (ctx->lastPct.exchange(pct) != pct) {
            ScanController* self = ctx->self;
            const int gen = ctx->generation;
            QMetaObject::invokeMethod(self, [self, gen, pct] {
                QMetaObject::invokeMethod(self, "reportContentProgress", Qt::DirectConnection,
                                          Q_ARG(int, gen), Q_ARG(int, pct));
            }, Qt::QueuedConnection);
        }
    }
    return ctx->stop->load() ? 0 : 1;
}

void collectContentMatch(const bb_file_entry* entry, void* user)
{
    QVariantMap row;
    row.insert(QStringLiteral("fileId"), static_cast<qulonglong>(entry->file_id));
    row.insert(QStringLiteral("name"), QString::fromUtf8(entry->name));
    row.insert(QStringLiteral("path"), QString::fromUtf8(entry->path));
    row.insert(QStringLiteral("sizeBytes"), static_cast<qulonglong>(entry->size_bytes));
    static_cast<ContentCtx*>(user)->matches.append(row);
}

// Runs on a worker thread; bb_last_error is thread-local, so the error read here belongs to this search.
ContentOutcome searchContentWorker(ScanController* self, int generation, bb_scan_session* session,
                                   QByteArray query, bool useRegex,
                                   std::shared_ptr<std::atomic<bool>> stop)
{
    ContentCtx ctx{self, generation, stop.get(), {-1}, {}};
    ContentOutcome out;
    const int n = bb_content_search(session, query.constData(), useRegex ? 1 : 0, contentContinue,
                                    collectContentMatch, &ctx);
    if (n == -2) {
        out.error = ScanController::tr("Search stopped. Start it again to search the content.");
    } else if (n < 0) {
        out.error = QString::fromUtf8(bb_last_error());
    }
    out.matches = ctx.matches;
    return out;
}

} // namespace

bool ScanController::recoveryRunning() const { return recoveryRunning_; }
bool ScanController::recoveryCancelled() const { return recoveryCancelled_; }
int ScanController::recoveryDone() const { return recoveryDone_; }
int ScanController::recoveryTotal() const { return recoveryTotal_; }
int ScanController::recoveredCount() const { return recoveredCount_; }
int ScanController::skippedCount() const { return skippedCount_; }
QString ScanController::recoveryError() const { return recoveryError_; }
QString ScanController::recoveryFolder() const { return recoveryFolder_; }
RecoveryModel* ScanController::recoveryResults() { return &recoveryResults_; }

QVariantList ScanController::partitions() const { return partitions_; }
QString ScanController::partitionError() const { return partitionError_; }
QVariantMap ScanController::health() const { return health_; }
bool ScanController::driveInfoLoading() const { return driveInfoLoading_; }

ExpertTools* ScanController::tools() { return &tools_; }
QString ScanController::sourceId() const { return driveId_; }
QString ScanController::sourceLabel() const { return currentSessionLabel_.isEmpty() ? driveId_ : currentSessionLabel_; }
QVariantList ScanController::contentMatches() const { return contentMatches_; }
bool ScanController::contentSearching() const { return contentSearching_; }
QString ScanController::contentError() const { return contentError_; }

void ScanController::searchContent(const QString& query, bool useRegex)
{
    if (session_ == nullptr || contentSearching_ || query.trimmed().isEmpty() ||
        state_ == Scanning || state_ == Paused) {
        return;
    }
    const int generation = ++contentGeneration_;
    contentSearching_ = true;
    contentProgress_ = 0;
    contentError_.clear();
    contentMatches_.clear();
    emit contentChanged();
    auto* watcher = new QFutureWatcher<ContentOutcome>(this);
    connect(watcher, &QFutureWatcher<ContentOutcome>::finished, this, [this, watcher, generation] {
        const ContentOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (generation != contentGeneration_) {
            return;
        }
        contentSearching_ = false;
        contentProgress_ = 100;
        contentMatches_ = outcome.matches;
        contentError_ = outcome.error;
        emit contentChanged();
    });
    contentStop_ = std::make_shared<std::atomic<bool>>(false);
    contentFuture_ = QtConcurrent::run(searchContentWorker, this, generation, session_, query.toUtf8(), useRegex, contentStop_);
    watcher->setFuture(contentFuture_);
}

void ScanController::stopContentSearch()
{
    if (contentStop_) {
        contentStop_->store(true);
    }
}

void ScanController::reportContentProgress(int generation, int percent)
{
    if (generation != contentGeneration_ || !contentSearching_) return;
    if (contentProgress_ != percent) {
        contentProgress_ = percent;
        emit contentChanged();
    }
}

void ScanController::loadDriveInfo()
{
    loadDriveInfoFor(driveId_);
}

void ScanController::loadDriveInfoFor(const QString& sourceId)
{
    if (sourceId.trimmed().isEmpty()) {
        return;
    }
    // A result that arrives after a newer request or a new scan is dropped.
    const int generation = ++driveInfoGeneration_;
    partitions_.clear();
    partitionError_.clear();
    health_.clear();
    driveInfoLoading_ = true;
    emit driveInfoChanged();
    auto* watcher = new QFutureWatcher<DriveInfo>(this);
    connect(watcher, &QFutureWatcher<DriveInfo>::finished, this, [this, watcher, generation] {
        const DriveInfo info = watcher->result();
        watcher->deleteLater();
        if (generation != driveInfoGeneration_) {
            return;
        }
        partitions_ = info.partitions;
        partitionError_ = info.partitionError;
        health_ = info.health;
        driveInfoLoading_ = false;
        emit driveInfoChanged();
    });
    pendingDriveInfoFutures_.erase(
        std::remove_if(pendingDriveInfoFutures_.begin(), pendingDriveInfoFutures_.end(),
                       [](const QFuture<void>& f) { return f.isFinished(); }),
        pendingDriveInfoFutures_.end());
    QFuture<DriveInfo> fut = QtConcurrent::run(readDriveInfo, sourceId.toUtf8());
    pendingDriveInfoFutures_.append(fut.then([](const DriveInfo&) {}));
    watcher->setFuture(fut);
}

void ScanController::refreshSessions()
{
    recentSessions_.clear();
    interruptedSession_.clear();
    const QDir root(sessionsRootPath());
    if (!root.exists()) {
        emit recentSessionsChanged();
        return;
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
        if (updatedAt > 0 && (now - updatedAt) > kRetentionSecs && dirName != currentSessionId_) {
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
        recentSessions_.append(item);
        if (interruptedSession_.isEmpty() &&
            item.value(QStringLiteral("resumable")).toBool() &&
            item.value(QStringLiteral("id")).toString() != currentSessionId_) {
            interruptedSession_ = item;
        }
    }
    emit recentSessionsChanged();
}

bool ScanController::openSession(const QString& sessionId, bool resumeScan, const QString& secret)
{
    if (state_ == Scanning || state_ == Paused || recoveryRunning_) {
        setErrorMessage(tr("Finish or stop the active operation before opening another session."));
        return false;
    }
    if (!isValidSessionId(sessionId)) {
        setErrorMessage(tr("Invalid session identifier."));
        return false;
    }
    const QString dirPath = QDir(sessionsRootPath()).filePath(sessionId);
    const QString metaPath = QDir(dirPath).filePath(QStringLiteral("meta.json"));
    const QString dbPath = QDir(dirPath).filePath(QStringLiteral("scan.db"));
    QFile f(metaPath);
    if (!QFileInfo::exists(dbPath) || !f.open(QIODevice::ReadOnly)) {
        setErrorMessage(tr("This saved session is missing or unreadable."));
        return false;
    }
    const QJsonObject obj = QJsonDocument::fromJson(f.readAll()).object();
    const QString sourceId = obj.value(QStringLiteral("sourceId")).toString();
    if (sourceId.isEmpty()) {
        setErrorMessage(tr("This saved session metadata is incomplete."));
        return false;
    }

    const QByteArray srcUtf8 = sourceId.toUtf8();
    const QByteArray dbUtf8 = dbPath.toUtf8();
    int unlockKind = BB_UNLOCK_NONE;
    int openedEncryptionKind = BB_ENCRYPTION_NONE;
    QByteArray secretUtf8;
    {
        const qint64 pStart = static_cast<qint64>(obj.value(QStringLiteral("partitionStart")).toDouble(-1));
        const int detectedEnc = bb_detect_encryption_at(srcUtf8.constData(), pStart > 0 ? static_cast<uint64_t>(pStart) : 0);
        const int savedEnc = obj.value(QStringLiteral("encryptionKind")).toInt(0);
        const int enc = detectedEnc > 0 ? detectedEnc
                                        : (savedEnc == BB_ENCRYPTION_VERACRYPT ? BB_ENCRYPTION_VERACRYPT : BB_ENCRYPTION_NONE);
        openedEncryptionKind = enc;
        if (enc > 0) {
            const int u = unlockKindFor(enc, secret);
            if (u < 0) {
                setErrorMessage(tr("Enter the password to open this encrypted session."));
                return false;
            }
            unlockKind = u;
            secretUtf8 = secret.toUtf8();
        }
    }

    destroySession();
    resetRecovery();
    resultsModel_.clearResults(true);
    setFilesFound(0);
    setErrorMessage(QString());
    setScanDbOnEvidence(false);

    int resumable = 0;
    double dbProgress = 0.0;
    session_ = bb_scan_open_ex(srcUtf8.constData(), dbUtf8.constData(),
                               unlockKind, secretUtf8.isEmpty() ? nullptr : secretUtf8.constData(),
                               &ScanController::progressCallback,
                               &ScanController::resultsCallback,
                               &ScanController::eventCallback, this,
                               &resumable, &dbProgress);
    if (!session_) {
        setState(Idle);
        setErrorMessage(QString::fromUtf8(bb_last_error()));
        refreshSessions();
        return false;
    }

    const bool sourceChanged = (driveId_ != sourceId);
    driveId_ = sourceId;
    if (sourceChanged) emit sourceIdChanged();
    const bool newDeep = obj.value(QStringLiteral("deep")).toBool(true);
    if (deepScan_ != newDeep) {
        deepScan_ = newDeep;
        emit deepScanChanged();
    }
    currentSessionId_ = sessionId;
    currentSessionDir_ = dirPath;
    currentSessionLabel_ = obj.value(QStringLiteral("label")).toString(sourceId);
    currentPartitionStart_ = static_cast<qint64>(obj.value(QStringLiteral("partitionStart")).toDouble(-1));
    currentPartitionSize_ = static_cast<qulonglong>(obj.value(QStringLiteral("partitionSize")).toDouble(0));
    currentEncryptionKind_ = openedEncryptionKind;
    currentSessionCreatedAt_ = static_cast<qint64>(obj.value(QStringLiteral("createdAt")).toDouble());
    terminalEventSeen_ = (resumable == 0);
    bindSessionReaders();

    uint64_t total = 0;
    uint32_t gen = 0;
    if (bb_count_files_ex(session_, nullptr, &total, &gen) == 0) {
        resultsModel_.noteStreamed(static_cast<int>(std::min<uint64_t>(total, INT_MAX)));
        setFilesFound(resultsModel_.totalCount());
    }
    resultsModel_.reload();
    refreshForensicTelemetry();

    if (resumeScan && resumable != 0) {
        scanStartedMs_ = QDateTime::currentMSecsSinceEpoch();
        accumulatedScanMs_ = 0;
        activeLegStartMs_ = scanStartedMs_;
        rateBaselineBytes_ = 0;
        rateBaselineCaptured_ = false;
        scanRateBytesPerSec_ = 0.0;
        openedSessionResumable_ = false;
        setProgress(dbProgress);
        setState(Paused);
        if (bb_scan_resume(session_) == 0) {
            setState(Scanning);
            writeSessionMeta(QStringLiteral("scanning"));
            return true;
        }
        const QString err = QString::fromUtf8(bb_last_error());
        destroySession();
        setState(Idle);
        setErrorMessage(err);
        refreshSessions();
        return false;
    }

    // Browse-only open of a paused/interrupted session stays in Completed so the
    // user is never locked out of navigation, while openedSessionResumable lets
    // ResultsPage offer a one-click Resume button.
    openedSessionResumable_ = (resumable != 0);
    setProgress(resumable ? dbProgress : 1.0);
    setState(Completed);
    emit stateChanged();
    refreshSessions();
    return true;
}

bool ScanController::resumeOpenedSession()
{
    if (!openedSessionResumable_ || session_ == nullptr || state_ == Scanning || recoveryRunning_) {
        return false;
    }
    terminalEventSeen_ = false;
    scanStartedMs_ = QDateTime::currentMSecsSinceEpoch();
    accumulatedScanMs_ = 0;
    activeLegStartMs_ = scanStartedMs_;
    rateBaselineBytes_ = 0;
    rateBaselineCaptured_ = false;
    scanRateBytesPerSec_ = 0.0;
    openedSessionResumable_ = false;
    setState(Paused);
    if (bb_scan_resume(session_) == 0) {
        setState(Scanning);
        writeSessionMeta(QStringLiteral("scanning"));
        return true;
    }
    const QString err = QString::fromUtf8(bb_last_error());
    setState(Completed);
    setErrorMessage(err);
    return false;
}

bool ScanController::deleteSession(const QString& sessionId)
{
    if (!isValidSessionId(sessionId) || sessionId == currentSessionId_) {
        return false;
    }
    const QDir root(sessionsRootPath());
    const QFileInfo fi(root.filePath(sessionId));
    if (!fi.exists() || !fi.isDir() || fi.isSymLink()) {
        return false;
    }
    QDir dir(fi.absoluteFilePath());
    const bool ok = dir.removeRecursively();
    refreshSessions();
    return ok;
}

QVariantList ScanController::recentSessions() const
{
    return recentSessions_;
}

QVariantMap ScanController::interruptedSession() const
{
    return interruptedSession_;
}

QString ScanController::language() const
{
    return byteback::shell::currentLanguage();
}

void ScanController::setLanguage(const QString& lang)
{
    byteback::shell::setCurrentLanguage(lang);
    emit languageChanged();
}

void ScanController::toggleLanguage()
{
    setLanguage(language() == QStringLiteral("tr") ? QStringLiteral("en") : QStringLiteral("tr"));
}

void ScanController::startRecovery(const QString& destination, bool preserveStructure,
                                   int conflictPolicy, bool repairMedia)
{
    if (session_ == nullptr || recoveryRunning_ || destination.trimmed().isEmpty()) {
        return;
    }
    const QVariantList selected = resultsModel_.selectedRows();
    if (selected.isEmpty()) {
        return;
    }
    std::vector<uint64_t> ids;
    ids.reserve(static_cast<size_t>(selected.size()));
    recoveryNames_.clear();
    recoveryNames_.reserve(selected.size());
    const QString placeholderPrefix = ResultsModel::tr("File #");
    QHash<uint64_t, int> needsRealName;
    for (const QVariant& entry : selected) {
        const QVariantMap row = entry.toMap();
        const uint64_t fid = row.value(QStringLiteral("fileId")).toULongLong();
        const QString name = row.value(QStringLiteral("name")).toString();
        const int idx = static_cast<int>(ids.size());
        ids.push_back(fid);
        recoveryNames_.append(name);
        if (name.isEmpty() || name.startsWith(placeholderPrefix)) {
            needsRealName.insert(fid, idx);
        }
    }
    if (!needsRealName.isEmpty() && session_ != nullptr) {
        constexpr uint32_t kPage = 500;
        std::vector<bb_file_entry> page(kPage);
        uint64_t cursor = 0;
        while (!needsRealName.isEmpty()) {
            uint32_t count = 0;
            uint32_t gen = 0;
            if (bb_query_files(session_, cursor, kPage, page.data(), &count, &gen) != 0 || count == 0) {
                break;
            }
            for (uint32_t i = 0; i < count; ++i) {
                auto it = needsRealName.find(page[i].file_id);
                if (it != needsRealName.end()) {
                    const QString realName = QString::fromUtf8(page[i].name);
                    if (!realName.isEmpty()) {
                        recoveryNames_[it.value()] = realName;
                    }
                    needsRealName.erase(it);
                }
            }
            cursor = page[count - 1].file_id;
        }
    }
    recoveryResults_.clear();
    recoveryIndex_ = 0;
    recoveryDone_ = 0;
    recoveryTotal_ = static_cast<int>(ids.size());
    recoveredCount_ = 0;
    skippedCount_ = 0;
    recoveryCancelled_ = false;
    recoveryError_.clear();
    recoveryFolder_ = destination;
    ++recoveryGeneration_;
    {
        std::lock_guard<std::mutex> lock(recoveryMutex_);
        pendingRecoveryItems_.clear();
        pendingRecoveryDone_ = 0;
        pendingRecoveryTotal_ = recoveryTotal_;
        pendingRecoveryProgressDirty_ = false;
    }
    // The engine copies the destination, and results come back in request order.
    const QByteArray folder = destination.toUtf8();
    bb_recover_options ropts{};
    ropts.preserve_structure = preserveStructure ? 1 : 0;
    ropts.repair_corrupted_media = repairMedia ? 1 : 0;
    ropts.conflict_policy = (conflictPolicy >= BB_CONFLICT_RENAME &&
                             conflictPolicy <= BB_CONFLICT_OVERWRITE)
                                ? conflictPolicy
                                : BB_CONFLICT_RENAME;
    if (bb_recover_files_ex(session_, ids.data(), static_cast<uint32_t>(ids.size()), folder.constData(),
                            &ropts, &ScanController::recoveryProgressCallback,
                            &ScanController::recoveryResultCallback, this) != 0) {
        byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::RecoveryRejected);
        const QString rawErr = QString::fromUtf8(bb_last_error()).toLower();
        if (rawErr.contains(QStringLiteral("space")) || rawErr.contains(QStringLiteral("full"))) {
            recoveryError_ = tr("Not enough free space in the chosen folder. Free up space or pick another drive.");
        } else if (rawErr.contains(QStringLiteral("does not exist")) || rawErr.contains(QStringLiteral("not found"))) {
            recoveryError_ = tr("The chosen folder could not be found. Pick an existing folder on another drive.");
        } else if (rawErr.contains(QStringLiteral("source")) || rawErr.contains(QStringLiteral("evidence")) ||
                   rawErr.contains(QStringLiteral("same"))) {
            recoveryError_ = tr("This folder is on the drive you are recovering from. Choose a folder on a different drive.");
        } else {
            recoveryError_ = tr("This folder cannot be used for recovery. Choose a folder on a different drive.");
        }
        recoveryTotal_ = 0;
        emit recoveryChanged();
        return;
    }
    recoveryRunning_ = true;
    recoveryFlushTimer_.start();
    emit recoveryChanged();
}

void ScanController::stopRecovery()
{
    if (recoveryRunning_) {
        recoveryCancelled_ = true;
        bb_recover_cancel(session_);
        emit recoveryChanged();
    }
}

void ScanController::resetRecovery()
{
    if (recoveryRunning_) return;
    recoveryFlushTimer_.stop();
    ++recoveryGeneration_;
    {
        std::lock_guard<std::mutex> lock(recoveryMutex_);
        pendingRecoveryItems_.clear();
        pendingRecoveryDone_ = 0;
        pendingRecoveryTotal_ = 0;
        pendingRecoveryProgressDirty_ = false;
    }
    recoveryResults_.clear();
    recoveryNames_.clear();
    recoveryIndex_ = 0;
    recoveryDone_ = 0;
    recoveryTotal_ = 0;
    recoveredCount_ = 0;
    skippedCount_ = 0;
    recoveryCancelled_ = false;
    recoveryError_.clear();
    recoveryFolder_.clear();
    emit recoveryChanged();
}

void ScanController::recoveryProgressCallback(uint32_t done, uint32_t total, void* user)
{
    auto* self = static_cast<ScanController*>(user);
    bool scheduleImmediate = false;
    {
        std::lock_guard<std::mutex> lock(self->recoveryMutex_);
        self->pendingRecoveryDone_ = static_cast<int>(done);
        self->pendingRecoveryTotal_ = static_cast<int>(total);
        self->pendingRecoveryProgressDirty_ = true;
        scheduleImmediate = (total > 0 && done >= total);
    }
    if (scheduleImmediate) {
        QMetaObject::invokeMethod(self, [self] {
            self->flushRecoveryBatch();
        }, Qt::QueuedConnection);
    }
}

void ScanController::recoveryResultCallback(const bb_recover_result* result, void* user)
{
    auto* self = static_cast<ScanController*>(user);
    const bool recovered = result->status == BB_RECOVER_OK;
    int outcomeKind = RecoveryModel::Failed;
    QString outcome;
    switch (result->status) {
    case BB_RECOVER_OK:
        outcomeKind = RecoveryModel::Recovered;
        outcome = result->repaired ? tr("Recovered (repaired)") : tr("Recovered");
        break;
    case BB_RECOVER_SOURCE_GONE:
        outcome = tr("Not recovered. The file's data is no longer on this drive.");
        break;
    case BB_RECOVER_WRITE_FAILED:
        outcome = tr("Not recovered. The file could not be saved to this folder.");
        break;
    case BB_RECOVER_SKIPPED:
        outcomeKind = RecoveryModel::Skipped;
        outcome = tr("Skipped. A file with the same name already exists.");
        break;
    default:
        outcome = tr("Not recovered. Recovery stopped. Any partial copy is incomplete.");
        break;
    }
    bool scheduleImmediate = false;
    {
        std::lock_guard<std::mutex> lock(self->recoveryMutex_);
        self->pendingRecoveryItems_.push_back({outcome, recovered, outcomeKind});
        // Immediate wakeup when the batch finishes or reaches a full page chunk.
        if (self->pendingRecoveryTotal_ > 0 &&
            (self->pendingRecoveryDone_ >= self->pendingRecoveryTotal_ ||
             self->pendingRecoveryItems_.size() == 256)) {
            scheduleImmediate = true;
        }
    }
    if (scheduleImmediate) {
        QMetaObject::invokeMethod(self, [self] {
            self->flushRecoveryBatch();
        }, Qt::QueuedConnection);
    }
}

void ScanController::flushRecoveryBatch()
{
    QVector<PendingRecoveryItem> items;
    int done = 0;
    int total = 0;
    bool progressDirty = false;
    {
        std::lock_guard<std::mutex> lock(recoveryMutex_);
        items.swap(pendingRecoveryItems_);
        done = pendingRecoveryDone_;
        total = pendingRecoveryTotal_;
        progressDirty = pendingRecoveryProgressDirty_;
        pendingRecoveryProgressDirty_ = false;
    }
    if (items.isEmpty() && !progressDirty) {
        return;
    }
    if (progressDirty) {
        recoveryDone_ = done;
        recoveryTotal_ = total;
    }
    if (!items.isEmpty()) {
        QVector<RecoveryModel::Entry> batch;
        batch.reserve(items.size());
        for (const PendingRecoveryItem& it : items) {
            const QString name = recoveryIndex_ < recoveryNames_.size() ? recoveryNames_.at(recoveryIndex_) : QString();
            ++recoveryIndex_;
            batch.push_back({name, it.outcome, it.recovered, it.outcomeKind});
            if (it.outcomeKind == RecoveryModel::Recovered) {
                ++recoveredCount_;
            } else if (it.outcomeKind == RecoveryModel::Skipped) {
                ++skippedCount_;
            }
        }
        recoveryResults_.appendBatch(batch);
    }
    emit recoveryChanged();
    finishRecoveryIfDone();
}

void ScanController::setRecoveryProgress(int done, int total)
{
    recoveryDone_ = done;
    recoveryTotal_ = total;
    emit recoveryChanged();
    finishRecoveryIfDone();
}

void ScanController::appendRecoveryResult(const QString& outcome, bool recovered)
{
    const QString name = recoveryIndex_ < recoveryNames_.size() ? recoveryNames_.at(recoveryIndex_) : QString();
    ++recoveryIndex_;
    recoveryResults_.append(name, outcome, recovered);
    if (recovered) {
        ++recoveredCount_;
    }
    emit recoveryChanged();
    finishRecoveryIfDone();
}

void ScanController::finishRecoveryIfDone()
{
    if (!recoveryRunning_ || recoveryIndex_ < recoveryTotal_ || recoveryDone_ < recoveryTotal_) {
        return;
    }
    recoveryFlushTimer_.stop();
    recoveryRunning_ = false;
    emit recoveryChanged();
}

QString ScanController::hexDump(qulonglong fileId)
{
    if (session_ == nullptr) {
        return QString();
    }
    constexpr int kBufferBytes = 64 * 1024;
    constexpr int kDumpBytes = 512;
    QByteArray buffer(kBufferBytes, Qt::Uninitialized);
    const int n = bb_read_prefix(session_, fileId, reinterpret_cast<uint8_t*>(buffer.data()), kBufferBytes);
    if (n < 0) {
        return tr("Could not read this file. %1").arg(QString::fromUtf8(bb_last_error()));
    }
    buffer.truncate(n);
    return formatHexDump(buffer, kDumpBytes);
}

QVariantMap ScanController::hexPage(qulonglong fileId, qulonglong offset, int pageSize)
{
    QVariantMap out;
    if (session_ == nullptr) {
        out.insert(QStringLiteral("error"), tr("No scan session is active."));
        return out;
    }
    const uint32_t want = static_cast<uint32_t>(std::clamp(pageSize, 64, 4096));
    QByteArray buffer(static_cast<qsizetype>(want), Qt::Uninitialized);
    uint32_t got = 0;
    if (bb_read_file_range(session_, fileId, offset, want,
                           reinterpret_cast<uint8_t*>(buffer.data()), &got) != 0) {
        out.insert(QStringLiteral("error"), QString::fromUtf8(bb_last_error()));
        return out;
    }
    buffer.truncate(static_cast<qsizetype>(got));
    const double entropy = bb_calc_entropy(reinterpret_cast<const uint8_t*>(buffer.constData()), got);

    out.insert(QStringLiteral("text"), formatHexLines(buffer, offset));
    out.insert(QStringLiteral("bytesRead"), static_cast<int>(got));
    out.insert(QStringLiteral("offset"), offset);
    out.insert(QStringLiteral("entropy"), entropy);
    return out;
}

void ScanController::loadHexPageAsync(qulonglong fileId, qulonglong offset, int pageSize, bool rawSource)
{
    if (!rawSource && session_ == nullptr) {
        hexError_ = tr("No scan session is active.");
        emit hexChanged();
        return;
    }
    if (rawSource && driveId_.trimmed().isEmpty()) {
        hexError_ = tr("No source drive or image is loaded.");
        emit hexChanged();
        return;
    }
    const int gen = ++hexGeneration_;
    hexFileId_ = fileId;
    hexPageSize_ = pageSize;
    hexRawSource_ = rawSource;
    hexLoading_ = true;
    hexError_.clear();
    emit hexChanged();

    bb_scan_session* sess = session_;
    const QByteArray srcUtf8 = driveId_.toUtf8();
    const uint32_t want = static_cast<uint32_t>(std::clamp(pageSize, 64, 4096));
    auto* watcher = new QFutureWatcher<QVariantMap>(this);
    connect(watcher, &QFutureWatcher<QVariantMap>::finished, this, [this, watcher, gen] {
        const QVariantMap res = watcher->result();
        watcher->deleteLater();
        if (gen != hexGeneration_) return;
        hexLoading_ = false;
        hexError_ = res.value(QStringLiteral("error")).toString();
        if (hexError_.isEmpty()) {
            hexDumpText_ = res.value(QStringLiteral("text")).toString();
            hexBytesRead_ = res.value(QStringLiteral("bytesRead")).toInt();
            hexOffset_ = res.value(QStringLiteral("offset")).toULongLong();
            hexEntropy_ = res.value(QStringLiteral("entropy")).toDouble();
        } else {
            hexDumpText_.clear();
            hexBytesRead_ = 0;
            hexEntropy_ = 0.0;
        }
        emit hexChanged();
    });
    pendingHexFutures_.erase(
        std::remove_if(pendingHexFutures_.begin(), pendingHexFutures_.end(),
                       [](const QFuture<QVariantMap>& f) { return f.isFinished(); }),
        pendingHexFutures_.end());
    QFuture<QVariantMap> fut = QtConcurrent::run([sess, srcUtf8, fileId, offset, want, rawSource] {
        QVariantMap out;
        QByteArray buffer(static_cast<qsizetype>(want), Qt::Uninitialized);
        uint32_t got = 0;
        const int rc = rawSource
            ? bb_read_source_range(srcUtf8.constData(), offset, want,
                                   reinterpret_cast<uint8_t*>(buffer.data()), &got)
            : bb_read_file_range(sess, fileId, offset, want,
                                 reinterpret_cast<uint8_t*>(buffer.data()), &got);
        if (rc != 0) {
            out.insert(QStringLiteral("error"), QString::fromUtf8(bb_last_error()));
            return out;
        }
        buffer.truncate(static_cast<qsizetype>(got));
        out.insert(QStringLiteral("text"), formatHexLines(buffer, offset));
        out.insert(QStringLiteral("bytesRead"), static_cast<int>(got));
        out.insert(QStringLiteral("offset"), offset);
        out.insert(QStringLiteral("entropy"),
                   bb_calc_entropy(reinterpret_cast<const uint8_t*>(buffer.constData()), got));
        return out;
    });
    pendingHexFutures_.append(fut);
    watcher->setFuture(fut);
}

void ScanController::decodeHexTemplateAsync(const QString& templateName, qint64 offsetArg)
{
    if (!hexRawSource_ && session_ == nullptr) {
        hexTemplateJson_.clear();
        hexTemplateLoading_ = false;
        emit hexTemplateChanged();
        return;
    }
    const int gen = ++hexTemplateGeneration_;
    hexTemplateLoading_ = true;
    emit hexTemplateChanged();

    bb_scan_session* sess = session_;
    const QByteArray srcUtf8 = driveId_.toUtf8();
    const qulonglong fileId = hexFileId_;
    const qulonglong offset = offsetArg >= 0 ? static_cast<qulonglong>(offsetArg) : hexOffset_;
    const bool rawSource = hexRawSource_;
    const QByteArray nameUtf8 = templateName.toUtf8();
    auto* watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, gen] {
        const QString json = watcher->result();
        watcher->deleteLater();
        if (gen != hexTemplateGeneration_) return;
        hexTemplateJson_ = json;
        hexTemplateLoading_ = false;
        emit hexTemplateChanged();
    });
    pendingHexTemplateFutures_.erase(
        std::remove_if(pendingHexTemplateFutures_.begin(), pendingHexTemplateFutures_.end(),
                       [](const QFuture<QString>& f) { return f.isFinished(); }),
        pendingHexTemplateFutures_.end());
    const QFuture<QString> fut = QtConcurrent::run(
        [sess, srcUtf8, fileId, offset, rawSource, nameUtf8] {
            // Templates run past one sector rarely; 4 KiB covers every decoder.
            constexpr uint32_t kCap = 4096;
            QByteArray buffer(static_cast<qsizetype>(kCap), Qt::Uninitialized);
            uint32_t got = 0;
            const int rc = rawSource
                ? bb_read_source_range(srcUtf8.constData(), offset, kCap,
                                       reinterpret_cast<uint8_t*>(buffer.data()), &got)
                : bb_read_file_range(sess, fileId, offset, kCap,
                                     reinterpret_cast<uint8_t*>(buffer.data()), &got);
            if (rc != 0 || got == 0) return QString();
            // bb_read_file_range clamps each call to 64 KiB, so one read is enough.
            QByteArray json(32768, Qt::Uninitialized);
            const int n = bb_hex_decode_template(
                reinterpret_cast<const uint8_t*>(buffer.constData()), got,
                nameUtf8.isEmpty() ? nullptr : nameUtf8.constData(),
                json.data(), static_cast<uint32_t>(json.size()));
            if (n <= 0) return QString();
            json.truncate(n);
            return QString::fromUtf8(json);
        });
    pendingHexTemplateFutures_.append(fut);
    watcher->setFuture(fut);
}

qulonglong ScanController::selectedTotalBytes() const
{
    return resultsModel_.selectedTotalBytes();
}

qulonglong ScanController::destAvailableBytes() const
{
    return destAvailableBytes_;
}


void ScanController::updateDestSpace(const QString& folder)
{
    const QByteArray folderUtf8 = QDir::fromNativeSeparators(folder).toUtf8();
    auto* watcher = new QFutureWatcher<qulonglong>(this);
    connect(watcher, &QFutureWatcher<qulonglong>::finished, this, [this, watcher] {
        const qulonglong avail = watcher->result();
        watcher->deleteLater();
        if (avail != destAvailableBytes_) {
            destAvailableBytes_ = avail;
            emit destAvailableBytesChanged();
        }
    });
    watcher->setFuture(QtConcurrent::run([folderUtf8] {
        uint64_t avail = 0;
        if (folderUtf8.isEmpty() ||
            bb_check_dest_space(folderUtf8.constData(), &avail) != 0) {
            return static_cast<qulonglong>(0);
        }
        return static_cast<qulonglong>(avail);
    }));
}

void ScanController::searchSourceHexAsync(const QString& query, bool isHex)
{
    if (driveId_.trimmed().isEmpty() || query.trimmed().isEmpty()) {
        hexError_ = tr("Enter a hex or text pattern to search.");
        emit hexChanged();
        return;
    }
    QByteArray needle;
    if (isHex) {
        QString cleaned = query;
        cleaned.remove(QLatin1Char(' '));
        cleaned.remove(QLatin1Char('\t'));
        cleaned.remove(QStringLiteral("0x"), Qt::CaseInsensitive);
        static const QRegularExpression kHexOnly(QStringLiteral("^[0-9A-Fa-f]+$"));
        if (cleaned.isEmpty() || (cleaned.size() % 2) != 0 || !kHexOnly.match(cleaned).hasMatch()) {
            hexError_ = tr("Enter an even number of valid hexadecimal characters (e.g. 89 50 4E 47).");
            emit hexChanged();
            return;
        }
        needle = QByteArray::fromHex(cleaned.toLatin1());
        if (needle.isEmpty() || needle.size() > 64) {
            hexError_ = tr("Pattern must be between 1 and 64 bytes.");
            emit hexChanged();
            return;
        }
    } else {
        needle = query.toUtf8();
        if (needle.isEmpty() || needle.size() > 64) {
            hexError_ = tr("Pattern must be between 1 and 64 bytes.");
            emit hexChanged();
            return;
        }
    }

    const int gen = ++hexGeneration_;
    hexLoading_ = true;
    hexError_.clear();
    hexSearchHits_.clear();
    emit hexChanged();

    const QByteArray srcUtf8 = driveId_.toUtf8();
    auto* watcher = new QFutureWatcher<QVariantMap>(this);
    connect(watcher, &QFutureWatcher<QVariantMap>::finished, this, [this, watcher, gen] {
        const QVariantMap res = watcher->result();
        watcher->deleteLater();
        if (gen != hexGeneration_) return;
        hexLoading_ = false;
        hexError_ = res.value(QStringLiteral("error")).toString();
        hexSearchHits_ = res.value(QStringLiteral("hits")).toList();
        emit hexChanged();
    });
    pendingHexFutures_.erase(
        std::remove_if(pendingHexFutures_.begin(), pendingHexFutures_.end(),
                       [](const QFuture<QVariantMap>& f) { return f.isFinished(); }),
        pendingHexFutures_.end());
    QFuture<QVariantMap> fut = QtConcurrent::run([srcUtf8, needle] {
        QVariantMap out;
        std::array<uint64_t, 64> offsets{};
        uint32_t count = 0;
        if (bb_hex_search_source(srcUtf8.constData(),
                                 reinterpret_cast<const uint8_t*>(needle.constData()),
                                 static_cast<uint32_t>(needle.size()),
                                 offsets.data(), static_cast<uint32_t>(offsets.size()), &count) != 0) {
            out.insert(QStringLiteral("error"), QString::fromUtf8(bb_last_error()));
            return out;
        }
        QVariantList list;
        for (uint32_t i = 0; i < count; ++i) {
            list.append(static_cast<qulonglong>(offsets[i]));
        }
        out.insert(QStringLiteral("hits"), list);
        return out;
    });
    pendingHexFutures_.append(fut);
    watcher->setFuture(fut);
}

QString ScanController::readTextPreview(qulonglong fileId)
{
    if (session_ == nullptr || fileId == 0) return {};
    constexpr uint32_t kCap = 64 * 1024;
    QByteArray buf(static_cast<qsizetype>(kCap), Qt::Uninitialized);
    bb_preview_info info{};
    const int n = bb_read_preview(session_, fileId, reinterpret_cast<uint8_t*>(buf.data()), kCap, &info);
    if (n <= 0 || info.kind != BB_PREVIEW_TEXT) return {};
    buf.truncate(n);
    return QString::fromUtf8(utf8SafePrefix(buf, 8192));
}

void ScanController::loadTextPreviewAsync(qulonglong fileId)
{
    const int gen = ++textPreviewGeneration_;
    if (session_ == nullptr || fileId == 0) {
        textPreview_.clear();
        textPreviewLoading_ = false;
        emit textPreviewChanged();
        return;
    }
    textPreview_.clear();
    textPreviewLoading_ = true;
    emit textPreviewChanged();

    auto gate = previewGate_;
    auto* watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, gen] {
        const QString txt = watcher->result();
        watcher->deleteLater();
        if (gen != textPreviewGeneration_) return;
        textPreview_ = txt;
        textPreviewLoading_ = false;
        emit textPreviewChanged();
    });
    textPreviewFuture_ = QtConcurrent::run([gate, fileId] {
        if (!gate) return QString();
        std::shared_lock lock(gate->mutex);
        if (!gate->session) return QString();
        constexpr uint32_t kCap = 64 * 1024;
        QByteArray buf(static_cast<qsizetype>(kCap), Qt::Uninitialized);
        bb_preview_info info{};
        const int n = bb_read_preview(gate->session, fileId,
                                      reinterpret_cast<uint8_t*>(buf.data()), kCap, &info);
        if (n <= 0 || info.kind != BB_PREVIEW_TEXT) return QString();
        buf.truncate(n);
        return QString::fromUtf8(utf8SafePrefix(buf, 16384));
    });
    watcher->setFuture(textPreviewFuture_);
}

void ScanController::loadPdfPageCountAsync(qulonglong fileId)
{
    const int gen = ++pdfPageCountGeneration_;
    if (session_ == nullptr || fileId == 0) {
        pdfPageCount_ = 0;
        pdfPageCountLoading_ = false;
        emit pdfPageCountChanged();
        return;
    }
    pdfPageCount_ = 0;
    pdfPageCountLoading_ = true;
    emit pdfPageCountChanged();

    auto gate = previewGate_;
    auto* watcher = new QFutureWatcher<int>(this);
    connect(watcher, &QFutureWatcher<int>::finished, this, [this, watcher, gen] {
        const int count = watcher->result();
        watcher->deleteLater();
        if (gen != pdfPageCountGeneration_) return;
        pdfPageCount_ = count;
        pdfPageCountLoading_ = false;
        emit pdfPageCountChanged();
    });
    pdfPageCountFuture_ = QtConcurrent::run([gate, fileId] {
        if (!gate) return 0;
        constexpr qsizetype kPdfCap = 16 * 1024 * 1024;
        const QByteArray pdf = byteback::shell::readWholeFile(*gate, fileId, kPdfCap);
        if (pdf.isEmpty()) return 0;
        return byteback::shell::probePdfPageCount(pdf);
    });
    watcher->setFuture(pdfPageCountFuture_);
}

void ScanController::refreshForensicTelemetry()
{
    if (session_ == nullptr) return;
    // Bad sectors
    uint64_t badCount = 0;
    std::array<uint64_t, 64> lbas{};
    uint32_t lbaCount = 0;
    if (bb_scan_bad_sectors(session_, &badCount, lbas.data(), static_cast<uint32_t>(lbas.size()), &lbaCount) == 0) {
        scanBadSectorCount_ = static_cast<qulonglong>(badCount);
        QVariantList list;
        list.reserve(static_cast<qsizetype>(lbaCount));
        for (uint32_t i = 0; i < lbaCount; ++i) {
            list.append(static_cast<qulonglong>(lbas[i]));
        }
        scanBadSectorLbas_ = std::move(list);
    }
    // USN Journal / Timeline events (latest 200)
    std::vector<bb_timeline_event> events(200);
    uint32_t evCount = 0;
    if (bb_query_timeline(session_, 0, static_cast<uint32_t>(events.size()), events.data(), &evCount) == 0) {
        QVariantList evList;
        evList.reserve(static_cast<qsizetype>(evCount));
        for (uint32_t i = 0; i < evCount; ++i) {
            evList.append(QVariantMap{
                {QStringLiteral("timestamp"), static_cast<qlonglong>(events[i].timestamp)},
                {QStringLiteral("fileRef"), static_cast<qulonglong>(events[i].file_ref)},
                {QStringLiteral("action"), QString::fromUtf8(events[i].action)},
                {QStringLiteral("filename"), QString::fromUtf8(events[i].filename)},
                {QStringLiteral("reason"), QString::fromUtf8(events[i].reason)}
            });
        }
        timelineEvents_ = std::move(evList);
    }
    emit forensicTelemetryChanged();
}

QString ScanController::verifyActivityLog()
{
    if (session_ == nullptr) {
        return tr("Start a scan first; there is no activity log yet.");
    }
    bb_audit_result result{};
    if (bb_audit_verify(session_, &result) != 0) {
        return QString::fromUtf8(bb_last_error());
    }
    if (result.ok != 0) {
        return tr("Activity log verified: %1 entries, no changes detected.").arg(result.entries);
    }
    if (result.broken_at > 0) {
        return tr("Activity log check failed at line %1: %2")
            .arg(result.broken_at)
            .arg(QString::fromUtf8(result.detail));
    }
    return tr("Activity log check failed: %1").arg(QString::fromUtf8(result.detail));
}

void ScanController::verifyActivityLogAsync()
{
    if (session_ == nullptr || expertBusy_) return;
    const int gen = ++expertGeneration_;
    expertBusy_ = true;
    expertStatusError_ = false;
    expertStatusText_ = tr("Checking activity log…");
    emit expertBusyChanged();
    bb_scan_session* sess = session_;
    auto* watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, gen] {
        const QString msg = watcher->result();
        watcher->deleteLater();
        if (gen != expertGeneration_) return;
        expertBusy_ = false;
        expertStatusError_ = msg.startsWith(QStringLiteral("ERR:"));
        expertStatusText_ = expertStatusError_ ? msg.mid(4) : msg;
        emit expertBusyChanged();
    });
    expertFuture_ = QtConcurrent::run([sess] {
        bb_audit_result result{};
        if (bb_audit_verify(sess, &result) != 0) {
            return QStringLiteral("ERR:") + QString::fromUtf8(bb_last_error());
        }
        if (result.ok != 0) {
            return ScanController::tr("Activity log verified: %1 entries, no changes detected.").arg(result.entries);
        }
        if (result.broken_at > 0) {
            return QStringLiteral("ERR:") + ScanController::tr("Activity log check failed at line %1: %2")
                .arg(result.broken_at)
                .arg(QString::fromUtf8(result.detail));
        }
        return QStringLiteral("ERR:") + ScanController::tr("Activity log check failed: %1").arg(QString::fromUtf8(result.detail));
    });
    watcher->setFuture(expertFuture_);
}

namespace {

// Calls row for every result of one generation, in file id order. Returns false when
// queries keep failing or the generation changes mid-walk, so no mixed set is written.
bool walkResults(bb_scan_session* session, const std::function<void(const bb_file_entry&)>& row)
{
    constexpr uint32_t kPage = 500;
    constexpr int kAttempts = 3;
    std::vector<bb_file_entry> page(kPage);
    uint64_t cursor = 0;
    uint32_t firstGeneration = 0;
    bool haveGeneration = false;
    int failures = 0;
    for (;;) {
        uint32_t count = 0;
        uint32_t generation = 0;
        if (bb_query_files(session, cursor, kPage, page.data(), &count, &generation) != 0) {
            if (++failures >= kAttempts) {
                return false;
            }
            continue;
        }
        failures = 0;
        // Rows of two generations must never mix in one export.
        if (haveGeneration && generation != firstGeneration) {
            return false;
        }
        firstGeneration = generation;
        haveGeneration = true;
        if (count == 0) {
            return true;
        }
        for (uint32_t i = 0; i < count; ++i) {
            row(page[i]);
        }
        cursor = page[count - 1].file_id;
    }
}

} // namespace

QString ScanController::exportResultsCsv(const QString& folder)
{
    if (session_ == nullptr || folder.trimmed().isEmpty()) {
        return QString();
    }
    const QString canonical = canonicalCleanFolder(folder);
    if (canonical.isEmpty()) {
        byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::CsvWriteFailed);
        return QString();
    }
    QFile file;
    const QString path = openUniqueNewFile(canonical, QStringLiteral("byteback-results"),
                                           QStringLiteral(".csv"), file);
    if (path.isEmpty()) {
        byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::CsvWriteFailed);
        return QString();
    }
    QTextStream out(&file);
    out.setEncoding(QStringConverter::Utf8);
    out << "fileId,name,path,sizeBytes,confidenceTier\n";
    const bool complete = walkResults(session_, [&out](const bb_file_entry& row) {
        out << static_cast<qulonglong>(row.file_id) << ',' << csvField(QString::fromUtf8(row.name)) << ','
            << csvField(QString::fromUtf8(row.path)) << ',' << static_cast<qulonglong>(row.size_bytes)
            << ',' << row.confidence_tier << '\n';
    });
    out.flush();
    file.close();
    if (!complete) {
        QFile::remove(path);
        return QString();
    }
    return path;
}

void ScanController::exportResultsCsvAsync(const QString& folder)
{
    if (session_ == nullptr || folder.trimmed().isEmpty() || expertBusy_) return;
    const QString canonical = canonicalCleanFolder(folder);
    if (canonical.isEmpty()) {
        expertStatusError_ = true;
        expertStatusText_ = tr("Export failed. Choose a folder on a different drive and try again.");
        emit expertBusyChanged();
        return;
    }
    const int gen = ++expertGeneration_;
    expertBusy_ = true;
    expertStatusError_ = false;
    expertStatusText_ = tr("Exporting CSV…");
    emit expertBusyChanged();
    bb_scan_session* sess = session_;
    auto* watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, gen] {
        const QString saved = watcher->result();
        watcher->deleteLater();
        if (gen != expertGeneration_) return;
        expertBusy_ = false;
        expertStatusError_ = saved.isEmpty();
        expertStatusText_ = saved.isEmpty()
            ? tr("Export failed. Choose another folder and try again.")
            : tr("Saved %1").arg(saved);
        emit expertBusyChanged();
    });
    expertFuture_ = QtConcurrent::run([sess, canonical] {
        QFile file;
        const QString path = openUniqueNewFile(canonical, QStringLiteral("byteback-results"),
                                               QStringLiteral(".csv"), file);
        if (path.isEmpty()) {
            byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::CsvWriteFailed);
            return QString();
        }
        QTextStream out(&file);
        out.setEncoding(QStringConverter::Utf8);
        out << "fileId,name,path,sizeBytes,confidenceTier\n";
        const bool complete = walkResults(sess, [&out](const bb_file_entry& row) {
            out << static_cast<qulonglong>(row.file_id) << ',' << csvField(QString::fromUtf8(row.name)) << ','
                << csvField(QString::fromUtf8(row.path)) << ',' << static_cast<qulonglong>(row.size_bytes)
                << ',' << row.confidence_tier << '\n';
        });
        out.flush();
        file.close();
        if (!complete) {
            QFile::remove(path);
            return QString();
        }
        return path;
    });
    watcher->setFuture(expertFuture_);
}

QVariantMap ScanController::loadCaseInfo() const
{
    QVariantMap out;
    if (session_ == nullptr) return out;
    bb_case_info ci{};
    if (bb_case_info_get(session_, &ci) != 0) return out;
    out.insert(QStringLiteral("caseNumber"), QString::fromUtf8(ci.case_number));
    out.insert(QStringLiteral("investigator"), QString::fromUtf8(ci.investigator));
    out.insert(QStringLiteral("agency"), QString::fromUtf8(ci.agency));
    out.insert(QStringLiteral("notes"), QString::fromUtf8(ci.notes));
    return out;
}

namespace {

QString writeReportImpl(bb_scan_session* session, const QString& driveId, const QString& canonicalFolder,
                        const QString& caseNumber, const QString& investigator, const QString& notes)
{
    if (!caseNumber.trimmed().isEmpty() || !investigator.trimmed().isEmpty() || !notes.trimmed().isEmpty()) {
        bb_case_info ci{};
        bb_case_info_get(session, &ci); // Preserve existing agency and untouched fields.
        const QByteArray cn = caseNumber.trimmed().toUtf8();
        const QByteArray inv = investigator.trimmed().toUtf8();
        const QByteArray nt = notes.trimmed().toUtf8();
        std::snprintf(ci.case_number, sizeof(ci.case_number), "%s", cn.constData());
        std::snprintf(ci.investigator, sizeof(ci.investigator), "%s", inv.constData());
        std::snprintf(ci.notes, sizeof(ci.notes), "%s", nt.constData());
        bb_case_info_set(session, &ci);
    }

    QFile file;
    const QString path = openUniqueNewFile(canonicalFolder, QStringLiteral("byteback-report"),
                                           QStringLiteral(".html"), file);
    if (path.isEmpty()) {
        byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::ReportWriteFailed);
        return QString();
    }
    bb_audit_result audit{};
    QString activity = QStringLiteral("not checked");
    if (bb_audit_verify(session, &audit) == 0) {
        activity = audit.ok != 0 ? QStringLiteral("verified, %1 entries").arg(audit.entries)
                                 : QStringLiteral("failed: %1").arg(QString::fromUtf8(audit.detail));
    }
    QTextStream out(&file);
    out.setEncoding(QStringConverter::Utf8);
    out << "<!doctype html>\n<meta charset=\"utf-8\">\n<title>Byteback Forensic Report</title>\n"
        << "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111}table{border-collapse:collapse;width:100%}"
        << "th,td{border:1px solid #d0d7de;padding:6px 8px;text-align:left;font-size:13px}th{background:#f4f6f9}"
        << "code{font-size:11px}</style>\n"
        << "<h1>Byteback Report</h1>\n"
        << "<p><strong>Source:</strong> " << htmlEscape(driveId) << "</p>\n";
    if (!caseNumber.trimmed().isEmpty()) {
        out << "<p><strong>Case number:</strong> " << htmlEscape(caseNumber.trimmed()) << "</p>\n";
    }
    if (!investigator.trimmed().isEmpty()) {
        out << "<p><strong>Investigator:</strong> " << htmlEscape(investigator.trimmed()) << "</p>\n";
    }
    if (!notes.trimmed().isEmpty()) {
        out << "<p><strong>Notes:</strong> " << htmlEscape(notes.trimmed()) << "</p>\n";
    }
    out << "<p><strong>Activity log:</strong> " << htmlEscape(activity) << "</p>\n"
        << "<table>\n<tr><th>Name</th><th>Path</th><th>Size (bytes)</th><th>Confidence</th><th>MD5</th><th>SHA-256</th></tr>\n";
    const bool complete = walkResults(session, [session, &out](const bb_file_entry& row) {
        char md5[64] = {};
        char sha[128] = {};
        bb_recover_file_hashes(session, row.file_id, md5, sizeof(md5), sha, sizeof(sha));
        out << "<tr><td>" << htmlEscape(QString::fromUtf8(row.name)) << "</td><td>"
            << htmlEscape(QString::fromUtf8(row.path)) << "</td><td>" << static_cast<qulonglong>(row.size_bytes)
            << "</td><td>" << row.confidence_tier << "</td><td><code>"
            << htmlEscape(QString::fromLatin1(md5)) << "</code></td><td><code>"
            << htmlEscape(QString::fromLatin1(sha)) << "</code></td></tr>\n";
    });
    out << "</table>\n";
    out.flush();
    file.close();
    if (!complete) {
        QFile::remove(path);
        return QString();
    }
    return path;
}

} // namespace

QString ScanController::writeReport(const QString& folder, const QString& caseNumber,
                                    const QString& investigator, const QString& notes)
{
    if (session_ == nullptr || folder.trimmed().isEmpty()) {
        return QString();
    }
    const QString canonical = canonicalCleanFolder(folder);
    if (canonical.isEmpty()) {
        byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::ReportWriteFailed);
        return QString();
    }
    return writeReportImpl(session_, driveId_, canonical, caseNumber, investigator, notes);
}

void ScanController::writeReportAsync(const QString& folder, const QString& caseNumber,
                                      const QString& investigator, const QString& notes)
{
    if (session_ == nullptr || folder.trimmed().isEmpty() || expertBusy_) return;
    const QString canonical = canonicalCleanFolder(folder);
    if (canonical.isEmpty()) {
        expertStatusError_ = true;
        expertStatusText_ = tr("Report failed. Choose a folder on a different drive and try again.");
        emit expertBusyChanged();
        return;
    }
    const int gen = ++expertGeneration_;
    expertBusy_ = true;
    expertStatusError_ = false;
    expertStatusText_ = tr("Writing report…");
    emit expertBusyChanged();
    bb_scan_session* sess = session_;
    const QString drv = driveId_;
    auto* watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, gen] {
        const QString saved = watcher->result();
        watcher->deleteLater();
        if (gen != expertGeneration_) return;
        expertBusy_ = false;
        expertStatusError_ = saved.isEmpty();
        expertStatusText_ = saved.isEmpty()
            ? tr("Report failed. Choose another folder and try again.")
            : tr("Saved %1").arg(saved);
        emit expertBusyChanged();
    });
    expertFuture_ = QtConcurrent::run([sess, drv, canonical, caseNumber, investigator, notes] {
        return writeReportImpl(sess, drv, canonical, caseNumber, investigator, notes);
    });
    watcher->setFuture(expertFuture_);
}

void ScanController::setState(State state)
{
    if (state_ == state) {
        return;
    }
    state_ = state;
    if (state == Failed) byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::ScanFailed);
    emit stateChanged();
}

void ScanController::setProgress(double progress)
{
    if (progress_ == progress) {
        return;
    }
    progress_ = progress;
    emit progressChanged();
}

void ScanController::setFilesFound(int filesFound)
{
    if (filesFound_ == filesFound) {
        return;
    }
    filesFound_ = filesFound;
    emit filesFoundChanged();
}

void ScanController::setScanDbOnEvidence(bool onEvidence)
{
    if (scanDbOnEvidence_ == onEvidence) {
        return;
    }
    scanDbOnEvidence_ = onEvidence;
    emit scanDbOnEvidenceChanged();
}

void ScanController::setErrorMessage(const QString& errorMessage)
{
    if (errorMessage_ == errorMessage) {
        return;
    }
    errorMessage_ = errorMessage;
    emit errorMessageChanged();
}

#ifdef _WIN32
namespace {

class InMemoryAudioStream final : public IMFByteStream
{
public:
    explicit InMemoryAudioStream(QByteArray data) : data_(std::move(data)) {}

    STDMETHODIMP QueryInterface(REFIID riid, void** out) override
    {
        if (riid == IID_IUnknown || riid == IID_IMFByteStream) {
            *out = static_cast<IMFByteStream*>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override { return ++refs_; }
    STDMETHODIMP_(ULONG) Release() override
    {
        const ULONG n = --refs_;
        if (n == 0) delete this;
        return n;
    }
    STDMETHODIMP GetCapabilities(DWORD* caps) override
    {
        *caps = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE;
        return S_OK;
    }
    STDMETHODIMP Read(BYTE* buf, ULONG len, ULONG* read) override
    {
        const uint64_t total = static_cast<uint64_t>(data_.size());
        if (pos_ >= total) {
            if (read) *read = 0;
            return S_OK;
        }
        const ULONG take = static_cast<ULONG>((std::min)(static_cast<uint64_t>(len), total - pos_));
        std::memcpy(buf, data_.constData() + pos_, take);
        pos_ += take;
        if (read) *read = take;
        return S_OK;
    }
    STDMETHODIMP Write(const BYTE*, ULONG, ULONG*) override { return E_NOTIMPL; }
    STDMETHODIMP Seek(MFBYTESTREAM_SEEK_ORIGIN origin, LONGLONG offset, DWORD, QWORD* cur) override
    {
        int64_t base = (origin == msoCurrent) ? static_cast<int64_t>(pos_) : 0;
        if (origin != msoBegin && origin != msoCurrent) return E_INVALIDARG;
        int64_t next = base + offset;
        if (next < 0) next = 0;
        pos_ = static_cast<uint64_t>(next);
        if (cur) *cur = pos_;
        return S_OK;
    }
    STDMETHODIMP IsEndOfStream(BOOL* end) override { *end = pos_ >= static_cast<uint64_t>(data_.size()); return S_OK; }
    STDMETHODIMP GetLength(QWORD* len) override { *len = static_cast<QWORD>(data_.size()); return S_OK; }
    STDMETHODIMP GetCurrentPosition(QWORD* pos) override { *pos = pos_; return S_OK; }
    STDMETHODIMP SetCurrentPosition(QWORD pos) override { pos_ = pos; return S_OK; }
    STDMETHODIMP SetLength(QWORD) override { return E_NOTIMPL; }
    STDMETHODIMP Flush() override { return S_OK; }
    STDMETHODIMP Close() override { return S_OK; }
    STDMETHODIMP BeginRead(BYTE*, ULONG, IMFAsyncCallback*, IUnknown*) override { return E_NOTIMPL; }
    STDMETHODIMP EndRead(IMFAsyncResult*, ULONG*) override { return E_NOTIMPL; }
    STDMETHODIMP BeginWrite(const BYTE*, ULONG, IMFAsyncCallback*, IUnknown*) override { return E_NOTIMPL; }
    STDMETHODIMP EndWrite(IMFAsyncResult*, ULONG*) override { return E_NOTIMPL; }

private:
    QByteArray data_;
    uint64_t pos_ = 0;
    std::atomic<ULONG> refs_{1};
};

// Decodes audio strictly in memory via Media Foundation (MP3/WAV/M4A/AAC/WMA/FLAC)
// and streams 16-bit PCM directly to WinMM waveOut — zero temporary files on disk.
QString playAudioInMemory(const QByteArray& bytes, const std::shared_ptr<std::atomic<bool>>& stopFlag)
{
    const HRESULT coHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(coHr) && coHr != RPC_E_CHANGED_MODE) {
        return QStringLiteral("Audio subsystem initialization failed.");
    }
    const bool needCoUninit = SUCCEEDED(coHr);
    const HRESULT mfHr = MFStartup(MF_VERSION);
    if (FAILED(mfHr)) {
        if (needCoUninit) CoUninitialize();
        return QStringLiteral("Media Foundation initialization failed.");
    }

    QString err;
    auto* stream = new (std::nothrow) InMemoryAudioStream(bytes);
    IMFSourceReader* reader = nullptr;
    if (!stream || FAILED(MFCreateSourceReaderFromByteStream(stream, nullptr, &reader)) || !reader) {
        if (stream) stream->Release();
        MFShutdown();
        if (needCoUninit) CoUninitialize();
        return QStringLiteral("This audio format cannot be decoded inline.");
    }
    stream->Release();

    HWAVEOUT hWave = nullptr;
    HANDLE doneEv = CreateEventW(nullptr, FALSE, FALSE, nullptr);

    do {
        reader->SetStreamSelection(MF_SOURCE_READER_ALL_STREAMS, FALSE);
        reader->SetStreamSelection(MF_SOURCE_READER_FIRST_AUDIO_STREAM, TRUE);

        IMFMediaType* pcmType = nullptr;
        if (FAILED(MFCreateMediaType(&pcmType)) || !pcmType) {
            err = QStringLiteral("Could not configure audio decoder.");
            break;
        }
        pcmType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
        pcmType->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_PCM);
        pcmType->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        HRESULT hr = reader->SetCurrentMediaType(MF_SOURCE_READER_FIRST_AUDIO_STREAM, nullptr, pcmType);
        pcmType->Release();
        if (FAILED(hr)) {
            err = QStringLiteral("This audio format cannot be played inline.");
            break;
        }

        IMFMediaType* actualType = nullptr;
        if (FAILED(reader->GetCurrentMediaType(MF_SOURCE_READER_FIRST_AUDIO_STREAM, &actualType)) || !actualType) {
            err = QStringLiteral("Could not query decoded audio format.");
            break;
        }
        WAVEFORMATEX* wfx = nullptr;
        UINT32 wfxSize = 0;
        hr = MFCreateWaveFormatExFromMFMediaType(actualType, &wfx, &wfxSize);
        actualType->Release();
        if (FAILED(hr) || !wfx) {
            err = QStringLiteral("Unsupported audio stream parameters.");
            break;
        }

        const MMRESULT mr = waveOutOpen(
            &hWave, WAVE_MAPPER, wfx,
            reinterpret_cast<DWORD_PTR>(doneEv), 0, CALLBACK_EVENT);
        CoTaskMemFree(wfx);
        if (mr != MMSYSERR_NOERROR || !hWave) {
            err = QStringLiteral("Could not open system audio output device.");
            break;
        }

        constexpr size_t kSlots = 4;
        std::vector<uint8_t> slotBufs[kSlots];
        WAVEHDR hdrs[kSlots]{};
        bool inUse[kSlots]{};

        auto waitForSlot = [&](size_t& outSlot) -> bool {
            while (!stopFlag->load()) {
                for (size_t i = 0; i < kSlots; ++i) {
                    if (!inUse[i]) { outSlot = i; return true; }
                    if ((hdrs[i].dwFlags & WHDR_DONE) != 0) {
                        waveOutUnprepareHeader(hWave, &hdrs[i], sizeof(WAVEHDR));
                        inUse[i] = false;
                        outSlot = i;
                        return true;
                    }
                }
                WaitForSingleObject(doneEv, 20);
            }
            return false;
        };

        while (!stopFlag->load()) {
            DWORD flags = 0;
            IMFSample* sample = nullptr;
            hr = reader->ReadSample(MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, nullptr, &flags, nullptr, &sample);
            if (FAILED(hr) || (flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0) {
                if (sample) sample->Release();
                break;
            }
            if (!sample) continue;
            IMFMediaBuffer* buf = nullptr;
            if (SUCCEEDED(sample->ConvertToContiguousBuffer(&buf)) && buf) {
                BYTE* p = nullptr;
                DWORD len = 0;
                if (SUCCEEDED(buf->Lock(&p, nullptr, &len)) && p && len > 0) {
                    size_t slot = 0;
                    if (waitForSlot(slot)) {
                        slotBufs[slot].assign(p, p + len);
                        std::memset(&hdrs[slot], 0, sizeof(WAVEHDR));
                        hdrs[slot].lpData = reinterpret_cast<LPSTR>(slotBufs[slot].data());
                        hdrs[slot].dwBufferLength = len;
                        if (waveOutPrepareHeader(hWave, &hdrs[slot], sizeof(WAVEHDR)) == MMSYSERR_NOERROR &&
                            waveOutWrite(hWave, &hdrs[slot], sizeof(WAVEHDR)) == MMSYSERR_NOERROR) {
                            inUse[slot] = true;
                        }
                    }
                    buf->Unlock();
                }
                buf->Release();
            }
            sample->Release();
        }

        if (stopFlag->load()) {
            waveOutReset(hWave);
        } else {
            // Drain queued buffers cleanly so natural end-of-track resets audioPlaying_.
            while (!stopFlag->load()) {
                bool anyPending = false;
                for (size_t i = 0; i < kSlots; ++i) {
                    if (inUse[i] && (hdrs[i].dwFlags & WHDR_DONE) == 0) {
                        anyPending = true;
                        break;
                    }
                }
                if (!anyPending) break;
                WaitForSingleObject(doneEv, 25);
            }
            if (stopFlag->load()) waveOutReset(hWave);
        }
        for (size_t i = 0; i < kSlots; ++i) {
            if (inUse[i]) waveOutUnprepareHeader(hWave, &hdrs[i], sizeof(WAVEHDR));
        }
    } while (false);

    if (hWave) waveOutClose(hWave);
    if (doneEv) CloseHandle(doneEv);
    reader->Release();
    MFShutdown();
    if (needCoUninit) CoUninitialize();
    return err;
}

} // namespace
#endif

void ScanController::setHideKnownOs(bool hide)
{
    if (hideKnownOs_ == hide) return;
    hideKnownOs_ = hide;
    if (session_ != nullptr) {
        bb_scan_set_hide_known_os(session_, hide ? 1 : 0);
        resultsModel_.reload();
    }
    emit hideKnownOsChanged();
}

void ScanController::setThermalLimitC(int maxTempC)
{
    const int clamped = (maxTempC >= 45 && maxTempC <= 95) ? maxTempC : 0;
    if (thermalLimitC_ == clamped) return;
    thermalLimitC_ = clamped;
    if (session_ != nullptr) {
        bb_scan_set_thermal_limit(session_, clamped);
    }
    emit scanProtectionChanged();
}

void ScanController::setRuntimeImagePath(const QString& path)
{
    const QString cleaned = path.trimmed();
    if (runtimeImagePath_ == cleaned) return;
    runtimeImagePath_ = cleaned;
    emit scanProtectionChanged();
}

void ScanController::playAudioPreview(qulonglong fileId, const QString& ext)
{
    Q_UNUSED(ext);
    stopAudioPreview();
    if (session_ == nullptr || fileId == 0) {
        audioError_ = tr("No active scan session.");
        emit audioPreviewChanged();
        return;
    }
#ifndef _WIN32
    audioError_ = tr("Inline audio preview is only available on Windows.");
    emit audioPreviewChanged();
    return;
#else
    const int gen = ++audioGeneration_;
    audioStop_ = std::make_shared<std::atomic<bool>>(false);
    audioPlaying_ = true;
    audioError_.clear();
    emit audioPreviewChanged();

    auto gate = previewGate_;
    auto stopFlag = audioStop_;
    auto* watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, gen] {
        const QString err = watcher->result();
        watcher->deleteLater();
        if (gen != audioGeneration_) return;
        audioPlaying_ = false;
        audioError_ = err;
        emit audioPreviewChanged();
    });
    audioFuture_ = QtConcurrent::run([gate, fileId, stopFlag]() -> QString {
        if (!gate) return QStringLiteral("No active scan session.");
        constexpr qsizetype kAudioCap = 16 * 1024 * 1024;
        const QByteArray bytes = byteback::shell::readWholeFile(*gate, fileId, kAudioCap);
        if (bytes.isEmpty()) return QStringLiteral("Could not read audio preview data.");
        if (stopFlag->load()) return {};
        return playAudioInMemory(bytes, stopFlag);
    });
    watcher->setFuture(audioFuture_);
#endif
}

void ScanController::stopAudioPreview()
{
    ++audioGeneration_;
    if (audioStop_) {
        audioStop_->store(true);
    }
    if (audioFuture_.isRunning()) {
        audioFuture_.waitForFinished();
    }
    if (audioPlaying_ || !audioError_.isEmpty()) {
        audioPlaying_ = false;
        audioError_.clear();
        emit audioPreviewChanged();
    }
}

void ScanController::mountVirtualDrive(const QString& driveLetter)
{
    if (!session_) {
        virtualMountStatus_ = tr("Complete a scan before mounting a virtual drive.");
        emit virtualMountChanged();
        return;
    }
    if (state_ == Scanning || recoveryRunning_) {
        virtualMountStatus_ = tr("Finish the active scan or recovery before mounting a virtual drive.");
        emit virtualMountChanged();
        return;
    }
    if (virtualMountBusy_) return;
    virtualMountBusy_ = true;
    virtualMountStatus_ = tr("Mounting virtual drive...");
    emit virtualMountChanged();

    bb_scan_session* sess = session_;
    auto* watcher = new QFutureWatcher<QPair<bool, QString>>(this);
    connect(watcher, &QFutureWatcher<QPair<bool, QString>>::finished, this, [this, watcher] {
        const auto res = watcher->result();
        watcher->deleteLater();
        virtualMountBusy_ = false;
        if (res.first) {
            virtualMountStatus_ = tr("Mounted %1 (%2 files, read-only)")
                                      .arg(virtualMount_.mountPoint())
                                      .arg(virtualMount_.indexedFileCount());
        } else {
            virtualMountStatus_ = res.second;
        }
        emit virtualMountChanged();
    });
    mountFuture_ = QtConcurrent::run([this, sess, driveLetter]() -> QPair<bool, QString> {
        QString err;
        const bool ok = virtualMount_.mount(sess, driveLetter, err);
        return {ok, err};
    });
    watcher->setFuture(mountFuture_);
}

void ScanController::unmountVirtualDrive()
{
    if (mountFuture_.isRunning()) {
        mountFuture_.waitForFinished();
    }
    const bool wasMounted = virtualMount_.isMounted();
    virtualMount_.unmount();
    virtualMountBusy_ = false;
    if (wasMounted || !virtualMountStatus_.isEmpty()) {
        virtualMountStatus_.clear();
        emit virtualMountChanged();
    }
}
