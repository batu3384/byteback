#include "scan_controller.h"

#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFutureWatcher>
#include <QMetaObject>
#include <QStorageInfo>
#include <QStringConverter>
#include <QTemporaryDir>
#include <QTextStream>
#include <QtConcurrent>
#include <functional>

#include <algorithm>

// The shell is built in-tree against byteback-core. Reuse the facade's exact
// canonical volume-GUID/physical-extents helpers rather than duplicating
// evidence-disk classification in Qt code.
#include "api/api_common.h"
#include "api/api_session.h"
#include "expert_format.h"
#include "preview_gate.h"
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

} // namespace

ScanController::ScanController(QObject* parent)
    : QObject(parent)
{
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

bool ScanController::scanDbOnEvidence() const
{
    return scanDbOnEvidence_;
}

QString ScanController::errorMessage() const
{
    return errorMessage_;
}

int ScanController::detectEncryption(const QString& driveId)
{
    return bb_detect_encryption(driveId.toUtf8().constData());
}

void ScanController::startScan(const QString& driveId, bool deep, const QString& secret)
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

    resultsModel_.clearResults();
    setFilesFound(0);
    setProgress(0.0);
    setScanDbOnEvidence(false);
    setErrorMessage(QString());

    if (driveId.trimmed().isEmpty()) {
        setErrorMessage(QStringLiteral("No drive selected"));
        setState(Failed);
        return;
    }

    const QByteArray sourceId = driveId.toUtf8();
    driveId_ = driveId;
    ++driveInfoGeneration_;
    driveInfoLoading_ = false;
    partitions_.clear();
    partitionError_.clear();
    health_.clear();
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = byteback::kScanImageDriveIndex;
    const bool sourceResolved = byteback::api::resolveSource(
        std::string(sourceId.constData(), static_cast<size_t>(sourceId.size())),
        drivePath, target, driveIndex);

    std::unique_ptr<QTemporaryDir> scanDir;
    bool scanDbOnEvidence = false;
    if (!sourceResolved || driveIndex < 0) {
        // Evidence images are static files; host-volume metadata writes do
        // not overwrite sectors inside the image. Invalid sources fail in
        // bb_scan_create below with the facade's own error.
        scanDir = std::make_unique<QTemporaryDir>();
    } else {
        const QString defaultRoot = QDir::tempPath();
        const std::optional<std::vector<int>> defaultDisks = diskNumbersForDirectory(defaultRoot);
        if (!defaultDisks.has_value()) {
            setErrorMessage(QStringLiteral("Cannot verify where scan metadata would be written"));
            setState(Failed);
            return;
        }

        const std::vector<int> scannedDisk{driveIndex};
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

    if (!scanDir || !scanDir->isValid()) {
        setErrorMessage(QStringLiteral("Cannot create temporary scan metadata directory"));
        setState(Failed);
        return;
    }

    scanDir_ = std::move(scanDir);
    setScanDbOnEvidence(scanDbOnEvidence);
    const QByteArray dbPath = scanDir_->filePath(QStringLiteral("scan.db")).toUtf8();
    bb_scan_options options{};
    options.source_id = sourceId.constData();
    // The facade deliberately rejects resume of a quick scan, so pause and
    // resume are meaningful only for deep scans.
    options.deep = deep ? 1 : 0;
    deepScan_ = deep;
    options.db_path = dbPath.constData();
    // A failed detection is not an encrypted source: the scan reports the real error.
    const int detected = bb_detect_encryption(sourceId.constData());
    const int unlock = unlockKindFor(detected < 0 ? BB_ENCRYPTION_NONE : detected, secret);
    if (unlock < 0) {
        scanDir_.reset();
        setScanDbOnEvidence(false);
        setErrorMessage(QStringLiteral("Enter the password to scan this encrypted drive."));
        setState(Failed);
        return;
    }
    const QByteArray secretBytes = secret.toUtf8();
    options.unlock_kind = unlock;
    options.unlock_secret = unlock != BB_UNLOCK_NONE ? secretBytes.constData() : nullptr;

    session_ = bb_scan_create(&options);
    if (session_ == nullptr) {
        scanDir_.reset();
        setScanDbOnEvidence(false);
        setErrorMessage(QString::fromUtf8(bb_last_error()));
        setState(Failed);
        return;
    }

    if (previewGate_) {
        std::unique_lock lock(previewGate_->mutex);
        previewGate_->session = session_;
    }
    terminalEventSeen_ = false;
    resultsModel_.setPageReader([session = session_](uint64_t afterFileId, uint32_t limit,
                                                    bb_file_entry* out, uint32_t* count,
                                                    uint32_t* generation) {
        return bb_query_files(session, afterFileId, limit, out, count, generation);
    });
    if (bb_scan_start(session_, &ScanController::progressCallback,
                      &ScanController::resultsCallback,
                      &ScanController::eventCallback, this) != 0) {
        const QString startError = QString::fromUtf8(bb_last_error());
        destroySession();
        setScanDbOnEvidence(false);
        setErrorMessage(startError);
        setState(Failed);
        return;
    }

    setState(Scanning);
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
    case FacadeMessage::Type::Progress:
        if (message.progress.bytes_total > 0) {
            const double ratio = static_cast<double>(message.progress.bytes_scanned)
                / static_cast<double>(message.progress.bytes_total);
            setProgress(ratio < 0.0 ? 0.0 : ratio > 1.0 ? 1.0 : ratio);
        }
        break;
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
        setState(Paused);
        break;
    case BB_SCAN_EVENT_COMPLETED:
        // Completion is authoritative here — never progress reaching 1.0.
        terminalEventSeen_ = true;
        setProgress(1.0);
        setState(Completed);
        break;
    case BB_SCAN_EVENT_STOPPED:
        terminalEventSeen_ = true;
        setState(Idle);
        break;
    case BB_SCAN_EVENT_FAILED:
        terminalEventSeen_ = true;
        if (!error.isEmpty()) {
            qWarning().noquote() << "Scan failed:" << error;
        }
        setErrorMessage(error.isEmpty() ? QStringLiteral("Scan failed") : error);
        setState(Failed);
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
    if (session_ == nullptr) {
        return;
    }
    // Unbind first: a page or preview read after destroy would use a dangling
    // session. The exclusive lock waits for every in-flight preview read.
    resultsModel_.setPageReader(nullptr);
    if (previewGate_) {
        std::unique_lock lock(previewGate_->mutex);
        previewGate_->session = nullptr;
    }
    // A content search reads the session, so destruction stops it and waits for it to end.
    if (contentStop_) {
        contentStop_->store(true);
    }
    if (contentFuture_.isRunning()) {
        contentFuture_.waitForFinished();
    }
    ++contentGeneration_;
    contentSearching_ = false;
    contentMatches_.clear();
    contentError_.clear();
    bb_scan_destroy(session_);
    session_ = nullptr;
    scanDir_.reset();
    emit contentChanged();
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
    info.health.insert(QStringLiteral("model"), QString::fromUtf8(h.model));
    info.health.insert(QStringLiteral("health"), QString::fromUtf8(h.health));
    info.health.insert(QStringLiteral("temperatureC"), h.temperature_c);
    info.health.insert(QStringLiteral("powerOnHours"), h.power_on_hours);
    info.health.insert(QStringLiteral("reallocatedSectors"), h.reallocated_sectors);
    info.health.insert(QStringLiteral("pendingSectors"), h.pending_sectors);
    info.health.insert(QStringLiteral("isSsd"), h.is_ssd);
    info.health.insert(QStringLiteral("isNvme"), h.is_nvme != 0);
    info.health.insert(QStringLiteral("percentageUsed"), h.percentage_used);
    return info;
}

} // namespace

namespace {

struct ContentCtx {
    std::atomic<bool>* stop;
    QVariantList matches;
};

int contentContinue(uint64_t, uint64_t, void* user)
{
    return static_cast<ContentCtx*>(user)->stop->load() ? 0 : 1;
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
ContentOutcome searchContentWorker(bb_scan_session* session, QByteArray query, bool useRegex,
                                   std::shared_ptr<std::atomic<bool>> stop)
{
    ContentCtx ctx{stop.get(), {}};
    ContentOutcome out;
    const int n = bb_content_search(session, query.constData(), useRegex ? 1 : 0, contentContinue,
                                    collectContentMatch, &ctx);
    if (n == -2) {
        out.error = QStringLiteral("Search stopped. Start it again to search the content.");
    } else if (n < 0) {
        out.error = QString::fromUtf8(bb_last_error());
    }
    out.matches = ctx.matches;
    return out;
}

} // namespace

bool ScanController::recoveryRunning() const { return recoveryRunning_; }
int ScanController::recoveryDone() const { return recoveryDone_; }
int ScanController::recoveryTotal() const { return recoveryTotal_; }
int ScanController::recoveredCount() const { return recoveredCount_; }
QString ScanController::recoveryError() const { return recoveryError_; }
QString ScanController::recoveryFolder() const { return recoveryFolder_; }
RecoveryModel* ScanController::recoveryResults() { return &recoveryResults_; }

QVariantList ScanController::partitions() const { return partitions_; }
QString ScanController::partitionError() const { return partitionError_; }
QVariantMap ScanController::health() const { return health_; }
bool ScanController::driveInfoLoading() const { return driveInfoLoading_; }

ExpertTools* ScanController::tools() { return &tools_; }
QString ScanController::sourceId() const { return driveId_; }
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
        contentMatches_ = outcome.matches;
        contentError_ = outcome.error;
        emit contentChanged();
    });
    contentStop_ = std::make_shared<std::atomic<bool>>(false);
    contentFuture_ = QtConcurrent::run(searchContentWorker, session_, query.toUtf8(), useRegex, contentStop_);
    watcher->setFuture(contentFuture_);
}

void ScanController::stopContentSearch()
{
    if (contentStop_) {
        contentStop_->store(true);
    }
}

void ScanController::loadDriveInfo()
{
    if (driveId_.isEmpty()) {
        return;
    }
    // A result that arrives after a newer request or a new scan is dropped.
    const int generation = ++driveInfoGeneration_;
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
    watcher->setFuture(QtConcurrent::run(readDriveInfo, driveId_.toUtf8()));
}

void ScanController::startRecovery(const QString& destination)
{
    if (session_ == nullptr || recoveryRunning_ || destination.trimmed().isEmpty()) {
        return;
    }
    const QVariantList selected = resultsModel_.selectedRows();
    if (selected.isEmpty()) {
        return;
    }
    std::vector<uint64_t> ids;
    recoveryNames_.clear();
    for (const QVariant& entry : selected) {
        const QVariantMap row = entry.toMap();
        ids.push_back(row.value(QStringLiteral("fileId")).toULongLong());
        recoveryNames_.append(row.value(QStringLiteral("name")).toString());
    }
    recoveryResults_.clear();
    recoveryIndex_ = 0;
    recoveryDone_ = 0;
    recoveryTotal_ = static_cast<int>(ids.size());
    recoveredCount_ = 0;
    recoveryError_.clear();
    recoveryFolder_ = destination;
    // The engine copies the destination, and results come back in request order.
    const QByteArray folder = destination.toUtf8();
    if (bb_recover_files(session_, ids.data(), static_cast<uint32_t>(ids.size()), folder.constData(),
                         &ScanController::recoveryProgressCallback,
                         &ScanController::recoveryResultCallback, this) != 0) {
        qWarning() << "recovery rejected:" << bb_last_error();
        recoveryError_ = QStringLiteral("This folder cannot be used for recovery. Choose a folder on a different drive.");
        recoveryTotal_ = 0;
        emit recoveryChanged();
        return;
    }
    recoveryRunning_ = true;
    emit recoveryChanged();
}

void ScanController::recoveryProgressCallback(uint32_t done, uint32_t total, void* user)
{
    auto* self = static_cast<ScanController*>(user);
    QMetaObject::invokeMethod(self, [self, done, total] {
        self->setRecoveryProgress(static_cast<int>(done), static_cast<int>(total));
    }, Qt::QueuedConnection);
}

void ScanController::recoveryResultCallback(const bb_recover_result* result, void* user)
{
    auto* self = static_cast<ScanController*>(user);
    const bool recovered = result->status == BB_RECOVER_OK;
    QString outcome;
    switch (result->status) {
    case BB_RECOVER_OK:
        outcome = QStringLiteral("Recovered");
        break;
    case BB_RECOVER_SOURCE_GONE:
        outcome = QStringLiteral("Not recovered. The file's data is no longer on this drive.");
        break;
    case BB_RECOVER_WRITE_FAILED:
        outcome = QStringLiteral("Not recovered. The file could not be saved to this folder.");
        break;
    default:
        outcome = QStringLiteral("Not recovered. Recovery stopped before this file.");
        break;
    }
    QMetaObject::invokeMethod(self, [self, outcome, recovered] {
        self->appendRecoveryResult(outcome, recovered);
    }, Qt::QueuedConnection);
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
        return QStringLiteral("Could not read this file. %1").arg(QString::fromUtf8(bb_last_error()));
    }
    buffer.truncate(n);
    return formatHexDump(buffer, kDumpBytes);
}

QString ScanController::verifyActivityLog()
{
    if (session_ == nullptr) {
        return QStringLiteral("Start a scan first; there is no activity log yet.");
    }
    bb_audit_result result{};
    if (bb_audit_verify(session_, &result) != 0) {
        return QString::fromUtf8(bb_last_error());
    }
    if (result.ok != 0) {
        return QStringLiteral("Activity log verified: %1 entries, no changes detected.").arg(result.entries);
    }
    if (result.broken_at > 0) {
        return QStringLiteral("Activity log check failed at line %1: %2")
            .arg(result.broken_at)
            .arg(QString::fromUtf8(result.detail));
    }
    return QStringLiteral("Activity log check failed: %1").arg(QString::fromUtf8(result.detail));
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
    const QString path = QDir(folder).filePath(QStringLiteral("byteback-results.csv"));
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        qWarning() << "cannot create export file:" << path;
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

QString ScanController::writeReport(const QString& folder)
{
    if (session_ == nullptr || folder.trimmed().isEmpty()) {
        return QString();
    }
    const QString path = QDir(folder).filePath(QStringLiteral("byteback-report.html"));
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        qWarning() << "cannot create report file:" << path;
        return QString();
    }
    bb_audit_result audit{};
    QString activity = QStringLiteral("not checked");
    if (bb_audit_verify(session_, &audit) == 0) {
        activity = audit.ok != 0 ? QStringLiteral("verified, %1 entries").arg(audit.entries)
                                 : QStringLiteral("failed: %1").arg(QString::fromUtf8(audit.detail));
    }
    QTextStream out(&file);
    out.setEncoding(QStringConverter::Utf8);
    out << "<!doctype html>\n<meta charset=\"utf-8\">\n<title>Byteback report</title>\n"
        << "<h1>Byteback report</h1>\n"
        << "<p>Source: " << htmlEscape(driveId_) << "</p>\n"
        << "<p>Activity log: " << htmlEscape(activity) << "</p>\n"
        << "<table>\n<tr><th>Name</th><th>Path</th><th>Size (bytes)</th><th>Confidence</th></tr>\n";
    const bool complete = walkResults(session_, [&out](const bb_file_entry& row) {
        out << "<tr><td>" << htmlEscape(QString::fromUtf8(row.name)) << "</td><td>"
            << htmlEscape(QString::fromUtf8(row.path)) << "</td><td>" << static_cast<qulonglong>(row.size_bytes)
            << "</td><td>" << row.confidence_tier << "</td></tr>\n";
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

void ScanController::setState(State state)
{
    if (state_ == state) {
        return;
    }
    state_ = state;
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
