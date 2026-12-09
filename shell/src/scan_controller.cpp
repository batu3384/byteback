#include "scan_controller.h"

#include <QDebug>
#include <QMetaObject>
#include <QTemporaryDir>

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

void ScanController::startScan(const QString& driveId)
{
    if (state_ == Scanning || state_ == Paused) {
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

    if (driveId.trimmed().isEmpty()) {
        setState(Failed);
        return;
    }

    scanDir_ = std::make_unique<QTemporaryDir>();
    if (!scanDir_->isValid()) {
        scanDir_.reset();
        setState(Failed);
        return;
    }

    const QByteArray sourceId = driveId.toUtf8();
    const QByteArray dbPath = scanDir_->filePath(QStringLiteral("scan.db")).toUtf8();
    bb_scan_options options{};
    options.source_id = sourceId.constData();
    // Deep keeps the exposed pause/resume slots meaningful: the facade
    // deliberately rejects resume of a quick scan. The quick/deep choice UI
    // belongs to Phase 3.
    options.deep = 1;
    options.db_path = dbPath.constData();

    session_ = bb_scan_create(&options);
    if (session_ == nullptr) {
        scanDir_.reset();
        setState(Failed);
        return;
    }

    terminalEventSeen_ = false;
    if (bb_scan_start(session_, &ScanController::progressCallback,
                      &ScanController::resultsCallback,
                      &ScanController::eventCallback, this) != 0) {
        destroySession();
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

    FacadeMessage message;
    message.type = FacadeMessage::Type::Results;
    message.rows.reserve(static_cast<int>(count));
    for (uint32_t i = 0; i < count; ++i) {
        ResultsModel::Row row;
        row.fileId = batch[i].file_id;
        row.path = QString::fromUtf8(batch[i].path);
        row.name = QString::fromUtf8(batch[i].name);
        row.sizeBytes = batch[i].size_bytes;
        row.confidenceTier = batch[i].confidence_tier;
        row.typeTag = batch[i].type_tag;
        message.rows.push_back(row);
    }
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
    switch (message.type) {
    case FacadeMessage::Type::Progress:
        if (message.progress.bytes_total > 0) {
            const double ratio = static_cast<double>(message.progress.bytes_scanned)
                / static_cast<double>(message.progress.bytes_total);
            setProgress(ratio < 0.0 ? 0.0 : ratio > 1.0 ? 1.0 : ratio);
        }
        break;
    case FacadeMessage::Type::Results:
        resultsModel_.appendBatch(message.rows);
        // The visible count is the current model generation, not the facade's
        // cumulative progress counter: RESET replaces the result generation.
        setFilesFound(resultsModel_.rowCount());
        break;
    case FacadeMessage::Type::Event:
        handleScanEvent(message.eventKind, message.error);
        break;
    }
}

void ScanController::handleScanEvent(bb_scan_event_kind kind, const QString& error)
{
    // Terminal lifecycle events are absorbing. Facade/control interleavings
    // can realistically put a stale PAUSED behind STOPPED on the wire during
    // a race; once completion, cancellation, or failure has won, no later
    // non-terminal event may reopen the state machine.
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
        setState(Failed);
        break;
    }
}

void ScanController::destroySession()
{
    if (session_ == nullptr) {
        return;
    }
    bb_scan_destroy(session_);
    session_ = nullptr;
    scanDir_.reset();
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
