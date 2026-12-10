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
