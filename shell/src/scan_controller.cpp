#include "scan_controller.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QJsonObject>
#include <QMetaObject>
#include <QTemporaryDir>
#include <QtConcurrent>

#include <algorithm>
#include <array>
#include <climits>
#include <cmath>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "api/api_common.h"
#include "api/api_session.h"
#include "diagnostics.h"
#include "file_reader.h"
#include "hex_inspector.h"
#include "language_manager.h"
#include "pdf_preview.h"
#include "preview_gate.h"
#include "recovery/path_util.h"
#include "report_exporter.h"
#include "session_store.h"
#include "unlock_policy.h"

namespace {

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

QString trimVerdictPlainSummary(bb_trim_verdict verdict)
{
    switch (verdict) {
    case BB_TRIM_VERDICT_TRIMMED_ZEROED:
        return ScanController::tr(
            "Deleted space on this SSD appears already cleared by the drive. "
            "Previously deleted files may not be recoverable, though existing files can still be read.");
    case BB_TRIM_VERDICT_PARTIAL_TRIM:
        return ScanController::tr(
            "Parts of free space on this SSD have been cleared, while some data still remains. "
            "Avoid writing to this drive and scan as soon as possible.");
    case BB_TRIM_VERDICT_NOT_TRIMMED:
        return ScanController::tr(
            "Free space still contains recoverable data. This drive is a good candidate for scanning.");
    case BB_TRIM_VERDICT_UNKNOWN:
    default:
        return ScanController::tr(
            "Free-space status could not be determined automatically. You can still run a scan safely.");
    }
}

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
    const uint32_t attributeCount = std::min<uint32_t>(
        h.attribute_count, static_cast<uint32_t>(BB_SMART_MAX_ATTRIBUTES));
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

struct ContentCtx {
    ScanController* self;
    int generation;
    std::atomic<bool>* stop;
    std::atomic<bool>* bgCancel;
    const byteback::shell::SessionReadLease* lease;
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
    if ((ctx->stop != nullptr && ctx->stop->load(std::memory_order_acquire)) ||
        (ctx->bgCancel != nullptr && ctx->bgCancel->load(std::memory_order_acquire)) ||
        (ctx->lease != nullptr && ctx->lease->isCancelled())) {
        return 0;
    }
    return 1;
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

ContentOutcome searchContentWorker(ScanController* self, int generation,
                                   std::shared_ptr<byteback::shell::PreviewGate> gate,
                                   QByteArray query, bool useRegex,
                                   std::shared_ptr<std::atomic<bool>> stop,
                                   std::shared_ptr<std::atomic<bool>> bgCancel)
{
    ContentOutcome out;
    if (!gate) {
        return out;
    }
    const byteback::shell::SessionReadLease lease = gate->acquire();
    if (!lease.valid()) {
        return out;
    }
    ContentCtx ctx{self, generation, stop.get(), bgCancel.get(), &lease, {-1}, {}};
    const int n = bb_content_search(lease.session(), query.constData(), useRegex ? 1 : 0,
                                    contentContinue, collectContentMatch, &ctx);
    if (n == -2) {
        out.error = ScanController::tr("Search stopped. Start it again to search the content.");
    } else if (n < 0) {
        out.error = QString::fromUtf8(bb_last_error());
    }
    out.matches = ctx.matches;
    return out;
}

} // namespace

std::shared_ptr<byteback::shell::PreviewGate> ScanController::previewGate_;
bool ScanController::signaturesLoaded_ = true;

ScanController::ScanController(QObject* parent)
    : QObject(parent)
    , localGate_(std::make_shared<byteback::shell::PreviewGate>())
    , bgCancel_(std::make_shared<std::atomic<bool>>(false))
    , audioPlayer_(this)
{
    recoveryFlushTimer_.setInterval(100);
    connect(&recoveryFlushTimer_, &QTimer::timeout, this, &ScanController::flushRecoveryBatch);
    connect(&resultsModel_, &ResultsModel::selectionChanged,
            this, &ScanController::selectedTotalBytesChanged);
    connect(&audioPlayer_, &byteback::shell::MediaAudioPlayer::stateChanged,
            this, &ScanController::audioPreviewChanged);
    refreshSignatureStats();
    refreshSessions();
}

ScanController::~ScanController()
{
    destroySession();
}

void ScanController::bindPreviewGate(std::shared_ptr<byteback::shell::PreviewGate> gate)
{
    previewGate_ = std::move(gate);
}

void ScanController::setSignaturesLoaded(bool loaded)
{
    signaturesLoaded_ = loaded;
}

std::shared_ptr<byteback::shell::PreviewGate> ScanController::activeGate() const
{
    return previewGate_ ? previewGate_ : localGate_;
}

ScanController::State ScanController::state() const { return state_; }
double ScanController::progress() const { return progress_; }
int ScanController::filesFound() const { return filesFound_; }
ResultsModel* ScanController::resultsModel() { return &resultsModel_; }
bool ScanController::deepScan() const { return deepScan_; }
bool ScanController::openedSessionResumable() const { return openedSessionResumable_; }
int ScanController::sessionToken() const { return sessionToken_; }
bool ScanController::scanDbOnEvidence() const { return scanDbOnEvidence_; }
QString ScanController::errorMessage() const { return errorMessage_; }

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
bool ScanController::trimProbing() const { return trimProbing_; }
QVariantMap ScanController::trimInfo() const { return trimInfo_; }
bool ScanController::sessionOpening() const { return sessionOpening_; }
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
QVariantList ScanController::hexInterpreterRows() const { return hexInterpreterRows_; }
int ScanController::hexCursorOffset() const { return hexCursorOffset_; }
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
    if (bgCancel_) {
        bgCancel_->store(true, std::memory_order_release);
    }
    if (contentStop_) {
        contentStop_->store(true, std::memory_order_release);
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
    audioPlayer_.waitForShutdown();
    if (mountFuture_.isRunning()) {
        mountFuture_.waitForFinished();
    }
    if (startScanFuture_.isRunning()) {
        startScanFuture_.waitForFinished();
    }
    if (openSessionFuture_.isRunning()) {
        openSessionFuture_.waitForFinished();
    }
    for (auto& f : pendingDriveInfoFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingDriveInfoFutures_.clear();
    for (auto& f : pendingHexPageFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingHexPageFutures_.clear();
    for (auto& f : pendingHexSearchFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingHexSearchFutures_.clear();
    for (auto& f : pendingHexTemplateFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingHexTemplateFutures_.clear();
    for (auto& f : pendingEncFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingEncFutures_.clear();
    for (auto& f : pendingTrimFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingTrimFutures_.clear();
    for (auto& f : pendingDestSpaceFutures_) {
        if (f.isRunning()) f.waitForFinished();
    }
    pendingDestSpaceFutures_.clear();
}

void ScanController::destroyOrphanSession(std::shared_ptr<AsyncSessionHolder>& holder)
{
    if (!holder) {
        return;
    }
    bb_scan_session* orphan = nullptr;
    {
        std::lock_guard<std::mutex> lock(holder->mutex);
        if (!holder->adopted && holder->session != nullptr) {
            orphan = holder->session;
            holder->session = nullptr;
            holder->adopted = true;
        }
    }
    holder.reset();
    if (orphan != nullptr) {
        bb_scan_destroy(orphan);
    }
}

QStringList ScanController::imageNameFilters() const
{
    return {
        tr("Disk images (*.img *.dd *.raw *.e01 *.vhd *.vhdx *.vmdk *.vdi *.qcow2 *.dmg)"),
        tr("All files (*)")
    };
}

void ScanController::setSourceSelection(const QString& sourceId, const QString& label)
{
    if (state_ != Idle || startingAsync_ || sessionOpening_ || recoveryRunning_) {
        return;
    }
    const QString trimmedId = sourceId.trimmed();
    QString trimmedLabel = label.trimmed();
    if (trimmedLabel.isEmpty() && !trimmedId.isEmpty()) {
        trimmedLabel = QFileInfo(trimmedId).fileName();
        if (trimmedLabel.isEmpty()) {
            trimmedLabel = trimmedId;
        }
    }
    const bool idChanged = (driveId_ != trimmedId);
    const bool labelChanged = (currentSessionLabel_ != trimmedLabel);
    if (!idChanged && !labelChanged) {
        return;
    }
    driveId_ = trimmedId;
    currentSessionLabel_ = trimmedLabel;
    if (idChanged) {
        ++driveInfoGeneration_;
        driveInfoLoading_ = false;
        partitions_.clear();
        partitionError_.clear();
        health_.clear();
        emit driveInfoChanged();

        ++trimProbeGeneration_;
        trimProbing_ = false;
        trimInfo_.clear();
        emit trimProbeChanged();
    }
    emit sourceIdChanged();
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

void ScanController::probeTrimStatusAsync(const QString& driveId)
{
    const int gen = ++trimProbeGeneration_;
    if (driveId.trimmed().isEmpty()) {
        trimInfo_.clear();
        trimProbing_ = false;
        emit trimProbeChanged();
        return;
    }
    trimProbing_ = true;
    emit trimProbeChanged();

    const QByteArray idUtf8 = driveId.toUtf8();
    auto* watcher = new QFutureWatcher<QVariantMap>(this);
    connect(watcher, &QFutureWatcher<QVariantMap>::finished, this, [this, watcher, gen] {
        const QVariantMap res = watcher->result();
        watcher->deleteLater();
        if (gen != trimProbeGeneration_) return;
        trimInfo_ = res;
        trimProbing_ = false;
        emit trimProbeChanged();
    });
    pendingTrimFutures_.erase(
        std::remove_if(pendingTrimFutures_.begin(), pendingTrimFutures_.end(),
                       [](const QFuture<QVariantMap>& f) { return f.isFinished(); }),
        pendingTrimFutures_.end());
    QFuture<QVariantMap> fut = QtConcurrent::run([idUtf8]() -> QVariantMap {
        bb_trim_probe_info info{};
        QVariantMap out;
        const int rc = bb_probe_trim_status(idUtf8.constData(), &info);
        if (rc != 0) {
            out.insert(QStringLiteral("valid"), false);
            out.insert(QStringLiteral("verdict"), static_cast<int>(BB_TRIM_VERDICT_UNKNOWN));
            out.insert(QStringLiteral("isSsd"), -1);
            out.insert(QStringLiteral("trimSupported"), -1);
            out.insert(QStringLiteral("drat"), -1);
            out.insert(QStringLiteral("dzat"), -1);
            out.insert(QStringLiteral("zeroBlockRatio"), 0.0);
            out.insert(QStringLiteral("meanEntropy"), 0.0);
            out.insert(QStringLiteral("sampledBlocks"), 0);
            out.insert(QStringLiteral("nonzeroBlocks"), 0);
            out.insert(QStringLiteral("elapsedMs"), 0);
            out.insert(QStringLiteral("summary"), QString());
            out.insert(QStringLiteral("verdictSummary"), trimVerdictPlainSummary(BB_TRIM_VERDICT_UNKNOWN));
            out.insert(QStringLiteral("error"), QString::fromUtf8(bb_last_error()));
            return out;
        }
        out.insert(QStringLiteral("valid"), info.valid != 0);
        out.insert(QStringLiteral("verdict"), static_cast<int>(info.verdict));
        out.insert(QStringLiteral("isSsd"), info.is_ssd);
        out.insert(QStringLiteral("trimSupported"), info.trim_supported);
        out.insert(QStringLiteral("drat"), info.drat);
        out.insert(QStringLiteral("dzat"), info.dzat);
        out.insert(QStringLiteral("zeroBlockRatio"), info.zero_ratio);
        out.insert(QStringLiteral("meanEntropy"), info.mean_entropy);
        out.insert(QStringLiteral("sampledBlocks"), static_cast<int>(info.sampled_blocks));
        out.insert(QStringLiteral("nonzeroBlocks"), static_cast<int>(info.nonzero_data_blocks));
        out.insert(QStringLiteral("elapsedMs"), static_cast<int>(info.elapsed_ms));
        out.insert(QStringLiteral("summary"), QString::fromUtf8(info.summary));
        out.insert(QStringLiteral("verdictSummary"), trimVerdictPlainSummary(info.verdict));
        return out;
    });
    pendingTrimFutures_.append(fut);
    watcher->setFuture(fut);
}

QString ScanController::canonicalCleanFolder(const QString& folder) const
{
    return byteback::shell::canonicalCleanFolder(folder, driveId_);
}

bool ScanController::saveDiagnostics(const QUrl& destination) const
{
    if (!destination.isLocalFile()) return false;
    const QFileInfo file(destination.toLocalFile());
    if (file.suffix().compare(QStringLiteral("txt"), Qt::CaseInsensitive) != 0) return false;
    const auto name = file.fileName().toUtf8().toStdString();
    if (byteback::safeBasename(name) != name) return false;
    const QString cleanFolder = canonicalCleanFolder(file.absolutePath());
    if (cleanFolder.isEmpty()) return false;
    const QString path = QDir(cleanFolder).filePath(file.fileName());
    return byteback::shell::saveDiagnostics(QUrl::fromLocalFile(path));
}

void ScanController::startScan(const QString& driveId, bool deep, const QString& secret,
                               qint64 partitionStartSector, qulonglong partitionSizeSectors,
                               const QString& label, int explicitEncryption)
{
    // A session cannot be replaced while a scan, recovery, or async start/open uses it.
    if (state_ == Scanning || state_ == Paused || recoveryRunning_ || startingAsync_ || sessionOpening_) {
        return;
    }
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

    byteback::shell::ScanDbPlacement placement =
        byteback::shell::allocateScanDbLocation(sourceResolved, driveIndex);
    if (!placement.error.isEmpty() || placement.dbFilePath.isEmpty()) {
        setErrorMessage(placement.error.isEmpty()
            ? tr("Cannot create scan metadata directory")
            : placement.error);
        setState(Failed);
        return;
    }

    scanDir_ = std::move(placement.tempDir);
    currentSessionId_ = placement.sessionId;
    currentSessionDir_ = placement.persistentDir;
    currentSessionLabel_ = label.trimmed().isEmpty() ? QFileInfo(driveId).fileName() : label.trimmed();
    if (currentSessionLabel_.isEmpty()) currentSessionLabel_ = driveId;
    currentPartitionStart_ = partitionStartSector;
    currentPartitionSize_ = partitionSizeSectors;
    currentSessionCreatedAt_ = QDateTime::currentSecsSinceEpoch();
    setScanDbOnEvidence(placement.onEvidence);

    if (deepScan_ != deep) {
        deepScan_ = deep;
        emit deepScanChanged();
    }

    const QByteArray dbPath = placement.dbFilePath.toUtf8();
    const uint64_t encOffset = partitionStartSector > 0 ? static_cast<uint64_t>(partitionStartSector) : 0;
    const bool useCachedProbe = (probedEncValid_ && probedEncDriveId_ == driveId && probedEncOffset_ == encOffset);
    const int cachedProbeEnc = probedEncryption_;

    // Encrypted sources run expensive KDFs (PBKDF2/Argon2/VeraCrypt 500k) inside
    // bb_scan_start: execute off the GUI thread while keeping state == Scanning.
    // Plain scans stay synchronous so lifecycle tests see immediate startup.
    const bool runUnlockAsync = !secret.isEmpty() || explicitEncryption > 0;
    if (runUnlockAsync) {
        const int gen = ++startScanGeneration_;
        const int thermalLimit = thermalLimitC_;
        const QByteArray rtImageUtf8 = runtimeImagePath_.toUtf8();
        const QString secretCopy = secret;
        auto holder = std::make_shared<AsyncSessionHolder>();
        activeStartHolder_ = holder;
        startingAsync_ = true;
        pendingCancelDuringStart_ = false;
        deferredFacadeMessages_.clear();
        terminalEventSeen_ = false;
        setState(Scanning);

        auto* watcher = new QFutureWatcher<AsyncStartOutcome>(this);
        connect(watcher, &QFutureWatcher<AsyncStartOutcome>::finished, this, [this, watcher, gen, holder] {
            const AsyncStartOutcome outcome = watcher->result();
            watcher->deleteLater();
            if (gen != startScanGeneration_) {
                return;
            }
            startingAsync_ = false;
            bb_scan_session* started = nullptr;
            {
                std::lock_guard<std::mutex> lock(holder->mutex);
                if (!holder->adopted) {
                    started = holder->session;
                    holder->session = nullptr;
                    holder->adopted = true;
                }
            }
            if (activeStartHolder_ == holder) {
                activeStartHolder_.reset();
            }
            if (!outcome.ok || started == nullptr) {
                if (started != nullptr) {
                    bb_scan_destroy(started);
                }
                const bool wasCancelled = pendingCancelDuringStart_;
                deferredFacadeMessages_.clear();
                pendingCancelDuringStart_ = false;
                if (!currentSessionDir_.isEmpty()) QDir(currentSessionDir_).removeRecursively();
                currentSessionDir_.clear();
                currentSessionId_.clear();
                scanDir_.reset();
                setScanDbOnEvidence(false);
                if (wasCancelled) {
                    setState(Idle);
                } else {
                    setErrorMessage(outcome.error.isEmpty() ? tr("Scan failed") : outcome.error);
                    setState(Failed);
                }
                return;
            }

            session_ = started;
            currentEncryptionKind_ = outcome.encryptionKind;
            bindSessionReaders();
            writeSessionMeta(QStringLiteral("scanning"));

            if (pendingCancelDuringStart_) {
                pendingCancelDuringStart_ = false;
                bb_scan_cancel(session_);
            }

            QVector<FacadeMessage> pending;
            pending.swap(deferredFacadeMessages_);
            for (FacadeMessage& msg : pending) {
                deliverFacadeMessage(std::move(msg));
            }
        });

        startScanFuture_ = QtConcurrent::run(
            [this, holder, sourceId, dbPath, deep, partitionStartSector, partitionSizeSectors,
             encOffset, useCachedProbe, cachedProbeEnc, explicitEncryption, secretCopy,
             thermalLimit, rtImageUtf8]() -> AsyncStartOutcome {
                AsyncStartOutcome out;
                const int detected = useCachedProbe
                    ? cachedProbeEnc
                    : bb_detect_encryption_at(sourceId.constData(), encOffset);
                const int effectiveEncryption =
                    detected > 0 ? detected
                                 : (explicitEncryption > 0 ? explicitEncryption : BB_ENCRYPTION_NONE);
                const int unlock = unlockKindFor(effectiveEncryption, secretCopy);
                if (unlock < 0) {
                    out.error = tr("Enter the password to scan this encrypted drive.");
                    return out;
                }
                const QByteArray secretBytes = secretCopy.toUtf8();
                bb_scan_options_ex optionsEx{};
                optionsEx.base.source_id = sourceId.constData();
                optionsEx.base.deep = deep ? 1 : 0;
                optionsEx.base.db_path = dbPath.constData();
                optionsEx.base.unlock_kind = unlock;
                optionsEx.base.unlock_secret = unlock != BB_UNLOCK_NONE ? secretBytes.constData() : nullptr;
                optionsEx.partition_start_sector = partitionStartSector;
                optionsEx.partition_size_sectors = partitionSizeSectors;

                bb_scan_session* s = bb_scan_create_ex(&optionsEx);
                if (s == nullptr) {
                    out.error = QString::fromUtf8(bb_last_error());
                    return out;
                }
                if (thermalLimit > 0) {
                    bb_scan_set_thermal_limit(s, thermalLimit);
                }
                if (!rtImageUtf8.isEmpty()) {
                    bb_scan_set_runtime_image(s, rtImageUtf8.constData());
                }
                if (bb_scan_start(s, &ScanController::progressCallback,
                                  &ScanController::resultsCallback,
                                  &ScanController::eventCallback, this) != 0) {
                    out.error = QString::fromUtf8(bb_last_error());
                    bb_scan_destroy(s);
                    return out;
                }
                {
                    std::lock_guard<std::mutex> lock(holder->mutex);
                    holder->session = s;
                }
                out.ok = true;
                out.encryptionKind = effectiveEncryption;
                return out;
            });
        watcher->setFuture(startScanFuture_);
        return;
    }

    bb_scan_options_ex optionsEx{};
    optionsEx.base.source_id = sourceId.constData();
    optionsEx.base.deep = deep ? 1 : 0;
    optionsEx.base.db_path = dbPath.constData();
    optionsEx.partition_start_sector = partitionStartSector;
    optionsEx.partition_size_sectors = partitionSizeSectors;

    const int detected = useCachedProbe
        ? cachedProbeEnc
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
    auto gate = activeGate();
    if (boundGate_ && boundGate_ != gate) {
        boundGate_->unbind();
    }
    boundGate_ = gate;
    if (boundGate_) {
        boundGate_->bind(session_);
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
    byteback::shell::SessionMeta meta;
    meta.id = currentSessionId_;
    meta.sourceId = driveId_;
    meta.label = currentSessionLabel_;
    meta.deep = deepScan_;
    meta.state = statusText;
    meta.filesFound = filesFound_;
    meta.createdAt = currentSessionCreatedAt_;
    meta.updatedAt = QDateTime::currentSecsSinceEpoch();
    meta.partitionStart = currentPartitionStart_;
    meta.partitionSize = currentPartitionSize_;
    meta.encryptionKind = currentEncryptionKind_;
    byteback::shell::writeSessionMeta(currentSessionDir_, meta);
    refreshSessions();
}

void ScanController::cancel()
{
    if (startingAsync_ && session_ == nullptr) {
        pendingCancelDuringStart_ = true;
        return;
    }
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
    auto* self = static_cast<ScanController*>(user);
    const uint64_t epoch = self->resultsEpoch_.load(std::memory_order_acquire);
    self->pendingStreamedResults_.fetch_add(count, std::memory_order_relaxed);
    if (!self->resultsFlushQueued_.exchange(true, std::memory_order_acq_rel)) {
        FacadeMessage message;
        message.type = FacadeMessage::Type::Results;
        message.resultsEpoch = epoch;
        self->postFacadeMessage(std::move(message));
    }
}

void ScanController::eventCallback(bb_scan_event_kind kind, const char* error, void* user)
{
    if (user == nullptr) {
        return;
    }
    auto* self = static_cast<ScanController*>(user);
    if (kind == BB_SCAN_EVENT_RESET) {
        self->resultsEpoch_.fetch_add(1, std::memory_order_acq_rel);
        self->pendingStreamedResults_.store(0, std::memory_order_release);
        self->resultsFlushQueued_.store(false, std::memory_order_release);
    }
    FacadeMessage message;
    message.type = FacadeMessage::Type::Event;
    message.eventKind = kind;
    message.error = QString::fromUtf8(error ? error : "");
    self->postFacadeMessage(std::move(message));
}

void ScanController::postFacadeMessage(FacadeMessage message)
{
    QMetaObject::invokeMethod(this, [this, message = std::move(message)]() mutable {
        deliverFacadeMessage(std::move(message));
    }, Qt::QueuedConnection);
}

void ScanController::deliverFacadeMessage(FacadeMessage message)
{
    if (startingAsync_) {
        if (message.type == FacadeMessage::Type::Results && message.streamedCount == 0) {
            if (message.resultsEpoch != resultsEpoch_.load(std::memory_order_acquire)) {
                return;
            }
            resultsFlushQueued_.store(false, std::memory_order_release);
            message.streamedCount = pendingStreamedResults_.exchange(0, std::memory_order_acq_rel);
            if (message.streamedCount == 0) {
                return;
            }
        }
        deferredFacadeMessages_.push_back(std::move(message));
        return;
    }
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
    case FacadeMessage::Type::Results: {
        uint32_t delta = message.streamedCount;
        if (delta == 0) {
            if (message.resultsEpoch != resultsEpoch_.load(std::memory_order_acquire)) {
                break;
            }
            resultsFlushQueued_.store(false, std::memory_order_release);
            delta = pendingStreamedResults_.exchange(0, std::memory_order_acq_rel);
        }
        if (delta > 0) {
            resultsModel_.noteStreamed(static_cast<int>(delta));
            setFilesFound(resultsModel_.totalCount());
        }
        break;
    }
    case FacadeMessage::Type::Event:
        handleScanEvent(message.eventKind, message.error);
        break;
    }
}

void ScanController::handleScanEvent(bb_scan_event_kind kind, const QString& error)
{
    if (terminalEventSeen_) {
        return;
    }

    if (kind == BB_SCAN_EVENT_RESET) {
        pendingStreamedResults_.store(0, std::memory_order_relaxed);
        resultsFlushQueued_.store(false, std::memory_order_release);
    } else {
        const uint32_t tail = pendingStreamedResults_.exchange(0, std::memory_order_acq_rel);
        resultsFlushQueued_.store(false, std::memory_order_release);
        if (tail > 0) {
            resultsModel_.noteStreamed(static_cast<int>(tail));
            setFilesFound(resultsModel_.totalCount());
        }
    }

    switch (kind) {
    case BB_SCAN_EVENT_RESET:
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

void ScanController::destroySession()
{
    ++contentGeneration_;
    ++expertGeneration_;
    ++hexGeneration_;
    ++hexTemplateGeneration_;
    ++textPreviewGeneration_;
    ++pdfPageCountGeneration_;
    ++driveInfoGeneration_;
    ++encryptionProbeGeneration_;
    ++trimProbeGeneration_;
    ++recoveryGeneration_;
    ++startScanGeneration_;
    ++openSessionGeneration_;
    resultsEpoch_.fetch_add(1, std::memory_order_acq_rel);
    pendingStreamedResults_.store(0, std::memory_order_relaxed);
    resultsFlushQueued_.store(false, std::memory_order_release);

    // Signal every cancellation token BEFORE waiting or unbinding so in-flight
    // chunk loops (CSV, HTML report, hex search, file reads, audio) abort in <10 ms.
    if (bgCancel_) {
        bgCancel_->store(true, std::memory_order_release);
    }
    if (contentStop_) {
        contentStop_->store(true, std::memory_order_release);
    }
    audioPlayer_.stop();
    // Unmount WinFsp BEFORE unbinding/destroying session_ so the virtual
    // filesystem never touches a freed session pointer.
    unmountVirtualDrive();
    if (boundGate_) {
        boundGate_->unbind();
        boundGate_.reset();
    }

    recoveryFlushTimer_.stop();
    {
        std::lock_guard<std::mutex> lock(recoveryMutex_);
        pendingRecoveryItems_.clear();
        pendingRecoveryDone_ = 0;
        pendingRecoveryTotal_ = 0;
        pendingRecoveryProgressDirty_ = false;
    }

    waitBackgroundFutures();
    destroyOrphanSession(activeStartHolder_);
    destroyOrphanSession(activeOpenHolder_);

    resultsModel_.setPageReader(nullptr);
    resultsModel_.setExtendedReaders(nullptr, nullptr, nullptr, nullptr, nullptr);
    resultsModel_.setBytesReader(nullptr);

    ++sessionToken_;
    openedSessionResumable_ = false;
    startingAsync_ = false;
    pendingCancelDuringStart_ = false;
    deferredFacadeMessages_.clear();
    const bool wasOpening = sessionOpening_;
    sessionOpening_ = false;

    contentSearching_ = false;
    contentProgress_ = 0;
    contentMatches_.clear();
    contentError_.clear();
    expertBusy_ = false;
    expertStatusText_.clear();
    expertStatusError_ = false;
    hexLoading_ = false;
    hexDumpText_.clear();
    hexRawBytes_.clear();
    hexInterpreterRows_.clear();
    hexCursorOffset_ = 0;
    hexOffset_ = 0;
    hexBytesRead_ = 0;
    hexEntropy_ = 0.0;
    hexSearchHits_.clear();
    hexError_.clear();
    hexSourceOverride_.clear();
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
    bgCancel_ = std::make_shared<std::atomic<bool>>(false);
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
    if (wasOpening) {
        emit sessionOpeningChanged();
    }
}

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
    contentFuture_ = QtConcurrent::run(searchContentWorker, this, generation, activeGate(),
                                       query.toUtf8(), useRegex, contentStop_, bgCancel_);
    watcher->setFuture(contentFuture_);
}

void ScanController::stopContentSearch()
{
    if (contentStop_) {
        contentStop_->store(true, std::memory_order_release);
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
    const byteback::shell::RecentSessionsSnapshot snap =
        byteback::shell::loadRecentSessions(currentSessionId_);
    recentSessions_ = snap.sessions;
    interruptedSession_ = snap.interrupted;
    emit recentSessionsChanged();
}

bool ScanController::finalizeOpenedSession(bb_scan_session* openedSession,
                                           const QString& sessionId,
                                           const QString& dirPath,
                                           const QString& sourceId,
                                           const QJsonObject& metaObj,
                                           int openedEncryptionKind,
                                           int resumable,
                                           double dbProgress,
                                           bool resumeScan)
{
    session_ = openedSession;
    const bool sourceChanged = (driveId_ != sourceId);
    driveId_ = sourceId;
    if (sourceChanged) emit sourceIdChanged();
    const bool newDeep = metaObj.value(QStringLiteral("deep")).toBool(true);
    if (deepScan_ != newDeep) {
        deepScan_ = newDeep;
        emit deepScanChanged();
    }
    currentSessionId_ = sessionId;
    currentSessionDir_ = dirPath;
    currentSessionLabel_ = metaObj.value(QStringLiteral("label")).toString(sourceId);
    currentPartitionStart_ = static_cast<qint64>(metaObj.value(QStringLiteral("partitionStart")).toDouble(-1));
    currentPartitionSize_ = static_cast<qulonglong>(metaObj.value(QStringLiteral("partitionSize")).toDouble(0));
    currentEncryptionKind_ = openedEncryptionKind;
    currentSessionCreatedAt_ = static_cast<qint64>(metaObj.value(QStringLiteral("createdAt")).toDouble());
    terminalEventSeen_ = (resumable == 0);
    bindSessionReaders();

    uint64_t total = 0;
    uint32_t gen = 0;
    if (bb_count_files_ex(session_, nullptr, &total, &gen) == 0) {
        resultsModel_.noteStreamed(static_cast<int>(std::min<uint64_t>(total, static_cast<uint64_t>(INT_MAX))));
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

    openedSessionResumable_ = (resumable != 0);
    setProgress(resumable ? dbProgress : 1.0);
    setState(Completed);
    emit stateChanged();
    refreshSessions();
    return true;
}

bool ScanController::openSession(const QString& sessionId, bool resumeScan, const QString& secret)
{
    if (state_ == Scanning || state_ == Paused || recoveryRunning_ || startingAsync_ || sessionOpening_) {
        setErrorMessage(tr("Finish or stop the active operation before opening another session."));
        return false;
    }
    if (!byteback::shell::isValidSessionId(sessionId)) {
        setErrorMessage(tr("Invalid session identifier."));
        return false;
    }
    QString dirPath;
    QString dbPath;
    QJsonObject obj;
    if (!byteback::shell::readSessionMeta(sessionId, dirPath, dbPath, obj)) {
        setErrorMessage(tr("This saved session is missing or unreadable."));
        return false;
    }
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
    bb_scan_session* opened = bb_scan_open_ex(
        srcUtf8.constData(), dbUtf8.constData(),
        unlockKind, secretUtf8.isEmpty() ? nullptr : secretUtf8.constData(),
        &ScanController::progressCallback,
        &ScanController::resultsCallback,
        &ScanController::eventCallback, this,
        &resumable, &dbProgress);
    if (!opened) {
        setState(Idle);
        setErrorMessage(QString::fromUtf8(bb_last_error()));
        refreshSessions();
        return false;
    }

    return finalizeOpenedSession(opened, sessionId, dirPath, sourceId, obj,
                                 openedEncryptionKind, resumable, dbProgress, resumeScan);
}

void ScanController::openSessionAsync(const QString& sessionId, bool resumeScan, const QString& secret)
{
    if (state_ == Scanning || state_ == Paused || recoveryRunning_ || startingAsync_ || sessionOpening_) {
        const QString err = tr("Finish or stop the active operation before opening another session.");
        setErrorMessage(err);
        emit sessionOpenFinished(false, false, err);
        return;
    }
    if (!byteback::shell::isValidSessionId(sessionId)) {
        const QString err = tr("Invalid session identifier.");
        setErrorMessage(err);
        emit sessionOpenFinished(false, false, err);
        return;
    }
    QString dirPath;
    QString dbPath;
    QJsonObject obj;
    if (!byteback::shell::readSessionMeta(sessionId, dirPath, dbPath, obj)) {
        const QString err = tr("This saved session is missing or unreadable.");
        setErrorMessage(err);
        emit sessionOpenFinished(false, false, err);
        return;
    }
    const QString sourceId = obj.value(QStringLiteral("sourceId")).toString();
    if (sourceId.isEmpty()) {
        const QString err = tr("This saved session metadata is incomplete.");
        setErrorMessage(err);
        emit sessionOpenFinished(false, false, err);
        return;
    }

    destroySession();
    resetRecovery();
    resultsModel_.clearResults(true);
    setFilesFound(0);
    setErrorMessage(QString());
    setScanDbOnEvidence(false);

    const int gen = ++openSessionGeneration_;
    auto holder = std::make_shared<AsyncSessionHolder>();
    activeOpenHolder_ = holder;
    sessionOpening_ = true;
    emit sessionOpeningChanged();

    const QByteArray srcUtf8 = sourceId.toUtf8();
    const QByteArray dbUtf8 = dbPath.toUtf8();
    const qint64 pStart = static_cast<qint64>(obj.value(QStringLiteral("partitionStart")).toDouble(-1));
    const int savedEnc = obj.value(QStringLiteral("encryptionKind")).toInt(0);

    auto* watcher = new QFutureWatcher<AsyncOpenOutcome>(this);
    connect(watcher, &QFutureWatcher<AsyncOpenOutcome>::finished, this,
            [this, watcher, gen, holder, sessionId, dirPath, sourceId, obj, resumeScan] {
        const AsyncOpenOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (gen != openSessionGeneration_) {
            return;
        }
        sessionOpening_ = false;
        emit sessionOpeningChanged();

        bb_scan_session* opened = nullptr;
        {
            std::lock_guard<std::mutex> lock(holder->mutex);
            if (!holder->adopted) {
                opened = holder->session;
                holder->session = nullptr;
                holder->adopted = true;
            }
        }
        if (activeOpenHolder_ == holder) {
            activeOpenHolder_.reset();
        }
        if (!outcome.ok || opened == nullptr) {
            if (opened != nullptr) {
                bb_scan_destroy(opened);
            }
            setState(Idle);
            setErrorMessage(outcome.error);
            refreshSessions();
            emit sessionOpenFinished(false, false, outcome.error);
            return;
        }
        const bool ok = finalizeOpenedSession(opened, sessionId, dirPath, sourceId, obj,
                                              outcome.encryptionKind, outcome.resumable,
                                              outcome.progress, resumeScan);
        const bool resumed = ok && resumeScan && (outcome.resumable != 0);
        emit sessionOpenFinished(ok, resumed, ok ? QString() : errorMessage_);
    });

    openSessionFuture_ = QtConcurrent::run(
        [this, holder, srcUtf8, dbUtf8, pStart, savedEnc, secret]() -> AsyncOpenOutcome {
            AsyncOpenOutcome out;
            const int detectedEnc = bb_detect_encryption_at(
                srcUtf8.constData(), pStart > 0 ? static_cast<uint64_t>(pStart) : 0);
            const int enc = detectedEnc > 0
                ? detectedEnc
                : (savedEnc == BB_ENCRYPTION_VERACRYPT ? BB_ENCRYPTION_VERACRYPT : BB_ENCRYPTION_NONE);
            int unlockKind = BB_UNLOCK_NONE;
            QByteArray secretUtf8;
            if (enc > 0) {
                const int u = unlockKindFor(enc, secret);
                if (u < 0) {
                    out.error = tr("Enter the password to open this encrypted session.");
                    return out;
                }
                unlockKind = u;
                secretUtf8 = secret.toUtf8();
            }
            int resumable = 0;
            double dbProgress = 0.0;
            bb_scan_session* opened = bb_scan_open_ex(
                srcUtf8.constData(), dbUtf8.constData(),
                unlockKind, secretUtf8.isEmpty() ? nullptr : secretUtf8.constData(),
                &ScanController::progressCallback,
                &ScanController::resultsCallback,
                &ScanController::eventCallback, this,
                &resumable, &dbProgress);
            if (opened == nullptr) {
                out.error = QString::fromUtf8(bb_last_error());
                return out;
            }
            {
                std::lock_guard<std::mutex> lock(holder->mutex);
                holder->session = opened;
            }
            out.ok = true;
            out.resumable = resumable;
            out.progress = dbProgress;
            out.encryptionKind = enc;
            return out;
        });
    watcher->setFuture(openSessionFuture_);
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
    const bool ok = byteback::shell::deleteSessionDir(sessionId, currentSessionId_);
    if (ok) {
        refreshSessions();
    }
    return ok;
}

QVariantList ScanController::recentSessions() const { return recentSessions_; }
QVariantMap ScanController::interruptedSession() const { return interruptedSession_; }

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
    // Read file IDs and cached names directly from ResultsModel in O(selectedCount)
    // without running a blocking full-table bb_query_files scan on the GUI thread.
    std::vector<uint64_t> ids;
    ids.reserve(static_cast<size_t>(selected.size()));
    recoveryNames_.clear();
    recoveryNames_.reserve(selected.size());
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
    QString resolvedName;
    switch (result->status) {
    case BB_RECOVER_OK:
        outcomeKind = RecoveryModel::Recovered;
        outcome = result->repaired ? tr("Recovered (repaired)") : tr("Recovered");
        if (result->path[0] != '\0') {
            resolvedName = QFileInfo(QString::fromUtf8(result->path)).fileName();
        }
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
        self->pendingRecoveryItems_.push_back({outcome, recovered, outcomeKind, resolvedName});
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
        const QString placeholderPrefix = ResultsModel::tr("File #");
        QVector<RecoveryModel::Entry> batch;
        batch.reserve(items.size());
        for (const PendingRecoveryItem& it : items) {
            QString name = recoveryIndex_ < recoveryNames_.size() ? recoveryNames_.at(recoveryIndex_) : QString();
            if ((name.isEmpty() || name.startsWith(placeholderPrefix)) && !it.resolvedName.isEmpty()) {
                name = it.resolvedName;
            }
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
    auto gate = activeGate();
    return gate ? byteback::shell::readHexPrefixDump(*gate, fileId, 512) : QString();
}

QVariantMap ScanController::hexPage(qulonglong fileId, qulonglong offset, int pageSize)
{
    QVariantMap out;
    auto gate = activeGate();
    const byteback::shell::HexPageResult res =
        byteback::shell::readHexPage(gate.get(), driveId_, fileId, offset, pageSize, false);
    if (!res.error.isEmpty()) {
        out.insert(QStringLiteral("error"), res.error);
        return out;
    }
    out.insert(QStringLiteral("text"), res.text);
    out.insert(QStringLiteral("bytesRead"), res.bytesRead);
    out.insert(QStringLiteral("offset"), res.offset);
    out.insert(QStringLiteral("entropy"), res.entropy);
    return out;
}

void ScanController::loadHexPageAsync(qulonglong fileId, qulonglong offset, int pageSize,
                                      bool rawSource, const QString& sourceOverride)
{
    const QString effectiveSource =
        sourceOverride.trimmed().isEmpty() ? driveId_ : sourceOverride.trimmed();
    if (!rawSource && session_ == nullptr) {
        hexError_ = tr("No scan session is active.");
        emit hexChanged();
        return;
    }
    if (rawSource && effectiveSource.isEmpty()) {
        hexError_ = tr("No source drive or image is loaded.");
        emit hexChanged();
        return;
    }
    const int gen = ++hexGeneration_;
    hexFileId_ = fileId;
    hexPageSize_ = pageSize;
    hexRawSource_ = rawSource;
    hexSourceOverride_ = sourceOverride.trimmed();
    hexLoading_ = true;
    hexError_.clear();
    emit hexChanged();

    auto gate = activeGate();
    auto* watcher = new QFutureWatcher<byteback::shell::HexPageResult>(this);
    connect(watcher, &QFutureWatcher<byteback::shell::HexPageResult>::finished, this, [this, watcher, gen] {
        const byteback::shell::HexPageResult res = watcher->result();
        watcher->deleteLater();
        if (gen != hexGeneration_) return;
        hexLoading_ = false;
        hexError_ = res.error;
        if (hexError_.isEmpty()) {
            hexDumpText_ = res.text;
            hexRawBytes_ = res.rawBytes;
            hexBytesRead_ = res.bytesRead;
            hexOffset_ = res.offset;
            hexEntropy_ = res.entropy;
            hexCursorOffset_ = 0;
            hexInterpreterRows_ = byteback::shell::decodeDataInterpreter(hexRawBytes_, 0);
        } else {
            hexDumpText_.clear();
            hexRawBytes_.clear();
            hexInterpreterRows_.clear();
            hexCursorOffset_ = 0;
            hexBytesRead_ = 0;
            hexEntropy_ = 0.0;
        }
        emit hexChanged();
    });
    pendingHexPageFutures_.erase(
        std::remove_if(pendingHexPageFutures_.begin(), pendingHexPageFutures_.end(),
                       [](const QFuture<byteback::shell::HexPageResult>& f) { return f.isFinished(); }),
        pendingHexPageFutures_.end());
    QFuture<byteback::shell::HexPageResult> fut = QtConcurrent::run(
        [gate, effectiveSource, fileId, offset, pageSize, rawSource] {
            return byteback::shell::readHexPage(gate.get(), effectiveSource, fileId,
                                                offset, pageSize, rawSource);
        });
    pendingHexPageFutures_.append(fut);
    watcher->setFuture(fut);
}

void ScanController::inspectHexByte(int offsetInPage)
{
    if (hexRawBytes_.isEmpty()) {
        hexCursorOffset_ = 0;
        hexInterpreterRows_.clear();
        emit hexChanged();
        return;
    }
    const int maxOffset = static_cast<int>(hexRawBytes_.size()) - 1;
    hexCursorOffset_ = std::clamp(offsetInPage, 0, maxOffset);
    hexInterpreterRows_ = byteback::shell::decodeDataInterpreter(hexRawBytes_, hexCursorOffset_);
    emit hexChanged();
}

void ScanController::decodeHexTemplateAsync(const QString& templateName, qint64 offsetArg)
{
    const QString effectiveSource =
        hexSourceOverride_.isEmpty() ? driveId_ : hexSourceOverride_;
    if (!hexRawSource_ && session_ == nullptr) {
        hexTemplateJson_.clear();
        hexTemplateLoading_ = false;
        emit hexTemplateChanged();
        return;
    }
    if (hexRawSource_ && effectiveSource.trimmed().isEmpty()) {
        hexTemplateJson_.clear();
        hexTemplateLoading_ = false;
        emit hexTemplateChanged();
        return;
    }
    const int gen = ++hexTemplateGeneration_;
    hexTemplateLoading_ = true;
    emit hexTemplateChanged();

    auto gate = activeGate();
    const qulonglong fileId = hexFileId_;
    const qulonglong offset = offsetArg >= 0 ? static_cast<qulonglong>(offsetArg) : hexOffset_;
    const bool rawSource = hexRawSource_;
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
        [gate, effectiveSource, fileId, offset, rawSource, templateName] {
            return byteback::shell::decodeHexTemplate(gate.get(), effectiveSource, fileId,
                                                      offset, rawSource, templateName);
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
    pendingDestSpaceFutures_.erase(
        std::remove_if(pendingDestSpaceFutures_.begin(), pendingDestSpaceFutures_.end(),
                       [](const QFuture<qulonglong>& f) { return f.isFinished(); }),
        pendingDestSpaceFutures_.end());
    QFuture<qulonglong> fut = QtConcurrent::run([folderUtf8] {
        uint64_t avail = 0;
        if (folderUtf8.isEmpty() ||
            bb_check_dest_space(folderUtf8.constData(), &avail) != 0) {
            return static_cast<qulonglong>(0);
        }
        return static_cast<qulonglong>(avail);
    });
    pendingDestSpaceFutures_.append(fut);
    watcher->setFuture(fut);
}

void ScanController::searchSourceHexAsync(const QString& query, bool isHex,
                                          const QString& sourceOverride)
{
    const QString effectiveSource =
        sourceOverride.trimmed().isEmpty() ? driveId_ : sourceOverride.trimmed();
    if (effectiveSource.trimmed().isEmpty() || query.trimmed().isEmpty()) {
        hexError_ = tr("Enter a hex or text pattern to search.");
        emit hexChanged();
        return;
    }
    QByteArray needle;
    QString parseErr;
    if (!byteback::shell::parseHexSearchPattern(query, isHex, needle, parseErr)) {
        hexError_ = parseErr;
        emit hexChanged();
        return;
    }

    const int gen = ++hexGeneration_;
    hexLoading_ = true;
    hexError_.clear();
    hexSearchHits_.clear();
    emit hexChanged();

    auto cancel = bgCancel_;
    auto* watcher = new QFutureWatcher<byteback::shell::HexSearchResult>(this);
    connect(watcher, &QFutureWatcher<byteback::shell::HexSearchResult>::finished, this, [this, watcher, gen] {
        const byteback::shell::HexSearchResult res = watcher->result();
        watcher->deleteLater();
        if (gen != hexGeneration_) return;
        hexLoading_ = false;
        hexError_ = res.error;
        hexSearchHits_ = res.hits;
        emit hexChanged();
    });
    pendingHexSearchFutures_.erase(
        std::remove_if(pendingHexSearchFutures_.begin(), pendingHexSearchFutures_.end(),
                       [](const QFuture<byteback::shell::HexSearchResult>& f) { return f.isFinished(); }),
        pendingHexSearchFutures_.end());
    QFuture<byteback::shell::HexSearchResult> fut = QtConcurrent::run(
        [effectiveSource, needle, cancel] {
            return byteback::shell::searchSourceHex(effectiveSource, needle, *cancel);
        });
    pendingHexSearchFutures_.append(fut);
    watcher->setFuture(fut);
}

QString ScanController::readTextPreview(qulonglong fileId)
{
    if (fileId == 0) return {};
    auto gate = activeGate();
    if (!gate) return {};
    const byteback::shell::SessionReadLease lease = gate->acquire();
    if (!lease.valid()) return {};
    constexpr uint32_t kCap = 64 * 1024;
    QByteArray buf(static_cast<qsizetype>(kCap), Qt::Uninitialized);
    bb_preview_info info{};
    const int n = bb_read_preview(lease.session(), fileId,
                                  reinterpret_cast<uint8_t*>(buf.data()), kCap, &info);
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

    auto gate = activeGate();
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
        const byteback::shell::SessionReadLease lease = gate->acquire();
        if (!lease.valid()) return QString();
        constexpr uint32_t kCap = 64 * 1024;
        QByteArray buf(static_cast<qsizetype>(kCap), Qt::Uninitialized);
        bb_preview_info info{};
        const int n = bb_read_preview(lease.session(), fileId,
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

    auto gate = activeGate();
    auto cancel = bgCancel_;
    auto* watcher = new QFutureWatcher<int>(this);
    connect(watcher, &QFutureWatcher<int>::finished, this, [this, watcher, gen] {
        const int count = watcher->result();
        watcher->deleteLater();
        if (gen != pdfPageCountGeneration_) return;
        pdfPageCount_ = count;
        pdfPageCountLoading_ = false;
        emit pdfPageCountChanged();
    });
    pdfPageCountFuture_ = QtConcurrent::run([gate, cancel, fileId] {
        if (!gate) return 0;
        constexpr qsizetype kPdfCap = 16 * 1024 * 1024;
        const QByteArray pdf = byteback::shell::readWholeFile(*gate, fileId, kPdfCap, cancel.get());
        if (pdf.isEmpty()) return 0;
        return byteback::shell::probePdfPageCount(pdf);
    });
    watcher->setFuture(pdfPageCountFuture_);
}

void ScanController::refreshForensicTelemetry()
{
    if (session_ == nullptr) return;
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
    auto gate = activeGate();
    if (!gate) {
        return tr("Start a scan first; there is no activity log yet.");
    }
    return byteback::shell::verifyActivityLog(*gate).message;
}

void ScanController::verifyActivityLogAsync()
{
    if (session_ == nullptr || expertBusy_) return;
    const int gen = ++expertGeneration_;
    expertBusy_ = true;
    expertStatusError_ = false;
    expertStatusText_ = tr("Checking activity log…");
    emit expertBusyChanged();
    auto gate = activeGate();
    auto cancel = bgCancel_;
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
    expertFuture_ = QtConcurrent::run([gate, cancel] {
        if (!gate || cancel->load(std::memory_order_acquire)) {
            return QString();
        }
        const byteback::shell::ActivityLogCheck res = byteback::shell::verifyActivityLog(*gate);
        return res.isError ? (QStringLiteral("ERR:") + res.message) : res.message;
    });
    watcher->setFuture(expertFuture_);
}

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
    auto gate = activeGate();
    if (!gate) {
        return QString();
    }
    std::atomic<bool> noCancel{false};
    return byteback::shell::exportResultsCsv(*gate, canonical, noCancel);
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
    auto gate = activeGate();
    auto cancel = bgCancel_;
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
    expertFuture_ = QtConcurrent::run([gate, canonical, cancel] {
        if (!gate) return QString();
        return byteback::shell::exportResultsCsv(*gate, canonical, *cancel);
    });
    watcher->setFuture(expertFuture_);
}

QString ScanController::exportJsonTableCsv(const QString& json, const QString& kind,
                                           const QString& destFilePath)
{
    if (destFilePath.trimmed().isEmpty()) {
        return tr("Choose a destination file path.");
    }
    const QFileInfo fi(destFilePath);
    if (!driveId_.isEmpty() && canonicalCleanFolder(fi.absolutePath()).isEmpty()) {
        return tr("Export failed. Choose a folder on a different drive and try again.");
    }
    QString err;
    if (!byteback::shell::exportJsonTableToCsv(json, kind, destFilePath, err)) {
        return err.isEmpty() ? tr("Export failed. Choose another folder and try again.") : err;
    }
    return QString();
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
    auto gate = activeGate();
    if (!gate) {
        return QString();
    }
    std::atomic<bool> noCancel{false};
    return byteback::shell::writeForensicHtmlReport(*gate, driveId_, canonical,
                                                    caseNumber, investigator, notes, noCancel);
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
    auto gate = activeGate();
    auto cancel = bgCancel_;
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
    expertFuture_ = QtConcurrent::run([gate, drv, canonical, caseNumber, investigator, notes, cancel] {
        if (!gate) return QString();
        return byteback::shell::writeForensicHtmlReport(*gate, drv, canonical,
                                                        caseNumber, investigator, notes, *cancel);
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
    if (session_ == nullptr || fileId == 0) {
        audioPlayer_.play(nullptr, 0);
        return;
    }
    audioPlayer_.play(activeGate(), fileId);
}

void ScanController::stopAudioPreview()
{
    audioPlayer_.stop();
}

void ScanController::mountVirtualDrive(const QString& driveLetter)
{
    if (!session_) {
        virtualMountStatus_ = tr("Complete a scan before mounting a virtual drive.");
        emit virtualMountChanged();
        return;
    }
    if (state_ == Scanning || recoveryRunning_ || startingAsync_ || sessionOpening_) {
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
