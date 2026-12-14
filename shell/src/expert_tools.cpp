#include "expert_tools.h"

#include "byteback_api.h"
#include "expert_format.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QMetaObject>
#include <QProcess>
#include <QRegularExpression>
#include <QVariantMap>
#include <QtConcurrent>

#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

namespace {

// The engine calls progress and the partition callback from the worker thread.
struct LostCtx {
    ExpertTools* self;
    int generation;
    std::atomic<bool>* stop;
    std::atomic<int> lastPct{-1};
    QVariantList partitions;
};

QString raidLevelName(int level)
{
    // Order of byteback::RaidLevel in the engine; see bb_raid_info.
    static const char* const names[] = {
        "RAID 0", "RAID 1", "RAID 5", "RAID 6", "RAID 10", "JBOD", "RAID 1E",
        "RAID 50", "RAID 60", "RAID 5E"
    };
    return level >= 0 && level < 10 ? QString::fromLatin1(names[level]) : QString();
}

void collectLost(const bb_partition_info* part, void* user)
{
    auto* ctx = static_cast<LostCtx*>(user);
    QVariantMap row;
    row.insert(QStringLiteral("number"), part->index + 1);
    row.insert(QStringLiteral("type"), QString::fromUtf8(part->type));
    row.insert(QStringLiteral("startSector"), static_cast<qulonglong>(part->start_sector));
    row.insert(QStringLiteral("sizeSectors"), static_cast<qulonglong>(part->size_sectors));
    row.insert(QStringLiteral("label"), QString::fromUtf8(part->label));
    row.insert(QStringLiteral("active"), part->is_active != 0);
    ctx->partitions.append(row);
}

} // namespace

struct ImageContext {
    ExpertTools* self;
    int generation;
    std::atomic<bb_image_job*> job{nullptr};
    std::atomic<int> lastPct{-1};
};

ExpertTools::ExpertTools(QObject* parent) : QObject(parent) {}

ExpertTools::~ExpertTools()
{
    // The jobs use this object from their own threads: stop the search and wait
    // for it, then stop the writer and join it, before any member is destroyed.
    lostStop_.store(true);
    if (lostFuture_.isRunning()) {
        lostFuture_.waitForFinished();
    }
    if (raidFuture_.isRunning()) {
        raidFuture_.waitForFinished();
    }
    if (raidPreviewFuture_.isRunning()) {
        raidPreviewFuture_.waitForFinished();
    }
    if (ewfVerifyFuture_.isRunning()) {
        ewfVerifyFuture_.waitForFinished();
    }
    if (remoteFuture_.isRunning()) {
        remoteFuture_.waitForFinished();
    }
    if (vssFuture_.isRunning()) {
        vssFuture_.waitForFinished();
    }
    if (utilityFuture_.isRunning()) {
        utilityFuture_.waitForFinished();
    }
    if (repairFuture_.isRunning()) {
        repairFuture_.waitForFinished();
    }
    if (partRepairFuture_.isRunning()) {
        partRepairFuture_.waitForFinished();
    }
    if (partApplyFuture_.isRunning()) {
        partApplyFuture_.waitForFinished();
    }
    if (hexPatchFuture_.isRunning()) {
        hexPatchFuture_.waitForFinished();
    }
    if (imageJob_) {
        bb_image_destroy(imageJob_);
        imageJob_ = nullptr;
    }
}

QVariantList ExpertTools::lostPartitions() const { return lostPartitions_; }
bool ExpertTools::lostSearching() const { return lostSearching_; }
int ExpertTools::lostProgress() const { return lostProgress_; }
QString ExpertTools::lostError() const { return lostError_; }
bool ExpertTools::imageRunning() const { return imageRunning_; }
int ExpertTools::imageState() const { return imageState_; }
int ExpertTools::imageProgress() const { return imageProgress_; }
QString ExpertTools::imageMd5() const { return imageMd5_; }
QString ExpertTools::imageSha256() const { return imageSha256_; }
qulonglong ExpertTools::imageBadSectors() const { return imageBadSectors_; }
QString ExpertTools::imageError() const { return imageError_; }
bool ExpertTools::imageIsEwf() const { return imageIsEwf_; }
QString ExpertTools::imagePhase() const { return imagePhase_; }
qulonglong ExpertTools::imageSpeedBps() const { return imageSpeedBps_; }
QVariantList ExpertTools::imageHeatmap() const { return imageHeatmap_; }
QString ExpertTools::imageMapPath() const { return imageMapPath_; }

void ExpertTools::refreshImageHeatmap()
{
    if (!imageJob_ || !imageRunning_) {
        return;
    }
    uint8_t buckets[BB_IMAGE_HEAT_BUCKETS] = {};
    char phase[32] = {};
    uint64_t speed = 0, finished = 0, total = 0;
    if (bb_image_map_summary(imageJob_, buckets, BB_IMAGE_HEAT_BUCKETS,
                             phase, sizeof(phase), &speed, &finished, &total) != 0) {
        return; // finished or sequential imaging exposes no snapshot
    }
    QVariantList heat;
    heat.reserve(BB_IMAGE_HEAT_BUCKETS);
    for (int i = 0; i < BB_IMAGE_HEAT_BUCKETS; ++i) {
        heat.push_back(static_cast<int>(buckets[i]));
    }
    bool changed = false;
    if (heat != imageHeatmap_) { imageHeatmap_ = heat; changed = true; }
    const QString ph = QString::fromUtf8(phase);
    if (ph != imagePhase_) { imagePhase_ = ph; changed = true; }
    if (speed != imageSpeedBps_) { imageSpeedBps_ = speed; changed = true; }
    if (changed) {
        emit imageChanged();
    }
}
QVariantMap ExpertTools::raidReport() const { return raidReport_; }
bool ExpertTools::raidSearching() const { return raidSearching_; }
QString ExpertTools::raidError() const { return raidError_; }
bool ExpertTools::raidPreviewLoading() const { return raidPreviewLoading_; }
QString ExpertTools::raidPreviewText() const { return raidPreviewText_; }
bool ExpertTools::raidPreviewFsConfirmed() const { return raidPreviewFsConfirmed_; }
QString ExpertTools::raidPreviewError() const { return raidPreviewError_; }
bool ExpertTools::ewfVerifying() const { return ewfVerifying_; }
bool ExpertTools::ewfVerifyOk() const { return ewfVerifyOk_; }
QString ExpertTools::ewfVerifyMessage() const { return ewfVerifyMessage_; }
QString ExpertTools::nsrlPath() const { return nsrlPath_; }
qulonglong ExpertTools::nsrlCount() const { return nsrlCount_; }
QString ExpertTools::nsrlError() const { return nsrlError_; }
bool ExpertTools::efsLoaded() const { return efsLoaded_; }
QString ExpertTools::efsStatus() const { return efsStatus_; }
QVariantList ExpertTools::vssSnapshots() const { return vssSnapshots_; }
bool ExpertTools::vssLoading() const { return vssLoading_; }
QString ExpertTools::vssError() const { return vssError_; }
bool ExpertTools::repairRunning() const { return repairRunning_; }
bool ExpertTools::repairOk() const { return repairOk_; }
QString ExpertTools::repairMessage() const { return repairMessage_; }
bool ExpertTools::partRepairLoading() const { return partRepairLoading_; }
QString ExpertTools::partRepairJson() const { return partRepairJson_; }
QString ExpertTools::partRepairError() const { return partRepairError_; }
QString ExpertTools::winPeStatus() const { return winPeStatus_; }

void ExpertTools::resetRaidPreview()
{
    ++raidPreviewGeneration_;
    raidPreviewLoading_ = false;
    raidPreviewText_.clear();
    raidPreviewFsConfirmed_ = false;
    raidPreviewError_.clear();
    emit raidPreviewChanged();
}

void ExpertTools::resetLostPartitions()
{
    if (lostSearching_) return;
    ++lostGeneration_;
    lostPartitions_.clear();
    lostProgress_ = 0;
    lostError_.clear();
    emit lostChanged();
}

void ExpertTools::resetImageState()
{
    if (imageRunning_) return;
    ++imageGeneration_;
    imageState_ = -1;
    imageProgress_ = 0;
    imageMd5_.clear();
    imageSha256_.clear();
    imageBadSectors_ = 0;
    imageError_.clear();
    imageIsEwf_ = false;
    emit imageChanged();
}

void ExpertTools::resetEwfVerify()
{
    if (ewfVerifying_) return;
    ++ewfVerifyGeneration_;
    ewfVerifyOk_ = false;
    ewfVerifyMessage_.clear();
    emit ewfVerifyChanged();
}

void ExpertTools::verifyEwfImage(const QString& path)
{
    if (ewfVerifying_ || path.trimmed().isEmpty()) return;
    const int generation = ++ewfVerifyGeneration_;
    ewfVerifying_ = true;
    ewfVerifyOk_ = false;
    ewfVerifyMessage_ = tr("Verifying E01 image digest…");
    emit ewfVerifyChanged();

    const QByteArray pUtf8 = path.toUtf8();
    auto* watcher = new QFutureWatcher<EwfVerifyOutcome>(this);
    connect(watcher, &QFutureWatcher<EwfVerifyOutcome>::finished, this, [this, watcher, generation] {
        const EwfVerifyOutcome out = watcher->result();
        watcher->deleteLater();
        if (generation != ewfVerifyGeneration_) return;
        ewfVerifying_ = false;
        ewfVerifyOk_ = out.ok;
        ewfVerifyMessage_ = out.message;
        emit ewfVerifyChanged();
    });
    ewfVerifyFuture_ = QtConcurrent::run([pUtf8] {
        EwfVerifyOutcome out;
        char md5[80] = {};
        int verified = 0;
        if (bb_ewf_verify(pUtf8.constData(), md5, sizeof(md5), &verified) != 0) {
            out.ok = false;
            out.message = QString::fromUtf8(bb_last_error());
            return out;
        }
        out.ok = (verified != 0);
        const QString digest = QString::fromLatin1(md5);
        out.message = out.ok
            ? tr("E01 verified (MD5: %1)").arg(digest)
            : (digest.isEmpty() ? tr("E01 image has no stored digest.")
                                : tr("E01 verification failed (stored MD5: %1)").arg(digest));
        return out;
    });
    watcher->setFuture(ewfVerifyFuture_);
}

QVariantList ExpertTools::remoteDrives() const { return remoteDrives_; }
bool ExpertTools::remoteProbing() const { return remoteProbing_; }
QString ExpertTools::remoteError() const { return remoteError_; }

void ExpertTools::probeRemoteAgent(const QString& host, int port, const QString& token)
{
    if (remoteProbing_) {
        return;
    }
    const int generation = ++remoteGeneration_;
    remoteProbing_ = true;
    remoteError_.clear();
    remoteDrives_.clear();
    emit remoteProbeChanged();

    const QByteArray hostUtf8 = host.toUtf8();
    const QByteArray tokenUtf8 = token.toUtf8();
    auto* watcher = new QFutureWatcher<RemoteProbeOutcome>(this);
    connect(watcher, &QFutureWatcher<RemoteProbeOutcome>::finished, this, [this, watcher, generation] {
        const RemoteProbeOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (generation != remoteGeneration_) {
            return;
        }
        remoteProbing_ = false;
        remoteDrives_ = outcome.drives;
        remoteError_ = outcome.error;
        emit remoteProbeChanged();
    });
    remoteFuture_ = QtConcurrent::run([hostUtf8, tokenUtf8, port] {
        RemoteProbeOutcome outcome;
        struct Ctx {
            QVariantList drives;
        } ctx;
        const int n = bb_remote_probe(hostUtf8.constData(), port, tokenUtf8.constData(),
            [](const bb_drive_info* d, void* user) {
                auto* c = static_cast<Ctx*>(user);
                QVariantMap row;
                row.insert(QStringLiteral("id"), QString::fromUtf8(d->id));
                row.insert(QStringLiteral("label"), QString::fromUtf8(d->label));
                row.insert(QStringLiteral("sizeBytes"), QVariant::fromValue<qulonglong>(d->size_bytes));
                row.insert(QStringLiteral("isSsd"), d->is_ssd);
                c->drives.append(row);
            }, &ctx);
        if (n < 0) {
            outcome.error = QString::fromUtf8(bb_last_error());
            return outcome;
        }
        outcome.drives = ctx.drives;
        return outcome;
    });
    watcher->setFuture(remoteFuture_);
}

void ExpertTools::resetRemoteProbe()
{
    ++remoteGeneration_;
    remoteProbing_ = false;
    remoteDrives_.clear();
    remoteError_.clear();
    emit remoteProbeChanged();
}

void ExpertTools::detectRaid(const QStringList& sources)
{
    if (raidSearching_) {
        return;
    }
    const int generation = ++raidGeneration_;
    raidSearching_ = true;
    raidError_.clear();
    raidReport_.clear();
    emit raidChanged();

    QList<QByteArray> ids;
    for (const QString& source : sources) {
        ids.append(source.toUtf8());
    }
    auto* watcher = new QFutureWatcher<RaidOutcome>(this);
    connect(watcher, &QFutureWatcher<RaidOutcome>::finished, this, [this, watcher, generation] {
        const RaidOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (generation != raidGeneration_) {
            return;
        }
        raidSearching_ = false;
        raidReport_ = outcome.report;
        raidError_ = outcome.error;
        emit raidChanged();
    });
    raidFuture_ = QtConcurrent::run([ids] {
        RaidOutcome outcome;
        std::vector<const char*> members;
        for (const QByteArray& id : ids) {
            members.push_back(id.constData());
        }
        bb_raid_layout_report layout{};
        if (bb_raid_detect_ex(members.data(), static_cast<int>(members.size()), &layout) != 0) {
            outcome.error = QString::fromUtf8(bb_last_error());
            return outcome;
        }
        const auto& info = layout.best;
        QVariantList order;
        QStringList zeroBasedOrder;
        for (int i = 0; i < info.member_count; ++i) {
            order.append(info.member_order[i] + 1);
            zeroBasedOrder.append(QString::number(info.member_order[i]));
        }
        QStringList stripeCandidates;
        QVariantList stripeCandidateValues;
        for (int i = 0; i < layout.stripe_candidate_count; ++i) {
            stripeCandidates.append(QString::number(layout.stripe_candidates[i]));
            stripeCandidateValues.append(static_cast<qulonglong>(layout.stripe_candidates[i]));
        }
        outcome.report.insert(QStringLiteral("manualRequired"), layout.manual_required != 0);
        outcome.report.insert(QStringLiteral("stripeCandidates"), stripeCandidates.join(QStringLiteral(", ")));
        outcome.report.insert(QStringLiteral("stripeCandidateValues"), stripeCandidateValues);
        outcome.report.insert(QStringLiteral("suggestedLayout"),
            QStringLiteral("level=%1;stripe=%2;offset=%3;algorithm=%4;order=%5")
                .arg(info.level).arg(info.block_bytes).arg(info.data_offset_sectors)
                .arg(layout.algorithm).arg(zeroBasedOrder.join(QLatin1Char(','))));
        outcome.report.insert(QStringLiteral("valid"), info.valid != 0);
        outcome.report.insert(QStringLiteral("level"), info.valid != 0 ? raidLevelName(info.level) : QString());
        outcome.report.insert(QStringLiteral("levelIndex"), info.level);
        outcome.report.insert(QStringLiteral("algorithm"), layout.algorithm);
        outcome.report.insert(QStringLiteral("dataOffsetSectors"), static_cast<qulonglong>(info.data_offset_sectors));
        outcome.report.insert(QStringLiteral("members"), info.member_count);
        outcome.report.insert(QStringLiteral("filesystemConfirmed"), info.filesystem_confirmed != 0);
        outcome.report.insert(QStringLiteral("stripeBytes"), static_cast<qulonglong>(info.block_bytes));
        outcome.report.insert(QStringLiteral("confidence"), info.confidence);
        outcome.report.insert(QStringLiteral("memberOrder"), order);
        outcome.report.insert(QStringLiteral("zeroOrder"), zeroBasedOrder.join(QLatin1Char(',')));
        return outcome;
    });
    watcher->setFuture(raidFuture_);
}

void ExpertTools::previewRaidCandidate(const QStringList& sources, int level,
                                       qulonglong stripeBytes, qulonglong offsetSectors,
                                       int algorithm, const QVariantList& order,
                                       qulonglong readOffset)
{
    if (sources.size() < 2 || sources.size() > 64) {
        return;
    }
    const int generation = ++raidPreviewGeneration_;
    raidPreviewLoading_ = true;
    raidPreviewError_.clear();
    emit raidPreviewChanged();

    QList<QByteArray> ids;
    for (const QString& source : sources) ids.append(source.toUtf8());
    std::vector<int> ord;
    for (const QVariant& v : order) ord.push_back(v.toInt());
    if (static_cast<int>(ord.size()) != ids.size()) {
        ord.clear();
        for (int i = 0; i < ids.size(); ++i) ord.push_back(i);
    }

    auto* watcher = new QFutureWatcher<RaidPreviewOutcome>(this);
    connect(watcher, &QFutureWatcher<RaidPreviewOutcome>::finished, this, [this, watcher, generation] {
        const RaidPreviewOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (generation != raidPreviewGeneration_) return;
        raidPreviewLoading_ = false;
        raidPreviewText_ = outcome.hexText;
        raidPreviewFsConfirmed_ = outcome.fsConfirmed;
        raidPreviewError_ = outcome.error;
        emit raidPreviewChanged();
    });
    raidPreviewFuture_ = QtConcurrent::run([ids, level, stripeBytes, offsetSectors, algorithm, ord, readOffset] {
        RaidPreviewOutcome out;
        std::vector<const char*> members;
        for (const QByteArray& id : ids) members.push_back(id.constData());
        QByteArray buf(512, Qt::Uninitialized);
        uint32_t got = 0;
        int fsOk = 0;
        if (bb_raid_preview_candidate(members.data(), static_cast<int>(members.size()),
                                      level, stripeBytes, offsetSectors, algorithm, ord.data(),
                                      readOffset, static_cast<uint32_t>(buf.size()),
                                      reinterpret_cast<uint8_t*>(buf.data()), &got, &fsOk) != 0) {
            out.error = QString::fromUtf8(bb_last_error());
            return out;
        }
        buf.truncate(static_cast<qsizetype>(got));
        out.hexText = formatHexDump(buf, 512);
        out.fsConfirmed = (fsOk != 0);
        return out;
    });
    watcher->setFuture(raidPreviewFuture_);
}

void ExpertTools::findLostPartitions(const QString& sourceId)
{
    if (lostSearching_) {
        return;
    }
    const int generation = ++lostGeneration_;
    lostSearching_ = true;
    lostError_.clear();
    lostPartitions_.clear();
    lostProgress_ = 0;
    lostStop_.store(false);
    emit lostChanged();

    const QByteArray source = sourceId.toUtf8();
    auto* watcher = new QFutureWatcher<LostOutcome>(this);
    connect(watcher, &QFutureWatcher<LostOutcome>::finished, this, [this, watcher, generation] {
        const LostOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (generation != lostGeneration_) {
            return;
        }
        lostSearching_ = false;
        lostPartitions_ = outcome.partitions;
        lostError_ = outcome.error;
        emit lostChanged();
    });
    lostFuture_ = QtConcurrent::run([this, source, generation] {
        LostCtx ctx{this, generation, &lostStop_, {-1}, {}};
        LostOutcome outcome;
        const int found = bb_find_lost_partitions(source.constData(), 0, &ExpertTools::lostContinue,
                                                  &collectLost, &ctx);
        if (found == -2) {
            outcome.error = tr("Search stopped. Start it again to search from the beginning.");
        } else if (found < 0) {
            outcome.error = QString::fromUtf8(bb_last_error());
        }
        outcome.partitions = ctx.partitions;
        return outcome;
    });
    watcher->setFuture(lostFuture_);
}

void ExpertTools::stopLostSearch()
{
    lostStop_.store(true);
}

int ExpertTools::lostContinue(uint64_t current, uint64_t total, void* user)
{
    auto* ctx = static_cast<LostCtx*>(user);
    const int percent = total ? static_cast<int>(std::min<uint64_t>(100, current * 100 / total)) : 0;
    if (ctx->lastPct.exchange(percent) != percent) {
        ExpertTools* self = ctx->self;
        const int generation = ctx->generation;
        QMetaObject::invokeMethod(self, [self, generation, percent] {
            self->reportLostProgress(generation, percent);
        }, Qt::QueuedConnection);
    }
    return ctx->stop->load() ? 0 : 1;
}

void ExpertTools::reportLostProgress(int generation, int percent)
{
    if (generation != lostGeneration_) {
        return;
    }
    lostProgress_ = percent;
    emit lostChanged();
}

bool ExpertTools::hasPartialImage(const QString& destPath) const
{
    if (destPath.trimmed().isEmpty()) return false;
    if (!QFileInfo::exists(destPath + QStringLiteral(".part"))) return false;
    // Legacy sequential imaging drops a .part.json sidecar; the multipass
    // machine keeps its ddrescue-compatible .map instead.
    return QFileInfo::exists(destPath + QStringLiteral(".part.json")) ||
           QFileInfo::exists(destPath + QStringLiteral(".map"));
}

void ExpertTools::startImage(const QString& sourceId, const QString& destPath, bool ewf,
                             bool allowResume, bool reversePass, int maxRetries, int readTimeoutMs,
                             qulonglong splitSizeBytes, int ewfCompression,
                             const QString& caseNumber, const QString& evidenceNumber,
                             const QString& examiner, const QString& notes)
{
    if (imageRunning_) {
        return;
    }
    const int generation = ++imageGeneration_;
    imageContext_ = std::make_unique<ImageContext>();
    imageContext_->self = this;
    imageContext_->generation = generation;
    const QByteArray source = sourceId.toUtf8();
    const QByteArray dest = destPath.toUtf8();
    bb_image_options_v3 opts{};
    opts.format = ewf ? BB_IMAGE_EWF : BB_IMAGE_RAW;
    opts.allow_resume = allowResume ? 1 : 0;
    opts.use_rescue = (!ewf && splitSizeBytes == 0) ? 1 : 0;
    opts.reverse_pass = reversePass ? 1 : 0;
    opts.max_retries = maxRetries;
    opts.read_timeout_ms = readTimeoutMs;
    opts.ewf_compression = ewf ? std::max(0, std::min(9, ewfCompression)) : 0;
    opts.split_size_bytes = ewf ? 0ull : static_cast<uint64_t>(splitSizeBytes);
    auto copyOpt = [](char* dstBuf, size_t cap, const QString& val) {
        const QByteArray u = val.trimmed().toUtf8();
        if (!u.isEmpty()) std::snprintf(dstBuf, cap, "%s", u.constData());
    };
    copyOpt(opts.case_number, sizeof(opts.case_number), caseNumber);
    copyOpt(opts.evidence_number, sizeof(opts.evidence_number), evidenceNumber);
    copyOpt(opts.examiner, sizeof(opts.examiner), examiner);
    copyOpt(opts.notes, sizeof(opts.notes), notes);
    bb_image_job* started = bb_image_start_v3(source.constData(), dest.constData(), &opts,
                                              &ExpertTools::imageProgress, imageContext_.get());
    if (!started) {
        imageContext_.reset();
        imageError_ = QString::fromUtf8(bb_last_error());
        emit imageChanged();
        return;
    }
    imageJob_ = started;
    imageContext_->job.store(started, std::memory_order_release);
    imageRunning_ = true;
    imageIsEwf_ = ewf;
    imageState_ = -1;
    imageProgress_ = 0;
    imageMd5_.clear();
    imageSha256_.clear();
    imageBadSectors_ = 0;
    imageError_.clear();
    imagePhase_.clear();
    imageSpeedBps_ = 0;
    imageHeatmap_.clear();
    imageMapPath_ = (ewf || splitSizeBytes > 0) ? QString() : (destPath + QStringLiteral(".map"));
    emit imageChanged();
}

void ExpertTools::stopImage()
{
    if (imageJob_) {
        bb_image_stop(imageJob_);
    }
}

void ExpertTools::imageProgress(uint64_t current, uint64_t total, void* user)
{
    auto* ctx = static_cast<ImageContext*>(user);
    // The engine reports (0, 0) when the run fails and (total, total) when it ends.
    const bool terminal = total == 0 || current == total;
    const int percent = total ? static_cast<int>(std::min<uint64_t>(100, current * 100 / total)) : 0;
    if (!terminal && ctx->lastPct.exchange(percent) == percent) {
        return;
    }
    ExpertTools* self = ctx->self;
    const int generation = ctx->generation;
    bb_image_job* job = ctx->job.load(std::memory_order_acquire);
    const qulonglong bad = (job && !terminal) ? bb_image_bad_sectors(job) : 0;
    QMetaObject::invokeMethod(self, [self, generation, percent, terminal, bad] {
        if (generation != self->imageGeneration_) {
            return;
        }
        self->imageProgress_ = percent;
        if (!terminal) {
            self->imageBadSectors_ = bad;
            emit self->imageChanged();
        } else {
            self->finishImage(generation);
        }
    }, Qt::QueuedConnection);
}

void ExpertTools::finishImage(int generation)
{
    if (generation != imageGeneration_ || !imageJob_) {
        return;
    }
    // The writer has reported its end state, so joining it here returns at once.
    imageState_ = bb_image_state(imageJob_);
    imageBadSectors_ = bb_image_bad_sectors(imageJob_);
    char md5[80] = {};
    if (bb_image_md5(imageJob_, md5, sizeof(md5)) > 0) {
        imageMd5_ = QString::fromLatin1(md5);
    }
    char sha[128] = {};
    if (bb_image_sha256(imageJob_, sha, sizeof(sha)) > 0) {
        imageSha256_ = QString::fromLatin1(sha);
    }
    if (imageState_ == BB_IMAGE_FAILED) {
        imageError_ = tr("The image could not be written. Check the destination and try again.");
    }
    if (imageState_ == BB_IMAGE_COMPLETE) {
        imageProgress_ = 100;
    }
    bb_image_destroy(imageJob_);
    imageJob_ = nullptr;
    imageContext_.reset();
    imageRunning_ = false;
    emit imageChanged();
}

void ExpertTools::startDiskClone(const QString& sourceId, const QString& targetDriveId, int readTimeoutMs)
{
    if (imageRunning_) return;
    const int generation = ++imageGeneration_;
    imageContext_ = std::make_unique<ImageContext>();
    imageContext_->self = this;
    imageContext_->generation = generation;
    const QByteArray src = sourceId.toUtf8();
    const QByteArray dst = targetDriveId.toUtf8();
    bb_image_job* started = bb_clone_disk_raw(src.constData(), dst.constData(), readTimeoutMs,
                                              &ExpertTools::imageProgress, imageContext_.get());
    if (!started) {
        imageContext_.reset();
        imageError_ = QString::fromUtf8(bb_last_error());
        emit imageChanged();
        return;
    }
    imageJob_ = started;
    imageContext_->job.store(started, std::memory_order_release);
    imageRunning_ = true;
    imageIsEwf_ = false;
    imageState_ = -1;
    imageProgress_ = 0;
    imageMd5_.clear();
    imageSha256_.clear();
    imageBadSectors_ = 0;
    imageError_.clear();
    imagePhase_ = QStringLiteral("cloning");
    imageSpeedBps_ = 0;
    imageHeatmap_.clear();
    imageMapPath_.clear();
    emit imageChanged();
}

void ExpertTools::previewPartitionRepair(const QString& sourceId)
{
    if (partRepairLoading_ || sourceId.trimmed().isEmpty()) return;
    const int gen = ++partRepairGeneration_;
    partRepairLoading_ = true;
    partRepairJson_.clear();
    partRepairError_.clear();
    emit partRepairChanged();

    const QByteArray srcUtf8 = sourceId.toUtf8();
    auto* watcher = new QFutureWatcher<PartRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<PartRepairOutcome>::finished, this, [this, watcher, gen] {
        const PartRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != partRepairGeneration_) return;
        partRepairLoading_ = false;
        partRepairJson_ = out.json;
        partRepairError_ = out.error;
        emit partRepairChanged();
    });
    partRepairFuture_ = QtConcurrent::run([srcUtf8] {
        PartRepairOutcome out;
        std::vector<char> buf(65536, '\0');
        if (bb_repair_partition_table_preview(srcUtf8.constData(), buf.data(), buf.size()) != 0) {
            out.error = QString::fromUtf8(bb_last_error());
        } else {
            out.json = QString::fromUtf8(buf.data());
        }
        return out;
    });
    watcher->setFuture(partRepairFuture_);
}

void ExpertTools::applyPartitionRepair(const QString& sourceId, const QString& planJson,
                                       const QString& undoBackupPath)
{
    if (partRepairLoading_ || sourceId.trimmed().isEmpty() ||
        planJson.trimmed().isEmpty() || undoBackupPath.trimmed().isEmpty()) {
        return;
    }
    const int gen = ++partRepairGeneration_;
    partRepairLoading_ = true;
    partRepairError_.clear();
    partRepairStatus_ = tr("Writing undo backup and applying partition table...");
    emit partRepairChanged();

    const QByteArray srcU = sourceId.toUtf8();
    const QByteArray planU = planJson.toUtf8();
    const QByteArray undoU = undoBackupPath.toUtf8();
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen, undoBackupPath] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != partRepairGeneration_) return;
        partRepairLoading_ = false;
        if (out.ok) {
            lastUndoBackupPath_ = undoBackupPath;
            partRepairStatus_ = out.message;
            partRepairError_.clear();
        } else {
            partRepairError_ = out.message;
            partRepairStatus_.clear();
        }
        emit partRepairChanged();
    });
    partApplyFuture_ = QtConcurrent::run([srcU, planU, undoU] {
        MediaRepairOutcome out;
        if (bb_apply_partition_table_repair(srcU.constData(), planU.constData(), undoU.constData()) != 0) {
            out.ok = false;
            out.message = QString::fromUtf8(bb_last_error());
        } else {
            out.ok = true;
            out.message = QStringLiteral("Partition table updated. Verified undo backup saved.");
        }
        return out;
    });
    watcher->setFuture(partApplyFuture_);
}

void ExpertTools::restorePartitionUndo(const QString& sourceId, const QString& undoBackupPath)
{
    if (partRepairLoading_ || sourceId.trimmed().isEmpty() || undoBackupPath.trimmed().isEmpty()) {
        return;
    }
    const int gen = ++partRepairGeneration_;
    partRepairLoading_ = true;
    partRepairError_.clear();
    partRepairStatus_ = tr("Restoring partition table from undo backup...");
    emit partRepairChanged();

    const QByteArray srcU = sourceId.toUtf8();
    const QByteArray undoU = undoBackupPath.toUtf8();
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != partRepairGeneration_) return;
        partRepairLoading_ = false;
        if (out.ok) {
            partRepairStatus_ = out.message;
            partRepairError_.clear();
        } else {
            partRepairError_ = out.message;
            partRepairStatus_.clear();
        }
        emit partRepairChanged();
    });
    partApplyFuture_ = QtConcurrent::run([srcU, undoU] {
        MediaRepairOutcome out;
        if (bb_restore_partition_table_undo(srcU.constData(), undoU.constData()) != 0) {
            out.ok = false;
            out.message = QString::fromUtf8(bb_last_error());
        } else {
            out.ok = true;
            out.message = QStringLiteral("Original partition table restored from verified undo backup.");
        }
        return out;
    });
    watcher->setFuture(partApplyFuture_);
}

void ExpertTools::applySectorPatch(const QString& sourceId, qulonglong byteOffset,
                                   const QString& hexBytes, const QString& undoBackupPath)
{
    if (hexPatchBusy_ || sourceId.trimmed().isEmpty() || undoBackupPath.trimmed().isEmpty()) {
        return;
    }
    QString cleaned;
    cleaned.reserve(hexBytes.size());
    const QStringList tokens = hexBytes.trimmed().split(QRegularExpression(QStringLiteral("[\\s,;:-]+")),
                                                        Qt::SkipEmptyParts);
    for (QString tok : tokens) {
        if (tok.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) tok = tok.mid(2);
        cleaned.append(tok);
    }
    if (cleaned.isEmpty() || (cleaned.size() % 2) != 0) {
        hexPatchError_ = tr("Enter an even number of hexadecimal digits (e.g. 55 AA).");
        hexPatchStatus_.clear();
        emit hexPatchChanged();
        return;
    }
    std::vector<uint8_t> rawBytes;
    rawBytes.reserve(static_cast<size_t>(cleaned.size() / 2));
    for (int i = 0; i < cleaned.size(); i += 2) {
        bool ok = false;
        const uint val = cleaned.mid(i, 2).toUInt(&ok, 16);
        if (!ok) {
            hexPatchError_ = tr("Invalid hex byte '%1'.").arg(cleaned.mid(i, 2));
            hexPatchStatus_.clear();
            emit hexPatchChanged();
            return;
        }
        rawBytes.push_back(static_cast<uint8_t>(val));
    }
    if (rawBytes.empty() || rawBytes.size() > 65536u) {
        hexPatchError_ = tr("Patch length must be between 1 and 65,536 bytes.");
        hexPatchStatus_.clear();
        emit hexPatchChanged();
        return;
    }

    const int gen = ++hexPatchGeneration_;
    hexPatchBusy_ = true;
    hexPatchError_.clear();
    hexPatchStatus_ = tr("Writing undo backup and patching %1 byte(s)...").arg(rawBytes.size());
    emit hexPatchChanged();

    const QByteArray srcU = sourceId.toUtf8();
    const QByteArray undoU = undoBackupPath.toUtf8();
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen, undoBackupPath] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != hexPatchGeneration_) return;
        hexPatchBusy_ = false;
        if (out.ok) {
            lastHexUndoPath_ = undoBackupPath;
            hexUndoStack_.push_back(undoBackupPath);
            hexPatchStatus_ = out.message;
            hexPatchError_.clear();
        } else {
            hexPatchError_ = out.message;
            hexPatchStatus_.clear();
        }
        emit hexPatchChanged();
    });
    hexPatchFuture_ = QtConcurrent::run([srcU, byteOffset, rawBytes = std::move(rawBytes), undoU] {
        MediaRepairOutcome out;
        if (bb_apply_sector_patch(srcU.constData(), static_cast<uint64_t>(byteOffset),
                                  rawBytes.data(), static_cast<uint32_t>(rawBytes.size()),
                                  undoU.constData()) != 0) {
            out.ok = false;
            out.message = QString::fromUtf8(bb_last_error());
        } else {
            out.ok = true;
            out.message = QStringLiteral("Patched %1 byte(s) at 0x%2. Verified undo backup saved.")
                              .arg(rawBytes.size())
                              .arg(QString::number(byteOffset, 16));
        }
        return out;
    });
    watcher->setFuture(hexPatchFuture_);
}

void ExpertTools::restoreSectorPatchUndo(const QString& sourceId, const QString& undoBackupPath)
{
    if (hexPatchBusy_ || sourceId.trimmed().isEmpty() || undoBackupPath.trimmed().isEmpty()) {
        return;
    }
    const int gen = ++hexPatchGeneration_;
    hexPatchBusy_ = true;
    hexPatchError_.clear();
    hexPatchStatus_ = tr("Restoring original bytes from undo backup...");
    emit hexPatchChanged();

    const QByteArray srcU = sourceId.toUtf8();
    const QByteArray undoU = undoBackupPath.toUtf8();
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != hexPatchGeneration_) return;
        hexPatchBusy_ = false;
        if (out.ok) {
            hexPatchStatus_ = out.message;
            hexPatchError_.clear();
        } else {
            hexPatchError_ = out.message;
            hexPatchStatus_.clear();
        }
        emit hexPatchChanged();
    });
    hexPatchFuture_ = QtConcurrent::run([srcU, undoU] {
        MediaRepairOutcome out;
        if (bb_restore_sector_patch_undo(srcU.constData(), undoU.constData()) != 0) {
            out.ok = false;
            out.message = QString::fromUtf8(bb_last_error());
        } else {
            out.ok = true;
            out.message = QStringLiteral("Original bytes restored from verified undo backup.");
        }
        return out;
    });
    watcher->setFuture(hexPatchFuture_);
}

void ExpertTools::loadNsrlDb(const QString& path)
{
    if (path.trimmed().isEmpty()) return;
    uint64_t count = 0;
    const QByteArray utf8 = path.toUtf8();
    if (bb_set_nsrl_db(utf8.constData(), &count) != 0) {
        nsrlError_ = QString::fromUtf8(bb_last_error());
        emit nsrlChanged();
        return;
    }
    nsrlPath_ = path;
    nsrlCount_ = static_cast<qulonglong>(count);
    nsrlError_.clear();
    emit nsrlChanged();
}

void ExpertTools::clearNsrlDb()
{
    bb_set_nsrl_db(nullptr, nullptr);
    nsrlPath_.clear();
    nsrlCount_ = 0;
    nsrlError_.clear();
    emit nsrlChanged();
}

void ExpertTools::loadEfsPfx(const QString& pfxPath, const QString& password)
{
    if (pfxPath.trimmed().isEmpty()) return;
    const QByteArray pUtf8 = pfxPath.toUtf8();
    const QByteArray pwUtf8 = password.toUtf8();
    if (bb_set_efs_pfx(pUtf8.constData(), pwUtf8.constData()) != 0) {
        efsLoaded_ = false;
        efsStatus_ = QString::fromUtf8(bb_last_error());
    } else {
        efsLoaded_ = true;
        efsStatus_ = tr("EFS certificate loaded: %1").arg(QFileInfo(pfxPath).fileName());
    }
    emit efsChanged();
}

void ExpertTools::clearEfsPfx()
{
    bb_set_efs_pfx(nullptr, nullptr);
    efsLoaded_ = false;
    efsStatus_.clear();
    emit efsChanged();
}

void ExpertTools::loadVssSnapshots(const QString& sourceId)
{
    if (vssLoading_) return;
    const int gen = ++vssGeneration_;
    vssLoading_ = true;
    vssError_.clear();
    vssSnapshots_.clear();
    emit vssChanged();

    const QByteArray srcUtf8 = sourceId.toUtf8();
    auto* watcher = new QFutureWatcher<VssListOutcome>(this);
    connect(watcher, &QFutureWatcher<VssListOutcome>::finished, this, [this, watcher, gen] {
        const VssListOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != vssGeneration_) return;
        vssLoading_ = false;
        vssSnapshots_ = out.snapshots;
        vssError_ = out.error;
        emit vssChanged();
    });
    vssFuture_ = QtConcurrent::run([srcUtf8] {
        VssListOutcome out;
        std::vector<bb_vss_snapshot_info> infos(64);
        uint32_t count = 0;
        if (bb_list_vss_snapshots(srcUtf8.isEmpty() ? nullptr : srcUtf8.constData(),
                                  infos.data(), static_cast<uint32_t>(infos.size()), &count) != 0) {
            out.error = QString::fromUtf8(bb_last_error());
            return out;
        }
        for (uint32_t i = 0; i < count; ++i) {
            QVariantMap row;
            row.insert(QStringLiteral("index"), infos[i].index);
            row.insert(QStringLiteral("offlineRaw"), infos[i].is_offline_raw != 0);
            row.insert(QStringLiteral("createdAt"), static_cast<qlonglong>(infos[i].created_at));
            row.insert(QStringLiteral("sizeBytes"), static_cast<qulonglong>(infos[i].size_bytes));
            row.insert(QStringLiteral("id"), QString::fromUtf8(infos[i].id));
            row.insert(QStringLiteral("devicePath"), QString::fromUtf8(infos[i].device_path));
            out.snapshots.append(row);
        }
        return out;
    });
    watcher->setFuture(vssFuture_);
}

void ExpertTools::repairMediaFile(const QString& corruptPath, const QString& referencePath,
                                  const QString& outputPath)
{
    if (repairRunning_ || corruptPath.trimmed().isEmpty() || outputPath.trimmed().isEmpty()) return;
    const int gen = ++repairGeneration_;
    repairRunning_ = true;
    repairOk_ = false;
    repairMessage_ = tr("Repairing media file…");
    emit mediaRepairChanged();

    const QByteArray cUtf8 = corruptPath.toUtf8();
    const QByteArray rUtf8 = referencePath.trimmed().toUtf8();
    const QByteArray oUtf8 = outputPath.toUtf8();
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != repairGeneration_) return;
        repairRunning_ = false;
        repairOk_ = out.ok;
        repairMessage_ = out.message;
        emit mediaRepairChanged();
    });
    repairFuture_ = QtConcurrent::run([cUtf8, rUtf8, oUtf8] {
        MediaRepairOutcome out;
        char summary[512] = {};
        const int rc = bb_repair_media_file(cUtf8.constData(),
                                            rUtf8.isEmpty() ? nullptr : rUtf8.constData(),
                                            oUtf8.constData(), summary, sizeof(summary));
        if (rc < 0) {
            out.ok = false;
            out.message = QString::fromUtf8(bb_last_error());
        } else {
            out.ok = true;
            out.message = summary[0] ? QString::fromUtf8(summary)
                                     : (rc == 1 ? QStringLiteral("File is already intact.")
                                                : QStringLiteral("Media file repaired successfully."));
        }
        return out;
    });
    watcher->setFuture(repairFuture_);
}

void ExpertTools::launchWinPeBuilder(const QString& targetPath, bool isUsb)
{
    const QString cleanTarget = targetPath.trimmed();
    if (cleanTarget.isEmpty()) {
        winPeStatus_ = isUsb ? tr("Choose a removable USB drive letter (e.g. E:) first.")
                             : tr("Choose an output .iso path first.");
        emit winPeChanged();
        return;
    }
    // Reject shell metacharacters before launching elevated PowerShell.
    if (cleanTarget.contains(QLatin1Char('"')) || cleanTarget.contains(QLatin1Char('&')) ||
        cleanTarget.contains(QLatin1Char('|')) || cleanTarget.contains(QLatin1Char(';')) ||
        cleanTarget.contains(QLatin1Char('<')) || cleanTarget.contains(QLatin1Char('>'))) {
        winPeStatus_ = tr("Invalid characters in target path.");
        emit winPeChanged();
        return;
    }
    const QString appDir = QCoreApplication::applicationDirPath();
    QStringList scriptCandidates = {
        QDir(appDir).filePath(QStringLiteral("scripts/build-winpe-usb.ps1")),
        QDir(appDir).filePath(QStringLiteral("../../../scripts/build-winpe-usb.ps1")),
        QDir::current().filePath(QStringLiteral("scripts/build-winpe-usb.ps1"))
    };
    QString scriptPath;
    for (const QString& c : scriptCandidates) {
        if (QFileInfo::exists(c)) {
            scriptPath = QFileInfo(c).canonicalFilePath();
            break;
        }
    }
    if (scriptPath.isEmpty()) {
        winPeStatus_ = tr("WinPE builder script (scripts/build-winpe-usb.ps1) not found.");
        emit winPeChanged();
        return;
    }
#ifdef _WIN32
    const QString targetFlag = isUsb ? QStringLiteral("-UsbDrive") : QStringLiteral("-IsoPath");
    const QString params = QStringLiteral("-NoExit -ExecutionPolicy Bypass -File \"%1\" -SourceDir \"%2\" %3 \"%4\"")
                               .arg(QDir::toNativeSeparators(scriptPath),
                                    QDir::toNativeSeparators(appDir),
                                    targetFlag,
                                    QDir::toNativeSeparators(cleanTarget));
    const std::wstring wParams = params.toStdWString();
    const HINSTANCE rc = ShellExecuteW(
        nullptr, L"runas", L"powershell.exe", wParams.c_str(), nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<intptr_t>(rc) > 32) {
        winPeStatus_ = tr("Launched elevated WinPE builder for %1").arg(cleanTarget);
    } else {
        winPeStatus_ = tr("Could not start elevated PowerShell (UAC cancelled or denied).");
    }
#else
    Q_UNUSED(isUsb);
    winPeStatus_ = tr("WinPE bootable media creation is only available on Windows.");
#endif
    emit winPeChanged();
}

void ExpertTools::patchHexTemplateField(const QString& sourceId, qulonglong structOffset,
                                        const QString& templateName, const QString& fieldName,
                                        const QString& newValue, const QString& undoBackupPath)
{
    if (hexPatchBusy_ || sourceId.trimmed().isEmpty() || templateName.trimmed().isEmpty() ||
        fieldName.trimmed().isEmpty() || undoBackupPath.trimmed().isEmpty()) {
        return;
    }
    const int gen = ++hexPatchGeneration_;
    hexPatchBusy_ = true;
    hexPatchError_.clear();
    hexPatchStatus_ = tr("Saving undo backup and patching field '%1'...").arg(fieldName);
    emit hexPatchChanged();

    const QByteArray srcU = sourceId.toUtf8();
    const QByteArray tplU = templateName.toUtf8();
    const QByteArray fldU = fieldName.toUtf8();
    const QByteArray valU = newValue.toUtf8();
    const QByteArray undoU = undoBackupPath.toUtf8();
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen, undoBackupPath] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != hexPatchGeneration_) return;
        hexPatchBusy_ = false;
        if (out.ok) {
            lastHexUndoPath_ = undoBackupPath;
            hexUndoStack_.push_back(undoBackupPath);
            hexPatchStatus_ = out.message;
            hexPatchError_.clear();
        } else {
            hexPatchError_ = out.message;
            hexPatchStatus_.clear();
        }
        emit hexPatchChanged();
    });
    hexPatchFuture_ = QtConcurrent::run([srcU, structOffset, tplU, fldU, valU, undoU, fieldName] {
        MediaRepairOutcome out;
        if (bb_patch_hex_template_field(srcU.constData(), static_cast<uint64_t>(structOffset),
                                        tplU.constData(), fldU.constData(), valU.constData(),
                                        undoU.constData()) != 0) {
            out.ok = false;
            out.message = QString::fromUtf8(bb_last_error());
        } else {
            out.ok = true;
            out.message = QStringLiteral("Updated field '%1' at 0x%2 (undo backup saved).")
                              .arg(fieldName, QString::number(structOffset, 16));
        }
        return out;
    });
    watcher->setFuture(hexPatchFuture_);
}

void ExpertTools::popHexUndo(const QString& sourceId)
{
    if (hexPatchBusy_ || sourceId.trimmed().isEmpty() || hexUndoStack_.isEmpty()) {
        return;
    }
    const QString undoPath = hexUndoStack_.takeLast();
    lastHexUndoPath_ = hexUndoStack_.isEmpty() ? QString() : hexUndoStack_.last();
    restoreSectorPatchUndo(sourceId, undoPath);
}

void ExpertTools::extractMobileArtifacts(const QString& dbPath)
{
    if (utilityBusy_ || dbPath.trimmed().isEmpty()) return;
    const int gen = ++utilityGeneration_;
    utilityBusy_ = true;
    utilityError_.clear();
    emit utilityChanged();

    const QByteArray pathU = dbPath.toUtf8();
    auto* watcher = new QFutureWatcher<PartRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<PartRepairOutcome>::finished, this, [this, watcher, gen] {
        const PartRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != utilityGeneration_) return;
        utilityBusy_ = false;
        mobileArtifactsJson_ = out.json;
        utilityError_ = out.error;
        emit utilityChanged();
    });
    utilityFuture_ = QtConcurrent::run([pathU] {
        PartRepairOutcome out;
        std::vector<char> buf(512u * 1024u, 0);
        if (bb_extract_mobile_artifacts(pathU.constData(), buf.data(), buf.size()) != 0) {
            out.error = QString::fromUtf8(bb_last_error());
        } else {
            out.json = QString::fromUtf8(buf.data());
        }
        return out;
    });
    watcher->setFuture(utilityFuture_);
}

void ExpertTools::findDuplicates(const QString& folderPath)
{
    if (utilityBusy_ || folderPath.trimmed().isEmpty()) return;
    const int gen = ++utilityGeneration_;
    utilityBusy_ = true;
    utilityError_.clear();
    emit utilityChanged();

    const QByteArray pathU = folderPath.toUtf8();
    auto* watcher = new QFutureWatcher<PartRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<PartRepairOutcome>::finished, this, [this, watcher, gen] {
        const PartRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != utilityGeneration_) return;
        utilityBusy_ = false;
        duplicatesJson_ = out.json;
        utilityError_ = out.error;
        emit utilityChanged();
    });
    utilityFuture_ = QtConcurrent::run([pathU] {
        PartRepairOutcome out;
        std::vector<char> buf(512u * 1024u, 0);
        if (bb_find_duplicates(pathU.constData(), buf.data(), buf.size()) != 0) {
            out.error = QString::fromUtf8(bb_last_error());
        } else {
            out.json = QString::fromUtf8(buf.data());
        }
        return out;
    });
    watcher->setFuture(utilityFuture_);
}

void ExpertTools::analyzeFolderSpace(const QString& folderPath)
{
    if (utilityBusy_ || folderPath.trimmed().isEmpty()) return;
    const int gen = ++utilityGeneration_;
    utilityBusy_ = true;
    utilityError_.clear();
    emit utilityChanged();

    const QByteArray pathU = folderPath.toUtf8();
    auto* watcher = new QFutureWatcher<PartRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<PartRepairOutcome>::finished, this, [this, watcher, gen] {
        const PartRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (gen != utilityGeneration_) return;
        utilityBusy_ = false;
        spaceJson_ = out.json;
        utilityError_ = out.error;
        emit utilityChanged();
    });
    utilityFuture_ = QtConcurrent::run([pathU] {
        PartRepairOutcome out;
        std::vector<char> buf(512u * 1024u, 0);
        if (bb_analyze_folder_space(pathU.constData(), buf.data(), buf.size()) != 0) {
            out.error = QString::fromUtf8(bb_last_error());
        } else {
            out.json = QString::fromUtf8(buf.data());
        }
        return out;
    });
    watcher->setFuture(utilityFuture_);
}

void ExpertTools::manageWindowsVaultService(bool install)
{
#ifdef _WIN32
    const QString exe = QCoreApplication::applicationFilePath();
    const std::wstring wExe = QDir::toNativeSeparators(exe).toStdWString();
    const std::wstring wArg = install ? L"--install-service" : L"--uninstall-service";
    const HINSTANCE rc = ShellExecuteW(
        nullptr, L"runas", wExe.c_str(), wArg.c_str(), nullptr, SW_HIDE);
    if (reinterpret_cast<intptr_t>(rc) > 32) {
        vaultServiceStatus_ = install
            ? tr("Requested elevated installation of BytebackVaultService (Windows Session 0 Service).")
            : tr("Requested elevated removal of BytebackVaultService.");
    } else {
        vaultServiceStatus_ = tr("Administrator elevation was cancelled or denied.");
    }
#else
    Q_UNUSED(install);
    vaultServiceStatus_ = tr("Windows System Service is only available on Windows.");
#endif
    emit vaultServiceChanged();
}
