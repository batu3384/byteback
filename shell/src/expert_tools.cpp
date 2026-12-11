#include "expert_tools.h"

#include "byteback_api.h"

#include <QFutureWatcher>
#include <QMetaObject>
#include <QVariantMap>
#include <QtConcurrent>

namespace {

// The engine calls progress and the partition callback from the worker thread.
struct LostCtx {
    ExpertTools* self;
    int generation;
    std::atomic<bool>* stop;
    QVariantList partitions;
};

QString raidLevelName(int level)
{
    // Order of byteback::RaidLevel in the engine; see bb_raid_info.
    static const char* const names[] = {"RAID 0", "RAID 1", "RAID 5", "RAID 6", "RAID 10", "JBOD", "RAID 1E"};
    return level >= 0 && level < 7 ? QString::fromLatin1(names[level]) : QString();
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
QString ExpertTools::imageError() const { return imageError_; }
QVariantMap ExpertTools::raidReport() const { return raidReport_; }
bool ExpertTools::raidSearching() const { return raidSearching_; }
QString ExpertTools::raidError() const { return raidError_; }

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
        bb_raid_info info{};
        if (bb_raid_detect(members.data(), static_cast<int>(members.size()), &info) != 0) {
            outcome.error = QString::fromUtf8(bb_last_error());
            return outcome;
        }
        QVariantList order;
        for (int i = 0; i < info.member_count; ++i) {
            order.append(info.member_order[i] + 1);
        }
        outcome.report.insert(QStringLiteral("valid"), info.valid != 0);
        outcome.report.insert(QStringLiteral("level"), info.valid != 0 ? raidLevelName(info.level) : QString());
        outcome.report.insert(QStringLiteral("members"), info.member_count);
        outcome.report.insert(QStringLiteral("filesystemConfirmed"), info.filesystem_confirmed != 0);
        outcome.report.insert(QStringLiteral("stripeBytes"), static_cast<qulonglong>(info.block_bytes));
        outcome.report.insert(QStringLiteral("confidence"), info.confidence);
        outcome.report.insert(QStringLiteral("memberOrder"), order);
        return outcome;
    });
    watcher->setFuture(raidFuture_);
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
        LostCtx ctx{this, generation, &lostStop_, {}};
        LostOutcome outcome;
        const int found = bb_find_lost_partitions(source.constData(), 0, &ExpertTools::lostContinue,
                                                  &collectLost, &ctx);
        if (found == -2) {
            outcome.error = QStringLiteral("Search stopped. Start it again to search from the beginning.");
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
    const int percent = total ? static_cast<int>(current * 100 / total) : 0;
    ExpertTools* self = ctx->self;
    const int generation = ctx->generation;
    QMetaObject::invokeMethod(self, [self, generation, percent] {
        self->reportLostProgress(generation, percent);
    }, Qt::QueuedConnection);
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

void ExpertTools::startImage(const QString& sourceId, const QString& destPath, bool ewf)
{
    if (imageRunning_) {
        return;
    }
    const int generation = ++imageGeneration_;
    imageContext_ = std::make_unique<ImageContext>(ImageContext{this, generation});
    const QByteArray source = sourceId.toUtf8();
    const QByteArray dest = destPath.toUtf8();
    imageJob_ = bb_image_start(source.constData(), dest.constData(), ewf ? BB_IMAGE_EWF : BB_IMAGE_RAW,
                               &ExpertTools::imageProgress, imageContext_.get());
    if (!imageJob_) {
        imageContext_.reset();
        imageError_ = QString::fromUtf8(bb_last_error());
        emit imageChanged();
        return;
    }
    imageRunning_ = true;
    imageState_ = -1;
    imageProgress_ = 0;
    imageMd5_.clear();
    imageError_.clear();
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
    const int percent = total ? static_cast<int>(current * 100 / total) : 0;
    ExpertTools* self = ctx->self;
    const int generation = ctx->generation;
    QMetaObject::invokeMethod(self, [self, generation, percent, terminal] {
        if (generation != self->imageGeneration_) {
            return;
        }
        self->imageProgress_ = percent;
        if (terminal) {
            self->finishImage(generation);
        } else {
            emit self->imageChanged();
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
    char md5[80] = {};
    if (bb_image_md5(imageJob_, md5, sizeof(md5)) > 0) {
        imageMd5_ = QString::fromLatin1(md5);
    }
    if (imageState_ == BB_IMAGE_FAILED) {
        imageError_ = QStringLiteral("The image could not be written. Check the destination and try again.");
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
