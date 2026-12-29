#include "expert_tools.h"

#include "byteback_api.h"
#include "expert_format.h"

#include <QCoreApplication>
#include <QDesktopServices>
#include <QDir>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QMetaObject>
#include <QPointer>
#include <QProcess>
#include <QRegularExpression>
#include <QUrl>
#include <QVariantMap>
#include <QtConcurrent>

#include <algorithm>
#include <cstdio>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#endif

namespace {

// The engine calls progress and the partition callback from the worker thread.
struct LostCtx {
    ExpertTools* self;
    QPointer<ExpertTools> weakSelf;
    int generation;
    std::atomic<bool>* stop;
    std::atomic<bool>* shuttingDown;
    std::atomic<int> lastPct{-1};
    QVariantList partitions;
};

void scrubByteArray(QByteArray& bytes)
{
    if (!bytes.isEmpty()) {
        volatile char* p = bytes.data();
        for (qsizetype i = 0; i < bytes.size(); ++i) {
            p[i] = 0;
        }
        bytes.clear();
    }
}

#ifdef _WIN32
std::wstring stripExtendedPrefix(std::wstring path)
{
    if (path.size() >= 8 &&
        CompareStringOrdinal(path.c_str(), 8, L"\\\\?\\UNC\\", 8, TRUE) == CSTR_EQUAL) {
        return {};
    }
    if (path.size() >= 4 && path.compare(0, 4, L"\\\\?\\") == 0) {
        path.erase(0, 4);
    }
    return path;
}

bool hasReparsePointInPath(const std::wstring& inputPath)
{
    std::wstring cur = inputPath;
    for (wchar_t& ch : cur) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    while (cur.size() > 3 && cur.back() == L'\\') {
        cur.pop_back();
    }
    if (cur.size() < 3) {
        return true;
    }
    const wchar_t drive = cur[0];
    const bool isAsciiDrive = (drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z');
    if (!isAsciiDrive || cur[1] != L':' || cur[2] != L'\\') {
        return true;
    }
    // Reject NTFS alternate data streams or unexpected extra colons.
    if (cur.find(L':', 2) != std::wstring::npos) {
        return true;
    }
    while (cur.size() > 3) {
        const DWORD attrs = GetFileAttributesW(cur.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return true;
        }
        const size_t sep = cur.find_last_of(L'\\');
        if (sep == std::wstring::npos || sep <= 2) {
            break;
        }
        cur.resize(sep);
    }
    return false;
}

std::wstring canonicalizeExistingPath(const std::wstring& path, bool isDirectory, DWORD* attrsOut)
{
    const DWORD flags = isDirectory
        ? (FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        : FILE_FLAG_OPEN_REPARSE_POINT;
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return {};
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info)) {
        CloseHandle(h);
        return {};
    }
    if (attrsOut) {
        *attrsOut = info.dwFileAttributes;
    }
    std::vector<wchar_t> buf(32768, L'\0');
    const DWORD n = GetFinalPathNameByHandleW(
        h, buf.data(), static_cast<DWORD>(buf.size() - 1),
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (n == 0 || n >= buf.size()) {
        return {};
    }
    return stripExtendedPrefix(std::wstring(buf.data(), n));
}

bool isUnderTrustedProgramFiles(const std::wstring& canonicalExe)
{
    std::vector<std::wstring> roots;
    auto appendKnownRoot = [&roots](REFKNOWNFOLDERID folderId) {
        PWSTR raw = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(folderId, KF_FLAG_DEFAULT, nullptr, &raw)) && raw) {
            DWORD rootAttrs = 0;
            std::wstring root = canonicalizeExistingPath(raw, true, &rootAttrs);
            CoTaskMemFree(raw);
            if (!root.empty() &&
                (rootAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                (rootAttrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                if (root.back() != L'\\') {
                    root.push_back(L'\\');
                }
                roots.push_back(std::move(root));
            }
        }
    };
    appendKnownRoot(FOLDERID_ProgramFiles);
    appendKnownRoot(FOLDERID_ProgramFilesX86);

    for (const std::wstring& root : roots) {
        if (canonicalExe.size() > root.size() &&
            CompareStringOrdinal(canonicalExe.c_str(), static_cast<int>(root.size()),
                                 root.c_str(), static_cast<int>(root.size()), TRUE) == CSTR_EQUAL) {
            return true;
        }
    }
    return false;
}

bool validateProgramFilesAgent(const QString& agentExePath, std::wstring& launchExeOut)
{
    const std::wstring nativeRaw = QDir::toNativeSeparators(agentExePath).toStdWString();
    std::vector<wchar_t> fullBuf(32768, L'\0');
    const DWORD fullLen = GetFullPathNameW(nativeRaw.c_str(), static_cast<DWORD>(fullBuf.size()),
                                           fullBuf.data(), nullptr);
    if (fullLen == 0 || fullLen >= fullBuf.size()) {
        return false;
    }
    const std::wstring fullPath(fullBuf.data(), fullLen);
    if (hasReparsePointInPath(fullPath)) {
        return false;
    }
    DWORD attrs = 0;
    const std::wstring canonical = canonicalizeExistingPath(fullPath, false, &attrs);
    if (canonical.empty() ||
        (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    if (hasReparsePointInPath(canonical)) {
        return false;
    }
    if (!isUnderTrustedProgramFiles(canonical)) {
        return false;
    }
    launchExeOut = canonical;
    return true;
}
#endif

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
    ExpertTools* self = nullptr;
    QPointer<ExpertTools> weakSelf;
    int generation = 0;
    std::atomic<bool>* shuttingDown = nullptr;
    std::atomic<bb_image_job*> job{nullptr};
    std::atomic<int> lastPct{-1};
};

ExpertTools::ExpertTools(QObject* parent) : QObject(parent) {}

ExpertTools::~ExpertTools()
{
    // Signal all background tasks and callbacks to wind down, stop active
    // search/imaging jobs, and join every QFuture before destroying members.
    shuttingDown_.store(true, std::memory_order_release);
    lostStop_.store(true, std::memory_order_release);
    repairBatchStop_.store(true, std::memory_order_release);
    if (imageJob_) {
        bb_image_stop(imageJob_);
    }

    auto waitFuture = [](auto& future) {
        if (future.isRunning()) {
            future.waitForFinished();
        }
    };
    waitFuture(lostFuture_);
    waitFuture(raidFuture_);
    waitFuture(raidPreviewFuture_);
    waitFuture(remoteFuture_);
    waitFuture(ewfVerifyFuture_);
    waitFuture(vssFuture_);
    waitFuture(repairFuture_);
    waitFuture(repairBatchFuture_);
    waitFuture(partRepairFuture_);
    waitFuture(partApplyFuture_);
    waitFuture(hexPatchFuture_);
    waitFuture(utilityFuture_);
    waitFuture(nsrlFuture_);
    waitFuture(efsFuture_);
    waitFuture(serviceFuture_);
    for (auto& retired : retiredFutures_) {
        waitFuture(retired);
    }
    retiredFutures_.clear();

    if (nsrlClearPending_) {
        bb_set_nsrl_db(nullptr, nullptr);
        nsrlClearPending_ = false;
    }
    if (efsClearPending_) {
        bb_set_efs_pfx(nullptr, nullptr);
        efsClearPending_ = false;
    }
    if (imageJob_) {
        bb_image_destroy(imageJob_);
        imageJob_ = nullptr;
    }
    imageContext_.reset();
}

void ExpertTools::retireFuture(const QFuture<void>& future)
{
    retiredFutures_.erase(
        std::remove_if(retiredFutures_.begin(), retiredFutures_.end(),
                       [](const QFuture<void>& f) { return !f.isRunning(); }),
        retiredFutures_.end());
    if (future.isRunning()) {
        retiredFutures_.push_back(future);
    }
}

QString ExpertTools::localizeImagePhase(const QString& rawPhase)
{
    if (rawPhase == QStringLiteral("copying")) {
        return tr("copying");
    }
    if (rawPhase == QStringLiteral("trimming")) {
        return tr("trimming");
    }
    if (rawPhase == QStringLiteral("scraping")) {
        return tr("scraping");
    }
    if (rawPhase == QStringLiteral("retrying")) {
        return tr("retrying");
    }
    if (rawPhase == QStringLiteral("cloning")) {
        return tr("cloning");
    }
    return rawPhase;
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
    const QString ph = localizeImagePhase(QString::fromUtf8(phase));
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
bool ExpertTools::nsrlLoading() const { return nsrlLoading_; }
bool ExpertTools::efsLoaded() const { return efsLoaded_; }
QString ExpertTools::efsStatus() const { return efsStatus_; }
bool ExpertTools::efsLoading() const { return efsLoading_; }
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(ewfVerifyFuture_));
    auto* watcher = new QFutureWatcher<EwfVerifyOutcome>(this);
    connect(watcher, &QFutureWatcher<EwfVerifyOutcome>::finished, this, [this, watcher, generation] {
        const EwfVerifyOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || generation != ewfVerifyGeneration_) return;
        ewfVerifying_ = false;
        ewfVerifyOk_ = out.ok;
        ewfVerifyMessage_ = out.message;
        emit ewfVerifyChanged();
    });
    ewfVerifyFuture_ = QtConcurrent::run([pUtf8, shuttingDown] {
        EwfVerifyOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        char md5[80] = {};
        int verified = 0;
        if (bb_ewf_verify(pUtf8.constData(), md5, sizeof(md5), &verified) != 0) {
            out.ok = false;
            const QString err = QString::fromUtf8(bb_last_error());
            out.message = err.isEmpty() ? tr("E01 verification failed.") : err;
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(remoteFuture_));
    auto* watcher = new QFutureWatcher<RemoteProbeOutcome>(this);
    connect(watcher, &QFutureWatcher<RemoteProbeOutcome>::finished, this, [this, watcher, generation] {
        const RemoteProbeOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || generation != remoteGeneration_) {
            return;
        }
        remoteProbing_ = false;
        remoteDrives_ = outcome.drives;
        remoteError_ = outcome.error;
        emit remoteProbeChanged();
    });
    remoteFuture_ = QtConcurrent::run([hostUtf8, tokenUtf8, port, shuttingDown] {
        RemoteProbeOutcome outcome;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return outcome;
        }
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
            const QString err = QString::fromUtf8(bb_last_error());
            outcome.error = err.isEmpty() ? tr("Could not connect to remote agent.") : err;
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(raidFuture_));
    auto* watcher = new QFutureWatcher<RaidOutcome>(this);
    connect(watcher, &QFutureWatcher<RaidOutcome>::finished, this, [this, watcher, generation] {
        const RaidOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || generation != raidGeneration_) {
            return;
        }
        raidSearching_ = false;
        raidReport_ = outcome.report;
        raidError_ = outcome.error;
        emit raidChanged();
    });
    raidFuture_ = QtConcurrent::run([ids, shuttingDown] {
        RaidOutcome outcome;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return outcome;
        }
        std::vector<const char*> members;
        for (const QByteArray& id : ids) {
            members.push_back(id.constData());
        }
        bb_raid_layout_report layout{};
        if (bb_raid_detect_ex(members.data(), static_cast<int>(members.size()), &layout) != 0) {
            const QString err = QString::fromUtf8(bb_last_error());
            outcome.error = err.isEmpty() ? tr("RAID layout detection failed.") : err;
            return outcome;
        }
        const auto& info = layout.best;
        // Engine `info.member_order` holds 0-based input indices (0..N-1).
        // Expose both:
        //   - memberOrder: 1-based display list (1..N) for UI summary text
        //   - memberOrderZeroBased / zeroOrder: 0-based indices matching
        //     previewRaidCandidate() and the engine `raid:...;order=` URI syntax
        const int memberCount = std::clamp(info.member_count, 0, 16);
        QVariantList displayOrderOneBased;
        QVariantList zeroOrderList;
        QStringList zeroBasedOrder;
        displayOrderOneBased.reserve(memberCount);
        zeroOrderList.reserve(memberCount);
        zeroBasedOrder.reserve(memberCount);
        for (int i = 0; i < memberCount; ++i) {
            const int zeroIdx = info.member_order[i];
            displayOrderOneBased.append(zeroIdx + 1);
            zeroOrderList.append(zeroIdx);
            zeroBasedOrder.append(QString::number(zeroIdx));
        }
        const int stripeCount = std::clamp(layout.stripe_candidate_count, 0, 16);
        QStringList stripeCandidates;
        QVariantList stripeCandidateValues;
        stripeCandidates.reserve(stripeCount);
        stripeCandidateValues.reserve(stripeCount);
        for (int i = 0; i < stripeCount; ++i) {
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
        outcome.report.insert(QStringLiteral("members"), memberCount);
        outcome.report.insert(QStringLiteral("filesystemConfirmed"), info.filesystem_confirmed != 0);
        outcome.report.insert(QStringLiteral("stripeBytes"), static_cast<qulonglong>(info.block_bytes));
        outcome.report.insert(QStringLiteral("confidence"), info.confidence);
        outcome.report.insert(QStringLiteral("memberOrder"), displayOrderOneBased);
        outcome.report.insert(QStringLiteral("memberOrderZeroBased"), zeroOrderList);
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
        ++raidPreviewGeneration_;
        raidPreviewLoading_ = false;
        raidPreviewText_.clear();
        raidPreviewFsConfirmed_ = false;
        raidPreviewError_ = tr("RAID preview requires between 2 and 64 members.");
        emit raidPreviewChanged();
        return;
    }

    const int memberCount = static_cast<int>(sources.size());
    std::vector<int> ord;
    if (order.isEmpty()) {
        ord.reserve(static_cast<size_t>(memberCount));
        for (int i = 0; i < memberCount; ++i) {
            ord.push_back(i);
        }
    } else {
        if (order.size() != sources.size()) {
            ++raidPreviewGeneration_;
            raidPreviewLoading_ = false;
            raidPreviewText_.clear();
            raidPreviewFsConfirmed_ = false;
            raidPreviewError_ = tr("Member order must contain %1 zero-based indices (0 to %2).")
                                    .arg(memberCount)
                                    .arg(memberCount - 1);
            emit raidPreviewChanged();
            return;
        }
        ord.reserve(static_cast<size_t>(memberCount));
        std::vector<bool> seenZero(static_cast<size_t>(memberCount), false);
        std::vector<bool> seenOne(static_cast<size_t>(memberCount), false);
        bool validZero = true;
        bool validOne = true;
        for (const QVariant& v : order) {
            bool ok = false;
            const int idx = v.toInt(&ok);
            if (!ok) {
                validZero = false;
                validOne = false;
                break;
            }
            ord.push_back(idx);
            if (idx >= 0 && idx < memberCount && !seenZero[static_cast<size_t>(idx)]) {
                seenZero[static_cast<size_t>(idx)] = true;
            } else {
                validZero = false;
            }
            if (idx >= 1 && idx <= memberCount && !seenOne[static_cast<size_t>(idx - 1)]) {
                seenOne[static_cast<size_t>(idx - 1)] = true;
            } else {
                validOne = false;
            }
        }
        if (!validZero) {
            ++raidPreviewGeneration_;
            raidPreviewLoading_ = false;
            raidPreviewText_.clear();
            raidPreviewFsConfirmed_ = false;
            raidPreviewError_ = validOne
                ? tr("Member order must use zero-based indices (0 to %1), not 1-based member numbers.")
                      .arg(memberCount - 1)
                : tr("Member order must be a unique permutation of zero-based indices (0 to %1).")
                      .arg(memberCount - 1);
            emit raidPreviewChanged();
            return;
        }
    }

    const int generation = ++raidPreviewGeneration_;
    raidPreviewLoading_ = true;
    raidPreviewError_.clear();
    emit raidPreviewChanged();

    QList<QByteArray> ids;
    for (const QString& source : sources) ids.append(source.toUtf8());

    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(raidPreviewFuture_));
    auto* watcher = new QFutureWatcher<RaidPreviewOutcome>(this);
    connect(watcher, &QFutureWatcher<RaidPreviewOutcome>::finished, this, [this, watcher, generation] {
        const RaidPreviewOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || generation != raidPreviewGeneration_) return;
        raidPreviewLoading_ = false;
        raidPreviewText_ = outcome.hexText;
        raidPreviewFsConfirmed_ = outcome.fsConfirmed;
        raidPreviewError_ = outcome.error;
        emit raidPreviewChanged();
    });
    raidPreviewFuture_ = QtConcurrent::run([ids, level, stripeBytes, offsetSectors, algorithm, ord, readOffset, shuttingDown] {
        RaidPreviewOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        std::vector<const char*> members;
        for (const QByteArray& id : ids) members.push_back(id.constData());
        QByteArray buf(512, Qt::Uninitialized);
        uint32_t got = 0;
        int fsOk = 0;
        if (bb_raid_preview_candidate(members.data(), static_cast<int>(members.size()),
                                      level, stripeBytes, offsetSectors, algorithm, ord.data(),
                                      readOffset, static_cast<uint32_t>(buf.size()),
                                      reinterpret_cast<uint8_t*>(buf.data()), &got, &fsOk) != 0) {
            const QString err = QString::fromUtf8(bb_last_error());
            out.error = err.isEmpty() ? tr("Could not preview RAID candidate.") : err;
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
    QPointer<ExpertTools> weakSelf(this);
    retireFuture(QFuture<void>(lostFuture_));
    auto* watcher = new QFutureWatcher<LostOutcome>(this);
    connect(watcher, &QFutureWatcher<LostOutcome>::finished, this, [this, watcher, generation] {
        const LostOutcome outcome = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || generation != lostGeneration_) {
            return;
        }
        lostSearching_ = false;
        lostPartitions_ = outcome.partitions;
        lostError_ = outcome.error;
        emit lostChanged();
    });
    lostFuture_ = QtConcurrent::run([this, weakSelf, source, generation] {
        LostOutcome outcome;
        if (shuttingDown_.load(std::memory_order_acquire)) {
            return outcome;
        }
        LostCtx ctx{this, weakSelf, generation, &lostStop_, &shuttingDown_, {-1}, {}};
        const int found = bb_find_lost_partitions(source.constData(), 0, &ExpertTools::lostContinue,
                                                  &collectLost, &ctx);
        if (found == -2) {
            outcome.error = tr("Search stopped. Start it again to search from the beginning.");
        } else if (found < 0) {
            const QString err = QString::fromUtf8(bb_last_error());
            outcome.error = err.isEmpty() ? tr("Lost partition search failed.") : err;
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
    if (ctx->shuttingDown->load(std::memory_order_acquire) || ctx->stop->load(std::memory_order_acquire)) {
        return 0;
    }
    const int percent = total ? static_cast<int>(std::min<uint64_t>(100, current * 100 / total)) : 0;
    if (ctx->lastPct.exchange(percent) != percent) {
        ExpertTools* self = ctx->self;
        const QPointer<ExpertTools> weakSelf = ctx->weakSelf;
        const int generation = ctx->generation;
        QMetaObject::invokeMethod(self, [weakSelf, generation, percent] {
            if (!weakSelf || weakSelf->shuttingDown_.load(std::memory_order_acquire)) {
                return;
            }
            weakSelf->reportLostProgress(generation, percent);
        }, Qt::QueuedConnection);
    }
    return (ctx->shuttingDown->load(std::memory_order_acquire) || ctx->stop->load(std::memory_order_acquire)) ? 0 : 1;
}

void ExpertTools::reportLostProgress(int generation, int percent)
{
    if (shuttingDown_.load(std::memory_order_acquire) || generation != lostGeneration_) {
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
    imageContext_->weakSelf = this;
    imageContext_->generation = generation;
    imageContext_->shuttingDown = &shuttingDown_;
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
        const QString err = QString::fromUtf8(bb_last_error());
        imageError_ = err.isEmpty() ? tr("Could not start disk imaging.") : err;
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
    if (ctx->shuttingDown->load(std::memory_order_acquire)) {
        return;
    }
    // The engine reports (0, 0) when the run fails and (total, total) when it ends.
    const bool terminal = total == 0 || current == total;
    const int percent = total ? static_cast<int>(std::min<uint64_t>(100, current * 100 / total)) : 0;
    if (!terminal && ctx->lastPct.exchange(percent) == percent) {
        return;
    }
    ExpertTools* self = ctx->self;
    const QPointer<ExpertTools> weakSelf = ctx->weakSelf;
    const int generation = ctx->generation;
    bb_image_job* job = ctx->job.load(std::memory_order_acquire);
    const qulonglong bad = (job && !terminal) ? bb_image_bad_sectors(job) : 0;
    QMetaObject::invokeMethod(self, [weakSelf, generation, percent, terminal, bad] {
        if (!weakSelf || weakSelf->shuttingDown_.load(std::memory_order_acquire)) {
            return;
        }
        if (generation != weakSelf->imageGeneration_) {
            return;
        }
        weakSelf->imageProgress_ = percent;
        if (!terminal) {
            weakSelf->imageBadSectors_ = bad;
            emit weakSelf->imageChanged();
        } else {
            weakSelf->finishImage(generation);
        }
    }, Qt::QueuedConnection);
}

void ExpertTools::finishImage(int generation)
{
    if (shuttingDown_.load(std::memory_order_acquire) || generation != imageGeneration_ || !imageJob_) {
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
    imageContext_->weakSelf = this;
    imageContext_->generation = generation;
    imageContext_->shuttingDown = &shuttingDown_;
    const QByteArray src = sourceId.toUtf8();
    const QByteArray dst = targetDriveId.toUtf8();
    bb_image_job* started = bb_clone_disk_raw(src.constData(), dst.constData(), readTimeoutMs,
                                              &ExpertTools::imageProgress, imageContext_.get());
    if (!started) {
        imageContext_.reset();
        const QString err = QString::fromUtf8(bb_last_error());
        imageError_ = err.isEmpty() ? tr("Could not start disk cloning.") : err;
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
    imagePhase_ = tr("cloning");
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(partRepairFuture_));
    auto* watcher = new QFutureWatcher<PartRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<PartRepairOutcome>::finished, this, [this, watcher, gen] {
        const PartRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != partRepairGeneration_) return;
        partRepairLoading_ = false;
        partRepairJson_ = out.json;
        partRepairError_ = out.error;
        emit partRepairChanged();
    });
    partRepairFuture_ = QtConcurrent::run([srcUtf8, shuttingDown] {
        PartRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        std::vector<char> buf(65536, '\0');
        if (bb_repair_partition_table_preview(srcUtf8.constData(), buf.data(), buf.size()) != 0) {
            const QString err = QString::fromUtf8(bb_last_error());
            out.error = err.isEmpty() ? tr("Could not generate partition repair preview.") : err;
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(partApplyFuture_));
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen, undoBackupPath] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != partRepairGeneration_) return;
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
    partApplyFuture_ = QtConcurrent::run([srcU, planU, undoU, shuttingDown] {
        MediaRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        if (bb_apply_partition_table_repair(srcU.constData(), planU.constData(), undoU.constData()) != 0) {
            out.ok = false;
            const QString err = QString::fromUtf8(bb_last_error());
            out.message = err.isEmpty() ? tr("Could not apply partition table repair.") : err;
        } else {
            out.ok = true;
            out.message = tr("Partition table updated. Verified undo backup saved.");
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(partApplyFuture_));
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != partRepairGeneration_) return;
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
    partApplyFuture_ = QtConcurrent::run([srcU, undoU, shuttingDown] {
        MediaRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        if (bb_restore_partition_table_undo(srcU.constData(), undoU.constData()) != 0) {
            out.ok = false;
            const QString err = QString::fromUtf8(bb_last_error());
            out.message = err.isEmpty() ? tr("Could not restore partition table from undo backup.") : err;
        } else {
            out.ok = true;
            out.message = tr("Original partition table restored from verified undo backup.");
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
    hexPatchStatus_ = tr("Writing undo backup and patching %1 byte(s)...")
                          .arg(static_cast<qulonglong>(rawBytes.size()));
    emit hexPatchChanged();

    const QByteArray srcU = sourceId.toUtf8();
    const QByteArray undoU = undoBackupPath.toUtf8();
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(hexPatchFuture_));
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen, undoBackupPath] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != hexPatchGeneration_) return;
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
    hexPatchFuture_ = QtConcurrent::run([srcU, byteOffset, rawBytes = std::move(rawBytes), undoU, shuttingDown] {
        MediaRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        if (bb_apply_sector_patch(srcU.constData(), static_cast<uint64_t>(byteOffset),
                                  rawBytes.data(), static_cast<uint32_t>(rawBytes.size()),
                                  undoU.constData()) != 0) {
            out.ok = false;
            const QString err = QString::fromUtf8(bb_last_error());
            out.message = err.isEmpty() ? tr("Could not apply sector patch.") : err;
        } else {
            out.ok = true;
            out.message = tr("Patched %1 byte(s) at 0x%2. Verified undo backup saved.")
                              .arg(static_cast<qulonglong>(rawBytes.size()))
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(hexPatchFuture_));
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != hexPatchGeneration_) return;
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
    hexPatchFuture_ = QtConcurrent::run([srcU, undoU, shuttingDown] {
        MediaRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        if (bb_restore_sector_patch_undo(srcU.constData(), undoU.constData()) != 0) {
            out.ok = false;
            const QString err = QString::fromUtf8(bb_last_error());
            out.message = err.isEmpty() ? tr("Could not restore original bytes from undo backup.") : err;
        } else {
            out.ok = true;
            out.message = tr("Original bytes restored from verified undo backup.");
        }
        return out;
    });
    watcher->setFuture(hexPatchFuture_);
}

void ExpertTools::loadNsrlDb(const QString& path)
{
    if (nsrlLoading_ || path.trimmed().isEmpty()) return;
    const int generation = ++nsrlGeneration_;
    ++nsrlActiveJobs_;
    nsrlLoading_ = true;
    nsrlClearPending_ = false;
    nsrlError_.clear();
    emit nsrlChanged();

    const QString pathCopy = path;
    const QByteArray utf8 = path.toUtf8();
    QPointer<ExpertTools> weakSelf(this);
    ExpertTools* rawSelf = this;
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(nsrlFuture_);
    nsrlFuture_ = QtConcurrent::run([weakSelf, rawSelf, shuttingDown, pathCopy, utf8, generation] {
        if (shuttingDown->load(std::memory_order_acquire)) {
            return;
        }
        uint64_t count = 0;
        const bool ok = (bb_set_nsrl_db(utf8.constData(), &count) == 0);
        const QString err = ok ? QString() : QString::fromUtf8(bb_last_error());
        if (shuttingDown->load(std::memory_order_acquire)) {
            return;
        }
        QMetaObject::invokeMethod(rawSelf, [weakSelf, pathCopy, ok, count, err, generation] {
            if (!weakSelf || weakSelf->shuttingDown_.load(std::memory_order_acquire)) {
                return;
            }
            if (weakSelf->nsrlActiveJobs_ > 0) {
                --weakSelf->nsrlActiveJobs_;
            }
            if (generation != weakSelf->nsrlGeneration_) {
                if (weakSelf->nsrlClearPending_ && weakSelf->nsrlActiveJobs_ == 0) {
                    weakSelf->nsrlClearPending_ = false;
                    bb_set_nsrl_db(nullptr, nullptr);
                }
                return;
            }
            weakSelf->nsrlLoading_ = false;
            if (!ok) {
                weakSelf->nsrlError_ = err.isEmpty() ? tr("Could not load NSRL hash database.") : err;
            } else {
                weakSelf->nsrlPath_ = pathCopy;
                weakSelf->nsrlCount_ = static_cast<qulonglong>(count);
                weakSelf->nsrlError_.clear();
            }
            emit weakSelf->nsrlChanged();
        }, Qt::QueuedConnection);
    });
}

void ExpertTools::clearNsrlDb()
{
    ++nsrlGeneration_;
    nsrlLoading_ = false;
    nsrlPath_.clear();
    nsrlCount_ = 0;
    nsrlError_.clear();
    if (nsrlActiveJobs_ > 0) {
        // Defer clearing the engine global until the in-flight worker drops its lock.
        nsrlClearPending_ = true;
    } else {
        nsrlClearPending_ = false;
        bb_set_nsrl_db(nullptr, nullptr);
    }
    emit nsrlChanged();
}

void ExpertTools::loadEfsPfx(const QString& pfxPath, const QString& password)
{
    if (efsLoading_ || pfxPath.trimmed().isEmpty()) return;
    const int generation = ++efsGeneration_;
    ++efsActiveJobs_;
    efsLoading_ = true;
    efsClearPending_ = false;
    efsStatus_.clear();
    emit efsChanged();

    const QString fileName = QFileInfo(pfxPath).fileName();
    const QByteArray pUtf8 = pfxPath.toUtf8();
    QByteArray pwUtf8 = password.toUtf8();
    QPointer<ExpertTools> weakSelf(this);
    ExpertTools* rawSelf = this;
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(efsFuture_);
    efsFuture_ = QtConcurrent::run(
        [weakSelf, rawSelf, shuttingDown, fileName, pUtf8, pwUtf8 = std::move(pwUtf8), generation]() mutable {
            if (shuttingDown->load(std::memory_order_acquire)) {
                scrubByteArray(pwUtf8);
                return;
            }
            const bool ok = (bb_set_efs_pfx(pUtf8.constData(), pwUtf8.constData()) == 0);
            scrubByteArray(pwUtf8);
            const QString err = ok ? QString() : QString::fromUtf8(bb_last_error());
            if (shuttingDown->load(std::memory_order_acquire)) {
                return;
            }
            QMetaObject::invokeMethod(rawSelf, [weakSelf, fileName, ok, err, generation] {
                if (!weakSelf || weakSelf->shuttingDown_.load(std::memory_order_acquire)) {
                    return;
                }
                if (weakSelf->efsActiveJobs_ > 0) {
                    --weakSelf->efsActiveJobs_;
                }
                if (generation != weakSelf->efsGeneration_) {
                    if (weakSelf->efsClearPending_ && weakSelf->efsActiveJobs_ == 0) {
                        weakSelf->efsClearPending_ = false;
                        bb_set_efs_pfx(nullptr, nullptr);
                    }
                    return;
                }
                weakSelf->efsLoading_ = false;
                if (!ok) {
                    weakSelf->efsLoaded_ = false;
                    weakSelf->efsStatus_ = err.isEmpty() ? tr("Could not load EFS certificate.") : err;
                } else {
                    weakSelf->efsLoaded_ = true;
                    weakSelf->efsStatus_ = tr("EFS certificate loaded: %1").arg(fileName);
                }
                emit weakSelf->efsChanged();
            }, Qt::QueuedConnection);
        });
}

void ExpertTools::clearEfsPfx()
{
    ++efsGeneration_;
    efsLoading_ = false;
    efsLoaded_ = false;
    efsStatus_.clear();
    if (efsActiveJobs_ > 0) {
        // Defer clearing the engine global until the in-flight worker finishes.
        efsClearPending_ = true;
    } else {
        efsClearPending_ = false;
        bb_set_efs_pfx(nullptr, nullptr);
    }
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(vssFuture_));
    auto* watcher = new QFutureWatcher<VssListOutcome>(this);
    connect(watcher, &QFutureWatcher<VssListOutcome>::finished, this, [this, watcher, gen] {
        const VssListOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != vssGeneration_) return;
        vssLoading_ = false;
        vssSnapshots_ = out.snapshots;
        vssError_ = out.error;
        emit vssChanged();
    });
    vssFuture_ = QtConcurrent::run([srcUtf8, shuttingDown] {
        VssListOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        std::vector<bb_vss_snapshot_info> infos(64);
        uint32_t count = 0;
        if (bb_list_vss_snapshots(srcUtf8.isEmpty() ? nullptr : srcUtf8.constData(),
                                  infos.data(), static_cast<uint32_t>(infos.size()), &count) != 0) {
            const QString err = QString::fromUtf8(bb_last_error());
            out.error = err.isEmpty() ? tr("Could not enumerate VSS snapshots.") : err;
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(repairFuture_));
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != repairGeneration_) return;
        repairRunning_ = false;
        repairOk_ = out.ok;
        repairMessage_ = out.message;
        emit mediaRepairChanged();
    });
    repairFuture_ = QtConcurrent::run([cUtf8, rUtf8, oUtf8, shuttingDown] {
        MediaRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        char summary[512] = {};
        const int rc = bb_repair_media_file(cUtf8.constData(),
                                            rUtf8.isEmpty() ? nullptr : rUtf8.constData(),
                                            oUtf8.constData(), summary, sizeof(summary));
        if (rc < 0) {
            out.ok = false;
            const QString err = QString::fromUtf8(bb_last_error());
            out.message = err.isEmpty() ? tr("Media file repair failed.") : err;
        } else {
            out.ok = true;
            out.message = summary[0] ? QString::fromUtf8(summary)
                                     : (rc == 1 ? tr("File is already intact.")
                                                : tr("Media file repaired successfully."));
        }
        return out;
    });
    watcher->setFuture(repairFuture_);
}

namespace {

bool isPreviewableImageExt(const QString& extLower)
{
    return extLower == QLatin1String("jpg") || extLower == QLatin1String("jpeg") ||
           extLower == QLatin1String("png") || extLower == QLatin1String("webp") ||
           extLower == QLatin1String("bmp") || extLower == QLatin1String("gif") ||
           extLower == QLatin1String("tif") || extLower == QLatin1String("tiff");
}

QString outputExtensionForRepair(const QString& srcExtLower, const QString& summary)
{
    if (srcExtLower == QLatin1String("ts") || srcExtLower == QLatin1String("mts") ||
        srcExtLower == QLatin1String("m2ts") || srcExtLower == QLatin1String("h264") ||
        srcExtLower == QLatin1String("h265") || srcExtLower == QLatin1String("264") ||
        srcExtLower == QLatin1String("265")) {
        return QStringLiteral("mp4");
    }
    if (srcExtLower == QLatin1String("cr3") &&
        summary.contains(QLatin1String("JPEG"), Qt::CaseInsensitive)) {
        return QStringLiteral("jpg");
    }
    return srcExtLower.isEmpty() ? QStringLiteral("bin") : srcExtLower;
}

QString uniqueRepairedOutputPath(const QString& outputDir, const QFileInfo& srcInfo,
                                 const QString& extOverride)
{
    const QDir dir(outputDir);
    const QString stem = srcInfo.completeBaseName().isEmpty()
        ? QStringLiteral("media")
        : srcInfo.completeBaseName();
    const QString ext = extOverride.isEmpty() ? srcInfo.suffix().toLower() : extOverride;
    const QString dotExt = ext.isEmpty() ? QString() : (QLatin1Char('.') + ext);
    QString candidate = dir.filePath(stem + QStringLiteral("_repaired") + dotExt);
    int suffix = 2;
    while (QFileInfo::exists(candidate) && suffix < 10000) {
        candidate = dir.filePath(stem + QStringLiteral("_repaired_%1").arg(suffix++) + dotExt);
    }
    return QDir::cleanPath(candidate);
}

} // namespace

void ExpertTools::startMediaRepairBatch(const QStringList& corruptPaths,
                                        const QString& referencePath,
                                        const QString& outputDir)
{
    const QString cleanOutDir = outputDir.trimmed();
    if (repairBatchRunning_ || corruptPaths.isEmpty() || cleanOutDir.isEmpty()) return;

    QStringList validInputs;
    for (const QString& raw : corruptPaths) {
        const QString t = raw.trimmed();
        if (!t.isEmpty() && !validInputs.contains(t)) {
            validInputs.append(t);
        }
    }
    if (validInputs.isEmpty()) return;

    const int gen = ++repairBatchGeneration_;
    repairBatchStop_.store(false, std::memory_order_release);
    repairBatchRunning_ = true;
    repairBatchDone_ = 0;
    repairBatchTotal_ = static_cast<int>(validInputs.size());
    repairBatchResults_.clear();
    emit mediaRepairBatchChanged();

    const QString cleanRef = referencePath.trimmed();
    QPointer<ExpertTools> weak(this);
    std::atomic<bool>* stopFlag = &repairBatchStop_;
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(repairBatchFuture_);

    repairBatchFuture_ = QtConcurrent::run([weak, gen, validInputs, cleanRef, cleanOutDir,
                                            stopFlag, shuttingDown] {
        const QByteArray rUtf8 = cleanRef.toUtf8();
        int done = 0;
        for (const QString& inputPath : validInputs) {
            if (shuttingDown->load(std::memory_order_acquire) ||
                stopFlag->load(std::memory_order_acquire)) {
                break;
            }
            const QFileInfo srcInfo(inputPath);
            const QString srcExt = srcInfo.suffix().toLower();
            const QString targetExt = outputExtensionForRepair(srcExt, QString());
            const QString outPath = uniqueRepairedOutputPath(cleanOutDir, srcInfo, targetExt);

            char summaryBuf[512] = {};
            const QByteArray cUtf8 = inputPath.toUtf8();
            const QByteArray oUtf8 = outPath.toUtf8();
            const int rc = bb_repair_media_file(
                cUtf8.constData(),
                rUtf8.isEmpty() ? nullptr : rUtf8.constData(),
                oUtf8.constData(),
                summaryBuf, sizeof(summaryBuf));

            QVariantMap row;
            row.insert(QStringLiteral("inputPath"), inputPath);
            row.insert(QStringLiteral("fileName"), srcInfo.fileName());
            row.insert(QStringLiteral("outputPath"), rc == 0 ? outPath : QString());
            row.insert(QStringLiteral("inputBytes"), static_cast<qulonglong>(srcInfo.size()));

            if (rc == 0) {
                const QFileInfo outInfo(outPath);
                const QString outExt = outInfo.suffix().toLower();
                row.insert(QStringLiteral("status"), QStringLiteral("repaired"));
                row.insert(QStringLiteral("summary"),
                           summaryBuf[0] ? QString::fromUtf8(summaryBuf)
                                         : tr("Media file repaired successfully."));
                row.insert(QStringLiteral("outputBytes"), static_cast<qulonglong>(outInfo.size()));
                row.insert(QStringLiteral("isImage"), isPreviewableImageExt(outExt));
                row.insert(QStringLiteral("previewUrl"),
                           isPreviewableImageExt(outExt) ? QUrl::fromLocalFile(outPath).toString()
                                                         : QString());
            } else if (rc == 1) {
                row.insert(QStringLiteral("status"), QStringLiteral("intact"));
                row.insert(QStringLiteral("summary"),
                           summaryBuf[0] ? QString::fromUtf8(summaryBuf)
                                         : tr("File is already intact or no repairable defect was found."));
                row.insert(QStringLiteral("outputBytes"), static_cast<qulonglong>(0));
                row.insert(QStringLiteral("isImage"), false);
                row.insert(QStringLiteral("previewUrl"), QString());
            } else {
                const QString err = QString::fromUtf8(bb_last_error());
                row.insert(QStringLiteral("status"), QStringLiteral("failed"));
                row.insert(QStringLiteral("summary"),
                           err.isEmpty() ? tr("Media file repair failed.") : err);
                row.insert(QStringLiteral("outputBytes"), static_cast<qulonglong>(0));
                row.insert(QStringLiteral("isImage"), false);
                row.insert(QStringLiteral("previewUrl"), QString());
            }

            ++done;
            if (shuttingDown->load(std::memory_order_acquire)) break;
            QMetaObject::invokeMethod(weak, [weak, gen, row, done] {
                if (!weak || weak->shuttingDown_.load(std::memory_order_acquire) ||
                    gen != weak->repairBatchGeneration_) {
                    return;
                }
                weak->repairBatchResults_.append(row);
                weak->repairBatchDone_ = done;
                emit weak->mediaRepairBatchChanged();
            }, Qt::QueuedConnection);
        }

        if (!shuttingDown->load(std::memory_order_acquire)) {
            QMetaObject::invokeMethod(weak, [weak, gen] {
                if (!weak || weak->shuttingDown_.load(std::memory_order_acquire) ||
                    gen != weak->repairBatchGeneration_) {
                    return;
                }
                weak->repairBatchRunning_ = false;
                emit weak->mediaRepairBatchChanged();
            }, Qt::QueuedConnection);
        }
    });
}

void ExpertTools::stopMediaRepairBatch()
{
    repairBatchStop_.store(true, std::memory_order_release);
}

void ExpertTools::clearMediaRepairBatch()
{
    if (repairBatchRunning_) return;
    repairBatchResults_.clear();
    repairBatchDone_ = 0;
    repairBatchTotal_ = 0;
    emit mediaRepairBatchChanged();
}

void ExpertTools::openMediaPath(const QString& path)
{
    if (path.trimmed().isEmpty()) return;
    QDesktopServices::openUrl(QUrl::fromLocalFile(path.trimmed()));
}

void ExpertTools::revealMediaPath(const QString& path)
{
    if (path.trimmed().isEmpty()) return;
    const QFileInfo fi(path.trimmed());
    const QString folder = fi.isDir() ? fi.absoluteFilePath() : fi.absolutePath();
    if (!folder.isEmpty()) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(folder));
    }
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(hexPatchFuture_));
    auto* watcher = new QFutureWatcher<MediaRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<MediaRepairOutcome>::finished, this, [this, watcher, gen, undoBackupPath] {
        const MediaRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != hexPatchGeneration_) return;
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
    hexPatchFuture_ = QtConcurrent::run([srcU, structOffset, tplU, fldU, valU, undoU, fieldName, shuttingDown] {
        MediaRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        if (bb_patch_hex_template_field(srcU.constData(), static_cast<uint64_t>(structOffset),
                                        tplU.constData(), fldU.constData(), valU.constData(),
                                        undoU.constData()) != 0) {
            out.ok = false;
            const QString err = QString::fromUtf8(bb_last_error());
            out.message = err.isEmpty() ? tr("Could not patch hex template field.") : err;
        } else {
            out.ok = true;
            out.message = tr("Updated field '%1' at 0x%2 (undo backup saved).")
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(utilityFuture_));
    auto* watcher = new QFutureWatcher<PartRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<PartRepairOutcome>::finished, this, [this, watcher, gen] {
        const PartRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != utilityGeneration_) return;
        utilityBusy_ = false;
        mobileArtifactsJson_ = out.json;
        utilityError_ = out.error;
        emit utilityChanged();
    });
    utilityFuture_ = QtConcurrent::run([pathU, shuttingDown] {
        PartRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        std::vector<char> buf(512u * 1024u, 0);
        if (bb_extract_mobile_artifacts(pathU.constData(), buf.data(), buf.size()) != 0) {
            const QString err = QString::fromUtf8(bb_last_error());
            out.error = err.isEmpty() ? tr("Could not extract mobile artifacts.") : err;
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(utilityFuture_));
    auto* watcher = new QFutureWatcher<PartRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<PartRepairOutcome>::finished, this, [this, watcher, gen] {
        const PartRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != utilityGeneration_) return;
        utilityBusy_ = false;
        duplicatesJson_ = out.json;
        utilityError_ = out.error;
        emit utilityChanged();
    });
    utilityFuture_ = QtConcurrent::run([pathU, shuttingDown] {
        PartRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        std::vector<char> buf(512u * 1024u, 0);
        if (bb_find_duplicates(pathU.constData(), buf.data(), buf.size()) != 0) {
            const QString err = QString::fromUtf8(bb_last_error());
            out.error = err.isEmpty() ? tr("Could not scan folder for duplicate files.") : err;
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
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(QFuture<void>(utilityFuture_));
    auto* watcher = new QFutureWatcher<PartRepairOutcome>(this);
    connect(watcher, &QFutureWatcher<PartRepairOutcome>::finished, this, [this, watcher, gen] {
        const PartRepairOutcome out = watcher->result();
        watcher->deleteLater();
        if (shuttingDown_.load(std::memory_order_acquire) || gen != utilityGeneration_) return;
        utilityBusy_ = false;
        spaceJson_ = out.json;
        utilityError_ = out.error;
        emit utilityChanged();
    });
    utilityFuture_ = QtConcurrent::run([pathU, shuttingDown] {
        PartRepairOutcome out;
        if (shuttingDown->load(std::memory_order_acquire)) {
            return out;
        }
        std::vector<char> buf(512u * 1024u, 0);
        if (bb_analyze_folder_space(pathU.constData(), buf.data(), buf.size()) != 0) {
            const QString err = QString::fromUtf8(bb_last_error());
            out.error = err.isEmpty() ? tr("Could not analyze folder space.") : err;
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
    if (serviceBusy_) {
        return;
    }
    const int generation = ++serviceGeneration_;
    serviceBusy_ = true;
    vaultServiceStatus_ = install ? tr("Installing BytebackVaultService...")
                                  : tr("Removing BytebackVaultService...");
    emit vaultServiceChanged();

    const QString appDir = QCoreApplication::applicationDirPath();
    QPointer<ExpertTools> weakSelf(this);
    ExpertTools* rawSelf = this;
    std::atomic<bool>* shuttingDown = &shuttingDown_;
    retireFuture(serviceFuture_);
    serviceFuture_ = QtConcurrent::run([weakSelf, rawSelf, shuttingDown, appDir, install, generation] {
        if (shuttingDown->load(std::memory_order_acquire)) {
            return;
        }
        QString resultStatus;
        const QString agentExe = QDir(appDir).filePath(QStringLiteral("byteback-vault-agent.exe"));
        const std::wstring wRaw = QDir::toNativeSeparators(agentExe).toStdWString();
        const DWORD rawAttrs = GetFileAttributesW(wRaw.c_str());
        if (rawAttrs == INVALID_FILE_ATTRIBUTES || (rawAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            resultStatus = tr("Background vault agent executable (byteback-vault-agent.exe) was not found in the application directory.");
        } else {
            std::wstring launchExe = wRaw;
            bool securityOk = true;
            if (install && !validateProgramFilesAgent(agentExe, launchExe)) {
                securityOk = false;
                resultStatus = tr("Install Byteback into Program Files before registering the Windows background vault service. Running a LocalSystem service from a user-writable folder or symlink is not permitted.");
            }
            if (securityOk) {
                const HRESULT comHr = CoInitializeEx(
                    nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
                SHELLEXECUTEINFOW sei{};
                sei.cbSize = sizeof(sei);
                sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
                sei.hwnd = nullptr;
                sei.lpVerb = L"runas";
                sei.lpFile = launchExe.c_str();
                sei.lpParameters = install ? L"--install-service" : L"--uninstall-service";
                sei.nShow = SW_HIDE;
                if (!ShellExecuteExW(&sei)) {
                    const DWORD err = GetLastError();
                    if (err == ERROR_CANCELLED) {
                        resultStatus = tr("Administrator elevation was cancelled or denied.");
                    } else {
                        resultStatus = tr("Could not launch elevated vault agent (error %1).")
                                           .arg(static_cast<qulonglong>(err));
                    }
                } else if (sei.hProcess != nullptr) {
                    DWORD waitRc = WAIT_TIMEOUT;
                    for (int i = 0; i < 300; ++i) {
                        if (shuttingDown->load(std::memory_order_acquire)) {
                            break;
                        }
                        waitRc = WaitForSingleObject(sei.hProcess, 200);
                        if (waitRc != WAIT_TIMEOUT) {
                            break;
                        }
                    }
                    if (waitRc == WAIT_OBJECT_0) {
                        DWORD exitCode = 1;
                        if (GetExitCodeProcess(sei.hProcess, &exitCode) && exitCode == 0) {
                            resultStatus = install
                                ? tr("BytebackVaultService installed and started (Windows Session 0 Service).")
                                : tr("BytebackVaultService removed.");
                        } else {
                            resultStatus = install
                                ? tr("Failed to install BytebackVaultService (exit code %1).")
                                      .arg(static_cast<qulonglong>(exitCode))
                                : tr("Failed to remove BytebackVaultService (exit code %1).")
                                      .arg(static_cast<qulonglong>(exitCode));
                        }
                    } else if (!shuttingDown->load(std::memory_order_acquire)) {
                        resultStatus = install
                            ? tr("Timed out waiting for BytebackVaultService installation.")
                            : tr("Timed out waiting for BytebackVaultService removal.");
                    }
                    CloseHandle(sei.hProcess);
                } else {
                    resultStatus = install
                        ? tr("Requested elevated installation of BytebackVaultService (Windows Session 0 Service).")
                        : tr("Requested elevated removal of BytebackVaultService.");
                }
                if (SUCCEEDED(comHr)) {
                    CoUninitialize();
                }
            }
        }
        if (shuttingDown->load(std::memory_order_acquire)) {
            return;
        }
        QMetaObject::invokeMethod(rawSelf, [weakSelf, generation, resultStatus] {
            if (!weakSelf || weakSelf->shuttingDown_.load(std::memory_order_acquire)) {
                return;
            }
            if (generation != weakSelf->serviceGeneration_) {
                return;
            }
            weakSelf->serviceBusy_ = false;
            weakSelf->vaultServiceStatus_ = resultStatus;
            emit weakSelf->vaultServiceChanged();
        }, Qt::QueuedConnection);
    });
#else
    Q_UNUSED(install);
    vaultServiceStatus_ = tr("Windows System Service is only available on Windows.");
    emit vaultServiceChanged();
#endif
}
