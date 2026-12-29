#include "preview_provider.h"

#include "byteback_api.h"
#include "file_reader.h"
#include "pdf_preview.h"
#include "video_preview.h"

#include <QCache>
#include <QMetaObject>
#include <QMutex>
#include <QMutexLocker>
#include <QPointer>
#include <QQuickImageResponse>
#include <QQuickTextureFactory>
#include <QThreadPool>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <utility>
#include <vector>

namespace byteback::shell {

struct DecodedPreviewCache {
    static constexpr int kBudgetKilobytes = 64 * 1024;          // 64 MiB decoded thumbnails
    static constexpr int kPdfBytesBudgetKilobytes = 16 * 1024;  // 16 MiB raw PDF buffer cache

    bool get(uint64_t sessionToken, const QString& key, QImage& out,
             bool* sessionChangedOut = nullptr)
    {
        QMutexLocker lock(&mutex_);
        if (sessionToken < lastSessionToken_) {
            if (sessionChangedOut) *sessionChangedOut = false;
            return false;
        }
        const bool changed = syncSessionLocked(sessionToken);
        if (sessionChangedOut) *sessionChangedOut = changed;
        QImage* hit = imageCache_.object(key);
        if (hit == nullptr) {
            return false;
        }
        out = *hit;
        return true;
    }

    void put(uint64_t sessionToken, const QString& key, const QImage& image)
    {
        if (image.isNull()) {
            return;
        }
        QMutexLocker lock(&mutex_);
        if (sessionToken < lastSessionToken_) {
            return;
        }
        syncSessionLocked(sessionToken);
        const int cost = static_cast<int>(std::max<qsizetype>(1, image.sizeInBytes() / 1024));
        imageCache_.insert(key, new QImage(image), cost);
    }

    bool getPdfBytes(uint64_t sessionToken, uint64_t fileId, QByteArray& out)
    {
        QMutexLocker lock(&mutex_);
        if (sessionToken < lastSessionToken_) {
            return false;
        }
        syncSessionLocked(sessionToken);
        QByteArray* hit = pdfBytesCache_.object(fileId);
        if (hit == nullptr) {
            return false;
        }
        out = *hit;
        return true;
    }

    void putPdfBytes(uint64_t sessionToken, uint64_t fileId, const QByteArray& bytes)
    {
        if (bytes.isEmpty()) {
            return;
        }
        QMutexLocker lock(&mutex_);
        if (sessionToken < lastSessionToken_) {
            return;
        }
        syncSessionLocked(sessionToken);
        const int cost = static_cast<int>(std::max<qsizetype>(1, bytes.size() / 1024));
        if (cost <= kPdfBytesBudgetKilobytes) {
            pdfBytesCache_.insert(fileId, new QByteArray(bytes), cost);
        }
    }

private:
    bool syncSessionLocked(uint64_t sessionToken)
    {
        if (sessionToken > lastSessionToken_) {
            imageCache_.clear();
            pdfBytesCache_.clear();
            lastSessionToken_ = sessionToken;
            return true;
        }
        return false;
    }

    QMutex mutex_;
    uint64_t lastSessionToken_ = 0;
    QCache<QString, QImage> imageCache_{kBudgetKilobytes};
    QCache<uint64_t, QByteArray> pdfBytesCache_{kPdfBytesBudgetKilobytes};
};

namespace {

// Up to 32 MiB for full photo/HEIC/RAW previews (bb_read_preview requires >= 64 KiB).
constexpr uint32_t kPreviewCapBytes = 32u * 1024u * 1024u;
// Grid thumbnails ask for 160 px; lightbox inspection asks for up to 2048 px.
constexpr int kDefaultEdge = 160;
constexpr int kMaxEdge = 2048;
const QString kNoPreview = QStringLiteral("No preview");

// Share a single 64 MiB LRU decoded thumbnail cache across all provider modes
// (image, pdf, video) attached to the same PreviewGate, while isolating
// distinct gates and releasing memory automatically when providers destruct.
std::shared_ptr<DecodedPreviewCache> cacheForGate(const PreviewGate* gate)
{
    static std::mutex regMutex;
    static std::unordered_map<const PreviewGate*, std::weak_ptr<DecodedPreviewCache>> registry;

    std::lock_guard<std::mutex> lock(regMutex);
    for (auto it = registry.begin(); it != registry.end(); ) {
        if (it->second.expired()) {
            it = registry.erase(it);
        } else {
            ++it;
        }
    }
    if (gate != nullptr) {
        const auto it = registry.find(gate);
        if (it != registry.end()) {
            if (auto existing = it->second.lock()) {
                return existing;
            }
        }
    }
    auto created = std::make_shared<DecodedPreviewCache>();
    if (gate != nullptr) {
        registry[gate] = created;
    }
    return created;
}

class PreviewResponse : public QQuickImageResponse
{
public:
    explicit PreviewResponse(std::shared_ptr<std::atomic<bool>> cancelled)
        : cancelled_(std::move(cancelled))
    {
    }

    ~PreviewResponse() override
    {
        if (cancelled_) {
            cancelled_->store(true, std::memory_order_relaxed);
        }
    }

    QQuickTextureFactory* textureFactory() const override
    {
        return image_.isNull() ? nullptr : QQuickTextureFactory::textureFactoryForImage(image_);
    }

    QString errorString() const override { return error_; }

    void cancel() override
    {
        if (cancelled_) {
            cancelled_->store(true, std::memory_order_relaxed);
        }
    }

    void complete(const QImage& image, const QString& error)
    {
        image_ = image;
        error_ = error;
        emit finished();
    }

private:
    std::shared_ptr<std::atomic<bool>> cancelled_;
    QImage image_;
    QString error_;
};

// Written by a worker, then handed to the GUI thread. The response pointer is
// only read and written on the GUI thread.
struct PreviewJob {
    QPointer<PreviewResponse> response;
    std::shared_ptr<std::atomic<bool>> cancelled = std::make_shared<std::atomic<bool>>(false);
    QImage image;
    QString error;
};

struct VideoSeekSpec {
    double fraction = 0.0;
    int64_t seekMs = -1;
    int permille = 0;
};

// Parses video seek segments cleanly across three formats:
//   - "ms<N>" / "<N>ms" -> exact millisecond timestamp
//   - "pm<N>" / "<N>pm" -> 0..1000 permille
//   - plain number: 0..100 treated as percent (e.g. "10" for 10% Grid thumbnail,
//     "25"/"50"/"75" for scrubber), 101..1000 treated as permille.
VideoSeekSpec parseVideoSeek(const QString& rawSeg)
{
    VideoSeekSpec spec;
    const QString seg = rawSeg.trimmed().toLower();
    if (seg.isEmpty()) {
        return spec;
    }
    if (seg.startsWith(QLatin1String("ms")) || seg.endsWith(QLatin1String("ms"))) {
        const QString num = seg.startsWith(QLatin1String("ms"))
            ? seg.mid(2)
            : seg.left(seg.size() - 2);
        bool ok = false;
        const qint64 ms = num.toLongLong(&ok);
        if (ok && ms >= 0) {
            spec.seekMs = static_cast<int64_t>(ms);
        }
        return spec;
    }
    if (seg.startsWith(QLatin1String("pm")) || seg.endsWith(QLatin1String("pm"))) {
        const QString num = seg.startsWith(QLatin1String("pm"))
            ? seg.mid(2)
            : seg.left(seg.size() - 2);
        bool ok = false;
        const int pm = num.toInt(&ok);
        if (ok && pm > 0) {
            spec.permille = std::clamp(pm, 0, 995);
            spec.fraction = static_cast<double>(spec.permille) / 1000.0;
        }
        return spec;
    }
    bool ok = false;
    const double val = seg.toDouble(&ok);
    if (!ok || !std::isfinite(val) || val <= 0.0) {
        return spec;
    }
    if (val <= 100.0) {
        const double clamped = std::min<double>(val, 99.5);
        spec.fraction = clamped / 100.0;
        spec.permille = static_cast<int>(qRound(spec.fraction * 1000.0));
    } else {
        const double clamped = std::min<double>(val, 995.0);
        spec.fraction = clamped / 1000.0;
        spec.permille = static_cast<int>(qRound(clamped));
    }
    return spec;
}

int64_t readRangeFromGate(PreviewGate& gate, uint64_t fileId, uint64_t offset,
                          uint32_t len, uint8_t* outBuf)
{
    int64_t total = 0;
    while (total < static_cast<int64_t>(len)) {
        const uint32_t want = static_cast<uint32_t>(
            std::min<int64_t>(static_cast<int64_t>(64 * 1024),
                              static_cast<int64_t>(len) - total));
        uint32_t got = 0;
        int rc = -1;
        {
            std::shared_lock<std::shared_mutex> lock(gate.mutex);
            if (gate.session == nullptr) {
                return total > 0 ? total : -1;
            }
            rc = bb_read_file_range(gate.session, fileId,
                                    offset + static_cast<uint64_t>(total), want,
                                    outBuf + total, &got);
        }
        if (rc < 0) return total > 0 ? total : -1;
        if (got == 0) break;
        total += static_cast<int64_t>(got);
    }
    return total;
}

} // namespace

PreviewRead readPreview(PreviewGate& gate, uint64_t fileId)
{
    PreviewRead read;
    std::shared_lock<std::shared_mutex> lock(gate.mutex);
    if (gate.session == nullptr) {
        return read;
    }
    // Reuse a per-thread virtual buffer to avoid 32 MiB VirtualAlloc/VirtualFree
    // churn on every thumbnail; copy only the n bytes returned into QByteArray.
    thread_local std::vector<uint8_t> tlsScratch;
    if (tlsScratch.size() < kPreviewCapBytes) {
        tlsScratch.resize(kPreviewCapBytes);
    }
    bb_preview_info info{};
    const int n = bb_read_preview(gate.session, fileId, tlsScratch.data(),
                                  kPreviewCapBytes, &info);
    if (n < 0) {
        return read;
    }
    read.ok = true;
    read.image = info.kind == BB_PREVIEW_IMAGE;
    if (n > 0) {
        read.bytes = QByteArray(reinterpret_cast<const char*>(tlsScratch.data()),
                                static_cast<qsizetype>(n));
    }
    // Release physical RSS if a single huge RAW/HEIC image dirtied >4 MiB.
    if (n > 4 * 1024 * 1024) {
        std::vector<uint8_t>().swap(tlsScratch);
    }
    read.mime = QString::fromUtf8(info.mime);
    read.note = QString::fromUtf8(info.note);
    return read;
}

int64_t queryVideoDurationMs(PreviewGate& gate, uint64_t fileId, uint64_t totalLen)
{
    if (fileId == 0 || totalLen == 0) {
        return 0;
    }
    uint64_t sessionToken = 0;
    {
        std::shared_lock<std::shared_mutex> lock(gate.mutex);
        if (gate.session == nullptr) {
            return 0;
        }
        sessionToken = gate.sessionToken;
    }
    VideoReadFn readFn = [&gate, fileId](uint64_t offset, uint32_t len, uint8_t* outBuf) -> int64_t {
        return readRangeFromGate(gate, fileId, offset, len, outBuf);
    };
    return extractVideoDurationMs(readFn, totalLen, sessionToken, fileId);
}

PreviewImageProvider::PreviewImageProvider(std::shared_ptr<PreviewGate> gate, int mode)
    : gate_(std::move(gate))
    , decodedCache_(cacheForGate(gate_.get()))
    , completer_(new QObject(this))
    , mode_(mode)
{
    pool_.setMaxThreadCount(4);
}

PreviewImageProvider::~PreviewImageProvider()
{
    pool_.clear();
    pool_.waitForDone();
}

QQuickImageResponse* PreviewImageProvider::requestImageResponse(const QString& id, const QSize& requestedSize)
{
    auto job = std::make_shared<PreviewJob>();
    auto* response = new PreviewResponse(job->cancelled);
    job->response = response;

    bool idOk = false;
    const uint64_t fileId = id.section(QLatin1Char('/'), 0, 0).toULongLong(&idOk);

    bool pageOk = true;
    int page = 0;
    if (mode_ == 1) {
        const QString pageSeg = id.section(QLatin1Char('/'), 1, 1);
        if (pageSeg.isEmpty()) {
            page = 0;
            pageOk = true;
        } else {
            page = pageSeg.toInt(&pageOk);
            if (page < 0) {
                pageOk = false;
            }
        }
    }

    bool sizeOk = true;
    uint64_t videoSize = 0;
    VideoSeekSpec seekSpec;
    if (mode_ == 2) {
        videoSize = id.section(QLatin1Char('/'), 1, 1).toULongLong(&sizeOk);
        if (videoSize == 0) {
            sizeOk = false;
        }
        seekSpec = parseVideoSeek(id.section(QLatin1Char('/'), 2, 2));
    }

    const int requested = std::max<int>(requestedSize.width(), requestedSize.height());
    const int maxEdge = requested > 0 ? std::min<int>(requested, kMaxEdge) : kDefaultEdge;

    uint64_t sessionToken = 0;
    if (gate_) {
        std::shared_lock<std::shared_mutex> lock(gate_->mutex);
        sessionToken = gate_->sessionToken;
    }

    QString kind;
    QString param;
    if (mode_ == 1) {
        kind = QStringLiteral("pdf");
        param = QString::number(page);
    } else if (mode_ == 2) {
        kind = QStringLiteral("vid");
        param = seekSpec.seekMs >= 0
            ? QStringLiteral("%1:ms%2").arg(videoSize).arg(seekSpec.seekMs)
            : QStringLiteral("%1:pm%2").arg(videoSize).arg(seekSpec.permille);
    } else {
        kind = QStringLiteral("img");
        const QString genSeg = id.section(QLatin1Char('/'), 1, 1);
        param = genSeg.isEmpty() ? QStringLiteral("0") : genSeg;
    }

    const QString key = QStringLiteral("%1:%2:%3:%4@%5")
                            .arg(sessionToken)
                            .arg(kind)
                            .arg(fileId)
                            .arg(param)
                            .arg(maxEdge);

    // Reject malformed URLs immediately without consuming a worker thread.
    if (!idOk || !pageOk || !sizeOk || !gate_) {
        job->error = kNoPreview;
        QMetaObject::invokeMethod(completer_, [job = std::move(job)] {
            if (job->response) {
                job->response->complete(job->image, job->error);
            }
        }, Qt::QueuedConnection);
        return response;
    }

    // Fast path: serve LRU thumbnail cache hits directly without waiting behind
    // slow worker-thread PDF/video decodes.
    QImage cachedImage;
    bool sessionChanged = false;
    const bool hit = decodedCache_->get(sessionToken, key, cachedImage, &sessionChanged);
    if (sessionChanged) {
        purgeVideoPreviewCache(sessionToken);
    }
    if (hit && !cachedImage.isNull()) {
        job->image = std::move(cachedImage);
        QMetaObject::invokeMethod(completer_, [job = std::move(job)] {
            if (job->response) {
                job->response->complete(job->image, job->error);
            }
        }, Qt::QueuedConnection);
        return response;
    }

    // The job is moved into the queued call, so its last reference (and its
    // QPointer) is released on the GUI thread, never on a worker.
    pool_.start([job, key, sessionToken, fileId, page, maxEdge, gate = gate_,
                 cache = decodedCache_, completer = completer_, mode = mode_,
                 videoSize, seekSpec]() mutable {
        if (job->cancelled->load(std::memory_order_relaxed)) {
            QMetaObject::invokeMethod(completer, [job = std::move(job)] {
                if (job->response) {
                    job->response->complete(job->image, job->error);
                }
            }, Qt::QueuedConnection);
            return;
        }

        QImage image;
        if (!cache->get(sessionToken, key, image)) {
            if (mode == 1) {
                constexpr qsizetype kPdfCap = 16 * 1024 * 1024;
                QByteArray pdf;
                if (!cache->getPdfBytes(sessionToken, fileId, pdf)) {
                    pdf = readWholeFile(*gate, fileId, kPdfCap);
                    if (!pdf.isEmpty()) {
                        cache->putPdfBytes(sessionToken, fileId, pdf);
                    }
                }
                if (!pdf.isEmpty()) {
                    image = renderPdfPage(pdf, page, maxEdge);
                    if (!image.isNull() &&
                        std::max<int>(image.width(), image.height()) > maxEdge) {
                        image = image.scaled(maxEdge, maxEdge, Qt::KeepAspectRatio,
                                             Qt::SmoothTransformation);
                    }
                }
            } else if (mode == 2) {
                // Lazy chunk reads backed by the bounded LRU video preview cache:
                // small/medium clips extract once to a temp file and scrub in ~15 ms;
                // multi-GiB clips cache hot demuxer index chunks in memory.
                VideoReadFn readFn = [gate, fileId](uint64_t offset, uint32_t len,
                                                    uint8_t* outBuf) -> int64_t {
                    return readRangeFromGate(*gate, fileId, offset, len, outBuf);
                };
                image = renderCachedVideoFrame(sessionToken, fileId, readFn, videoSize, maxEdge,
                                               seekSpec.fraction, seekSpec.seekMs, nullptr);
            } else {
                const PreviewRead read = readPreview(*gate, fileId);
                if (read.ok && read.image) {
                    image = decodeThumbnail(read.bytes, maxEdge);
                }
            }
            if (image.isNull()) {
                job->error = kNoPreview;
            } else {
                cache->put(sessionToken, key, image);
            }
        }
        job->image = std::move(image);
        QMetaObject::invokeMethod(completer, [job = std::move(job)] {
            if (job->response) {
                job->response->complete(job->image, job->error);
            }
        }, Qt::QueuedConnection);
    });
    return response;
}

} // namespace byteback::shell
