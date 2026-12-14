#include "preview_provider.h"

#include "byteback_api.h"
#include "file_reader.h"
#include "pdf_preview.h"
#include "video_preview.h"

#include <QMetaObject>
#include <QPointer>
#include <QQuickImageResponse>
#include <QQuickTextureFactory>
#include <QThreadPool>

#include <algorithm>
#include <mutex>
#include <shared_mutex>

namespace byteback::shell {

namespace {

// Up to 32 MiB for full photo/HEIC/RAW previews (bb_read_preview requires >= 64 KiB).
constexpr uint32_t kPreviewCapBytes = 32 * 1024 * 1024;
// Grid thumbnails ask for 160 px; lightbox inspection asks for up to 2048 px.
constexpr int kDefaultEdge = 160;
constexpr int kMaxEdge = 2048;
const QString kNoPreview = QStringLiteral("No preview");

class PreviewResponse : public QQuickImageResponse
{
public:
    QQuickTextureFactory* textureFactory() const override
    {
        return image_.isNull() ? nullptr : QQuickTextureFactory::textureFactoryForImage(image_);
    }

    QString errorString() const override { return error_; }

    void complete(const QImage& image, const QString& error)
    {
        image_ = image;
        error_ = error;
        emit finished();
    }

private:
    QImage image_;
    QString error_;
};

// Written by a worker, then handed to the GUI thread. The response pointer is
// only read and written on the GUI thread.
struct PreviewJob {
    QPointer<PreviewResponse> response;
    QImage image;
    QString error;
};

} // namespace

PreviewRead readPreview(PreviewGate& gate, uint64_t fileId)
{
    PreviewRead read;
    std::shared_lock lock(gate.mutex);
    if (gate.session == nullptr) {
        return read;
    }
    QByteArray buffer(static_cast<qsizetype>(kPreviewCapBytes), Qt::Uninitialized);
    bb_preview_info info{};
    const int n = bb_read_preview(gate.session, fileId, reinterpret_cast<uint8_t*>(buffer.data()),
                                  kPreviewCapBytes, &info);
    if (n < 0) {
        return read;
    }
    buffer.truncate(n);
    read.ok = true;
    read.image = info.kind == BB_PREVIEW_IMAGE;
    read.bytes = std::move(buffer);
    read.mime = QString::fromUtf8(info.mime);
    read.note = QString::fromUtf8(info.note);
    return read;
}

PreviewImageProvider::PreviewImageProvider(std::shared_ptr<PreviewGate> gate, int mode)
    : gate_(std::move(gate))
    , cache_(std::make_shared<ThumbnailCache>())
    , completer_(new QObject(this))
    , mode_(mode)
{
    pool_.setMaxThreadCount(4);
}

QQuickImageResponse* PreviewImageProvider::requestImageResponse(const QString& id, const QSize& requestedSize)
{
    auto* response = new PreviewResponse();
    auto job = std::make_shared<PreviewJob>();
    job->response = response;

    bool idOk = false;
    const uint64_t fileId = id.section(QLatin1Char('/'), 0, 0).toULongLong(&idOk);
    bool pageOk = true;
    int page = 0;
    if (mode_ == 1) {
        page = id.section(QLatin1Char('/'), 1, 1).toInt(&pageOk);
    }
    bool sizeOk = true;
    uint64_t videoSize = 0;
    double seekFraction = 0.0;
    if (mode_ == 2) {
        videoSize = id.section(QLatin1Char('/'), 1, 1).toULongLong(&sizeOk);
        const QString seekSeg = id.section(QLatin1Char('/'), 2, 2);
        bool seekOk = false;
        const int seekPct = seekSeg.toInt(&seekOk);
        if (seekOk && seekPct > 0 && seekPct <= 95) {
            seekFraction = static_cast<double>(seekPct) / 100.0;
        }
    }
    const int requested = qMax(requestedSize.width(), requestedSize.height());
    const int maxEdge = requested > 0 ? qMin(requested, kMaxEdge) : kDefaultEdge;
    uint64_t sessionToken = 0;
    if (gate_) {
        std::shared_lock lock(gate_->mutex);
        sessionToken = gate_->sessionToken;
    }
    const QString key = QString::number(sessionToken) + QLatin1Char(':') + id +
                        QLatin1Char('@') + QString::number(maxEdge);

    // The job is moved into the queued call, so its last reference (and its
    // QPointer) is released on the GUI thread, never on a worker.
    pool_.start([job, key, fileId, idOk, page, pageOk, maxEdge, gate = gate_,
                 cache = cache_, completer = completer_, mode = mode_,
                 videoSize, sizeOk, seekFraction]() mutable {
        QImage image;
        if (!idOk || !pageOk || !sizeOk) {
            job->error = kNoPreview;
        } else if (!cache->get(key, image)) {
            if (mode == 1) {
                constexpr qsizetype kPdfCap = 16 * 1024 * 1024;
                const QByteArray pdf = readWholeFile(*gate, fileId, kPdfCap);
                if (!pdf.isEmpty()) {
                    image = renderPdfPage(pdf, page, maxEdge);
                }
            } else if (mode == 2) {
                // Lazy reads: the demuxer pulls only the ranges it touches.
                // The gate lock is taken per chunk so a session reset can
                // always squeeze in between reads.
                VideoReadFn readFn = [gate, fileId](uint64_t offset, uint32_t len,
                                                    uint8_t* outBuf) -> int64_t {
                    int64_t total = 0;
                    while (total < static_cast<int64_t>(len)) {
                        const uint32_t want = static_cast<uint32_t>(
                            (std::min)(static_cast<int64_t>(64 * 1024),
                                       static_cast<int64_t>(len) - total));
                        uint32_t got = 0;
                        int rc;
                        {
                            std::shared_lock lock(gate->mutex);
                            if (gate->session == nullptr) return total > 0 ? total : -1;
                            rc = bb_read_file_range(gate->session, fileId,
                                                    offset + static_cast<uint64_t>(total), want,
                                                    outBuf + total, &got);
                        }
                        if (rc < 0) return total > 0 ? total : -1;
                        if (got == 0) break;
                        total += got;
                    }
                    return total;
                };
                image = renderVideoFrame(readFn, videoSize, maxEdge, nullptr, seekFraction);
            } else {
                const PreviewRead read = readPreview(*gate, fileId);
                if (read.ok && read.image) {
                    image = decodeThumbnail(read.bytes, maxEdge);
                }
            }
            if (image.isNull()) {
                job->error = kNoPreview;
            } else {
                cache->put(key, image);
            }
        }
        job->image = image;
        QMetaObject::invokeMethod(completer, [job = std::move(job)] {
            if (job->response) {
                job->response->complete(job->image, job->error);
            }
        }, Qt::QueuedConnection);
    });
    return response;
}

} // namespace byteback::shell
