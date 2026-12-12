#include "preview_provider.h"

#include "byteback_api.h"
#include "file_reader.h"
#include "pdf_preview.h"

#include <QMetaObject>
#include <QPointer>
#include <QQuickImageResponse>
#include <QQuickTextureFactory>
#include <QThreadPool>

#include <mutex>

namespace byteback::shell {

namespace {

// Up to 4 MiB for full photo/RAW thumbnail previews (bb_read_preview requires >= 64 KiB).
constexpr uint32_t kPreviewCapBytes = 4 * 1024 * 1024;
// Grid thumbnails ask for 160 px; the selection pane asks for up to 1024 px.
constexpr int kDefaultEdge = 160;
constexpr int kMaxEdge = 1024;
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

PreviewImageProvider::PreviewImageProvider(std::shared_ptr<PreviewGate> gate, bool pdfMode)
    : gate_(std::move(gate))
    , cache_(std::make_shared<ThumbnailCache>())
    , completer_(new QObject(this))
    , pdfMode_(pdfMode)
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
    if (pdfMode_) {
        page = id.section(QLatin1Char('/'), 1, 1).toInt(&pageOk);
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
                 cache = cache_, completer = completer_, pdfMode = pdfMode_]() mutable {
        QImage image;
        if (!idOk || !pageOk) {
            job->error = kNoPreview;
        } else if (!cache->get(key, image)) {
            if (pdfMode) {
                constexpr qsizetype kPdfCap = 16 * 1024 * 1024;
                const QByteArray pdf = readWholeFile(*gate, fileId, kPdfCap);
                if (!pdf.isEmpty()) {
                    image = renderPdfPage(pdf, page, maxEdge);
                }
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
