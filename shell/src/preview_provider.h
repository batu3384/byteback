#ifndef BYTEBACK_PREVIEW_PROVIDER_H
#define BYTEBACK_PREVIEW_PROVIDER_H

#include <QByteArray>
#include <QQuickAsyncImageProvider>
#include <QString>
#include <QThreadPool>

#include <cstdint>
#include <memory>

#include "preview_gate.h"
#include "thumbnail_decoder.h"

namespace byteback::shell {

struct PreviewRead {
    bool ok = false;
    bool image = false;
    QByteArray bytes;
    QString mime;
    QString note;
};

// Reads the preview prefix of one file through the facade. Safe off the GUI thread.
PreviewRead readPreview(PreviewGate& gate, uint64_t fileId);

// Probes clip duration in milliseconds through the preview gate, reusing the
// bounded video preview cache when available. Safe off the GUI thread.
int64_t queryVideoDurationMs(PreviewGate& gate, uint64_t fileId, uint64_t totalLen);

struct DecodedPreviewCache;

// Serves asynchronous thumbnails and lightbox previews off the GUI thread:
//   mode 0: image://preview/<fileId>/<generation>[/<token>]
//   mode 1: image://preview-pdf/<fileId>/<page>[/<token>]
//   mode 2: image://preview-video/<fileId>/<sizeBytes>/<seek>[/<token>]
//           where <seek> accepts 0..100 percent, 0..1000 permille (or pm<N>),
//           or exact milliseconds (ms<N> / <N>ms).
// All modes sharing the same PreviewGate share a thread-safe 64 MiB LRU
// QCache<QString, QImage> keyed by sessionToken + kind + fileId + param + edge.
class PreviewImageProvider : public QQuickAsyncImageProvider
{
public:
    explicit PreviewImageProvider(std::shared_ptr<PreviewGate> gate, int mode = 0);
    ~PreviewImageProvider() override;

    QQuickImageResponse* requestImageResponse(const QString& id, const QSize& requestedSize) override;

private:
    std::shared_ptr<PreviewGate> gate_;
    std::shared_ptr<DecodedPreviewCache> decodedCache_;
    QThreadPool pool_;
    QObject* completer_ = nullptr; // GUI-thread receiver of worker results
    int mode_ = 0; // 0 = image, 1 = pdf, 2 = video
};

} // namespace byteback::shell

#endif // BYTEBACK_PREVIEW_PROVIDER_H
