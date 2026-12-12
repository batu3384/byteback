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

// Serves image://preview/<fileId>/<generation>. Reads and decodes run on the
// global thread pool. Results are delivered on the GUI thread, and a response
// that was destroyed meanwhile is simply dropped.
class PreviewImageProvider : public QQuickAsyncImageProvider
{
public:
    explicit PreviewImageProvider(std::shared_ptr<PreviewGate> gate);

    QQuickImageResponse* requestImageResponse(const QString& id, const QSize& requestedSize) override;

private:
    std::shared_ptr<PreviewGate> gate_;
    std::shared_ptr<ThumbnailCache> cache_;
    QThreadPool pool_;
    QObject* completer_ = nullptr; // GUI-thread receiver of worker results
};

} // namespace byteback::shell

#endif // BYTEBACK_PREVIEW_PROVIDER_H
