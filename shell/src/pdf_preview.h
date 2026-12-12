#ifndef BYTEBACK_PDF_PREVIEW_H
#define BYTEBACK_PDF_PREVIEW_H

#include <QByteArray>
#include <QImage>

namespace byteback::shell {

// Renders one page of an in-memory PDF through Windows' built-in
// Windows.Data.Pdf WinRT API (no external DLLs). Runs synchronously; call
// from a worker thread. Input is capped at 16 MiB and the render is bounded
// by a 3-second wait inside. pageCountOut (when non-null) receives the
// document's page count even on success, so the UI can offer navigation.
// Returns a null image on encrypted, corrupt or oversized input.
QImage renderPdfPage(const QByteArray& pdfBytes, int pageIndex, int maxEdge,
                     int* pageCountOut = nullptr);

// Page count probe without rendering. 0 when unreadable.
int probePdfPageCount(const QByteArray& pdfBytes);

} // namespace byteback::shell

#endif // BYTEBACK_PDF_PREVIEW_H
