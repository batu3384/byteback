#include "pdf_preview.h"

#ifdef _WIN32

// Windows.Data.Pdf ships inside Windows 10/11 — rendering costs no bundled
// DLL. Everything here must stay on a worker thread: the WinRT async
// operations are synchronously waited, and the 3-second watchdog bounds a
// hostile document.

#include <windows.h>
#include <roapi.h>
#include <winrt/base.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Data.Pdf.h>
#include <winrt/Windows.Storage.Streams.h>
#include <robuffer.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <future>

namespace wrt = winrt::Windows;

namespace byteback::shell {

namespace {

constexpr qsizetype kMaxPdfBytes = 16 << 20;
constexpr int kRenderTimeoutMs = 3000;

// Scoped MTA initialization for the calling worker thread. Qt worker threads
// do not pre-initialize COM.
struct RoInit {
    RoInit() { hr = RoInitialize(RO_INIT_MULTITHREADED); }
    ~RoInit() { if (SUCCEEDED(hr)) RoUninitialize(); }
    HRESULT hr = E_FAIL;
};

QImage renderImpl(const QByteArray& pdfBytes, int pageIndex, int maxEdge, int* pageCountOut)
{
    RoInit ro;
    if (FAILED(ro.hr)) return {};

    try {
        wrt::Storage::Streams::InMemoryRandomAccessStream stream;
        {
            wrt::Storage::Streams::DataWriter writer(stream);
            writer.WriteBytes(std::vector<uint8_t>(pdfBytes.begin(), pdfBytes.end()));
            writer.StoreAsync().get();
            writer.DetachStream();
        }
        stream.Seek(0);

        wrt::Data::Pdf::PdfDocument doc = wrt::Data::Pdf::PdfDocument::LoadFromStreamAsync(stream).get();
        const uint32_t count = doc.PageCount();
        if (pageCountOut) *pageCountOut = static_cast<int>(count);
        if (pageIndex < 0 || static_cast<uint32_t>(pageIndex) >= count) return {};

        wrt::Data::Pdf::PdfPage page = doc.GetPage(static_cast<uint32_t>(pageIndex));
        wrt::Data::Pdf::PdfPageRenderOptions opts;
        const float scale = page.Size().Width > 0
                                ? static_cast<float>(maxEdge) / page.Size().Width
                                : 1.0f;
        opts.DestinationWidth(static_cast<uint32_t>(
            (std::max)(1.0f, page.Size().Width * (std::min)(scale, 8.0f))));
        opts.DestinationHeight(static_cast<uint32_t>(
            (std::max)(1.0f, page.Size().Height * (std::min)(scale, 8.0f))));

        wrt::Storage::Streams::InMemoryRandomAccessStream outStream;
        page.RenderToStreamAsync(outStream, opts).get();

        const uint64_t len = outStream.Size();
        if (len == 0 || len > (64u << 20)) return {};
        wrt::Storage::Streams::Buffer buffer(static_cast<uint32_t>(len));
        buffer.Length(0);
        outStream.ReadAsync(buffer, static_cast<uint32_t>(len), wrt::Storage::Streams::InputStreamOptions::None).get();
        const uint32_t got = buffer.Length();
        if (got == 0) return {};
        winrt::com_ptr<::Windows::Storage::Streams::IBufferByteAccess> access;
        if (FAILED(reinterpret_cast<IUnknown*>(winrt::get_abi(buffer))
                       ->QueryInterface(access.put()))) {
            return {};
        }
        uint8_t* bytes = nullptr;
        if (FAILED(access->Buffer(&bytes)) || bytes == nullptr) return {};
        // copy(): the WinRT buffer is unreferenced right after the return.
        return QImage::fromData(reinterpret_cast<const uchar*>(bytes),
                                static_cast<int>(got), "PNG").copy();
    } catch (...) {
        return {};
    }
}

} // namespace

QImage renderPdfPage(const QByteArray& pdfBytes, int pageIndex, int maxEdge,
                     int* pageCountOut)
{
    if (pageCountOut) *pageCountOut = 0;
    if (pdfBytes.size() < 8 || pdfBytes.size() > kMaxPdfBytes) return {};
    if (!pdfBytes.startsWith("%PDF-")) return {};
    if (maxEdge <= 0) maxEdge = 1024;

    // Watchdog: render on a nested task so a wedged WinRT call cannot pin the
    // preview pool forever. The abandoned task ends when the async op ends.
    auto task = std::async(std::launch::async, [&] {
        return renderImpl(pdfBytes, pageIndex, maxEdge, pageCountOut);
    });
    if (task.wait_for(std::chrono::milliseconds(kRenderTimeoutMs)) != std::future_status::ready) {
        return {};
    }
    return task.get();
}

int probePdfPageCount(const QByteArray& pdfBytes)
{
    if (pdfBytes.size() < 8 || pdfBytes.size() > kMaxPdfBytes) return 0;
    if (!pdfBytes.startsWith("%PDF-")) return 0;
    RoInit ro;
    if (FAILED(ro.hr)) return 0;
    try {
        wrt::Storage::Streams::InMemoryRandomAccessStream stream;
        {
            wrt::Storage::Streams::DataWriter writer(stream);
            writer.WriteBytes(std::vector<uint8_t>(pdfBytes.begin(), pdfBytes.end()));
            writer.StoreAsync().get();
            writer.DetachStream();
        }
        stream.Seek(0);
        wrt::Data::Pdf::PdfDocument doc = wrt::Data::Pdf::PdfDocument::LoadFromStreamAsync(stream).get();
        return static_cast<int>(doc.PageCount());
    } catch (...) {
        return 0;
    }
}

} // namespace byteback::shell

#else // !_WIN32

namespace byteback::shell {

QImage renderPdfPage(const QByteArray&, int, int, int* pageCountOut)
{
    if (pageCountOut) *pageCountOut = 0;
    return {};
}

int probePdfPageCount(const QByteArray&) { return 0; }

} // namespace byteback::shell

#endif
