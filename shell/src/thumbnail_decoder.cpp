#include "thumbnail_decoder.h"

#include <QBuffer>
#include <QImageReader>
#include <QMutexLocker>
#include <QSize>

#ifdef _WIN32
#include <QThreadStorage>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincodec.h>
#include <objbase.h>
#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "ole32.lib")
#endif

namespace {

// 100 MP ceiling supports 24-60 MP DSLR/mirrorless photos (scaled on decode
// via setScaledSize) while still rejecting hostile gigapixel headers (e.g. 65536x65536).
constexpr qint64 kMaxPixels = 100LL * 1024 * 1024;
constexpr int kAllocationLimitMb = 128;

#ifdef _WIN32
// Per-worker-thread COM + IWICImagingFactory cache cleaned up cleanly when
// QThreadPool workers exit via QThreadStorage (avoids per-thumbnail CoInitializeEx
// and CoCreateInstance churn without touching DllMain/loader-lock teardown).
struct WicThreadContext {
    bool coInited = false;
    IWICImagingFactory* factory = nullptr;

    WicThreadContext()
    {
        const HRESULT coHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (SUCCEEDED(coHr)) {
            coInited = true;
        } else if (coHr != RPC_E_CHANGED_MODE) {
            return;
        }
        CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                         IID_PPV_ARGS(&factory));
    }

    ~WicThreadContext()
    {
        if (factory) {
            factory->Release();
            factory = nullptr;
        }
        if (coInited) {
            CoUninitialize();
            coInited = false;
        }
    }
};

IWICImagingFactory* threadWicFactory()
{
    static QThreadStorage<WicThreadContext*> storage;
    if (!storage.hasLocalData()) {
        storage.setLocalData(new WicThreadContext());
    }
    WicThreadContext* ctx = storage.localData();
    return ctx ? ctx->factory : nullptr;
}

// Windows Imaging Component (WIC) fallback for HEIC, AVIF, TIFF, and Camera RAW
// (DNG/CR2/CR3/NEF/ARW) whenever Qt's built-in image plugins cannot decode the stream.
QImage decodeWithWic(const QByteArray& bytes, int maxEdge)
{
    if (bytes.isEmpty() || maxEdge <= 0) {
        return {};
    }
    IWICImagingFactory* factory = threadWicFactory();
    if (!factory) {
        return {};
    }

    QImage result;
    IWICStream* stream = nullptr;
    IWICBitmapDecoder* decoder = nullptr;
    IWICBitmapFrameDecode* frame = nullptr;
    IWICBitmapScaler* scaler = nullptr;
    IWICBitmapFlipRotator* rotator = nullptr;
    IWICFormatConverter* converter = nullptr;
    IWICMetadataQueryReader* meta = nullptr;

    do {
        if (FAILED(factory->CreateStream(&stream)) || !stream) {
            break;
        }
        if (FAILED(stream->InitializeFromMemory(
                reinterpret_cast<BYTE*>(const_cast<char*>(bytes.constData())),
                static_cast<DWORD>(bytes.size())))) {
            break;
        }
        if (FAILED(factory->CreateDecoderFromStream(stream, nullptr,
                                                    WICDecodeMetadataCacheOnDemand, &decoder)) || !decoder) {
            break;
        }
        if (FAILED(decoder->GetFrame(0, &frame)) || !frame) {
            break;
        }
        UINT w = 0, h = 0;
        if (FAILED(frame->GetSize(&w, &h)) || w == 0 || h == 0) {
            break;
        }
        if (static_cast<qint64>(w) * static_cast<qint64>(h) > kMaxPixels) {
            break;
        }
        const double scale = qMin(1.0, static_cast<double>(maxEdge) / static_cast<double>(qMax(w, h)));
        const UINT dstW = static_cast<UINT>(qMax(1, qRound(static_cast<double>(w) * scale)));
        const UINT dstH = static_cast<UINT>(qMax(1, qRound(static_cast<double>(h) * scale)));

        IWICBitmapSource* source = frame;
        if (dstW < w || dstH < h) {
            if (FAILED(factory->CreateBitmapScaler(&scaler)) || !scaler ||
                FAILED(scaler->Initialize(frame, dstW, dstH, WICBitmapInterpolationModeFant))) {
                // Fail cleanly rather than allocating an unscaled 100 MP image buffer.
                break;
            }
            source = scaler;
        }
        // Apply EXIF Orientation tag (1..8) if present so portrait HEIC/RAW/TIFF photos render upright.
        if (SUCCEEDED(frame->GetMetadataQueryReader(&meta)) && meta) {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            if (SUCCEEDED(meta->GetMetadataByName(L"/app1/ifd/{ushort=274}", &pv)) &&
                (pv.vt == VT_UI2 || pv.vt == VT_UI4)) {
                const uint32_t orient = (pv.vt == VT_UI2) ? pv.uiVal : pv.ulVal;
                WICBitmapTransformOptions xform = WICBitmapTransformRotate0;
                switch (orient) {
                case 2: xform = WICBitmapTransformFlipHorizontal; break;
                case 3: xform = WICBitmapTransformRotate180; break;
                case 4: xform = WICBitmapTransformFlipVertical; break;
                case 5: xform = static_cast<WICBitmapTransformOptions>(WICBitmapTransformRotate90 | WICBitmapTransformFlipHorizontal); break;
                case 6: xform = WICBitmapTransformRotate90; break;
                case 7: xform = static_cast<WICBitmapTransformOptions>(WICBitmapTransformRotate270 | WICBitmapTransformFlipHorizontal); break;
                case 8: xform = WICBitmapTransformRotate270; break;
                default: break;
                }
                if (xform != WICBitmapTransformRotate0 &&
                    SUCCEEDED(factory->CreateBitmapFlipRotator(&rotator)) && rotator &&
                    SUCCEEDED(rotator->Initialize(source, xform))) {
                    source = rotator;
                }
            }
            PropVariantClear(&pv);
        }
        if (FAILED(factory->CreateFormatConverter(&converter)) || !converter) {
            break;
        }
        if (FAILED(converter->Initialize(source, GUID_WICPixelFormat32bppPBGRA,
                                         WICBitmapDitherTypeNone, nullptr, 0.0,
                                         WICBitmapPaletteTypeCustom))) {
            break;
        }
        UINT outW = 0, outH = 0;
        converter->GetSize(&outW, &outH);
        if (outW == 0 || outH == 0 || static_cast<qint64>(outW) * static_cast<qint64>(outH) > kMaxPixels) {
            break;
        }
        QImage img(static_cast<int>(outW), static_cast<int>(outH), QImage::Format_ARGB32_Premultiplied);
        if (img.isNull()) {
            break;
        }
        const UINT stride = static_cast<UINT>(img.bytesPerLine());
        const UINT bufSize = stride * outH;
        if (SUCCEEDED(converter->CopyPixels(nullptr, stride, bufSize, img.bits()))) {
            result = std::move(img);
        }
    } while (false);

    if (meta) meta->Release();
    if (converter) converter->Release();
    if (rotator) rotator->Release();
    if (scaler) scaler->Release();
    if (frame) frame->Release();
    if (decoder) decoder->Release();
    if (stream) stream->Release();
    return result;
}
#endif

} // namespace

QImage decodeThumbnail(const QByteArray& bytes, int maxEdge)
{
    if (bytes.isEmpty() || maxEdge <= 0) {
        return {};
    }
    QBuffer buffer;
    buffer.setData(bytes);
    if (!buffer.open(QIODevice::ReadOnly)) {
        return {};
    }
    QImageReader reader(&buffer);
    reader.setAutoTransform(true);
    reader.setAllocationLimit(kAllocationLimitMb);
    const QSize size = reader.size();
    if (size.isValid() && size.width() > 0 && size.height() > 0) {
        if (static_cast<qint64>(size.width()) * size.height() > kMaxPixels) {
            return {};
        }
        const double scale = qMin(1.0, static_cast<double>(maxEdge) / qMax(size.width(), size.height()));
        reader.setScaledSize(QSize(qMax(1, qRound(size.width() * scale)),
                                   qMax(1, qRound(size.height() * scale))));
        QImage img = reader.read();
        if (!img.isNull()) {
            return img;
        }
    }
#ifdef _WIN32
    return decodeWithWic(bytes, maxEdge);
#else
    return {};
#endif
}

bool ThumbnailCache::get(const QString& key, QImage& out)
{
    QMutexLocker lock(&mutex_);
    QImage* hit = cache_.object(key);
    if (hit == nullptr) {
        return false;
    }
    out = *hit;
    return true;
}

void ThumbnailCache::put(const QString& key, const QImage& image)
{
    QMutexLocker lock(&mutex_);
    const auto cost = static_cast<int>(qMax<qsizetype>(1, image.sizeInBytes() / 1024));
    cache_.insert(key, new QImage(image), cost);
}

int ThumbnailCache::count()
{
    QMutexLocker lock(&mutex_);
    return static_cast<int>(cache_.count());
}
