#include "video_preview.h"

#ifdef _WIN32

// Media Foundation ships inside Windows — extracting one frame costs no
// bundled codec. The byte stream is lazy: the MP4/MOV demuxer seeks freely
// and only the ranges it touches are pulled through the read callback.

#include <windows.h>
#include <objbase.h>

#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mferror.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")

namespace byteback::shell {

namespace {

constexpr int kDecodeTimeoutMs = 5000;

class LazyByteStream final : public IMFByteStream
{
public:
    LazyByteStream(VideoReadFn reader, uint64_t length)
        : reader_(std::move(reader)), length_(length)
    {
    }

    // IUnknown
    STDMETHODIMP QueryInterface(REFIID riid, void** out) override
    {
        if (riid == IID_IUnknown || riid == IID_IMFByteStream) {
            *out = static_cast<IMFByteStream*>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override { return ++refs_; }
    STDMETHODIMP_(ULONG) Release() override
    {
        const ULONG n = --refs_;
        if (n == 0) delete this;
        return n;
    }

    // IMFByteStream — read-only, synchronous, seekable.
    STDMETHODIMP GetCapabilities(DWORD* caps) override
    {
        *caps = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE;
        return S_OK;
    }
    STDMETHODIMP Read(BYTE* buf, ULONG len, ULONG* read) override
    {
        if (pos_ >= length_) {
            if (read) *read = 0;
            return S_OK;
        }
        const uint64_t remain = length_ - pos_;
        const uint32_t want = static_cast<uint32_t>((std::min)(remain, static_cast<uint64_t>(len)));
        const int64_t got = reader_(pos_, want, buf);
        if (got < 0) return E_FAIL;
        pos_ += static_cast<uint64_t>(got);
        if (read) *read = static_cast<ULONG>(got);
        return S_OK;
    }
    STDMETHODIMP Write(const BYTE*, ULONG, ULONG*) override { return E_NOTIMPL; }
    STDMETHODIMP Seek(MFBYTESTREAM_SEEK_ORIGIN origin, LONGLONG offset, DWORD, QWORD* cur) override
    {
        int64_t base = 0;
        if (origin == msoBegin) base = 0;
        else if (origin == msoCurrent) base = static_cast<int64_t>(pos_);
        else return E_INVALIDARG;
        int64_t next = base + offset;
        if (next < 0) next = 0;
        pos_ = static_cast<uint64_t>(next);
        if (cur) *cur = pos_;
        return S_OK;
    }
    STDMETHODIMP IsEndOfStream(BOOL* end) override
    {
        *end = pos_ >= length_ ? TRUE : FALSE;
        return S_OK;
    }
    STDMETHODIMP GetLength(QWORD* len) override
    {
        *len = length_;
        return S_OK;
    }
    STDMETHODIMP GetCurrentPosition(QWORD* pos) override
    {
        *pos = pos_;
        return S_OK;
    }
    STDMETHODIMP SetCurrentPosition(QWORD pos) override
    {
        pos_ = pos;
        return S_OK;
    }
    STDMETHODIMP SetLength(QWORD) override { return E_NOTIMPL; }
    STDMETHODIMP Flush() override { return S_OK; }
    STDMETHODIMP Close() override { return S_OK; }
    STDMETHODIMP BeginRead(BYTE*, ULONG, IMFAsyncCallback*, IUnknown*) override { return E_NOTIMPL; }
    STDMETHODIMP EndRead(IMFAsyncResult*, ULONG*) override { return E_NOTIMPL; }
    STDMETHODIMP BeginWrite(const BYTE*, ULONG, IMFAsyncCallback*, IUnknown*) override { return E_NOTIMPL; }
    STDMETHODIMP EndWrite(IMFAsyncResult*, ULONG*) override { return E_NOTIMPL; }

private:
    VideoReadFn reader_;
    uint64_t length_ = 0;
    uint64_t pos_ = 0;
    std::atomic<ULONG> refs_{1};
};

struct MfSession {
    MfSession()
    {
        coHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        needCoUninit = SUCCEEDED(coHr);
        if (SUCCEEDED(coHr) || coHr == RPC_E_CHANGED_MODE) {
            hr = MFStartup(MF_VERSION);
        }
    }
    ~MfSession()
    {
        if (SUCCEEDED(hr)) MFShutdown();
        if (needCoUninit) CoUninitialize();
    }
    HRESULT coHr = E_FAIL;
    bool needCoUninit = false;
    HRESULT hr = E_FAIL;
};

QImage decodeImpl(const VideoReadFn& readerFn, uint64_t totalLen, int maxEdge,
                  int64_t* durationMsOut, double seekFraction)
{
    MfSession mf;
    if (FAILED(mf.hr)) return {};

    auto* stream = new (std::nothrow) LazyByteStream(readerFn, totalLen);
    if (stream == nullptr) return {};

    IMFSourceReader* reader = nullptr;
    HRESULT hr = MFCreateSourceReaderFromByteStream(stream, nullptr, &reader);
    stream->Release();
    if (FAILED(hr) || reader == nullptr) return {};

    QImage out;
    do {
        // Video stream only; everything else deselected.
        for (DWORD i = 0; i < 32; ++i) {
            if (i == MF_SOURCE_READER_FIRST_VIDEO_STREAM) continue;
            reader->SetStreamSelection(i, FALSE);
        }
        reader->SetStreamSelection(MF_SOURCE_READER_FIRST_VIDEO_STREAM, TRUE);

        IMFMediaType* type = nullptr;
        if (SUCCEEDED(MFCreateMediaType(&type))) {
            type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32);
            hr = reader->SetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, nullptr, type);
            type->Release();
            if (FAILED(hr)) break;
        } else {
            break;
        }

        // Duration in 100 ns ticks, when the demuxer knows it.
        PROPVARIANT pv;
        PropVariantInit(&pv);
        uint64_t duration100ns = 0;
        if (SUCCEEDED(reader->GetPresentationAttribute(
                static_cast<DWORD>(MF_SOURCE_READER_MEDIASOURCE), MF_PD_DURATION, &pv))) {
            if (pv.vt == VT_UI8) {
                duration100ns = pv.uhVal.QuadPart;
                if (durationMsOut != nullptr) {
                    *durationMsOut = static_cast<int64_t>(duration100ns / 10000);
                }
            }
        }
        PropVariantClear(&pv);

        if (seekFraction > 0.0 && duration100ns > 0) {
            const double clamped = seekFraction > 0.95 ? 0.95 : seekFraction;
            PROPVARIANT posPv;
            PropVariantInit(&posPv);
            posPv.vt = VT_I8;
            posPv.hVal.QuadPart = static_cast<LONGLONG>(static_cast<double>(duration100ns) * clamped);
            reader->SetCurrentPosition(GUID_NULL, posPv);
            PropVariantClear(&posPv);
        }

        // Read samples until a decodable frame arrives; corrupt heads and
        // mpeg-ts style leaders can eat a few samples before keyframes.
        for (int attempt = 0; attempt < 64 && out.isNull(); ++attempt) {
            DWORD flags = 0;
            IMFSample* sample = nullptr;
            hr = reader->ReadSample(MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0,
                                    nullptr, &flags, nullptr, &sample);
            if (FAILED(hr) || sample == nullptr || (flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0) {
                if (sample) sample->Release();
                break;
            }
            IMFMediaBuffer* buffer = nullptr;
            if (SUCCEEDED(sample->ConvertToContiguousBuffer(&buffer)) && buffer != nullptr) {
                BYTE* data = nullptr;
                DWORD dataLen = 0;
                if (SUCCEEDED(buffer->Lock(&data, nullptr, &dataLen))) {
                    IMFMediaType* cur = nullptr;
                    UINT32 w = 0, h = 0;
                    INT32 defaultStride = 0;
                    bool haveStride = false;
                    if (SUCCEEDED(reader->GetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, &cur)) && cur != nullptr) {
                        MFGetAttributeSize(cur, MF_MT_FRAME_SIZE, &w, &h);
                        UINT32 rawStride = 0;
                        if (SUCCEEDED(cur->GetUINT32(MF_MT_DEFAULT_STRIDE, &rawStride))) {
                            defaultStride = static_cast<INT32>(rawStride);
                            haveStride = (defaultStride != 0);
                        }
                        cur->Release();
                    }
                    constexpr uint64_t kMaxVideoPixels = 64ull * 1024ull * 1024ull; // up to 8K
                    const uint64_t pixels = static_cast<uint64_t>(w) * static_cast<uint64_t>(h);
                    const uint64_t rowBytes = static_cast<uint64_t>(w) * 4ull;
                    const uint64_t absStride = haveStride ? static_cast<uint64_t>(std::llabs(static_cast<long long>(defaultStride))) : rowBytes;
                    const uint64_t needBytes = absStride * static_cast<uint64_t>(h);
                    if (w > 0 && h > 0 && w <= 16384 && h <= 16384 &&
                        pixels <= kMaxVideoPixels && absStride >= rowBytes &&
                        needBytes <= static_cast<uint64_t>(dataLen)) {
                        QImage img(static_cast<int>(w), static_cast<int>(h), QImage::Format_RGB32);
                        if (!img.isNull()) {
                            const bool bottomUp = haveStride ? (defaultStride < 0) : true;
                            for (UINT32 row = 0; row < h; ++row) {
                                const UINT32 dstRow = bottomUp ? (h - 1 - row) : row;
                                std::memcpy(img.scanLine(static_cast<int>(dstRow)),
                                            data + static_cast<size_t>(row) * static_cast<size_t>(absStride),
                                            static_cast<size_t>(rowBytes));
                            }
                            out = std::move(img);
                            if ((std::max)(out.width(), out.height()) > maxEdge) {
                                out = out.scaled(maxEdge, maxEdge, Qt::KeepAspectRatio, Qt::SmoothTransformation);
                            }
                        }
                    }
                    buffer->Unlock();
                }
                buffer->Release();
            }
            sample->Release();
        }
    } while (false);

    reader->Release();
    return out;
}

} // namespace

QImage renderVideoFrame(const VideoReadFn& reader, uint64_t totalLen, int maxEdge,
                        int64_t* durationMsOut, double seekFraction)
{
    if (durationMsOut) *durationMsOut = 0;
    if (!reader || totalLen == 0) return {};
    if (maxEdge <= 0) maxEdge = 1024;

    // Watchdog: decode on a joinable-or-detached thread. std::async is wrong
    // here — its future destructor blocks, so a wedged codec call would pin
    // the preview worker despite the timeout. On timeout the thread is
    // detached; Media Foundation calls unwind on their own eventually.
    struct DecodeState {
        std::mutex mutex;
        std::condition_variable cv;
        bool done = false;
        QImage image;
        int64_t durationMs = 0;
    };
    auto state = std::make_shared<DecodeState>();
    std::thread worker([state, reader, totalLen, maxEdge, seekFraction] {
        int64_t durationMs = 0;
        const QImage img = decodeImpl(reader, totalLen, maxEdge, &durationMs, seekFraction);
        {
            std::lock_guard lock(state->mutex);
            state->image = img;
            state->durationMs = durationMs;
            state->done = true;
        }
        state->cv.notify_one();
    });
    {
        std::unique_lock lock(state->mutex);
        if (state->cv.wait_for(lock, std::chrono::milliseconds(kDecodeTimeoutMs),
                               [&] { return state->done; })) {
            if (durationMsOut) *durationMsOut = state->durationMs;
            lock.unlock();
            worker.join();
            return state->image;
        }
    }
    worker.detach();
    return {};
}

} // namespace byteback::shell

#else // !_WIN32

namespace byteback::shell {

QImage renderVideoFrame(const VideoReadFn&, uint64_t, int, int64_t* durationMsOut, double)
{
    if (durationMsOut) *durationMsOut = 0;
    return {};
}

} // namespace byteback::shell

#endif
