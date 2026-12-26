#include "video_preview.h"

#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QString>
#include <QTemporaryDir>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef _WIN32

// Media Foundation ships inside Windows — extracting one frame costs no
// bundled codec. The byte stream is lazy: the MP4/MOV demuxer seeks freely
// and only the ranges it touches are pulled through the read callback.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objbase.h>

#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mferror.h>

#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")

#endif // _WIN32

namespace byteback::shell {

namespace {

constexpr uint64_t kMaxTempExtractBytes = 32ull * 1024ull * 1024ull; // 32 MiB
constexpr size_t kMaxCachedVideos = 3;
constexpr uint32_t kCacheBlockBytes = 64u * 1024u; // 64 KiB
constexpr size_t kMaxSparseBlocksPerVideo = 256;   // 16 MiB cap for >32 MiB clips

struct CachedVideoSource {
    uint64_t sessionToken = 0;
    uint64_t fileId = 0;
    uint64_t totalLen = 0;
    uint64_t lastUsedSeq = 0;

    // Keeps the shared temp directory alive until every CachedVideoSource
    // referencing a temp file inside it has been destroyed.
    std::shared_ptr<QTemporaryDir> tempDir;

    // Full-file extraction state (used when totalLen <= kMaxTempExtractBytes).
    std::mutex extractMutex;
    bool extractionAttempted = false;
    bool extractedOk = false;
    QString tempFilePath;
    uint64_t extractedLen = 0;

    // Sparse 64 KiB block cache for multi-GiB videos (> kMaxTempExtractBytes)
    // or fallback when temp extraction is unavailable.
    std::mutex blockMutex;
    std::unordered_map<uint64_t, QByteArray> blocks;
    std::vector<uint64_t> blockOrder;

    // Cached clip duration in milliseconds (-1 = not probed yet).
    std::atomic<int64_t> cachedDurationMs{-1};

    ~CachedVideoSource()
    {
        if (!tempFilePath.isEmpty()) {
            QFile::remove(tempFilePath);
        }
    }
};

// Member declaration order is load-bearing on Windows: `file` MUST be declared
// after `source` so `~QFile()` closes the OS file handle BEFORE `~shared_ptr`
// can run `~CachedVideoSource()` and unlink `tempFilePath`.
struct TempFileReaderState {
    std::shared_ptr<CachedVideoSource> source;
    QFile file;
    std::mutex ioMutex;
    uint64_t length = 0;
};

class VideoSourceCache
{
public:
    std::shared_ptr<CachedVideoSource> acquire(uint64_t sessionToken, uint64_t fileId,
                                               uint64_t totalLen)
    {
        std::vector<std::shared_ptr<CachedVideoSource>> toRelease;
        std::shared_ptr<CachedVideoSource> result;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!tempDir_ || !tempDir_->isValid()) {
                tempDir_ = std::make_shared<QTemporaryDir>(
                    QDir::tempPath() + QStringLiteral("/byteback-vprev-XXXXXX"));
            }
            if (sessionToken < maxSessionToken_) {
                // Stale request from an older session: return an isolated
                // non-cached entry without disturbing the active session cache.
                auto isolated = std::make_shared<CachedVideoSource>();
                isolated->sessionToken = sessionToken;
                isolated->fileId = fileId;
                isolated->totalLen = totalLen;
                isolated->lastUsedSeq = ++seq_;
                isolated->tempDir = tempDir_;
                return isolated;
            }
            if (sessionToken > maxSessionToken_) {
                maxSessionToken_ = sessionToken;
            }
            // Automatically purge entries belonging to any previous session.
            for (auto it = entries_.begin(); it != entries_.end(); ) {
                if ((*it)->sessionToken != sessionToken ||
                    ((*it)->fileId == fileId && (*it)->totalLen != totalLen)) {
                    toRelease.push_back(std::move(*it));
                    it = entries_.erase(it);
                } else {
                    ++it;
                }
            }
            for (auto& e : entries_) {
                if (e->sessionToken == sessionToken && e->fileId == fileId &&
                    e->totalLen == totalLen) {
                    e->lastUsedSeq = ++seq_;
                    result = e;
                    break;
                }
            }
            if (!result) {
                while (entries_.size() >= kMaxCachedVideos) {
                    auto victim = std::min_element(
                        entries_.begin(), entries_.end(),
                        [](const auto& a, const auto& b) {
                            return a->lastUsedSeq < b->lastUsedSeq;
                        });
                    toRelease.push_back(std::move(*victim));
                    entries_.erase(victim);
                }
                auto created = std::make_shared<CachedVideoSource>();
                created->sessionToken = sessionToken;
                created->fileId = fileId;
                created->totalLen = totalLen;
                created->lastUsedSeq = ++seq_;
                created->tempDir = tempDir_;
                entries_.push_back(created);
                result = std::move(created);
            }
        }
        // `toRelease` destroys evicted entries outside `mutex_`.
        return result;
    }

    int64_t findCachedDuration(uint64_t sessionToken, uint64_t fileId)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& e : entries_) {
            if (e->sessionToken == sessionToken && e->fileId == fileId) {
                return e->cachedDurationMs.load(std::memory_order_relaxed);
            }
        }
        return -1;
    }

    void purge(uint64_t keepSessionToken)
    {
        std::vector<std::shared_ptr<CachedVideoSource>> toRelease;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (keepSessionToken == 0) {
                toRelease.swap(entries_);
                maxSessionToken_ = 0;
            } else {
                if (keepSessionToken > maxSessionToken_) {
                    maxSessionToken_ = keepSessionToken;
                }
                for (auto it = entries_.begin(); it != entries_.end(); ) {
                    if ((*it)->sessionToken != keepSessionToken) {
                        toRelease.push_back(std::move(*it));
                        it = entries_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        }
    }

    ~VideoSourceCache()
    {
        purge(0);
    }

private:
    std::mutex mutex_;
    std::shared_ptr<QTemporaryDir> tempDir_;
    std::vector<std::shared_ptr<CachedVideoSource>> entries_;
    uint64_t seq_ = 0;
    uint64_t maxSessionToken_ = 0;
};

VideoSourceCache& videoSourceCache()
{
    static VideoSourceCache instance;
    return instance;
}

#ifdef _WIN32

bool ensureExtractedToTemp(const std::shared_ptr<CachedVideoSource>& src, const VideoReadFn& reader)
{
    std::lock_guard<std::mutex> lock(src->extractMutex);
    if (src->extractionAttempted) {
        return src->extractedOk;
    }
    src->extractionAttempted = true;
    if (!src->tempDir || !src->tempDir->isValid() || src->totalLen == 0 ||
        src->totalLen > kMaxTempExtractBytes) {
        return false;
    }

    const QString path = src->tempDir->filePath(
        QStringLiteral("v_%1_%2_%3.bin")
            .arg(src->sessionToken)
            .arg(src->fileId)
            .arg(src->lastUsedSeq));
    QFile out(path);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }

    std::vector<uint8_t> chunk(kCacheBlockBytes);
    uint64_t offset = 0;
    bool readError = false;
    while (offset < src->totalLen) {
        const uint32_t want = static_cast<uint32_t>(
            std::min<uint64_t>(kCacheBlockBytes, src->totalLen - offset));
        const int64_t got = reader(offset, want, chunk.data());
        if (got < 0) {
            readError = true;
            break;
        }
        if (got == 0) {
            break;
        }
        const qint64 written = out.write(reinterpret_cast<const char*>(chunk.data()),
                                         static_cast<qint64>(got));
        if (written != got) {
            readError = true;
            break;
        }
        offset += static_cast<uint64_t>(got);
    }
    out.flush();
    out.close();

    if (readError || offset == 0) {
        QFile::remove(path);
        return false;
    }
    src->tempFilePath = path;
    src->extractedLen = offset;
    src->extractedOk = true;
    return true;
}

VideoReadFn makeTempFileReader(const std::shared_ptr<CachedVideoSource>& src)
{
    auto state = std::make_shared<TempFileReaderState>();
    state->source = src;
    state->length = src->extractedLen;
    state->file.setFileName(src->tempFilePath);
    if (!state->file.open(QIODevice::ReadOnly)) {
        return {};
    }
    return [state](uint64_t offset, uint32_t len, uint8_t* outBuf) -> int64_t {
        if (offset >= state->length || len == 0) {
            return 0;
        }
        std::lock_guard<std::mutex> lock(state->ioMutex);
        if (!state->file.seek(static_cast<qint64>(offset))) {
            return -1;
        }
        const qint64 want = static_cast<qint64>(
            std::min<uint64_t>(static_cast<uint64_t>(len), state->length - offset));
        const qint64 got = state->file.read(reinterpret_cast<char*>(outBuf), want);
        return got < 0 ? -1 : static_cast<int64_t>(got);
    };
}

VideoReadFn makeSparseCachedReader(const std::shared_ptr<CachedVideoSource>& src,
                                   const VideoReadFn& backingReader)
{
    return [src, backingReader](uint64_t offset, uint32_t len, uint8_t* outBuf) -> int64_t {
        if (offset >= src->totalLen || len == 0) {
            return 0;
        }
        const uint64_t end = std::min<uint64_t>(src->totalLen, offset + static_cast<uint64_t>(len));
        uint64_t cur = offset;
        int64_t copied = 0;

        while (cur < end) {
            const uint64_t blkIdx = cur / kCacheBlockBytes;
            const uint64_t blkStart = blkIdx * kCacheBlockBytes;
            const uint64_t inBlkOff = cur - blkStart;

            QByteArray blkData;
            bool hit = false;
            {
                std::lock_guard<std::mutex> lock(src->blockMutex);
                const auto it = src->blocks.find(blkIdx);
                if (it != src->blocks.end()) {
                    blkData = it->second;
                    hit = true;
                }
            }

            if (!hit) {
                const uint32_t blkWant = static_cast<uint32_t>(
                    std::min<uint64_t>(kCacheBlockBytes, src->totalLen - blkStart));
                QByteArray fetched(static_cast<qsizetype>(blkWant), Qt::Uninitialized);
                const int64_t got = backingReader(blkStart, blkWant,
                                                  reinterpret_cast<uint8_t*>(fetched.data()));
                if (got < 0) {
                    return copied > 0 ? copied : -1;
                }
                if (got == 0) {
                    break;
                }
                fetched.truncate(static_cast<qsizetype>(got));
                blkData = fetched;
                {
                    std::lock_guard<std::mutex> lock(src->blockMutex);
                    if (src->blocks.find(blkIdx) == src->blocks.end()) {
                        while (src->blocks.size() >= kMaxSparseBlocksPerVideo &&
                               !src->blockOrder.empty()) {
                            src->blocks.erase(src->blockOrder.front());
                            src->blockOrder.erase(src->blockOrder.begin());
                        }
                        src->blocks.emplace(blkIdx, fetched);
                        src->blockOrder.push_back(blkIdx);
                    }
                }
            }

            if (inBlkOff >= static_cast<uint64_t>(blkData.size())) {
                break; // short block (EOF)
            }
            const uint64_t avail = static_cast<uint64_t>(blkData.size()) - inBlkOff;
            const uint64_t take = std::min<uint64_t>(avail, end - cur);
            std::memcpy(outBuf + copied,
                        blkData.constData() + static_cast<qsizetype>(inBlkOff),
                        static_cast<size_t>(take));
            copied += static_cast<int64_t>(take);
            cur += take;
            if (static_cast<uint64_t>(blkData.size()) < kCacheBlockBytes &&
                cur >= blkStart + static_cast<uint64_t>(blkData.size())) {
                break;
            }
        }
        return copied;
    };
}

std::pair<VideoReadFn, std::shared_ptr<CachedVideoSource>> prepareCachedReader(
    uint64_t sessionToken, uint64_t fileId, const VideoReadFn& reader,
    uint64_t totalLen, uint64_t& effectiveLenOut)
{
    effectiveLenOut = totalLen;
    if (sessionToken == 0 || fileId == 0 || !reader || totalLen == 0) {
        return {reader, nullptr};
    }
    auto src = videoSourceCache().acquire(sessionToken, fileId, totalLen);
    if (totalLen <= kMaxTempExtractBytes && ensureExtractedToTemp(src, reader)) {
        VideoReadFn tempReader = makeTempFileReader(src);
        if (tempReader) {
            effectiveLenOut = src->extractedLen;
            return {std::move(tempReader), std::move(src)};
        }
    }
    return {makeSparseCachedReader(src, reader), std::move(src)};
}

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
        const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(remain, static_cast<uint64_t>(len)));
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

QImage readDecodedFrame(IMFSourceReader* reader, int maxEdge)
{
    QImage out;
    // Read samples until a decodable frame arrives; corrupt heads and
    // mpeg-ts style leaders can eat a few samples before keyframes.
    for (int attempt = 0; attempt < 64 && out.isNull(); ++attempt) {
        DWORD flags = 0;
        IMFSample* sample = nullptr;
        const HRESULT hr = reader->ReadSample(MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0,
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
                        if (std::max<int>(out.width(), out.height()) > maxEdge) {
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
    return out;
}

QImage decodeImpl(const VideoReadFn& readerFn, uint64_t totalLen, int maxEdge,
                  int64_t* durationMsOut, double seekFraction, int64_t seekMs)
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
                    *durationMsOut = static_cast<int64_t>(duration100ns / 10000ull);
                }
            }
        }
        PropVariantClear(&pv);

        int64_t target100ns = 0;
        if (seekMs >= 0) {
            constexpr int64_t kMaxSeekMs = 86400000ll * 365ll;
            const int64_t safeMs = std::min<int64_t>(seekMs, kMaxSeekMs);
            target100ns = safeMs * 10000ll;
            if (duration100ns > 0) {
                const int64_t maxTarget = duration100ns > 200000ull
                    ? static_cast<int64_t>(duration100ns - 100000ull)
                    : static_cast<int64_t>((duration100ns * 99ull) / 100ull);
                if (target100ns > maxTarget) {
                    target100ns = maxTarget;
                }
            }
        } else if (std::isfinite(seekFraction) && seekFraction > 0.0 && duration100ns > 0) {
            const double clamped = std::min<double>(seekFraction, 0.995);
            target100ns = static_cast<int64_t>(static_cast<double>(duration100ns) * clamped);
        }

        if (target100ns > 0) {
            PROPVARIANT posPv;
            PropVariantInit(&posPv);
            posPv.vt = VT_I8;
            posPv.hVal.QuadPart = static_cast<LONGLONG>(target100ns);
            reader->SetCurrentPosition(GUID_NULL, posPv);
            PropVariantClear(&posPv);
        }

        out = readDecodedFrame(reader, maxEdge);
        // Truncated carved clips or very short videos can hit EOF at e.g. 10%
        // seek; fall back cleanly to the first decodable frame at t=0.
        if (out.isNull() && target100ns > 0) {
            PROPVARIANT zeroPv;
            PropVariantInit(&zeroPv);
            zeroPv.vt = VT_I8;
            zeroPv.hVal.QuadPart = 0;
            if (SUCCEEDED(reader->SetCurrentPosition(GUID_NULL, zeroPv))) {
                out = readDecodedFrame(reader, maxEdge);
            }
            PropVariantClear(&zeroPv);
        }
    } while (false);

    reader->Release();
    return out;
}

int64_t probeDurationImpl(const VideoReadFn& readerFn, uint64_t totalLen)
{
    MfSession mf;
    if (FAILED(mf.hr)) return 0;

    auto* stream = new (std::nothrow) LazyByteStream(readerFn, totalLen);
    if (stream == nullptr) return 0;

    IMFSourceReader* reader = nullptr;
    const HRESULT hr = MFCreateSourceReaderFromByteStream(stream, nullptr, &reader);
    stream->Release();
    if (FAILED(hr) || reader == nullptr) return 0;

    int64_t durationMs = 0;
    PROPVARIANT pv;
    PropVariantInit(&pv);
    if (SUCCEEDED(reader->GetPresentationAttribute(
            static_cast<DWORD>(MF_SOURCE_READER_MEDIASOURCE), MF_PD_DURATION, &pv))) {
        if (pv.vt == VT_UI8) {
            durationMs = static_cast<int64_t>(pv.uhVal.QuadPart / 10000ull);
        }
    }
    PropVariantClear(&pv);
    reader->Release();
    return durationMs;
}

QImage renderVideoFrameCore(const VideoReadFn& reader, uint64_t totalLen, int maxEdge,
                            int64_t* durationMsOut, double seekFraction, int64_t seekMs)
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
    std::thread worker([state, reader, totalLen, maxEdge, seekFraction, seekMs] {
        int64_t durationMs = 0;
        const QImage img = decodeImpl(reader, totalLen, maxEdge, &durationMs, seekFraction, seekMs);
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            state->image = img;
            state->durationMs = durationMs;
            state->done = true;
        }
        state->cv.notify_one();
    });
    {
        std::unique_lock<std::mutex> lock(state->mutex);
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

int64_t probeDurationCore(const VideoReadFn& reader, uint64_t totalLen)
{
    if (!reader || totalLen == 0) return 0;

    struct ProbeState {
        std::mutex mutex;
        std::condition_variable cv;
        bool done = false;
        int64_t durationMs = 0;
    };
    auto state = std::make_shared<ProbeState>();
    std::thread worker([state, reader, totalLen] {
        const int64_t dur = probeDurationImpl(reader, totalLen);
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            state->durationMs = dur;
            state->done = true;
        }
        state->cv.notify_one();
    });
    {
        std::unique_lock<std::mutex> lock(state->mutex);
        if (state->cv.wait_for(lock, std::chrono::milliseconds(kDecodeTimeoutMs),
                               [&] { return state->done; })) {
            const int64_t dur = state->durationMs;
            lock.unlock();
            worker.join();
            return dur;
        }
    }
    worker.detach();
    return 0;
}

#endif // _WIN32

} // namespace

QImage renderVideoFrame(const VideoReadFn& reader, uint64_t totalLen, int maxEdge,
                        int64_t* durationMsOut, double seekFraction)
{
#ifdef _WIN32
    return renderVideoFrameCore(reader, totalLen, maxEdge, durationMsOut, seekFraction, -1);
#else
    (void)reader;
    (void)totalLen;
    (void)maxEdge;
    (void)seekFraction;
    if (durationMsOut) *durationMsOut = 0;
    return {};
#endif
}

QImage renderVideoFrameAtMs(const VideoReadFn& reader, uint64_t totalLen, int maxEdge,
                            int64_t seekMs, int64_t* durationMsOut)
{
#ifdef _WIN32
    return renderVideoFrameCore(reader, totalLen, maxEdge, durationMsOut, 0.0, seekMs);
#else
    (void)reader;
    (void)totalLen;
    (void)maxEdge;
    (void)seekMs;
    if (durationMsOut) *durationMsOut = 0;
    return {};
#endif
}

QImage renderCachedVideoFrame(uint64_t sessionToken, uint64_t fileId,
                              const VideoReadFn& reader, uint64_t totalLen,
                              int maxEdge, double seekFraction, int64_t seekMs,
                              int64_t* durationMsOut)
{
    if (durationMsOut) *durationMsOut = 0;
    if (!reader || totalLen == 0) return {};
#ifdef _WIN32
    uint64_t effectiveLen = totalLen;
    auto [cachedReader, src] = prepareCachedReader(sessionToken, fileId, reader,
                                                   totalLen, effectiveLen);
    if (!cachedReader || effectiveLen == 0) {
        return {};
    }
    int64_t durationMs = 0;
    QImage img = renderVideoFrameCore(cachedReader, effectiveLen, maxEdge,
                                      &durationMs, seekFraction, seekMs);
    if (src) {
        if (durationMs > 0) {
            src->cachedDurationMs.store(durationMs, std::memory_order_relaxed);
        } else {
            const int64_t prev = src->cachedDurationMs.load(std::memory_order_relaxed);
            if (prev > 0) {
                durationMs = prev;
            }
        }
    }
    if (durationMsOut) *durationMsOut = durationMs;
    return img;
#else
    (void)sessionToken;
    (void)fileId;
    (void)maxEdge;
    (void)seekFraction;
    (void)seekMs;
    return {};
#endif
}

int64_t extractVideoDurationMs(const VideoReadFn& reader, uint64_t totalLen,
                               uint64_t sessionToken, uint64_t fileId)
{
    if (!reader || totalLen == 0) return 0;
#ifdef _WIN32
    if (sessionToken != 0 && fileId != 0) {
        const int64_t fastDur = videoSourceCache().findCachedDuration(sessionToken, fileId);
        if (fastDur >= 0) {
            return fastDur;
        }
        uint64_t effectiveLen = totalLen;
        auto [cachedReader, src] = prepareCachedReader(sessionToken, fileId, reader,
                                                       totalLen, effectiveLen);
        if (!cachedReader || effectiveLen == 0) {
            return 0;
        }
        const int64_t dur = probeDurationCore(cachedReader, effectiveLen);
        if (src) {
            src->cachedDurationMs.store(dur, std::memory_order_relaxed);
        }
        return dur;
    }
    return probeDurationCore(reader, totalLen);
#else
    (void)sessionToken;
    (void)fileId;
    return 0;
#endif
}

void purgeVideoPreviewCache(uint64_t keepSessionToken)
{
    videoSourceCache().purge(keepSessionToken);
}

} // namespace byteback::shell
