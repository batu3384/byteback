#include "media_audio_player.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QMetaObject>
#include <QtConcurrent>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <mutex>
#include <new>
#include <vector>

#include "byteback_api.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <propidl.h>
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#endif

namespace byteback::shell {

struct AudioPlaybackControl {
    std::atomic<bool> stop{false};
    std::mutex waveMutex;
#ifdef _WIN32
    HWAVEOUT hWave = nullptr;
    HANDLE stopEvent = nullptr;

    AudioPlaybackControl()
    {
        stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }

    ~AudioPlaybackControl()
    {
        if (stopEvent != nullptr) {
            CloseHandle(stopEvent);
            stopEvent = nullptr;
        }
    }
#endif

    void requestStop()
    {
        stop.store(true, std::memory_order_release);
#ifdef _WIN32
        if (stopEvent != nullptr) {
            SetEvent(stopEvent);
        }
        std::lock_guard<std::mutex> lock(waveMutex);
        if (hWave != nullptr) {
            waveOutReset(hWave);
        }
#endif
    }
};

namespace {

#ifdef _WIN32

constexpr qsizetype kAudioPreviewCapBytes = 64 * 1024 * 1024; // 64 MiB
constexpr uint32_t kStreamChunkBytes = 256 * 1024;            // 256 KiB per lease window
constexpr uint32_t kFacadeSliceBytes = 64 * 1024;             // bb_read_file_range clamp

// Reads up to 64 MiB in 256 KiB streaming chunks, reacquiring SessionReadLease
// per chunk and checking both stop and lease.isCancelled() every 64 KiB so
// session teardown or user stop cancels instantaneously.
QByteArray streamAudioBytes(const std::shared_ptr<PreviewGate>& gate,
                            uint64_t fileId,
                            const std::shared_ptr<AudioPlaybackControl>& ctrl,
                            QString& errorOut)
{
    QByteArray out;
    if (!gate) {
        errorOut = QCoreApplication::translate("ScanController", "No active scan session.");
        return {};
    }

    QByteArray slice(static_cast<qsizetype>(kFacadeSliceBytes), Qt::Uninitialized);
    uint64_t offset = 0;
    uint64_t expectedToken = 0;
    bool haveToken = false;
    bool hitEof = false;

    while (!hitEof && out.size() <= kAudioPreviewCapBytes) {
        if (ctrl->stop.load(std::memory_order_acquire)) {
            return {};
        }

        SessionReadLease lease = gate->acquire();
        if (!lease.valid()) {
            return {};
        }
        if (!haveToken) {
            expectedToken = lease.token();
            haveToken = true;
        } else if (lease.token() != expectedToken) {
            return {};
        }

        uint32_t chunkRead = 0;
        while (chunkRead < kStreamChunkBytes && out.size() <= kAudioPreviewCapBytes) {
            if (ctrl->stop.load(std::memory_order_acquire) || lease.isCancelled()) {
                return {};
            }
            const uint32_t want = std::min<uint32_t>(kFacadeSliceBytes, kStreamChunkBytes - chunkRead);
            uint32_t got = 0;
            const int rc = bb_read_file_range(lease.session(), fileId, offset, want,
                                              reinterpret_cast<uint8_t*>(slice.data()), &got);
            if (rc < 0) {
                hitEof = true;
                break;
            }
            if (got == 0) {
                hitEof = true;
                break;
            }
            if (ctrl->stop.load(std::memory_order_acquire) || lease.isCancelled()) {
                return {};
            }
            out.append(slice.constData(), static_cast<qsizetype>(got));
            offset += got;
            chunkRead += got;
            if (got < want) {
                hitEof = true;
                break;
            }
        }
    }

    if (ctrl->stop.load(std::memory_order_acquire)) {
        return {};
    }
    if (out.size() > kAudioPreviewCapBytes) {
        errorOut = QCoreApplication::translate(
            "ScanController", "Audio file exceeds the 64 MB inline preview limit.");
        return {};
    }
    if (out.isEmpty()) {
        errorOut = QCoreApplication::translate(
            "ScanController", "Could not read audio preview data.");
        return {};
    }
    return out;
}

class InMemoryAudioStream final : public IMFByteStream
{
public:
    explicit InMemoryAudioStream(QByteArray data) : data_(std::move(data)) {}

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
    STDMETHODIMP GetCapabilities(DWORD* caps) override
    {
        *caps = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE;
        return S_OK;
    }
    STDMETHODIMP Read(BYTE* buf, ULONG len, ULONG* read) override
    {
        const uint64_t total = static_cast<uint64_t>(data_.size());
        if (pos_ >= total) {
            if (read) *read = 0;
            return S_OK;
        }
        const ULONG take = static_cast<ULONG>(std::min<uint64_t>(static_cast<uint64_t>(len), total - pos_));
        std::memcpy(buf, data_.constData() + pos_, take);
        pos_ += take;
        if (read) *read = take;
        return S_OK;
    }
    STDMETHODIMP Write(const BYTE*, ULONG, ULONG*) override { return E_NOTIMPL; }
    STDMETHODIMP Seek(MFBYTESTREAM_SEEK_ORIGIN origin, LONGLONG offset, DWORD, QWORD* cur) override
    {
        const int64_t base = (origin == msoCurrent) ? static_cast<int64_t>(pos_) : 0;
        if (origin != msoBegin && origin != msoCurrent) return E_INVALIDARG;
        int64_t next = base + offset;
        if (next < 0) next = 0;
        pos_ = static_cast<uint64_t>(next);
        if (cur) *cur = pos_;
        return S_OK;
    }
    STDMETHODIMP IsEndOfStream(BOOL* end) override
    {
        *end = pos_ >= static_cast<uint64_t>(data_.size()) ? TRUE : FALSE;
        return S_OK;
    }
    STDMETHODIMP GetLength(QWORD* len) override { *len = static_cast<QWORD>(data_.size()); return S_OK; }
    STDMETHODIMP GetCurrentPosition(QWORD* pos) override { *pos = pos_; return S_OK; }
    STDMETHODIMP SetCurrentPosition(QWORD pos) override { pos_ = pos; return S_OK; }
    STDMETHODIMP SetLength(QWORD) override { return E_NOTIMPL; }
    STDMETHODIMP Flush() override { return S_OK; }
    STDMETHODIMP Close() override { return S_OK; }
    STDMETHODIMP BeginRead(BYTE*, ULONG, IMFAsyncCallback*, IUnknown*) override { return E_NOTIMPL; }
    STDMETHODIMP EndRead(IMFAsyncResult*, ULONG*) override { return E_NOTIMPL; }
    STDMETHODIMP BeginWrite(const BYTE*, ULONG, IMFAsyncCallback*, IUnknown*) override { return E_NOTIMPL; }
    STDMETHODIMP EndWrite(IMFAsyncResult*, ULONG*) override { return E_NOTIMPL; }

private:
    QByteArray data_;
    uint64_t pos_ = 0;
    std::atomic<ULONG> refs_{1};
};

QString playAudioInMemory(const QByteArray& bytes,
                          const std::shared_ptr<AudioPlaybackControl>& ctrl,
                          const std::function<void(qint64, qint64)>& onProgress)
{
    const HRESULT coHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(coHr) && coHr != RPC_E_CHANGED_MODE) {
        return QCoreApplication::translate("ScanController", "Audio subsystem initialization failed.");
    }
    const bool needCoUninit = SUCCEEDED(coHr);
    const HRESULT mfHr = MFStartup(MF_VERSION);
    if (FAILED(mfHr)) {
        if (needCoUninit) CoUninitialize();
        return QCoreApplication::translate("ScanController", "Media Foundation initialization failed.");
    }

    QString err;
    auto* stream = new (std::nothrow) InMemoryAudioStream(bytes);
    IMFSourceReader* reader = nullptr;
    if (!stream || FAILED(MFCreateSourceReaderFromByteStream(stream, nullptr, &reader)) || !reader) {
        if (stream) stream->Release();
        MFShutdown();
        if (needCoUninit) CoUninitialize();
        return QCoreApplication::translate("ScanController", "This audio format cannot be decoded inline.");
    }
    stream->Release();

    HWAVEOUT hWave = nullptr;
    HANDLE doneEv = CreateEventW(nullptr, FALSE, FALSE, nullptr);

    do {
        reader->SetStreamSelection(MF_SOURCE_READER_ALL_STREAMS, FALSE);
        reader->SetStreamSelection(MF_SOURCE_READER_FIRST_AUDIO_STREAM, TRUE);

        IMFMediaType* pcmType = nullptr;
        if (FAILED(MFCreateMediaType(&pcmType)) || !pcmType) {
            err = QCoreApplication::translate("ScanController", "Could not configure audio decoder.");
            break;
        }
        pcmType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
        pcmType->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_PCM);
        pcmType->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        HRESULT hr = reader->SetCurrentMediaType(MF_SOURCE_READER_FIRST_AUDIO_STREAM, nullptr, pcmType);
        pcmType->Release();
        if (FAILED(hr)) {
            err = QCoreApplication::translate("ScanController", "This audio format cannot be played inline.");
            break;
        }

        qint64 durationMs = 0;
        {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            if (SUCCEEDED(reader->GetPresentationAttribute(
                    static_cast<DWORD>(MF_SOURCE_READER_MEDIASOURCE), MF_PD_DURATION, &pv))) {
                if (pv.vt == VT_UI8) {
                    durationMs = static_cast<qint64>(pv.uhVal.QuadPart / 10000ULL);
                }
            }
            PropVariantClear(&pv);
        }

        IMFMediaType* actualType = nullptr;
        if (FAILED(reader->GetCurrentMediaType(MF_SOURCE_READER_FIRST_AUDIO_STREAM, &actualType)) || !actualType) {
            err = QCoreApplication::translate("ScanController", "Could not query decoded audio format.");
            break;
        }
        WAVEFORMATEX* wfx = nullptr;
        UINT32 wfxSize = 0;
        hr = MFCreateWaveFormatExFromMFMediaType(actualType, &wfx, &wfxSize);
        actualType->Release();
        if (FAILED(hr) || !wfx) {
            err = QCoreApplication::translate("ScanController", "Unsupported audio stream parameters.");
            break;
        }

        const uint64_t avgBytesPerSec = static_cast<uint64_t>(wfx->nAvgBytesPerSec);
        const MMRESULT mr = waveOutOpen(
            &hWave, WAVE_MAPPER, wfx,
            reinterpret_cast<DWORD_PTR>(doneEv), 0, CALLBACK_EVENT);
        CoTaskMemFree(wfx);
        if (mr != MMSYSERR_NOERROR || !hWave) {
            err = QCoreApplication::translate("ScanController", "Could not open system audio output device.");
            break;
        }

        {
            std::lock_guard<std::mutex> lock(ctrl->waveMutex);
            if (ctrl->stop.load(std::memory_order_acquire)) {
                waveOutClose(hWave);
                hWave = nullptr;
                break;
            }
            ctrl->hWave = hWave;
        }

        if (onProgress) {
            onProgress(0, durationMs);
        }

        constexpr size_t kSlots = 4;
        std::vector<uint8_t> slotBufs[kSlots];
        WAVEHDR hdrs[kSlots]{};
        bool inUse[kSlots]{};
        qint64 lastSamplePosMs = 0;
        auto lastReport = std::chrono::steady_clock::now();

        auto maybeReportPosition = [&](bool force) {
            if (!onProgress) return;
            const auto now = std::chrono::steady_clock::now();
            if (!force && (now - lastReport) < std::chrono::milliseconds(100)) {
                return;
            }
            lastReport = now;
            qint64 posMs = lastSamplePosMs;
            if (avgBytesPerSec > 0) {
                MMTIME mmt{};
                mmt.wType = TIME_BYTES;
                if (waveOutGetPosition(hWave, &mmt, sizeof(mmt)) == MMSYSERR_NOERROR &&
                    mmt.wType == TIME_BYTES) {
                    posMs = static_cast<qint64>(
                        static_cast<uint64_t>(mmt.u.cb) * 1000ULL / avgBytesPerSec);
                }
            }
            if (durationMs > 0 && posMs > durationMs) {
                posMs = durationMs;
            }
            onProgress(posMs, durationMs);
        };

        auto waitHandles = [&](DWORD timeoutMs) {
            if (ctrl->stopEvent != nullptr && doneEv != nullptr) {
                HANDLE handles[2] = { doneEv, ctrl->stopEvent };
                WaitForMultipleObjects(2, handles, FALSE, timeoutMs);
            } else if (doneEv != nullptr) {
                WaitForSingleObject(doneEv, timeoutMs);
            }
        };

        auto waitForSlot = [&](size_t& outSlot) -> bool {
            while (!ctrl->stop.load(std::memory_order_acquire)) {
                for (size_t i = 0; i < kSlots; ++i) {
                    if (!inUse[i]) { outSlot = i; return true; }
                    if ((hdrs[i].dwFlags & WHDR_DONE) != 0) {
                        waveOutUnprepareHeader(hWave, &hdrs[i], sizeof(WAVEHDR));
                        inUse[i] = false;
                        outSlot = i;
                        return true;
                    }
                }
                maybeReportPosition(false);
                waitHandles(50);
            }
            return false;
        };

        while (!ctrl->stop.load(std::memory_order_acquire)) {
            DWORD flags = 0;
            LONGLONG sampleTs100ns = 0;
            IMFSample* sample = nullptr;
            hr = reader->ReadSample(MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, nullptr,
                                    &flags, &sampleTs100ns, &sample);
            if (FAILED(hr) || (flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0) {
                if (sample) sample->Release();
                break;
            }
            if (!sample) continue;
            if (sampleTs100ns > 0) {
                lastSamplePosMs = static_cast<qint64>(sampleTs100ns / 10000LL);
            }
            IMFMediaBuffer* buf = nullptr;
            if (SUCCEEDED(sample->ConvertToContiguousBuffer(&buf)) && buf) {
                BYTE* p = nullptr;
                DWORD len = 0;
                if (SUCCEEDED(buf->Lock(&p, nullptr, &len)) && p && len > 0) {
                    size_t slot = 0;
                    if (waitForSlot(slot)) {
                        slotBufs[slot].assign(p, p + len);
                        std::memset(&hdrs[slot], 0, sizeof(WAVEHDR));
                        hdrs[slot].lpData = reinterpret_cast<LPSTR>(slotBufs[slot].data());
                        hdrs[slot].dwBufferLength = len;
                        if (waveOutPrepareHeader(hWave, &hdrs[slot], sizeof(WAVEHDR)) == MMSYSERR_NOERROR &&
                            waveOutWrite(hWave, &hdrs[slot], sizeof(WAVEHDR)) == MMSYSERR_NOERROR) {
                            inUse[slot] = true;
                        }
                    }
                    buf->Unlock();
                }
                buf->Release();
            }
            sample->Release();
            maybeReportPosition(false);
        }

        if (!ctrl->stop.load(std::memory_order_acquire)) {
            // Drain queued buffers cleanly so natural end-of-track updates progress to 100%.
            while (!ctrl->stop.load(std::memory_order_acquire)) {
                bool anyPending = false;
                for (size_t i = 0; i < kSlots; ++i) {
                    if (inUse[i] && (hdrs[i].dwFlags & WHDR_DONE) == 0) {
                        anyPending = true;
                        break;
                    }
                }
                if (!anyPending) break;
                maybeReportPosition(false);
                waitHandles(50);
            }
        }

        // Detach hWave from AudioPlaybackControl BEFORE closing so stop() can never
        // call waveOutReset on a closed handle.
        {
            std::lock_guard<std::mutex> lock(ctrl->waveMutex);
            ctrl->hWave = nullptr;
        }
        if (ctrl->stop.load(std::memory_order_acquire)) {
            waveOutReset(hWave);
        } else if (onProgress) {
            onProgress(durationMs > 0 ? durationMs : lastSamplePosMs, durationMs);
        }
        for (size_t i = 0; i < kSlots; ++i) {
            if (inUse[i]) {
                waveOutUnprepareHeader(hWave, &hdrs[i], sizeof(WAVEHDR));
            }
        }
    } while (false);

    if (hWave) waveOutClose(hWave);
    if (doneEv) CloseHandle(doneEv);
    reader->Release();
    MFShutdown();
    if (needCoUninit) CoUninitialize();
    return err;
}

#endif // _WIN32

} // namespace

MediaAudioPlayer::MediaAudioPlayer(QObject* parent)
    : QObject(parent)
{
}

MediaAudioPlayer::~MediaAudioPlayer()
{
    waitForShutdown();
}

double MediaAudioPlayer::progress() const
{
    if (durationMs_ <= 0) {
        return 0.0;
    }
    const double ratio = static_cast<double>(positionMs_) / static_cast<double>(durationMs_);
    return std::clamp(ratio, 0.0, 1.0);
}

void MediaAudioPlayer::pruneRetiredFutures()
{
    retiredFutures_.erase(
        std::remove_if(retiredFutures_.begin(), retiredFutures_.end(),
                       [](const QFuture<void>& f) { return !f.isRunning(); }),
        retiredFutures_.end());
}

void MediaAudioPlayer::play(std::shared_ptr<PreviewGate> gate, qulonglong fileId)
{
    stop();
    if (!gate || fileId == 0) {
        error_ = QCoreApplication::translate("ScanController", "No active scan session.");
        emit stateChanged();
        return;
    }
#ifndef _WIN32
    error_ = QCoreApplication::translate(
        "ScanController", "Inline audio preview is only available on Windows.");
    emit stateChanged();
    return;
#else
    const int gen = ++generation_;
    auto ctrl = std::make_shared<AudioPlaybackControl>();
    activeControl_ = ctrl;
    playing_ = true;
    error_.clear();
    positionMs_ = 0;
    durationMs_ = 0;
    emit stateChanged();

    MediaAudioPlayer* self = this;
    activeFuture_ = QtConcurrent::run([self, gen, gate = std::move(gate), fileId, ctrl]() {
        QString readErr;
        const QByteArray bytes = streamAudioBytes(gate, fileId, ctrl, readErr);
        QString finalErr = readErr;
        if (!bytes.isEmpty() && !ctrl->stop.load(std::memory_order_acquire)) {
            finalErr = playAudioInMemory(bytes, ctrl, [self, gen](qint64 posMs, qint64 durMs) {
                QMetaObject::invokeMethod(self, [self, gen, posMs, durMs] {
                    self->updateProgress(gen, posMs, durMs);
                }, Qt::QueuedConnection);
            });
        }
        QMetaObject::invokeMethod(self, [self, gen, finalErr] {
            self->finishPlayback(gen, finalErr);
        }, Qt::QueuedConnection);
    });
#endif
}

void MediaAudioPlayer::stop()
{
    ++generation_;
    if (activeControl_) {
        activeControl_->requestStop();
        activeControl_.reset();
    }
    pruneRetiredFutures();
    if (activeFuture_.isRunning()) {
        retiredFutures_.append(activeFuture_);
    }
    activeFuture_ = QFuture<void>();

    const bool changed = playing_ || !error_.isEmpty() || positionMs_ != 0 || durationMs_ != 0;
    playing_ = false;
    error_.clear();
    positionMs_ = 0;
    durationMs_ = 0;
    if (changed) {
        emit stateChanged();
    }
}

void MediaAudioPlayer::waitForShutdown()
{
    stop();
    if (activeFuture_.isRunning()) {
        activeFuture_.waitForFinished();
    }
    for (QFuture<void>& f : retiredFutures_) {
        if (f.isRunning()) {
            f.waitForFinished();
        }
    }
    retiredFutures_.clear();
}

void MediaAudioPlayer::updateProgress(int generation, qint64 positionMs, qint64 durationMs)
{
    if (generation != generation_ || !playing_) {
        return;
    }
    const bool changed = (positionMs_ != positionMs) || (durationMs_ != durationMs);
    positionMs_ = positionMs;
    durationMs_ = durationMs;
    if (changed) {
        emit progressChanged(positionMs_, durationMs_);
        emit stateChanged();
    }
}

void MediaAudioPlayer::finishPlayback(int generation, const QString& error)
{
    pruneRetiredFutures();
    if (generation != generation_) {
        return;
    }
    playing_ = false;
    error_ = error;
    if (!error_.isEmpty()) {
        positionMs_ = 0;
    }
    activeControl_.reset();
    emit stateChanged();
}

} // namespace byteback::shell
