#include "byteback_io.h"
#include "io/sector_mutation.h"
#include "fs/virtual_raid.h"
#include "crypto/byteback_aes.h"
#include "imager/ewf_reader.h"
#include "io/byte_source.h"
#include "io/vhd_source.h"
#include "io/aff4_source.h"
#include "io/io_error_policy.h"
#include <cstring>
#include <thread>
#include <chrono>
#include <algorithm>

#ifdef _WIN32
#include <windows.h>
#include <setupapi.h>
#include <ntddstor.h>
#include <devguid.h>
#include <winioctl.h>
#include <ntddscsi.h>
#include <cstddef>
#include <cstdio>
#include <unordered_map>

namespace byteback {

// CA-007: bounded, representative bad-sector sample list (shared by
// noteBadRead and mergeBadSectorTelemetryFrom).
static constexpr size_t kMaxBadSamples = 4096;

namespace {

struct ScsiPassThroughDirectWithSense {
    SCSI_PASS_THROUGH_DIRECT sptd{};
    ULONG filler = 0;
    UCHAR sense[32]{};
};

struct AtaPassThroughWithData {
    ATA_PASS_THROUGH_EX apt{};
    ULONG filler = 0;
    UCHAR data[512]{};
};

// Heap-allocated context for overlapped hardware I/O so that if CancelIoEx does
// not complete within 200ms (driver wedged in 60-180s kernel retry), ownership
// transfers safely to WedgedIoReaper without stack UAF or caller freeze.
struct AsyncReadCtx {
    OVERLAPPED ol{};
    HANDLE ev = nullptr;
    io_policy::AlignedBounceBuffer buf;
    std::unique_ptr<ScsiPassThroughDirectWithSense> sptdPkt;
    std::unique_ptr<AtaPassThroughWithData> ataPkt;
    std::shared_ptr<std::atomic<uint32_t>> ownerInFlight;

    AsyncReadCtx() = default;
    ~AsyncReadCtx() {
        if (ev != nullptr) {
            CloseHandle(ev);
            ev = nullptr;
        }
        if (ownerInFlight) {
            ownerInFlight->fetch_sub(1u, std::memory_order_acq_rel);
        }
    }

    AsyncReadCtx(const AsyncReadCtx&) = delete;
    AsyncReadCtx& operator=(const AsyncReadCtx&) = delete;

    bool prepareForIo(uint64_t offsetBytes) {
        if (ev == nullptr) {
            ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (ev == nullptr) return false;
        } else {
            ResetEvent(ev);
        }
        std::memset(&ol, 0, sizeof(ol));
        ol.Offset = static_cast<DWORD>(offsetBytes & 0xFFFFFFFFull);
        ol.OffsetHigh = static_cast<DWORD>((offsetBytes >> 32) & 0xFFFFFFFFull);
        ol.hEvent = ev;
        return true;
    }
};

// Single bounded background reaper for wedged kernel IRPs.
// Only runLoop() erases/destroys entries so handles waited on by
// WaitForMultipleObjects are never closed concurrently from another thread.
struct WedgedIoReaper {
    static constexpr size_t kMaxPending = 64u;

    std::mutex mu;
    std::vector<std::unique_ptr<AsyncReadCtx>> pending;
    HANDLE wakeEvent = nullptr;
    std::once_flag startOnce;

    void startWorkerIfNeeded() {
        std::call_once(startOnce, [this]() {
            wakeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
            std::thread([this]() { runLoop(); }).detach();
        });
    }

    void enqueue(std::unique_ptr<AsyncReadCtx> ctx) {
        if (!ctx || !ctx->ev) return;
        if (WaitForSingleObject(ctx->ev, 0) == WAIT_OBJECT_0) {
            return; // IRP already finished before enqueue
        }
        startWorkerIfNeeded();
        {
            std::lock_guard<std::mutex> lock(mu);
            pending.push_back(std::move(ctx));
        }
        if (wakeEvent) SetEvent(wakeEvent);
    }

    size_t pendingCount() {
        std::lock_guard<std::mutex> lock(mu);
        return pending.size();
    }

    void runLoop() {
        for (;;) {
            HANDLE handles[MAXIMUM_WAIT_OBJECTS]{};
            DWORD count = 0;
            if (wakeEvent) handles[count++] = wakeEvent;
            bool hasOverflow = false;
            std::vector<std::unique_ptr<AsyncReadCtx>> completed;
            {
                std::lock_guard<std::mutex> lock(mu);
                for (auto it = pending.begin(); it != pending.end();) {
                    if (WaitForSingleObject((*it)->ev, 0) == WAIT_OBJECT_0) {
                        completed.push_back(std::move(*it));
                        it = pending.erase(it);
                    } else {
                        ++it;
                    }
                }
                for (const auto& ctx : pending) {
                    if (count < MAXIMUM_WAIT_OBJECTS) {
                        handles[count++] = ctx->ev;
                    } else {
                        hasOverflow = true;
                        break;
                    }
                }
            }
            completed.clear(); // destroy outside mu

            if (count == 0) {
                Sleep(100);
                continue;
            }
            const DWORD waitMs = hasOverflow ? 250u : INFINITE;
            (void)WaitForMultipleObjects(count, handles, FALSE, waitMs);
            {
                std::lock_guard<std::mutex> lock(mu);
                for (auto it = pending.begin(); it != pending.end();) {
                    if (WaitForSingleObject((*it)->ev, 0) == WAIT_OBJECT_0) {
                        completed.push_back(std::move(*it));
                        it = pending.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            completed.clear();
        }
    }
};

WedgedIoReaper& wedgedReaper() {
    static auto* instance = new WedgedIoReaper();
    return *instance;
}

struct WinReaderState {
    bool unbuffered = false;
    bool sptdUnsupported = false;
    bool passThroughOpenTried = false;
    HANDLE passThroughHandle = INVALID_HANDLE_VALUE;
    bool sctErcUnsupported = false;
    uint32_t lastSctErcMs = 0;
    std::unique_ptr<AsyncReadCtx> cachedCtx;
    std::shared_ptr<std::atomic<uint32_t>> inFlightReaps =
        std::make_shared<std::atomic<uint32_t>>(0u);

    ~WinReaderState() {
        if (passThroughHandle != INVALID_HANDLE_VALUE) {
            CancelIoEx(passThroughHandle, nullptr);
            CloseHandle(passThroughHandle);
            passThroughHandle = INVALID_HANDLE_VALUE;
        }
    }
};

std::atomic<bool> gWinStateRegistryAlive{true};

struct WinStateRegistry {
    std::mutex mu;
    std::unordered_map<const DiskReader*, std::shared_ptr<WinReaderState>> map;
    ~WinStateRegistry() {
        gWinStateRegistryAlive.store(false, std::memory_order_release);
    }
};

WinStateRegistry& winStateRegistry() {
    static WinStateRegistry reg;
    return reg;
}

std::shared_ptr<WinReaderState> getOrCreateWinState(const DiskReader* self) {
    if (!gWinStateRegistryAlive.load(std::memory_order_acquire)) {
        return std::make_shared<WinReaderState>();
    }
    auto& reg = winStateRegistry();
    std::lock_guard<std::mutex> lock(reg.mu);
    auto& slot = reg.map[self];
    if (!slot) slot = std::make_shared<WinReaderState>();
    return slot;
}

std::shared_ptr<WinReaderState> findWinState(const DiskReader* self) {
    if (!gWinStateRegistryAlive.load(std::memory_order_acquire)) return nullptr;
    auto& reg = winStateRegistry();
    std::lock_guard<std::mutex> lock(reg.mu);
    auto it = reg.map.find(self);
    return (it == reg.map.end()) ? nullptr : it->second;
}

void eraseWinState(const DiskReader* self) {
    if (!gWinStateRegistryAlive.load(std::memory_order_acquire)) return;
    auto& reg = winStateRegistry();
    std::lock_guard<std::mutex> lock(reg.mu);
    reg.map.erase(self);
}

enum class AsyncIoOutcome {
    Completed,
    TimedOut,
    Wedged
};

AsyncIoOutcome finishOverlappedIo(HANDLE h,
                                  std::unique_ptr<AsyncReadCtx>& ctx,
                                  BOOL immediateOk,
                                  DWORD immediateErr,
                                  DWORD timeoutMs,
                                  const std::shared_ptr<std::atomic<uint32_t>>& inFlightCounter,
                                  DWORD& bytesOut,
                                  DWORD& errOut) {
    bytesOut = 0;
    errOut = ERROR_SUCCESS;
    if (immediateOk) {
        if (GetOverlappedResult(h, &ctx->ol, &bytesOut, FALSE)) {
            return AsyncIoOutcome::Completed;
        }
        errOut = GetLastError();
        return AsyncIoOutcome::Completed;
    }
    if (immediateErr != ERROR_IO_PENDING) {
        errOut = immediateErr;
        return AsyncIoOutcome::Completed;
    }

    const DWORD wr = WaitForSingleObject(ctx->ev, timeoutMs);
    if (wr == WAIT_OBJECT_0) {
        if (GetOverlappedResult(h, &ctx->ol, &bytesOut, FALSE)) {
            return AsyncIoOutcome::Completed;
        }
        errOut = GetLastError();
        return AsyncIoOutcome::Completed;
    }

    // Timeout or wait failure: cancel and wait at most 200ms.
    // NEVER call blocking GetOverlappedResult(..., TRUE) here.
    CancelIoEx(h, &ctx->ol);
    const DWORD cancelWait = WaitForSingleObject(ctx->ev, 200u);
    if (cancelWait == WAIT_OBJECT_0) {
        DWORD br = 0;
        if (GetOverlappedResult(h, &ctx->ol, &br, FALSE)) {
            bytesOut = br;
            return AsyncIoOutcome::Completed;
        }
        const DWORD cancelErr = GetLastError();
        errOut = (wr == WAIT_TIMEOUT && cancelErr == ERROR_OPERATION_ABORTED)
                     ? ERROR_SEM_TIMEOUT
                     : cancelErr;
        return (wr == WAIT_TIMEOUT) ? AsyncIoOutcome::TimedOut : AsyncIoOutcome::Completed;
    }

    // Storage driver IRP is still wedged in kernel retry: transfer ctx ownership
    // to WedgedIoReaper so ctx->ol, ctx->ev, and ctx->buf remain alive until completion.
    if (inFlightCounter) {
        inFlightCounter->fetch_add(1u, std::memory_order_acq_rel);
        ctx->ownerInFlight = inFlightCounter;
    }
    wedgedReaper().enqueue(std::move(ctx));
    errOut = (wr == WAIT_TIMEOUT) ? ERROR_SEM_TIMEOUT : GetLastError();
    return AsyncIoOutcome::Wedged;
}

void parseScsiSense(const UCHAR sense[32], uint8_t& senseKeyOut, uint8_t& ascOut) {
    senseKeyOut = 0;
    ascOut = 0;
    const uint8_t resp = sense[0] & 0x7Fu;
    if (resp == 0x70u || resp == 0x71u) {
        // SPC-4 fixed-format sense data
        senseKeyOut = sense[2] & 0x0Fu;
        ascOut = sense[12];
    } else if (resp == 0x72u || resp == 0x73u) {
        // SPC-4 descriptor-format sense data
        senseKeyOut = sense[1] & 0x0Fu;
        ascOut = sense[2];
    }
}

// Best-effort non-persistent ATA SCT Error Recovery Control (volatile read timer).
// Safe no-op on NVMe, USB bridges without SAT/ATA pass-through, or read-only handles.
bool trySetAtaSctErcMs(HANDLE h, uint16_t readTimeoutMs,
                       const std::shared_ptr<std::atomic<uint32_t>>& inFlightCounter = nullptr) {
    if (h == INVALID_HANDLE_VALUE || h == nullptr) return false;
    if (wedgedReaper().pendingCount() >= WedgedIoReaper::kMaxPending) return false;

    auto sendTransport = [&](bool use48BitWriteLogExt, DWORD& winErrOut, bool& wedgedOut) -> bool {
        winErrOut = ERROR_SUCCESS;
        wedgedOut = false;
        auto ctx = std::make_unique<AsyncReadCtx>();
        if (!ctx->prepareForIo(0)) return false;
        ctx->ataPkt = std::make_unique<AtaPassThroughWithData>();
        AtaPassThroughWithData* pkt = ctx->ataPkt.get();
        std::memset(pkt, 0, sizeof(*pkt));
        pkt->apt.Length = sizeof(ATA_PASS_THROUGH_EX);
        pkt->apt.DataTransferLength = 512u;
        pkt->apt.TimeOutValue = 2u;
        pkt->apt.DataBufferOffset = offsetof(AtaPassThroughWithData, data);
        if (use48BitWriteLogExt) {
            pkt->apt.AtaFlags = ATA_FLAGS_DATA_OUT | ATA_FLAGS_DRDY_REQUIRED | ATA_FLAGS_48BIT_COMMAND;
            pkt->apt.CurrentTaskFile[0] = 0x00u; // Features
            pkt->apt.CurrentTaskFile[1] = 0x01u; // Sector Count = 1
            pkt->apt.CurrentTaskFile[2] = 0xE0u; // LBA Low = Log Address 0xE0 (SCT Command/Status)
            pkt->apt.CurrentTaskFile[3] = 0x00u; // LBA Mid = Page 0
            pkt->apt.CurrentTaskFile[4] = 0x00u; // LBA High = Page 0
            pkt->apt.CurrentTaskFile[5] = 0x00u; // Device
            pkt->apt.CurrentTaskFile[6] = 0x3Fu; // WRITE LOG EXT
        } else {
            pkt->apt.AtaFlags = ATA_FLAGS_DATA_OUT | ATA_FLAGS_DRDY_REQUIRED;
            pkt->apt.CurrentTaskFile[0] = 0xD6u; // SMART WRITE LOG
            pkt->apt.CurrentTaskFile[1] = 0x01u; // Sector Count = 1
            pkt->apt.CurrentTaskFile[2] = 0xE0u; // LBA Low = Log Address 0xE0
            pkt->apt.CurrentTaskFile[3] = 0x4Fu; // SMART signature low
            pkt->apt.CurrentTaskFile[4] = 0xC2u; // SMART signature high
            pkt->apt.CurrentTaskFile[5] = 0x00u; // Device
            pkt->apt.CurrentTaskFile[6] = 0xB0u; // ATA_SMART_CMD
        }
        io_policy::buildAtaSctErcReadPayload(readTimeoutMs, pkt->data);

        BOOL ok = DeviceIoControl(h, IOCTL_ATA_PASS_THROUGH,
                                  pkt, sizeof(*pkt),
                                  pkt, sizeof(*pkt),
                                  nullptr, &ctx->ol);
        DWORD immErr = ok ? ERROR_SUCCESS : GetLastError();
        DWORD bytesOut = 0;
        const AsyncIoOutcome outcome =
            finishOverlappedIo(h, ctx, ok, immErr, 2000u, inFlightCounter, bytesOut, winErrOut);
        if (outcome == AsyncIoOutcome::Wedged) {
            wedgedOut = true;
            return false;
        }
        if (outcome != AsyncIoOutcome::Completed || winErrOut != ERROR_SUCCESS || !ctx) {
            return false;
        }
        // Check returned ATA Status register: ERR (bit 0) and DF (bit 5) must be 0.
        const UCHAR ataStatus = ctx->ataPkt->apt.CurrentTaskFile[6];
        return (ataStatus & 0x21u) == 0u;
    };

    DWORD winErr = ERROR_SUCCESS;
    bool wedged = false;
    if (sendTransport(true, winErr, wedged)) return true;
    if (wedged || winErr == ERROR_ACCESS_DENIED || winErr == ERROR_INVALID_FUNCTION ||
        winErr == ERROR_NOT_SUPPORTED || winErr == ERROR_INVALID_PARAMETER) {
        return false;
    }
    return sendTransport(false, winErr, wedged);
}

HANDLE openHandleWithUnbufferedFallback(const wchar_t* path, DWORD desiredAccess,
                                        DWORD shareMode, DWORD baseFlags,
                                        bool& unbufferedOut) {
    unbufferedOut = false;
    HANDLE h = CreateFileW(path, desiredAccess, shareMode, nullptr, OPEN_EXISTING,
                           baseFlags | FILE_FLAG_NO_BUFFERING, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        unbufferedOut = true;
        return h;
    }
    if (GetLastError() == ERROR_INVALID_PARAMETER) {
        h = CreateFileW(path, desiredAccess, shareMode, nullptr, OPEN_EXISTING,
                        baseFlags, nullptr);
    }
    return h;
}

} // namespace

DiskReader::DiskReader()
    : handle_(INVALID_HANDLE_VALUE), diskSize_(0), sectorSize_(512), currentDriveIndex_(-1), shareWrite_(false) {}

DiskReader::~DiskReader() {
    closeDrive();
    eraseWinState(this);
    if (readEvent_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(readEvent_));
        readEvent_ = nullptr;
    }
}

std::vector<DriveInfo> DiskReader::enumerateDrives() {
    std::vector<DriveInfo> drives;

    for (int i = 0; i < 32; ++i) {
        wchar_t path[64];
        swprintf_s(path, L"\\\\.\\PhysicalDrive%d", i);

        HANDLE h = CreateFileW(path, 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_EXISTING, 0, NULL);

        if (h == INVALID_HANDLE_VALUE) continue;

        DriveInfo info;
        info.index = i;
        info.type = "Unknown";

        // Get geometry
        DISK_GEOMETRY_EX geo;
        DWORD bytesReturned = 0;
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                NULL, 0, &geo, sizeof(geo), &bytesReturned, NULL)) {
            const uint32_t physicalSectorSize = geo.Geometry.BytesPerSector;
            info.sizeBytes = mutatedLogicalSize(static_cast<uint64_t>(geo.DiskSize.QuadPart), physicalSectorSize);
            info.sectorSize = isMutatedSectorSize(physicalSectorSize) ? 512 : physicalSectorSize;
        } else {
            info.sizeBytes = 0;
            info.sectorSize = 512;
        }

        // Get model/serial via STORAGE_PROPERTY_QUERY
        STORAGE_PROPERTY_QUERY query = {};
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;

        uint8_t buffer[4096] = {};
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY,
                &query, sizeof(query), buffer, sizeof(buffer),
                &bytesReturned, NULL) && bytesReturned >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            const size_t validBytes = std::min<size_t>(bytesReturned, sizeof(buffer));
            auto readBoundedStr = [&](DWORD off) -> std::string {
                if (off == 0 || off >= validBytes) return {};
                const char* base = reinterpret_cast<const char*>(buffer + off);
                const size_t maxLen = validBytes - off;
                size_t len = 0;
                while (len < maxLen && base[len] != '\0') ++len;
                return std::string(base, len);
            };
            auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buffer);

            const std::string vendor = readBoundedStr(desc->VendorIdOffset);
            if (!vendor.empty()) {
                info.model = vendor;
            }
            const std::string product = readBoundedStr(desc->ProductIdOffset);
            if (!product.empty()) {
                if (!info.model.empty()) info.model += " ";
                info.model += product;
            }
            info.serial = readBoundedStr(desc->SerialNumberOffset);

            // Detect bus type for SSD/HDD/USB
            switch (desc->BusType) {
                case BusTypeUsb: info.type = "USB"; break;
                case BusTypeNvme: info.type = "SSD"; break;
                case BusTypeSata:
                case BusTypeAta: {
                    info.type = "HDD";
                    STORAGE_PROPERTY_QUERY spq = {};
                    spq.PropertyId = StorageDeviceSeekPenaltyProperty;
                    spq.QueryType = PropertyStandardQuery;
                    DEVICE_SEEK_PENALTY_DESCRIPTOR penalty = {};
                    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY,
                            &spq, sizeof(spq), &penalty, sizeof(penalty),
                            &bytesReturned, NULL) && penalty.Version >= sizeof(DEVICE_SEEK_PENALTY_DESCRIPTOR)) {
                        if (!penalty.IncursSeekPenalty) info.type = "SSD";
                    }
                    break;
                }
                default: info.type = "Unknown"; break;
            }
        }

        // Trim whitespace from model/serial
        auto trim = [](std::string& s) {
            while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
            size_t start = 0;
            while (start < s.length() && (s[start] == ' ' || s[start] == '\0')) start++;
            if (start > 0) s = s.substr(start);
        };
        trim(info.model);
        trim(info.serial);

        drives.push_back(info);
        CloseHandle(h);
    }

    // Enumerate live optical drives (\\.\CdRom0..7) with index base 1000 so
    // CD/DVD/Blu-ray ISO9660/UDF media can be imaged and scanned directly.
    for (int c = 0; c < 8; ++c) {
        wchar_t cdPath[64];
        swprintf_s(cdPath, L"\\\\.\\CdRom%d", c);
        HANDLE h = CreateFileW(cdPath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) continue;
        DISK_GEOMETRY_EX geo{};
        DWORD br = 0;
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0,
                            &geo, sizeof(geo), &br, NULL) && geo.DiskSize.QuadPart > 0) {
            DriveInfo info;
            info.index = 1000 + c;
            info.type = "Optical";
            info.model = "Optical Drive CdRom" + std::to_string(c);
            info.sizeBytes = static_cast<uint64_t>(geo.DiskSize.QuadPart);
            info.sectorSize = geo.Geometry.BytesPerSector ? geo.Geometry.BytesPerSector : 2048u;
            drives.push_back(info);
        }
        CloseHandle(h);
    }

    return drives;
}

namespace {
bool ioctlSyncOverlappedEx(HANDLE h, DWORD code, void* inBuf, DWORD inSize,
                           void* outBuf, DWORD outSize, DWORD* bytesOut) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return false;
    DWORD br = 0;
    BOOL ok = DeviceIoControl(h, code, inBuf, inSize, outBuf, outSize, &br, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        ok = GetOverlappedResult(h, &ov, &br, TRUE);
    }
    CloseHandle(ov.hEvent);
    if (bytesOut) *bytesOut = br;
    return ok != FALSE;
}
bool ioctlSyncOverlapped(HANDLE h, DWORD code, void* outBuf, DWORD outSize, DWORD* bytesOut) {
    return ioctlSyncOverlappedEx(h, code, nullptr, 0, outBuf, outSize, bytesOut);
}
} // namespace

bool DiskReader::openDrive(int driveIndex) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();

    // Fresh session, fresh telemetry (closeDrive may keep the handle null
    // but the counters belong to the previous volume).
    {
        std::lock_guard<std::mutex> lock(badSectorMutex_);
        badSectorReads_.store(0, std::memory_order_release);
        badSectorList_.clear();
    }

    wchar_t path[64];
    if (driveIndex >= 1000 && driveIndex < 1008) {
        swprintf_s(path, L"\\\\.\\CdRom%d", driveIndex - 1000);
    } else {
        swprintf_s(path, L"\\\\.\\PhysicalDrive%d", driveIndex);
    }

    shareWrite_ = false;
    bool unbuffered = false;
    const DWORD baseFlags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS | FILE_FLAG_OVERLAPPED;
    handle_ = openHandleWithUnbufferedFallback(path, GENERIC_READ, FILE_SHARE_READ,
                                               baseFlags, unbuffered);
    if (handle_ == INVALID_HANDLE_VALUE) {
        handle_ = openHandleWithUnbufferedFallback(path, GENERIC_READ,
                                                   FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                   baseFlags, unbuffered);
        if (handle_ != INVALID_HANDLE_VALUE) shareWrite_ = true;
    }

    if (handle_ == INVALID_HANDLE_VALUE) return false;
    auto state = getOrCreateWinState(this);
    state->unbuffered = unbuffered;

    currentDriveIndex_ = driveIndex;
    volumePath_.clear();
    rawFilePath_.clear();
    ewfPath_.clear();
    ewfPathIsHttp_ = false;

    // Get geometry via OVERLAPPED-safe IOCTL (handle_ is FILE_FLAG_OVERLAPPED).
    sectorSize_ = 512;
    physicalSectorSize_ = 0;
    DISK_GEOMETRY_EX geo{};
    DWORD bytesReturned = 0;
    if (ioctlSyncOverlapped(static_cast<HANDLE>(handle_), IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                            &geo, sizeof(geo), &bytesReturned)) {
        diskSize_ = static_cast<uint64_t>(geo.DiskSize.QuadPart);
        if (geo.Geometry.BytesPerSector) {
            physicalSectorSize_ = geo.Geometry.BytesPerSector;
            sectorSize_ = isMutatedSectorSize(physicalSectorSize_) ? 512 : physicalSectorSize_;
            diskSize_ = mutatedLogicalSize(diskSize_, physicalSectorSize_);
        }
    } else {
        GET_LENGTH_INFORMATION len{};
        if (ioctlSyncOverlapped(static_cast<HANDLE>(handle_), IOCTL_DISK_GET_LENGTH_INFO,
                                &len, sizeof(len), &bytesReturned)) {
            diskSize_ = static_cast<uint64_t>(len.Length.QuadPart);
        }
    }

    // Detect non-rotational NVMe/SSD drives via StorageDeviceSeekPenaltyProperty
    // so supportsParallelScan() unlocks multi-queue parallel reads on SSDs while
    // keeping spinning HDDs and optical drives strictly sequential.
    isSolidState_ = false;
    if (driveIndex < 1000) {
        STORAGE_PROPERTY_QUERY spq{};
        spq.PropertyId = StorageDeviceSeekPenaltyProperty;
        spq.QueryType = PropertyStandardQuery;
        DEVICE_SEEK_PENALTY_DESCRIPTOR dspd{};
        DWORD spBytes = 0;
        if (ioctlSyncOverlappedEx(static_cast<HANDLE>(handle_), IOCTL_STORAGE_QUERY_PROPERTY,
                                  &spq, sizeof(spq), &dspd, sizeof(dspd), &spBytes)) {
            if (spBytes >= sizeof(DEVICE_SEEK_PENALTY_DESCRIPTOR) && !dspd.IncursSeekPenalty) {
                isSolidState_ = true;
            }
        }
    }

    return true;
}

bool DiskReader::openVolumePath(const std::string& path) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    {
        std::lock_guard<std::mutex> lock(badSectorMutex_);
        badSectorReads_.store(0, std::memory_order_release);
        badSectorList_.clear();
    }

    std::wstring wpath;
    if (!path.empty()) {
        int wlen = MultiByteToWideChar(CP_UTF8, 0, path.data(), static_cast<int>(path.size()), nullptr, 0);
        if (wlen > 0) {
            wpath.resize(static_cast<size_t>(wlen));
            MultiByteToWideChar(CP_UTF8, 0, path.data(), static_cast<int>(path.size()), wpath.data(), wlen);
        } else {
            return false;
        }
    }
    shareWrite_ = false;
    bool unbuffered = false;
    const DWORD baseFlags =
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_RANDOM_ACCESS | FILE_FLAG_OVERLAPPED;
    HANDLE h = openHandleWithUnbufferedFallback(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                                baseFlags, unbuffered);
    if (h == INVALID_HANDLE_VALUE) {
        h = openHandleWithUnbufferedFallback(wpath.c_str(), GENERIC_READ,
                                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                             baseFlags, unbuffered);
        if (h != INVALID_HANDLE_VALUE) shareWrite_ = true;
    }
    if (h == INVALID_HANDLE_VALUE) return false;
    auto state = getOrCreateWinState(this);
    state->unbuffered = unbuffered;

    handle_ = h;
    currentDriveIndex_ = -1;
    sectorSize_ = 512;
    physicalSectorSize_ = 0;
    diskSize_ = 0;
    volumePath_ = path;
    rawFilePath_.clear();
    ewfPath_.clear();
    ewfPathIsHttp_ = false;

    // On Windows volume handles (\\.\D:, \\.\Volume{...}), IOCTL_DISK_GET_LENGTH_INFO
    // returns the exact partition/volume length, whereas IOCTL_DISK_GET_DRIVE_GEOMETRY_EX
    // returns the underlying physical disk's size. Query length first, geometry for sector size.
    DWORD bytesReturned = 0;
    GET_LENGTH_INFORMATION len{};
    const bool haveLen = ioctlSyncOverlapped(h, IOCTL_DISK_GET_LENGTH_INFO,
                                             &len, sizeof(len), &bytesReturned);
    DISK_GEOMETRY_EX geo{};
    const bool haveGeo = ioctlSyncOverlapped(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                                             &geo, sizeof(geo), &bytesReturned);
    if (haveLen || haveGeo) {
        uint64_t rawSize = haveLen ? static_cast<uint64_t>(len.Length.QuadPart)
                                   : static_cast<uint64_t>(geo.DiskSize.QuadPart);
        if (haveGeo && geo.Geometry.BytesPerSector) {
            physicalSectorSize_ = geo.Geometry.BytesPerSector;
            sectorSize_ = isMutatedSectorSize(physicalSectorSize_) ? 512 : physicalSectorSize_;
            rawSize = mutatedLogicalSize(rawSize, physicalSectorSize_);
        }
        diskSize_ = rawSize;
        return true;
    }

    CloseHandle(h);
    handle_ = INVALID_HANDLE_VALUE;
    state->unbuffered = false;
    volumePath_.clear(); // spec only tracked for successfully opened volumes
    return false;
}

void DiskReader::closeDrive() {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
}

void DiskReader::closeDriveUnlocked() {
    if (handle_ != INVALID_HANDLE_VALUE) {
        CancelIoEx(static_cast<HANDLE>(handle_), nullptr);
        CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = INVALID_HANDLE_VALUE;
    }
    if (auto state = findWinState(this)) {
        if (state->passThroughHandle != INVALID_HANDLE_VALUE) {
            CancelIoEx(state->passThroughHandle, nullptr);
            CloseHandle(state->passThroughHandle);
            state->passThroughHandle = INVALID_HANDLE_VALUE;
        }
        // Bounded drain grace window for any wedged kernel IRPs cancelled above.
        const auto drainDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
        while (state->inFlightReaps &&
               state->inFlightReaps->load(std::memory_order_acquire) > 0u &&
               std::chrono::steady_clock::now() < drainDeadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        state->unbuffered = false;
        state->sptdUnsupported = false;
        state->passThroughOpenTried = false;
        state->sctErcUnsupported = false;
        state->lastSctErcMs = 0;
        state->cachedCtx.reset();
        state->inFlightReaps = std::make_shared<std::atomic<uint32_t>>(0u);
    }
    diskSize_ = 0;
    physicalSectorSize_ = 0;
    currentDriveIndex_ = -1;
    isSolidState_ = false;
    shareWrite_ = false;
    volumePath_.clear();
    rawFilePath_.clear();
    ewfPath_.clear();
    ewfPathIsHttp_ = false;
    raidBackend_.reset();
    memoryVolume_.reset();
    memoryMode_ = false;
    ewfBackend_.reset();
    rawBackend_.reset();
    rawBackendIsHttp_ = false;
    rawBackendIsVhd_ = false;
    xtsKeyLen_ = 0;
    cipherMode_ = DiskCipherMode::Xts;
    SecureZeroMemory(xtsKey_, sizeof(xtsKey_));
    xtsFromBytes_ = 0;
    xtsUnitBytes_ = 0;
    xtsTweakUnitBytes_ = 0;
    SecureZeroMemory(apfsVek_, sizeof(apfsVek_));
    apfsVekSet_ = false;
    if (!zfsSecret_.empty()) {
        volatile char* p = &zfsSecret_[0];
        for (size_t i = 0; i < zfsSecret_.size(); ++i) p[i] = 0;
        zfsSecret_.clear();
    }
    volumeOverlayStart_ = 0;
    volumeOverlayData_.clear();
}

void DiskReader::setRaidBackend(std::shared_ptr<VirtualVolume> raid) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    raidBackend_ = std::move(raid);
    if (raidBackend_) {
        diskSize_ = raidBackend_->capacity();
        sectorSize_ = 512;
        physicalSectorSize_ = 0;
        currentDriveIndex_ = -1;
    }
}

bool DiskReader::hasRaidBackend() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return static_cast<bool>(raidBackend_);
}

std::shared_ptr<VirtualVolume> DiskReader::raidBackend() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return raidBackend_;
}

void DiskReader::attachMemoryVolume(std::vector<uint8_t> image, uint32_t sectorSize) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    // A2: the buffer lives in a shared state so clones reference the SAME
    // bytes (no per-clone copy) and fault injections stay coherent.
    memoryVolume_ = std::make_shared<MemoryVolumeState>();
    memoryVolume_->data = std::move(image);
    sectorSize_ = sectorSize ? sectorSize : 512;
    diskSize_ = memoryVolume_->data.size();
    memoryMode_ = true;
    currentDriveIndex_ = -1;
}

void DiskReader::detachMemoryVolume() {
    std::lock_guard<std::mutex> lock(ioMutex_);
    // Detaching drops this reader's reference; clones keep the shared state.
    memoryVolume_.reset();
    memoryMode_ = false;
    diskSize_ = 0;
}

bool DiskReader::hasMemoryVolume() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return memoryMode_;
}

void DiskReader::setMemoryFaultRange(uint64_t startSector, uint64_t sectorCount) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    if (!memoryVolume_) return;
    // The range lives in the SHARED state: the write must synchronize against
    // reads on clones (their ioMutex_ does not order against this one).
    memoryVolume_->setFaultRange(startSector, sectorCount);
}

void DiskReader::setMemoryShortRange(uint64_t startSector, uint64_t sectorCount) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    if (!memoryVolume_) return;
    memoryVolume_->setShortRange(startSector, sectorCount);
}

void DiskReader::setMemoryReadDelayUs(uint32_t delayUs) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    if (!memoryVolume_) return;
    memoryVolume_->readDelayUs.store(delayUs, std::memory_order_relaxed);
}

bool DiskReader::attachEwfImage(const std::string& pathOrUrl, std::string* errOut) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    auto reader = std::make_unique<EwfReader>();
    std::string err;
    if (!reader->open(pathOrUrl, err)) {
        if (errOut) *errOut = err;
        return false;
    }
    ewfBackend_ = std::move(reader);
    sectorSize_ = ewfBackend_->bytesPerSector();
    diskSize_ = ewfBackend_->imageBytes();
    currentDriveIndex_ = -1;
    ewfPath_ = pathOrUrl; // A2: clone() re-parses from this path
    ewfPathIsHttp_ = isHttpUrl(pathOrUrl);
    return true;
}

bool DiskReader::attachVhdMemory(std::vector<uint8_t> image, std::string* errOut) {
    std::vector<uint8_t> payload;
    std::string err;
    if (!extractFixedVhdPayload(image.data(), image.size(), payload, err)) {
        if (errOut) *errOut = err;
        return false;
    }
    attachMemoryVolume(std::move(payload), 512);
    return true;
}

bool DiskReader::attachVhdFile(const std::string& path, std::string* errOut) {
    std::string streamErr;
    uint32_t detectedSectorSize = 512;
    if (auto src = openVirtualDiskByteSource(path, streamErr, &detectedSectorSize)) {
        std::lock_guard<std::mutex> lock(ioMutex_);
        closeDriveUnlocked();
        rawBackend_ = std::move(src);
        rawBackendIsHttp_ = false;
        rawBackendIsVhd_ = true;
        sectorSize_ = (detectedSectorSize == 4096u) ? 4096u : 512u;
        diskSize_ = rawBackend_->size();
        currentDriveIndex_ = -1;
        rawFilePath_ = path;
        return true;
    }
    if (!streamErr.empty()) {
        if (errOut) *errOut = streamErr;
        return false;
    }
    std::vector<uint8_t> payload;
    std::string err;
    if (!extractVhdFile(path, payload, err)) {
        if (errOut) *errOut = err;
        return false;
    }
    attachMemoryVolume(std::move(payload), 512);
    return true;
}

bool DiskReader::attachRawFile(const std::string& path, std::string* errOut) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    std::string err;
    std::unique_ptr<ByteSource> src;
    const bool isAff4Ext = path.size() >= 5 &&
                           (path.compare(path.size() - 5, 5, ".aff4") == 0 ||
                            path.compare(path.size() - 5, 5, ".AFF4") == 0);
    if (isAff4Ext) {
        src = aff4::openAff4ByteSource(path, err);
    } else {
        src = openFileByteSource(path, err);
    }
    if (!src) {
        if (errOut) *errOut = err;
        return false;
    }
    rawBackend_ = std::move(src);
    rawBackendIsHttp_ = false;
    sectorSize_ = 512;
    diskSize_ = rawBackend_->size();
    currentDriveIndex_ = -1;
    rawFilePath_ = path; // A2: clone() re-opens this path
    return true;
}

bool DiskReader::attachHttpRawImage(const std::string& url, std::string* errOut) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    std::string err;
    auto src = openHttpByteSource(url, err);
    if (!src) {
        if (errOut) *errOut = err;
        return false;
    }
    rawBackend_ = std::move(src);
    rawBackendIsHttp_ = true;
    sectorSize_ = 512;
    diskSize_ = rawBackend_->size();
    currentDriveIndex_ = -1;
    return true;
}

void DiskReader::detachImageBackend() {
    std::lock_guard<std::mutex> lock(ioMutex_);
    ewfBackend_.reset();
    rawBackend_.reset();
    rawBackendIsHttp_ = false;
    if (!memoryMode_ && handle_ == INVALID_HANDLE_VALUE && !raidBackend_) {
        diskSize_ = 0;
    }
}

bool DiskReader::hasImageBackend() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return static_cast<bool>(ewfBackend_) || static_cast<bool>(rawBackend_);
}

bool DiskReader::setXtsFvek(const uint8_t* key, size_t keyBytes) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    if (!key || (keyBytes != 32 && keyBytes != 64)) {
        xtsKeyLen_ = 0;
        cipherMode_ = DiskCipherMode::Xts;
        SecureZeroMemory(xtsKey_, sizeof(xtsKey_));
        return false;
    }
    std::memcpy(xtsKey_, key, keyBytes);
    xtsKeyLen_ = static_cast<uint8_t>(keyBytes);
    cipherMode_ = DiskCipherMode::Xts;
    return true;
}

bool DiskReader::setBitLockerFvek(const uint8_t* key, size_t keyBytes, DiskCipherMode mode) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    const bool validLen =
        (mode == DiskCipherMode::Xts && (keyBytes == 32 || keyBytes == 64)) ||
        (mode == DiskCipherMode::BitLockerAes128Cbc && (keyBytes == 16 || keyBytes == 32 || keyBytes == 64)) ||
        (mode == DiskCipherMode::BitLockerAes256Cbc && (keyBytes == 32 || keyBytes == 64)) ||
        (mode == DiskCipherMode::BitLockerAes128CbcElephant && (keyBytes == 32 || keyBytes == 64)) ||
        (mode == DiskCipherMode::BitLockerAes256CbcElephant && keyBytes == 64) ||
        ((mode == DiskCipherMode::VeraCryptSerpent || mode == DiskCipherMode::VeraCryptTwofish ||
          mode == DiskCipherMode::VeraCryptCamellia) && keyBytes == 64) ||
        ((mode == DiskCipherMode::VeraCryptAesTwofish || mode == DiskCipherMode::VeraCryptSerpentAes ||
          mode == DiskCipherMode::VeraCryptTwofishSerpent ||
          mode == DiskCipherMode::VeraCryptCamelliaSerpent) && keyBytes == 128) ||
        ((mode == DiskCipherMode::VeraCryptAesTwofishSerpent || mode == DiskCipherMode::VeraCryptSerpentTwofishAes) && keyBytes == 192) ||
        ((mode == DiskCipherMode::WdInitio1607 || mode == DiskCipherMode::WdJMicron538 ||
          mode == DiskCipherMode::WdSymwave6316 || mode == DiskCipherMode::WdOxford943) &&
         (keyBytes == 16 || keyBytes == 32));
    if (!key || !validLen) {
        xtsKeyLen_ = 0;
        cipherMode_ = DiskCipherMode::Xts;
        SecureZeroMemory(xtsKey_, sizeof(xtsKey_));
        return false;
    }
    std::memcpy(xtsKey_, key, keyBytes);
    xtsKeyLen_ = static_cast<uint8_t>(keyBytes);
    cipherMode_ = mode;
    return true;
}

bool DiskReader::setXtsFvek128(const uint8_t* key32, size_t n) {
    return setXtsFvek(key32, n);
}

void DiskReader::setXtsDecryptFrom(uint64_t byteOffset) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    xtsFromBytes_ = byteOffset;
}

void DiskReader::setXtsUnitBytes(uint32_t unitBytes) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    xtsUnitBytes_ = unitBytes;
}

void DiskReader::setXtsTweakUnitBytes(uint32_t unitBytes) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    xtsTweakUnitBytes_ = unitBytes;
}

uint64_t DiskReader::xtsDecryptFromBytes() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return xtsFromBytes_;
}

void DiskReader::clearXtsFvek() {
    std::lock_guard<std::mutex> lock(ioMutex_);
    xtsKeyLen_ = 0;
    cipherMode_ = DiskCipherMode::Xts;
    SecureZeroMemory(xtsKey_, sizeof(xtsKey_));
    xtsFromBytes_ = 0;
    xtsUnitBytes_ = 0;
    xtsTweakUnitBytes_ = 0;
    volumeOverlayStart_ = 0;
    volumeOverlayData_.clear();
}

bool DiskReader::hasXtsFvek() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return xtsKeyLen_ == 16 || xtsKeyLen_ == 32 || xtsKeyLen_ == 64 ||
           xtsKeyLen_ == 128 || xtsKeyLen_ == 192;
}

size_t DiskReader::xtsFvekBytes() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return xtsKeyLen_;
}

bool DiskReader::setApfsVek(const uint8_t vek[32]) {
    if (!vek) return false;
    std::lock_guard<std::mutex> lock(ioMutex_);
    std::memcpy(apfsVek_, vek, 32);
    apfsVekSet_ = true;
    return true;
}

void DiskReader::clearApfsVek() {
    std::lock_guard<std::mutex> lock(ioMutex_);
    SecureZeroMemory(apfsVek_, sizeof(apfsVek_));
    apfsVekSet_ = false;
}

void DiskReader::copyXtsFvekFrom(const DiskReader& src) {
    if (this == &src) return;
    uint8_t key[192]{};
    uint8_t len = 0;
    DiskCipherMode mode = DiskCipherMode::Xts;
    uint64_t from = 0;
    uint32_t unit = 0;
    uint32_t tweakUnit = 0;
    uint8_t vek[32]{};
    bool vekSet = false;
    uint64_t ovStart = 0;
    std::vector<uint8_t> ovData;
    std::string zfsSec;
    {
        std::lock_guard<std::mutex> lock(src.ioMutex_);
        len = src.xtsKeyLen_;
        mode = src.cipherMode_;
        from = src.xtsFromBytes_;
        unit = src.xtsUnitBytes_;
        tweakUnit = src.xtsTweakUnitBytes_;
        if (len == 16 || len == 32 || len == 64 || len == 128 || len == 192) {
            std::memcpy(key, src.xtsKey_, len);
        }
        vekSet = src.apfsVekSet_;
        if (vekSet) std::memcpy(vek, src.apfsVek_, 32);
        ovStart = src.volumeOverlayStart_;
        ovData = src.volumeOverlayData_;
        zfsSec = src.zfsSecret_;
    }
    if (len == 16 || len == 32 || len == 64 || len == 128 || len == 192) {
        setBitLockerFvek(key, len, mode);
        setXtsDecryptFrom(from);
        setXtsUnitBytes(unit);
        setXtsTweakUnitBytes(tweakUnit);
    } else {
        clearXtsFvek();
    }
    if (!ovData.empty()) setVolumeOverlay(ovStart, std::move(ovData));
    else clearVolumeOverlay();
    // The FileVault2 VEK rides along: recovery, preview and content-search
    // readers are fresh objects that must decrypt with the scan session's key.
    if (vekSet) setApfsVek(vek); else clearApfsVek();
    if (!zfsSec.empty()) {
        setZfsSecret(zfsSec);
        volatile char* p = &zfsSec[0];
        for (size_t i = 0; i < zfsSec.size(); ++i) p[i] = 0;
    } else {
        clearZfsSecret();
    }
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(vek, sizeof(vek));
}

void DiskReader::noteBadRead(uint64_t offsetBytes, uint32_t sizeBytes) {
    uint32_t ss = sectorSize_ ? sectorSize_ : 512;
    uint64_t startSector = offsetBytes / ss;
    uint64_t count = (sizeBytes + ss - 1) / ss;
    std::lock_guard<std::mutex> lock(badSectorMutex_);
    badSectorReads_.fetch_add(count, std::memory_order_release);
    // Keep a bounded, representative sample for the map.
    for (uint64_t i = 0; i < count && badSectorList_.size() < kMaxBadSamples; ++i) {
        // Sub-sample large failures so one dead region doesn't fill the cap.
        if (count > kMaxBadSamples && (i % (count / kMaxBadSamples + 1)) != 0) continue;
        badSectorList_.push_back(startSector + i);
    }
}

void DiskReader::mergeBadSectorTelemetryFrom(const DiskReader& src) {
    if (this == &src) return;
    std::lock_guard<std::mutex> lockSrc(src.badSectorMutex_);
    const uint64_t srcReads = src.badSectorReads_.load(std::memory_order_relaxed);
    if (srcReads == 0 && src.badSectorList_.empty()) return;
    std::lock_guard<std::mutex> lockDst(badSectorMutex_);
    badSectorReads_.fetch_add(srcReads, std::memory_order_release);
    for (uint64_t s : src.badSectorList_) {
        if (badSectorList_.size() >= kMaxBadSamples) break;
        badSectorList_.push_back(s);
    }
}

uint64_t DiskReader::getBadSectorReads() const {
    return badSectorReads_.load(std::memory_order_acquire);
}

std::vector<uint64_t> DiskReader::getBadSectors() const {
    std::lock_guard<std::mutex> lock(badSectorMutex_);
    return badSectorList_;
}

ReadResult DiskReader::readSectors(uint64_t offsetBytes, uint32_t sizeBytes, uint8_t* buffer) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    ReadResult result;

    if (sectorSize_ == 0) sectorSize_ = 512;

    if (memoryMode_) {
        if (!memoryVolume_) {
            result.error = "No drive opened";
            return result;
        }
        const MemoryVolumeState& mv = *memoryVolume_;
        if (const uint32_t delayUs = mv.readDelayUs.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::microseconds(delayUs));
        }
        if (offsetBytes % sectorSize_ != 0 || sizeBytes % sectorSize_ != 0) {
            result.error = "Read offset and size must be sector-aligned";
            return result;
        }
        if (sizeBytes == 0) {
            result.success = true;
            return result;
        }
        // Test hook: a read overlapping the injected fault range fails. The
        // range lives in the shared state (clones included) — snapshot it
        // under its own lock so (start,count) is consistent.
        const auto [fStart, fCount] = mv.faultRange();
        if (fCount > 0) {
            const uint64_t first = offsetBytes / sectorSize_;
            const uint64_t last = first + sizeBytes / sectorSize_ - 1;
            if (first <= fStart + fCount - 1 && fStart <= last) {
                result.error = "injected memory fault range";
                noteBadRead(offsetBytes, sizeBytes);
                return result;
            }
        }
        const auto [sStart, sCount] = mv.shortRange();
        if (sCount > 0) {
            const uint64_t first = offsetBytes / sectorSize_;
            const uint64_t last = first + sizeBytes / sectorSize_ - 1;
            if (first <= sStart + sCount - 1 && sStart <= last) {
                result.success = true;
                result.bytesRead = 0;
                noteBadRead(offsetBytes, sizeBytes);
                return result;
            }
        }
        if (offsetBytes > mv.data.size() || sizeBytes > mv.data.size() - offsetBytes) {
            std::memset(buffer, 0, sizeBytes);
            if (offsetBytes < mv.data.size()) {
                size_t avail = static_cast<size_t>(
                    std::min<uint64_t>(sizeBytes, mv.data.size() - offsetBytes));
                std::memcpy(buffer, mv.data.data() + offsetBytes, avail);
                result.bytesRead = static_cast<uint64_t>(avail);
                const uint32_t decBytes = static_cast<uint32_t>((avail / sectorSize_) * sectorSize_);
                if (decBytes > 0) maybeDecryptXts(offsetBytes, decBytes, buffer);
            }
            noteBadRead(offsetBytes, sizeBytes);
            result.success = true;
            result.paddedZeros = true;
            return result;
        }
        std::memcpy(buffer, mv.data.data() + offsetBytes, sizeBytes);
        result.success = true;
        result.bytesRead = sizeBytes;
        maybeDecryptXts(offsetBytes, sizeBytes, buffer);
        return result;
    }

    if (ewfBackend_) {
        if (offsetBytes % sectorSize_ != 0 || sizeBytes % sectorSize_ != 0) {
            result.error = "Read offset and size must be sector-aligned";
            return result;
        }
        std::string err;
        if (!ewfBackend_->read(offsetBytes, buffer, sizeBytes, err)) {
            result.error = err.empty() ? "ewf read failed" : err;
            noteBadRead(offsetBytes, sizeBytes);
            return result;
        }
        result.success = true;
        result.bytesRead = sizeBytes;
        maybeDecryptXts(offsetBytes, sizeBytes, buffer);
        return result;
    }

    if (rawBackend_) {
        if (offsetBytes % sectorSize_ != 0 || sizeBytes % sectorSize_ != 0) {
            result.error = "Read offset and size must be sector-aligned";
            return result;
        }
        if (offsetBytes > rawBackend_->size() || sizeBytes > rawBackend_->size() - offsetBytes) {
            result.error = "read past end of image";
            noteBadRead(offsetBytes, sizeBytes);
            return result;
        }
        if (!rawBackend_->read(offsetBytes, buffer, sizeBytes)) {
            result.error = rawBackend_->lastError();
            noteBadRead(offsetBytes, sizeBytes);
            return result;
        }
        result.success = true;
        result.bytesRead = sizeBytes;
        maybeDecryptXts(offsetBytes, sizeBytes, buffer);
        return result;
    }

    if (raidBackend_) {
        if (offsetBytes % sectorSize_ != 0 || sizeBytes % sectorSize_ != 0) {
            result.error = "Read offset and size must be sector-aligned";
            return result;
        }
        try {
            auto data = raidBackend_->read(static_cast<size_t>(offsetBytes),
                                           static_cast<size_t>(sizeBytes));
            if (data.size() < sizeBytes) {
                std::memset(buffer, 0, sizeBytes);
                if (!data.empty()) {
                    std::memcpy(buffer, data.data(), data.size());
                    const uint32_t decBytes = static_cast<uint32_t>((data.size() / sectorSize_) * sectorSize_);
                    if (decBytes > 0) maybeDecryptXts(offsetBytes, decBytes, buffer);
                }
                noteBadRead(offsetBytes, sizeBytes);
                result.success = true;
                result.paddedZeros = true;
                result.bytesRead = sizeBytes;
                return result;
            }
            std::memcpy(buffer, data.data(), sizeBytes);
            result.success = true;
            result.bytesRead = sizeBytes;
            maybeDecryptXts(offsetBytes, sizeBytes, buffer);
            return result;
        } catch (const std::exception& e) {
            result.error = e.what();
            std::memset(buffer, 0, sizeBytes);
            noteBadRead(offsetBytes, sizeBytes);
            result.paddedZeros = true;
            return result;
        }
    }

    if (handle_ == INVALID_HANDLE_VALUE) {
        result.error = "No drive opened";
        return result;
    }
    if (sizeBytes == 0) {
        result.success = true;
        return result;
    }

    if (offsetBytes % sectorSize_ != 0 || sizeBytes % sectorSize_ != 0) {
        result.error = "Read offset and size must be sector-aligned";
        return result;
    }

    const bool mutateSectors = sectorSize_ == 512 && isMutatedSectorSize(physicalSectorSize_);
    uint64_t deviceOffset = offsetBytes;
    uint64_t deviceReadSize = sizeBytes;
    if (mutateSectors) {
        MutatedSectorReadPlan plan;
        if (!planMutatedSectorRead(offsetBytes, sizeBytes, physicalSectorSize_, plan) ||
            plan.physicalSize > UINT32_MAX) {
            result.error = "sector mutation read out of range";
            return result;
        }
        if (plan.physicalSize == 0) {
            result.success = true;
            return result;
        }
        deviceOffset = plan.physicalOffset;
        deviceReadSize = plan.physicalSize;
    }

    auto state = getOrCreateWinState(this);
    const DWORD waitMs = readTimeoutMs_ ? static_cast<DWORD>(readTimeoutMs_) : 5000u;
    const auto policy = io_policy::getIoErrorPolicy();
    constexpr uint32_t kMaxPerReaderWedged = 8u;
    constexpr uint32_t kMaxBounceChunk = 4u * 1024u * 1024u;

    auto ensureCtx = [&](size_t neededBufBytes) -> bool {
        if (!state->cachedCtx) {
            state->cachedCtx = std::make_unique<AsyncReadCtx>();
        }
        return state->cachedCtx->buf.ensureCapacity(neededBufBytes);
    };

    enum class SptdAttemptStatus {
        SkippedOrUnsupported,
        Succeeded,
        Failed
    };

    const bool sptdEligibleBase =
        (currentDriveIndex_ >= 0 && currentDriveIndex_ < 1000) &&
        !mutateSectors &&
        (sectorSize_ == 512u || sectorSize_ == 4096u) &&
        (readTimeoutMs_ > 0u && readTimeoutMs_ <= 5000u) &&
        (sizeBytes <= 1024u * 1024u) &&
        ((sizeBytes / sectorSize_) > 0u && (sizeBytes / sectorSize_) <= 2048u);

    auto trySptdRead = [&](DWORD& bytesReadOut, DWORD& errOut, bool& wedgedOut) -> SptdAttemptStatus {
        bytesReadOut = 0;
        errOut = ERROR_SUCCESS;
        wedgedOut = false;
        if (!sptdEligibleBase || state->sptdUnsupported) {
            return SptdAttemptStatus::SkippedOrUnsupported;
        }
        if (state->inFlightReaps->load(std::memory_order_acquire) >= kMaxPerReaderWedged ||
            wedgedReaper().pendingCount() >= WedgedIoReaper::kMaxPending) {
            errOut = ERROR_BUSY;
            return SptdAttemptStatus::Failed;
        }
        if (!state->passThroughOpenTried) {
            state->passThroughOpenTried = true;
            wchar_t ptPath[64];
            swprintf_s(ptPath, L"\\\\.\\PhysicalDrive%d", currentDriveIndex_);
            // Dedicated pass-through handle (read-only READ(16) + volatile SCT ERC only;
            // primary handle_ stays strictly GENERIC_READ).
            state->passThroughHandle = CreateFileW(
                ptPath,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                nullptr);
        }
        HANDLE ptHandle = (state->passThroughHandle != INVALID_HANDLE_VALUE)
                              ? state->passThroughHandle
                              : static_cast<HANDLE>(handle_);

        // Best-effort volatile ATA SCT ERC so SATA drives abort bad sectors within readTimeoutMs_.
        if (!state->sctErcUnsupported && state->lastSctErcMs != readTimeoutMs_) {
            const uint16_t ercMs = static_cast<uint16_t>((std::min<uint32_t>)(readTimeoutMs_, 60000u));
            if (trySetAtaSctErcMs(ptHandle, ercMs, state->inFlightReaps)) {
                state->lastSctErcMs = readTimeoutMs_;
            } else {
                state->sctErcUnsupported = true;
            }
        }

        if (!ensureCtx(sizeBytes)) {
            errOut = ERROR_NOT_ENOUGH_MEMORY;
            return SptdAttemptStatus::Failed;
        }
        auto& ctx = state->cachedCtx;
        if (!ctx->prepareForIo(0)) {
            errOut = GetLastError();
            return SptdAttemptStatus::Failed;
        }
        if (!ctx->sptdPkt) {
            ctx->sptdPkt = std::make_unique<ScsiPassThroughDirectWithSense>();
        }
        ScsiPassThroughDirectWithSense* pkt = ctx->sptdPkt.get();
        std::memset(pkt, 0, sizeof(*pkt));
        const uint64_t lba = offsetBytes / sectorSize_;
        const uint32_t blockCount = sizeBytes / sectorSize_;
        pkt->sptd.Length = sizeof(SCSI_PASS_THROUGH_DIRECT);
        pkt->sptd.CdbLength = 16u;
        pkt->sptd.SenseInfoLength = static_cast<UCHAR>(sizeof(pkt->sense));
        pkt->sptd.DataIn = SCSI_IOCTL_DATA_IN;
        pkt->sptd.DataTransferLength = sizeBytes;
        pkt->sptd.TimeOutValue = (std::max<ULONG>)(1u, static_cast<ULONG>((readTimeoutMs_ + 999u) / 1000u));
        pkt->sptd.DataBuffer = ctx->buf.data();
        pkt->sptd.SenseInfoOffset = static_cast<ULONG>(offsetof(ScsiPassThroughDirectWithSense, sense));
        io_policy::buildScsiRead16Cdb(lba, blockCount, pkt->sptd.Cdb);

        BOOL ok = DeviceIoControl(ptHandle, IOCTL_SCSI_PASS_THROUGH_DIRECT,
                                  pkt, sizeof(*pkt),
                                  pkt, sizeof(*pkt),
                                  nullptr, &ctx->ol);
        DWORD immErr = ok ? ERROR_SUCCESS : GetLastError();
        DWORD ioctlBytes = 0;
        const AsyncIoOutcome outcome =
            finishOverlappedIo(ptHandle, ctx, ok, immErr, waitMs, state->inFlightReaps, ioctlBytes, errOut);
        if (outcome == AsyncIoOutcome::Wedged) {
            wedgedOut = true;
            return SptdAttemptStatus::Failed;
        }
        if (outcome == AsyncIoOutcome::TimedOut) {
            return SptdAttemptStatus::Failed;
        }
        if (errOut != ERROR_SUCCESS) {
            if (errOut == ERROR_INVALID_FUNCTION || errOut == ERROR_NOT_SUPPORTED ||
                errOut == ERROR_INVALID_PARAMETER || errOut == ERROR_ACCESS_DENIED) {
                state->sptdUnsupported = true;
                return SptdAttemptStatus::SkippedOrUnsupported;
            }
            return SptdAttemptStatus::Failed;
        }
        if (!ctx || !ctx->sptdPkt) {
            errOut = ERROR_IO_DEVICE;
            return SptdAttemptStatus::Failed;
        }
        const UCHAR scsiStatus = ctx->sptdPkt->sptd.ScsiStatus;
        if (scsiStatus == 0x00u) {
            bytesReadOut = (std::min<DWORD>)(ctx->sptdPkt->sptd.DataTransferLength, sizeBytes);
            if (bytesReadOut > 0) {
                std::memcpy(buffer, ctx->buf.data(), bytesReadOut);
            }
            return SptdAttemptStatus::Succeeded;
        }
        if (scsiStatus == 0x02u) { // CHECK CONDITION
            uint8_t senseKey = 0;
            uint8_t asc = 0;
            parseScsiSense(ctx->sptdPkt->sense, senseKey, asc);
            if (senseKey == 0x01u && ctx->sptdPkt->sptd.DataTransferLength > 0u) {
                // RECOVERED ERROR: data was recovered by drive ECC.
                bytesReadOut = (std::min<DWORD>)(ctx->sptdPkt->sptd.DataTransferLength, sizeBytes);
                std::memcpy(buffer, ctx->buf.data(), bytesReadOut);
                return SptdAttemptStatus::Succeeded;
            }
            if (senseKey == 0x05u && (asc == 0x20u || asc == 0x24u)) {
                // ILLEGAL REQUEST: READ(16) unsupported by bridge/target -> fall back to ReadFile.
                state->sptdUnsupported = true;
                return SptdAttemptStatus::SkippedOrUnsupported;
            }
            errOut = (senseKey == 0x03u) ? ERROR_CRC : ERROR_IO_DEVICE;
            return SptdAttemptStatus::Failed;
        }
        errOut = ERROR_IO_DEVICE;
        return SptdAttemptStatus::Failed;
    };

    auto tryAlignedReadFile = [&](DWORD& bytesReadOut, DWORD& errOut, bool& wedgedOut,
                                  uint8_t* dstOut, uint64_t readOff, uint64_t readLen) -> bool {
        bytesReadOut = 0;
        errOut = ERROR_SUCCESS;
        wedgedOut = false;

        if (mutateSectors) {
            if (state->inFlightReaps->load(std::memory_order_acquire) >= kMaxPerReaderWedged ||
                wedgedReaper().pendingCount() >= WedgedIoReaper::kMaxPending) {
                errOut = ERROR_BUSY;
                return false;
            }
            if (!ensureCtx(static_cast<size_t>(readLen))) {
                errOut = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            auto& ctx = state->cachedCtx;
            if (!ctx->prepareForIo(readOff)) {
                errOut = GetLastError();
                return false;
            }
            BOOL bRead = ReadFile(static_cast<HANDLE>(handle_), ctx->buf.data(),
                                  static_cast<DWORD>(readLen), nullptr, &ctx->ol);
            DWORD immErr = bRead ? ERROR_SUCCESS : GetLastError();
            DWORD br = 0;
            const AsyncIoOutcome outcome =
                finishOverlappedIo(static_cast<HANDLE>(handle_), ctx, bRead, immErr, waitMs,
                                   state->inFlightReaps, br, errOut);
            if (outcome == AsyncIoOutcome::Wedged) {
                wedgedOut = true;
                return false;
            }
            if (outcome != AsyncIoOutcome::Completed || errOut != ERROR_SUCCESS || !ctx) {
                return false;
            }
            bytesReadOut = static_cast<DWORD>(
                copyMutatedSectorWindow(ctx->buf.data(), br, offsetBytes, sizeBytes,
                                        physicalSectorSize_, dstOut));
            return true;
        }

        uint64_t done = 0;
        while (done < readLen) {
            if (state->inFlightReaps->load(std::memory_order_acquire) >= kMaxPerReaderWedged ||
                wedgedReaper().pendingCount() >= WedgedIoReaper::kMaxPending) {
                errOut = ERROR_BUSY;
                return false;
            }
            const uint32_t chunkLen = static_cast<uint32_t>(
                (std::min<uint64_t>)(readLen - done, static_cast<uint64_t>(kMaxBounceChunk)));
            if (!ensureCtx(chunkLen)) {
                errOut = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            auto& ctx = state->cachedCtx;
            if (!ctx->prepareForIo(readOff + done)) {
                errOut = GetLastError();
                return false;
            }
            // Offset and length remain exact sectorSize_ multiples (never expanded to 4 KiB
            // when sectorSize_ == 512), while ctx->buf is 4096-byte aligned for NO_BUFFERING.
            BOOL bRead = ReadFile(static_cast<HANDLE>(handle_), ctx->buf.data(),
                                  chunkLen, nullptr, &ctx->ol);
            DWORD immErr = bRead ? ERROR_SUCCESS : GetLastError();
            DWORD br = 0;
            const AsyncIoOutcome outcome =
                finishOverlappedIo(static_cast<HANDLE>(handle_), ctx, bRead, immErr, waitMs,
                                   state->inFlightReaps, br, errOut);
            if (outcome == AsyncIoOutcome::Wedged) {
                wedgedOut = true;
                return false;
            }
            if (outcome != AsyncIoOutcome::Completed || errOut != ERROR_SUCCESS || !ctx) {
                return false;
            }
            const DWORD toCopy = (std::min<DWORD>)(br, chunkLen);
            if (toCopy > 0) {
                std::memcpy(dstOut + done, ctx->buf.data(), toCopy);
                done += toCopy;
            }
            if (br < chunkLen) {
                break; // short read / EOF
            }
        }
        bytesReadOut = static_cast<DWORD>(done);
        return true;
    };

    DWORD bytesRead = 0;
    DWORD err = ERROR_SUCCESS;
    bool succeeded = false;
    bool wedged = false;

    for (int attempt = 0; ; ++attempt) {
        bytesRead = 0;
        err = ERROR_SUCCESS;
        wedged = false;

        const SptdAttemptStatus sptdSt = trySptdRead(bytesRead, err, wedged);
        if (sptdSt == SptdAttemptStatus::Succeeded) {
            succeeded = true;
            break;
        }
        if (sptdSt == SptdAttemptStatus::SkippedOrUnsupported) {
            if (tryAlignedReadFile(bytesRead, err, wedged, buffer, deviceOffset, deviceReadSize)) {
                succeeded = true;
                break;
            }
        }

        if (policy.shouldSkip(static_cast<uint32_t>(err))) break;
        if (attempt >= policy.maxRetries) break;
        if (wedged && state->inFlightReaps->load(std::memory_order_acquire) >= kMaxPerReaderWedged) break;
    }

    if (succeeded) {
        result.success = true;
        result.bytesRead = bytesRead;
        if (bytesRead > 0) {
            maybeDecryptXts(offsetBytes, static_cast<uint32_t>(bytesRead), buffer);
        }
        return result;
    }

    if (err == ERROR_SEM_TIMEOUT) {
        result.error = "Read timed out (" + std::to_string(waitMs) + "ms)";
    } else {
        result.error = "ReadFile failed: error " + std::to_string(err);
        if (err == ERROR_CRC || err == ERROR_IO_DEVICE || policy.shouldSkip(static_cast<uint32_t>(err))) {
            result.bytesRead = 0;
            result.error += " (bad sector)";
        }
    }
    noteBadRead(offsetBytes, sizeBytes);
    return result;
}

uint64_t DiskReader::getDiskSize() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    if (raidBackend_) return raidBackend_->capacity();
    return diskSize_;
}
uint32_t DiskReader::getSectorSize() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return sectorSize_;
}
int DiskReader::getDriveIndex() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return currentDriveIndex_;
}
bool DiskReader::openedWithWriteShare() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return shareWrite_;
}
bool DiskReader::isOpen() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return handle_ != INVALID_HANDLE_VALUE || memoryMode_ || static_cast<bool>(raidBackend_) ||
           static_cast<bool>(ewfBackend_) || static_cast<bool>(rawBackend_);
}

} // namespace byteback
#endif

