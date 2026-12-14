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
#include <cstdio>

namespace byteback {

// CA-007: bounded, representative bad-sector sample list (shared by
// noteBadRead and mergeBadSectorTelemetryFrom).
static constexpr size_t kMaxBadSamples = 4096;

DiskReader::DiskReader()
    : handle_(INVALID_HANDLE_VALUE), diskSize_(0), sectorSize_(512), currentDriveIndex_(-1), shareWrite_(false) {}

DiskReader::~DiskReader() {
    closeDrive();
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
        badSectorReads_ = 0;
        badSectorList_.clear();
    }

    wchar_t path[64];
    if (driveIndex >= 1000 && driveIndex < 1008) {
        swprintf_s(path, L"\\\\.\\CdRom%d", driveIndex - 1000);
    } else {
        swprintf_s(path, L"\\\\.\\PhysicalDrive%d", driveIndex);
    }

    shareWrite_ = false;
    handle_ = CreateFileW(path, GENERIC_READ,
        FILE_SHARE_READ,
        NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS | FILE_FLAG_OVERLAPPED,
        NULL);
    if (handle_ == INVALID_HANDLE_VALUE) {
        handle_ = CreateFileW(path, GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS | FILE_FLAG_OVERLAPPED,
            NULL);
        if (handle_ != INVALID_HANDLE_VALUE) shareWrite_ = true;
    }

    if (handle_ == INVALID_HANDLE_VALUE) return false;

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
        badSectorReads_ = 0;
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
    HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ,
        FILE_SHARE_READ,
        nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_RANDOM_ACCESS | FILE_FLAG_OVERLAPPED,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(wpath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_RANDOM_ACCESS | FILE_FLAG_OVERLAPPED,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) shareWrite_ = true;
    }
    if (h == INVALID_HANDLE_VALUE) return false;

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
    volumePath_.clear(); // spec only tracked for successfully opened volumes
    return false;
}

void DiskReader::closeDrive() {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
}

void DiskReader::closeDriveUnlocked() {
    if (handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = INVALID_HANDLE_VALUE;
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
    if (auto src = openVirtualDiskByteSource(path, streamErr)) {
        std::lock_guard<std::mutex> lock(ioMutex_);
        closeDriveUnlocked();
        rawBackend_ = std::move(src);
        rawBackendIsHttp_ = false;
        rawBackendIsVhd_ = true;
        sectorSize_ = 512;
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
    badSectorReads_ += count;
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
    if (src.badSectorReads_ == 0 && src.badSectorList_.empty()) return;
    std::lock_guard<std::mutex> lockDst(badSectorMutex_);
    badSectorReads_ += src.badSectorReads_;
    for (uint64_t s : src.badSectorList_) {
        if (badSectorList_.size() >= kMaxBadSamples) break;
        badSectorList_.push_back(s);
    }
}

uint64_t DiskReader::getBadSectorReads() const {
    std::lock_guard<std::mutex> lock(badSectorMutex_);
    return badSectorReads_;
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
    std::vector<uint8_t> mutationScratch;
    uint8_t* deviceBuffer = buffer;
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
        mutationScratch.resize(static_cast<size_t>(plan.physicalSize));
        deviceOffset = plan.physicalOffset;
        deviceReadSize = plan.physicalSize;
        deviceBuffer = mutationScratch.data();
    }

    if (readEvent_ == nullptr) {
        readEvent_ = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!readEvent_) {
            result.error = "Failed to create event";
            return result;
        }
    } else {
        ResetEvent(static_cast<HANDLE>(readEvent_));
    }
    HANDLE hEvent = static_cast<HANDLE>(readEvent_);

    OVERLAPPED ol = {0};
    ol.Offset = static_cast<DWORD>(deviceOffset & 0xFFFFFFFF);
    ol.OffsetHigh = static_cast<DWORD>(deviceOffset >> 32);
    ol.hEvent = hEvent;

    BOOL bRead = ReadFile(static_cast<HANDLE>(handle_), deviceBuffer,
                          static_cast<DWORD>(deviceReadSize), NULL, &ol);
    DWORD err = bRead ? ERROR_SUCCESS : GetLastError();
    DWORD bytesRead = 0;

    if (!bRead && err == ERROR_IO_PENDING) {
        const DWORD waitMs = readTimeoutMs_ ? readTimeoutMs_ : 5000u;
        DWORD waitRes = WaitForSingleObject(hEvent, waitMs);
        if (waitRes == WAIT_TIMEOUT) {
            CancelIoEx(static_cast<HANDLE>(handle_), &ol);
            GetOverlappedResult(static_cast<HANDLE>(handle_), &ol, &bytesRead, TRUE);
            result.error = "Read timed out (5000ms)";
            result.success = false;
            noteBadRead(offsetBytes, sizeBytes);
            return result;
        } else if (waitRes == WAIT_OBJECT_0) {
            bRead = GetOverlappedResult(static_cast<HANDLE>(handle_), &ol, &bytesRead, FALSE);
            if (!bRead) err = GetLastError();
        } else {
            CancelIoEx(static_cast<HANDLE>(handle_), &ol);
            GetOverlappedResult(static_cast<HANDLE>(handle_), &ol, &bytesRead, TRUE);
            result.error = "Wait failed: " + std::to_string(GetLastError());
            result.success = false;
            return result;
        }
    } else if (bRead) {
        bRead = GetOverlappedResult(static_cast<HANDLE>(handle_), &ol, &bytesRead, FALSE);
        if (!bRead) err = GetLastError();
    }

    if (bRead) {
        result.success = true;
        if (mutateSectors) {
            result.bytesRead = copyMutatedSectorWindow(mutationScratch.data(), bytesRead,
                                                       offsetBytes, sizeBytes,
                                                       physicalSectorSize_, buffer);
            if (result.bytesRead > 0) {
                maybeDecryptXts(offsetBytes, static_cast<uint32_t>(result.bytesRead), buffer);
            }
        } else {
            result.bytesRead = bytesRead;
            maybeDecryptXts(offsetBytes, static_cast<uint32_t>(bytesRead), buffer);
        }
    } else {
        // Selective OS I/O error-code skip/retry policy (DMDE 4.4 parity):
        // retry transient errors up to io_policy::maxErrorRetries() unless skipped.
        const int maxRetries = io_policy::shouldSkipErrorCode(static_cast<uint32_t>(err))
                                   ? 0
                                   : io_policy::maxErrorRetries();
        for (int attempt = 0; attempt < maxRetries && !bRead; ++attempt) {
            ResetEvent(hEvent);
            OVERLAPPED retryOl{};
            retryOl.Offset = static_cast<DWORD>(deviceOffset & 0xFFFFFFFF);
            retryOl.OffsetHigh = static_cast<DWORD>((deviceOffset >> 32) & 0xFFFFFFFF);
            retryOl.hEvent = hEvent;
            DWORD retryBytes = 0;
            BOOL rb = ReadFile(static_cast<HANDLE>(handle_), deviceBuffer,
                               static_cast<DWORD>(deviceReadSize), &retryBytes, &retryOl);
            DWORD rerr = rb ? ERROR_SUCCESS : GetLastError();
            if (!rb && rerr == ERROR_IO_PENDING) {
                const DWORD waitMs = readTimeoutMs_ ? readTimeoutMs_ : 5000u;
                if (WaitForSingleObject(hEvent, waitMs) == WAIT_OBJECT_0) {
                    rb = GetOverlappedResult(static_cast<HANDLE>(handle_), &retryOl, &retryBytes, FALSE);
                    if (!rb) rerr = GetLastError();
                } else {
                    CancelIoEx(static_cast<HANDLE>(handle_), &retryOl);
                    GetOverlappedResult(static_cast<HANDLE>(handle_), &retryOl, &retryBytes, TRUE);
                    rb = FALSE;
                    rerr = ERROR_SEM_TIMEOUT;
                }
            }
            if (rb) {
                bRead = TRUE;
                bytesRead = retryBytes;
                break;
            }
            err = rerr;
            if (io_policy::shouldSkipErrorCode(static_cast<uint32_t>(err))) break;
        }
        if (bRead) {
            result.success = true;
            if (mutateSectors) {
                result.bytesRead = copyMutatedSectorWindow(mutationScratch.data(), bytesRead,
                                                           offsetBytes, sizeBytes,
                                                           physicalSectorSize_, buffer);
                if (result.bytesRead > 0) {
                    maybeDecryptXts(offsetBytes, static_cast<uint32_t>(result.bytesRead), buffer);
                }
            } else {
                result.bytesRead = bytesRead;
                maybeDecryptXts(offsetBytes, static_cast<uint32_t>(bytesRead), buffer);
            }
            return result;
        }
        result.error = "ReadFile failed: error " + std::to_string(err);
        if (err == ERROR_CRC || err == ERROR_IO_DEVICE || io_policy::shouldSkipErrorCode(static_cast<uint32_t>(err))) {
            result.bytesRead = 0;
            result.error += " (bad sector)";
        }
        noteBadRead(offsetBytes, sizeBytes);
    }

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

