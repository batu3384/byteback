#ifndef _WIN32
// ponytail: minimal POSIX disk reader — memory + file/EWF backends; no PhysicalDrive yet.
#include "byteback_io.h"
#include "io/sector_mutation.h"
#include "io/io_error_policy.h"
#include "imager/ewf_reader.h"
#include "io/byte_source.h"
#include "io/vhd_source.h"
#include "io/aff4_source.h"
#include "crypto/byteback_aes.h"
#include "fs/virtual_raid.h" // CA-056: raidBackend_->capacity() needs the complete type

#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <thread>
#include <chrono>
#include <algorithm>
#include <exception>
#include <fstream>
#include <sstream>
#include <unordered_map>

#ifdef __linux__
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <linux/fs.h> // BLKGETSIZE64, BLKSSZGET
#include <scsi/sg.h>  // SG_IO, sg_io_hdr_t
#elif defined(__APPLE__)
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/disk.h> // DKIOCGETBLOCKCOUNT/DKIOCGETBLOCKSIZE
#endif

namespace byteback {

// CA-007: bounded, representative bad-sector sample list (shared by
// noteBadRead and mergeBadSectorTelemetryFrom).
static constexpr size_t kMaxBadSamples = 4096;

namespace {

struct PosixReaderState {
    bool directIo = false;
    bool sgIoUnsupported = false;
    io_policy::AlignedBounceBuffer bounce;
};

std::atomic<bool> gPosixStateRegistryAlive{true};

struct PosixStateRegistry {
    std::mutex mu;
    std::unordered_map<const DiskReader*, std::shared_ptr<PosixReaderState>> map;
    ~PosixStateRegistry() {
        gPosixStateRegistryAlive.store(false, std::memory_order_release);
    }
};

PosixStateRegistry& posixStateRegistry() {
    static PosixStateRegistry reg;
    return reg;
}

std::shared_ptr<PosixReaderState> getOrCreatePosixState(const DiskReader* self) {
    if (!gPosixStateRegistryAlive.load(std::memory_order_acquire)) {
        return std::make_shared<PosixReaderState>();
    }
    auto& reg = posixStateRegistry();
    std::lock_guard<std::mutex> lock(reg.mu);
    auto& slot = reg.map[self];
    if (!slot) slot = std::make_shared<PosixReaderState>();
    return slot;
}

std::shared_ptr<PosixReaderState> findPosixState(const DiskReader* self) {
    if (!gPosixStateRegistryAlive.load(std::memory_order_acquire)) return nullptr;
    auto& reg = posixStateRegistry();
    std::lock_guard<std::mutex> lock(reg.mu);
    auto it = reg.map.find(self);
    return (it == reg.map.end()) ? nullptr : it->second;
}

void erasePosixState(const DiskReader* self) {
    if (!gPosixStateRegistryAlive.load(std::memory_order_acquire)) return;
    auto& reg = posixStateRegistry();
    std::lock_guard<std::mutex> lock(reg.mu);
    reg.map.erase(self);
}

int openBlockFdDirect(const std::string& path, bool& directOut) {
    directOut = false;
#if defined(__linux__) && defined(O_DIRECT)
    const int fd = open(path.c_str(), O_RDONLY | O_DIRECT);
    if (fd >= 0) {
        directOut = true;
        return fd;
    }
    if (errno == EINVAL) {
        return open(path.c_str(), O_RDONLY);
    }
    return -1;
#else
    return open(path.c_str(), O_RDONLY);
#endif
}

#ifdef __linux__
void parsePosixScsiSense(const uint8_t sense[32], uint8_t& senseKeyOut, uint8_t& ascOut) {
    senseKeyOut = 0;
    ascOut = 0;
    const uint8_t resp = sense[0] & 0x7Fu;
    if (resp == 0x70u || resp == 0x71u) {
        senseKeyOut = sense[2] & 0x0Fu;
        ascOut = sense[12];
    } else if (resp == 0x72u || resp == 0x73u) {
        senseKeyOut = sense[1] & 0x0Fu;
        ascOut = sense[2];
    }
}
#endif

} // namespace

DiskReader::DiskReader()
    : handle_(reinterpret_cast<void*>(-1)), diskSize_(0), sectorSize_(512), currentDriveIndex_(-1),
      shareWrite_(false) {}

DiskReader::~DiskReader() {
    closeDrive();
    erasePosixState(this);
}

namespace {

// Whole-disk block devices, sorted so the index mapping is stable within a
// boot. Linux: /sys/block minus virtual devices. macOS: /dev/diskN.
std::vector<std::string> listBlockDeviceNames() {
    std::vector<std::string> out;
#ifdef __linux__
    DIR* d = opendir("/sys/block");
    if (!d) return out;
    while (dirent* ent = readdir(d)) {
        const std::string name = ent->d_name;
        if (name.empty() || name[0] == '.') continue;
        // Virtual devices are never evidence: ramdisks, zram, loop and
        // device-mapper virtual nodes (physical dm members still appear
        // as their own sd/nvme entries).
        if (name.compare(0, 4, "loop") == 0 || name.compare(0, 3, "ram") == 0 ||
            name.compare(0, 4, "zram") == 0 || name.compare(0, 3, "dm-") == 0)
            continue;
        out.push_back(name);
    }
    closedir(d);
#elif defined(__APPLE__)
    DIR* d = opendir("/dev");
    if (!d) return out;
    while (dirent* ent = readdir(d)) {
        const std::string name = ent->d_name;
        // Whole disks are /dev/diskN exactly — diskNsM are partitions.
        if (name.compare(0, 4, "disk") != 0) continue;
        const char* tail = name.c_str() + 4;
        if (*tail == '\0') continue;
        bool digitsOnly = true;
        for (const char* c = tail; *c; ++c) {
            if (*c < '0' || *c > '9') { digitsOnly = false; break; }
        }
        if (digitsOnly) out.push_back(name);
    }
    closedir(d);
#endif
    std::sort(out.begin(), out.end());
    return out;
}

#ifdef __linux__
std::string sysfsRead(const std::string& path) {
    std::ifstream in(path);
    std::string val;
    std::getline(in, val);
    while (!val.empty() && (val.back() == ' ' || val.back() == '\t' || val.back() == '\n')) val.pop_back();
    return val;
}
#endif

bool queryBlockGeometry(int fd, uint64_t& sizeBytes, uint32_t& sectorSize) {
#ifdef __linux__
    unsigned long long bytes = 0;
    int ss = 0;
    if (ioctl(fd, BLKGETSIZE64, &bytes) != 0) return false;
    if (ioctl(fd, BLKSSZGET, &ss) != 0 || ss <= 0) ss = 512;
    sizeBytes = static_cast<uint64_t>(bytes);
    sectorSize = static_cast<uint32_t>(ss);
    return sizeBytes > 0;
#elif defined(__APPLE__)
    uint64_t blocks = 0;
    uint32_t blockSize = 0;
    if (ioctl(fd, DKIOCGETBLOCKCOUNT, &blocks) != 0) return false;
    if (ioctl(fd, DKIOCGETBLOCKSIZE, &blockSize) != 0 || blockSize == 0) blockSize = 512;
    sizeBytes = blocks * static_cast<uint64_t>(blockSize);
    sectorSize = blockSize;
    return sizeBytes > 0;
#else
    (void)fd; (void)sizeBytes; (void)sectorSize;
    return false;
#endif
}

} // namespace

std::vector<DriveInfo> DiskReader::enumerateDrives() {
    std::vector<DriveInfo> out;
    const auto names = listBlockDeviceNames();
    int index = 0;
    for (const std::string& name : names) {
        DriveInfo info{};
        info.index = index++;
        info.sectorSize = 512;
        info.type = "Unknown";
#ifdef __linux__
        const std::string base = "/sys/block/" + name + "/";
        info.model = sysfsRead(base + "device/model");
        if (info.model.empty()) info.model = sysfsRead(base + "device/name");
        info.serial = sysfsRead(base + "device/serial");
        const std::string sizeStr = sysfsRead(base + "size"); // in 512-byte units
        try {
            info.sizeBytes = static_cast<uint64_t>(std::stoull(sizeStr)) * 512ull;
        } catch (...) { info.sizeBytes = 0; }
        const bool rotational = sysfsRead(base + "queue/rotational") == "1";
        const bool removable = sysfsRead(base + "removable") == "1";
        info.type = removable ? "USB" : (rotational ? "HDD" : "SSD");
#elif defined(__APPLE__)
        // IOKit would give exact model/SSD data; the /dev scan is the portable
        // floor — size is fixed up by a probe open below when readable.
        info.model = name;
#endif
        const std::string dev = "/dev/" + name;
        const int fd = open(dev.c_str(), O_RDONLY);
        if (fd >= 0) {
            uint64_t sz = 0;
            uint32_t ss = 512;
            if (queryBlockGeometry(fd, sz, ss)) {
                info.sizeBytes = mutatedLogicalSize(sz, ss);
                info.sectorSize = isMutatedSectorSize(ss) ? 512 : ss;
            }
            close(fd);
        }
        out.push_back(info);
    }
    return out;
}

bool DiskReader::openedWithWriteShare() const { return false; }

bool DiskReader::openDrive(int index) {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    const auto names = listBlockDeviceNames();
    if (index < 0 || static_cast<size_t>(index) >= names.size()) return false;
    const std::string dev = "/dev/" + names[static_cast<size_t>(index)];
    bool directIo = false;
    const int fd = openBlockFdDirect(dev, directIo);
    if (fd < 0) return false;
    uint64_t sz = 0;
    uint32_t ss = 512;
    if (!queryBlockGeometry(fd, sz, ss)) {
        close(fd);
        return false;
    }
    handle_ = reinterpret_cast<void*>(static_cast<intptr_t>(fd));
    physicalSectorSize_ = ss;
    sectorSize_ = isMutatedSectorSize(ss) ? 512 : ss;
    diskSize_ = mutatedLogicalSize(sz, ss);
    currentDriveIndex_ = index;
    auto state = getOrCreatePosixState(this);
    state->directIo = directIo;
    state->sgIoUnsupported = false;
    return true;
}

bool DiskReader::openVolumePath(const std::string& path) {
    // POSIX spelling of a volume device: /dev/sdXN, /dev/nvme0n1pM, /dev/diskNsM.
    if (path.compare(0, 5, "/dev/") != 0) return false;
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    bool directIo = false;
    const int fd = openBlockFdDirect(path, directIo);
    if (fd < 0) return false;
    uint64_t sz = 0;
    uint32_t ss = 512;
    if (!queryBlockGeometry(fd, sz, ss)) {
        close(fd);
        return false;
    }
    handle_ = reinterpret_cast<void*>(static_cast<intptr_t>(fd));
    physicalSectorSize_ = ss;
    sectorSize_ = isMutatedSectorSize(ss) ? 512 : ss;
    diskSize_ = mutatedLogicalSize(sz, ss);
    currentDriveIndex_ = -1;
    volumePath_ = path;
    auto state = getOrCreatePosixState(this);
    state->directIo = directIo;
    state->sgIoUnsupported = false;
    return true;
}

void DiskReader::closeDrive() {
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
}

void DiskReader::closeDriveUnlocked() {
    if (handle_ != reinterpret_cast<void*>(-1)) {
        close(static_cast<int>(reinterpret_cast<intptr_t>(handle_)));
        handle_ = reinterpret_cast<void*>(-1);
    }
    if (auto state = findPosixState(this)) {
        state->directIo = false;
        state->sgIoUnsupported = false;
        state->bounce.reset();
    }
    diskSize_ = 0;
    physicalSectorSize_ = 0;
    currentDriveIndex_ = -1;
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
    volatile uint8_t* p = xtsKey_;
    for (size_t i = 0; i < sizeof(xtsKey_); ++i) p[i] = 0;
    xtsFromBytes_ = 0;
    xtsUnitBytes_ = 0;
    xtsTweakUnitBytes_ = 0;
    volatile uint8_t* vp = apfsVek_;
    for (size_t i = 0; i < sizeof(apfsVek_); ++i) vp[i] = 0;
    apfsVekSet_ = false;
    if (!zfsSecret_.empty()) {
        volatile char* zp = &zfsSecret_[0];
        for (size_t i = 0; i < zfsSecret_.size(); ++i) zp[i] = 0;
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
}

void DiskReader::detachMemoryVolume() {
    std::lock_guard<std::mutex> lock(ioMutex_);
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
    if (errOut) *errOut = "http raw image requires Windows WinHTTP build";
    return false;
}

void DiskReader::detachImageBackend() {
    std::lock_guard<std::mutex> lock(ioMutex_);
    ewfBackend_.reset();
    rawBackend_.reset();
}

bool DiskReader::hasImageBackend() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return static_cast<bool>(ewfBackend_) || static_cast<bool>(rawBackend_);
}

bool DiskReader::setXtsFvek(const uint8_t* key, size_t keyBytes) {
    // Parity with disk_reader_win.cpp: key fields are mutated under ioMutex_
    // (readSectors may run concurrently and reads xtsKeyLen_/xtsKey_).
    std::lock_guard<std::mutex> lock(ioMutex_);
    if (!key || (keyBytes != 32 && keyBytes != 64)) {
        xtsKeyLen_ = 0;
        cipherMode_ = DiskCipherMode::Xts;
        volatile uint8_t* p = xtsKey_;
        for (size_t i = 0; i < sizeof(xtsKey_); ++i) p[i] = 0;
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
        volatile uint8_t* p = xtsKey_;
        for (size_t i = 0; i < sizeof(xtsKey_); ++i) p[i] = 0;
        return false;
    }
    std::memcpy(xtsKey_, key, keyBytes);
    xtsKeyLen_ = static_cast<uint8_t>(keyBytes);
    cipherMode_ = mode;
    return true;
}

bool DiskReader::setXtsFvek128(const uint8_t* key32, size_t n) { return setXtsFvek(key32, n); }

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
    std::lock_guard<std::mutex> lock(ioMutex_); // parity with disk_reader_win.cpp
    xtsKeyLen_ = 0;
    cipherMode_ = DiskCipherMode::Xts;
    volatile uint8_t* p = xtsKey_;
    for (size_t i = 0; i < sizeof(xtsKey_); ++i) p[i] = 0;
    xtsFromBytes_ = 0;
    xtsUnitBytes_ = 0;
    xtsTweakUnitBytes_ = 0;
    volumeOverlayStart_ = 0;
    volumeOverlayData_.clear();
}

bool DiskReader::hasXtsFvek() const {
    std::lock_guard<std::mutex> lock(ioMutex_); // parity with disk_reader_win.cpp
    return xtsKeyLen_ == 16 || xtsKeyLen_ == 32 || xtsKeyLen_ == 64 ||
           xtsKeyLen_ == 128 || xtsKeyLen_ == 192;
}

size_t DiskReader::xtsFvekBytes() const {
    std::lock_guard<std::mutex> lock(ioMutex_); // parity with disk_reader_win.cpp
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
    volatile uint8_t* p = apfsVek_;
    for (size_t i = 0; i < sizeof(apfsVek_); ++i) p[i] = 0;
    apfsVekSet_ = false;
}

void DiskReader::copyXtsFvekFrom(const DiskReader& src) {
    if (this == &src) return; // parity with disk_reader_win.cpp: self-copy would deadlock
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
    // parity with disk_reader_win.cpp: the FileVault2 VEK rides along so
    // recovery/preview/content-search readers decrypt with the session key.
    if (vekSet) setApfsVek(vek); else clearApfsVek();
    if (!zfsSec.empty()) {
        setZfsSecret(zfsSec);
        volatile char* zp = &zfsSec[0];
        for (size_t i = 0; i < zfsSec.size(); ++i) zp[i] = 0;
        zfsSec.clear();
    } else {
        clearZfsSecret();
    }
    volatile uint8_t* p = key;
    for (size_t i = 0; i < sizeof(key); ++i) p[i] = 0;
    volatile uint8_t* q = vek;
    for (size_t i = 0; i < sizeof(vek); ++i) q[i] = 0;
}

ReadResult DiskReader::readSectors(uint64_t offsetBytes, uint32_t sizeBytes, uint8_t* buffer) {
    ReadResult result;
    std::lock_guard<std::mutex> lock(ioMutex_);
    if (sectorSize_ == 0) sectorSize_ = 512;
    if (offsetBytes % sectorSize_ != 0 || sizeBytes % sectorSize_ != 0) {
        result.error = "Read offset and size must be sector-aligned";
        return result;
    }
    if (memoryMode_) {
        if (!memoryVolume_) {
            result.error = "No drive opened";
            return result;
        }
        if (sizeBytes == 0) {
            result.success = true;
            return result;
        }
        const MemoryVolumeState& mv = *memoryVolume_;
        if (const uint32_t delayUs = mv.readDelayUs.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::microseconds(delayUs));
        }
        // Test hook: a read overlapping the injected fault range fails. The
        // range lives in the shared state (clones included) — snapshot it
        // under its own lock so (start,count) is consistent.
        const auto [fStart, fCount] = mv.faultRange();
        if (fCount > 0 && sectorSize_ > 0) {
            const uint64_t first = offsetBytes / sectorSize_;
            const uint64_t last = first + sizeBytes / sectorSize_ - 1;
            if (first <= fStart + fCount - 1 && fStart <= last) {
                result.error = "injected memory fault range";
                noteBadRead(offsetBytes, sizeBytes);
                return result;
            }
        }
        const auto [sStart, sCount] = mv.shortRange();
        if (sCount > 0 && sectorSize_ > 0) {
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
            // Overrun parity with disk_reader_win.cpp: zero-fill the tail,
            // report success with paddedZeros and count the bad read — the
            // imaging pipeline depends on reads at the volume edge not
            // failing outright.
            std::memset(buffer, 0, sizeBytes);
            if (offsetBytes < mv.data.size()) {
                const size_t avail = static_cast<size_t>(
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
        std::string err;
        if (ewfBackend_->read(offsetBytes, buffer, sizeBytes, err)) {
            result.success = true;
            result.bytesRead = sizeBytes;
            maybeDecryptXts(offsetBytes, sizeBytes, buffer);
        } else {
            result.error = err;
            noteBadRead(offsetBytes, sizeBytes); // parity with disk_reader_win.cpp
        }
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
            noteBadRead(offsetBytes, sizeBytes); // parity with disk_reader_win.cpp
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
    if (handle_ != reinterpret_cast<void*>(-1)) {
        if (sizeBytes == 0) {
            result.success = true;
            return result;
        }
        if (offsetBytes > diskSize_ || sizeBytes > diskSize_ - offsetBytes) {
            result.error = "read past end of drive";
            noteBadRead(offsetBytes, sizeBytes);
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

        const int fd = static_cast<int>(reinterpret_cast<intptr_t>(handle_));
        auto state = getOrCreatePosixState(this);
        const auto policy = io_policy::getIoErrorPolicy();
        constexpr uint32_t kMaxBounceChunk = 4u * 1024u * 1024u;

#ifdef __linux__
        enum class SgIoAttemptStatus {
            SkippedOrUnsupported,
            Succeeded,
            Failed
        };

        // SG_IO READ(16) uses raw disk LBA 0 (not partition-relative LBA), so it
        // is strictly restricted to whole-disk handles (currentDriveIndex_ >= 0).
        const bool sgIoEligibleBase =
            (readTimeoutMs_ > 0u) &&
            (currentDriveIndex_ >= 0) &&
            !mutateSectors &&
            (sectorSize_ == 512u || sectorSize_ == 4096u) &&
            (sizeBytes <= 1024u * 1024u) &&
            ((sizeBytes / sectorSize_) > 0u && (sizeBytes / sectorSize_) <= 2048u);

        auto trySgIoRead16 = [&](int& errCodeOut) -> SgIoAttemptStatus {
            errCodeOut = 0;
            if (!sgIoEligibleBase || state->sgIoUnsupported) {
                return SgIoAttemptStatus::SkippedOrUnsupported;
            }
            if (!state->bounce.ensureCapacity(sizeBytes)) {
                errCodeOut = ENOMEM;
                return SgIoAttemptStatus::Failed;
            }

            uint8_t cdb[16]{};
            const uint64_t lba = offsetBytes / sectorSize_;
            const uint32_t blockCount = sizeBytes / sectorSize_;
            io_policy::buildScsiRead16Cdb(lba, blockCount, cdb);

            uint8_t sense[32]{};
            sg_io_hdr_t ioHdr{};
            ioHdr.interface_id = 'S';
            ioHdr.dxfer_direction = SG_DXFER_FROM_DEV;
            ioHdr.cmd_len = 16u;
            ioHdr.mx_sb_len = static_cast<unsigned char>(sizeof(sense));
            ioHdr.dxfer_len = sizeBytes;
            ioHdr.dxferp = state->bounce.data();
            ioHdr.cmdp = cdb;
            ioHdr.sbp = sense;
            ioHdr.timeout = readTimeoutMs_;

            int rc = -1;
            do {
                rc = ioctl(fd, SG_IO, &ioHdr);
            } while (rc < 0 && errno == EINTR);

            if (rc < 0) {
                const int e = errno;
                if (e == ENOTTY || e == EINVAL || e == EOPNOTSUPP || e == EPERM || e == EACCES) {
                    state->sgIoUnsupported = true;
                    return SgIoAttemptStatus::SkippedOrUnsupported;
                }
                errCodeOut = e;
                return SgIoAttemptStatus::Failed;
            }

            const uint32_t transferred =
                (ioHdr.resid >= 0 && static_cast<uint32_t>(ioHdr.resid) <= sizeBytes)
                    ? (sizeBytes - static_cast<uint32_t>(ioHdr.resid))
                    : 0u;

            if ((ioHdr.info & SG_INFO_OK_MASK) == SG_INFO_OK) {
                if (transferred == sizeBytes) {
                    std::memcpy(buffer, state->bounce.data(), sizeBytes);
                    return SgIoAttemptStatus::Succeeded;
                }
                errCodeOut = EIO;
                return SgIoAttemptStatus::Failed;
            }

            // Linux SCSI host_status codes (DID_NO_CONNECT=0x01, DID_TIME_OUT=0x03, DID_BAD_TARGET=0x04)
            constexpr unsigned short kHostDidNoConnect = 0x01u;
            constexpr unsigned short kHostDidTimeOut = 0x03u;
            constexpr unsigned short kHostDidBadTarget = 0x04u;
            if (ioHdr.host_status == kHostDidTimeOut) {
                errCodeOut = ETIMEDOUT;
                return SgIoAttemptStatus::Failed;
            }
            if (ioHdr.host_status == kHostDidNoConnect || ioHdr.host_status == kHostDidBadTarget) {
                errCodeOut = ENXIO;
                return SgIoAttemptStatus::Failed;
            }
            if (ioHdr.status == 0x02u && ioHdr.sb_len_wr >= 14u) {
                uint8_t senseKey = 0;
                uint8_t asc = 0;
                parsePosixScsiSense(sense, senseKey, asc);
                if (senseKey == 0x01u && transferred == sizeBytes) {
                    std::memcpy(buffer, state->bounce.data(), sizeBytes);
                    return SgIoAttemptStatus::Succeeded;
                }
                if (senseKey == 0x05u && (asc == 0x20u || asc == 0x24u)) {
                    state->sgIoUnsupported = true;
                    return SgIoAttemptStatus::SkippedOrUnsupported;
                }
            }
            errCodeOut = EIO;
            return SgIoAttemptStatus::Failed;
        };
#endif

        auto tryAlignedPread = [&](int& errCodeOut, bool& eofHitOut, uint64_t& doneBytesOut) -> bool {
            errCodeOut = 0;
            eofHitOut = false;
            doneBytesOut = 0;

            auto disableDirectIoOnEinval = [&]() -> bool {
#if defined(__linux__) && defined(O_DIRECT)
                if (!state->directIo) return false;
                const int fl = fcntl(fd, F_GETFL);
                if (fl >= 0 && fcntl(fd, F_SETFL, fl & ~O_DIRECT) == 0) {
                    state->directIo = false;
                    return true;
                }
#endif
                return false;
            };

            if (mutateSectors) {
                if (!state->bounce.ensureCapacity(static_cast<size_t>(deviceReadSize))) {
                    errCodeOut = ENOMEM;
                    return false;
                }
                uint64_t done = 0;
                while (done < deviceReadSize) {
                    const ssize_t n = pread(fd, state->bounce.data() + done,
                                            static_cast<size_t>(deviceReadSize - done),
                                            static_cast<off_t>(deviceOffset + done));
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno == EINVAL && disableDirectIoOnEinval()) continue;
                        errCodeOut = errno;
                        doneBytesOut = done;
                        return false;
                    }
                    if (n == 0) {
                        eofHitOut = true;
                        doneBytesOut = done;
                        return false;
                    }
                    done += static_cast<uint64_t>(n);
                }
                doneBytesOut = done;
                return true;
            }

            uint64_t done = 0;
            while (done < deviceReadSize) {
                const uint32_t chunkLen = static_cast<uint32_t>(
                    (std::min<uint64_t>)(deviceReadSize - done, static_cast<uint64_t>(kMaxBounceChunk)));
                if (!state->bounce.ensureCapacity(chunkLen)) {
                    errCodeOut = ENOMEM;
                    doneBytesOut = done;
                    return false;
                }
                uint32_t chunkDone = 0;
                while (chunkDone < chunkLen) {
                    const ssize_t n = pread(fd, state->bounce.data() + chunkDone,
                                            static_cast<size_t>(chunkLen - chunkDone),
                                            static_cast<off_t>(deviceOffset + done + chunkDone));
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno == EINVAL && disableDirectIoOnEinval()) continue;
                        errCodeOut = errno;
                        doneBytesOut = done + chunkDone;
                        return false;
                    }
                    if (n == 0) {
                        eofHitOut = true;
                        doneBytesOut = done + chunkDone;
                        return false;
                    }
                    chunkDone += static_cast<uint32_t>(n);
                }
                std::memcpy(buffer + done, state->bounce.data(), chunkDone);
                done += chunkDone;
            }
            doneBytesOut = done;
            return true;
        };

        int errCode = 0;
        bool eofHit = false;
        uint64_t doneBytes = 0;
        bool succeeded = false;
        bool usedSgIo = false;

        for (int attempt = 0; ; ++attempt) {
            errCode = 0;
            eofHit = false;
            doneBytes = 0;
            usedSgIo = false;

#ifdef __linux__
            const SgIoAttemptStatus sgSt = trySgIoRead16(errCode);
            if (sgSt == SgIoAttemptStatus::Succeeded) {
                succeeded = true;
                usedSgIo = true;
                doneBytes = sizeBytes;
                break;
            }
            if (sgSt == SgIoAttemptStatus::SkippedOrUnsupported) {
                if (tryAlignedPread(errCode, eofHit, doneBytes)) {
                    succeeded = true;
                    break;
                }
            }
#else
            if (tryAlignedPread(errCode, eofHit, doneBytes)) {
                succeeded = true;
                break;
            }
#endif
            if (eofHit) break;
            if (policy.shouldSkip(static_cast<uint32_t>(errCode))) break;
            const bool retryableErr = (errCode == EIO || errCode == ETIMEDOUT || errCode == ENXIO);
            if (!retryableErr || attempt >= policy.maxRetries) break;
        }

        if (succeeded) {
            result.success = true;
            if (mutateSectors && !usedSgIo) {
                result.bytesRead = copyMutatedSectorWindow(state->bounce.data(), doneBytes,
                                                           offsetBytes, sizeBytes,
                                                           physicalSectorSize_, buffer);
                if (result.bytesRead > 0) {
                    maybeDecryptXts(offsetBytes, static_cast<uint32_t>(result.bytesRead), buffer);
                }
            } else {
                result.bytesRead = sizeBytes;
                maybeDecryptXts(offsetBytes, sizeBytes, buffer);
            }
            return result;
        }

        if (eofHit) {
            result.error = "drive read returned eof early";
        } else {
            result.error = std::string("drive read failed: ") + std::strerror(errCode);
            if (errCode == EIO || errCode == ETIMEDOUT || policy.shouldSkip(static_cast<uint32_t>(errCode))) {
                result.error += " (bad sector)";
            }
        }
        if (mutateSectors || doneBytes >= sizeBytes) {
            noteBadRead(offsetBytes, sizeBytes);
        } else {
            noteBadRead(offsetBytes + doneBytes, sizeBytes - static_cast<uint32_t>(doneBytes));
        }
        return result;
    }
    result.error = "No drive opened";
    return result;
}

uint64_t DiskReader::getDiskSize() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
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

uint64_t DiskReader::getBadSectorReads() const {
    return badSectorReads_.load(std::memory_order_acquire);
}

std::vector<uint64_t> DiskReader::getBadSectors() const {
    std::lock_guard<std::mutex> lock(badSectorMutex_);
    return badSectorList_;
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

bool DiskReader::isOpen() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    return memoryMode_ || static_cast<bool>(raidBackend_) || static_cast<bool>(ewfBackend_) ||
           static_cast<bool>(rawBackend_) || handle_ != reinterpret_cast<void*>(-1);
}

void DiskReader::noteBadRead(uint64_t offsetBytes, uint32_t sizeBytes) {
    // Parity with disk_reader_win.cpp: bounded, representative bad-sector
    // samples behind badSectorMutex_. The POSIX no-op blinded the UI's
    // bad-sector map for every non-Windows backend.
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

} // namespace byteback
#endif
