#pragma once

#include "io/byte_source.h"
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <cctype>
#include <algorithm>
#include <mutex>
#include <atomic>
#include <functional>
#include <memory>
#include <utility>

namespace byteback {

namespace crypto {
struct XtsCipherContext;
} // namespace crypto

class VirtualRaid;
class EwfReader;
class ByteSource;

// Read-only assembled volume presented as one byte stream (RAID, LVM, LDM,
// Storage Spaces). The scan/recovery plumbing only ever needs these three.
class VirtualVolume {
public:
    virtual ~VirtualVolume() = default;
    virtual std::vector<uint8_t> read(size_t offset, size_t length) const = 0;
    virtual uint64_t capacity() const = 0;
    virtual std::string resumeKey() const = 0;
};

struct DriveInfo {
    int index;
    std::string model;
    std::string serial;
    uint64_t sizeBytes;
    uint32_t sectorSize;
    std::string type; // "HDD", "SSD", "USB", "Unknown"
};

struct ReadResult {
    bool success = false;
    uint64_t bytesRead = 0;
    std::string error;
    bool paddedZeros = false; // short/failed read was zero-padded
};

inline bool readComplete(const ReadResult& res, uint64_t need) {
    return res.success && !res.paddedZeros && res.bytesRead >= need;
}

// True I/O fail or physical short. Past-EOF zero-pad (success+paddedZeros) is not unread.
inline bool ioUnread(const ReadResult& res, uint64_t need) {
    if (!res.success) return true;
    if (res.paddedZeros) return false;
    return res.bytesRead < need;
}

// A2: state of the memory-volume backend. Clones SHARE one instance, so the
// image buffer is copied once and a fault injected via the original's
// setMemoryFaultRange hook is visible to every clone (the buffer truly is the
// same bytes, not a stale copy).
//
// Concurrency: the fault range is WRITTEN through whatever reader instance
// the caller holds (original or a clone) under THAT reader's ioMutex_, while
// reads happen under a DIFFERENT reader's ioMutex_ — per-reader locks give no
// cross-reader happens-before, so the range needs its own internal lock.
// Without it, injecting a fault mid-clone-read is a data race (UB) and a torn
// (start,count) pair can mark a "ghost" range that was never configured.
// `data` itself is immutable once the state is shared (attach replaces the
// whole shared_ptr), so it needs no lock.
struct MemoryVolumeState {
    std::vector<uint8_t> data;

    void setFaultRange(uint64_t startSector, uint64_t sectorCount) {
        std::lock_guard<std::mutex> lock(faultMu);
        faultStartSector = startSector;
        faultSectorCount = sectorCount;
    }

    void setShortRange(uint64_t startSector, uint64_t sectorCount) {
        std::lock_guard<std::mutex> lock(faultMu);
        shortStartSector = startSector;
        shortSectorCount = sectorCount;
    }

    // Test hook: artificial per-read latency, so imaging tests can observe
    // mid-run state deterministically (0 = disabled). Atomic: written once
    // before workers start, read on every read without the fault lock.
    std::atomic<uint32_t> readDelayUs{0};

    // Consistent (start, count) snapshot.
    std::pair<uint64_t, uint64_t> faultRange() const {
        std::lock_guard<std::mutex> lock(faultMu);
        return {faultStartSector, faultSectorCount};
    }

    std::pair<uint64_t, uint64_t> shortRange() const {
        std::lock_guard<std::mutex> lock(faultMu);
        return {shortStartSector, shortSectorCount};
    }

private:
    mutable std::mutex faultMu;
    uint64_t faultStartSector = 0;
    uint64_t faultSectorCount = 0;
    uint64_t shortStartSector = 0;
    uint64_t shortSectorCount = 0;
};

class DiskReader {
public:
    DiskReader();
    ~DiskReader();

    DiskReader(const DiskReader&) = delete;
    DiskReader& operator=(const DiskReader&) = delete;

    // Enumerate all physical drives
    std::vector<DriveInfo> enumerateDrives();

    bool openedWithWriteShare() const;

    // Open a drive for reading (returns false on failure)
    bool openDrive(int driveIndex);

    // Open a volume device path (VSS shadow copy, \\.\X:, etc.).
    bool openVolumePath(const std::string& volumePath);

    // Close current drive
    void closeDrive();

    // When set, readSectors/getDiskSize serve the assembled RAID volume instead
    // of the opened physical drive. openDrive clears any prior backend.
    void setRaidBackend(std::shared_ptr<VirtualVolume> raid);
    bool hasRaidBackend() const;
    std::shared_ptr<VirtualVolume> raidBackend() const;

    // Read sectors from current drive
    // offset and size MUST be sector-aligned
    ReadResult readSectors(uint64_t offsetBytes, uint32_t sizeBytes, uint8_t* buffer);

    // CA-004: byte-granular read for arbitrary offsets AND sizes (carve
    // headers that start mid-sector, tails that end mid-sector). Backed by an
    // aligned sector read + slice, so XTS decryption and every backend keep
    // working. `buffer` needs exactly sizeBytes of room. Thread-safe: the
    // scratch is call-local.
    ReadResult readBytes(uint64_t byteOffset, uint32_t sizeBytes, uint8_t* buffer) {
        const uint32_t ss = sectorSize_ ? sectorSize_ : 512;
        const uint64_t alignedStart = (byteOffset / ss) * ss;
        const uint32_t skip = static_cast<uint32_t>(byteOffset - alignedStart);
        if (skip == 0 && sizeBytes % ss == 0) return readSectors(byteOffset, sizeBytes, buffer);
        // N1: 64-bit math — 32-bit rounding overflowed for sizes near 4GB.
        const uint64_t aligned64 = ((static_cast<uint64_t>(skip) + sizeBytes + ss - 1) / ss) * ss;
        if (aligned64 > UINT32_MAX) {
            ReadResult res;
            res.error = "readBytes: size too large";
            return res;
        }
        const uint32_t alignedSize = static_cast<uint32_t>(aligned64);
        std::vector<uint8_t> scratch(alignedSize);
        ReadResult res = readSectors(alignedStart, alignedSize, scratch.data());
        if (res.bytesRead > skip) {
            const uint64_t avail = std::min<uint64_t>(res.bytesRead - skip, sizeBytes);
            std::memcpy(buffer, scratch.data() + skip, static_cast<size_t>(avail));
            res.bytesRead = avail;
        } else if (res.success || res.bytesRead > 0) {
            // W1: the aligned read succeeded partially but ended before the
            // requested offset — the caller's buffer must NOT keep stale bytes
            // from a previous read (recovery would write them as clean data).
            res.success = false;
            res.bytesRead = 0;
            if (res.error.empty()) res.error = "read ended before requested offset";
        }
        return res;
    }

    // Get disk geometry of opened drive
    uint64_t getDiskSize() const;
    uint32_t getSectorSize() const;

    // CA-007: read-failure telemetry. Every failed/short read records the
    // affected sectors so the UI's bad-sector map reflects reality instead
    // of a permanently empty list.
    uint64_t getBadSectorReads() const;
    std::vector<uint64_t> getBadSectors() const;
    int getDriveIndex() const;

    // A2: merge src's bad-read telemetry into this reader. Parallel carve
    // reads through per-worker clones, so failures land on the CLONE's
    // counters; without this merge the parallel phase loses every sector its
    // workers hit and the bad-sector map goes blind exactly where it ran.
    void mergeBadSectorTelemetryFrom(const DiskReader& src);

    bool isOpen() const;

    // In-memory volume for unit tests and pre-loaded disk images (.dd).
    void attachMemoryVolume(std::vector<uint8_t> image, uint32_t sectorSize = 512);
    void detachMemoryVolume();
    bool hasMemoryVolume() const;

    // A2: an independent reader over the SAME source, or nullptr when the
    // backend cannot be cloned (RAID member set, HTTP raw image). Supported
    // sources: physical drive (re-opened by index), volume path (re-opened),
    // raw file (re-opened), EWF image (re-parsed), memory volume (shares the
    // buffer via shared_ptr — no copy). Each clone owns its own handle and
    // locks, so concurrent reads on clones never serialize on the source.
    std::unique_ptr<DiskReader> clone() const {
        auto c = std::make_unique<DiskReader>();
        // Snapshot the source spec under our lock, then act on the clone —
        // copyXtsFvekFrom re-locks ioMutex_, so it must run outside it.
        int driveIndex = -1;
        std::string volumePath, rawPath, ewfPath;
        std::shared_ptr<MemoryVolumeState> mem;
        uint32_t sectorSize = 512;
        bool memoryMode = false;
        bool rawIsVhd = false;
        bool unclonable = false;
        {
            std::lock_guard<std::mutex> lock(ioMutex_);
            if (raidBackend_ || rawBackendIsHttp_) unclonable = true;
            driveIndex = currentDriveIndex_;
            volumePath = volumePath_;
            rawPath = rawFilePath_;
            rawIsVhd = rawBackendIsVhd_;
            ewfPath = ewfPath_;
            mem = memoryVolume_;
            memoryMode = memoryMode_ && static_cast<bool>(memoryVolume_);
            sectorSize = sectorSize_ ? sectorSize_ : 512;
        }
        if (unclonable) return nullptr;

        std::string err;
        if (memoryMode) {
            // Same class: share the volume state directly (buffer NOT copied).
            c->closeDriveUnlocked();
            c->memoryVolume_ = std::move(mem);
            c->memoryMode_ = true;
            c->sectorSize_ = sectorSize;
            c->diskSize_ = c->memoryVolume_->data.size();
        } else if (driveIndex >= 0) {
            if (!c->openDrive(driveIndex)) return nullptr;
        } else if (!volumePath.empty()) {
            if (!c->openVolumePath(volumePath)) return nullptr;
        } else if (!rawPath.empty()) {
            if (rawIsVhd) {
                if (!c->attachVhdFile(rawPath, &err)) return nullptr;
            } else {
                if (!c->attachRawFile(rawPath, &err)) return nullptr;
            }
        } else if (!ewfPath.empty()) {
            if (!c->attachEwfImage(ewfPath, &err)) return nullptr;
        } else {
            return nullptr;
        }
        c->setReadTimeoutMs(readTimeoutMs());
        c->copyXtsFvekFrom(*this);
        c->setXtsDecryptEnd(xtsDecryptEndBytes());
        return c;
    }

    // Per-read hardware timeout in milliseconds (clamped 50..60000 ms; default 5000 ms).
    // Honored by overlapped physical drive reads on Windows for failing-disk rescue.
    void setReadTimeoutMs(uint32_t timeoutMs) {
        std::lock_guard<std::mutex> lock(ioMutex_);
        if (timeoutMs == 0) readTimeoutMs_ = 5000u;
        else if (timeoutMs < 50u) readTimeoutMs_ = 50u;
        else if (timeoutMs > 60000u) readTimeoutMs_ = 60000u;
        else readTimeoutMs_ = timeoutMs;
    }
    uint32_t readTimeoutMs() const {
        std::lock_guard<std::mutex> lock(ioMutex_);
        return readTimeoutMs_;
    }

    // A2: parallel-carve policy. True for backends that tolerate concurrent
    // random-access readers: memory volumes, local raw/EWF images, AND
    // non-rotational NVMe/SSD physical drives (independent handles saturate NVMe
    // queues without head-seek penalty; spinning HDDs stay sequential).
    bool supportsParallelScan() const {
        std::lock_guard<std::mutex> lock(ioMutex_);
        if (memoryMode_) return true;
        if (rawBackend_ && !rawBackendIsHttp_) return true;
        if (ewfBackend_ && !ewfPathIsHttp_) return true;
        if (currentDriveIndex_ >= 0 && isSolidState_) return true;
        return false;
    }

    // Test hook (memory backend only): make every read touching the given
    // sector range fail outright, simulating a mid-image bad-sector region.
    // Pass count=0 to clear.
    void setMemoryFaultRange(uint64_t startSector, uint64_t sectorCount);
    // Test hook: overlapping read succeeds with bytesRead=0, no pad (physical short).
    void setMemoryShortRange(uint64_t startSector, uint64_t sectorCount);
    // Test hook (memory backend only): inject per-read latency in microseconds.
    void setMemoryReadDelayUs(uint32_t delayUs);

    // EWF (.E01) or raw image over http(s) Range (HTTP sibling .E02 via same host).
    bool attachEwfImage(const std::string& pathOrUrl, std::string* errOut = nullptr);
    bool attachRawFile(const std::string& path, std::string* errOut = nullptr);
    bool attachHttpRawImage(const std::string& url, std::string* errOut = nullptr);

    // Zero-RAM virtual volume backed by an all-zero ByteSource (used for missing/failed
    // RAID slots so degraded arrays reconstruct without allocating sibling disk memory).
    void attachZeroVolume(uint64_t sizeBytes, uint32_t sectorSize = 512) {
        class ZeroByteSource final : public ByteSource {
        public:
            explicit ZeroByteSource(uint64_t sz) : size_(sz) {}
            uint64_t size() const override { return size_; }
            bool read(uint64_t offset, uint8_t* dst, size_t len) override {
                if (!dst || len == 0) return true;
                if (offset >= size_ || len > size_ - offset) return false;
                std::memset(dst, 0, len);
                return true;
            }
        private:
            uint64_t size_;
        };
        std::lock_guard<std::mutex> lock(ioMutex_);
        closeDriveUnlocked();
        rawBackend_ = std::make_unique<ZeroByteSource>(sizeBytes);
        rawBackendIsHttp_ = false;
        rawBackendIsVhd_ = false;
        rawFilePath_.clear();
        sectorSize_ = sectorSize ? sectorSize : 512;
        diskSize_ = sizeBytes;
    }
    bool attachVhdMemory(std::vector<uint8_t> image, std::string* errOut = nullptr);
    // LAN remote recovery: attach disk `diskIndex` served by a byteback-agent
    // at host:port, authenticated with the pairing token the agent printed.
    // Read-only by protocol design — no write opcodes exist.
    bool attachRemote(const std::string& host, uint16_t port, uint32_t diskIndex,
                      const std::string& token, std::string* errOut = nullptr);
    bool attachVhdFile(const std::string& path, std::string* errOut = nullptr);
    // Local evidence file: RAW/dd/img, E01, VHD/VHDX/VMDK/VDI/QCOW2/DMG (64 MiB expand cap).
    // Rejects http(s), \\.\ devices, and POSIX /dev/.
    bool attachEvidenceImage(const std::string& path, std::string* errOut = nullptr) {
        auto fail = [&](const char* m) {
            if (errOut) *errOut = m;
            return false;
        };
        if (path.empty() || isHttpUrl(path)) return fail("invalid image path");
        if (path.size() >= 4 && path.compare(0, 4, "\\\\.\\") == 0) return fail("invalid image path");
#ifndef _WIN32
        if (path.size() >= 5 && path.compare(0, 5, "/dev/") == 0) return fail("invalid image path");
#endif
        std::string ext;
        const auto slash = path.find_last_of("/\\");
        const auto base = (slash == std::string::npos) ? path : path.substr(slash + 1);
        const auto dot = base.find_last_of('.');
        if (dot != std::string::npos && dot + 1 < base.size()) {
            ext = base.substr(dot);
            for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        if (ext == ".e01" || ext == ".ex01" || ext == ".s01") return attachEwfImage(path, errOut);
        if (ext == ".vhd" || ext == ".vhdx" || ext == ".vmdk" || ext == ".vdi" || ext == ".qcow2" ||
            ext == ".qcow" || ext == ".dmg")
            return attachVhdFile(path, errOut);
        return attachRawFile(path, errOut);
    }
    void detachImageBackend();
    bool hasImageBackend() const;

    // B2: path backends for imaging-resume sidecars. Empty for drives/memory
    // (those use index/size plus a content fingerprint in DiskImager).
    std::string imageSourcePath() const {
        std::lock_guard<std::mutex> lock(ioMutex_);
        if (!rawFilePath_.empty()) return rawFilePath_;
        if (!ewfPath_.empty()) return ewfPath_;
        if (!volumePath_.empty()) return volumePath_;
        return {};
    }

    // Volume cipher mode for transparent sector decryption.
    enum class DiskCipherMode : uint8_t {
        Xts = 0,
        BitLockerAes128Cbc = 1,
        BitLockerAes256Cbc = 2,
        BitLockerAes128CbcElephant = 3,
        BitLockerAes256CbcElephant = 4,
        VeraCryptSerpent = 5,
        VeraCryptTwofish = 6,
        VeraCryptAesTwofish = 7,
        VeraCryptSerpentAes = 8,
        VeraCryptTwofishSerpent = 9,
        VeraCryptAesTwofishSerpent = 10,
        VeraCryptSerpentTwofishAes = 11,
        VeraCryptCamellia = 12,
        VeraCryptCamelliaSerpent = 13,
        WdInitio1607 = 14,
        WdJMicron538 = 15,
        WdSymwave6316 = 16,
        WdOxford943 = 17,
    };

    // AES-XTS FVEK: 32 bytes (AES-128-XTS) or 64 bytes (AES-256-XTS), or
    // 64/128/192 bytes for VeraCrypt single/cascaded XTS ciphers.
    // Decrypts each sector after read. Not a password cracker — caller supplies FVEK.
    bool setXtsFvek(const uint8_t* key, size_t keyBytes);
    bool setXtsFvek128(const uint8_t* key32, size_t n);
    bool setBitLockerFvek(const uint8_t* key, size_t keyBytes, DiskCipherMode mode);
    void setXtsDecryptFrom(uint64_t byteOffset);
    void setXtsDecryptEnd(uint64_t endBytes);
    void setXtsBounds(uint64_t startBytes, uint64_t endBytes);
    void setXtsRange(uint64_t startBytes, uint64_t endBytes);
    void setXtsUnitBytes(uint32_t unitBytes);
    void setXtsTweakUnitBytes(uint32_t unitBytes);
    uint64_t xtsDecryptFromBytes() const;
    uint64_t xtsDecryptEndBytes() const;
    void clearXtsFvek();
    bool hasXtsFvek() const;
    size_t xtsFvekBytes() const;
    void copyXtsFvekFrom(const DiskReader& src);
    // BitLocker FVE_ENTRY_VOLUME_HEADER_BLOCK (0x0007) decrypted boot-sector overlay.
    void setVolumeOverlay(uint64_t startBytes, std::vector<uint8_t> data) {
        std::lock_guard<std::mutex> lock(ioMutex_);
        volumeOverlayStart_ = startBytes;
        volumeOverlayData_ = std::move(data);
    }
    void clearVolumeOverlay() {
        std::lock_guard<std::mutex> lock(ioMutex_);
        volumeOverlayStart_ = 0;
        volumeOverlayData_.clear();
    }

    // APFS FileVault2 VEK (32-byte AES-XTS-128 key). Unlike the BitLocker
    // FVEK this is NOT applied transparently on read: APFS encrypts btree
    // nodes with position tweaks but file extents with crypto_id tweaks, so
    // the scan walk and the recovery engine decrypt selectively themselves.
    // shortcut: one VEK per reader — a container with several FileVault2
    // volumes decrypts only the first unlocked one. Modern macOS containers
    // encrypt only the Data volume, so upgrade only if multi-volume demand
    // appears.
    bool setApfsVek(const uint8_t vek[32]);
    bool hasApfsVek() const { return apfsVekSet_; }
    const uint8_t* apfsVek() const { return apfsVekSet_ ? apfsVek_ : nullptr; }
    void clearApfsVek();

    // OpenZFS native encryption secret (passphrase or hex key; scrubbed on clear).
    void setZfsSecret(const std::string& secret) {
        std::lock_guard<std::mutex> lock(ioMutex_);
        zfsSecret_ = secret;
    }
    bool hasZfsSecret() const {
        std::lock_guard<std::mutex> lock(ioMutex_);
        return !zfsSecret_.empty();
    }
    std::string zfsSecret() const {
        std::lock_guard<std::mutex> lock(ioMutex_);
        return zfsSecret_;
    }
    void clearZfsSecret() {
        std::lock_guard<std::mutex> lock(ioMutex_);
        if (!zfsSecret_.empty()) {
            volatile char* p = &zfsSecret_[0];
            for (size_t i = 0; i < zfsSecret_.size(); ++i) p[i] = 0;
            zfsSecret_.clear();
        }
    }

private:
    void noteBadRead(uint64_t startSectorBytes, uint32_t sizeBytes);
    void closeDriveUnlocked();

    mutable std::mutex ioMutex_;
    mutable std::mutex badSectorMutex_;
    std::atomic<uint64_t> badSectorReads_{0};
    std::vector<uint64_t> badSectorList_; // capped; representative samples

    void* handle_; // HANDLE on Windows
    void* readEvent_ = nullptr; // persistent OVERLAPPED event HANDLE on Windows
    uint64_t diskSize_;
    uint32_t sectorSize_;
    uint32_t physicalSectorSize_ = 0; // physical drives only; 520/524/528 trigger mutation
    int currentDriveIndex_ = -1;
    bool isSolidState_ = false;
    uint32_t readTimeoutMs_ = 5000u;
    bool shareWrite_ = false;
    std::shared_ptr<VirtualVolume> raidBackend_;
    // A2: the source spec each backend was opened from — clone() re-opens it.
    std::string volumePath_;
    std::string rawFilePath_;
    std::string ewfPath_;
    bool ewfPathIsHttp_ = false;
    std::shared_ptr<MemoryVolumeState> memoryVolume_; // shared with clones (A2)
    bool memoryMode_ = false;
    std::unique_ptr<EwfReader> ewfBackend_;
    std::unique_ptr<ByteSource> rawBackend_;
    bool rawBackendIsHttp_ = false;
    bool rawBackendIsVhd_ = false;
    uint8_t apfsVek_[32]{};
    bool apfsVekSet_ = false;
    std::string zfsSecret_;
    uint8_t xtsKey_[192]{};
    uint8_t xtsKeyLen_ = 0; // 0=off, 16/32/64/128/192 depending on cipherMode_
    DiskCipherMode cipherMode_ = DiskCipherMode::Xts;
    uint64_t xtsFromBytes_ = 0; // ciphertext starts here (LUKS payload); tweak 0
    uint32_t xtsUnitBytes_ = 0; // 0 = use sectorSize_; LUKS1 sets 512 for 4Kn drives
    uint32_t xtsTweakUnitBytes_ = 0; // 0 = same as data unit; LUKS2 plain64 uses 512
    uint64_t volumeOverlayStart_ = 0;
    std::vector<uint8_t> volumeOverlayData_;
    uint64_t xtsEndBytes_ = 0; // 0 = unbounded to end of volume
    std::shared_ptr<crypto::XtsCipherContext> xtsCtx_;

    void maybeDecryptXts(uint64_t offsetBytes, uint32_t sizeBytes, uint8_t* buffer);
};

} // namespace byteback
