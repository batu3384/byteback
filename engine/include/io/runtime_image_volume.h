#pragma once

// Runtime On-the-Fly Imaging VirtualVolume (R-Studio Runtime Imaging parity).
//
// Wraps a source DiskReader so every sector read during a scan or recovery is
// cached once into a local sparse raw image file + persistent sparse ".rtmap"
// sidecar (plus ddrescue-compatible ".map" export). Subsequent reads of the
// same region are served concurrently from the local image file without
// blocking behind slow physical reads, 64 KiB read failures are bisected to
// individual sectors (Partial state — 1 bad sector never poisons 127 healthy
// neighbours), and a 2-level sparse page table supports 64+ TiB volumes with
// minimal RAM.

#include "byteback_io.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <iosfwd>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace byteback {

class RuntimeImageVolume final : public VirtualVolume {
public:
    enum BlockState : uint8_t {
        Untried = 0,
        Good    = 1,
        Bad     = 2,
        Partial = 3,
    };

    struct Stats {
        uint64_t totalBlocks = 0;
        uint64_t goodBlocks = 0;
        uint64_t badBlocks = 0;
        uint64_t cacheHits = 0;
        uint64_t sourceReads = 0;
        uint64_t partialBlocks = 0;
        uint64_t allocatedStatePages = 0;
    };

    static constexpr uint32_t kPageBits = 12u;                 // 4096 blocks/page (256 MiB @ 64 KiB)
    static constexpr size_t   kPageSize = size_t{1} << kPageBits;
    static constexpr uint32_t kDirBits  = 12u;                 // 4096 pages/dir (1 TiB @ 64 KiB)
    static constexpr size_t   kDirSize  = size_t{1} << kDirBits;
    static constexpr size_t   kIoStripes = 64u;

    // Opens or resumes `destImagePath` + `<destImagePath>.rtmap`.
    // Throws std::runtime_error if destination cannot be opened or source is closed.
    RuntimeImageVolume(std::shared_ptr<DiskReader> source,
                       const std::string& destImagePath,
                       uint32_t blockSizeBytes = 65536u);
    ~RuntimeImageVolume() override;

    uint64_t capacity() const override { return sourceSize_; }
    std::string resumeKey() const override { return "runtime-img:" + destPath_; }
    std::vector<uint8_t> read(size_t offset, size_t length) const override;
    std::vector<uint8_t> readAt(uint64_t offset, size_t length) const;

    // Persist the binary sparse .rtmap (v2) and a ddrescue-compatible .map text log atomically.
    bool flushMap() const;
    Stats stats() const;

    // Configure periodic crash-durability flush thresholds (default: 256 blocks or 5000 ms).
    void setAutoFlushPolicy(uint64_t blockThreshold, uint32_t intervalMs) {
        autoFlushBlocks_.store(blockThreshold, std::memory_order_relaxed);
        autoFlushIntervalMs_.store(intervalMs, std::memory_order_relaxed);
    }

private:
    struct StatePage {
        std::array<uint8_t, kPageSize> states{}; // zero-initialized (Untried)
    };
    struct PageDir {
        std::array<std::unique_ptr<StatePage>, kDirSize> pages{};
    };

    void loadExistingMap();
    bool loadMapV1(std::istream& mf, uint64_t savedSize, uint32_t savedBlk);
    bool loadMapV2(std::istream& mf, const uint8_t* hdr);
    uint8_t getBlockStateLocked(uint64_t blockIdx) const;
    void setBlockStateLocked(uint64_t blockIdx, uint8_t state) const;
    bool readImageAt(uint64_t offset, uint8_t* dst, size_t len) const;
    bool writeImageAt(uint64_t offset, const uint8_t* src, size_t len) const;
    bool syncImageFile() const;
    void closeImageFile();
    void readOrCacheBlock(uint64_t blockIdx, uint8_t* outBuf, size_t validLen) const;
    void maybeAutoFlush() const;

    std::shared_ptr<DiskReader> source_;
    std::string destPath_;
    std::string mapPath_;
    std::string ddrescueMapPath_;
    uint64_t sourceSize_ = 0;
    uint32_t blockSize_ = 65536u;
    uint32_t sectorSize_ = 512u;
    uint64_t totalBlocks_ = 0;
    uint64_t totalPages_ = 0;

#ifdef _WIN32
    void* imageHandle_ = nullptr; // HANDLE
#else
    int imageFd_ = -1;
#endif

    // Lock hierarchy (strictly acyclic):
    //   ioStripes_[blockIdx % 64] -> stateMu_
    //   flushMu_                  -> stateMu_
    // Cache hits take ONLY shared_lock(stateMu_) + lock-free positioned file read.
    mutable std::array<std::mutex, kIoStripes> ioStripes_;
    mutable std::shared_mutex stateMu_;
    mutable std::mutex flushMu_;

    mutable std::vector<std::unique_ptr<PageDir>> rootDir_;
    mutable std::unordered_map<uint64_t, std::vector<uint8_t>> partialSectorGood_;
    mutable uint64_t goodBlocks_ = 0;
    mutable uint64_t badBlocks_ = 0;
    mutable uint64_t partialBlocks_ = 0;
    mutable uint64_t allocatedStatePages_ = 0;

    mutable std::atomic<uint64_t> cacheHits_{0};
    mutable std::atomic<uint64_t> sourceReads_{0};
    mutable std::atomic<uint64_t> dirtyBlocksSinceFlush_{0};
    mutable std::atomic<int64_t> lastFlushMs_{0};
    std::atomic<uint64_t> autoFlushBlocks_{256u};
    std::atomic<uint32_t> autoFlushIntervalMs_{5000u};
};

} // namespace byteback
