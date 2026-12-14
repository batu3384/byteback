#pragma once

// Runtime On-the-Fly Imaging VirtualVolume (R-Studio Runtime Imaging parity).
//
// Wraps a source DiskReader so every sector read during a scan or recovery is
// cached once into a local sparse raw image file + persistent ".rtmap" bitmap
// sidecar (plus ddrescue-compatible ".map" export). Subsequent reads of the
// same region are served directly from the local image file, and known bad
// blocks are never re-hammered on degrading hardware.

#include "byteback_io.h"

#include <atomic>
#include <cstdint>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace byteback {

class RuntimeImageVolume final : public VirtualVolume {
public:
    enum BlockState : uint8_t {
        Untried = 0,
        Good    = 1,
        Bad     = 2,
    };

    struct Stats {
        uint64_t totalBlocks = 0;
        uint64_t goodBlocks = 0;
        uint64_t badBlocks = 0;
        uint64_t cacheHits = 0;
        uint64_t sourceReads = 0;
    };

    // Opens or resumes `destImagePath` + `<destImagePath>.rtmap`.
    // Throws std::runtime_error if destination cannot be opened or source is closed.
    RuntimeImageVolume(std::shared_ptr<DiskReader> source,
                       const std::string& destImagePath,
                       uint32_t blockSizeBytes = 65536u);
    ~RuntimeImageVolume() override;

    uint64_t capacity() const override { return sourceSize_; }
    std::string resumeKey() const override { return "runtime-img:" + destPath_; }
    std::vector<uint8_t> read(size_t offset, size_t length) const override;

    // Persist the binary .rtmap bitmap and a ddrescue-compatible .map text log.
    bool flushMap() const;
    Stats stats() const;

private:
    void loadExistingMap();
    bool readOrCacheBlockLocked(uint64_t blockIdx, uint8_t* outBuf, size_t validLen) const;

    std::shared_ptr<DiskReader> source_;
    std::string destPath_;
    std::string mapPath_;
    std::string ddrescueMapPath_;
    uint64_t sourceSize_ = 0;
    uint32_t blockSize_ = 65536u;

    mutable std::mutex mu_;
    mutable std::fstream imageFile_;
    mutable std::vector<uint8_t> bitmap_; // BlockState per block
    mutable uint64_t goodBlocks_ = 0;
    mutable uint64_t badBlocks_ = 0;
    mutable uint64_t cacheHits_ = 0;
    mutable uint64_t sourceReads_ = 0;
};

} // namespace byteback
