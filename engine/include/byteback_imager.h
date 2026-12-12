#pragma once

#include "byteback_io.h"
#include "imager/ewf_writer.h"
#include <string>
#include <atomic>
#include <thread>
#include <functional>
#include <memory>

namespace byteback {

enum class ImageFormat {
    Raw, // plain dd-style byte-for-byte image
    Ewf  // Expert Witness Format (.E01) with on-the-fly MD5
};

class DiskImager {
public:
    // Callback receives (currentSector, totalSectors); when imaging finishes,
    // an extra call with current == total signals completion and the
    // progress.data string in NAPI carries the final MD5 for EWF images.
    using ProgressCallback = std::function<void(uint64_t currentSector, uint64_t totalSectors)>;

    DiskImager();
    ~DiskImager();

    void startImaging(int driveIndex, const std::string& destPath, ProgressCallback onProgress,
                      ImageFormat format = ImageFormat::Raw,
                      const EwfOptions& ewfOpts = EwfOptions(),
                      const std::string& volumePath = {});
    void requestStop();
    void stopImaging();

    // Image from an already-open reader (memory volumes, assembled RAID).
    // `reader` must outlive the imaging thread (stopImaging() join or completion).
    void startImagingFromReader(DiskReader& reader, const std::string& destPath, ProgressCallback onProgress,
                                ImageFormat format = ImageFormat::Raw,
                                const EwfOptions& ewfOpts = EwfOptions());

    // Test hook (B2): shrink the read chunk so a cancel lands at a small,
    // deterministic resume point. 0 = default (16 MiB chunks). Must be set
    // before startImaging/startImagingFromReader.
    void setChunkSectorsForTest(uint32_t sectors) { chunkSectorsOverride_ = sectors; }

    // MD5 and SHA-256 hex of the imaged data; valid after imaging completes.
    std::string lastImageMd5() const { return lastImageMd5_; }
    std::string lastImageSha256() const { return lastImageSha256_; }

    // Control whether an existing RAW .part + sidecar is resumed (default true)
    // or discarded to restart fresh from sector 0.
    void setAllowResume(bool allow) { allowResume_.store(allow); }

    // True when the last run ended before its source was fully read. The
    // bridge reports this explicitly — a completed image whose digest is
    // absent for any reason must not be misread as a cancel.
    bool lastRunStopped() const { return lastRunStopped_.load(); }

    // CA-006 fix: setReverseImaging/setMaxRetries were declared but never
    // implemented or called — dead API removed instead of being faked.
    // CA-007: read-failure telemetry surfaced to the UI.
    uint64_t badSectorReads() const { return badSectorReads_.load(); }

private:
    void imagingWorker(int driveIndex, std::string destPath, ProgressCallback onProgress,
                       ImageFormat format, EwfOptions ewfOpts, std::string volumePath);
    // Shared imaging core over an open reader; driveIndex variant opens its own.
    void imagingRun(DiskReader& reader, const std::string& destPath, ProgressCallback onProgress,
                    ImageFormat format, EwfOptions ewfOpts);

    std::atomic<bool> isRunning_;
    std::thread imagingThread_;
    // B2: a run cancelled by a self-stop from its own progress callback cannot
    // be joined there (deadlock), so it is parked here still joinable. The
    // next foreign stopImaging() — and therefore every startImaging*/the
    // destructor — joins it BEFORE a new run starts: two writers must never
    // share one destination (.part or .E01).
    std::thread parkedThread_;
    std::atomic<uint64_t> badSectorReads_{0};
    std::atomic<uint32_t> chunkSectorsOverride_{0};
    std::atomic<bool> allowResume_{true};
    std::string lastImageMd5_;
    std::string lastImageSha256_;
    std::atomic<bool> lastRunStopped_{false};
};

} // namespace byteback
