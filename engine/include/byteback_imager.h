#pragma once

#include "byteback_io.h"
#include "imager/ewf_writer.h"
#include <string>
#include <atomic>
#include <thread>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>

namespace byteback {

enum class ImageFormat {
    Raw, // plain dd-style byte-for-byte image
    Ewf  // Expert Witness Format (.E01) with on-the-fly MD5
};

// Options for multipass ddrescue/OpenSuperClone-class RAW rescue imaging.
// All fields carry safe defaults so partial/aggregate initializers compile cleanly.
struct RescueOptions {
    bool reversePass = false;
    int maxRetries = 0;
    std::string mapPath;
    uint32_t slowThresholdMs = 350;
    int thermalLimitC = 0;
    int thermalDriveIndex = -1;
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

    // Per-read hardware timeout in ms (honored by Windows overlapped physical reads).
    void setReadTimeoutMs(uint32_t timeoutMs) { readTimeoutMs_.store(timeoutMs); }

    // Optional RAW segment split size in bytes (e.g. 4 GiB - 1 MiB for FAT32 targets).
    // 0 = single monolithic output file.
    void setSplitSizeBytes(uint64_t splitBytes) { splitSizeBytes_.store(splitBytes); }

    // True when the last run ended before its source was fully read. The
    // bridge reports this explicitly — a completed image whose digest is
    // absent for any reason must not be misread as a cancel.
    bool lastRunStopped() const { return lastRunStopped_.load(); }

    // CA-006 fix: setReverseImaging/setMaxRetries were declared but never
    // implemented or called — dead API removed instead of being faked.
    // CA-007: read-failure telemetry surfaced to the UI.
    uint64_t badSectorReads() const { return badSectorReads_.load(); }
    uint64_t slowSkipCount() const { return slowSkipCount_.load(); }
    uint64_t slowReadCount() const { return slowReadCount_.load(); }
    uint32_t thermalPauseCount() const { return thermalPauseCount_.load(); }

    // Test hook for deterministic ThermalGuard verification inside imagingRunRescue.
    void setThermalProbeForTest(std::function<int()> probe,
                                uint32_t pollIntervalMs = 0u,
                                uint32_t sleepStepMs = 5u) {
        thermalProbeOverride_ = std::move(probe);
        thermalPollIntervalMsOverride_ = pollIntervalMs;
        thermalSleepStepMsOverride_ = sleepStepMs;
    }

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
    std::atomic<uint32_t> readTimeoutMs_{0};
    std::atomic<uint64_t> splitSizeBytes_{0};
    std::string lastImageMd5_;
    std::string lastImageSha256_;
    std::atomic<bool> lastRunStopped_{false};

    // ddrescue-class multipass rescue (RAW only). Configured before start;
    // the worker snapshots state for the UI heatmap under mapMutex_.
    bool rescueModeEnabled_ = false;
    bool rescueReverse_ = false;
    int rescueMaxRetries_ = 0;
    std::string rescueMapPath_; // empty = <dest>.map
    uint32_t rescueSlowThresholdMs_ = 350u;
    int rescueThermalLimitC_ = 0;
    int rescueThermalDriveIndex_ = -1;
    std::function<int()> thermalProbeOverride_;
    uint32_t thermalPollIntervalMsOverride_ = 10000u;
    uint32_t thermalSleepStepMsOverride_ = 200u;
    std::atomic<uint64_t> slowSkipCount_{0};
    std::atomic<uint64_t> slowReadCount_{0};
    std::atomic<uint32_t> thermalPauseCount_{0};
    void imagingRunRescue(DiskReader& reader, const std::string& destPath, ProgressCallback onProgress);

public:
    using RescueOptions = byteback::RescueOptions;

    struct RescueSnapshot {
        int phase = 0;             // 0 none, 1 copy, 2 trim, 3 scrape, 4 retry
        uint64_t speedBps = 0;
        uint64_t finishedBytes = 0;
        uint64_t totalBytes = 0;
        // Downsampled domain: 0 untried, 1 good, 2 working, 3 bad.
        std::vector<uint8_t> buckets;
        uint64_t slowSkipCount = 0;
        uint64_t slowReadCount = 0;
    };
    // Thread-safe snapshot for the heatmap UI; false when no rescue is active.
    bool rescueSnapshot(RescueSnapshot& out, uint32_t bucketCount);
    void setRescueOptions(bool reversePass, int maxRetries, const std::string& mapPath);
    void setRescueOptions(const RescueOptions& opts);
private:
    mutable std::mutex rescueMutex_;
    RescueSnapshot rescueLive_;
    bool rescueActive_ = false;
};

} // namespace byteback
