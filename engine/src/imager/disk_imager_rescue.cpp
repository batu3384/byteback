// ddrescue/OpenSuperClone-class 4-phase multipass rescue (RAW images only).
//
// Phase 1 copies untried ranges in large clusters with self-learning weak-head
// and slow-zone skipping (healthy heads finish first; skipped slow zones are
// revisited in Phase 1.5), Phase 2 trims the edges of failed clusters sector by
// sector, Phase 3 scrapes the remaining interior, Phase 4 optionally retries
// bad sectors. All state lives in a GNU ddrescue-compatible mapfile with real
// current_pos / current_status / current_pass headers, so a rescue survives
// power loss and can be continued by GNU ddrescue itself.

#include "byteback_imager.h"
#include "byteback_memory.h"
#include "crypto/byteback_md5.h"
#include "crypto/byteback_sha256.h"
#include "imager/rescue_mapfile.h"
#include "imager/thermal_guard.h"
#include "recovery/path_util.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <memory>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#endif

namespace byteback {

void DiskImager::setRescueOptions(bool reversePass, int maxRetries, const std::string& mapPath) {
    RescueOptions opts;
    opts.reversePass = reversePass;
    opts.maxRetries = maxRetries;
    opts.mapPath = mapPath;
    setRescueOptions(opts);
}

void DiskImager::setRescueOptions(const RescueOptions& opts) {
    rescueModeEnabled_ = true;
    rescueReverse_ = opts.reversePass;
    rescueMaxRetries_ = std::max<int>(0, std::min<int>(3, opts.maxRetries));
    rescueMapPath_ = opts.mapPath;
    rescueSlowThresholdMs_ = opts.slowThresholdMs;
    rescueThermalLimitC_ = opts.thermalLimitC;
    rescueThermalDriveIndex_ = opts.thermalDriveIndex;
}

bool DiskImager::rescueSnapshot(RescueSnapshot& out, uint32_t bucketCount) {
    std::lock_guard<std::mutex> lock(rescueMutex_);
    if (!rescueActive_) return false;
    out = rescueLive_;
    if (bucketCount > 0 && out.buckets.size() > bucketCount) {
        out.buckets.resize(bucketCount);
    }
    return true;
}

namespace {

uint64_t absDiffU64(uint64_t a, uint64_t b) {
    return (a > b) ? (a - b) : (b - a);
}

uint64_t scaleToBucket(uint64_t pos, uint32_t count, uint64_t domainSize) {
    if (domainSize == 0 || count == 0) return 0;
    if (pos <= UINT64_MAX / count) {
        return (pos * count) / domainSize;
    }
    return static_cast<uint64_t>((static_cast<long double>(pos) * static_cast<long double>(count)) /
                                 static_cast<long double>(domainSize));
}

// Downsamples the map into buckets: 3 bad > 2 working > 0 untried > 1 good.
std::vector<uint8_t> heatmapBuckets(const RescueMap& map, uint32_t count, uint64_t domainSize) {
    std::vector<uint8_t> out(count, 1);
    if (domainSize == 0 || count == 0) return out;
    using S = RescueMap::Status;
    for (const auto& r : map.ranges()) {
        const uint64_t first = scaleToBucket(r.pos, count, domainSize);
        const uint64_t last = scaleToBucket(r.pos + r.size - 1, count, domainSize);
        uint8_t v = 0;
        switch (r.status) {
        case S::Finished: v = 1; break;
        case S::NonTried: v = 0; break;
        case S::NonTrimmed:
        case S::NonScraped: v = 2; break;
        case S::BadSector: v = 3; break;
        }
        for (uint64_t b = first; b <= last && b < count; ++b) {
            const uint8_t cur = out[static_cast<size_t>(b)];
            const bool worse = (v == 3) || (v == 2 && cur != 3) ||
                               (v == 0 && cur == 1);
            if (worse) out[static_cast<size_t>(b)] = v;
        }
    }
    return out;
}

// OpenSuperClone-style self-learning slow-zone / weak-head skipper.
// Tracks degraded (slow or failed) LBA offsets in a bounded sliding window,
// detects consecutive slow/bad clusters and periodic weak-head band spacing S,
// and computes an adaptive skip distance (64 KiB .. 64 MiB exponential backoff,
// boosted to the detected weak-head band stride when periodic).
class SlowZoneLearner {
public:
    static constexpr size_t kMaxWindow = 32;
    static constexpr uint64_t kMinSkip = 64ull * 1024;
    static constexpr uint64_t kMaxSkip = 64ull * 1024 * 1024;

    void resetPass() {
        currentSkip_ = kMinSkip;
        consecutiveSlowOrBad_ = 0;
        inDegradedEpisode_ = false;
        lastSkipDist_ = 0;
    }

    void onFastSuccess(uint64_t offset) {
        if (inDegradedEpisode_ && lastSkipDist_ > 0) {
            // Landed back in a healthy head zone after skipping a weak band:
            // learn the effective band width that cleared this weak head.
            const uint64_t span = absDiffU64(offset, episodeStartOffset_);
            if (span >= kMinSkip && span <= kMaxSkip) {
                learnedBandStride_ = (learnedBandStride_ == 0)
                                         ? span
                                         : (learnedBandStride_ + span) / 2;
            }
        }
        inDegradedEpisode_ = false;
        consecutiveSlowOrBad_ = 0;
        currentSkip_ = kMinSkip;
        lastSkipDist_ = 0;
    }

    // Records a slow or failed read at `offset`. Returns the skip distance (> 0)
    // when Phase 1 should jump past the weak zone, or 0 to continue sequentially.
    uint64_t onSlowOrBadHit(uint64_t offset, bool readFailed, uint64_t clusterBytes,
                            bool allowSlowSkip) {
        if (slowHitOffsets_.size() >= kMaxWindow) slowHitOffsets_.pop_front();
        slowHitOffsets_.push_back(offset);

        if (!inDegradedEpisode_) {
            inDegradedEpisode_ = true;
            episodeStartOffset_ = offset;
            if (zoneAnchorOffsets_.size() >= kMaxWindow) zoneAnchorOffsets_.pop_front();
            zoneAnchorOffsets_.push_back(offset);
            updatePeriodEstimate(clusterBytes);
        }
        ++consecutiveSlowOrBad_;

        const uint64_t periodicStride = detectPeriodicSpacing(clusterBytes);
        const bool periodicMatch = (periodicStride > 0) && matchesPeriodicHit(offset, periodicStride);

        const bool shouldSkip = readFailed ||
                                (allowSlowSkip && (consecutiveSlowOrBad_ >= 2 || periodicMatch));
        if (!shouldSkip) return 0;

        uint64_t skipDist = std::min<uint64_t>(kMaxSkip, std::max<uint64_t>(kMinSkip, currentSkip_));
        if (periodicStride > 0) {
            uint64_t boost = learnedBandStride_;
            if (boost == 0) {
                boost = (zoneAnchorOffsets_.size() >= 3)
                            ? std::max<uint64_t>(kMinSkip, periodicStride / 4)
                            : periodicStride;
            }
            if (zoneAnchorOffsets_.size() >= 3 && periodicStride >= 2 * kMinSkip) {
                boost = std::min<uint64_t>(boost, periodicStride / 2);
            }
            boost = std::min<uint64_t>(kMaxSkip, std::max<uint64_t>(kMinSkip, boost));
            skipDist = std::max<uint64_t>(skipDist, boost);
        }

        currentSkip_ = std::min<uint64_t>(kMaxSkip, std::max<uint64_t>(kMinSkip, skipDist * 2));
        lastSkipDist_ = skipDist;
        return skipDist;
    }

private:
    void updatePeriodEstimate(uint64_t clusterBytes) {
        const size_t n = zoneAnchorOffsets_.size();
        if (n < 3) return;
        const uint64_t d1 = absDiffU64(zoneAnchorOffsets_[n - 2], zoneAnchorOffsets_[n - 3]);
        const uint64_t d2 = absDiffU64(zoneAnchorOffsets_[n - 1], zoneAnchorOffsets_[n - 2]);
        const uint64_t minPeriod = std::max<uint64_t>(clusterBytes * 2, kMinSkip);
        if (d1 >= minPeriod && d2 >= minPeriod) {
            const uint64_t maxD = std::max<uint64_t>(d1, d2);
            if (absDiffU64(d1, d2) <= maxD / 5) {
                learnedPeriod_ = (d1 + d2) / 2;
            }
        }
    }

    uint64_t detectPeriodicSpacing(uint64_t clusterBytes) const {
        if (learnedPeriod_ > 0) return learnedPeriod_;
        const size_t n = slowHitOffsets_.size();
        if (n < 3) return 0;
        const uint64_t d1 = absDiffU64(slowHitOffsets_[n - 2], slowHitOffsets_[n - 3]);
        const uint64_t d2 = absDiffU64(slowHitOffsets_[n - 1], slowHitOffsets_[n - 2]);
        const uint64_t minPeriod = std::max<uint64_t>(clusterBytes * 2, kMinSkip);
        if (d1 >= minPeriod && d2 >= minPeriod) {
            const uint64_t maxD = std::max<uint64_t>(d1, d2);
            if (absDiffU64(d1, d2) <= maxD / 5) {
                return (d1 + d2) / 2;
            }
        }
        return 0;
    }

    bool matchesPeriodicHit(uint64_t offset, uint64_t period) const {
        if (period == 0 || slowHitOffsets_.size() < 2) return false;
        for (size_t i = 0; i + 1 < slowHitOffsets_.size(); ++i) {
            const uint64_t dist = absDiffU64(offset, slowHitOffsets_[i]);
            if (absDiffU64(dist, period) <= period / 5) return true;
        }
        return false;
    }

    std::deque<uint64_t> slowHitOffsets_;
    std::deque<uint64_t> zoneAnchorOffsets_;
    uint64_t currentSkip_ = kMinSkip;
    uint64_t learnedPeriod_ = 0;
    uint64_t learnedBandStride_ = 0;
    uint32_t consecutiveSlowOrBad_ = 0;
    bool inDegradedEpisode_ = false;
    uint64_t episodeStartOffset_ = 0;
    uint64_t lastSkipDist_ = 0;
};

} // namespace

void DiskImager::imagingRunRescue(DiskReader& reader, const std::string& destPath,
                                  ProgressCallback onProgress) {
    using S = RescueMap::Status;
    badSectorReads_.store(0);
    slowSkipCount_.store(0);
    slowReadCount_.store(0);
    thermalPauseCount_.store(0);
    lastImageMd5_.clear();
    lastImageSha256_.clear();
    if (const uint32_t tms = readTimeoutMs_.load(); tms > 0) {
        reader.setReadTimeoutMs(tms);
    }
    auto fail = [&](const char* why) {
        (void)why;
        {
            std::lock_guard<std::mutex> lock(rescueMutex_);
            rescueActive_ = false;
        }
        if (onProgress) onProgress(0, 0);
        isRunning_ = false;
    };

    std::unique_ptr<ThermalGuard> thermalGuard;
    if (rescueThermalLimitC_ > 0 && (rescueThermalDriveIndex_ >= 0 || thermalProbeOverride_)) {
        thermalGuard = std::make_unique<ThermalGuard>(
            rescueThermalLimitC_,
            /*cooldownDeltaC=*/5,
            thermalProbeOverride_ ? thermalPollIntervalMsOverride_ : 10000u,
            thermalProbeOverride_ ? thermalSleepStepMsOverride_ : 200u);
        if (rescueThermalDriveIndex_ >= 0) {
            thermalGuard->setDriveIndex(rescueThermalDriveIndex_);
        }
        if (thermalProbeOverride_) {
            thermalGuard->setProbeForTest(thermalProbeOverride_);
        }
    }

    auto checkThermal = [&]() -> bool {
        if (!thermalGuard) return isRunning_.load();
        const bool ok = thermalGuard->waitIfOverheated(isRunning_);
        thermalPauseCount_.store(thermalGuard->pauseCount());
        return ok;
    };

    const uint64_t diskSize = reader.getDiskSize();
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    const uint64_t totalBytes = diskSize - (diskSize % sectorSize);
    const std::string partPath = destPath + ".part";
    const std::string mapPath = rescueMapPath_.empty() ? (destPath + ".map") : rescueMapPath_;

    RescueMap map(totalBytes);
    {
        std::lock_guard<std::mutex> lock(rescueMutex_);
        rescueLive_ = {};
        rescueLive_.totalBytes = totalBytes;
        rescueLive_.buckets = heatmapBuckets(map, 256, totalBytes);
        rescueActive_ = true;
    }

    // Resume gate: map + .part must both exist and agree on the domain.
    bool resume = false;
    if (allowResume_.load()) {
        RescueMap loaded;
        std::error_code ec;
        if (RescueMap::load(mapPath, loaded) &&
            std::filesystem::exists(utf8Path(partPath), ec) &&
            std::filesystem::file_size(utf8Path(partPath), ec) == totalBytes) {
            // Clamp the loaded domain onto this source: rows past the end
            // belong to another (larger) source and must not be trusted.
            RescueMap clamped(totalBytes);
            for (const auto& r : loaded.ranges()) {
                if (r.pos < totalBytes) {
                    clamped.setRange(r.pos, r.size, r.status);
                }
            }
            clamped.setCurrentState(std::min<uint64_t>(loaded.currentPos(), totalBytes),
                                    loaded.currentStatus(),
                                    loaded.currentPass() > 0 ? loaded.currentPass() : 1u);
            // Untried bytes the loaded map does not cover stay untried: the
            // clamped constructor domain is NonTried, and setRange only
            // overwrites what the loaded map actually knew.
            map = clamped;
            badSectorReads_.store(map.bytesWith(S::BadSector) / sectorSize);
            resume = true;
        }
    }

    if (!resume) {
        std::error_code ec;
        std::filesystem::remove(utf8Path(partPath), ec);
        std::filesystem::remove(utf8Path(mapPath), ec);
    }

    // Pre-size the output: untried/bad bytes read back as zeros, which is the
    // honest content for sectors never recovered. A resumed .part is already
    // full size and must not be truncated — that would wipe rescued data.
    if (!resume) {
        const auto partFsPath = utf8Path(partPath);
        {
            std::ofstream create(partFsPath, std::ios::binary | std::ios::trunc);
            if (!create.is_open()) {
                fail("create/resize");
                return;
            }
        }
#ifdef _WIN32
        {
            // Issue FSCTL_SET_SPARSE before resize_file so multi-TB NTFS targets
            // (especially with reverse_pass=1) do not synchronously zero-fill.
            HANDLE h = CreateFileW(partFsPath.c_str(),
                                   GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr,
                                   OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL,
                                   nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                DWORD bytesReturned = 0;
                DeviceIoControl(h, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0,
                                &bytesReturned, nullptr);
                CloseHandle(h);
            }
        }
#endif
        std::error_code ec;
        std::filesystem::resize_file(partFsPath, totalBytes, ec);
        if (ec) {
            fail("io-open");
            return;
        }
    }

    std::fstream out(utf8Path(partPath), std::ios::binary | std::ios::in | std::ios::out);
    if (!out.is_open()) {
        fail("io-open");
        return;
    }

    uint32_t clusterBytes = 128 * 1024; // phase-1 copy cluster
    if (chunkSectorsOverride_ != 0) {
        clusterBytes = chunkSectorsOverride_ * sectorSize;
    }
    auto poolBuf = MemoryPool::getInstance().acquireBuffer(clusterBytes);
    uint8_t* buf = poolBuf->data();

    uint64_t currentPos = rescueReverse_ ? totalBytes : 0;
    S currentStatus = S::NonTried;
    uint32_t currentPass = 1;

    auto writeAt = [&](uint64_t pos, const uint8_t* data, uint32_t len) -> bool {
        out.seekp(static_cast<std::streamoff>(pos), std::ios::beg);
        out.write(reinterpret_cast<const char*>(data), len);
        return out.good();
    };

    auto saveMap = [&]() {
        map.setCurrentState(currentPos, currentStatus, currentPass);
        map.saveAtomic(mapPath);
    };

    auto publish = [&](int phaseNum, uint64_t speedBps) {
        std::lock_guard<std::mutex> lock(rescueMutex_);
        rescueLive_.phase = phaseNum;
        rescueLive_.speedBps = speedBps;
        rescueLive_.finishedBytes = map.bytesWith(S::Finished);
        rescueLive_.buckets = heatmapBuckets(map, 256, totalBytes);
        rescueLive_.slowSkipCount = slowSkipCount_.load();
        rescueLive_.slowReadCount = slowReadCount_.load();
    };

    auto readChunk = [&](uint64_t pos, uint32_t len) -> bool {
        const auto res = reader.readSectors(pos, len, buf);
        return readComplete(res, len);
    };

    auto lastSave = std::chrono::steady_clock::now();
    auto lastTick = lastSave;
    uint64_t finishedAtLastTick = map.bytesWith(S::Finished);
    uint64_t speedBps = 0;
    int phase = 1;
    auto housekeeping = [&](bool force) {
        const auto now = std::chrono::steady_clock::now();
        const auto sinceSave = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastSave).count();
        if (force || sinceSave >= 1000) {
            saveMap();
            lastSave = now;
        }
        const auto sinceTick = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastTick).count();
        if (force || sinceTick >= 250) {
            if (sinceTick > 0) {
                const uint64_t fin = map.bytesWith(S::Finished);
                const uint64_t delta = (fin >= finishedAtLastTick) ? (fin - finishedAtLastTick) : 0;
                speedBps = delta * 1000ULL / static_cast<uint64_t>(sinceTick);
                finishedAtLastTick = fin;
            }
            publish(phase, speedBps);
            if (onProgress) {
                // Mid-run ticks must never report cur == total: that pair is
                // the completion contract. A rescuing worker that has just
                // finished its last sector is still hashing/promoting.
                const uint64_t totalSectors = totalBytes / sectorSize;
                const uint64_t doneSectors = map.bytesWith(S::Finished) / sectorSize;
                onProgress(std::min<uint64_t>(doneSectors, totalSectors > 0 ? totalSectors - 1 : 0),
                           totalSectors);
            }
            lastTick = now;
        }
    };

    // -- Phase 1: copying with self-learning weak-head / slow-zone skipping --
    // Sweeps over NonTried ranges. Failed clusters become NonTrimmed; slow
    // clusters (latency >= slowThresholdMs) are still written as Finished if
    // they succeed, while consecutive slow/bad hits or periodic head-zone
    // spacing trigger adaptive skipping past the weak head's zone so clean
    // heads finish first. Once a pass finds no fast regions left, Phase 1.5
    // revisits remaining slow NonTried ranges sequentially without skipping.
    phase = 1;
    currentStatus = S::NonTried;
    {
        SlowZoneLearner learner;
        bool slowSkipActive = (rescueSlowThresholdMs_ > 0);
        uint32_t copyPass = 0;
        bool anyUntried = true;
        while (anyUntried && isRunning_) {
            if (!checkThermal()) break;
            anyUntried = false;
            ++copyPass;
            currentPass = copyPass;
            learner.resetPass();
            bool passHadFastReads = false;
            bool passHadSlowHits = false;

            uint64_t pos = rescueReverse_ ? totalBytes : 0;
            for (;;) {
                if (!isRunning_ || !checkThermal()) break;
                RescueMap::Range r{};
                const bool found = rescueReverse_
                    ? map.prevRangeWith(S::NonTried, pos, r)
                    : map.nextRangeWith(S::NonTried, pos, r);
                if (!found) break;
                anyUntried = true;

                const uint64_t rEnd = r.pos + r.size;
                uint64_t cpos = rescueReverse_
                    ? (pos == totalBytes ? rEnd : std::min<uint64_t>(pos, rEnd))
                    : std::max<uint64_t>(pos, r.pos);
                bool jumped = false;
                for (;;) {
                    if (!isRunning_ || !checkThermal()) break;
                    if (!rescueReverse_ && cpos >= rEnd) break;
                    if (rescueReverse_ && cpos <= r.pos) break;

                    uint32_t len;
                    uint64_t readPos;
                    if (!rescueReverse_) {
                        len = static_cast<uint32_t>(std::min<uint64_t>(clusterBytes, rEnd - cpos));
                        len -= len % sectorSize;
                        if (len == 0) len = sectorSize;
                        readPos = cpos;
                    } else {
                        const uint64_t room = cpos - r.pos;
                        len = static_cast<uint32_t>(std::min<uint64_t>(clusterBytes, room));
                        len -= len % sectorSize;
                        if (len == 0) {
                            if (cpos < sectorSize) break;
                            len = sectorSize;
                        }
                        readPos = cpos - len;
                    }

                    currentPos = readPos;
                    const auto readStart = std::chrono::steady_clock::now();
                    const bool ok = readChunk(readPos, len);
                    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - readStart).count();
                    const bool isSlow = (rescueSlowThresholdMs_ > 0) &&
                                        (elapsedMs >= static_cast<long long>(rescueSlowThresholdMs_));

                    if (ok) {
                        if (!writeAt(readPos, buf, len)) {
                            out.close();
                            fail("create/resize");
                            return;
                        }
                        map.setRange(readPos, len, S::Finished);
                        if (isSlow) {
                            slowReadCount_.fetch_add(1);
                            passHadSlowHits = true;
                            const uint64_t skipDist = learner.onSlowOrBadHit(
                                readPos, /*readFailed=*/false, clusterBytes, slowSkipActive);
                            if (skipDist > 0) {
                                slowSkipCount_.fetch_add(1);
                                if (!rescueReverse_) {
                                    pos = (readPos + len <= totalBytes - skipDist)
                                              ? (readPos + len + skipDist)
                                              : totalBytes;
                                } else {
                                    pos = (readPos > skipDist) ? (readPos - skipDist) : 0;
                                }
                                currentPos = pos;
                                housekeeping(false);
                                jumped = true;
                                break;
                            }
                        } else {
                            passHadFastReads = true;
                            learner.onFastSuccess(readPos);
                        }
                        cpos = rescueReverse_ ? readPos : readPos + len;
                    } else {
                        map.setRange(readPos, len, S::NonTrimmed);
                        // Not counted in badSectorReads_: the cluster failure
                        // is speculative. Only trim/scrape-confirmed single
                        // sectors count as truly unreadable.
                        if (isSlow) {
                            slowReadCount_.fetch_add(1);
                            passHadSlowHits = true;
                        }
                        const uint64_t skipDist = learner.onSlowOrBadHit(
                            readPos, /*readFailed=*/true, clusterBytes, slowSkipActive);
                        if (isSlow && skipDist > 0) {
                            slowSkipCount_.fetch_add(1);
                        }
                        if (!rescueReverse_) {
                            pos = (readPos + len <= totalBytes - skipDist)
                                      ? (readPos + len + skipDist)
                                      : totalBytes;
                        } else {
                            pos = (readPos > skipDist) ? (readPos - skipDist) : 0;
                        }
                        currentPos = pos;
                        housekeeping(false);
                        jumped = true;
                        break;
                    }
                    housekeeping(false);
                }
                if (!jumped) {
                    pos = rescueReverse_ ? r.pos : rEnd;
                    currentPos = pos;
                }
            }

            // Transition to Phase 1.5 (sequential slow-zone revisit) once a full
            // pass encountered only slow/degraded regions and no fast regions remain.
            if (slowSkipActive && !passHadFastReads && (passHadSlowHits || copyPass >= 4)) {
                slowSkipActive = false;
            }
        }
    }
    housekeeping(true);

    // -- Phase 2: trimming ----------------------------------------------------
    for (phase = 2; isRunning_;) {
        if (!checkThermal()) break;
        RescueMap::Range r{};
        if (!map.firstRangeWith(S::NonTrimmed, r)) break;
        currentStatus = S::NonTrimmed;
        currentPass = 1;
        uint64_t lead = r.pos;
        const uint64_t end = r.pos + r.size;
        while (lead < end && isRunning_) {
            if (!checkThermal()) break;
            currentPos = lead;
            if (!readChunk(lead, sectorSize)) {
                map.setRange(lead, sectorSize, S::BadSector);
                badSectorReads_.fetch_add(1);
                lead += sectorSize;
                break;
            }
            if (!writeAt(lead, buf, sectorSize)) { out.close(); fail("write-x"); return; }
            map.setRange(lead, sectorSize, S::Finished);
            lead += sectorSize;
            housekeeping(false);
        }
        uint64_t tail = end;
        while (tail > lead && isRunning_) {
            if (!checkThermal()) break;
            const uint64_t pos = tail - sectorSize;
            currentPos = pos;
            if (!readChunk(pos, sectorSize)) {
                map.setRange(pos, sectorSize, S::BadSector);
                badSectorReads_.fetch_add(1);
                tail = pos;
                break;
            }
            if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
            map.setRange(pos, sectorSize, S::Finished);
            tail = pos;
            housekeeping(false);
        }
        if (tail > lead && isRunning_) {
            map.setRange(lead, tail - lead, S::NonScraped);
        }
        housekeeping(true);
    }
    housekeeping(true);

    // -- Phase 3: scraping ----------------------------------------------------
    phase = 3;
    for (;;) {
        if (!isRunning_ || !checkThermal()) break;
        RescueMap::Range r{};
        if (!map.firstRangeWith(S::NonScraped, r)) break;
        currentStatus = S::NonScraped;
        currentPass = 1;
        const uint64_t end = r.pos + r.size;
        if (!rescueReverse_) {
            for (uint64_t pos = r.pos; pos < end && isRunning_; pos += sectorSize) {
                if (!checkThermal()) break;
                currentPos = pos;
                if (readChunk(pos, sectorSize)) {
                    if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
                    map.setRange(pos, sectorSize, S::Finished);
                } else {
                    map.setRange(pos, sectorSize, S::BadSector);
                    badSectorReads_.fetch_add(1);
                }
                housekeeping(false);
            }
        } else {
            for (uint64_t tail = end; tail > r.pos && isRunning_;) {
                if (!checkThermal()) break;
                const uint64_t pos = tail - sectorSize;
                currentPos = pos;
                if (readChunk(pos, sectorSize)) {
                    if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
                    map.setRange(pos, sectorSize, S::Finished);
                } else {
                    map.setRange(pos, sectorSize, S::BadSector);
                    badSectorReads_.fetch_add(1);
                }
                tail = pos;
                housekeeping(false);
            }
        }
        housekeeping(true);
    }
    housekeeping(true);

    // -- Phase 4: retrying ----------------------------------------------------
    // Snapshot the bad ranges at pass start: a sector that still fails stays
    // BadSector in the live map, so scanning the live map here would re-find
    // the same range forever.
    phase = 4;
    for (int pass = 1; pass <= rescueMaxRetries_ && isRunning_; ++pass) {
        if (!checkThermal()) break;
        std::vector<RescueMap::Range> badRanges;
        for (const auto& r : map.ranges()) {
            if (r.status == S::BadSector) badRanges.push_back(r);
        }
        if (badRanges.empty()) break;
        currentStatus = S::BadSector;
        currentPass = static_cast<uint32_t>(pass);
        const bool forward = (pass % 2) == 1;
        for (const auto& r : badRanges) {
            if (!isRunning_ || !checkThermal()) break;
            const uint64_t end = r.pos + r.size;
            if (forward) {
                for (uint64_t pos = r.pos; pos < end && isRunning_; pos += sectorSize) {
                    if (!checkThermal()) break;
                    // Skip sectors another range-pass already converted.
                    S cur{};
                    if (!map.statusAt(pos, cur) || cur != S::BadSector) continue;
                    currentPos = pos;
                    if (readChunk(pos, sectorSize)) {
                        if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
                        map.setRange(pos, sectorSize, S::Finished);
                    }
                    housekeeping(false);
                }
            } else {
                for (uint64_t tail = end; tail > r.pos && isRunning_;) {
                    if (!checkThermal()) break;
                    const uint64_t pos = tail - sectorSize;
                    tail = pos;
                    S cur{};
                    if (!map.statusAt(pos, cur) || cur != S::BadSector) continue;
                    currentPos = pos;
                    if (readChunk(pos, sectorSize)) {
                        if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
                        map.setRange(pos, sectorSize, S::Finished);
                    }
                    housekeeping(false);
                }
            }
        }
    }
    badSectorReads_.store(map.bytesWith(S::BadSector) / sectorSize);
    housekeeping(true);

    out.flush();
    out.close();

    const bool stoppedEarly = !isRunning_ ||
        map.bytesWith(S::NonTried) > 0 || map.bytesWith(S::NonTrimmed) > 0 ||
        map.bytesWith(S::NonScraped) > 0;
    if (!stoppedEarly) {
        currentPos = totalBytes;
        currentStatus = S::Finished;
    }
    saveMap();

    if (!stoppedEarly) {
        // Final hashes stream over the completed image: out-of-order rescue
        // writes make an incremental hash meaningless. The stream must close
        // before the rename — Windows refuses to rename an open file.
        {
            std::ifstream in(utf8Path(partPath), std::ios::binary);
            if (in.is_open()) {
                crypto::Md5 md5;
                crypto::Sha256 sha;
                constexpr size_t kIo = 1024 * 1024;
                std::vector<uint8_t> ioBuf(kIo);
                while (in) {
                    in.read(reinterpret_cast<char*>(ioBuf.data()), kIo);
                    const std::streamsize got = in.gcount();
                    if (got > 0) {
                        md5.update(ioBuf.data(), static_cast<size_t>(got));
                        sha.update(ioBuf.data(), static_cast<size_t>(got));
                    }
                }
                lastImageMd5_ = md5.finalHex();
                lastImageSha256_ = sha.finalHex();
            }
        }
        {
            std::error_code ec;
            std::filesystem::rename(utf8Path(partPath), utf8Path(destPath), ec);
            if (ec) {
                std::filesystem::remove(utf8Path(destPath), ec);
                ec.clear();
                std::filesystem::rename(utf8Path(partPath), utf8Path(destPath), ec);
            }
            if (ec) {
                fail("rename");
                return;
            }
        }
    }

    lastRunStopped_.store(stoppedEarly);
    {
        std::lock_guard<std::mutex> lock(rescueMutex_);
        rescueLive_.finishedBytes = map.bytesWith(S::Finished);
        rescueLive_.buckets = heatmapBuckets(map, 256, totalBytes);
        rescueLive_.slowSkipCount = slowSkipCount_.load();
        rescueLive_.slowReadCount = slowReadCount_.load();
        rescueActive_ = false;
    }
    // Completion tick contract matches the sequential path: current == total
    // is always sent, even for a cancelled run — lastRunStopped marks it
    // unverified, and the .map carries the honest resume state.
    if (onProgress) onProgress(totalBytes / sectorSize, totalBytes / sectorSize);
    isRunning_ = false;
}

} // namespace byteback
