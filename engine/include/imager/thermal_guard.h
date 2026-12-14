#pragma once

// Thermal / Overheating Auto-Pause Guard (Disk Drill 6.3 parity).
//
// Polls physical drive SMART temperature periodically during long scans or
// disk imaging. When temperature >= maxTempC, automatically pauses I/O until
// the drive cools to <= (maxTempC - cooldownDeltaC) or the user cancels.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>

namespace byteback {

class ThermalGuard {
public:
    using TempProbeFn = std::function<int()>; // returns temperature in C, or <=0 if unavailable

    ThermalGuard(int maxTempC = 0, int cooldownDeltaC = 5,
                 uint32_t pollIntervalMs = 10000u, uint32_t sleepStepMs = 200u);

    void setDriveIndex(int driveIndex);
    void setProbeForTest(TempProbeFn probe);
    void setMaxTempC(int maxTempC) { maxTempC_.store(maxTempC); }
    int maxTempC() const { return maxTempC_.load(); }

    // Checks temperature (rate-limited by pollIntervalMs). If overheated, waits
    // interruptibly while `running.load()` stays true until cooled below threshold.
    // Returns true if normal/cooled, false if interrupted by cancellation.
    bool waitIfOverheated(const std::atomic<bool>& running);
    bool waitIfOverheatedUntilCancelled(const std::atomic<bool>& cancelRequested);

    bool isThermalPaused() const { return paused_.load(); }
    int lastTempC() const { return lastTempC_.load(); }
    uint32_t pauseCount() const { return pauseCount_.load(); }

private:
    int queryTempC();

    std::atomic<int> maxTempC_{0};
    int cooldownDeltaC_ = 5;
    uint32_t pollIntervalMs_ = 10000u;
    uint32_t sleepStepMs_ = 200u;
    int driveIndex_ = -1;
    TempProbeFn probe_;

    std::chrono::steady_clock::time_point lastPoll_{};
    bool polledOnce_ = false;
    std::atomic<bool> paused_{false};
    std::atomic<int> lastTempC_{0};
    std::atomic<uint32_t> pauseCount_{0};
};

} // namespace byteback
