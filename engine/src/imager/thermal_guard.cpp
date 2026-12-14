#include "imager/thermal_guard.h"

#include "byteback_smart.h"

#include <algorithm>
#include <thread>

namespace byteback {

ThermalGuard::ThermalGuard(int maxTempC, int cooldownDeltaC,
                           uint32_t pollIntervalMs, uint32_t sleepStepMs)
    : maxTempC_(maxTempC),
      cooldownDeltaC_(std::max<int>(1, cooldownDeltaC)),
      pollIntervalMs_(pollIntervalMs),
      sleepStepMs_(std::max<uint32_t>(1u, sleepStepMs)) {}

void ThermalGuard::setDriveIndex(int driveIndex) {
    driveIndex_ = driveIndex;
}

void ThermalGuard::setProbeForTest(TempProbeFn probe) {
    probe_ = std::move(probe);
}

int ThermalGuard::queryTempC() {
    if (probe_) return probe_();
    if (driveIndex_ < 0) return 0;
    SmartMonitor mon;
    const SmartStatus h = mon.getSmartStatus(driveIndex_);
    return h.isValid ? h.temperatureC : 0;
}

bool ThermalGuard::waitIfOverheated(const std::atomic<bool>& running) {
    const int limit = maxTempC_.load();
    if (limit <= 0) return true;

    const auto now = std::chrono::steady_clock::now();
    if (polledOnce_ && pollIntervalMs_ > 0) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastPoll_).count();
        if (elapsed < static_cast<long long>(pollIntervalMs_)) return true;
    }
    polledOnce_ = true;
    lastPoll_ = now;

    int temp = queryTempC();
    if (temp > 0) lastTempC_.store(temp);
    if (temp < limit) return true;

    const int resumeAt = std::max<int>(1, limit - cooldownDeltaC_);
    paused_.store(true);
    pauseCount_.fetch_add(1u);
    while (running.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(sleepStepMs_));
        if (!running.load()) break;
        temp = queryTempC();
        if (temp > 0) lastTempC_.store(temp);
        if (temp > 0 && temp <= resumeAt) {
            paused_.store(false);
            lastPoll_ = std::chrono::steady_clock::now();
            return true;
        }
    }
    paused_.store(false);
    return running.load();
}

bool ThermalGuard::waitIfOverheatedUntilCancelled(const std::atomic<bool>& cancelRequested) {
    const int limit = maxTempC_.load();
    if (limit <= 0 || cancelRequested.load(std::memory_order_relaxed)) return !cancelRequested.load();

    const auto now = std::chrono::steady_clock::now();
    if (polledOnce_ && pollIntervalMs_ > 0) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastPoll_).count();
        if (elapsed < static_cast<long long>(pollIntervalMs_)) return true;
    }
    polledOnce_ = true;
    lastPoll_ = now;

    int temp = queryTempC();
    if (temp > 0) lastTempC_.store(temp);
    if (temp < limit) return true;

    const int resumeAt = std::max<int>(1, limit - cooldownDeltaC_);
    paused_.store(true);
    pauseCount_.fetch_add(1u);
    while (!cancelRequested.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(sleepStepMs_));
        if (cancelRequested.load(std::memory_order_relaxed)) break;
        temp = queryTempC();
        if (temp > 0) lastTempC_.store(temp);
        if (temp > 0 && temp <= resumeAt) {
            paused_.store(false);
            lastPoll_ = std::chrono::steady_clock::now();
            return true;
        }
    }
    paused_.store(false);
    return !cancelRequested.load(std::memory_order_relaxed);
}

} // namespace byteback
