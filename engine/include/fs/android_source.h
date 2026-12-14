#pragma once

#include "fs/virtual_raid.h"
#include <memory>
#include <string>
#include <vector>

namespace byteback {

struct AndroidDeviceInfo {
    std::string id;            // "android-mtp:<pnpId>" or "android-adb:<serial>"
    std::string displayName;   // Friendly name / model
    std::string transport;     // "MTP" or "ADB"
    std::string serial;
    bool ready = false;
};

// Discover connected Android devices via Windows Portable Devices (MTP/PTP COM)
// and optional ADB (`adb devices -l` if installed, never blocks > 2s).
std::vector<AndroidDeviceInfo> discoverAndroidDevices();

// Open a pulled/local Android backup folder ("android:<folderDir>") as a
// scannable & recoverable VirtualVolume.
std::shared_ptr<VirtualVolume> assembleAndroidSourceVolume(
    const std::string& uriBody, std::string& errOut);

} // namespace byteback
