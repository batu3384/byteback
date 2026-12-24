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

// Open an Android logical source as a scannable & recoverable VirtualVolume:
// - "<folderDir>" (via "android:<folderDir>"): local pulled folder
// - "mtp:<deviceId>" or "android-mtp:<deviceId>": read-only Windows WPD MTP device
std::shared_ptr<VirtualVolume> assembleAndroidSourceVolume(
    const std::string& uriBody, std::string& errOut);

// Android ".ab" (adb backup / ANDROID BACKUP v1..v5) archive support:
// supports both unencrypted ("none") and AES-256-CBC PBKDF2-HMAC-SHA1 encrypted
// zlib-compressed TAR streams.
bool isAndroidAbFile(const std::string& path);
bool extractAndroidAbToFolder(const std::string& abPath,
                              const std::string& password,
                              const std::string& destDir,
                              std::string& errOut);
std::shared_ptr<VirtualVolume> assembleAndroidAbVolume(
    const std::string& abPath, const std::string& password, std::string& errOut);

// Query rooted Android device block partition names via `adb -s <serial> shell su -c ...`.
// Never blocks > 2s; returns empty vector if device is unrooted or adb is unavailable.
std::vector<std::string> probeRootAdbBlockDevices(const std::string& serial);

} // namespace byteback
