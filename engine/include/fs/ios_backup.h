#pragma once

#include "fs/virtual_raid.h"
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

struct LogicalFileEntry {
    std::string virtualPath;  // forward-slash relative path, e.g. "CameraRoll/IMG_0001.JPG"
    std::string hostPath;     // UTF-8 host file path on disk
    uint64_t sizeBytes = 0;
    int64_t modifiedAt = 0;   // Unix epoch seconds
    bool encrypted = false;   // true -> hostPath is AES-256-CBC encrypted (zero IV)
    uint8_t aesKey[32]{};     // unwrapped per-file 256-bit key when encrypted
};

struct IosBackupInfo {
    std::string id;           // "iosbackup:<backupDir>"
    std::string backupDir;    // canonical folder path
    std::string deviceName;
    std::string productType;
    std::string iosVersion;
    std::string serialNumber;
    bool encrypted = false;
    uint64_t fileCount = 0;
    uint64_t totalBytes = 0;
};

// Build a zero-copy virtual ECMA-119 + Joliet (UTF-16BE) ISO-9660 volume backed
// by host files on disk. Iso9660Parser parses its directory tree directly, and
// reads past the ISO metadata header stream straight from the underlying files.
std::shared_ptr<VirtualVolume> buildLogicalIsoVolume(
    const std::string& volumeLabel,
    const std::string& resumeKey,
    std::vector<LogicalFileEntry> entries,
    std::string& errOut);

// Discover local iTunes / Apple Devices / Finder iOS backups in standard
// platform roots (Windows, macOS, Linux) plus any caller-supplied roots.
std::vector<IosBackupInfo> discoverIosBackups(const std::vector<std::string>& extraRoots = {});

// Returns true when Manifest.plist in `backupDir` declares IsEncrypted = true.
bool isIosBackupEncrypted(const std::string& backupDir);

// Open an unencrypted OR encrypted iOS local backup folder (Manifest.db +
// <xx>/<fileID> layout) as a scannable & recoverable VirtualVolume.
// For encrypted iOS 10.2+ backups, `password` unlocks BackupKeyBag (double
// PBKDF2-HMAC-SHA256/SHA1 + RFC 3394 AES-KeyWrap), decrypts Manifest.db in RAM,
// and streams per-file AES-256-CBC decryption on demand.
std::shared_ptr<VirtualVolume> assembleIosBackupVolume(
    const std::string& backupDir, std::string& errOut,
    const std::string& password = {});

// Open any local folder (e.g. pulled Android backup / logical dump) as a
// scannable & recoverable VirtualVolume.
std::shared_ptr<VirtualVolume> assembleLogicalFolderVolume(
    const std::string& folderDir, const std::string& volumeLabel, std::string& errOut);

struct IosUsbDevice {
    std::string udid;
    std::string name;
};

// Detect connected USB iOS devices via libimobiledevice (`idevice_id -l`) if
// installed on the host. Never blocks > 2s; returns empty list when absent.
std::vector<IosUsbDevice> listConnectedIosUsbDevices();

// Trigger a local backup of a connected USB iOS device using `idevicebackup2`
// when installed. Returns true on success.
bool triggerIosUsbBackup(const std::string& udid, const std::string& destDir, std::string& errOut);

} // namespace byteback
