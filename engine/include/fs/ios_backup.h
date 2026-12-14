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

// Discover local iTunes / Apple Devices iOS backups in standard Windows roots
// (plus any caller-supplied roots for testing).
std::vector<IosBackupInfo> discoverIosBackups(const std::vector<std::string>& extraRoots = {});

// Open an unencrypted iOS local backup folder (Manifest.db + <xx>/<fileID>
// layout) as a scannable & recoverable VirtualVolume.
std::shared_ptr<VirtualVolume> assembleIosBackupVolume(
    const std::string& backupDir, std::string& errOut);

// Open any local folder (e.g. pulled Android backup / logical dump) as a
// scannable & recoverable VirtualVolume.
std::shared_ptr<VirtualVolume> assembleLogicalFolderVolume(
    const std::string& folderDir, const std::string& volumeLabel, std::string& errOut);

} // namespace byteback
