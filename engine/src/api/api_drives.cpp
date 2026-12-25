// api_drives.cpp — bb_list_drives: the plain-C port of the bridge's
// ListDrives (bridge_drives.cpp), which enumerates through
// DiskReader::enumerateDrives. On POSIX enumerateDrives returns an empty
// vector, so the facade degrades to an empty list without erroring — drive
// access is Windows-only in this engine generation.
#include "byteback_api.h"
#include "api_common.h"
#include "api_session.h"
#include "byteback_io.h"
#include "smart/trim_probe.h"
#include "fs/ios_backup.h"
#include "fs/android_source.h"
#include "io/network_source.h"
#ifndef _WIN32
#include "io/volume_mapper_posix.h"
#endif

#include <cstring>
#include <fstream>
#include <string>
#include <thread>

#ifdef _WIN32
#define NOMINMAX // windows.h min/max macros break std::min/std::max
#include <windows.h>
#include <winioctl.h>
#endif

namespace {

// Best-effort system-disk detection: the physical disk index backing the
// Windows system volume, or -1 when unknown (non-Windows, no permission,
// spanned volume — a dynamic volume spanning several disks reports only one).
// Uses GetSystemDirectoryW like the bridge wipe guard, not the spoofable
// SystemDrive env var.
int systemDiskIndex() {
#ifdef _WIN32
    wchar_t dir[32768]{};
    if (GetSystemDirectoryW(dir, 32768) == 0) return -1;
    const wchar_t letter = dir[0];
    if (!((letter >= L'A' && letter <= L'Z') || (letter >= L'a' && letter <= L'z'))) return -1;
    wchar_t volPath[8] = L"\\\\.\\A:";
    volPath[4] = letter;
    HANDLE h = CreateFileW(volPath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    STORAGE_DEVICE_NUMBER num{};
    DWORD bytesReturned = 0;
    int index = -1;
    if (DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0,
                        &num, sizeof(num), &bytesReturned, nullptr)) {
        index = static_cast<int>(num.DeviceNumber);
    }
    CloseHandle(h);
    return index;
#else
    // Linux: the block device backing "/" resolves through sysfs; macOS: the
    // root device is /dev/diskNsM. Both map through the facade's sorted
    // index space, so a miss is -1 exactly like the Windows path.
    const std::string source = byteback::posixmap::backingDeviceForPath("/");
    if (source.compare(0, 5, "/dev/") != 0) return -1;
    return byteback::posixmap::indexForDeviceName(
        byteback::posixmap::wholeDiskName(source.substr(5)));
#endif
}

// is_ssd for one physical drive. Opens with no access rights, like the
// enumeration: IOCTL_STORAGE_QUERY_PROPERTY needs none, so no admin is needed.
int queryIsSsd(int driveIndex, bool removable) {
#ifdef _WIN32
    const std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(driveIndex);
    HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceSeekPenaltyProperty;
    query.QueryType = PropertyStandardQuery;
    DEVICE_SEEK_PENALTY_DESCRIPTOR penalty{};
    DWORD bytesReturned = 0;
    const BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY,
                                    &query, sizeof(query), &penalty, sizeof(penalty),
                                    &bytesReturned, nullptr);
    CloseHandle(h);
    const bool wellFormed = ok && bytesReturned >= sizeof(penalty) && penalty.Version >= sizeof(penalty);
    return byteback::api::seekPenaltyToIsSsd(wellFormed, penalty.IncursSeekPenalty, removable);
#else
    // Linux: /sys/block/<name>/queue/rotational — 0 means SSD. The index is
    // the facade's sorted /sys/block position (same space as enumeration).
    const auto names = byteback::posixmap::blockDeviceNames();
    if (driveIndex < 0 || static_cast<size_t>(driveIndex) >= names.size()) return -1;
    const std::string path = "/sys/block/" + names[static_cast<size_t>(driveIndex)] + "/queue/rotational";
    std::ifstream in(path);
    std::string val;
    std::getline(in, val);
    if (val == "0") return 1;
    if (val == "1") return removable ? -1 : 0;
    return -1;
#endif
}

} // namespace

namespace byteback::api {

int seekPenaltyToIsSsd(bool wellFormed, uint8_t incursSeekPenalty, bool removable) {
    if (!wellFormed || incursSeekPenalty > 1) return -1;
    if (incursSeekPenalty == 0) return 1; // no seek penalty: SSD
    // A seek penalty on a removable drive may be a USB bridge hiding an SSD: unknown, not HDD.
    return removable ? -1 : 0;
}

} // namespace byteback::api

int bb_list_drives(bb_drive_cb cb, void* user) {
    if (!cb) {
        byteback::api::setError("bb_list_drives: callback is null");
        return -1;
    }

    // Threading contract: cb fires on an engine worker thread, never on the
    // caller's thread. Enumeration is synchronous inside the worker; the
    // caller joins it and then returns the count, so no callback is ever in
    // flight after return.
    int count = 0;
    std::string error;
    try {
        std::thread worker([&] {
            try {
                byteback::DiskReader reader;
                const int sysIndex = systemDiskIndex();
                const auto drives = reader.enumerateDrives();
                for (const auto& d : drives) {
                    bb_drive_info info{};
                    const bool isOptical = (d.type == "Optical" || d.index >= 1000);
                    // The id doubles as the bb_scan_options.source_id form:
                    // api_scan maps \\.\PhysicalDriveN -> N and \\.\CdRomC -> 1000 + C.
                    const std::string id = isOptical
                        ? ("\\\\.\\CdRom" + std::to_string(d.index >= 1000 ? d.index - 1000 : d.index))
                        : ("\\\\.\\PhysicalDrive" + std::to_string(d.index));
                    byteback::api::copyTruncated(info.id, sizeof(info.id), id);
                    byteback::api::copyTruncated(info.label, sizeof(info.label),
                                                 d.model.empty() ? id : d.model);
                    info.size_bytes = d.sizeBytes;
                    info.is_removable = (d.type == "USB" || isOptical) ? 1 : 0;
                    info.is_system = (!isOptical && d.index == sysIndex) ? 1 : 0;
                    info.is_ssd = isOptical ? 0 : queryIsSsd(d.index, info.is_removable != 0);
                    if (info.is_ssd < 0 && d.type == "SSD") info.is_ssd = 1;
                    cb(&info, user);
                    ++count;
                }
            } catch (...) {
                error = "bb_list_drives: enumeration failed";
                count = -1;
            }
        });
        worker.join();
    } catch (...) {
        byteback::api::setError("bb_list_drives: could not start worker thread");
        return -1;
    }
    if (count < 0) {
        byteback::api::setError(error);
        return -1;
    }
    return count;
}

int bb_list_mobile_sources(bb_drive_cb cb, void* user) {
    if (!cb) {
        byteback::api::setError("bb_list_mobile_sources: callback is null");
        return -1;
    }
    int count = 0;
    std::string error;
    try {
        std::thread worker([&] {
            try {
                for (const auto& b : byteback::discoverIosBackups()) {
                    bb_drive_info info{};
                    byteback::api::copyTruncated(info.id, sizeof(info.id), b.id);
                    std::string label = "iOS Backup: " + b.deviceName;
                    if (!b.iosVersion.empty()) label += " (iOS " + b.iosVersion + ")";
                    if (b.encrypted) label += " [Encrypted]";
                    byteback::api::copyTruncated(info.label, sizeof(info.label), label);
                    info.size_bytes = b.totalBytes;
                    info.is_removable = 1;
                    info.is_system = 0;
                    info.is_ssd = -1;
                    cb(&info, user);
                    ++count;
                }
                for (const auto& dev : byteback::discoverAndroidDevices()) {
                    bb_drive_info info{};
                    byteback::api::copyTruncated(info.id, sizeof(info.id), dev.id);
                    byteback::api::copyTruncated(info.label, sizeof(info.label), dev.displayName);
                    info.size_bytes = 0;
                    info.is_removable = 1;
                    info.is_system = 0;
                    info.is_ssd = -1;
                    cb(&info, user);
                    ++count;
                }
                for (const auto& net : byteback::discoverNetworkSources()) {
                    bb_drive_info info{};
                    byteback::api::copyTruncated(info.id, sizeof(info.id), net.id);
                    byteback::api::copyTruncated(info.label, sizeof(info.label), net.displayName);
                    info.size_bytes = net.sizeBytes;
                    info.is_removable = 0;
                    info.is_system = 0;
                    info.is_ssd = -1;
                    cb(&info, user);
                    ++count;
                }
            } catch (...) {
                error = "bb_list_mobile_sources: discovery failed";
                count = -1;
            }
        });
        worker.join();
    } catch (...) {
        byteback::api::setError("bb_list_mobile_sources: could not start worker thread");
        return -1;
    }
    if (count < 0) {
        byteback::api::setError(error);
        return -1;
    }
    return count;
}

int bb_probe_trim_status(const char* source_id, bb_trim_probe_info* out) {
    if (!source_id || source_id[0] == '\0' || !out) {
        byteback::api::setError("bb_probe_trim_status: null or empty argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    out->is_ssd = -1;
    out->trim_supported = -1;
    out->drat = -1;
    out->dzat = -1;
    out->nvme_dlfeat = -1;
    out->verdict = BB_TRIM_VERDICT_UNKNOWN;

    byteback::DiskReader reader;
    byteback::HardwareTrimFlags hw{};

    if (byteback::api::isRaidSourceId(source_id)) {
        std::string err;
        const auto raid = byteback::api::assembleRaidSet(source_id, err);
        if (!raid) {
            byteback::api::setError("bb_probe_trim_status: " + err);
            return -1;
        }
        reader.setRaidBackend(raid);
    } else {
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = -1;
        if (!byteback::api::resolveSource(source_id, drivePath, target, driveIndex)) {
            byteback::api::setError(std::string("bb_probe_trim_status: invalid source id: ") + source_id);
            return -1;
        }
        if (!target.imagePath.empty()) {
            std::string err;
            if (!reader.attachEvidenceImage(target.imagePath, &err)) {
                byteback::api::setError("bb_probe_trim_status: " +
                                        (err.empty() ? std::string("cannot open image") : err));
                return -1;
            }
        } else {
            hw = byteback::queryHardwareTrimFlags(driveIndex);
            if (!reader.openDrive(driveIndex)) {
                const bool hasHwSignal = (hw.isSsd >= 0 || hw.trimSupported >= 0 ||
                                          hw.drat >= 0 || hw.dzat >= 0 || hw.nvmeDlfeat >= 0);
                if (hasHwSignal) {
                    out->valid = 1;
                    out->is_ssd = hw.isSsd;
                    out->trim_supported = hw.trimSupported;
                    out->drat = hw.drat;
                    out->dzat = hw.dzat;
                    out->nvme_dlfeat = hw.nvmeDlfeat;
                    out->verdict = BB_TRIM_VERDICT_UNKNOWN;
                    byteback::api::copyTruncated(
                        out->summary, sizeof(out->summary),
                        "Hardware check completed, but direct read permission is needed to inspect free space.");
                    return 0;
                }
                byteback::api::setError("bb_probe_trim_status: cannot open drive");
                return -1;
            }
            reader.setReadTimeoutMs(250u);
        }
    }

    *out = byteback::probeDiskTrimStatus(reader, hw);
    return 0;
}
