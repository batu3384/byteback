#ifndef _WIN32
// smart_monitor_posix.cpp — Phase 5A POSIX SMART backend.
// Linux: NVMe ioctl NVME_IOCTL_ADMIN_CMD for the health log, SG_IO ATA
// PASS-THROUGH(16) for SMART READ DATA. macOS has no stable unprivileged
// SMART interface since IOATASMARTInterface deprecation; the honest fallback
// is isValid=false — smartNeedsTrimAck treats unknown as SSD-class caution,
// which is the safe consumer-facing direction.
#include "byteback_smart.h"

#include <cstring>
#include <fcntl.h>
#include <unistd.h>

#ifdef __linux__
#include <dirent.h>
#include <linux/nvme_ioctl.h>
#include <scsi/sg.h>
#include <sys/ioctl.h>
#include <fstream>
#endif

#include "io/volume_mapper_posix.h"

namespace byteback {

namespace {

#ifdef __linux__

struct NvmeHealthLog {
    uint8_t criticalWarning;
    uint8_t temperature[2];
    uint8_t availableSpare;
    uint8_t availableSpareThreshold;
    uint8_t percentageUsed;
    uint8_t reserved[26];
    uint8_t dataUnitsRead[16];
    uint8_t dataUnitsWritten[16];
    uint8_t hostReadCommands[16];
    uint8_t hostWriteCommands[16];
    uint8_t controllerBusyTime[16];
    uint8_t powerCycles[16];
    uint8_t powerOnHours[16];
    uint8_t unsafeShutdowns[16];
    uint8_t mediaErrors[16];
};

uint64_t le128lo64(const uint8_t* p) {
    // Lower 64 bits of a 128-bit little-endian NVMe counter.
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

bool nvmeHealth(int fd, SmartStatus& st) {
    NvmeHealthLog log{};
    nvme_admin_cmd cmd{};
    cmd.opcode = 0x02; // Get Log Page
    cmd.nsid = 0xFFFFFFFF;
    cmd.addr = reinterpret_cast<uint64_t>(&log);
    cmd.data_len = sizeof(log);
    cmd.cdw10 = 0x02 | (((sizeof(log) / 4) - 1) << 16); // log id 2, numd
    if (ioctl(fd, NVME_IOCTL_ADMIN_CMD, &cmd) != 0) return false;
    st.isNvme = true;
    st.criticalWarning = log.criticalWarning;
    st.temperatureC = (static_cast<int>(log.temperature[0]) |
                       (static_cast<int>(log.temperature[1]) << 8)) - 273;
    st.availableSpare = log.availableSpare;
    st.availableSpareThreshold = log.availableSpareThreshold;
    st.percentageUsed = log.percentageUsed;
    st.powerOnHours = static_cast<int>(le128lo64(log.powerOnHours) & 0x7FFFFFFF);
    st.unsafeShutdowns = le128lo64(log.unsafeShutdowns);
    st.mediaErrors = le128lo64(log.mediaErrors);
    st.totalBytesWritten = le128lo64(log.dataUnitsWritten) * 512000ull;
    st.isValid = true;
    st.isSsd = true;
    st.seekPenaltyKnown = true;
    return true;
}

// ATA SMART data or thresholds via SAT PASS-THROUGH(16). Works behind most
// USB bridges that implement SAT; fails cleanly elsewhere.
bool ataSmartReadSector(int fd, uint8_t feature, uint8_t (&out)[512]) {
    uint8_t cdb[16] = {};
    cdb[0] = 0x85; // ATA PASS-THROUGH(16)
    cdb[1] = (4 << 1); // protocol: PIO data-in
    // t_dir=from device, byte_block=block, t_length=sector count. CK_COND is
    // not set: the command result registers are not needed for the data sector.
    cdb[2] = (1 << 3) | (1 << 2) | 2;
    cdb[4] = feature; // SMART subcommand in the ATA features register
    cdb[6] = 1;       // sector count
    cdb[10] = 0x4F;   // SMART signature: LBA mid
    cdb[12] = 0xC2;   // SMART signature: LBA high
    cdb[14] = 0xB0;   // ATA SMART command

    uint8_t sense[64] = {};
    sg_io_hdr_t hdr{};
    hdr.interface_id = 'S';
    hdr.cmd_len = sizeof(cdb);
    hdr.mx_sb_len = sizeof(sense);
    hdr.sbp = sense;
    hdr.dxfer_direction = SG_DXFER_FROM_DEV;
    hdr.dxfer_len = 512;
    hdr.dxferp = out;
    hdr.cmdp = cdb;
    hdr.timeout = 5000;
    return ioctl(fd, SG_IO, &hdr) == 0 && (hdr.info & SG_INFO_OK_MASK) == SG_INFO_OK;
}

#endif // __linux__

} // namespace

SmartMonitor::SmartMonitor() = default;
SmartMonitor::~SmartMonitor() = default;

bool SmartMonitor::queryDescriptor(void*, std::string&, uint8_t&) { return false; }
bool SmartMonitor::querySeekPenalty(void*, bool&) { return false; }
bool SmartMonitor::queryNvmeHealth(void*, SmartStatus&) { return false; }
bool SmartMonitor::queryAtaSmart(void*, SmartStatus&, std::string&) { return false; }

SmartStatus SmartMonitor::getSmartStatus(int driveIndex) {
    SmartStatus st;
#ifdef __linux__
    const auto names = posixmap::blockDeviceNames();
    if (driveIndex < 0 || static_cast<size_t>(driveIndex) >= names.size()) return st;
    const std::string name = names[static_cast<size_t>(driveIndex)];
    const std::string dev = "/dev/" + name;

    // Model/SSD hints are unprivileged in sysfs even when the ioctl fails.
    {
        std::ifstream model("/sys/block/" + name + "/device/model");
        std::getline(model, st.driveModel);
        while (!st.driveModel.empty() && st.driveModel.back() == ' ') st.driveModel.pop_back();
    }
    bool rotational = true;
    {
        std::ifstream rot("/sys/block/" + name + "/queue/rotational");
        std::string val;
        std::getline(rot, val);
        rotational = val != "0";
    }
    st.isSsd = !rotational;
    st.seekPenaltyKnown = true; // sysfs rotational is the POSIX seek-penalty equivalent

    const bool isNvme = name.compare(0, 4, "nvme") == 0;
    // NVMe ioctls need the character device (/dev/nvme0) rather than the block
    // device (/dev/nvme0n1) — derive it by trimming the trailing n<digit>.
    std::string ioctlDev = dev;
    if (isNvme) {
        // names look like nvme0n1 — the controller chardev is /dev/nvme0
        const auto nPos = name.find_last_of('n');
        if (nPos != std::string::npos && nPos + 1 < name.size()) {
            ioctlDev = "/dev/" + name.substr(0, nPos);
        }
    }
    const int fd = open(ioctlDev.c_str(), O_RDONLY | O_NONBLOCK);
    if (fd < 0) return st; // permissions: isValid stays false, sysfs hints survive
    if (isNvme) {
        nvmeHealth(fd, st);
    } else {
        uint8_t values[512]{};
        if (ataSmartReadSector(fd, 0xD0, values)) { // SMART READ DATA
            uint8_t thresholds[512]{};
            const bool haveThresholds = ataSmartReadSector(fd, 0xD1, thresholds); // SMART READ THRESHOLDS
            st.attributes = parseAtaSmartAttributes(values, sizeof(values),
                haveThresholds ? thresholds : nullptr, haveThresholds ? sizeof(thresholds) : 0);
            applyAtaSmartAttributes(st);
            st.isValid = true;
        }
    }
    close(fd);
    if (st.isValid) finalizeSmartHealth(st);
#else
    (void)driveIndex;
    // macOS: no stable unprivileged SMART API — isValid stays false.
#endif
    return st;
}

} // namespace byteback
#endif
