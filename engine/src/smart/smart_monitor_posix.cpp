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
    st.healthScore = (log.criticalWarning != 0) ? "Bad"
        : (log.percentageUsed >= 100 || log.availableSpare <= log.availableSpareThreshold)
            ? "Warning" : "Good";
    st.isValid = true;
    st.isSsd = true;
    st.seekPenaltyKnown = true;
    return true;
}

// ATA SMART READ DATA (D0h) via SAT PASS-THROUGH(16). Works behind most USB
// bridges that implement SAT; fails cleanly elsewhere.
bool ataSmartReadData(int fd, uint8_t (&out)[512]) {
    uint8_t cdb[16] = {};
    cdb[0] = 0x85; // ATA PASS-THROUGH(16)
    cdb[1] = (4 << 1); // protocol: PIO data-in
    cdb[2] = (1 << 3) | (1 << 2) | 2; // offline=0, ck_cond, t_dir=from device, byte_block=block, t_length=sector count
    cdb[6] = 1;    // sector count
    cdb[8] = 0;    // lba low
    cdb[14] = 0xD0; // SMART READ DATA
    // feature register
    // (ATA PASS-THROUGH(16): features in cdb[3]/cdb[4]? — SAT layout:
    //  cdb[3]=features(15:8), cdb[4]=features(7:0) — unused for READ DATA)
    sg_io_hdr_t hdr{};
    hdr.interface_id = 'S';
    hdr.cmd_len = sizeof(cdb);
    hdr.mx_sb_len = 0;
    hdr.dxfer_direction = SG_DXFER_FROM_DEV;
    hdr.dxfer_len = 512;
    hdr.dxferp = out;
    hdr.cmdp = cdb;
    hdr.timeout = 5000;
    return ioctl(fd, SG_IO, &hdr) == 0 && (hdr.info & SG_INFO_OK_MASK) == SG_INFO_OK;
}

void parseAtaSmart(const uint8_t (&data)[512], SmartStatus& st) {
    // Attribute table starts at byte 2: 12 bytes per attribute.
    int reallocated = -1;
    int pending = -1;
    int powerOn = -1;
    int temperature = -1;
    for (int off = 2; off + 12 <= 362; off += 12) {
        const uint8_t id = data[off];
        if (id == 0) continue;
        const uint8_t* raw = data + off + 5; // 6 raw bytes, little-endian
        const uint32_t rawLo = static_cast<uint32_t>(raw[0]) |
                               (static_cast<uint32_t>(raw[1]) << 8) |
                               (static_cast<uint32_t>(raw[2]) << 16) |
                               (static_cast<uint32_t>(raw[3]) << 24);
        switch (id) {
        case 0x05: reallocated = static_cast<int>(rawLo); break;
        case 0xC5: pending = static_cast<int>(rawLo); break;
        case 0x09: powerOn = static_cast<int>(rawLo); break;
        case 0xC2: temperature = static_cast<int>(rawLo & 0xFFFF); break;
        default: break;
        }
    }
    st.reallocatedSectors = reallocated < 0 ? 0 : reallocated;
    st.pendingSectors = pending < 0 ? 0 : pending;
    st.powerOnHours = powerOn < 0 ? 0 : powerOn;
    st.temperatureC = temperature < 0 ? 0 : temperature;
    st.healthScore = ataHealthFromDefects(st.reallocatedSectors, st.pendingSectors);
    st.isValid = true;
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
        uint8_t data[512]{};
        if (ataSmartReadData(fd, data)) parseAtaSmart(data, st);
    }
    close(fd);
#else
    (void)driveIndex;
    // macOS: no stable unprivileged SMART API — isValid stays false.
#endif
    return st;
}

} // namespace byteback
#endif
