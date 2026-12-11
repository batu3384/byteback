// Expert-view reads that take no scan session: the partition table of a source
// and the SMART health of a physical drive. The health query is Windows-only.
#include "byteback_api.h"
#include "api_common.h"
#include "api_session.h"
#include "byteback_io.h"
#include "byteback_smart.h"
#include "fs/partition_scanner.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using byteback::api::setError;

namespace {

void copyText(char* dst, size_t cap, const std::string& src) {
    std::snprintf(dst, cap, "%s", src.c_str());
}

} // namespace

int bb_list_partitions(const char* source_id, bb_partition_cb cb, void* user) {
    if (!source_id || source_id[0] == '\0' || !cb) {
        setError("bb_list_partitions: null argument");
        return -1;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveSource(source_id, drivePath, target, driveIndex)) {
        setError(std::string("bb_list_partitions: invalid source id: ") + source_id);
        return -1;
    }
    byteback::DiskReader reader;
    std::string err;
    const bool opened = !target.imagePath.empty() ? reader.attachEvidenceImage(target.imagePath, &err)
                                                   : reader.openDrive(driveIndex);
    if (!opened) {
        setError("bb_list_partitions: cannot open the source");
        return -1;
    }
    byteback::PartitionScanner scanner(&reader);
    const std::vector<byteback::PartitionInfo> parts = scanner.parseTables();
    int index = 0;
    for (const byteback::PartitionInfo& p : parts) {
        bb_partition_info info{};
        info.index = index++;
        copyText(info.type, sizeof(info.type), p.type);
        info.start_sector = p.startSector;
        info.size_sectors = p.sizeInSectors;
        copyText(info.label, sizeof(info.label), p.label);
        info.is_active = p.isActive ? 1 : 0;
        cb(&info, user);
    }
    return static_cast<int>(parts.size());
}

int bb_drive_health(const char* source_id, bb_drive_health_info* out) {
    if (!source_id || source_id[0] == '\0' || !out) {
        setError("bb_drive_health: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    out->is_ssd = -1;
    out->percentage_used = -1;
#ifdef _WIN32
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveSource(source_id, drivePath, target, driveIndex)) {
        setError(std::string("bb_drive_health: invalid source id: ") + source_id);
        return -1;
    }
    if (driveIndex < 0 || !target.imagePath.empty()) {
        setError("bb_drive_health: only physical drives report SMART health");
        return -1;
    }
    byteback::SmartMonitor monitor;
    const byteback::SmartStatus st = monitor.getSmartStatus(driveIndex);
    out->valid = st.isValid ? 1 : 0;
    copyText(out->model, sizeof(out->model), st.driveModel);
    copyText(out->health, sizeof(out->health), st.healthScore);
    out->temperature_c = st.temperatureC;
    out->power_on_hours = st.powerOnHours;
    out->reallocated_sectors = st.reallocatedSectors;
    out->pending_sectors = st.pendingSectors;
    out->is_ssd = st.seekPenaltyKnown ? (st.isSsd ? 1 : 0) : -1;
    out->is_nvme = st.isNvme ? 1 : 0;
    out->percentage_used = st.percentageUsed;
    return 0;
#else
    setError("bb_drive_health: SMART health is only available on Windows");
    return -1;
#endif
}
