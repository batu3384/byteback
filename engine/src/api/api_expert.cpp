// Expert-view reads that take no scan session: the partition table of a source,
// a signature search for lost partitions, and the SMART health of a physical
// drive. The health query is Windows-only.
#include "byteback_api.h"
#include "api_common.h"
#include "api_session.h"
#include "byteback_imager.h"
#include "byteback_io.h"
#include "byteback_smart.h"
#include "fs/partition_scanner.h"
#include "fs/raid_detect.h"
#include "recovery/path_util.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

using byteback::api::setError;

// The writer thread reports into this job, so it must outlive the thread. The
// imager is declared last: it is destroyed first and joins the writer before
// the state it writes to goes away.
struct bb_image_job {
    std::atomic<int> state{BB_IMAGE_RUNNING};
    std::string md5; // written before state turns terminal
    std::unique_ptr<byteback::DiskReader> reader; // assembled RAID source; the writer reads through it
    std::unique_ptr<byteback::DiskImager> imager;
};

namespace {

void copyText(char* dst, size_t cap, const std::string& src) {
    std::snprintf(dst, cap, "%s", src.c_str());
}

// Opens the source read-only. Returns false with the facade error set.
bool openSource(const char* caller, const char* sourceId, byteback::DiskReader& reader) {
    if (byteback::api::isRaidSourceId(sourceId)) {
        std::string err;
        const auto raid = byteback::api::assembleRaidSet(sourceId, err);
        if (!raid) {
            setError(std::string(caller) + ": " + err);
            return false;
        }
        reader.setRaidBackend(raid);
        return true;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveSource(sourceId, drivePath, target, driveIndex)) {
        setError(std::string(caller) + ": invalid source id: " + sourceId);
        return false;
    }
    std::string err;
    const bool opened = !target.imagePath.empty() ? reader.attachEvidenceImage(target.imagePath, &err)
                                                   : reader.openDrive(driveIndex);
    if (!opened) {
        setError(std::string(caller) + ": cannot open the source");
        return false;
    }
    return true;
}

void emitPartitions(const std::vector<byteback::PartitionInfo>& parts, bb_partition_cb cb, void* user) {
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
}

// Thrown from the progress hook to end the signature search early.
struct LostSearchStopped {};

} // namespace

int bb_list_partitions(const char* source_id, bb_partition_cb cb, void* user) {
    if (!source_id || source_id[0] == '\0' || !cb) {
        setError("bb_list_partitions: null argument");
        return -1;
    }
    byteback::DiskReader reader;
    if (!openSource("bb_list_partitions", source_id, reader)) return -1;
    byteback::PartitionScanner scanner(&reader);
    const std::vector<byteback::PartitionInfo> parts = scanner.parseTables();
    emitPartitions(parts, cb, user);
    return static_cast<int>(parts.size());
}

int bb_find_lost_partitions(const char* source_id, uint32_t step_sectors, bb_continue_cb progress,
                            bb_partition_cb cb, void* user) {
    if (!source_id || source_id[0] == '\0' || !cb) {
        setError("bb_find_lost_partitions: null argument");
        return -1;
    }
    byteback::DiskReader reader;
    if (!openSource("bb_find_lost_partitions", source_id, reader)) return -1;
    byteback::PartitionScanner scanner(&reader);
    std::vector<byteback::PartitionInfo> parts;
    try {
        parts = scanner.scanForPartitions(step_sectors == 0 ? 512 : step_sectors,
                                          [progress, user](uint64_t current, uint64_t total) {
            if (progress && progress(current, total, user) == 0) throw LostSearchStopped{};
        });
    } catch (const LostSearchStopped&) {
        setError("bb_find_lost_partitions: stopped");
        return -2;
    }
    emitPartitions(parts, cb, user);
    return static_cast<int>(parts.size());
}

int bb_raid_detect(const char* const* source_ids, int count, bb_raid_info* out) {
    if (!source_ids || !out || count < 2 || count > 16) {
        setError("bb_raid_detect: needs 2 to 16 members");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    out->level = -1;
    out->member_count = count;
    std::vector<std::unique_ptr<byteback::DiskReader>> owned;
    std::vector<byteback::DiskReader*> members;
    for (int i = 0; i < count; ++i) {
        if (!source_ids[i]) {
            setError("bb_raid_detect: null member id");
            return -1;
        }
        if (byteback::api::isRaidSourceId(source_ids[i])) {
            setError("bb_raid_detect: members must be drives or images, not RAID sets");
            return -1;
        }
        owned.push_back(std::make_unique<byteback::DiskReader>());
        if (!openSource("bb_raid_detect", source_ids[i], *owned.back())) return -1;
        members.push_back(owned.back().get());
    }
    const uint64_t size = members[0]->getDiskSize();
    for (const byteback::DiskReader* m : members) {
        if (m->getDiskSize() != size) {
            setError("bb_raid_detect: members differ in size; a RAID set has equal members");
            return -1;
        }
    }
    byteback::RaidGeometry geometry;
    for (int i = 0; i < count; ++i) out->member_order[i] = i;
    if (!byteback::detectRaidGeometry(members, geometry)) {
        return 0;
    }
    out->valid = 1;
    out->level = static_cast<int>(geometry.level);
    out->filesystem_confirmed = geometry.fsConfirmed ? 1 : 0;
    out->block_bytes = geometry.blockSize;
    out->data_offset_sectors = geometry.dataOffsetSectors;
    out->confidence = geometry.confidence;
    // An empty memberOrder means the input order is already the assembled order.
    for (size_t i = 0; i < geometry.memberOrder.size() && i < static_cast<size_t>(count); ++i) {
        out->member_order[i] = static_cast<int>(geometry.memberOrder[i]);
    }
    return 0;
}

bb_image_job* bb_image_start(const char* source_id, const char* dest_path, int format,
                             bb_image_progress_cb cb, void* user) {
    namespace fs = std::filesystem;
    if (!source_id || source_id[0] == '\0' || !dest_path || dest_path[0] == '\0' ||
        (format != BB_IMAGE_RAW && format != BB_IMAGE_EWF)) {
        setError("bb_image_start: invalid argument");
        return nullptr;
    }
    const bool raidSource = byteback::api::isRaidSourceId(source_id);
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!raidSource && !byteback::api::resolveSource(source_id, drivePath, target, driveIndex)) {
        setError(std::string("bb_image_start: invalid source id: ") + source_id);
        return nullptr;
    }
    if (raidSource) driveIndex = -1; // a RAID set is never a physical disk: no evidence-disk check applies

    std::error_code ec;
    const fs::path dest = byteback::utf8Path(dest_path);
    if (!dest.has_filename()) {
        setError("bb_image_start: destination must name a file");
        return nullptr;
    }
    if (fs::exists(dest, ec)) {
        setError("bb_image_start: destination already exists; choose a new file name");
        return nullptr;
    }
    const std::string folder = byteback::api::canonicalizeExistingDir(byteback::pathToUtf8(dest.parent_path()));
    if (folder.empty()) {
        setError("bb_image_start: destination folder does not exist");
        return nullptr;
    }
    const std::string canonicalDest = byteback::pathToUtf8(byteback::utf8Path(folder) / dest.filename());
    if (const char* violation = byteback::api::destPolicyViolation(canonicalDest)) {
        setError(std::string("bb_image_start: destination rejected: ") + violation);
        return nullptr;
    }
    // Same guard as recovery: an image written onto the disk it reads destroys evidence.
    switch (byteback::api::destEvidenceVerdict(canonicalDest, driveIndex)) {
    case byteback::api::DestEvidenceVerdict::evidence:
        setError("bb_image_start: destination is on the source disk; imaging would overwrite the data it reads");
        return nullptr;
    case byteback::api::DestEvidenceVerdict::unclassifiable:
        setError("bb_image_start: cannot verify the destination volume's physical disk; refusing to image");
        return nullptr;
    case byteback::api::DestEvidenceVerdict::clean:
        break;
    }

    auto sourceReader = std::make_unique<byteback::DiskReader>();
    if (!openSource("bb_image_start", source_id, *sourceReader)) return nullptr;
    const uint64_t sourceBytes = sourceReader->getDiskSize();
    const fs::space_info space = fs::space(dest.parent_path(), ec);
    // Conservative: an EWF image may be smaller than the source, but the full
    // size is required up front so a run never fails half way for lack of room.
    if (ec || space.available < sourceBytes) {
        setError("bb_image_start: not enough free space on the destination drive; the image needs " +
                 std::to_string(sourceBytes) + " bytes");
        return nullptr;
    }

    auto job = std::make_unique<bb_image_job>();
    bb_image_job* raw = job.get();
    job->imager = std::make_unique<byteback::DiskImager>();
    const auto onProgress = [raw, cb, user](uint64_t current, uint64_t total) {
            if (cb) cb(current, total, user);
            if (total == 0) {
                raw->state.store(BB_IMAGE_FAILED);
            } else if (current == total) {
                raw->md5 = raw->imager->lastImageMd5();
                raw->state.store(raw->imager->lastRunStopped() ? BB_IMAGE_STOPPED : BB_IMAGE_COMPLETE);
            }
    };
    const auto imageFormat = format == BB_IMAGE_EWF ? byteback::ImageFormat::Ewf : byteback::ImageFormat::Raw;
    if (raidSource) {
        job->reader = std::move(sourceReader);
        job->imager->startImagingFromReader(*job->reader, std::string(dest_path), onProgress, imageFormat,
                                            byteback::EwfOptions());
    } else {
        job->imager->startImaging(target.imagePath.empty() ? driveIndex : -1, std::string(dest_path), onProgress,
                                  imageFormat, byteback::EwfOptions(), target.imagePath);
    }
    return job.release();
}

void bb_image_stop(bb_image_job* job) {
    if (job && job->imager) job->imager->requestStop();
}

int bb_image_state(const bb_image_job* job) {
    return job ? job->state.load() : BB_IMAGE_FAILED;
}

int bb_image_md5(const bb_image_job* job, char* out, size_t cap) {
    if (!job || !out || cap == 0) return 0;
    out[0] = '\0';
    if (job->state.load() != BB_IMAGE_COMPLETE || job->md5.empty()) return 0;
    std::snprintf(out, cap, "%s", job->md5.c_str());
    return static_cast<int>(std::strlen(out));
}

void bb_image_destroy(bb_image_job* job) {
    delete job; // the imager's destructor stops and joins the writer first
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
        setError(std::string("bb_drive_health: not a physical drive: ") + source_id);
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
