// Expert-view reads that take no scan session: the partition table of a source,
// a signature search for lost partitions, and the SMART health of a physical
// drive.
#include "byteback_api.h"
#include "api_common.h"
#include "api_session.h"
#include "byteback_imager.h"
#include "imager/ewf_reader.h"
#include "byteback_io.h"
#include "byteback_smart.h"
#include "forensic/hex_templates.h"
#include "forensic/nsrl_lookup.h"
#include "fs/ntfs_efs_dedup.h"
#include "fs/partition_scanner.h"
#include "fs/raid_detect.h"
#include "fs/virtual_raid.h"
#include "fs/vss_raw.h"
#include "fs/vss_scanner.h"
#include "math/entropy_calculator.h"
#include "recovery/path_util.h"
#include "search/hex_search.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#endif

using byteback::api::setError;

// The writer thread reports into this job, so it must outlive the thread. The
// imager is declared last: it is destroyed first and joins the writer before
// the state it writes to goes away.
struct bb_image_job {
    std::atomic<int> state{BB_IMAGE_RUNNING};
    std::string md5;    // written before state turns terminal
    std::string sha256; // written before state turns terminal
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
    if (!out) {
        setError("bb_raid_detect: missing output");
        return -1;
    }
    bb_raid_layout_report report{};
    const int result = bb_raid_detect_ex(source_ids, count, &report);
    *out = report.best;
    return result;
}

int bb_raid_detect_ex(const char* const* source_ids, int count, bb_raid_layout_report* report) {
    bb_raid_info* out = report ? &report->best : nullptr;
    constexpr int kMaxDetectMembers = static_cast<int>(sizeof(out->member_order) / sizeof(out->member_order[0]));
    if (!source_ids || !out || count < 2 || count > kMaxDetectMembers) {
        setError("bb_raid_detect: needs 2 to 16 members");
        return -1;
    }
    *report = {};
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
    for (int i = 0; i < count && i < kMaxDetectMembers; ++i) out->member_order[i] = i;
    if (!byteback::detectRaidGeometry(members, geometry)) {
        return 0;
    }
    out->valid = 1;
    out->level = static_cast<int>(geometry.level);
    out->filesystem_confirmed = geometry.fsConfirmed ? 1 : 0;
    out->block_bytes = geometry.blockSize;
    out->data_offset_sectors = geometry.dataOffsetSectors;
    out->confidence = geometry.confidence;
    report->algorithm = static_cast<int>(geometry.raid5Algorithm);
    report->manual_required = !geometry.parityStripeCandidates.empty();
    for (const size_t stripe : geometry.parityStripeCandidates) {
        if (report->stripe_candidate_count == 16) break;
        report->stripe_candidates[report->stripe_candidate_count++] = stripe;
    }
    // An empty memberOrder means the input order is already the assembled order.
    for (size_t i = 0; i < geometry.memberOrder.size() &&
                       i < static_cast<size_t>(count) &&
                       i < static_cast<size_t>(kMaxDetectMembers); ++i) {
        out->member_order[i] = static_cast<int>(geometry.memberOrder[i]);
    }
    return 0;
}

int bb_raid_preview_candidate(const char* const* source_ids, int count,
                              int level, uint64_t stripe_bytes,
                              uint64_t offset_sectors, int algorithm,
                              const int* order, uint64_t read_offset,
                              uint32_t read_len, uint8_t* out_buf,
                              uint32_t* out_len, int* out_fs_confirmed) {
    if (!source_ids || count < 2 || count > 64 || !out_buf || !out_len ||
        stripe_bytes < 512 || stripe_bytes > (1ULL << 20) || (stripe_bytes & (stripe_bytes - 1)) != 0 ||
        offset_sectors > UINT64_MAX / 512ULL ||
        level < 0 || level > 9 || algorithm < 0 || algorithm > 3) {
        setError("bb_raid_preview_candidate: invalid argument");
        return -1;
    }
    *out_len = 0;
    if (out_fs_confirmed) *out_fs_confirmed = 0;
    auto isMissingToken = [](const char* s) {
        std::string lo;
        for (const char* p = s; p && *p; ++p) lo.push_back(byteback::api::asciiLower(*p));
        return lo == "missing" || lo == "fail" || lo == "offline";
    };
    std::vector<std::string> rawPaths;
    for (int i = 0; i < count; ++i) {
        if (!source_ids[i] || source_ids[i][0] == '\0') {
            setError("bb_raid_preview_candidate: empty member path");
            return -1;
        }
        if (isMissingToken(source_ids[i])) {
            rawPaths.emplace_back("missing");
            continue;
        }
        if (byteback::api::isRaidSourceId(source_ids[i])) {
            setError("bb_raid_preview_candidate: nested raid source rejected");
            return -1;
        }
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = -1;
        if (!byteback::api::resolveSource(source_ids[i], drivePath, target, driveIndex) ||
            target.imagePath.empty()) {
            setError("bb_raid_preview_candidate: member must be a validated evidence image path");
            return -1;
        }
        rawPaths.emplace_back(target.imagePath);
    }
    std::vector<std::string> ordered(static_cast<size_t>(count));
    std::vector<bool> seen(static_cast<size_t>(count), false);
    for (int i = 0; i < count; ++i) {
        const int idx = order ? order[i] : i;
        if (idx < 0 || idx >= count || seen[static_cast<size_t>(idx)]) {
            setError("bb_raid_preview_candidate: invalid member order permutation");
            return -1;
        }
        seen[static_cast<size_t>(idx)] = true;
        ordered[static_cast<size_t>(i)] = rawPaths[static_cast<size_t>(idx)];
    }
    try {
        auto raid = std::make_shared<byteback::VirtualRaid>(byteback::VirtualRaid::fromEvidencePaths(
            static_cast<byteback::RaidLevel>(level), ordered,
            static_cast<size_t>(stripe_bytes), offset_sectors * 512ULL,
            static_cast<byteback::raid_layout::Raid5Algorithm>(algorithm)));
        if (raid->capacity() == 0) {
            setError("bb_raid_preview_candidate: assembled capacity is zero");
            return -1;
        }
        const uint32_t want = std::min<uint32_t>(read_len, 4096u);
        if (want > 0 && read_offset < raid->capacity()) {
            const auto bytes = raid->read(read_offset, want);
            const uint32_t got = static_cast<uint32_t>(std::min<size_t>(bytes.size(), want));
            if (got > 0) std::memcpy(out_buf, bytes.data(), got);
            *out_len = got;
        }
        if (out_fs_confirmed) {
            byteback::DiskReader r;
            r.setRaidBackend(raid);
            const auto kind = byteback::probeVolumeAt(r, 0, 512);
            bool confirmed = (kind != byteback::VolumeFsKind::Unknown && kind != byteback::VolumeFsKind::Unread);
            if (!confirmed) {
                byteback::PartitionScanner ps(&r);
                const auto parts = ps.parseTables();
                for (const auto& p : parts) {
                    const auto pk = byteback::probeVolumeAt(r, p.startSector * 512ULL, 512);
                    if (pk != byteback::VolumeFsKind::Unknown && pk != byteback::VolumeFsKind::Unread) {
                        confirmed = true;
                        break;
                    }
                }
            }
            *out_fs_confirmed = confirmed ? 1 : 0;
        }
        return 0;
    } catch (const std::exception& e) {
        setError(std::string("bb_raid_preview_candidate: ") + e.what());
        return -1;
    }
}

bb_image_job* bb_image_start(const char* source_id, const char* dest_path, int format,
                             bb_image_progress_cb cb, void* user) {
    return bb_image_start_ex(source_id, dest_path, format, 1, cb, user);
}

static bb_image_job* imageStartImpl(const char* source_id, const char* dest_path, int format,
                                int allow_resume, bb_image_progress_cb cb, void* user,
                                const bb_image_options_v2* v2) {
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
    uint64_t neededBytes = sourceBytes;
    if (allow_resume != 0 && format == BB_IMAGE_RAW) {
        std::error_code partEc;
        const fs::path partFile = byteback::utf8Path(std::string(dest_path) + ".part");
        if (fs::exists(partFile, partEc) && !partEc) {
            const uint64_t existing = fs::file_size(partFile, partEc);
            if (!partEc) neededBytes = (sourceBytes > existing) ? (sourceBytes - existing) : 0;
        }
    }
    const fs::space_info space = fs::space(dest.parent_path(), ec);
    // Conservative: an EWF image may be smaller than the source, but the full
    // remaining size is required up front so a run never fails half way.
    if (ec || space.available < neededBytes) {
        setError("bb_image_start: not enough free space on the destination drive; the image needs " +
                 std::to_string(neededBytes) + " bytes");
        return nullptr;
    }

    auto job = std::make_unique<bb_image_job>();
    bb_image_job* raw = job.get();
    job->imager = std::make_unique<byteback::DiskImager>();
    job->imager->setAllowResume(allow_resume != 0);
    if (v2 != nullptr) {
        if (v2->read_timeout_ms > 0) {
            job->imager->setReadTimeoutMs(static_cast<uint32_t>(v2->read_timeout_ms));
            if (sourceReader) sourceReader->setReadTimeoutMs(static_cast<uint32_t>(v2->read_timeout_ms));
        }
        if (format == BB_IMAGE_RAW) {
            job->imager->setRescueOptions(v2->reverse_pass != 0, v2->max_retries,
                                          v2->mapfile_path[0] != '\0' ? v2->mapfile_path : "");
        }
    }
    // The completion tick can fire while bb_image_destroy is already inside
    // ~DiskImager's join. libc++ unique_ptr destruction nulls its pointer
    // BEFORE the deleter runs, so reading job->imager there races null — the
    // object itself stays fully alive until the destructor body (and thus
    // the join) returns, so capture it directly instead.
    byteback::DiskImager* const imagerRaw = job->imager.get();
    const auto onProgress = [raw, imagerRaw, cb, user](uint64_t current, uint64_t total) {
            if (total == 0) {
                raw->state.store(BB_IMAGE_FAILED, std::memory_order_release);
            } else if (current == total) {
                raw->md5 = imagerRaw->lastImageMd5();
                raw->sha256 = imagerRaw->lastImageSha256();
                raw->state.store(imagerRaw->lastRunStopped() ? BB_IMAGE_STOPPED : BB_IMAGE_COMPLETE,
                                 std::memory_order_release);
            }
            if (cb) cb(current, total, user);
    };
    const auto imageFormat = format == BB_IMAGE_EWF ? byteback::ImageFormat::Ewf : byteback::ImageFormat::Raw;
    if (raidSource) {
        job->reader = std::move(sourceReader);
        job->imager->startImagingFromReader(*job->reader, canonicalDest, onProgress, imageFormat,
                                            byteback::EwfOptions());
    } else {
        job->imager->startImaging(target.imagePath.empty() ? driveIndex : -1, canonicalDest, onProgress,
                                  imageFormat, byteback::EwfOptions(), target.imagePath);
    }
    return job.release();
}

bb_image_job* bb_image_start_ex(const char* source_id, const char* dest_path, int format,
                                int allow_resume, bb_image_progress_cb cb, void* user) {
    return imageStartImpl(source_id, dest_path, format, allow_resume, cb, user, nullptr);
}

bb_image_job* bb_image_start_v2(const char* source_id, const char* dest_path,
                                const bb_image_options_v2* opts,
                                bb_image_progress_cb cb, void* user) {
    if (!opts) {
        setError("bb_image_start_v2: null options");
        return nullptr;
    }
    return imageStartImpl(source_id, dest_path, opts->format, opts->allow_resume, cb, user, opts);
}

int bb_image_map_summary(bb_image_job* job, uint8_t* buckets_out, uint32_t bucket_count,
                         char* phase_out, size_t phase_cap, uint64_t* speed_bps_out,
                         uint64_t* finished_bytes_out, uint64_t* total_bytes_out) {
    if (!job || !job->imager || !buckets_out || bucket_count == 0) {
        setError("bb_image_map_summary: invalid argument");
        return -1;
    }
    byteback::DiskImager::RescueSnapshot snap;
    if (!job->imager->rescueSnapshot(snap, bucket_count)) {
        return -1; // sequential job or already finished: not an error state
    }
    std::memcpy(buckets_out, snap.buckets.data(),
                std::min<size_t>(snap.buckets.size(), bucket_count));
    if (phase_out && phase_cap > 0) {
        const char* name = "";
        switch (snap.phase) {
        case 1: name = "copying"; break;
        case 2: name = "trimming"; break;
        case 3: name = "scraping"; break;
        case 4: name = "retrying"; break;
        default: break;
        }
        std::snprintf(phase_out, phase_cap, "%s", name);
    }
    if (speed_bps_out) *speed_bps_out = snap.speedBps;
    if (finished_bytes_out) *finished_bytes_out = snap.finishedBytes;
    if (total_bytes_out) *total_bytes_out = snap.totalBytes;
    return 0;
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
    if (job->state.load(std::memory_order_acquire) != BB_IMAGE_COMPLETE || job->md5.empty()) return 0;
    std::snprintf(out, cap, "%s", job->md5.c_str());
    return static_cast<int>(std::strlen(out));
}

int bb_image_sha256(const bb_image_job* job, char* out, size_t cap) {
    if (!job || !out || cap == 0) return 0;
    out[0] = '\0';
    if (job->state.load(std::memory_order_acquire) != BB_IMAGE_COMPLETE || job->sha256.empty()) return 0;
    std::snprintf(out, cap, "%s", job->sha256.c_str());
    return static_cast<int>(std::strlen(out));
}

uint64_t bb_image_bad_sectors(const bb_image_job* job) {
    if (!job || !job->imager) return 0;
    return job->imager->badSectorReads();
}

void bb_image_destroy(bb_image_job* job) {
    delete job; // the imager's destructor stops and joins the writer first
}

int bb_ewf_verify(const char* ewf_path, char* md5_out, size_t md5_cap, int* out_verified) {
    if (!ewf_path || ewf_path[0] == '\0' || !out_verified) {
        setError("bb_ewf_verify: invalid argument");
        return -1;
    }
    *out_verified = 0;
    if (md5_out && md5_cap > 0) md5_out[0] = '\0';
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = -1;
    if (!byteback::api::resolveSource(ewf_path, drivePath, target, driveIndex) ||
        target.imagePath.empty()) {
        setError("bb_ewf_verify: path must be a validated local image file");
        return -1;
    }
    byteback::EwfReader reader;
    std::string err;
    if (!reader.open(target.imagePath, err)) {
        setError("bb_ewf_verify: " + (err.empty() ? std::string("cannot open EWF image") : err));
        return -1;
    }
    const std::string stored = reader.md5Hex();
    if (md5_out && md5_cap > 0 && !stored.empty()) {
        std::snprintf(md5_out, md5_cap, "%s", stored.c_str());
    }
    *out_verified = reader.verifyDigest() ? 1 : 0;
    return 0;
}

int bb_read_source_range(const char* source_id, uint64_t offset, uint32_t len,
                         uint8_t* buf, uint32_t* out_len) {
    if (!source_id || source_id[0] == '\0' || !buf || !out_len) {
        setError("bb_read_source_range: null argument");
        return -1;
    }
    *out_len = 0;
    if (len == 0) return 0;
    byteback::DiskReader reader;
    if (!openSource("bb_read_source_range", source_id, reader)) return -1;
    const uint64_t diskSize = reader.getDiskSize();
    if (offset >= diskSize) return 0;
    const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>({
        static_cast<uint64_t>(len), uint64_t{65536}, diskSize - offset}));
    const auto res = reader.readBytes(offset, want, buf);
    if (!res.success) {
        setError("bb_read_source_range: read failed");
        return -1;
    }
    *out_len = static_cast<uint32_t>(std::min<size_t>(want, res.bytesRead));
    return 0;
}

int bb_hex_decode_template(const uint8_t* data, uint32_t len, const char* template_name,
                           char* json_out, uint32_t json_cap) {
    if (!data || len == 0 || !json_out || json_cap == 0) {
        setError("bb_hex_decode_template: invalid argument");
        return -1;
    }
    const byteback::HexTemplateResult result =
        (template_name && template_name[0] != '\0')
            ? byteback::decodeHexTemplate(data, len, template_name)
            : byteback::detectHexTemplate(data, len);
    if (!result.matched) {
        setError("bb_hex_decode_template: no structure recognized");
        return -1;
    }
    const std::string json = byteback::hexTemplateToJson(result);
    if (json.size() + 1 > json_cap) {
        setError("bb_hex_decode_template: output buffer too small");
        return -2;
    }
    std::memcpy(json_out, json.data(), json.size());
    json_out[json.size()] = '\0';
    return static_cast<int>(json.size());
}

int bb_hex_search_source(const char* source_id, const uint8_t* needle, uint32_t needle_len,

                         uint64_t* out_offsets, uint32_t max_hits, uint32_t* out_count) {
    if (!source_id || source_id[0] == '\0' || !needle || needle_len == 0 ||
        needle_len > byteback::kHexSearchMaxNeedle || !out_offsets || max_hits == 0 || !out_count) {
        setError("bb_hex_search_source: invalid argument");
        return -1;
    }
    *out_count = 0;
    byteback::DiskReader reader;
    if (!openSource("bb_hex_search_source", source_id, reader)) return -1;
    std::atomic<bool> running{true};
    bool unread = false;
    const auto hits = byteback::searchRawBytes(reader, needle, needle_len, max_hits, &running, &unread);
    const uint32_t n = static_cast<uint32_t>(std::min<size_t>(hits.size(), max_hits));
    for (uint32_t i = 0; i < n; ++i) {
        out_offsets[i] = hits[i].byteOffset;
    }
    *out_count = n;
    return 0;
}

double bb_calc_entropy(const uint8_t* data, uint32_t len) {
    return byteback::math::calculateEntropy(data, len);
}

int bb_drive_health(const char* source_id, bb_drive_health_info* out) {
    if (!source_id || source_id[0] == '\0' || !out) {
        setError("bb_drive_health: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    out->is_ssd = -1;
    out->percentage_used = -1;
    out->available_spare = -1;
    out->available_spare_threshold = -1;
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
    out->verdict = static_cast<bb_drive_health_verdict>(st.healthVerdict);
    out->available_spare = st.availableSpare;
    out->available_spare_threshold = st.availableSpareThreshold;
    out->critical_warning = st.criticalWarning;
    out->unsafe_shutdowns = st.unsafeShutdowns;
    out->media_errors = st.mediaErrors;
    out->total_bytes_written = st.totalBytesWritten;

    const size_t attrCount = std::min<size_t>(st.attributes.size(), BB_SMART_MAX_ATTRIBUTES);
    out->attribute_count = static_cast<uint32_t>(attrCount);
    for (size_t i = 0; i < attrCount; ++i) {
        const byteback::SmartAttribute& src = st.attributes[i];
        bb_smart_attribute_info& dst = out->attributes[i];
        dst.id = src.id;
        dst.value = src.value;
        dst.worst = src.worst;
        dst.threshold = src.threshold;
        dst.flags = src.flags;
        dst.is_prefailure = src.preFailure ? 1 : 0;
        dst.raw_value = src.rawValue;
        copyText(dst.name, sizeof(dst.name), src.name);
    }
    return 0;
}

namespace {
std::mutex g_nsrlMutex;
forensic::NsrlLookup g_nsrlLookup;
} // namespace

int bb_list_vss_snapshots(const char* source_id, bb_vss_snapshot_info* out,
                          uint32_t max_count, uint32_t* count) {
    if (!out || !count || max_count == 0) {
        setError("bb_list_vss_snapshots: invalid argument");
        return -1;
    }
    *count = 0;
    uint32_t n = 0;

    // 1) Live Windows VSS snapshots (when source_id is empty or a physical drive)
    if (!source_id || source_id[0] == '\0' || std::strncmp(source_id, "\\\\.\\PhysicalDrive", 17) == 0) {
        const auto live = byteback::enumerateVssSnapshots();
        for (const auto& s : live) {
            if (n >= max_count) break;
            bb_vss_snapshot_info& dst = out[n++];
            std::memset(&dst, 0, sizeof(dst));
            dst.index = s.index;
            dst.is_offline_raw = 0;
            dst.created_at = s.createdAt > 0 ? s.createdAt : s.discoveredAt;
            dst.size_bytes = s.sizeBytes;
            copyText(dst.id, sizeof(dst.id), "VSS#" + std::to_string(s.index));
            copyText(dst.device_path, sizeof(dst.device_path), s.devicePath);
        }
    }

    // 2) Offline raw on-disk VSS snapshots inside NTFS volumes of source_id
    if (source_id && source_id[0] != '\0' && n < max_count) {
        byteback::DiskReader reader;
        if (openSource("bb_list_vss_snapshots", source_id, reader)) {
            const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;
            std::vector<uint64_t> volOffsets = {0};
            byteback::PartitionScanner ps(&reader);
            for (const auto& p : ps.parseTables()) {
                const uint64_t off = p.startSector * static_cast<uint64_t>(ss);
                if (off != 0) volOffsets.push_back(off);
            }
            for (uint64_t voff : volOffsets) {
                const auto rawSnaps = byteback::discoverRawVssSnapshots(reader, voff);
                for (const auto& rs : rawSnaps) {
                    if (n >= max_count) break;
                    bb_vss_snapshot_info& dst = out[n++];
                    std::memset(&dst, 0, sizeof(dst));
                    dst.index = static_cast<int>(rs.sequenceNumber);
                    dst.is_offline_raw = 1;
                    dst.created_at = rs.creationTimeUnix;
                    dst.size_bytes = rs.volumeSizeBytes;
                    copyText(dst.id, sizeof(dst.id), rs.storeGuidHex);
                    copyText(dst.device_path, sizeof(dst.device_path),
                             "rawvss:" + std::to_string(voff) + ":" + rs.storeGuidHex + "|" + std::string(source_id));
                }
            }
        }
    }

    *count = n;
    return 0;
}

int bb_set_efs_pfx(const char* pfx_path, const char* password) {
    if (!pfx_path || pfx_path[0] == '\0') {
        byteback::ntfs::clearGlobalEfsPfx();
        return 0;
    }
    if (!byteback::ntfs::setGlobalEfsPfx(pfx_path, password ? password : "")) {
        setError("bb_set_efs_pfx: invalid or unreadable PFX certificate or wrong password");
        return -1;
    }
    return 0;
}

int bb_set_nsrl_db(const char* nsrl_path, uint64_t* count_out) {
    if (count_out) *count_out = 0;
    std::lock_guard<std::mutex> lk(g_nsrlMutex);
    if (!nsrl_path || nsrl_path[0] == '\0') {
        g_nsrlLookup.clear();
        return 0;
    }
    if (!g_nsrlLookup.loadFromFile(nsrl_path)) {
        setError(std::string("bb_set_nsrl_db: could not load NSRL hash set: ") + nsrl_path);
        return -1;
    }
    if (count_out) *count_out = static_cast<uint64_t>(g_nsrlLookup.size());
    return 0;
}

int bb_nsrl_check_md5(const char* md5_hex) {
    if (!md5_hex || md5_hex[0] == '\0') {
        setError("bb_nsrl_check_md5: empty md5");
        return -1;
    }
    std::lock_guard<std::mutex> lk(g_nsrlMutex);
    return g_nsrlLookup.contains(md5_hex) ? 1 : 0;
}

namespace byteback::api {

bool hasNsrlLoaded() {
    std::lock_guard<std::mutex> lk(g_nsrlMutex);
    return g_nsrlLookup.size() > 0;
}

bool isNsrlKnownMd5(const std::string& md5Hex) {
    if (md5Hex.size() != 32) return false;
    std::lock_guard<std::mutex> lk(g_nsrlMutex);
    return g_nsrlLookup.contains(md5Hex);
}

} // namespace byteback::api

int bb_repair_partition_table_preview(const char* source_id,
                                      char* plan_json_out, size_t plan_cap) {
    if (!source_id || source_id[0] == '\0' || !plan_json_out || plan_cap == 0) {
        setError("bb_repair_partition_table_preview: invalid argument");
        return -1;
    }
    plan_json_out[0] = '\0';
    byteback::DiskReader reader;
    if (!openSource("bb_repair_partition_table_preview", source_id, reader)) return -1;

    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    const uint64_t diskBytes = reader.getDiskSize();
    const uint64_t totalSectors = diskBytes / ss;
    // Bound synchronous preview probes to <= 4096 aligned steps (1 MiB aligned on large disks)
    // so multi-TB drives never stall for hours on a synchronous call.
    uint32_t stepSectors = 512u;
    if (totalSectors > 2097152ull) {
        stepSectors = static_cast<uint32_t>(std::max<uint64_t>(2048ull, (totalSectors / 4096ull) & ~2047ull));
    }

    byteback::PartitionScanner ps(&reader);
    const auto live = ps.parseTables();
    const auto lost = ps.scanForPartitions(stepSectors);

    auto escapeJson = [](const std::string& s) {
        std::string out;
        out.reserve(s.size() + 8);
        for (unsigned char c : s) {
            switch (c) {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        char hex[8];
                        std::snprintf(hex, sizeof(hex), "\\u%04x", static_cast<unsigned>(c));
                        out += hex;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        return out;
    };

    std::string json = "{\"sectorSize\":" + std::to_string(ss) +
                       ",\"diskBytes\":" + std::to_string(diskBytes) +
                       ",\"liveCount\":" + std::to_string(live.size()) +
                       ",\"candidates\":[";
    bool first = true;
    for (const auto& p : lost) {
        bool alreadyLive = false;
        for (const auto& lp : live) {
            if (lp.startSector == p.startSector) { alreadyLive = true; break; }
        }
        if (alreadyLive) continue;
        if (!first) json += ",";
        first = false;
        json += "{\"startSector\":" + std::to_string(p.startSector) +
                ",\"sizeSectors\":" + std::to_string(p.sizeInSectors) +
                ",\"fs\":\"" + escapeJson(p.type) + "\"" +
                ",\"label\":\"" + escapeJson(p.label) + "\"}";
    }
    json += "],\"destructive\":false}";
    if (json.size() + 1 > plan_cap) {
        setError("bb_repair_partition_table_preview: output buffer too small");
        return -2;
    }
    std::memcpy(plan_json_out, json.data(), json.size() + 1);
    return 0;
}

bb_image_job* bb_clone_disk_raw(const char* source_id, const char* target_drive_id,
                                int read_timeout_ms, bb_image_progress_cb cb, void* user) {
    if (!source_id || source_id[0] == '\0' || !target_drive_id || target_drive_id[0] == '\0') {
        setError("bb_clone_disk_raw: source_id and target_drive_id are required");
        return nullptr;
    }
    if (std::strcmp(source_id, target_drive_id) == 0) {
        setError("bb_clone_disk_raw: source and target drive cannot be the same disk");
        return nullptr;
    }
    if (std::strncmp(target_drive_id, "\\\\.\\PhysicalDrive", 17) != 0) {
        setError("bb_clone_disk_raw: target must be a physical drive (\\\\.\\PhysicalDriveN)");
        return nullptr;
    }
    const int targetIdx = std::atoi(target_drive_id + 17);
    if (targetIdx < 0 || targetIdx >= 32) {
        setError("bb_clone_disk_raw: invalid target physical drive index");
        return nullptr;
    }
#ifdef _WIN32
    // Refuse cloning onto the active Windows system disk.
    wchar_t sysDir[32768]{};
    if (GetSystemDirectoryW(sysDir, 32768) > 0) {
        wchar_t volPath[8] = L"\\\\.\\A:";
        volPath[4] = sysDir[0];
        HANDLE vh = CreateFileW(volPath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, 0, nullptr);
        if (vh != INVALID_HANDLE_VALUE) {
            STORAGE_DEVICE_NUMBER sdn{};
            DWORD br = 0;
            if (DeviceIoControl(vh, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0,
                                &sdn, sizeof(sdn), &br, nullptr) &&
                static_cast<int>(sdn.DeviceNumber) == targetIdx) {
                CloseHandle(vh);
                setError("bb_clone_disk_raw: refusing to overwrite the active Windows system disk");
                return nullptr;
            }
            CloseHandle(vh);
        }
    }
#endif
    auto srcReader = std::make_unique<byteback::DiskReader>();
    if (!openSource("bb_clone_disk_raw", source_id, *srcReader)) return nullptr;
    if (read_timeout_ms > 0) srcReader->setReadTimeoutMs(static_cast<uint32_t>(read_timeout_ms));

    byteback::DiskReader dstProbe;
    if (!dstProbe.openDrive(targetIdx)) {
        setError("bb_clone_disk_raw: cannot open target physical drive (admin rights required)");
        return nullptr;
    }
    if (dstProbe.getDiskSize() < srcReader->getDiskSize()) {
        setError("bb_clone_disk_raw: target drive is smaller than source drive");
        return nullptr;
    }
    dstProbe.closeDrive();

    auto job = std::make_unique<bb_image_job>();
    bb_image_job* raw = job.get();
    job->imager = std::make_unique<byteback::DiskImager>();
    job->imager->setAllowResume(false);
    if (read_timeout_ms > 0) job->imager->setReadTimeoutMs(static_cast<uint32_t>(read_timeout_ms));
    job->reader = std::move(srcReader);
    byteback::DiskImager* const imagerRaw = job->imager.get();
    const auto onProgress = [raw, imagerRaw, cb, user](uint64_t current, uint64_t total) {
        if (total == 0) raw->state.store(BB_IMAGE_FAILED, std::memory_order_release);
        else if (current == total) {
            raw->md5 = imagerRaw->lastImageMd5();
            raw->sha256 = imagerRaw->lastImageSha256();
            raw->state.store(imagerRaw->lastRunStopped() ? BB_IMAGE_STOPPED : BB_IMAGE_COMPLETE,
                             std::memory_order_release);
        }
        if (cb) cb(current, total, user);
    };
    job->imager->startImagingFromReader(*job->reader, target_drive_id, onProgress,
                                        byteback::ImageFormat::Raw, byteback::EwfOptions());
    return job.release();
}
