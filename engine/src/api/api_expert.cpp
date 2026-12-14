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
#include "forensic/sqlite_forensics.h"
#include "crypto/byteback_sha256.h"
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
#include <charconv>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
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
                                const bb_image_options_v3* v3) {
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
    if (allow_resume != 0 && format == BB_IMAGE_RAW && (!v3 || v3->split_size_bytes == 0)) {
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
    byteback::EwfOptions ewfOpts;
    if (v3 != nullptr) {
        if (v3->read_timeout_ms > 0) {
            job->imager->setReadTimeoutMs(static_cast<uint32_t>(v3->read_timeout_ms));
            if (sourceReader) sourceReader->setReadTimeoutMs(static_cast<uint32_t>(v3->read_timeout_ms));
        }
        if (format == BB_IMAGE_RAW) {
            if (v3->split_size_bytes > 0) {
                job->imager->setSplitSizeBytes(v3->split_size_bytes);
            } else if (v3->use_rescue != 0) {
                job->imager->setRescueOptions(v3->reverse_pass != 0, v3->max_retries,
                                              v3->mapfile_path[0] != '\0' ? v3->mapfile_path : "");
            }
        } else if (format == BB_IMAGE_EWF) {
            if (v3->ewf_compression > 0) {
                ewfOpts.compression = static_cast<uint32_t>(std::min(9, v3->ewf_compression));
            }
            if (v3->case_number[0] != '\0') ewfOpts.caseNumber = v3->case_number;
            if (v3->evidence_number[0] != '\0') ewfOpts.evidenceNumber = v3->evidence_number;
            if (v3->examiner[0] != '\0') ewfOpts.examiner = v3->examiner;
            if (v3->notes[0] != '\0') ewfOpts.notes = v3->notes;
        }
    }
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
        job->imager->startImagingFromReader(*job->reader, canonicalDest, onProgress, imageFormat, ewfOpts);
    } else {
        job->imager->startImaging(target.imagePath.empty() ? driveIndex : -1, canonicalDest, onProgress,
                                  imageFormat, ewfOpts, target.imagePath);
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
    bb_image_options_v3 v3{};
    v3.format = opts->format;
    v3.allow_resume = opts->allow_resume;
    v3.use_rescue = (opts->format == BB_IMAGE_RAW) ? 1 : 0;
    v3.reverse_pass = opts->reverse_pass;
    v3.max_retries = opts->max_retries;
    v3.read_timeout_ms = opts->read_timeout_ms;
    std::snprintf(v3.mapfile_path, sizeof(v3.mapfile_path), "%s", opts->mapfile_path);
    return imageStartImpl(source_id, dest_path, v3.format, v3.allow_resume, cb, user, &v3);
}

bb_image_job* bb_image_start_v3(const char* source_id, const char* dest_path,
                                const bb_image_options_v3* opts,
                                bb_image_progress_cb cb, void* user) {
    if (!opts) {
        setError("bb_image_start_v3: null options");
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

namespace {

bool parseStrictPhysicalDriveIdx(const char* s, int& outIdx) {
    if (!s) return false;
    const char* p = nullptr;
    if (std::strncmp(s, "\\\\.\\PhysicalDrive", 17) == 0 ||
        std::strncmp(s, "\\\\?\\PhysicalDrive", 17) == 0) {
        p = s + 17;
    } else {
        return false;
    }
    if (*p == '\0') return false;
    const char* end = p + std::strlen(p);
    int val = -1;
    auto [ptr, ec] = std::from_chars(p, end, val);
    if (ec != std::errc{} || ptr != end || val < 0 || val >= 64) return false;
    outIdx = val;
    return true;
}

enum class SysDiskVerdict { NotSystem, IsSystem, Indeterminate };

SysDiskVerdict checkWindowsSystemDisk(int targetIdx) {
#ifdef _WIN32
    wchar_t sysDir[32768]{};
    const UINT n = GetSystemDirectoryW(sysDir, 32768);
    if (n < 2 || sysDir[1] != L':') return SysDiskVerdict::Indeterminate;
    wchar_t volPath[8] = L"\\\\.\\A:";
    volPath[4] = sysDir[0];
    HANDLE vh = CreateFileW(volPath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, 0, nullptr);
    if (vh == INVALID_HANDLE_VALUE) return SysDiskVerdict::Indeterminate;
    STORAGE_DEVICE_NUMBER sdn{};
    DWORD br = 0;
    const BOOL ok = DeviceIoControl(vh, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0,
                                    &sdn, sizeof(sdn), &br, nullptr);
    CloseHandle(vh);
    if (!ok) return SysDiskVerdict::Indeterminate;
    return (static_cast<int>(sdn.DeviceNumber) == targetIdx)
        ? SysDiskVerdict::IsSystem
        : SysDiskVerdict::NotSystem;
#else
    (void)targetIdx;
    return SysDiskVerdict::Indeterminate;
#endif
}

uint32_t ieeeCrc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

void putLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void putLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void putLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
}

uint32_t getLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t getLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

struct RepairPartSpec {
    uint64_t startSector = 0;
    uint64_t sizeSectors = 0;
    std::string fs;
    std::string label;
};

bool parseRepairPlanCandidates(const std::string& json, std::vector<RepairPartSpec>& out) {
    out.clear();
    const size_t arrKey = json.find("\"candidates\"");
    if (arrKey == std::string::npos) return false;
    const size_t arrStart = json.find('[', arrKey);
    const size_t arrEnd = (arrStart != std::string::npos) ? json.find(']', arrStart) : std::string::npos;
    if (arrStart == std::string::npos || arrEnd == std::string::npos) return false;

    size_t pos = arrStart + 1;
    while (pos < arrEnd) {
        const size_t objStart = json.find('{', pos);
        if (objStart == std::string::npos || objStart >= arrEnd) break;
        const size_t objEnd = json.find('}', objStart);
        if (objEnd == std::string::npos || objEnd > arrEnd) return false;
        const std::string obj = json.substr(objStart, objEnd - objStart + 1);

        auto findU64 = [&](const char* key, uint64_t& val) -> bool {
            const std::string k = std::string("\"") + key + "\"";
            size_t p = obj.find(k);
            if (p == std::string::npos) return false;
            p = obj.find(':', p + k.size());
            if (p == std::string::npos) return false;
            ++p;
            while (p < obj.size() && (obj[p] == ' ' || obj[p] == '\t')) ++p;
            if (p >= obj.size() || obj[p] < '0' || obj[p] > '9') return false;
            const char* start = obj.c_str() + p;
            const char* end = obj.c_str() + obj.size();
            auto [ptr, ec] = std::from_chars(start, end, val);
            return ec == std::errc{};
        };
        auto findStr = [&](const char* key, std::string& val) {
            val.clear();
            const std::string k = std::string("\"") + key + "\"";
            size_t p = obj.find(k);
            if (p == std::string::npos) return;
            p = obj.find(':', p + k.size());
            if (p == std::string::npos) return;
            p = obj.find('"', p + 1);
            if (p == std::string::npos) return;
            ++p;
            while (p < obj.size() && obj[p] != '"') {
                if (obj[p] == '\\' && p + 1 < obj.size()) ++p;
                val.push_back(obj[p++]);
            }
        };

        RepairPartSpec sp;
        if (!findU64("startSector", sp.startSector) || !findU64("sizeSectors", sp.sizeSectors)) {
            return false;
        }
        findStr("fs", sp.fs);
        findStr("label", sp.label);
        out.push_back(std::move(sp));
        pos = objEnd + 1;
    }
    return true;
}

uint8_t mbrTypeForFs(const std::string& fs) {
    if (fs.find("FAT32") != std::string::npos || fs.find("fat32") != std::string::npos) return 0x0Cu;
    if (fs.find("FAT16") != std::string::npos || fs.find("FAT12") != std::string::npos) return 0x06u;
    if (fs.find("ext") != std::string::npos || fs.find("EXT") != std::string::npos ||
        fs.find("XFS") != std::string::npos || fs.find("Btrfs") != std::string::npos ||
        fs.find("ZFS") != std::string::npos) return 0x83u;
    if (fs.find("HFS") != std::string::npos || fs.find("APFS") != std::string::npos) return 0xAFu;
    return 0x07u; // NTFS / exFAT / ReFS
}

bool writeRawSectorsAtOffset(const std::string& sourceId, bool isPhysicalDrive, int physIdx,
                             const std::string& rawImagePath, uint64_t byteOffset,
                             const uint8_t* data, size_t len, std::string& errOut) {
    if (!isPhysicalDrive) {
        std::fstream f(byteback::utf8Path(rawImagePath), std::ios::binary | std::ios::in | std::ios::out);
        if (!f.is_open()) {
            errOut = "cannot open image file for read/write";
            return false;
        }
        f.seekp(static_cast<std::streamoff>(byteOffset), std::ios::beg);
        f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
        f.flush();
        if (!f.good()) {
            errOut = "failed writing sectors to image";
            return false;
        }
        return true;
    }
#ifdef _WIN32
    // Lock/dismount volumes on target physical disk before writing raw sectors.
    std::vector<HANDLE> locked;
    auto unlockAll = [&]() {
        for (HANDLE h : locked) {
            DWORD br = 0;
            DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr);
            CloseHandle(h);
        }
        locked.clear();
    };
    wchar_t volName[MAX_PATH]{};
    HANDLE findH = FindFirstVolumeW(volName, MAX_PATH);
    if (findH != INVALID_HANDLE_VALUE) {
        do {
            size_t n = wcslen(volName);
            if (n > 0 && volName[n - 1] == L'\\') volName[n - 1] = L'\0';
            HANDLE vh = CreateFileW(volName, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                    OPEN_EXISTING, 0, nullptr);
            if (vh == INVALID_HANDLE_VALUE) continue;
            uint8_t extBuf[sizeof(VOLUME_DISK_EXTENTS) + 16 * sizeof(DISK_EXTENT)]{};
            DWORD br = 0;
            bool onTarget = false;
            if (DeviceIoControl(vh, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
                                extBuf, sizeof(extBuf), &br, nullptr)) {
                const auto* vde = reinterpret_cast<const VOLUME_DISK_EXTENTS*>(extBuf);
                for (DWORD i = 0; i < vde->NumberOfDiskExtents; ++i) {
                    if (static_cast<int>(vde->Extents[i].DiskNumber) == physIdx) {
                        onTarget = true;
                        break;
                    }
                }
            }
            if (onTarget) {
                DWORD dummy = 0;
                DeviceIoControl(vh, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &dummy, nullptr);
                DeviceIoControl(vh, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &dummy, nullptr);
                locked.push_back(vh);
            } else {
                CloseHandle(vh);
            }
        } while (FindNextVolumeW(findH, volName, MAX_PATH));
        FindVolumeClose(findH);
    }

    const std::wstring wPath = byteback::utf8Path(sourceId).wstring();
    HANDLE dh = CreateFileW(wPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (dh == INVALID_HANDLE_VALUE) {
        unlockAll();
        errOut = "cannot open physical drive for raw write (admin rights required)";
        return false;
    }
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(byteOffset);
    if (!SetFilePointerEx(dh, li, nullptr, FILE_BEGIN)) {
        CloseHandle(dh);
        unlockAll();
        errOut = "SetFilePointerEx failed on physical drive";
        return false;
    }
    auto* aligned = static_cast<uint8_t*>(VirtualAlloc(nullptr, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!aligned) {
        CloseHandle(dh);
        unlockAll();
        errOut = "aligned buffer allocation failed";
        return false;
    }
    std::memcpy(aligned, data, len);
    DWORD written = 0;
    const BOOL ok = WriteFile(dh, aligned, static_cast<DWORD>(len), &written, nullptr);
    FlushFileBuffers(dh);
    DWORD dummy = 0;
    DeviceIoControl(dh, IOCTL_DISK_UPDATE_PROPERTIES, nullptr, 0, nullptr, 0, &dummy, nullptr);
    VirtualFree(aligned, 0, MEM_RELEASE);
    CloseHandle(dh);
    unlockAll();
    if (!ok || written != len) {
        errOut = "WriteFile failed on physical drive";
        return false;
    }
    return true;
#else
    (void)sourceId; (void)physIdx; (void)byteOffset; (void)data; (void)len;
    errOut = "raw physical drive sector write is only supported on Windows";
    return false;
#endif
}

bool writeRawSectorsAtZero(const std::string& sourceId, bool isPhysicalDrive, int physIdx,
                           const std::string& rawImagePath, const uint8_t* data, size_t len,
                           std::string& errOut) {
    return writeRawSectorsAtOffset(sourceId, isPhysicalDrive, physIdx, rawImagePath, 0, data, len, errOut);
}

bool resolveWritableRepairTarget(const char* fnName, const char* source_id,
                                 bool& isPhysical, int& physIdx, std::string& imagePath) {
    isPhysical = false;
    physIdx = -1;
    imagePath.clear();
    if (byteback::api::isRaidSourceId(source_id)) {
        setError(std::string(fnName) + ": cannot write partition table to virtual RAID/LVM/VSS source");
        return false;
    }
    if (parseStrictPhysicalDriveIdx(source_id, physIdx)) {
        const auto sysVerdict = checkWindowsSystemDisk(physIdx);
        if (sysVerdict == SysDiskVerdict::IsSystem) {
            setError(std::string(fnName) + ": refusing to modify the active Windows system disk");
            return false;
        }
        if (sysVerdict == SysDiskVerdict::Indeterminate) {
            setError(std::string(fnName) + ": cannot verify Windows system disk identity; refusing write");
            return false;
        }
        isPhysical = true;
        return true;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = -1;
    if (!byteback::api::resolveSource(source_id, drivePath, target, driveIndex) ||
        target.imagePath.empty()) {
        setError(std::string(fnName) + ": source must be a raw image file or non-system physical drive");
        return false;
    }
    // Reject container formats (.e01/.vhd/.vhdx/.vmdk/.qcow2/.dmg) — only raw flat images can be patched at LBA 0.
    std::string ext = byteback::utf8Path(target.imagePath).extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (ext == ".e01" || ext == ".ex01" || ext == ".vhd" || ext == ".vhdx" ||
        ext == ".vmdk" || ext == ".qcow2" || ext == ".dmg") {
        setError(std::string(fnName) + ": container image format is read-only; repair requires a raw image or physical drive");
        return false;
    }
    imagePath = target.imagePath;
    return true;
}

} // namespace

int bb_apply_partition_table_repair(const char* source_id, const char* plan_json,
                                    const char* undo_backup_path) {
    if (!source_id || source_id[0] == '\0' || !plan_json || plan_json[0] == '\0' ||
        !undo_backup_path || undo_backup_path[0] == '\0') {
        setError("bb_apply_partition_table_repair: invalid argument");
        return -1;
    }
    bool isPhysical = false;
    int physIdx = -1;
    std::string imagePath;
    if (!resolveWritableRepairTarget("bb_apply_partition_table_repair", source_id,
                                     isPhysical, physIdx, imagePath)) {
        return -1;
    }

    namespace fs = std::filesystem;
    const fs::path undoP = byteback::utf8Path(undo_backup_path);
    if (!undoP.has_filename()) {
        setError("bb_apply_partition_table_repair: undo_backup_path must name a file");
        return -1;
    }
    const std::string undoFolder = byteback::api::canonicalizeExistingDir(byteback::pathToUtf8(undoP.parent_path()));
    if (undoFolder.empty()) {
        setError("bb_apply_partition_table_repair: undo backup directory does not exist");
        return -1;
    }
    const std::string canonicalUndo = byteback::pathToUtf8(byteback::utf8Path(undoFolder) / undoP.filename());
    if (const char* v = byteback::api::destPolicyViolation(canonicalUndo)) {
        setError(std::string("bb_apply_partition_table_repair: undo path rejected: ") + v);
        return -1;
    }
    if (isPhysical && byteback::api::destEvidenceVerdict(canonicalUndo, physIdx) != byteback::api::DestEvidenceVerdict::clean) {
        setError("bb_apply_partition_table_repair: undo backup must reside on a different disk");
        return -1;
    }

    std::vector<RepairPartSpec> candidates;
    if (!parseRepairPlanCandidates(plan_json, candidates) || candidates.empty()) {
        setError("bb_apply_partition_table_repair: plan_json contains no valid repair candidates");
        return -1;
    }

    byteback::DiskReader reader;
    if (!openSource("bb_apply_partition_table_repair", source_id, reader)) return -1;
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    const uint64_t diskBytes = reader.getDiskSize();
    const uint64_t totalSectors = diskBytes / ss;
    if (totalSectors < 68) {
        setError("bb_apply_partition_table_repair: target disk too small for partition table");
        return -1;
    }

    // Merge existing live partitions + selected repair candidates, preventing duplicates or overlaps.
    std::vector<RepairPartSpec> merged;
    byteback::PartitionScanner ps(&reader);
    for (const auto& lp : ps.parseTables()) {
        if (lp.startSector > 0 && lp.sizeInSectors > 0 &&
            lp.startSector <= totalSectors && lp.sizeInSectors <= totalSectors - lp.startSector) {
            merged.push_back({lp.startSector, lp.sizeInSectors, lp.type, lp.label});
        }
    }
    for (const auto& cand : candidates) {
        if (cand.startSector == 0 || cand.sizeSectors == 0 ||
            cand.startSector > totalSectors || cand.sizeSectors > totalSectors - cand.startSector) {
            setError("bb_apply_partition_table_repair: candidate sector range is out of disk bounds");
            return -1;
        }
        bool dup = false;
        for (const auto& ex : merged) {
            if (ex.startSector == cand.startSector) { dup = true; break; }
            const uint64_t aEnd = ex.startSector + ex.sizeSectors;
            const uint64_t bEnd = cand.startSector + cand.sizeSectors;
            if (cand.startSector < aEnd && ex.startSector < bEnd) {
                setError("bb_apply_partition_table_repair: candidate overlaps an existing partition");
                return -1;
            }
        }
        if (!dup) merged.push_back(cand);
    }
    std::sort(merged.begin(), merged.end(), [](const RepairPartSpec& a, const RepairPartSpec& b) {
        return a.startSector < b.startSector;
    });

    // Read original first 34 sectors (MBR + Primary GPT Header + 128 GPT entries) for undo backup.
    const size_t backupSectors = 34;
    const size_t backupBytes = backupSectors * static_cast<size_t>(ss);
    std::vector<uint8_t> origSectors(backupBytes, 0);
    const auto rr = reader.readBytes(0, static_cast<uint32_t>(backupBytes), origSectors.data());
    if (!rr.success || rr.bytesRead < ss) {
        setError("bb_apply_partition_table_repair: failed reading original partition table sectors");
        return -1;
    }
    reader.closeDrive();

    // Write verified "BBPTUNDO" undo backup BEFORE mutating target.
    {
        uint8_t hdr[32]{};
        std::memcpy(hdr, "BBPTUNDO", 8);
        putLe32(hdr + 8, 1u);
        putLe32(hdr + 12, ss);
        putLe32(hdr + 16, static_cast<uint32_t>(backupBytes));
        putLe32(hdr + 20, ieeeCrc32(origSectors.data(), origSectors.size()));
        putLe64(hdr + 24, diskBytes);
        std::ofstream uf(byteback::utf8Path(canonicalUndo), std::ios::binary | std::ios::out | std::ios::trunc);
        if (!uf.is_open()) {
            setError("bb_apply_partition_table_repair: cannot create undo backup file");
            return -1;
        }
        uf.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
        uf.write(reinterpret_cast<const char*>(origSectors.data()), static_cast<std::streamsize>(origSectors.size()));
        uf.flush();
        if (!uf.good()) {
            setError("bb_apply_partition_table_repair: failed writing undo backup file");
            return -1;
        }
    }

    // Decide GPT vs MBR: use GPT if disk already had GPT ("EFI PART" at LBA 1), >4 partitions, or >=2 TiB LBA.
    bool useGpt = (std::memcmp(origSectors.data() + ss, "EFI PART", 8) == 0) || (merged.size() > 4);
    for (const auto& p : merged) {
        if (p.startSector > 0xFFFFFFFFull || p.sizeSectors > 0xFFFFFFFFull ||
            p.startSector + p.sizeSectors > 0xFFFFFFFFull) {
            useGpt = true;
            break;
        }
    }
    if (useGpt && merged.size() > 128) {
        setError("bb_apply_partition_table_repair: more than 128 partitions cannot fit in standard GPT");
        return -1;
    }

    std::vector<uint8_t> newSectors = origSectors;
    if (!useGpt) {
        // Preserve boot code [0..445], write up to 4 MBR entries at 446..509, signature 0x55 0xAA.
        std::memset(newSectors.data() + 446, 0, 64);
        for (size_t i = 0; i < merged.size(); ++i) {
            uint8_t* ent = newSectors.data() + 446 + i * 16;
            ent[0] = (i == 0) ? 0x80u : 0x00u;
            ent[1] = 0xFEu; ent[2] = 0xFFu; ent[3] = 0xFFu;
            ent[4] = mbrTypeForFs(merged[i].fs);
            ent[5] = 0xFEu; ent[6] = 0xFFu; ent[7] = 0xFFu;
            putLe32(ent + 8, static_cast<uint32_t>(merged[i].startSector));
            putLe32(ent + 12, static_cast<uint32_t>(merged[i].sizeSectors));
        }
        newSectors[510] = 0x55u;
        newSectors[511] = 0xAAu;
    } else {
        // Protective MBR at LBA 0
        std::memset(newSectors.data() + 446, 0, 64);
        uint8_t* pmbr = newSectors.data() + 446;
        pmbr[0] = 0x00u;
        pmbr[1] = 0x00u; pmbr[2] = 0x02u; pmbr[3] = 0x00u;
        pmbr[4] = 0xEEu;
        pmbr[5] = 0xFFu; pmbr[6] = 0xFFu; pmbr[7] = 0xFFu;
        putLe32(pmbr + 8, 1u);
        putLe32(pmbr + 12, static_cast<uint32_t>(std::min<uint64_t>(totalSectors - 1, 0xFFFFFFFFull)));
        newSectors[510] = 0x55u;
        newSectors[511] = 0xAAu;

        // 128 GPT entries starting at LBA 2 (16,384 bytes)
        const size_t entriesOff = 2 * static_cast<size_t>(ss);
        const size_t entriesBytes = 128u * 128u;
        if (entriesOff + entriesBytes > newSectors.size()) newSectors.resize(entriesOff + entriesBytes, 0);
        std::memset(newSectors.data() + entriesOff, 0, entriesBytes);

        // Microsoft Basic Data GUID: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7 (mixed-endian on disk)
        static constexpr uint8_t kMsBasicDataGuid[16] = {
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
            0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7
        };
        // Linux Filesystem Data GUID: 0FC63DAF-8483-4772-8E79-3D69D8477DE4
        static constexpr uint8_t kLinuxFsGuid[16] = {
            0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
            0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4
        };

        for (size_t i = 0; i < merged.size(); ++i) {
            uint8_t* ent = newSectors.data() + entriesOff + i * 128u;
            const bool isLinux = (mbrTypeForFs(merged[i].fs) == 0x83u);
            std::memcpy(ent, isLinux ? kLinuxFsGuid : kMsBasicDataGuid, 16);
            // Deterministic unique partition GUID derived from start/size/index
            putLe64(ent + 16, merged[i].startSector ^ 0x4242505452455031ull);
            putLe64(ent + 24, merged[i].sizeSectors ^ (static_cast<uint64_t>(i + 1) * 0x9E3779B97F4A7C15ull));
            putLe64(ent + 32, merged[i].startSector);
            putLe64(ent + 40, merged[i].startSector + merged[i].sizeSectors - 1);
            putLe64(ent + 48, 0ull);
            const std::string name = merged[i].label.empty() ? merged[i].fs : merged[i].label;
            const size_t nChars = std::min<size_t>(name.size(), 35);
            for (size_t c = 0; c < nChars; ++c) {
                putLe16(ent + 56 + c * 2, static_cast<uint8_t>(name[c]));
            }
        }

        // Primary GPT header at LBA 1
        uint8_t* hdr = newSectors.data() + ss;
        uint8_t savedDiskGuid[16]{};
        const bool hadGpt = (std::memcmp(origSectors.data() + ss, "EFI PART", 8) == 0);
        if (hadGpt) {
            std::memcpy(savedDiskGuid, origSectors.data() + ss + 56, 16);
        } else {
            putLe64(savedDiskGuid, diskBytes ^ 0x425954454241434Bull);
            putLe64(savedDiskGuid + 8, totalSectors ^ 0x5041525452455031ull);
        }
        std::memset(hdr, 0, ss);
        std::memcpy(hdr, "EFI PART", 8);
        putLe32(hdr + 8, 0x00010000u);  // Revision 1.0
        putLe32(hdr + 12, 92u);         // HeaderSize
        putLe32(hdr + 16, 0u);          // HeaderCRC32 placeholder
        putLe64(hdr + 24, 1ull);        // MyLBA
        putLe64(hdr + 32, totalSectors - 1); // AlternateLBA
        putLe64(hdr + 40, 34ull);       // FirstUsableLBA
        putLe64(hdr + 48, totalSectors - 34); // LastUsableLBA
        std::memcpy(hdr + 56, savedDiskGuid, 16);
        putLe64(hdr + 72, 2ull);        // PartitionEntryLBA
        putLe32(hdr + 80, 128u);        // NumberOfPartitionEntries
        putLe32(hdr + 84, 128u);        // SizeOfPartitionEntry
        putLe32(hdr + 88, ieeeCrc32(newSectors.data() + entriesOff, entriesBytes));
        putLe32(hdr + 16, ieeeCrc32(hdr, 92));
    }

    const size_t writeLen = useGpt ? newSectors.size() : static_cast<size_t>(ss);
    std::string writeErr;
    if (!writeRawSectorsAtZero(source_id, isPhysical, physIdx, imagePath,
                               newSectors.data(), writeLen, writeErr)) {
        setError("bb_apply_partition_table_repair: " + writeErr);
        return -1;
    }
    return 0;
}

int bb_restore_partition_table_undo(const char* source_id, const char* undo_backup_path) {
    if (!source_id || source_id[0] == '\0' || !undo_backup_path || undo_backup_path[0] == '\0') {
        setError("bb_restore_partition_table_undo: invalid argument");
        return -1;
    }
    bool isPhysical = false;
    int physIdx = -1;
    std::string imagePath;
    if (!resolveWritableRepairTarget("bb_restore_partition_table_undo", source_id,
                                     isPhysical, physIdx, imagePath)) {
        return -1;
    }

    std::ifstream uf(byteback::utf8Path(undo_backup_path), std::ios::binary);
    if (!uf.is_open()) {
        setError("bb_restore_partition_table_undo: cannot open undo backup file");
        return -1;
    }
    uint8_t hdr[32]{};
    uf.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
    if (uf.gcount() != sizeof(hdr) || std::memcmp(hdr, "BBPTUNDO", 8) != 0) {
        setError("bb_restore_partition_table_undo: invalid undo backup header");
        return -1;
    }
    const uint32_t ver = getLe32(hdr + 8);
    const uint32_t ss = getLe32(hdr + 12);
    const uint32_t payloadBytes = getLe32(hdr + 16);
    const uint32_t expectedCrc = getLe32(hdr + 20);
    const uint64_t expectedDiskBytes = getLe64(hdr + 24);
    if (ver != 1u || (ss != 512u && ss != 4096u) || payloadBytes < ss || payloadBytes > 256u * 1024u ||
        (payloadBytes % ss) != 0) {
        setError("bb_restore_partition_table_undo: corrupt undo metadata");
        return -1;
    }
    std::vector<uint8_t> payload(payloadBytes);
    uf.read(reinterpret_cast<char*>(payload.data()), static_cast<std::streamsize>(payloadBytes));
    if (static_cast<uint32_t>(uf.gcount()) != payloadBytes) {
        setError("bb_restore_partition_table_undo: truncated undo backup");
        return -1;
    }
    if (ieeeCrc32(payload.data(), payload.size()) != expectedCrc) {
        setError("bb_restore_partition_table_undo: undo backup CRC-32 mismatch");
        return -1;
    }

    byteback::DiskReader probe;
    if (!openSource("bb_restore_partition_table_undo", source_id, probe)) return -1;
    if (probe.getDiskSize() != expectedDiskBytes) {
        setError("bb_restore_partition_table_undo: target disk size does not match undo backup");
        return -1;
    }
    probe.closeDrive();

    std::string writeErr;
    if (!writeRawSectorsAtZero(source_id, isPhysical, physIdx, imagePath,
                               payload.data(), payload.size(), writeErr)) {
        setError("bb_restore_partition_table_undo: " + writeErr);
        return -1;
    }
    return 0;
}

int bb_apply_sector_patch(const char* source_id, uint64_t byte_offset,
                          const uint8_t* bytes, uint32_t length,
                          const char* undo_backup_path) {
    if (!source_id || source_id[0] == '\0' || !bytes || length == 0 || length > 65536u ||
        !undo_backup_path || undo_backup_path[0] == '\0') {
        setError("bb_apply_sector_patch: invalid argument (length must be 1..65536)");
        return -1;
    }
    bool isPhysical = false;
    int physIdx = -1;
    std::string imagePath;
    if (!resolveWritableRepairTarget("bb_apply_sector_patch", source_id,
                                     isPhysical, physIdx, imagePath)) {
        return -1;
    }

    namespace fs = std::filesystem;
    const fs::path undoP = byteback::utf8Path(undo_backup_path);
    if (!undoP.has_filename()) {
        setError("bb_apply_sector_patch: undo_backup_path must name a file");
        return -1;
    }
    const std::string undoFolder = byteback::api::canonicalizeExistingDir(byteback::pathToUtf8(undoP.parent_path()));
    if (undoFolder.empty()) {
        setError("bb_apply_sector_patch: undo backup directory does not exist");
        return -1;
    }
    const std::string canonicalUndo = byteback::pathToUtf8(byteback::utf8Path(undoFolder) / undoP.filename());
    if (const char* v = byteback::api::destPolicyViolation(canonicalUndo)) {
        setError(std::string("bb_apply_sector_patch: undo path rejected: ") + v);
        return -1;
    }
    if (isPhysical && byteback::api::destEvidenceVerdict(canonicalUndo, physIdx) != byteback::api::DestEvidenceVerdict::clean) {
        setError("bb_apply_sector_patch: undo backup must reside on a different disk");
        return -1;
    }

    byteback::DiskReader reader;
    if (!openSource("bb_apply_sector_patch", source_id, reader)) return -1;
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    const uint64_t diskBytes = reader.getDiskSize();
    if (byte_offset >= diskBytes || static_cast<uint64_t>(length) > diskBytes - byte_offset) {
        setError("bb_apply_sector_patch: patch range exceeds target size");
        return -1;
    }

    const uint64_t alignedStart = (byte_offset / ss) * ss;
    const size_t inSectorOff = static_cast<size_t>(byte_offset - alignedStart);
    const uint64_t patchEnd = byte_offset + static_cast<uint64_t>(length);
    const uint64_t alignedEnd = ((patchEnd + ss - 1) / ss) * ss;
    const size_t alignedLen = static_cast<size_t>(std::min<uint64_t>(alignedEnd, diskBytes) - alignedStart);
    if (isPhysical && (alignedEnd > diskBytes || (alignedLen % ss) != 0)) {
        setError("bb_apply_sector_patch: patch exceeds sector-aligned physical drive boundary");
        return -1;
    }

    std::vector<uint8_t> origAligned(alignedLen, 0);
    const auto rr = reader.readBytes(alignedStart, static_cast<uint32_t>(alignedLen), origAligned.data());
    if (!rr.success || rr.bytesRead < inSectorOff + length) {
        setError("bb_apply_sector_patch: failed reading original target bytes");
        return -1;
    }
    reader.closeDrive();

    // Write verified "BBHXUNDO" undo backup BEFORE mutating target.
    {
        uint8_t hdr[40]{};
        std::memcpy(hdr, "BBHXUNDO", 8);
        putLe32(hdr + 8, 1u);
        putLe32(hdr + 12, ss);
        putLe64(hdr + 16, byte_offset);
        putLe32(hdr + 24, length);
        putLe32(hdr + 28, ieeeCrc32(origAligned.data() + inSectorOff, length));
        putLe64(hdr + 32, diskBytes);
        std::ofstream uf(byteback::utf8Path(canonicalUndo), std::ios::binary | std::ios::out | std::ios::trunc);
        if (!uf.is_open()) {
            setError("bb_apply_sector_patch: cannot create undo backup file");
            return -1;
        }
        uf.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
        uf.write(reinterpret_cast<const char*>(origAligned.data() + inSectorOff), static_cast<std::streamsize>(length));
        uf.flush();
        if (!uf.good()) {
            setError("bb_apply_sector_patch: failed writing undo backup file");
            return -1;
        }
    }

    std::vector<uint8_t> patched = origAligned;
    std::memcpy(patched.data() + inSectorOff, bytes, length);

    std::string writeErr;
    const uint64_t writeOff = isPhysical ? alignedStart : byte_offset;
    const uint8_t* writePtr = isPhysical ? patched.data() : bytes;
    const size_t writeLen = isPhysical ? patched.size() : static_cast<size_t>(length);
    if (!writeRawSectorsAtOffset(source_id, isPhysical, physIdx, imagePath,
                                 writeOff, writePtr, writeLen, writeErr)) {
        setError("bb_apply_sector_patch: " + writeErr);
        return -1;
    }
    return 0;
}

int bb_restore_sector_patch_undo(const char* source_id, const char* undo_backup_path) {
    if (!source_id || source_id[0] == '\0' || !undo_backup_path || undo_backup_path[0] == '\0') {
        setError("bb_restore_sector_patch_undo: invalid argument");
        return -1;
    }
    bool isPhysical = false;
    int physIdx = -1;
    std::string imagePath;
    if (!resolveWritableRepairTarget("bb_restore_sector_patch_undo", source_id,
                                     isPhysical, physIdx, imagePath)) {
        return -1;
    }

    std::ifstream uf(byteback::utf8Path(undo_backup_path), std::ios::binary);
    if (!uf.is_open()) {
        setError("bb_restore_sector_patch_undo: cannot open undo backup file");
        return -1;
    }
    uint8_t hdr[40]{};
    uf.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
    if (uf.gcount() != sizeof(hdr) || std::memcmp(hdr, "BBHXUNDO", 8) != 0) {
        setError("bb_restore_sector_patch_undo: invalid undo backup header");
        return -1;
    }
    const uint32_t ver = getLe32(hdr + 8);
    const uint32_t ss = getLe32(hdr + 12);
    const uint64_t byteOffset = getLe64(hdr + 16);
    const uint32_t length = getLe32(hdr + 24);
    const uint32_t expectedCrc = getLe32(hdr + 28);
    const uint64_t expectedDiskBytes = getLe64(hdr + 32);
    if (ver != 1u || (ss != 512u && ss != 4096u) || length == 0 || length > 65536u) {
        setError("bb_restore_sector_patch_undo: corrupt undo metadata");
        return -1;
    }
    std::vector<uint8_t> payload(length);
    uf.read(reinterpret_cast<char*>(payload.data()), static_cast<std::streamsize>(length));
    if (static_cast<uint32_t>(uf.gcount()) != length) {
        setError("bb_restore_sector_patch_undo: truncated undo backup");
        return -1;
    }
    if (ieeeCrc32(payload.data(), payload.size()) != expectedCrc) {
        setError("bb_restore_sector_patch_undo: undo backup CRC-32 mismatch");
        return -1;
    }

    byteback::DiskReader probe;
    if (!openSource("bb_restore_sector_patch_undo", source_id, probe)) return -1;
    const uint64_t diskBytes = probe.getDiskSize();
    const uint32_t liveSs = probe.getSectorSize() ? probe.getSectorSize() : ss;
    if (diskBytes != expectedDiskBytes || byteOffset >= diskBytes ||
        static_cast<uint64_t>(length) > diskBytes - byteOffset) {
        setError("bb_restore_sector_patch_undo: target disk size or offset does not match undo backup");
        return -1;
    }

    std::vector<uint8_t> writeBuf;
    uint64_t writeOff = byteOffset;
    if (isPhysical) {
        const uint64_t alignedStart = (byteOffset / liveSs) * liveSs;
        const size_t inSectorOff = static_cast<size_t>(byteOffset - alignedStart);
        const uint64_t alignedEnd = ((byteOffset + static_cast<uint64_t>(length) + liveSs - 1) / liveSs) * liveSs;
        if (alignedEnd > diskBytes) {
            setError("bb_restore_sector_patch_undo: aligned restore exceeds physical drive size");
            return -1;
        }
        const size_t alignedLen = static_cast<size_t>(alignedEnd - alignedStart);
        writeBuf.resize(alignedLen, 0);
        const auto rr = probe.readBytes(alignedStart, static_cast<uint32_t>(alignedLen), writeBuf.data());
        if (!rr.success || rr.bytesRead < inSectorOff + length) {
            setError("bb_restore_sector_patch_undo: failed reading target sectors before restore");
            return -1;
        }
        std::memcpy(writeBuf.data() + inSectorOff, payload.data(), length);
        writeOff = alignedStart;
    } else {
        writeBuf = std::move(payload);
    }
    probe.closeDrive();

    std::string writeErr;
    if (!writeRawSectorsAtOffset(source_id, isPhysical, physIdx, imagePath,
                                 writeOff, writeBuf.data(), writeBuf.size(), writeErr)) {
        setError("bb_restore_sector_patch_undo: " + writeErr);
        return -1;
    }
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
    int targetIdx = -1;
    if (!parseStrictPhysicalDriveIdx(target_drive_id, targetIdx)) {
        setError("bb_clone_disk_raw: target must be a valid physical drive (\\\\.\\PhysicalDriveN)");
        return nullptr;
    }
    if (!byteback::api::isRaidSourceId(source_id)) {
        byteback::ScanTarget srcTarget;
        std::string srcDrivePath;
        int srcDriveIdx = -1;
        if (byteback::api::resolveSource(source_id, srcDrivePath, srcTarget, srcDriveIdx) &&
            srcTarget.imagePath.empty() && srcDriveIdx == targetIdx) {
            setError("bb_clone_disk_raw: resolved source and target drive are the same physical disk");
            return nullptr;
        }
    }
    const auto sysVerdict = checkWindowsSystemDisk(targetIdx);
    if (sysVerdict == SysDiskVerdict::IsSystem) {
        setError("bb_clone_disk_raw: refusing to overwrite the active Windows system disk");
        return nullptr;
    }
    if (sysVerdict == SysDiskVerdict::Indeterminate) {
        setError("bb_clone_disk_raw: cannot verify active Windows system disk; refusing destructive clone");
        return nullptr;
    }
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

namespace {

std::string expertJsonEsc(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20u) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

std::string sha256FilePartialOrFull(const std::filesystem::path& p, uint64_t fsize, bool partialOnly) {
    std::ifstream f(p, std::ios::binary);
    if (!f.is_open()) return {};
    byteback::crypto::Sha256 hasher;
    uint8_t buf[65536];
    if (partialOnly && fsize > 8192u) {
        f.read(reinterpret_cast<char*>(buf), 4096);
        hasher.update(buf, static_cast<size_t>(f.gcount()));
        f.seekg(static_cast<std::streamoff>(fsize - 4096u), std::ios::beg);
        f.read(reinterpret_cast<char*>(buf), 4096);
        hasher.update(buf, static_cast<size_t>(f.gcount()));
    } else {
        while (f.good()) {
            f.read(reinterpret_cast<char*>(buf), sizeof(buf));
            const auto got = static_cast<size_t>(f.gcount());
            if (got == 0) break;
            hasher.update(buf, got);
        }
    }
    return hasher.finalHex();
}

} // namespace

int bb_extract_mobile_artifacts(const char* db_path, char* json_out, size_t json_cap) {
    if (!db_path || db_path[0] == '\0' || !json_out || json_cap < 16) {
        setError("bb_extract_mobile_artifacts: invalid arguments");
        return -1;
    }
    byteback::forensic::MobileArtifactSummary summary;
    std::string err;
    if (!byteback::forensic::extractMobileArtifacts(db_path, summary, err)) {
        setError("bb_extract_mobile_artifacts: " + err);
        return -1;
    }
    if (summary.json.size() + 1u > json_cap) {
        std::memcpy(json_out, summary.json.data(), json_cap - 1u);
        json_out[json_cap - 1u] = '\0';
        return 0;
    }
    std::memcpy(json_out, summary.json.data(), summary.json.size() + 1u);
    return 0;
}

int bb_find_duplicates(const char* folder_path, char* json_out, size_t json_cap) {
    if (!folder_path || folder_path[0] == '\0' || !json_out || json_cap < 16) {
        setError("bb_find_duplicates: invalid arguments");
        return -1;
    }
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = byteback::utf8Path(folder_path);
    if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        setError("bb_find_duplicates: folder does not exist");
        return -1;
    }

    std::unordered_map<uint64_t, std::vector<fs::path>> bySize;
    size_t visited = 0;
    for (const auto& entry : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) { ec.clear(); continue; }
        if (entry.is_symlink(ec) || !entry.is_regular_file(ec)) continue;
        const uint64_t sz = entry.file_size(ec);
        if (ec || sz == 0) continue;
        bySize[sz].push_back(entry.path());
        if (++visited >= 200000u) break;
    }

    struct DupGroup {
        std::string hash;
        uint64_t size = 0;
        std::vector<std::string> files;
    };
    std::vector<DupGroup> groups;
    uint64_t totalWasted = 0;
    size_t totalDupFiles = 0;

    for (const auto& kv : bySize) {
        if (kv.second.size() < 2u) continue;
        std::unordered_map<std::string, std::vector<fs::path>> byPartial;
        for (const auto& p : kv.second) {
            const std::string ph = sha256FilePartialOrFull(p, kv.first, true);
            if (!ph.empty()) byPartial[ph].push_back(p);
        }
        for (const auto& pkv : byPartial) {
            if (pkv.second.size() < 2u) continue;
            std::unordered_map<std::string, std::vector<std::string>> byFull;
            for (const auto& p : pkv.second) {
                const std::string fh = (kv.first <= 8192u)
                    ? pkv.first
                    : sha256FilePartialOrFull(p, kv.first, false);
                if (!fh.empty()) byFull[fh].push_back(byteback::pathToUtf8(p));
            }
            for (auto& fkv : byFull) {
                if (fkv.second.size() < 2u) continue;
                std::sort(fkv.second.begin(), fkv.second.end());
                totalDupFiles += fkv.second.size() - 1u;
                totalWasted += kv.first * static_cast<uint64_t>(fkv.second.size() - 1u);
                groups.push_back({fkv.first, kv.first, std::move(fkv.second)});
            }
        }
    }

    std::sort(groups.begin(), groups.end(), [](const DupGroup& a, const DupGroup& b) {
        return (a.size * (a.files.size() - 1u)) > (b.size * (b.files.size() - 1u));
    });

    std::string out = "{\"totalGroups\":" + std::to_string(groups.size()) +
                      ",\"totalDuplicateFiles\":" + std::to_string(totalDupFiles) +
                      ",\"totalWastedBytes\":" + std::to_string(totalWasted) +
                      ",\"groups\":[";
    const size_t limit = std::min<size_t>(groups.size(), 500u);
    for (size_t i = 0; i < limit; ++i) {
        if (i > 0) out += ",";
        const uint64_t wasted = groups[i].size * static_cast<uint64_t>(groups[i].files.size() - 1u);
        out += "{\"sha256\":\"" + groups[i].hash +
               "\",\"size\":" + std::to_string(groups[i].size) +
               ",\"wastedBytes\":" + std::to_string(wasted) + ",\"files\":[";
        for (size_t k = 0; k < groups[i].files.size(); ++k) {
            if (k > 0) out += ",";
            out += "\"" + expertJsonEsc(groups[i].files[k]) + "\"";
        }
        out += "]}";
    }
    out += "]}";
    if (out.size() + 1u > json_cap) {
        std::memcpy(json_out, out.data(), json_cap - 1u);
        json_out[json_cap - 1u] = '\0';
        return 0;
    }
    std::memcpy(json_out, out.data(), out.size() + 1u);
    return 0;
}

int bb_analyze_folder_space(const char* folder_path, char* json_out, size_t json_cap) {
    if (!folder_path || folder_path[0] == '\0' || !json_out || json_cap < 16) {
        setError("bb_analyze_folder_space: invalid arguments");
        return -1;
    }
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = byteback::utf8Path(folder_path);
    if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        setError("bb_analyze_folder_space: folder does not exist");
        return -1;
    }

    uint64_t totalBytes = 0;
    uint64_t fileCount = 0;
    std::unordered_map<std::string, uint64_t> folderBytes;
    std::unordered_map<std::string, uint64_t> folderFiles;
    std::unordered_map<std::string, uint64_t> extBytes;

    for (const auto& entry : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) { ec.clear(); continue; }
        if (entry.is_symlink(ec) || !entry.is_regular_file(ec)) continue;
        const uint64_t sz = entry.file_size(ec);
        if (ec) continue;
        totalBytes += sz;
        ++fileCount;

        const fs::path rel = fs::relative(entry.path(), root, ec);
        std::string bucket = "(root)";
        if (!ec && !rel.empty()) {
            auto it = rel.begin();
            auto next = it;
            ++next;
            if (next != rel.end()) bucket = byteback::pathToUtf8(*it);
        }
        folderBytes[bucket] += sz;
        folderFiles[bucket] += 1u;

        std::string ext = entry.path().extension().string();
        for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (ext.empty()) ext = "(none)";
        extBytes[ext] += sz;
        if (fileCount >= 300000u) break;
    }

    std::vector<std::pair<std::string, uint64_t>> sortedFolders(folderBytes.begin(), folderBytes.end());
    std::sort(sortedFolders.begin(), sortedFolders.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });
    std::vector<std::pair<std::string, uint64_t>> sortedExts(extBytes.begin(), extBytes.end());
    std::sort(sortedExts.begin(), sortedExts.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });

    std::string out = "{\"root\":\"" + expertJsonEsc(folder_path) +
                      "\",\"totalBytes\":" + std::to_string(totalBytes) +
                      ",\"fileCount\":" + std::to_string(fileCount) + ",\"folders\":[";
    const size_t fLim = std::min<size_t>(sortedFolders.size(), 100u);
    for (size_t i = 0; i < fLim; ++i) {
        if (i > 0) out += ",";
        out += "{\"name\":\"" + expertJsonEsc(sortedFolders[i].first) +
               "\",\"bytes\":" + std::to_string(sortedFolders[i].second) +
               ",\"files\":" + std::to_string(folderFiles[sortedFolders[i].first]) + "}";
    }
    out += "],\"byExtension\":[";
    const size_t eLim = std::min<size_t>(sortedExts.size(), 50u);
    for (size_t i = 0; i < eLim; ++i) {
        if (i > 0) out += ",";
        out += "{\"ext\":\"" + expertJsonEsc(sortedExts[i].first) +
               "\",\"bytes\":" + std::to_string(sortedExts[i].second) + "}";
    }
    out += "]}";
    if (out.size() + 1u > json_cap) {
        std::memcpy(json_out, out.data(), json_cap - 1u);
        json_out[json_cap - 1u] = '\0';
        return 0;
    }
    std::memcpy(json_out, out.data(), out.size() + 1u);
    return 0;
}

int bb_patch_hex_template_field(const char* source_id, uint64_t struct_offset,
                                const char* template_name, const char* field_name,
                                const char* new_value, const char* undo_backup_path) {
    if (!source_id || !template_name || !field_name || !new_value || !undo_backup_path) {
        setError("bb_patch_hex_template_field: null argument");
        return -1;
    }
    // Read 4096 bytes (covers all 23 filesystem/boot/superblock templates including 1376-byte UFS).
    std::vector<uint8_t> buf(4096u, 0);
    uint32_t got = 0;
    if (bb_read_source_range(source_id, struct_offset, static_cast<uint32_t>(buf.size()),
                             buf.data(), &got) != 0 || got == 0) {
        return -1;
    }
    buf.resize(got);
    const std::vector<uint8_t> before = buf;

    std::string err;
    if (!byteback::encodeHexTemplateField(template_name, field_name, new_value,
                                          buf.data(), static_cast<uint32_t>(buf.size()), err)) {
        setError("bb_patch_hex_template_field: " + err);
        return -1;
    }

    // Compute minimal dirty span so undo backup & write touch only changed bytes (including GPT CRC).
    size_t firstDiff = buf.size();
    size_t lastDiff = 0;
    for (size_t i = 0; i < buf.size(); ++i) {
        if (buf[i] != before[i]) {
            if (firstDiff == buf.size()) firstDiff = i;
            lastDiff = i + 1u;
        }
    }
    if (firstDiff >= lastDiff) {
        // Value unchanged: write a 1-byte no-op undo backup or return cleanly.
        return 0;
    }
    return bb_apply_sector_patch(source_id, struct_offset + firstDiff,
                                 buf.data() + firstDiff,
                                 static_cast<uint32_t>(lastDiff - firstDiff),
                                 undo_backup_path);
}
