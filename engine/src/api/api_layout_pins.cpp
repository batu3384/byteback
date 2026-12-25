// api_layout_pins.cpp — compile-time ABI pins for the public C facade.
// byteback_api.h is pre-freeze, but every consumer (the Qt shell first)
// binds against exactly this layout, so drift must fail the build — loudly
// and here — rather than silently corrupt cross-boundary structs. The pins
// assume the supported 64-bit ABI (LP64/LLP64 alike: pointer size 8,
// uint64_t alignment 8, int 4); enum representation is int on MSVC/GCC/clang.
// Nothing in this file emits code: it exists so the static_asserts are
// compiled in every build that ships the facade, not only in test builds.
// The runtime mirror assertions live in test_api_header.cpp
// (ApiLayoutPins.PublicStructsAndEnumsMatchPinnedLayout).
#include "byteback_api.h"

#include <cstddef>
#include <cstdint>
#include <type_traits>

static_assert(sizeof(void*) == 8, "ABI pins assume 64-bit pointers");
static_assert(sizeof(int) == 4, "ABI pins assume 32-bit int");

#define BB_PIN_C_ABI_STRUCT(T)                                              \
  static_assert(std::is_trivially_copyable<T>::value,                       \
                #T " must be trivially copyable for C ABI safety");         \
  static_assert(std::is_standard_layout<T>::value,                          \
                #T " must be standard-layout for C ABI safety")

// ---------------------------------------------------------------------------
// 1. Drive enumeration
// ---------------------------------------------------------------------------
BB_PIN_C_ABI_STRUCT(bb_drive_info);
static_assert(offsetof(bb_drive_info, id) == 0, "bb_drive_info.id offset changed");
static_assert(offsetof(bb_drive_info, label) == 256, "bb_drive_info.label offset changed");
static_assert(offsetof(bb_drive_info, size_bytes) == 512, "bb_drive_info.size_bytes offset changed");
static_assert(offsetof(bb_drive_info, is_removable) == 520, "bb_drive_info.is_removable offset changed");
static_assert(offsetof(bb_drive_info, is_system) == 524, "bb_drive_info.is_system offset changed");
static_assert(offsetof(bb_drive_info, is_ssd) == 528, "bb_drive_info.is_ssd offset changed");
static_assert(sizeof(bb_drive_info) == 536, "bb_drive_info size changed");

// ---------------------------------------------------------------------------
// 2. Scan lifecycle & results
// ---------------------------------------------------------------------------
static_assert(sizeof(bb_unlock_kind) == sizeof(int), "bb_unlock_kind representation changed");
static_assert(BB_UNLOCK_NONE == 0 && BB_UNLOCK_BITLOCKER_PASSWORD == 1 &&
              BB_UNLOCK_BITLOCKER_RECOVERY == 2 && BB_UNLOCK_LUKS1 == 3 &&
              BB_UNLOCK_FILEVAULT2_PASSWORD == 4 && BB_UNLOCK_LUKS2 == 5 &&
              BB_UNLOCK_VERACRYPT == 6 && BB_UNLOCK_BITLOCKER_BEK == 7 &&
              BB_UNLOCK_BITLOCKER_CLEARKEY == 8 && BB_UNLOCK_IOS_BACKUP == 9 &&
              BB_UNLOCK_ZFS_NATIVE == 10 && BB_UNLOCK_ECRYPTFS == 11 &&
              BB_UNLOCK_WD_BRIDGE == 12,
              "bb_unlock_kind values changed");

BB_PIN_C_ABI_STRUCT(bb_scan_options);
static_assert(offsetof(bb_scan_options, source_id) == 0, "bb_scan_options.source_id offset changed");
static_assert(offsetof(bb_scan_options, deep) == 8, "bb_scan_options.deep offset changed");
static_assert(offsetof(bb_scan_options, db_path) == 16, "bb_scan_options.db_path offset changed");
static_assert(offsetof(bb_scan_options, unlock_kind) == 24, "bb_scan_options.unlock_kind offset changed");
static_assert(offsetof(bb_scan_options, unlock_secret) == 32, "bb_scan_options.unlock_secret offset changed");
static_assert(sizeof(bb_scan_options) == 40, "bb_scan_options size changed");

BB_PIN_C_ABI_STRUCT(bb_scan_options_ex);
static_assert(offsetof(bb_scan_options_ex, base) == 0, "bb_scan_options_ex.base offset changed");
static_assert(offsetof(bb_scan_options_ex, partition_start_sector) == 40,
              "bb_scan_options_ex.partition_start_sector offset changed");
static_assert(offsetof(bb_scan_options_ex, partition_size_sectors) == 48,
              "bb_scan_options_ex.partition_size_sectors offset changed");
static_assert(sizeof(bb_scan_options_ex) == 56, "bb_scan_options_ex size changed");

BB_PIN_C_ABI_STRUCT(bb_scan_progress);
static_assert(offsetof(bb_scan_progress, bytes_scanned) == 0, "bb_scan_progress.bytes_scanned offset changed");
static_assert(offsetof(bb_scan_progress, bytes_total) == 8, "bb_scan_progress.bytes_total offset changed");
static_assert(offsetof(bb_scan_progress, files_found) == 16, "bb_scan_progress.files_found offset changed");
static_assert(sizeof(bb_scan_progress) == 24, "bb_scan_progress size changed");

BB_PIN_C_ABI_STRUCT(bb_file_entry);
static_assert(offsetof(bb_file_entry, file_id) == 0, "bb_file_entry.file_id offset changed");
static_assert(offsetof(bb_file_entry, path) == 8, "bb_file_entry.path offset changed");
static_assert(offsetof(bb_file_entry, name) == 1032, "bb_file_entry.name offset changed");
static_assert(offsetof(bb_file_entry, size_bytes) == 1288, "bb_file_entry.size_bytes offset changed");
static_assert(offsetof(bb_file_entry, confidence_tier) == 1296, "bb_file_entry.confidence_tier offset changed");
static_assert(offsetof(bb_file_entry, type_tag) == 1300, "bb_file_entry.type_tag offset changed");
static_assert(sizeof(bb_file_entry) == 1304, "bb_file_entry size changed");

static_assert(sizeof(bb_scan_event_kind) == sizeof(int), "bb_scan_event_kind representation changed");
static_assert(BB_SCAN_EVENT_COMPLETED == 1, "BB_SCAN_EVENT_COMPLETED value changed");
static_assert(BB_SCAN_EVENT_STOPPED == 2, "BB_SCAN_EVENT_STOPPED value changed");
static_assert(BB_SCAN_EVENT_FAILED == 3, "BB_SCAN_EVENT_FAILED value changed");
static_assert(BB_SCAN_EVENT_PAUSED == 4, "BB_SCAN_EVENT_PAUSED value changed");
static_assert(BB_SCAN_EVENT_RESET == 5, "BB_SCAN_EVENT_RESET value changed");

// ---------------------------------------------------------------------------
// 3. Recovery
// ---------------------------------------------------------------------------
static_assert(sizeof(bb_recover_status) == sizeof(int), "bb_recover_status representation changed");
static_assert(BB_RECOVER_OK == 0, "BB_RECOVER_OK value changed");
static_assert(BB_RECOVER_SOURCE_GONE == 1, "BB_RECOVER_SOURCE_GONE value changed");
static_assert(BB_RECOVER_WRITE_FAILED == 2, "BB_RECOVER_WRITE_FAILED value changed");
static_assert(BB_RECOVER_ABORTED == 3, "BB_RECOVER_ABORTED value changed");
static_assert(BB_RECOVER_SKIPPED == 4, "BB_RECOVER_SKIPPED value changed");

static_assert(sizeof(bb_conflict_policy) == sizeof(int), "bb_conflict_policy representation changed");
static_assert(BB_CONFLICT_RENAME == 0 && BB_CONFLICT_SKIP == 1 && BB_CONFLICT_OVERWRITE == 2,
              "bb_conflict_policy values changed");

BB_PIN_C_ABI_STRUCT(bb_recover_options);
static_assert(offsetof(bb_recover_options, preserve_structure) == 0,
              "bb_recover_options.preserve_structure offset changed");
static_assert(offsetof(bb_recover_options, conflict_policy) == 4,
              "bb_recover_options.conflict_policy offset changed");
static_assert(offsetof(bb_recover_options, repair_corrupted_media) == 8,
              "bb_recover_options.repair_corrupted_media offset changed");
static_assert(sizeof(bb_recover_options) == 12, "bb_recover_options size changed");

BB_PIN_C_ABI_STRUCT(bb_recover_result);
static_assert(offsetof(bb_recover_result, file_id) == 0, "bb_recover_result.file_id offset changed");
static_assert(offsetof(bb_recover_result, status) == 8, "bb_recover_result.status offset changed");
static_assert(offsetof(bb_recover_result, path) == 12, "bb_recover_result.path offset changed");
static_assert(offsetof(bb_recover_result, error) == 1036, "bb_recover_result.error offset changed");
static_assert(offsetof(bb_recover_result, repaired) == 1292, "bb_recover_result.repaired offset changed");
static_assert(sizeof(bb_recover_result) == 1296, "bb_recover_result size changed");

// ---------------------------------------------------------------------------
// 4. Query, filtering, folder tree & timeline
// ---------------------------------------------------------------------------
static_assert(sizeof(bb_status_filter) == sizeof(int), "bb_status_filter representation changed");
static_assert(BB_STATUS_ALL == -1 && BB_STATUS_DELETED == 0 && BB_STATUS_EXISTING == 1 &&
              BB_STATUS_RECONSTRUCTED == 2,
              "bb_status_filter values changed");

BB_PIN_C_ABI_STRUCT(bb_file_filter);
static_assert(offsetof(bb_file_filter, status) == 0, "bb_file_filter.status offset changed");
static_assert(offsetof(bb_file_filter, include_duplicates) == 4,
              "bb_file_filter.include_duplicates offset changed");
static_assert(offsetof(bb_file_filter, category) == 8, "bb_file_filter.category offset changed");
static_assert(offsetof(bb_file_filter, query) == 16, "bb_file_filter.query offset changed");
static_assert(offsetof(bb_file_filter, order_by) == 24, "bb_file_filter.order_by offset changed");
static_assert(offsetof(bb_file_filter, size_min) == 32, "bb_file_filter.size_min offset changed");
static_assert(offsetof(bb_file_filter, size_max) == 40, "bb_file_filter.size_max offset changed");
static_assert(offsetof(bb_file_filter, date_from) == 48, "bb_file_filter.date_from offset changed");
static_assert(offsetof(bb_file_filter, date_to) == 56, "bb_file_filter.date_to offset changed");
static_assert(offsetof(bb_file_filter, folder_prefix) == 64, "bb_file_filter.folder_prefix offset changed");
static_assert(offsetof(bb_file_filter, extensions) == 72, "bb_file_filter.extensions offset changed");
static_assert(sizeof(bb_file_filter) == 80, "bb_file_filter size changed");

BB_PIN_C_ABI_STRUCT(bb_file_entry_ex);
static_assert(offsetof(bb_file_entry_ex, base) == 0, "bb_file_entry_ex.base offset changed");
static_assert(offsetof(bb_file_entry_ex, category) == 1304, "bb_file_entry_ex.category offset changed");
static_assert(offsetof(bb_file_entry_ex, extension) == 1336, "bb_file_entry_ex.extension offset changed");
static_assert(offsetof(bb_file_entry_ex, source) == 1368, "bb_file_entry_ex.source offset changed");
static_assert(offsetof(bb_file_entry_ex, status) == 1432, "bb_file_entry_ex.status offset changed");
static_assert(offsetof(bb_file_entry_ex, confidence) == 1436, "bb_file_entry_ex.confidence offset changed");
static_assert(offsetof(bb_file_entry_ex, created_at) == 1440, "bb_file_entry_ex.created_at offset changed");
static_assert(offsetof(bb_file_entry_ex, modified_at) == 1448, "bb_file_entry_ex.modified_at offset changed");
static_assert(sizeof(bb_file_entry_ex) == 1456, "bb_file_entry_ex size changed");

BB_PIN_C_ABI_STRUCT(bb_category_counts);
static_assert(offsetof(bb_category_counts, total) == 0, "bb_category_counts.total offset changed");
static_assert(offsetof(bb_category_counts, image) == 8, "bb_category_counts.image offset changed");
static_assert(offsetof(bb_category_counts, document) == 16, "bb_category_counts.document offset changed");
static_assert(offsetof(bb_category_counts, video) == 24, "bb_category_counts.video offset changed");
static_assert(offsetof(bb_category_counts, audio) == 32, "bb_category_counts.audio offset changed");
static_assert(offsetof(bb_category_counts, archive) == 40, "bb_category_counts.archive offset changed");
static_assert(offsetof(bb_category_counts, other) == 48, "bb_category_counts.other offset changed");
static_assert(offsetof(bb_category_counts, deleted_count) == 56,
              "bb_category_counts.deleted_count offset changed");
static_assert(offsetof(bb_category_counts, existing_count) == 64,
              "bb_category_counts.existing_count offset changed");
static_assert(offsetof(bb_category_counts, reconstructed_count) == 72,
              "bb_category_counts.reconstructed_count offset changed");
static_assert(sizeof(bb_category_counts) == 80, "bb_category_counts size changed");

BB_PIN_C_ABI_STRUCT(bb_folder_entry);
static_assert(offsetof(bb_folder_entry, path) == 0, "bb_folder_entry.path offset changed");
static_assert(offsetof(bb_folder_entry, file_count) == 512, "bb_folder_entry.file_count offset changed");
static_assert(offsetof(bb_folder_entry, total_bytes) == 520, "bb_folder_entry.total_bytes offset changed");
static_assert(sizeof(bb_folder_entry) == 528, "bb_folder_entry size changed");

BB_PIN_C_ABI_STRUCT(bb_timeline_event);
static_assert(offsetof(bb_timeline_event, timestamp) == 0, "bb_timeline_event.timestamp offset changed");
static_assert(offsetof(bb_timeline_event, file_ref) == 8, "bb_timeline_event.file_ref offset changed");
static_assert(offsetof(bb_timeline_event, action) == 16, "bb_timeline_event.action offset changed");
static_assert(offsetof(bb_timeline_event, filename) == 48, "bb_timeline_event.filename offset changed");
static_assert(offsetof(bb_timeline_event, reason) == 304, "bb_timeline_event.reason offset changed");
static_assert(sizeof(bb_timeline_event) == 432, "bb_timeline_event size changed");

// ---------------------------------------------------------------------------
// 5. Partitions, imaging & SMART health
// ---------------------------------------------------------------------------
BB_PIN_C_ABI_STRUCT(bb_partition_info);
static_assert(offsetof(bb_partition_info, index) == 0, "bb_partition_info.index offset changed");
static_assert(offsetof(bb_partition_info, type) == 4, "bb_partition_info.type offset changed");
static_assert(offsetof(bb_partition_info, start_sector) == 72, "bb_partition_info.start_sector offset changed");
static_assert(offsetof(bb_partition_info, size_sectors) == 80, "bb_partition_info.size_sectors offset changed");
static_assert(offsetof(bb_partition_info, label) == 88, "bb_partition_info.label offset changed");
static_assert(offsetof(bb_partition_info, is_active) == 216, "bb_partition_info.is_active offset changed");
static_assert(sizeof(bb_partition_info) == 224, "bb_partition_info size changed");

static_assert(sizeof(bb_image_format) == sizeof(int), "bb_image_format representation changed");
static_assert(BB_IMAGE_RAW == 0 && BB_IMAGE_EWF == 1, "bb_image_format values changed");
static_assert(sizeof(bb_image_status) == sizeof(int), "bb_image_status representation changed");
static_assert(BB_IMAGE_RUNNING == 0 && BB_IMAGE_COMPLETE == 1 && BB_IMAGE_STOPPED == 2 && BB_IMAGE_FAILED == 3,
              "bb_image_status values changed");
static_assert(BB_IMAGE_HEAT_BUCKETS == 256, "BB_IMAGE_HEAT_BUCKETS value changed");

BB_PIN_C_ABI_STRUCT(bb_image_options_v2);
static_assert(offsetof(bb_image_options_v2, format) == 0, "bb_image_options_v2.format offset changed");
static_assert(offsetof(bb_image_options_v2, allow_resume) == 4,
              "bb_image_options_v2.allow_resume offset changed");
static_assert(offsetof(bb_image_options_v2, reverse_pass) == 8,
              "bb_image_options_v2.reverse_pass offset changed");
static_assert(offsetof(bb_image_options_v2, max_retries) == 12,
              "bb_image_options_v2.max_retries offset changed");
static_assert(offsetof(bb_image_options_v2, read_timeout_ms) == 16,
              "bb_image_options_v2.read_timeout_ms offset changed");
static_assert(offsetof(bb_image_options_v2, mapfile_path) == 20,
              "bb_image_options_v2.mapfile_path offset changed");
static_assert(sizeof(bb_image_options_v2) == 1044, "bb_image_options_v2 size changed");

BB_PIN_C_ABI_STRUCT(bb_image_options_v3);
static_assert(offsetof(bb_image_options_v3, format) == 0, "bb_image_options_v3.format offset changed");
static_assert(offsetof(bb_image_options_v3, allow_resume) == 4,
              "bb_image_options_v3.allow_resume offset changed");
static_assert(offsetof(bb_image_options_v3, use_rescue) == 8, "bb_image_options_v3.use_rescue offset changed");
static_assert(offsetof(bb_image_options_v3, reverse_pass) == 12,
              "bb_image_options_v3.reverse_pass offset changed");
static_assert(offsetof(bb_image_options_v3, max_retries) == 16,
              "bb_image_options_v3.max_retries offset changed");
static_assert(offsetof(bb_image_options_v3, read_timeout_ms) == 20,
              "bb_image_options_v3.read_timeout_ms offset changed");
static_assert(offsetof(bb_image_options_v3, ewf_compression) == 24,
              "bb_image_options_v3.ewf_compression offset changed");
static_assert(offsetof(bb_image_options_v3, reserved) == 28, "bb_image_options_v3.reserved offset changed");
static_assert(offsetof(bb_image_options_v3, split_size_bytes) == 32,
              "bb_image_options_v3.split_size_bytes offset changed");
static_assert(offsetof(bb_image_options_v3, mapfile_path) == 40,
              "bb_image_options_v3.mapfile_path offset changed");
static_assert(offsetof(bb_image_options_v3, case_number) == 1064,
              "bb_image_options_v3.case_number offset changed");
static_assert(offsetof(bb_image_options_v3, evidence_number) == 1192,
              "bb_image_options_v3.evidence_number offset changed");
static_assert(offsetof(bb_image_options_v3, examiner) == 1320, "bb_image_options_v3.examiner offset changed");
static_assert(offsetof(bb_image_options_v3, notes) == 1448, "bb_image_options_v3.notes offset changed");
static_assert(sizeof(bb_image_options_v3) == 1960, "bb_image_options_v3 size changed");

static_assert(BB_SMART_MAX_ATTRIBUTES == 30, "BB_SMART_MAX_ATTRIBUTES value changed");
static_assert(sizeof(bb_drive_health_verdict) == sizeof(int), "bb_drive_health_verdict representation changed");
static_assert(BB_DRIVE_HEALTH_UNKNOWN == 0 && BB_DRIVE_HEALTH_OK == 1 &&
              BB_DRIVE_HEALTH_WARNING == 2 && BB_DRIVE_HEALTH_FAILING == 3,
              "bb_drive_health_verdict values changed");

BB_PIN_C_ABI_STRUCT(bb_smart_attribute_info);
static_assert(offsetof(bb_smart_attribute_info, id) == 0, "bb_smart_attribute_info.id offset changed");
static_assert(offsetof(bb_smart_attribute_info, value) == 1, "bb_smart_attribute_info.value offset changed");
static_assert(offsetof(bb_smart_attribute_info, worst) == 2, "bb_smart_attribute_info.worst offset changed");
static_assert(offsetof(bb_smart_attribute_info, threshold) == 3,
              "bb_smart_attribute_info.threshold offset changed");
static_assert(offsetof(bb_smart_attribute_info, flags) == 4, "bb_smart_attribute_info.flags offset changed");
static_assert(offsetof(bb_smart_attribute_info, is_prefailure) == 6,
              "bb_smart_attribute_info.is_prefailure offset changed");
static_assert(offsetof(bb_smart_attribute_info, reserved) == 7,
              "bb_smart_attribute_info.reserved offset changed");
static_assert(offsetof(bb_smart_attribute_info, raw_value) == 8,
              "bb_smart_attribute_info.raw_value offset changed");
static_assert(offsetof(bb_smart_attribute_info, name) == 16, "bb_smart_attribute_info.name offset changed");
static_assert(sizeof(bb_smart_attribute_info) == 80, "bb_smart_attribute_info size changed");

BB_PIN_C_ABI_STRUCT(bb_drive_health_info);
static_assert(offsetof(bb_drive_health_info, valid) == 0, "bb_drive_health_info.valid offset changed");
static_assert(offsetof(bb_drive_health_info, model) == 4, "bb_drive_health_info.model offset changed");
static_assert(offsetof(bb_drive_health_info, health) == 132, "bb_drive_health_info.health offset changed");
static_assert(offsetof(bb_drive_health_info, temperature_c) == 148,
              "bb_drive_health_info.temperature_c offset changed");
static_assert(offsetof(bb_drive_health_info, power_on_hours) == 152,
              "bb_drive_health_info.power_on_hours offset changed");
static_assert(offsetof(bb_drive_health_info, reallocated_sectors) == 156,
              "bb_drive_health_info.reallocated_sectors offset changed");
static_assert(offsetof(bb_drive_health_info, pending_sectors) == 160,
              "bb_drive_health_info.pending_sectors offset changed");
static_assert(offsetof(bb_drive_health_info, is_ssd) == 164, "bb_drive_health_info.is_ssd offset changed");
static_assert(offsetof(bb_drive_health_info, is_nvme) == 168, "bb_drive_health_info.is_nvme offset changed");
static_assert(offsetof(bb_drive_health_info, percentage_used) == 172,
              "bb_drive_health_info.percentage_used offset changed");
static_assert(offsetof(bb_drive_health_info, verdict) == 176, "bb_drive_health_info.verdict offset changed");
static_assert(offsetof(bb_drive_health_info, available_spare) == 180,
              "bb_drive_health_info.available_spare offset changed");
static_assert(offsetof(bb_drive_health_info, available_spare_threshold) == 184,
              "bb_drive_health_info.available_spare_threshold offset changed");
static_assert(offsetof(bb_drive_health_info, critical_warning) == 188,
              "bb_drive_health_info.critical_warning offset changed");
static_assert(offsetof(bb_drive_health_info, unsafe_shutdowns) == 192,
              "bb_drive_health_info.unsafe_shutdowns offset changed");
static_assert(offsetof(bb_drive_health_info, media_errors) == 200,
              "bb_drive_health_info.media_errors offset changed");
static_assert(offsetof(bb_drive_health_info, total_bytes_written) == 208,
              "bb_drive_health_info.total_bytes_written offset changed");
static_assert(offsetof(bb_drive_health_info, attribute_count) == 216,
              "bb_drive_health_info.attribute_count offset changed");
static_assert(offsetof(bb_drive_health_info, reserved) == 220, "bb_drive_health_info.reserved offset changed");
static_assert(offsetof(bb_drive_health_info, attributes) == 224,
              "bb_drive_health_info.attributes offset changed");
static_assert(sizeof(bb_drive_health_info) == 2624, "bb_drive_health_info size changed");

static_assert(sizeof(bb_trim_verdict) == sizeof(int), "bb_trim_verdict representation changed");
static_assert(BB_TRIM_VERDICT_UNKNOWN == 0 && BB_TRIM_VERDICT_NOT_TRIMMED == 1 &&
              BB_TRIM_VERDICT_PARTIAL_TRIM == 2 && BB_TRIM_VERDICT_TRIMMED_ZEROED == 3,
              "bb_trim_verdict values changed");

BB_PIN_C_ABI_STRUCT(bb_trim_probe_info);
static_assert(offsetof(bb_trim_probe_info, valid) == 0, "bb_trim_probe_info.valid offset changed");
static_assert(offsetof(bb_trim_probe_info, is_ssd) == 4, "bb_trim_probe_info.is_ssd offset changed");
static_assert(offsetof(bb_trim_probe_info, trim_supported) == 8,
              "bb_trim_probe_info.trim_supported offset changed");
static_assert(offsetof(bb_trim_probe_info, drat) == 12, "bb_trim_probe_info.drat offset changed");
static_assert(offsetof(bb_trim_probe_info, dzat) == 16, "bb_trim_probe_info.dzat offset changed");
static_assert(offsetof(bb_trim_probe_info, nvme_dlfeat) == 20,
              "bb_trim_probe_info.nvme_dlfeat offset changed");
static_assert(offsetof(bb_trim_probe_info, verdict) == 24, "bb_trim_probe_info.verdict offset changed");
static_assert(offsetof(bb_trim_probe_info, sampled_blocks) == 28,
              "bb_trim_probe_info.sampled_blocks offset changed");
static_assert(offsetof(bb_trim_probe_info, zero_blocks) == 32,
              "bb_trim_probe_info.zero_blocks offset changed");
static_assert(offsetof(bb_trim_probe_info, ff_blocks) == 36,
              "bb_trim_probe_info.ff_blocks offset changed");
static_assert(offsetof(bb_trim_probe_info, nonzero_data_blocks) == 40,
              "bb_trim_probe_info.nonzero_data_blocks offset changed");
static_assert(offsetof(bb_trim_probe_info, elapsed_ms) == 44,
              "bb_trim_probe_info.elapsed_ms offset changed");
static_assert(offsetof(bb_trim_probe_info, zero_ratio) == 48,
              "bb_trim_probe_info.zero_ratio offset changed");
static_assert(offsetof(bb_trim_probe_info, mean_entropy) == 56,
              "bb_trim_probe_info.mean_entropy offset changed");
static_assert(offsetof(bb_trim_probe_info, summary) == 64, "bb_trim_probe_info.summary offset changed");
static_assert(sizeof(bb_trim_probe_info) == 320, "bb_trim_probe_info size changed");

// ---------------------------------------------------------------------------
// 6. RAID, encryption & preview
// ---------------------------------------------------------------------------
BB_PIN_C_ABI_STRUCT(bb_raid_info);
static_assert(offsetof(bb_raid_info, valid) == 0, "bb_raid_info.valid offset changed");
static_assert(offsetof(bb_raid_info, level) == 4, "bb_raid_info.level offset changed");
static_assert(offsetof(bb_raid_info, member_count) == 8, "bb_raid_info.member_count offset changed");
static_assert(offsetof(bb_raid_info, filesystem_confirmed) == 12,
              "bb_raid_info.filesystem_confirmed offset changed");
static_assert(offsetof(bb_raid_info, block_bytes) == 16, "bb_raid_info.block_bytes offset changed");
static_assert(offsetof(bb_raid_info, data_offset_sectors) == 24,
              "bb_raid_info.data_offset_sectors offset changed");
static_assert(offsetof(bb_raid_info, confidence) == 32, "bb_raid_info.confidence offset changed");
static_assert(offsetof(bb_raid_info, member_order) == 40, "bb_raid_info.member_order offset changed");
static_assert(sizeof(bb_raid_info) == 104, "bb_raid_info size changed");

BB_PIN_C_ABI_STRUCT(bb_raid_layout_report);
static_assert(offsetof(bb_raid_layout_report, best) == 0, "bb_raid_layout_report.best offset changed");
static_assert(offsetof(bb_raid_layout_report, manual_required) == 104,
              "bb_raid_layout_report.manual_required offset changed");
static_assert(offsetof(bb_raid_layout_report, algorithm) == 108,
              "bb_raid_layout_report.algorithm offset changed");
static_assert(offsetof(bb_raid_layout_report, stripe_candidate_count) == 112,
              "bb_raid_layout_report.stripe_candidate_count offset changed");
static_assert(offsetof(bb_raid_layout_report, stripe_candidates) == 120,
              "bb_raid_layout_report.stripe_candidates offset changed");
static_assert(sizeof(bb_raid_layout_report) == 248, "bb_raid_layout_report size changed");

static_assert(sizeof(bb_encryption_kind) == sizeof(int), "bb_encryption_kind representation changed");
static_assert(BB_ENCRYPTION_NONE == 0 && BB_ENCRYPTION_BITLOCKER == 1 && BB_ENCRYPTION_LUKS1 == 2 &&
              BB_ENCRYPTION_FILEVAULT2 == 3 && BB_ENCRYPTION_LUKS2 == 4 &&
              BB_ENCRYPTION_VERACRYPT == 5 && BB_ENCRYPTION_IOS_BACKUP == 6 &&
              BB_ENCRYPTION_ZFS_NATIVE == 7 && BB_ENCRYPTION_ECRYPTFS == 8 &&
              BB_ENCRYPTION_WD_BRIDGE == 9,
              "bb_encryption_kind values changed");

static_assert(sizeof(bb_preview_kind) == sizeof(int), "bb_preview_kind representation changed");
static_assert(BB_PREVIEW_NONE == 0 && BB_PREVIEW_IMAGE == 1 &&
              BB_PREVIEW_TEXT == 2 && BB_PREVIEW_OTHER == 3,
              "bb_preview_kind values changed");

BB_PIN_C_ABI_STRUCT(bb_preview_info);
static_assert(offsetof(bb_preview_info, kind) == 0, "bb_preview_info.kind offset changed");
static_assert(offsetof(bb_preview_info, mime) == 4, "bb_preview_info.mime offset changed");
static_assert(offsetof(bb_preview_info, note) == 68, "bb_preview_info.note offset changed");
static_assert(sizeof(bb_preview_info) == 324, "bb_preview_info size changed");

// ---------------------------------------------------------------------------
// 7. Forensics, case metadata, audit & VSS
// ---------------------------------------------------------------------------
BB_PIN_C_ABI_STRUCT(bb_case_info);
static_assert(offsetof(bb_case_info, case_number) == 0, "bb_case_info.case_number offset changed");
static_assert(offsetof(bb_case_info, investigator) == 128, "bb_case_info.investigator offset changed");
static_assert(offsetof(bb_case_info, agency) == 256, "bb_case_info.agency offset changed");
static_assert(offsetof(bb_case_info, notes) == 384, "bb_case_info.notes offset changed");
static_assert(sizeof(bb_case_info) == 1408, "bb_case_info size changed");

BB_PIN_C_ABI_STRUCT(bb_audit_result);
static_assert(offsetof(bb_audit_result, ok) == 0, "bb_audit_result.ok offset changed");
static_assert(offsetof(bb_audit_result, entries) == 4, "bb_audit_result.entries offset changed");
static_assert(offsetof(bb_audit_result, broken_at) == 8, "bb_audit_result.broken_at offset changed");
static_assert(offsetof(bb_audit_result, detail) == 12, "bb_audit_result.detail offset changed");
static_assert(sizeof(bb_audit_result) == 140, "bb_audit_result size changed");

BB_PIN_C_ABI_STRUCT(bb_vss_snapshot_info);
static_assert(offsetof(bb_vss_snapshot_info, index) == 0, "bb_vss_snapshot_info.index offset changed");
static_assert(offsetof(bb_vss_snapshot_info, is_offline_raw) == 4,
              "bb_vss_snapshot_info.is_offline_raw offset changed");
static_assert(offsetof(bb_vss_snapshot_info, created_at) == 8,
              "bb_vss_snapshot_info.created_at offset changed");
static_assert(offsetof(bb_vss_snapshot_info, size_bytes) == 16,
              "bb_vss_snapshot_info.size_bytes offset changed");
static_assert(offsetof(bb_vss_snapshot_info, id) == 24, "bb_vss_snapshot_info.id offset changed");
static_assert(offsetof(bb_vss_snapshot_info, device_path) == 152,
              "bb_vss_snapshot_info.device_path offset changed");
static_assert(sizeof(bb_vss_snapshot_info) == 408, "bb_vss_snapshot_info size changed");

// Callback pointer representation pins
static_assert(sizeof(bb_drive_cb) == sizeof(void*), "bb_drive_cb must be a plain function pointer");
static_assert(sizeof(bb_progress_cb) == sizeof(void*), "bb_progress_cb must be a plain function pointer");
static_assert(sizeof(bb_result_cb) == sizeof(void*), "bb_result_cb must be a plain function pointer");
static_assert(sizeof(bb_scan_event_cb) == sizeof(void*), "bb_scan_event_cb must be a plain function pointer");
static_assert(sizeof(bb_recover_result_cb) == sizeof(void*),
              "bb_recover_result_cb must be a plain function pointer");
static_assert(sizeof(bb_recover_progress_cb) == sizeof(void*),
              "bb_recover_progress_cb must be a plain function pointer");
static_assert(sizeof(bb_content_match_cb) == sizeof(void*),
              "bb_content_match_cb must be a plain function pointer");
static_assert(sizeof(bb_partition_cb) == sizeof(void*), "bb_partition_cb must be a plain function pointer");
static_assert(sizeof(bb_continue_cb) == sizeof(void*), "bb_continue_cb must be a plain function pointer");
static_assert(sizeof(bb_image_progress_cb) == sizeof(void*),
              "bb_image_progress_cb must be a plain function pointer");

#undef BB_PIN_C_ABI_STRUCT
