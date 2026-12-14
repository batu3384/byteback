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

static_assert(std::is_trivially_copyable<bb_drive_info>::value,
              "bb_drive_info must be trivially copyable for C ABI safety");
static_assert(std::is_standard_layout<bb_drive_info>::value,
              "bb_drive_info must be standard-layout for C ABI safety");
static_assert(std::is_trivially_copyable<bb_scan_options>::value,
              "bb_scan_options must be trivially copyable for C ABI safety");
static_assert(std::is_standard_layout<bb_scan_options>::value,
              "bb_scan_options must be standard-layout for C ABI safety");
static_assert(std::is_trivially_copyable<bb_scan_progress>::value,
              "bb_scan_progress must be trivially copyable for C ABI safety");
static_assert(std::is_standard_layout<bb_scan_progress>::value,
              "bb_scan_progress must be standard-layout for C ABI safety");
static_assert(std::is_trivially_copyable<bb_file_entry>::value,
              "bb_file_entry must be trivially copyable for C ABI safety");
static_assert(std::is_standard_layout<bb_file_entry>::value,
              "bb_file_entry must be standard-layout for C ABI safety");
static_assert(std::is_trivially_copyable<bb_recover_result>::value,
              "bb_recover_result must be trivially copyable for C ABI safety");
static_assert(std::is_standard_layout<bb_recover_result>::value,
              "bb_recover_result must be standard-layout for C ABI safety");

static_assert(sizeof(void*) == 8, "ABI pins assume 64-bit pointers");

// bb_drive_info
static_assert(offsetof(bb_drive_info, id) == 0, "bb_drive_info.id offset changed");
static_assert(offsetof(bb_drive_info, label) == 256, "bb_drive_info.label offset changed");
static_assert(offsetof(bb_drive_info, size_bytes) == 512, "bb_drive_info.size_bytes offset changed");
static_assert(offsetof(bb_drive_info, is_removable) == 520, "bb_drive_info.is_removable offset changed");
static_assert(offsetof(bb_drive_info, is_system) == 524, "bb_drive_info.is_system offset changed");
static_assert(offsetof(bb_drive_info, is_ssd) == 528, "bb_drive_info.is_ssd offset changed");
static_assert(sizeof(bb_drive_info) == 536, "bb_drive_info size changed");

// bb_scan_options
static_assert(offsetof(bb_scan_options, source_id) == 0, "bb_scan_options.source_id offset changed");
static_assert(offsetof(bb_scan_options, deep) == 8, "bb_scan_options.deep offset changed");
static_assert(offsetof(bb_scan_options, db_path) == 16, "bb_scan_options.db_path offset changed");
static_assert(offsetof(bb_scan_options, unlock_kind) == 24, "bb_scan_options.unlock_kind offset changed");
static_assert(offsetof(bb_scan_options, unlock_secret) == 32, "bb_scan_options.unlock_secret offset changed");
static_assert(sizeof(bb_scan_options) == 40, "bb_scan_options size changed");

// bb_scan_progress
static_assert(offsetof(bb_scan_progress, bytes_scanned) == 0, "bb_scan_progress.bytes_scanned offset changed");
static_assert(offsetof(bb_scan_progress, bytes_total) == 8, "bb_scan_progress.bytes_total offset changed");
static_assert(offsetof(bb_scan_progress, files_found) == 16, "bb_scan_progress.files_found offset changed");
static_assert(sizeof(bb_scan_progress) == 24, "bb_scan_progress size changed");

// bb_file_entry
static_assert(offsetof(bb_file_entry, file_id) == 0, "bb_file_entry.file_id offset changed");
static_assert(offsetof(bb_file_entry, path) == 8, "bb_file_entry.path offset changed");
static_assert(offsetof(bb_file_entry, name) == 1032, "bb_file_entry.name offset changed");
static_assert(offsetof(bb_file_entry, size_bytes) == 1288, "bb_file_entry.size_bytes offset changed");
static_assert(offsetof(bb_file_entry, confidence_tier) == 1296, "bb_file_entry.confidence_tier offset changed");
static_assert(offsetof(bb_file_entry, type_tag) == 1300, "bb_file_entry.type_tag offset changed");
static_assert(sizeof(bb_file_entry) == 1304, "bb_file_entry size changed");

// bb_recover_result
static_assert(offsetof(bb_recover_result, file_id) == 0, "bb_recover_result.file_id offset changed");
static_assert(offsetof(bb_recover_result, status) == 8, "bb_recover_result.status offset changed");
static_assert(offsetof(bb_recover_result, path) == 12, "bb_recover_result.path offset changed");
static_assert(offsetof(bb_recover_result, error) == 1036, "bb_recover_result.error offset changed");
static_assert(offsetof(bb_recover_result, repaired) == 1292, "bb_recover_result.repaired offset changed");
static_assert(sizeof(bb_recover_result) == 1296, "bb_recover_result size changed"); // repaired fills the old tail padding

// Enum representation: both enums cross the ABI (inside bb_recover_result
// and as the bb_scan_event_cb parameter), so their underlying size is part
// of the layout, not just their values.
static_assert(sizeof(bb_scan_event_kind) == sizeof(int), "bb_scan_event_kind representation changed");
static_assert(sizeof(bb_recover_status) == sizeof(int), "bb_recover_status representation changed");

static_assert(BB_SCAN_EVENT_COMPLETED == 1, "BB_SCAN_EVENT_COMPLETED value changed");
static_assert(BB_SCAN_EVENT_STOPPED == 2, "BB_SCAN_EVENT_STOPPED value changed");
static_assert(BB_SCAN_EVENT_FAILED == 3, "BB_SCAN_EVENT_FAILED value changed");
static_assert(BB_SCAN_EVENT_PAUSED == 4, "BB_SCAN_EVENT_PAUSED value changed");
static_assert(BB_SCAN_EVENT_RESET == 5, "BB_SCAN_EVENT_RESET value changed");

static_assert(BB_RECOVER_OK == 0, "BB_RECOVER_OK value changed");
static_assert(BB_RECOVER_SOURCE_GONE == 1, "BB_RECOVER_SOURCE_GONE value changed");
static_assert(BB_RECOVER_WRITE_FAILED == 2, "BB_RECOVER_WRITE_FAILED value changed");
static_assert(BB_RECOVER_ABORTED == 3, "BB_RECOVER_ABORTED value changed");
static_assert(BB_RECOVER_SKIPPED == 4, "BB_RECOVER_SKIPPED value changed");
static_assert(BB_CONFLICT_RENAME == 0 && BB_CONFLICT_SKIP == 1 && BB_CONFLICT_OVERWRITE == 2,
              "bb_conflict_policy values changed");
static_assert(BB_STATUS_ALL == -1 && BB_STATUS_DELETED == 0 && BB_STATUS_EXISTING == 1 &&
              BB_STATUS_RECONSTRUCTED == 2, "bb_status_filter values changed");

static_assert(sizeof(bb_preview_info) == 324, "bb_preview_info size changed");
static_assert(offsetof(bb_preview_info, mime) == 4, "bb_preview_info.mime offset changed");
static_assert(offsetof(bb_preview_info, note) == 68, "bb_preview_info.note offset changed");
static_assert(BB_PREVIEW_NONE == 0, "BB_PREVIEW_NONE value changed");
static_assert(BB_PREVIEW_IMAGE == 1, "BB_PREVIEW_IMAGE value changed");
static_assert(BB_PREVIEW_TEXT == 2, "BB_PREVIEW_TEXT value changed");
static_assert(BB_PREVIEW_OTHER == 3, "BB_PREVIEW_OTHER value changed");

static_assert(std::is_trivially_copyable<bb_vss_snapshot_info>::value &&
                  std::is_standard_layout<bb_vss_snapshot_info>::value,
              "bb_vss_snapshot_info ABI safety");
static_assert(sizeof(bb_vss_snapshot_info) == 408, "bb_vss_snapshot_info size changed");
static_assert(offsetof(bb_vss_snapshot_info, created_at) == 8, "bb_vss_snapshot_info.created_at offset");
static_assert(offsetof(bb_vss_snapshot_info, size_bytes) == 16, "bb_vss_snapshot_info.size_bytes offset");
static_assert(offsetof(bb_vss_snapshot_info, id) == 24, "bb_vss_snapshot_info.id offset");
static_assert(offsetof(bb_vss_snapshot_info, device_path) == 152, "bb_vss_snapshot_info.device_path offset");

static_assert(BB_UNLOCK_NONE == 0 && BB_UNLOCK_BITLOCKER_PASSWORD == 1 &&
              BB_UNLOCK_BITLOCKER_RECOVERY == 2 && BB_UNLOCK_LUKS1 == 3 &&
              BB_UNLOCK_FILEVAULT2_PASSWORD == 4 && BB_UNLOCK_LUKS2 == 5 &&
              BB_UNLOCK_VERACRYPT == 6 && BB_UNLOCK_BITLOCKER_BEK == 7 &&
              BB_UNLOCK_BITLOCKER_CLEARKEY == 8 && BB_UNLOCK_IOS_BACKUP == 9 &&
              BB_UNLOCK_ZFS_NATIVE == 10 && BB_UNLOCK_ECRYPTFS == 11 &&
              BB_UNLOCK_WD_BRIDGE == 12,
              "bb_unlock_kind values changed");
static_assert(BB_ENCRYPTION_NONE == 0 && BB_ENCRYPTION_BITLOCKER == 1 && BB_ENCRYPTION_LUKS1 == 2 &&
              BB_ENCRYPTION_FILEVAULT2 == 3 && BB_ENCRYPTION_LUKS2 == 4 &&
              BB_ENCRYPTION_VERACRYPT == 5 && BB_ENCRYPTION_IOS_BACKUP == 6 &&
              BB_ENCRYPTION_ZFS_NATIVE == 7 && BB_ENCRYPTION_ECRYPTFS == 8 &&
              BB_ENCRYPTION_WD_BRIDGE == 9,
              "bb_encryption_kind values changed");
static_assert(offsetof(bb_raid_info, block_bytes) == 16, "bb_raid_info.block_bytes offset changed");
static_assert(offsetof(bb_raid_info, confidence) == 32, "bb_raid_info.confidence offset changed");
static_assert(offsetof(bb_raid_info, member_order) == 40, "bb_raid_info.member_order offset changed");
static_assert(sizeof(bb_raid_info) == 104, "bb_raid_info size changed");
static_assert(offsetof(bb_raid_layout_report, stripe_candidates) == 120,
              "bb_raid_layout_report.stripe_candidates offset changed");
static_assert(sizeof(bb_raid_layout_report) == 248, "bb_raid_layout_report size changed");

static_assert(std::is_trivially_copyable<bb_recover_options>::value &&
              std::is_standard_layout<bb_recover_options>::value,
              "bb_recover_options ABI safety");
static_assert(sizeof(bb_recover_options) == 12, "bb_recover_options size changed");

static_assert(std::is_trivially_copyable<bb_file_filter>::value &&
              std::is_standard_layout<bb_file_filter>::value,
              "bb_file_filter ABI safety");
static_assert(offsetof(bb_file_filter, include_duplicates) == 4, "bb_file_filter.include_duplicates offset changed");
static_assert(offsetof(bb_file_filter, folder_prefix) == 64, "bb_file_filter.folder_prefix offset changed");
static_assert(offsetof(bb_file_filter, extensions) == 72, "bb_file_filter.extensions offset changed");
static_assert(sizeof(bb_file_filter) == 80, "bb_file_filter size changed");

static_assert(std::is_trivially_copyable<bb_folder_entry>::value &&
              std::is_standard_layout<bb_folder_entry>::value,
              "bb_folder_entry ABI safety");
static_assert(offsetof(bb_folder_entry, file_count) == 512, "bb_folder_entry.file_count offset changed");
static_assert(sizeof(bb_folder_entry) == 528, "bb_folder_entry size changed");

static_assert(std::is_trivially_copyable<bb_timeline_event>::value &&
              std::is_standard_layout<bb_timeline_event>::value,
              "bb_timeline_event ABI safety");
static_assert(offsetof(bb_timeline_event, action) == 16, "bb_timeline_event.action offset changed");
static_assert(offsetof(bb_timeline_event, filename) == 48, "bb_timeline_event.filename offset changed");
static_assert(sizeof(bb_timeline_event) == 432, "bb_timeline_event size changed");

static_assert(std::is_trivially_copyable<bb_file_entry_ex>::value &&
              std::is_standard_layout<bb_file_entry_ex>::value,
              "bb_file_entry_ex ABI safety");
static_assert(sizeof(bb_file_entry_ex) == 1456, "bb_file_entry_ex size changed");

static_assert(std::is_trivially_copyable<bb_category_counts>::value &&
              std::is_standard_layout<bb_category_counts>::value,
              "bb_category_counts ABI safety");
static_assert(sizeof(bb_category_counts) == 80, "bb_category_counts size changed");

static_assert(std::is_trivially_copyable<bb_scan_options_ex>::value &&
              std::is_standard_layout<bb_scan_options_ex>::value,
              "bb_scan_options_ex ABI safety");
static_assert(sizeof(bb_scan_options_ex) == 56, "bb_scan_options_ex size changed");
static_assert(BB_IMAGE_RAW == 0 && BB_IMAGE_EWF == 1, "bb_image_format values changed");
static_assert(BB_IMAGE_RUNNING == 0 && BB_IMAGE_COMPLETE == 1 && BB_IMAGE_STOPPED == 2 && BB_IMAGE_FAILED == 3,
              "bb_image_state values changed");
static_assert(sizeof(bb_audit_result) == 140, "bb_audit_result size changed");
static_assert(offsetof(bb_audit_result, detail) == 12, "bb_audit_result.detail offset changed");

static_assert(offsetof(bb_partition_info, type) == 4, "bb_partition_info.type offset changed");
static_assert(offsetof(bb_partition_info, start_sector) == 72, "bb_partition_info.start_sector offset changed");
static_assert(offsetof(bb_partition_info, label) == 88, "bb_partition_info.label offset changed");
static_assert(sizeof(bb_partition_info) == 224, "bb_partition_info size changed");

static_assert(offsetof(bb_drive_health_info, model) == 4, "bb_drive_health_info.model offset changed");
static_assert(offsetof(bb_drive_health_info, health) == 132, "bb_drive_health_info.health offset changed");
static_assert(offsetof(bb_drive_health_info, percentage_used) == 172, "bb_drive_health_info.percentage_used offset changed");
static_assert(offsetof(bb_drive_health_info, verdict) == 176, "bb_drive_health_info.verdict offset changed");
static_assert(offsetof(bb_drive_health_info, unsafe_shutdowns) == 192, "bb_drive_health_info.unsafe_shutdowns offset changed");
static_assert(offsetof(bb_drive_health_info, attribute_count) == 216, "bb_drive_health_info.attribute_count offset changed");
static_assert(offsetof(bb_drive_health_info, attributes) == 224, "bb_drive_health_info.attributes offset changed");
static_assert(sizeof(bb_drive_health_info) == 2624, "bb_drive_health_info size changed");
static_assert(BB_SMART_MAX_ATTRIBUTES == 30, "BB_SMART_MAX_ATTRIBUTES value changed");
static_assert(sizeof(bb_drive_health_verdict) == sizeof(int), "bb_drive_health_verdict representation changed");
static_assert(BB_DRIVE_HEALTH_UNKNOWN == 0 && BB_DRIVE_HEALTH_OK == 1 &&
              BB_DRIVE_HEALTH_WARNING == 2 && BB_DRIVE_HEALTH_FAILING == 3,
              "bb_drive_health_verdict values changed");
static_assert(offsetof(bb_smart_attribute_info, flags) == 4, "bb_smart_attribute_info.flags offset changed");
static_assert(offsetof(bb_smart_attribute_info, raw_value) == 8, "bb_smart_attribute_info.raw_value offset changed");
static_assert(offsetof(bb_smart_attribute_info, name) == 16, "bb_smart_attribute_info.name offset changed");
static_assert(sizeof(bb_smart_attribute_info) == 80, "bb_smart_attribute_info size changed");
static_assert(std::is_trivially_copyable<bb_smart_attribute_info>::value &&
              std::is_standard_layout<bb_smart_attribute_info>::value,
              "bb_smart_attribute_info ABI safety");
static_assert(std::is_trivially_copyable<bb_drive_health_info>::value &&
              std::is_standard_layout<bb_drive_health_info>::value,
              "bb_drive_health_info ABI safety");

static_assert(sizeof(bb_file_entry) > 0, "bb_content_match_cb entry type missing");
static_assert(sizeof(bb_continue_cb) == sizeof(void*), "bb_continue_cb must be a plain function pointer");

static_assert(std::is_trivially_copyable<bb_case_info>::value &&
              std::is_standard_layout<bb_case_info>::value,
              "bb_case_info ABI safety");
static_assert(offsetof(bb_case_info, investigator) == 128, "bb_case_info.investigator offset changed");
static_assert(offsetof(bb_case_info, agency) == 256, "bb_case_info.agency offset changed");
static_assert(offsetof(bb_case_info, notes) == 384, "bb_case_info.notes offset changed");
static_assert(sizeof(bb_case_info) == 1408, "bb_case_info size changed");

static_assert(std::is_trivially_copyable<bb_image_options_v2>::value &&
              std::is_standard_layout<bb_image_options_v2>::value,
              "bb_image_options_v2 ABI safety");
static_assert(offsetof(bb_image_options_v2, mapfile_path) == 20, "bb_image_options_v2.mapfile_path offset changed");
static_assert(sizeof(bb_image_options_v2) == 1044, "bb_image_options_v2 size changed");

static_assert(std::is_trivially_copyable<bb_image_options_v3>::value &&
              std::is_standard_layout<bb_image_options_v3>::value,
              "bb_image_options_v3 ABI safety");
static_assert(offsetof(bb_image_options_v3, split_size_bytes) == 32, "bb_image_options_v3.split_size_bytes offset changed");
static_assert(offsetof(bb_image_options_v3, mapfile_path) == 40, "bb_image_options_v3.mapfile_path offset changed");
static_assert(offsetof(bb_image_options_v3, case_number) == 1064, "bb_image_options_v3.case_number offset changed");
static_assert(offsetof(bb_image_options_v3, notes) == 1448, "bb_image_options_v3.notes offset changed");
static_assert(sizeof(bb_image_options_v3) == 1960, "bb_image_options_v3 size changed");
