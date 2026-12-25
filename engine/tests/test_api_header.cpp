// Compile-time contract test for the public C facade consumed by the Qt shell.
// Signatures are checked in unevaluated contexts and do not create link-time
// references.
extern "C" {
#include "byteback_api.h"
}

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <utility>

#define BB_ASSERT_C_ABI_STRUCT(T)                                               \
    static_assert(std::is_trivially_copyable<T>::value,                         \
                  #T " must be trivially copyable for C ABI safety");           \
    static_assert(std::is_standard_layout<T>::value,                            \
                  #T " must be standard-layout for C ABI safety")

BB_ASSERT_C_ABI_STRUCT(bb_drive_info);
BB_ASSERT_C_ABI_STRUCT(bb_scan_options);
BB_ASSERT_C_ABI_STRUCT(bb_scan_options_ex);
BB_ASSERT_C_ABI_STRUCT(bb_scan_progress);
BB_ASSERT_C_ABI_STRUCT(bb_file_entry);
BB_ASSERT_C_ABI_STRUCT(bb_recover_options);
BB_ASSERT_C_ABI_STRUCT(bb_recover_result);
BB_ASSERT_C_ABI_STRUCT(bb_file_filter);
BB_ASSERT_C_ABI_STRUCT(bb_file_entry_ex);
BB_ASSERT_C_ABI_STRUCT(bb_category_counts);
BB_ASSERT_C_ABI_STRUCT(bb_folder_entry);
BB_ASSERT_C_ABI_STRUCT(bb_timeline_event);
BB_ASSERT_C_ABI_STRUCT(bb_partition_info);
BB_ASSERT_C_ABI_STRUCT(bb_image_options_v2);
BB_ASSERT_C_ABI_STRUCT(bb_image_options_v3);
BB_ASSERT_C_ABI_STRUCT(bb_smart_attribute_info);
BB_ASSERT_C_ABI_STRUCT(bb_drive_health_info);
BB_ASSERT_C_ABI_STRUCT(bb_trim_probe_info);
BB_ASSERT_C_ABI_STRUCT(bb_raid_info);
BB_ASSERT_C_ABI_STRUCT(bb_raid_layout_report);
BB_ASSERT_C_ABI_STRUCT(bb_preview_info);
BB_ASSERT_C_ABI_STRUCT(bb_case_info);
BB_ASSERT_C_ABI_STRUCT(bb_audit_result);
BB_ASSERT_C_ABI_STRUCT(bb_vss_snapshot_info);

#undef BB_ASSERT_C_ABI_STRUCT

#define BB_ASSERT_MEMBER_TYPE(type, member, expected) \
    static_assert(std::is_same<decltype(std::declval<type>().member), expected>::value, \
                  #type "." #member " type mismatch")

BB_ASSERT_MEMBER_TYPE(bb_drive_info, id, char[256]);
BB_ASSERT_MEMBER_TYPE(bb_drive_info, label, char[256]);
BB_ASSERT_MEMBER_TYPE(bb_drive_info, size_bytes, uint64_t);
BB_ASSERT_MEMBER_TYPE(bb_drive_info, is_removable, int);
BB_ASSERT_MEMBER_TYPE(bb_drive_info, is_system, int);
BB_ASSERT_MEMBER_TYPE(bb_drive_info, is_ssd, int);

BB_ASSERT_MEMBER_TYPE(bb_scan_options, source_id, const char*);
BB_ASSERT_MEMBER_TYPE(bb_scan_options, deep, int);
BB_ASSERT_MEMBER_TYPE(bb_scan_options, db_path, const char*);
BB_ASSERT_MEMBER_TYPE(bb_scan_options, unlock_kind, int);
BB_ASSERT_MEMBER_TYPE(bb_scan_options, unlock_secret, const char*);

BB_ASSERT_MEMBER_TYPE(bb_scan_progress, bytes_scanned, uint64_t);
BB_ASSERT_MEMBER_TYPE(bb_scan_progress, bytes_total, uint64_t);
BB_ASSERT_MEMBER_TYPE(bb_scan_progress, files_found, uint32_t);

BB_ASSERT_MEMBER_TYPE(bb_file_entry, file_id, uint64_t);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, path, char[1024]);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, name, char[256]);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, size_bytes, uint64_t);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, confidence_tier, int);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, type_tag, uint32_t);

BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, valid, int);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, is_ssd, int);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, trim_supported, int);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, drat, int);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, dzat, int);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, nvme_dlfeat, int);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, verdict, bb_trim_verdict);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, sampled_blocks, uint32_t);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, zero_blocks, uint32_t);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, ff_blocks, uint32_t);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, nonzero_data_blocks, uint32_t);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, elapsed_ms, uint32_t);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, zero_ratio, double);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, mean_entropy, double);
BB_ASSERT_MEMBER_TYPE(bb_trim_probe_info, summary, char[256]);

#undef BB_ASSERT_MEMBER_TYPE

static_assert(std::is_same<bb_drive_cb, void (*)(const bb_drive_info*, void*)>::value,
              "bb_drive_cb signature mismatch");
static_assert(std::is_same<bb_progress_cb, void (*)(const bb_scan_progress*, void*)>::value,
              "bb_progress_cb signature mismatch");
static_assert(std::is_same<bb_result_cb, void (*)(const bb_file_entry*, uint32_t, void*)>::value,
              "bb_result_cb signature mismatch");
static_assert(std::is_same<bb_recover_progress_cb, void (*)(uint32_t, uint32_t, void*)>::value,
              "bb_recover_progress_cb signature mismatch");
static_assert(std::is_same<bb_scan_event_cb, void (*)(bb_scan_event_kind, const char*, void*)>::value,
              "bb_scan_event_cb signature mismatch");
static_assert(std::is_same<bb_recover_result_cb, void (*)(const bb_recover_result*, void*)>::value,
              "bb_recover_result_cb signature mismatch");
static_assert(std::is_same<bb_content_match_cb, void (*)(const bb_file_entry*, void*)>::value,
              "bb_content_match_cb signature mismatch");
static_assert(std::is_same<bb_partition_cb, void (*)(const bb_partition_info*, void*)>::value,
              "bb_partition_cb signature mismatch");
static_assert(std::is_same<bb_continue_cb, int (*)(uint64_t, uint64_t, void*)>::value,
              "bb_continue_cb signature mismatch");
static_assert(std::is_same<bb_image_progress_cb, void (*)(uint64_t, uint64_t, void*)>::value,
              "bb_image_progress_cb signature mismatch");

static_assert(offsetof(bb_drive_info, id) == 0, "bb_drive_info.id offset changed");
static_assert(offsetof(bb_drive_info, label) == 256, "bb_drive_info.label offset changed");
static_assert(offsetof(bb_drive_info, size_bytes) == 512, "bb_drive_info.size_bytes offset changed");
static_assert(offsetof(bb_drive_info, is_removable) == 520, "bb_drive_info.is_removable offset changed");
static_assert(offsetof(bb_drive_info, is_system) == 524, "bb_drive_info.is_system offset changed");
static_assert(offsetof(bb_drive_info, is_ssd) == 528, "bb_drive_info.is_ssd offset changed");
static_assert(sizeof(bb_drive_info) == 536, "bb_drive_info size changed");

static_assert(offsetof(bb_file_entry, file_id) == 0, "bb_file_entry.file_id offset changed");
static_assert(offsetof(bb_file_entry, path) == 8, "bb_file_entry.path offset changed");
static_assert(offsetof(bb_file_entry, name) == 1032, "bb_file_entry.name offset changed");
static_assert(offsetof(bb_file_entry, size_bytes) == 1288, "bb_file_entry.size_bytes offset changed");
static_assert(offsetof(bb_file_entry, confidence_tier) == 1296, "bb_file_entry.confidence_tier offset changed");
static_assert(offsetof(bb_file_entry, type_tag) == 1300, "bb_file_entry.type_tag offset changed");
static_assert(sizeof(bb_file_entry) == 1304, "bb_file_entry size changed");

namespace {

// Drive enumeration & remote probe
using bb_list_drives_fn = int (*)(bb_drive_cb, void*);
using bb_remote_probe_fn = int (*)(const char*, int, const char*, bb_drive_cb, void*);

// Scan lifecycle
using bb_scan_create_fn = bb_scan_session* (*)(const bb_scan_options*);
using bb_scan_create_ex_fn = bb_scan_session* (*)(const bb_scan_options_ex*);
using bb_scan_open_fn = bb_scan_session* (*)(const char*, const char*, bb_progress_cb, bb_result_cb,
                                             bb_scan_event_cb, void*, int*);
using bb_scan_open_ex_fn = bb_scan_session* (*)(const char*, const char*, int, const char*,
                                                bb_progress_cb, bb_result_cb, bb_scan_event_cb,
                                                void*, int*, double*);
using bb_scan_start_fn = int (*)(bb_scan_session*, bb_progress_cb, bb_result_cb, bb_scan_event_cb, void*);
using bb_scan_cancel_fn = int (*)(bb_scan_session*);
using bb_scan_pause_fn = int (*)(bb_scan_session*);
using bb_scan_resume_fn = int (*)(bb_scan_session*);
using bb_scan_destroy_fn = void (*)(bb_scan_session*);

// Recovery
using bb_recover_files_fn = int (*)(bb_scan_session*, const uint64_t*, uint32_t,
                                    const char*, bb_recover_progress_cb, bb_recover_result_cb, void*);
using bb_recover_files_ex_fn = int (*)(bb_scan_session*, const uint64_t*, uint32_t,
                                       const char*, const bb_recover_options*,
                                       bb_recover_progress_cb, bb_recover_result_cb, void*);
using bb_recover_cancel_fn = void (*)(bb_scan_session*);
using bb_recover_file_hashes_fn = int (*)(bb_scan_session*, uint64_t, char*, size_t, char*, size_t);

// Query, filtering, folders, timeline, bad sectors, content search
using bb_query_files_fn = int (*)(bb_scan_session*, uint64_t, uint32_t, bb_file_entry*, uint32_t*, uint32_t*);
using bb_query_files_ex_fn = int (*)(bb_scan_session*, const bb_file_filter*, uint32_t, uint32_t,
                                     bb_file_entry_ex*, uint32_t*, uint32_t*);
using bb_count_files_ex_fn = int (*)(bb_scan_session*, const bb_file_filter*, uint64_t*, uint32_t*);
using bb_query_category_counts_fn = int (*)(bb_scan_session*, bb_category_counts*, uint32_t*);
using bb_query_file_ids_ex_fn = int (*)(bb_scan_session*, const bb_file_filter*, uint64_t*, uint32_t,
                                        uint32_t*, uint32_t*);
using bb_query_selected_bytes_fn = int (*)(bb_scan_session*, const uint64_t*, uint32_t, uint64_t*, uint32_t*);
using bb_check_dest_space_fn = int (*)(const char*, uint64_t*);
using bb_query_folders_fn = int (*)(bb_scan_session*, bb_folder_entry*, uint32_t, uint32_t*, uint32_t*);
using bb_query_timeline_fn = int (*)(bb_scan_session*, uint32_t, uint32_t, bb_timeline_event*, uint32_t*);
using bb_scan_bad_sectors_fn = int (*)(bb_scan_session*, uint64_t*, uint64_t*, uint32_t, uint32_t*);
using bb_content_search_fn = int (*)(bb_scan_session*, const char*, int, bb_continue_cb,
                                     bb_content_match_cb, void*);

// Partitions & imaging
using bb_list_partitions_fn = int (*)(const char*, bb_partition_cb, void*);
using bb_find_lost_partitions_fn = int (*)(const char*, uint32_t, bb_continue_cb, bb_partition_cb, void*);
using bb_image_start_fn = bb_image_job* (*)(const char*, const char*, int, bb_image_progress_cb, void*);
using bb_image_start_ex_fn = bb_image_job* (*)(const char*, const char*, int, int, bb_image_progress_cb, void*);
using bb_image_stop_fn = void (*)(bb_image_job*);
using bb_image_state_fn = int (*)(const bb_image_job*);
using bb_image_md5_fn = int (*)(const bb_image_job*, char*, size_t);
using bb_image_sha256_fn = int (*)(const bb_image_job*, char*, size_t);
using bb_image_bad_sectors_fn = uint64_t (*)(const bb_image_job*);
using bb_image_destroy_fn = void (*)(bb_image_job*);
using bb_image_start_v2_fn = bb_image_job* (*)(const char*, const char*, const bb_image_options_v2*,
                                               bb_image_progress_cb, void*);
using bb_image_start_v3_fn = bb_image_job* (*)(const char*, const char*, const bb_image_options_v3*,
                                               bb_image_progress_cb, void*);
using bb_image_map_summary_fn = int (*)(bb_image_job*, uint8_t*, uint32_t, char*, size_t,
                                        uint64_t*, uint64_t*, uint64_t*);
using bb_ewf_verify_fn = int (*)(const char*, char*, size_t, int*);

// SMART, TRIM probe, RAID, encryption
using bb_drive_health_fn = int (*)(const char*, bb_drive_health_info*);
using bb_probe_trim_status_fn = int (*)(const char*, bb_trim_probe_info*);
using bb_raid_detect_fn = int (*)(const char* const*, int, bb_raid_info*);
using bb_raid_detect_ex_fn = int (*)(const char* const*, int, bb_raid_layout_report*);
using bb_raid_preview_candidate_fn = int (*)(const char* const*, int, int, uint64_t, uint64_t, int,
                                             const int*, uint64_t, uint32_t, uint8_t*, uint32_t*, int*);
using bb_detect_encryption_fn = int (*)(const char*);
using bb_detect_encryption_at_fn = int (*)(const char*, uint64_t);

// Preview, raw read, hex & entropy
using bb_read_preview_fn = int (*)(bb_scan_session*, uint64_t, uint8_t*, uint32_t, bb_preview_info*);
using bb_read_prefix_fn = int (*)(bb_scan_session*, uint64_t, uint8_t*, uint32_t);
using bb_read_file_range_fn = int (*)(bb_scan_session*, uint64_t, uint64_t, uint32_t, uint8_t*, uint32_t*);
using bb_read_source_range_fn = int (*)(const char*, uint64_t, uint32_t, uint8_t*, uint32_t*);
using bb_hex_search_source_fn = int (*)(const char*, const uint8_t*, uint32_t, uint64_t*, uint32_t, uint32_t*);
using bb_calc_entropy_fn = double (*)(const uint8_t*, uint32_t);
using bb_hex_decode_template_fn = int (*)(const uint8_t*, uint32_t, const char*, char*, uint32_t);

// Case metadata, audit, signatures, media repair, VSS, EFS, NSRL
using bb_case_info_get_fn = int (*)(bb_scan_session*, bb_case_info*);
using bb_case_info_set_fn = int (*)(bb_scan_session*, const bb_case_info*);
using bb_audit_verify_fn = int (*)(bb_scan_session*, bb_audit_result*);
using bb_set_resource_dir_fn = int (*)(const char*);
using bb_set_signature_overlay_fn = int (*)(const char*);
using bb_signature_stats_fn = int (*)(uint32_t*, uint32_t*, uint32_t*);
using bb_repair_media_file_fn = int (*)(const char*, const char*, const char*, char*, size_t);
using bb_list_vss_snapshots_fn = int (*)(const char*, bb_vss_snapshot_info*, uint32_t, uint32_t*);
using bb_set_efs_pfx_fn = int (*)(const char*, const char*);
using bb_set_nsrl_db_fn = int (*)(const char*, uint64_t*);
using bb_nsrl_check_md5_fn = int (*)(const char*);
using bb_scan_set_hide_known_os_fn = int (*)(bb_scan_session*, int);

// Runtime imaging, thermal guard, I/O error policy, partition/hex patching, cloning, Phase S forensics
using bb_scan_set_runtime_image_fn = int (*)(bb_scan_session*, const char*);
using bb_scan_set_thermal_limit_fn = int (*)(bb_scan_session*, int);
using bb_set_io_error_policy_fn = int (*)(const uint32_t*, uint32_t, int);
using bb_repair_partition_table_preview_fn = int (*)(const char*, char*, size_t);
using bb_apply_partition_table_repair_fn = int (*)(const char*, const char*, const char*);
using bb_restore_partition_table_undo_fn = int (*)(const char*, const char*);
using bb_apply_sector_patch_fn = int (*)(const char*, uint64_t, const uint8_t*, uint32_t, const char*);
using bb_restore_sector_patch_undo_fn = int (*)(const char*, const char*);
using bb_clone_disk_raw_fn = bb_image_job* (*)(const char*, const char*, int, bb_image_progress_cb, void*);
using bb_extract_mobile_artifacts_fn = int (*)(const char*, char*, size_t);
using bb_find_duplicates_fn = int (*)(const char*, char*, size_t);
using bb_analyze_folder_space_fn = int (*)(const char*, char*, size_t);
using bb_patch_hex_template_field_fn = int (*)(const char*, uint64_t, const char*, const char*,
                                               const char*, const char*);

// Error reporting
using bb_last_error_fn = const char* (*)(void);

#define BB_ASSERT_EXACT_SIGNATURE(api, fn_type)                                              \
    static_assert(std::is_same<decltype(&api), fn_type>::value, #api " signature mismatch"); \
    static_assert(std::is_same<decltype(std::declval<fn_type&>() = api), fn_type&>::value,   \
                  #api " is not assignable to its exact function pointer type")

BB_ASSERT_EXACT_SIGNATURE(bb_list_drives, bb_list_drives_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_list_mobile_sources, bb_list_drives_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_remote_probe, bb_remote_probe_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_create, bb_scan_create_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_create_ex, bb_scan_create_ex_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_open, bb_scan_open_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_open_ex, bb_scan_open_ex_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_start, bb_scan_start_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_cancel, bb_scan_cancel_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_pause, bb_scan_pause_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_resume, bb_scan_resume_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_destroy, bb_scan_destroy_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_recover_files, bb_recover_files_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_recover_files_ex, bb_recover_files_ex_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_recover_cancel, bb_recover_cancel_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_recover_file_hashes, bb_recover_file_hashes_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_query_files, bb_query_files_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_query_files_ex, bb_query_files_ex_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_count_files_ex, bb_count_files_ex_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_query_category_counts, bb_query_category_counts_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_query_file_ids_ex, bb_query_file_ids_ex_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_query_selected_bytes, bb_query_selected_bytes_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_check_dest_space, bb_check_dest_space_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_query_folders, bb_query_folders_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_query_timeline, bb_query_timeline_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_bad_sectors, bb_scan_bad_sectors_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_content_search, bb_content_search_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_list_partitions, bb_list_partitions_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_find_lost_partitions, bb_find_lost_partitions_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_start, bb_image_start_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_start_ex, bb_image_start_ex_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_stop, bb_image_stop_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_state, bb_image_state_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_md5, bb_image_md5_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_sha256, bb_image_sha256_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_bad_sectors, bb_image_bad_sectors_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_destroy, bb_image_destroy_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_start_v2, bb_image_start_v2_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_start_v3, bb_image_start_v3_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_map_summary, bb_image_map_summary_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_ewf_verify, bb_ewf_verify_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_drive_health, bb_drive_health_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_probe_trim_status, bb_probe_trim_status_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_raid_detect, bb_raid_detect_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_raid_detect_ex, bb_raid_detect_ex_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_raid_preview_candidate, bb_raid_preview_candidate_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_detect_encryption, bb_detect_encryption_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_detect_encryption_at, bb_detect_encryption_at_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_read_preview, bb_read_preview_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_read_prefix, bb_read_prefix_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_read_file_range, bb_read_file_range_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_read_source_range, bb_read_source_range_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_hex_search_source, bb_hex_search_source_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_calc_entropy, bb_calc_entropy_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_hex_decode_template, bb_hex_decode_template_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_case_info_get, bb_case_info_get_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_case_info_set, bb_case_info_set_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_audit_verify, bb_audit_verify_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_set_resource_dir, bb_set_resource_dir_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_set_signature_overlay, bb_set_signature_overlay_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_signature_stats, bb_signature_stats_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_repair_media_file, bb_repair_media_file_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_list_vss_snapshots, bb_list_vss_snapshots_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_set_efs_pfx, bb_set_efs_pfx_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_set_nsrl_db, bb_set_nsrl_db_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_nsrl_check_md5, bb_nsrl_check_md5_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_set_hide_known_os, bb_scan_set_hide_known_os_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_set_runtime_image, bb_scan_set_runtime_image_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_set_thermal_limit, bb_scan_set_thermal_limit_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_set_io_error_policy, bb_set_io_error_policy_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_repair_partition_table_preview, bb_repair_partition_table_preview_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_apply_partition_table_repair, bb_apply_partition_table_repair_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_restore_partition_table_undo, bb_restore_partition_table_undo_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_apply_sector_patch, bb_apply_sector_patch_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_restore_sector_patch_undo, bb_restore_sector_patch_undo_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_clone_disk_raw, bb_clone_disk_raw_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_extract_mobile_artifacts, bb_extract_mobile_artifacts_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_find_duplicates, bb_find_duplicates_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_analyze_folder_space, bb_analyze_folder_space_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_patch_hex_template_field, bb_patch_hex_template_field_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_last_error, bb_last_error_fn);

#undef BB_ASSERT_EXACT_SIGNATURE

} // namespace

TEST(ApiHeader, CompileTimeContractIsAvailableAtRuntime) {
    EXPECT_TRUE(std::is_trivially_copyable<bb_drive_info>::value);
    EXPECT_TRUE(std::is_trivially_copyable<bb_file_entry>::value);
}

TEST(ApiLayoutPins, PublicStructsAndEnumsMatchPinnedLayout) {
    // Runtime mirror of the compile-time pins in
    // engine/src/api/api_layout_pins.cpp: if any of these drifts, the C ABI
    // the Qt shell binds against has changed and the static_asserts there
    // must be revisited deliberately — never adjusted casually.
    EXPECT_EQ(sizeof(bb_drive_info), 536u);
    EXPECT_EQ(offsetof(bb_drive_info, id), 0u);
    EXPECT_EQ(offsetof(bb_drive_info, label), 256u);
    EXPECT_EQ(offsetof(bb_drive_info, size_bytes), 512u);
    EXPECT_EQ(offsetof(bb_drive_info, is_removable), 520u);
    EXPECT_EQ(offsetof(bb_drive_info, is_system), 524u);
    EXPECT_EQ(offsetof(bb_drive_info, is_ssd), 528u);

    EXPECT_EQ(sizeof(bb_scan_options), 40u);
    EXPECT_EQ(offsetof(bb_scan_options, source_id), 0u);
    EXPECT_EQ(offsetof(bb_scan_options, deep), 8u);
    EXPECT_EQ(offsetof(bb_scan_options, db_path), 16u);
    EXPECT_EQ(offsetof(bb_scan_options, unlock_kind), 24u);
    EXPECT_EQ(offsetof(bb_scan_options, unlock_secret), 32u);

    EXPECT_EQ(sizeof(bb_scan_options_ex), 56u);
    EXPECT_EQ(offsetof(bb_scan_options_ex, base), 0u);
    EXPECT_EQ(offsetof(bb_scan_options_ex, partition_start_sector), 40u);
    EXPECT_EQ(offsetof(bb_scan_options_ex, partition_size_sectors), 48u);

    EXPECT_EQ(sizeof(bb_scan_progress), 24u);
    EXPECT_EQ(offsetof(bb_scan_progress, bytes_scanned), 0u);
    EXPECT_EQ(offsetof(bb_scan_progress, bytes_total), 8u);
    EXPECT_EQ(offsetof(bb_scan_progress, files_found), 16u);

    EXPECT_EQ(sizeof(bb_file_entry), 1304u);
    EXPECT_EQ(offsetof(bb_file_entry, file_id), 0u);
    EXPECT_EQ(offsetof(bb_file_entry, path), 8u);
    EXPECT_EQ(offsetof(bb_file_entry, name), 1032u);
    EXPECT_EQ(offsetof(bb_file_entry, size_bytes), 1288u);
    EXPECT_EQ(offsetof(bb_file_entry, confidence_tier), 1296u);
    EXPECT_EQ(offsetof(bb_file_entry, type_tag), 1300u);

    EXPECT_EQ(sizeof(bb_recover_options), 12u);
    EXPECT_EQ(offsetof(bb_recover_options, preserve_structure), 0u);
    EXPECT_EQ(offsetof(bb_recover_options, conflict_policy), 4u);
    EXPECT_EQ(offsetof(bb_recover_options, repair_corrupted_media), 8u);

    EXPECT_EQ(sizeof(bb_recover_result), 1296u);
    EXPECT_EQ(offsetof(bb_recover_result, file_id), 0u);
    EXPECT_EQ(offsetof(bb_recover_result, status), 8u);
    EXPECT_EQ(offsetof(bb_recover_result, path), 12u);
    EXPECT_EQ(offsetof(bb_recover_result, error), 1036u);
    EXPECT_EQ(offsetof(bb_recover_result, repaired), 1292u);

    EXPECT_EQ(sizeof(bb_file_filter), 80u);
    EXPECT_EQ(offsetof(bb_file_filter, status), 0u);
    EXPECT_EQ(offsetof(bb_file_filter, include_duplicates), 4u);
    EXPECT_EQ(offsetof(bb_file_filter, category), 8u);
    EXPECT_EQ(offsetof(bb_file_filter, query), 16u);
    EXPECT_EQ(offsetof(bb_file_filter, order_by), 24u);
    EXPECT_EQ(offsetof(bb_file_filter, size_min), 32u);
    EXPECT_EQ(offsetof(bb_file_filter, size_max), 40u);
    EXPECT_EQ(offsetof(bb_file_filter, date_from), 48u);
    EXPECT_EQ(offsetof(bb_file_filter, date_to), 56u);
    EXPECT_EQ(offsetof(bb_file_filter, folder_prefix), 64u);
    EXPECT_EQ(offsetof(bb_file_filter, extensions), 72u);

    EXPECT_EQ(sizeof(bb_file_entry_ex), 1456u);
    EXPECT_EQ(offsetof(bb_file_entry_ex, base), 0u);
    EXPECT_EQ(offsetof(bb_file_entry_ex, category), 1304u);
    EXPECT_EQ(offsetof(bb_file_entry_ex, extension), 1336u);
    EXPECT_EQ(offsetof(bb_file_entry_ex, source), 1368u);
    EXPECT_EQ(offsetof(bb_file_entry_ex, status), 1432u);
    EXPECT_EQ(offsetof(bb_file_entry_ex, confidence), 1436u);
    EXPECT_EQ(offsetof(bb_file_entry_ex, created_at), 1440u);
    EXPECT_EQ(offsetof(bb_file_entry_ex, modified_at), 1448u);

    EXPECT_EQ(sizeof(bb_category_counts), 80u);
    EXPECT_EQ(offsetof(bb_category_counts, total), 0u);
    EXPECT_EQ(offsetof(bb_category_counts, image), 8u);
    EXPECT_EQ(offsetof(bb_category_counts, document), 16u);
    EXPECT_EQ(offsetof(bb_category_counts, video), 24u);
    EXPECT_EQ(offsetof(bb_category_counts, audio), 32u);
    EXPECT_EQ(offsetof(bb_category_counts, archive), 40u);
    EXPECT_EQ(offsetof(bb_category_counts, other), 48u);
    EXPECT_EQ(offsetof(bb_category_counts, deleted_count), 56u);
    EXPECT_EQ(offsetof(bb_category_counts, existing_count), 64u);
    EXPECT_EQ(offsetof(bb_category_counts, reconstructed_count), 72u);

    EXPECT_EQ(sizeof(bb_folder_entry), 528u);
    EXPECT_EQ(offsetof(bb_folder_entry, path), 0u);
    EXPECT_EQ(offsetof(bb_folder_entry, file_count), 512u);
    EXPECT_EQ(offsetof(bb_folder_entry, total_bytes), 520u);

    EXPECT_EQ(sizeof(bb_timeline_event), 432u);
    EXPECT_EQ(offsetof(bb_timeline_event, timestamp), 0u);
    EXPECT_EQ(offsetof(bb_timeline_event, file_ref), 8u);
    EXPECT_EQ(offsetof(bb_timeline_event, action), 16u);
    EXPECT_EQ(offsetof(bb_timeline_event, filename), 48u);
    EXPECT_EQ(offsetof(bb_timeline_event, reason), 304u);

    EXPECT_EQ(sizeof(bb_partition_info), 224u);
    EXPECT_EQ(offsetof(bb_partition_info, index), 0u);
    EXPECT_EQ(offsetof(bb_partition_info, type), 4u);
    EXPECT_EQ(offsetof(bb_partition_info, start_sector), 72u);
    EXPECT_EQ(offsetof(bb_partition_info, size_sectors), 80u);
    EXPECT_EQ(offsetof(bb_partition_info, label), 88u);
    EXPECT_EQ(offsetof(bb_partition_info, is_active), 216u);

    EXPECT_EQ(sizeof(bb_image_options_v2), 1044u);
    EXPECT_EQ(offsetof(bb_image_options_v2, format), 0u);
    EXPECT_EQ(offsetof(bb_image_options_v2, allow_resume), 4u);
    EXPECT_EQ(offsetof(bb_image_options_v2, reverse_pass), 8u);
    EXPECT_EQ(offsetof(bb_image_options_v2, max_retries), 12u);
    EXPECT_EQ(offsetof(bb_image_options_v2, read_timeout_ms), 16u);
    EXPECT_EQ(offsetof(bb_image_options_v2, mapfile_path), 20u);

    EXPECT_EQ(sizeof(bb_image_options_v3), 1960u);
    EXPECT_EQ(offsetof(bb_image_options_v3, format), 0u);
    EXPECT_EQ(offsetof(bb_image_options_v3, allow_resume), 4u);
    EXPECT_EQ(offsetof(bb_image_options_v3, use_rescue), 8u);
    EXPECT_EQ(offsetof(bb_image_options_v3, reverse_pass), 12u);
    EXPECT_EQ(offsetof(bb_image_options_v3, max_retries), 16u);
    EXPECT_EQ(offsetof(bb_image_options_v3, read_timeout_ms), 20u);
    EXPECT_EQ(offsetof(bb_image_options_v3, ewf_compression), 24u);
    EXPECT_EQ(offsetof(bb_image_options_v3, reserved), 28u);
    EXPECT_EQ(offsetof(bb_image_options_v3, split_size_bytes), 32u);
    EXPECT_EQ(offsetof(bb_image_options_v3, mapfile_path), 40u);
    EXPECT_EQ(offsetof(bb_image_options_v3, case_number), 1064u);
    EXPECT_EQ(offsetof(bb_image_options_v3, evidence_number), 1192u);
    EXPECT_EQ(offsetof(bb_image_options_v3, examiner), 1320u);
    EXPECT_EQ(offsetof(bb_image_options_v3, notes), 1448u);

    EXPECT_EQ(sizeof(bb_smart_attribute_info), 80u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, id), 0u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, value), 1u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, worst), 2u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, threshold), 3u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, flags), 4u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, is_prefailure), 6u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, reserved), 7u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, raw_value), 8u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, name), 16u);

    EXPECT_EQ(sizeof(bb_drive_health_info), 2624u);
    EXPECT_EQ(offsetof(bb_drive_health_info, valid), 0u);
    EXPECT_EQ(offsetof(bb_drive_health_info, model), 4u);
    EXPECT_EQ(offsetof(bb_drive_health_info, health), 132u);
    EXPECT_EQ(offsetof(bb_drive_health_info, temperature_c), 148u);
    EXPECT_EQ(offsetof(bb_drive_health_info, power_on_hours), 152u);
    EXPECT_EQ(offsetof(bb_drive_health_info, reallocated_sectors), 156u);
    EXPECT_EQ(offsetof(bb_drive_health_info, pending_sectors), 160u);
    EXPECT_EQ(offsetof(bb_drive_health_info, is_ssd), 164u);
    EXPECT_EQ(offsetof(bb_drive_health_info, is_nvme), 168u);
    EXPECT_EQ(offsetof(bb_drive_health_info, percentage_used), 172u);
    EXPECT_EQ(offsetof(bb_drive_health_info, verdict), 176u);
    EXPECT_EQ(offsetof(bb_drive_health_info, available_spare), 180u);
    EXPECT_EQ(offsetof(bb_drive_health_info, available_spare_threshold), 184u);
    EXPECT_EQ(offsetof(bb_drive_health_info, critical_warning), 188u);
    EXPECT_EQ(offsetof(bb_drive_health_info, unsafe_shutdowns), 192u);
    EXPECT_EQ(offsetof(bb_drive_health_info, media_errors), 200u);
    EXPECT_EQ(offsetof(bb_drive_health_info, total_bytes_written), 208u);
    EXPECT_EQ(offsetof(bb_drive_health_info, attribute_count), 216u);
    EXPECT_EQ(offsetof(bb_drive_health_info, reserved), 220u);
    EXPECT_EQ(offsetof(bb_drive_health_info, attributes), 224u);

    EXPECT_EQ(sizeof(bb_trim_probe_info), 320u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, valid), 0u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, is_ssd), 4u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, trim_supported), 8u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, drat), 12u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, dzat), 16u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, nvme_dlfeat), 20u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, verdict), 24u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, sampled_blocks), 28u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, zero_blocks), 32u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, ff_blocks), 36u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, nonzero_data_blocks), 40u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, elapsed_ms), 44u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, zero_ratio), 48u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, mean_entropy), 56u);
    EXPECT_EQ(offsetof(bb_trim_probe_info, summary), 64u);

    EXPECT_EQ(sizeof(bb_raid_info), 104u);
    EXPECT_EQ(offsetof(bb_raid_info, valid), 0u);
    EXPECT_EQ(offsetof(bb_raid_info, level), 4u);
    EXPECT_EQ(offsetof(bb_raid_info, member_count), 8u);
    EXPECT_EQ(offsetof(bb_raid_info, filesystem_confirmed), 12u);
    EXPECT_EQ(offsetof(bb_raid_info, block_bytes), 16u);
    EXPECT_EQ(offsetof(bb_raid_info, data_offset_sectors), 24u);
    EXPECT_EQ(offsetof(bb_raid_info, confidence), 32u);
    EXPECT_EQ(offsetof(bb_raid_info, member_order), 40u);

    EXPECT_EQ(sizeof(bb_raid_layout_report), 248u);
    EXPECT_EQ(offsetof(bb_raid_layout_report, best), 0u);
    EXPECT_EQ(offsetof(bb_raid_layout_report, manual_required), 104u);
    EXPECT_EQ(offsetof(bb_raid_layout_report, algorithm), 108u);
    EXPECT_EQ(offsetof(bb_raid_layout_report, stripe_candidate_count), 112u);
    EXPECT_EQ(offsetof(bb_raid_layout_report, stripe_candidates), 120u);

    EXPECT_EQ(sizeof(bb_preview_info), 324u);
    EXPECT_EQ(offsetof(bb_preview_info, kind), 0u);
    EXPECT_EQ(offsetof(bb_preview_info, mime), 4u);
    EXPECT_EQ(offsetof(bb_preview_info, note), 68u);

    EXPECT_EQ(sizeof(bb_case_info), 1408u);
    EXPECT_EQ(offsetof(bb_case_info, case_number), 0u);
    EXPECT_EQ(offsetof(bb_case_info, investigator), 128u);
    EXPECT_EQ(offsetof(bb_case_info, agency), 256u);
    EXPECT_EQ(offsetof(bb_case_info, notes), 384u);

    EXPECT_EQ(sizeof(bb_audit_result), 140u);
    EXPECT_EQ(offsetof(bb_audit_result, ok), 0u);
    EXPECT_EQ(offsetof(bb_audit_result, entries), 4u);
    EXPECT_EQ(offsetof(bb_audit_result, broken_at), 8u);
    EXPECT_EQ(offsetof(bb_audit_result, detail), 12u);

    EXPECT_EQ(sizeof(bb_vss_snapshot_info), 408u);
    EXPECT_EQ(offsetof(bb_vss_snapshot_info, index), 0u);
    EXPECT_EQ(offsetof(bb_vss_snapshot_info, is_offline_raw), 4u);
    EXPECT_EQ(offsetof(bb_vss_snapshot_info, created_at), 8u);
    EXPECT_EQ(offsetof(bb_vss_snapshot_info, size_bytes), 16u);
    EXPECT_EQ(offsetof(bb_vss_snapshot_info, id), 24u);
    EXPECT_EQ(offsetof(bb_vss_snapshot_info, device_path), 152u);

    EXPECT_EQ(static_cast<int>(BB_SCAN_EVENT_COMPLETED), 1);
    EXPECT_EQ(static_cast<int>(BB_SCAN_EVENT_STOPPED), 2);
    EXPECT_EQ(static_cast<int>(BB_SCAN_EVENT_FAILED), 3);
    EXPECT_EQ(static_cast<int>(BB_SCAN_EVENT_PAUSED), 4);
    EXPECT_EQ(static_cast<int>(BB_SCAN_EVENT_RESET), 5);

    EXPECT_EQ(static_cast<int>(BB_RECOVER_OK), 0);
    EXPECT_EQ(static_cast<int>(BB_RECOVER_SOURCE_GONE), 1);
    EXPECT_EQ(static_cast<int>(BB_RECOVER_WRITE_FAILED), 2);
    EXPECT_EQ(static_cast<int>(BB_RECOVER_ABORTED), 3);
    EXPECT_EQ(static_cast<int>(BB_RECOVER_SKIPPED), 4);

    EXPECT_EQ(static_cast<int>(BB_CONFLICT_RENAME), 0);
    EXPECT_EQ(static_cast<int>(BB_CONFLICT_SKIP), 1);
    EXPECT_EQ(static_cast<int>(BB_CONFLICT_OVERWRITE), 2);

    EXPECT_EQ(static_cast<int>(BB_STATUS_ALL), -1);
    EXPECT_EQ(static_cast<int>(BB_STATUS_DELETED), 0);
    EXPECT_EQ(static_cast<int>(BB_STATUS_EXISTING), 1);
    EXPECT_EQ(static_cast<int>(BB_STATUS_RECONSTRUCTED), 2);

    EXPECT_EQ(static_cast<int>(BB_IMAGE_RAW), 0);
    EXPECT_EQ(static_cast<int>(BB_IMAGE_EWF), 1);
    EXPECT_EQ(static_cast<int>(BB_IMAGE_RUNNING), 0);
    EXPECT_EQ(static_cast<int>(BB_IMAGE_COMPLETE), 1);
    EXPECT_EQ(static_cast<int>(BB_IMAGE_STOPPED), 2);
    EXPECT_EQ(static_cast<int>(BB_IMAGE_FAILED), 3);

    EXPECT_EQ(static_cast<int>(BB_DRIVE_HEALTH_UNKNOWN), 0);
    EXPECT_EQ(static_cast<int>(BB_DRIVE_HEALTH_OK), 1);
    EXPECT_EQ(static_cast<int>(BB_DRIVE_HEALTH_WARNING), 2);
    EXPECT_EQ(static_cast<int>(BB_DRIVE_HEALTH_FAILING), 3);

    EXPECT_EQ(static_cast<int>(BB_TRIM_VERDICT_UNKNOWN), 0);
    EXPECT_EQ(static_cast<int>(BB_TRIM_VERDICT_NOT_TRIMMED), 1);
    EXPECT_EQ(static_cast<int>(BB_TRIM_VERDICT_PARTIAL_TRIM), 2);
    EXPECT_EQ(static_cast<int>(BB_TRIM_VERDICT_TRIMMED_ZEROED), 3);

    EXPECT_EQ(static_cast<int>(BB_UNLOCK_NONE), 0);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_BITLOCKER_PASSWORD), 1);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_BITLOCKER_RECOVERY), 2);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_LUKS1), 3);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_FILEVAULT2_PASSWORD), 4);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_LUKS2), 5);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_VERACRYPT), 6);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_BITLOCKER_BEK), 7);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_BITLOCKER_CLEARKEY), 8);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_IOS_BACKUP), 9);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_ZFS_NATIVE), 10);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_ECRYPTFS), 11);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_WD_BRIDGE), 12);

    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_NONE), 0);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_BITLOCKER), 1);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_LUKS1), 2);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_FILEVAULT2), 3);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_LUKS2), 4);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_VERACRYPT), 5);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_IOS_BACKUP), 6);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_ZFS_NATIVE), 7);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_ECRYPTFS), 8);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_WD_BRIDGE), 9);

    EXPECT_EQ(static_cast<int>(BB_PREVIEW_NONE), 0);
    EXPECT_EQ(static_cast<int>(BB_PREVIEW_IMAGE), 1);
    EXPECT_EQ(static_cast<int>(BB_PREVIEW_TEXT), 2);
    EXPECT_EQ(static_cast<int>(BB_PREVIEW_OTHER), 3);

    // Every enum crossing the C ABI must remain int-sized.
    EXPECT_EQ(sizeof(bb_unlock_kind), sizeof(int));
    EXPECT_EQ(sizeof(bb_scan_event_kind), sizeof(int));
    EXPECT_EQ(sizeof(bb_recover_status), sizeof(int));
    EXPECT_EQ(sizeof(bb_conflict_policy), sizeof(int));
    EXPECT_EQ(sizeof(bb_status_filter), sizeof(int));
    EXPECT_EQ(sizeof(bb_image_format), sizeof(int));
    EXPECT_EQ(sizeof(bb_image_status), sizeof(int));
    EXPECT_EQ(sizeof(bb_drive_health_verdict), sizeof(int));
    EXPECT_EQ(sizeof(bb_trim_verdict), sizeof(int));
    EXPECT_EQ(sizeof(bb_encryption_kind), sizeof(int));
    EXPECT_EQ(sizeof(bb_preview_kind), sizeof(int));
}
