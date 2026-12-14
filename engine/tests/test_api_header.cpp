// Compile-time contract test for the public C facade consumed by the Qt shell.
// The facade is header-only until the implementation tasks land, so signatures
// are checked in unevaluated contexts and do not create link-time references.
extern "C" {
#include "byteback_api.h"
}

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <utility>

static_assert(std::is_trivially_copyable<bb_drive_info>::value,
              "bb_drive_info must be trivially copyable for C ABI safety");
static_assert(std::is_standard_layout<bb_drive_info>::value,
              "bb_drive_info must be standard-layout for C ABI safety");
static_assert(std::is_trivially_copyable<bb_file_entry>::value,
              "bb_file_entry must be trivially copyable for C ABI safety");
static_assert(std::is_standard_layout<bb_file_entry>::value,
              "bb_file_entry must be standard-layout for C ABI safety");

static_assert(std::is_trivially_copyable<bb_scan_options>::value,
              "bb_scan_options must be trivially copyable for C ABI safety");
static_assert(std::is_trivially_copyable<bb_scan_progress>::value,
              "bb_scan_progress must be trivially copyable for C ABI safety");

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

BB_ASSERT_MEMBER_TYPE(bb_scan_progress, bytes_scanned, uint64_t);
BB_ASSERT_MEMBER_TYPE(bb_scan_progress, bytes_total, uint64_t);
BB_ASSERT_MEMBER_TYPE(bb_scan_progress, files_found, uint32_t);

BB_ASSERT_MEMBER_TYPE(bb_file_entry, path, char[1024]);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, name, char[256]);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, size_bytes, uint64_t);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, confidence_tier, int);
BB_ASSERT_MEMBER_TYPE(bb_file_entry, type_tag, uint32_t);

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

using bb_list_drives_fn = int (*)(bb_drive_cb, void*);
using bb_scan_create_fn = bb_scan_session* (*)(const bb_scan_options*);
using bb_scan_start_fn = int (*)(bb_scan_session*, bb_progress_cb, bb_result_cb, bb_scan_event_cb, void*);
using bb_scan_cancel_fn = int (*)(bb_scan_session*);
using bb_scan_pause_fn = int (*)(bb_scan_session*);
using bb_scan_resume_fn = int (*)(bb_scan_session*);
using bb_scan_destroy_fn = void (*)(bb_scan_session*);
using bb_recover_files_fn = int (*)(bb_scan_session*, const uint64_t*, uint32_t,
                                    const char*, bb_recover_progress_cb, bb_recover_result_cb, void*);
using bb_last_error_fn = const char* (*)(void);

#define BB_ASSERT_EXACT_SIGNATURE(api, fn_type) \
    static_assert(std::is_same<decltype(&api), fn_type>::value, #api " signature mismatch")

BB_ASSERT_EXACT_SIGNATURE(bb_list_drives, bb_list_drives_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_list_mobile_sources, bb_list_drives_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_create, bb_scan_create_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_start, bb_scan_start_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_cancel, bb_scan_cancel_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_pause, bb_scan_pause_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_resume, bb_scan_resume_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_destroy, bb_scan_destroy_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_recover_files, bb_recover_files_fn);
using bb_recover_cancel_fn = void (*)(bb_scan_session*);
BB_ASSERT_EXACT_SIGNATURE(bb_recover_cancel, bb_recover_cancel_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_last_error, bb_last_error_fn);
using bb_set_signature_overlay_fn = int (*)(const char*);
using bb_signature_stats_fn = int (*)(uint32_t*, uint32_t*, uint32_t*);
using bb_repair_media_file_fn = int (*)(const char*, const char*, const char*, char*, size_t);
using bb_list_vss_snapshots_fn = int (*)(const char*, bb_vss_snapshot_info*, uint32_t, uint32_t*);
using bb_set_efs_pfx_fn = int (*)(const char*, const char*);
using bb_set_nsrl_db_fn = int (*)(const char*, uint64_t*);
using bb_nsrl_check_md5_fn = int (*)(const char*);
using bb_scan_set_hide_known_os_fn = int (*)(bb_scan_session*, int);
using bb_repair_partition_table_preview_fn = int (*)(const char*, char*, size_t);
using bb_apply_partition_table_repair_fn = int (*)(const char*, const char*, const char*);
using bb_restore_partition_table_undo_fn = int (*)(const char*, const char*);
using bb_image_start_v3_fn = bb_image_job* (*)(const char*, const char*, const bb_image_options_v3*, bb_image_progress_cb, void*);
using bb_clone_disk_raw_fn = bb_image_job* (*)(const char*, const char*, int, bb_image_progress_cb, void*);
BB_ASSERT_EXACT_SIGNATURE(bb_set_signature_overlay, bb_set_signature_overlay_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_signature_stats, bb_signature_stats_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_repair_media_file, bb_repair_media_file_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_list_vss_snapshots, bb_list_vss_snapshots_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_set_efs_pfx, bb_set_efs_pfx_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_set_nsrl_db, bb_set_nsrl_db_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_nsrl_check_md5, bb_nsrl_check_md5_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_set_hide_known_os, bb_scan_set_hide_known_os_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_repair_partition_table_preview, bb_repair_partition_table_preview_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_apply_partition_table_repair, bb_apply_partition_table_repair_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_restore_partition_table_undo, bb_restore_partition_table_undo_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_image_start_v3, bb_image_start_v3_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_clone_disk_raw, bb_clone_disk_raw_fn);

#undef BB_ASSERT_EXACT_SIGNATURE

#define BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(api, fn_type) \
    static_assert(std::is_same<decltype(std::declval<fn_type&>() = api), fn_type&>::value, \
                  #api " is not assignable to its exact function pointer type")

BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_list_drives, bb_list_drives_fn);
BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_scan_create, bb_scan_create_fn);
BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_scan_start, bb_scan_start_fn);
BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_scan_cancel, bb_scan_cancel_fn);
BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_scan_pause, bb_scan_pause_fn);
BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_scan_resume, bb_scan_resume_fn);
BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_scan_destroy, bb_scan_destroy_fn);
BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_recover_files, bb_recover_files_fn);
BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT(bb_last_error, bb_last_error_fn);

#undef BB_ASSERT_FUNCTION_POINTER_ASSIGNMENT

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
    EXPECT_EQ(sizeof(bb_drive_info), 536u); // 8-byte alignment from size_bytes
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

    EXPECT_EQ(sizeof(bb_recover_result), 1296u);
    EXPECT_EQ(offsetof(bb_recover_result, file_id), 0u);
    EXPECT_EQ(offsetof(bb_recover_result, status), 8u);
    EXPECT_EQ(offsetof(bb_recover_result, path), 12u);
    EXPECT_EQ(offsetof(bb_recover_result, error), 1036u);
    EXPECT_EQ(offsetof(bb_recover_result, repaired), 1292u);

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
    EXPECT_EQ(sizeof(bb_case_info), 1408u);
    EXPECT_EQ(sizeof(bb_file_filter), 80u);
    EXPECT_EQ(sizeof(bb_folder_entry), 528u);
    EXPECT_EQ(sizeof(bb_timeline_event), 432u);
    EXPECT_EQ(sizeof(bb_smart_attribute_info), 80u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, flags), 4u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, raw_value), 8u);
    EXPECT_EQ(offsetof(bb_smart_attribute_info, name), 16u);
    EXPECT_EQ(sizeof(bb_drive_health_info), 2624u);
    EXPECT_EQ(offsetof(bb_drive_health_info, verdict), 176u);
    EXPECT_EQ(offsetof(bb_drive_health_info, attributes), 224u);
    EXPECT_EQ(static_cast<int>(BB_DRIVE_HEALTH_UNKNOWN), 0);
    EXPECT_EQ(static_cast<int>(BB_DRIVE_HEALTH_OK), 1);
    EXPECT_EQ(static_cast<int>(BB_DRIVE_HEALTH_WARNING), 2);
    EXPECT_EQ(static_cast<int>(BB_DRIVE_HEALTH_FAILING), 3);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_BITLOCKER_BEK), 7);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_BITLOCKER_CLEARKEY), 8);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_IOS_BACKUP), 9);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_ZFS_NATIVE), 10);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_ECRYPTFS), 11);
    EXPECT_EQ(static_cast<int>(BB_UNLOCK_WD_BRIDGE), 12);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_IOS_BACKUP), 6);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_ZFS_NATIVE), 7);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_ECRYPTFS), 8);
    EXPECT_EQ(static_cast<int>(BB_ENCRYPTION_WD_BRIDGE), 9);
    EXPECT_EQ(sizeof(bb_vss_snapshot_info), 408u);
    EXPECT_EQ(sizeof(bb_image_options_v3), 1960u);
    EXPECT_EQ(offsetof(bb_image_options_v3, split_size_bytes), 32u);
    EXPECT_EQ(offsetof(bb_image_options_v3, mapfile_path), 40u);

    // The enums cross the ABI inside bb_recover_result and the event
    // callback; their representation must stay int-sized.
    EXPECT_EQ(sizeof(bb_scan_event_kind), sizeof(int));
    EXPECT_EQ(sizeof(bb_recover_status), sizeof(int));
}
