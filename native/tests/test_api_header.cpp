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
static_assert(sizeof(bb_drive_info) == 528, "bb_drive_info size changed");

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
BB_ASSERT_EXACT_SIGNATURE(bb_scan_create, bb_scan_create_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_start, bb_scan_start_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_cancel, bb_scan_cancel_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_pause, bb_scan_pause_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_resume, bb_scan_resume_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_scan_destroy, bb_scan_destroy_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_recover_files, bb_recover_files_fn);
BB_ASSERT_EXACT_SIGNATURE(bb_last_error, bb_last_error_fn);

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
