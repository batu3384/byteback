cmake_minimum_required(VERSION 3.20)
project(byteback_engine LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Export compile_commands.json so clang-tidy / IDE tooling can resolve flags.
# Configure with: cmake -S engine -B engine/build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Vendored zlib 1.3.1 (engine/third_party/zlib, license in zlib/README) — used
# by the EWF (E01) sectors-chunk compression (EwfWriter deflate / EwfReader
# inflate). Linked into BOTH the engine and the test binary.
set(ZLIB_SOURCES
  third_party/zlib/adler32.c
  third_party/zlib/compress.c
  third_party/zlib/crc32.c
  third_party/zlib/deflate.c
  third_party/zlib/gzclose.c
  third_party/zlib/gzlib.c
  third_party/zlib/gzread.c
  third_party/zlib/gzwrite.c
  third_party/zlib/infback.c
  third_party/zlib/inffast.c
  third_party/zlib/inflate.c
  third_party/zlib/inftrees.c
  third_party/zlib/trees.c
  third_party/zlib/uncompr.c
  third_party/zlib/zutil.c
)
foreach(zsrc ${ZLIB_SOURCES})
  set_source_files_properties(${zsrc} PROPERTIES LANGUAGE C)
endforeach()
if(UNIX)
  # zconf.h only includes <unistd.h> when HAVE_UNISTD_H or _LARGEFILE64_SOURCE
  # is defined — without one, gzlib.c's lseek is implicit on Linux. zlib's
  # autotools build used to set these; the CMake build must do it itself.
  # _LARGEFILE64_SOURCE additionally selects lseek64/off64_t, correct for
  # multi-GB disk images.
  set_source_files_properties(${ZLIB_SOURCES} PROPERTIES
    COMPILE_DEFINITIONS "_LARGEFILE64_SOURCE=1")
endif()
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/zlib)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/lz4)

# Vendored zstd 1.5.6 decompress-only subset (BSD-2-Clause, license in
# third_party/zstd/LICENSE) — btrfs zstd extents and ZFS zstd blocks share
# it. ASM paths disabled: the C fallback keeps the POSIX syntax gate simple.
set(ZSTD_SOURCES
  third_party/zstd/lib/common/debug.c
  third_party/zstd/lib/common/entropy_common.c
  third_party/zstd/lib/common/error_private.c
  third_party/zstd/lib/common/fse_decompress.c
  third_party/zstd/lib/common/xxhash.c
  third_party/zstd/lib/common/zstd_common.c
  third_party/zstd/lib/decompress/huf_decompress.c
  third_party/zstd/lib/decompress/zstd_ddict.c
  third_party/zstd/lib/decompress/zstd_decompress.c
  third_party/zstd/lib/decompress/zstd_decompress_block.c
)

# Vendored lzokay (MIT, license in third_party/lzokay/LICENSE) — LZO1X
# decompression for btrfs LZO extents. minilzo is GPL and cannot be used.
set(LZOKAY_SOURCES third_party/lzokay/lzokay.cpp)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/lzokay)
foreach(zsrc ${ZSTD_SOURCES})
  set_source_files_properties(${zsrc} PROPERTIES LANGUAGE C)
  # The amd64 asm translation unit is not vendored; without this gcc/clang
  # auto-enable the asm path and link against a missing symbol.
  set_source_files_properties(${zsrc} PROPERTIES COMPILE_DEFINITIONS ZSTD_DISABLE_ASM=1)
endforeach()
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/zstd/lib)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/zstd/lib/common)

# Source files
# Vendored bzip2 1.0.8 (BSD-style license in third_party/bzip2/LICENSE) —
# UDBZ (bzip2) chunks in UDIF DMG images. Decompression uses only the
# low-level API; the full library is vendored because bzlib.c cross-references
# the compress side.
set(BZIP2_SOURCES
  third_party/bzip2/blocksort.c
  third_party/bzip2/bzlib.c
  third_party/bzip2/compress.c
  third_party/bzip2/crctable.c
  third_party/bzip2/decompress.c
  third_party/bzip2/huffman.c
  third_party/bzip2/randtable.c
)
foreach(bsrc ${BZIP2_SOURCES})
  set_source_files_properties(${bsrc} PROPERTIES LANGUAGE C)
endforeach()
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/bzip2)

# Vendored mbedTLS 3.6.2 LTS (Apache-2.0, license in third_party/mbedtls/LICENSE)
# — TLS 1.3 PSK transport for the read-only remote recovery agent. Full
# library because the TLS/crypto internals cross-reference; the runtime
# config restricts the agent protocol to TLS 1.3 PSK only.
file(GLOB MBEDTLS_SOURCES CONFIGURE_DEPENDS third_party/mbedtls/library/*.c)
foreach(msrc ${MBEDTLS_SOURCES})
  set_source_files_properties(${msrc} PROPERTIES LANGUAGE C)
endforeach()
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls/library)

# Vendored Argon2 reference implementation, tag 20190702 (CC0-1.0 OR Apache-2.0,
# license in third_party/argon2/LICENSE). The portable ref.c path is used; opt.c
# is deliberately not vendored so the POSIX and MSVC builds share one implementation.
set(ARGON2_SOURCES
  third_party/argon2/src/argon2.c
  third_party/argon2/src/core.c
  third_party/argon2/src/encoding.c
  third_party/argon2/src/ref.c
  third_party/argon2/src/thread.c
  third_party/argon2/src/blake2/blake2b.c
)
foreach(asrc ${ARGON2_SOURCES})
  set_source_files_properties(${asrc} PROPERTIES LANGUAGE C)
endforeach()
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/argon2/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party/argon2/src)

set(SQLITE_SOURCES third_party/sqlite3.c)
set_source_files_properties(${SQLITE_SOURCES} PROPERTIES LANGUAGE C)
set_source_files_properties(${SQLITE_SOURCES} PROPERTIES COMPILE_DEFINITIONS "SQLITE_ENABLE_FTS5;SQLITE_THREADSAFE=1")

set(CORE_SOURCES
  src/io/byte_source.cpp
  src/io/disk_reader_xts.cpp
  src/io/vhd_source.cpp
  src/io/vhdx_source.cpp
  src/io/aff4_source.cpp
  src/io/runtime_image_volume.cpp
  src/agent/net_sock.cpp
  src/agent/tls_channel.cpp
  src/agent/remote_protocol.cpp
  src/agent/agent_server.cpp
  src/io/remote_source.cpp
  src/imager/ewf_writer.cpp
  src/imager/ewf_reader.cpp
  src/carver/content_classifier.cpp
  src/db/metadata_store.cpp
  src/db/metadata_store_case.cpp
  src/db/metadata_store_content.cpp
  src/db/runs_codec.cpp
  src/fs/ntfs_parser.cpp
  src/fs/mft_record_view.cpp
  src/fs/fat_parser.cpp
  src/fs/ext4_parser.cpp
  src/fs/hfs_parser.cpp
  src/fs/apfs_parser.cpp
  src/fs/apfs_container.cpp
  src/fs/apfs_crypto.cpp
  src/fs/refs_parser.cpp
  src/fs/refs_integrity.cpp
  src/fs/hfs_catalog.cpp
  src/fs/ntfs_logfile.cpp
  src/fs/vss_scanner.cpp
  src/fs/vss_raw.cpp
  src/fs/ntfs_wof.cpp
  src/fs/ntfs_efs_dedup.cpp
  src/fs/ios_backup.cpp
  src/fs/android_source.cpp
  src/io/network_source.cpp
  src/fs/volume_identity.cpp
  src/fs/bitlocker_fve.cpp
  src/fs/bitlocker_unlock.cpp
  src/fs/luks.cpp
  src/fs/luks2.cpp
  src/fs/veracrypt.cpp
  src/search/content_search.cpp
  src/search/hex_search.cpp
  src/fs/partition_scanner.cpp
  src/fs/lvm_parser.cpp
  src/fs/ldm_parser.cpp
  src/fs/storage_spaces.cpp
  src/fs/zfs_parser.cpp
        src/fs/zfs_raidz.cpp
  third_party/lz4/lz4.c
  src/fs/iso9660_parser.cpp
  src/fs/udf_parser.cpp
  src/fs/unallocated_map.cpp
  src/fs/ntfs_path_rebuild.cpp
  src/fs/virtual_raid.cpp
  src/fs/raid6_math.cpp
  src/fs/fat_chain.cpp
  src/fs/raid_layout.cpp
  src/fs/raid_detect.cpp
  src/fs/xfs_parser.cpp
  src/fs/ufs_parser.cpp
  src/fs/f2fs_parser.cpp
  src/fs/vmfs_parser.cpp
  src/fs/btrfs_parser.cpp
  src/imager/disk_imager.cpp
  src/imager/rescue_mapfile.cpp
  src/imager/disk_imager_rescue.cpp
  src/imager/thermal_guard.cpp
  src/crypto/md5.cpp
  src/crypto/aes_xts.cpp
  src/crypto/veracrypt_ciphers.cpp
  src/crypto/ecryptfs.cpp
  src/crypto/wd_bridge.cpp
  src/crypto/aes_kwp.cpp
  src/crypto/aes_ccm.cpp
  src/crypto/sha256.cpp
  src/crypto/argon2.cpp
  src/crypto/blake2s.cpp
  src/carver/signature_engine.cpp
  src/carver/bgc.cpp
  src/carver/parsers/zip_family.cpp
  src/carver/parsers/sqlite_carver.cpp
  src/carver/parsers/mp4_carver.cpp
  src/carver/video_reconstructor.cpp
  src/carver/video_reconstructor_stream.cpp
  src/carver/parsers/bounded_size_parsers.cpp
  src/carver/parsers/extended_parsers.cpp
  src/carver/parsers/pro_format_parsers.cpp
  src/math/entropy.cpp
  src/memory/memory_pool.cpp
  src/scan_coordinator.cpp
  src/scan/dedup_index.cpp
  src/forensic/audit_logger.cpp
  src/forensic/hex_templates.cpp
  src/forensic/nsrl_lookup.cpp
  src/forensic/sqlite_forensics.cpp
  src/recovery/recovery_engine.cpp
  src/recovery/path_util.cpp
  src/recovery/validation.cpp
  src/recovery/media_repair.cpp
  src/recovery/media_repair_containers.cpp
  src/recovery/preview_reader.cpp
  src/smart/smart_data.cpp
  src/smart/trim_probe.cpp
  src/api/api_drives.cpp
  src/api/api_expert.cpp
  src/api/api_scan.cpp
  src/api/api_recovery.cpp
  src/api/api_layout_pins.cpp
  ${SQLITE_SOURCES}
  ${ZLIB_SOURCES}
  ${ZSTD_SOURCES}
  ${LZOKAY_SOURCES}
  ${BZIP2_SOURCES}
  ${MBEDTLS_SOURCES}
  ${ARGON2_SOURCES}
)

if(WIN32)
  list(APPEND CORE_SOURCES src/io/disk_reader_win.cpp src/smart/smart_monitor.cpp)
else()
  list(APPEND CORE_SOURCES src/io/disk_reader_posix.cpp src/io/volume_mapper_posix.cpp src/smart/smart_monitor_posix.cpp)
endif()
# volume_mapper_win.cpp is misnamed: its first half (normalizeDriveLetter,
# volumeFsKindLabel) is platform-independent and used by cross-platform tests,
# and the Windows-specific half is already guarded by #ifdef _WIN32 inside —
# so it compiles on every platform.
list(APPEND CORE_SOURCES src/io/volume_mapper_win.cpp)

# Include directories
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/third_party)

# The engine core: a static library consumed by the Qt shell and the tests.
add_library(byteback-core STATIC ${CORE_SOURCES})
if(WIN32)
  # mbedTLS entropy uses BCryptGenRandom; propagate to every consumer.
  target_link_libraries(byteback-core INTERFACE bcrypt)
endif()

# Read-only remote recovery agent CLI (phase 5C). Links the same core; the
# wire protocol exposes no write opcodes by design.
add_executable(byteback-agent agent/main.cpp)
target_link_libraries(byteback-agent PRIVATE byteback-core)
if(WIN32)
  target_link_libraries(byteback-agent PRIVATE ws2_32)
else()
  # std::thread on POSIX needs the threads library (merged into glibc on
  # newest distros, but older glibc/musl link failures are silent until then).
  find_package(Threads REQUIRED)
  target_link_libraries(byteback-core INTERFACE Threads::Threads)
endif()
if(WIN32)
  target_link_libraries(byteback-core PUBLIC setupapi winhttp crypt32 ncrypt mpr portabledeviceguids ole32)
endif()

option(BYTEBACK_SANITIZERS "Enable compiler sanitizers for the recovery engine" OFF)
if(BYTEBACK_SANITIZERS)
  add_library(byteback-sanitizers INTERFACE)
  if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    # Use RelWithDebInfo: MSVC Debug's /RTC checks conflict with ASan.
    target_compile_options(byteback-sanitizers INTERFACE /fsanitize=address)
    target_link_options(byteback-sanitizers INTERFACE /INCREMENTAL:NO)
  elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU" AND NOT WIN32)
    target_compile_options(byteback-sanitizers INTERFACE
      -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    target_link_options(byteback-sanitizers INTERFACE -fsanitize=address,undefined)
  else()
    message(FATAL_ERROR "BYTEBACK_SANITIZERS requires MSVC or Clang/GCC on POSIX")
  endif()
  target_link_libraries(byteback-core PUBLIC byteback-sanitizers)
endif()

# ----------------------------------------------------------------------------
# Native unit tests (GoogleTest)
#
# Gated behind BYTEBACK_BUILD_TESTS so production builds and cmake-js (which does
# not pass this flag) never download or compile the test tree. Enable locally
# with:
#   cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
#   cmake --build engine/build --config Release --target byteback_tests
#   ctest --test-dir engine/build --output-on-failure
# ----------------------------------------------------------------------------
option(BYTEBACK_BUILD_TESTS "Build the native GoogleTest suite" OFF)
if(BYTEBACK_BUILD_TESTS)
  include(FetchContent)
  FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.14.0
  )
  # On Windows prevent the shared CRT linkage mismatch between gtest and the app.
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
  if(BYTEBACK_SANITIZERS AND CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    # MSVC STL container annotations must match across all linked objects.
    target_compile_options(gtest PRIVATE /fsanitize=address)
    target_compile_options(gtest_main PRIVATE /fsanitize=address)
  endif()

  enable_testing()
  add_executable(byteback_tests
    tests/test_api_header.cpp
    tests/test_api_scan.cpp
    tests/test_api_recovery.cpp
    tests/test_entropy.cpp
    tests/test_ntfs_util.cpp
    tests/test_lznt1.cpp
    tests/test_usn.cpp
    tests/test_validators.cpp
    tests/test_bgc.cpp
    tests/test_preview_reader.cpp
    tests/test_raid6_math.cpp
    tests/test_ewf.cpp
    tests/test_ewf_reader.cpp
    tests/test_http_url.cpp
    tests/test_split_raw.cpp
    tests/test_content_classifier.cpp
    tests/test_audit_sha256.cpp
    tests/test_fat_chain.cpp
    tests/test_raid_layout.cpp
    tests/test_runs_codec.cpp
    tests/test_metadata_store.cpp
    tests/test_partition_probe.cpp
    tests/test_lvm_parser.cpp
    tests/test_storage_spaces.cpp
    tests/test_zfs_parser.cpp
    tests/test_ldm_parser.cpp
    tests/test_iso9660_parser.cpp
    tests/test_udf_parser.cpp
    tests/test_recovery_engine.cpp
    tests/test_path_util.cpp
    tests/test_disk_reader_mem.cpp
    tests/test_fat_parser.cpp
    tests/test_ext4_parser.cpp
    tests/test_jbd2.cpp
    tests/test_ntfs_parser.cpp
    tests/test_mft_record_view.cpp
    tests/test_ntfs_logfile.cpp
    tests/test_usn_summary.cpp
    tests/test_vss_scan.cpp
    tests/test_raid_scan.cpp
    tests/test_content_search.cpp
    tests/test_hex_search.cpp
    tests/test_vhd_source.cpp
    tests/test_remote_agent.cpp
    tests/test_apple_fs.cpp
    tests/test_refs_parser.cpp
    tests/test_refs_integrity.cpp
    tests/test_scan_coordinator.cpp
    tests/test_unallocated_map.cpp
    tests/test_ntfs_path_rebuild.cpp
    tests/test_ntfs_recycle.cpp
    tests/test_nsrl.cpp
    tests/test_case_info.cpp
    tests/test_fuzz_runs_codec.cpp
    tests/test_fuzz_vhd_extract.cpp
    tests/test_fuzz_parsers.cpp
    tests/test_virtual_raid_io.cpp
    tests/test_xfs_parser.cpp
    tests/test_vmfs_parser.cpp
    tests/test_btrfs_parser.cpp
    tests/test_raid_detect.cpp
    tests/test_signature_carve.cpp
    tests/test_signature_coverage.cpp
    tests/test_signature_hygiene.cpp
    tests/test_carve_policy.cpp
    tests/test_process_util.cpp
    src/recovery/process_util.cpp
    tests/test_aes_ccm.cpp
    tests/test_aes_kwp.cpp
    tests/test_apfs_crypto.cpp
    tests/test_disk_imager.cpp
    tests/test_rescue_mapfile.cpp
    tests/test_disk_imager_multipass.cpp
    tests/test_memory_pool.cpp
    tests/test_ntfs_thumbcache.cpp
    tests/test_structural_parsers.cpp
    tests/test_video_reconstructor.cpp
    tests/test_media_repair.cpp
    tests/test_hex_templates.cpp
    tests/test_carve_parallel.cpp
    tests/test_dedup_index.cpp
    tests/test_discovery_sources.cpp
    tests/test_embedded_metadata.cpp
    tests/test_utf8_sanitize.cpp
    tests/test_e2e_scan_recover.cpp
    tests/test_recovery_golden.cpp
    tests/bench_scan.cpp
    tests/test_ata_health.cpp
    tests/test_trim_probe.cpp
    tests/test_crypto_fve.cpp
    tests/test_luks.cpp
    tests/test_veracrypt.cpp
    tests/test_mobile_network.cpp
    tests/test_phase_k_enterprise.cpp
    tests/test_phase_o_raid_zfs.cpp
    tests/test_phase_p_nas_crypto.cpp
    tests/test_phase_q_modern_fs.cpp
    tests/test_phase_r_imaging_acr.cpp
    tests/test_phase_s_forensics.cpp
  )
  target_link_libraries(byteback_tests
    PRIVATE
      byteback-core
      GTest::gtest_main
  )
  target_include_directories(byteback_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
    ${CMAKE_CURRENT_SOURCE_DIR}/tests
  )
  if(WIN32)
    target_sources(byteback_tests PRIVATE
      tests/test_volume_mapper.cpp
    )
    target_link_libraries(byteback_tests PRIVATE setupapi winhttp)
  endif()
  include(GoogleTest)
  gtest_discover_tests(byteback_tests PROPERTIES TIMEOUT 1800)
endif()

option(BYTEBACK_BUILD_FUZZERS "Build libFuzzer parser targets (Clang POSIX)" OFF)
if(BYTEBACK_BUILD_FUZZERS)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR WIN32)
    message(FATAL_ERROR "BYTEBACK_BUILD_FUZZERS requires Clang on POSIX")
  endif()
  foreach(fuzzer_target fuzz_fs_parsers fuzz_preview_containers fuzz_crypto_and_forensics)
    add_executable(${fuzzer_target} fuzz/${fuzzer_target}.cpp)
    target_link_libraries(${fuzzer_target} PRIVATE byteback-core)
    target_compile_options(${fuzzer_target} PRIVATE
      -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    target_link_options(${fuzzer_target} PRIVATE -fsanitize=fuzzer,address,undefined)
  endforeach()
endif()



