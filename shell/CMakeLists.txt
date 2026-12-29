cmake_minimum_required(VERSION 3.20)
set(BYTEBACK_VERSION "2.1.0" CACHE STRING "Byteback product version (MAJOR.MINOR.PATCH)")
if(NOT BYTEBACK_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
  message(FATAL_ERROR "BYTEBACK_VERSION must be MAJOR.MINOR.PATCH")
endif()
project(byteback_shell VERSION "${BYTEBACK_VERSION}" LANGUAGES CXX)

# Local build:
#   cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
#   cmake --build shell/build --config Release
#   ctest --test-dir shell/build -C Release --output-on-failure
# Qt is dynamically linked. CI's Qt action prepends Qt's bin directory to PATH.
# Run tests from an elevated terminal, or configure -DBYTEBACK_REQUIRE_ADMIN=OFF
# locally for image-only development. Release builds must keep it enabled.

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MSVC)
  # cppwinrt (Windows SDK) still includes <experimental/coroutine>; MSVC 14.52+
  # hard-errors on it. The runtime behavior is unchanged — silence the
  # deprecation assertion until the SDK migrates to C++20 coroutines.
  add_compile_definitions(_SILENCE_EXPERIMENTAL_COROUTINE_DEPRECATION_WARNINGS)
endif()

# The pinned Qt 6.8.3 install ships its module imports only as Debug and
# RelWithDebInfo; Release builds map to the optimized RelWithDebInfo libraries.
set(CMAKE_MAP_IMPORTED_CONFIG_RELEASE RelWithDebInfo)
if(UNIX AND NOT APPLE)
  # GLVND workaround: CMAKE_MAP_IMPORTED_CONFIG_RELEASE initialises
  # MAP_IMPORTED_CONFIG_RELEASE on imported targets AT CREATION. Once that
  # property exists, CMake's Release location lookup no longer falls back to
  # the plain IMPORTED_LOCATION — and FindOpenGL only ever sets the plain one.
  # Qt6::Quick pulls Qt6OpenGL, whose interface references OpenGL::OpenGL and
  # OpenGL::GLX, so generation fails with "IMPORTED_LOCATION not set ...
  # configuration Release". Copy the plain location into the mapped config.
  # (Verified: matrix probe arm1/2/3 in CI run 49077599270.)
  find_package(OpenGL QUIET)
  foreach(glTarget OpenGL::OpenGL OpenGL::GLX OpenGL::GL OpenGL::EGL)
    if(TARGET ${glTarget})
      get_target_property(glLoc ${glTarget} IMPORTED_LOCATION)
      if(glLoc)
        set_target_properties(${glTarget} PROPERTIES IMPORTED_LOCATION_RELWITHDEBINFO "${glLoc}")
      endif()
    endif()
  endforeach()
endif()
find_package(Qt6 6.8.3 EXACT REQUIRED COMPONENTS Concurrent Quick QuickControls2 QuickDialogs2)
qt_standard_project_setup()
qt_policy(SET QTP0001 NEW)
qt_policy(SET QTP0004 NEW)

add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../engine ${CMAKE_BINARY_DIR}/engine-build)

qt_add_executable(byteback-shell
  src/main.cpp
  src/diagnostics.cpp
  src/language_manager.cpp
  src/ui_settings.h
)

find_program(QT_LRELEASE NAMES lrelease HINTS "${Qt6_DIR}/../../../bin")
if(NOT QT_LRELEASE)
  message(FATAL_ERROR "Qt lrelease not found; required to compile Turkish translations")
endif()
set(BYTEBACK_TR_QM "${CMAKE_CURRENT_BINARY_DIR}/byteback_tr.qm")
add_custom_command(
  OUTPUT "${BYTEBACK_TR_QM}"
  COMMAND "${QT_LRELEASE}" "${CMAKE_CURRENT_SOURCE_DIR}/translations/byteback_tr.ts" -qm "${BYTEBACK_TR_QM}"
  DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/translations/byteback_tr.ts"
  VERBATIM
)
qt_add_resources(byteback-shell "i18n"
  PREFIX "/i18n"
  BASE "${CMAKE_CURRENT_BINARY_DIR}"
  FILES "${BYTEBACK_TR_QM}"
)

option(BYTEBACK_REQUIRE_ADMIN "Require elevation for the Windows app; disable only for image-only development" ON)
configure_file(app_version.h.in app_version.h @ONLY)
target_include_directories(byteback-shell PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
if(WIN32)
  enable_language(RC)
  target_sources(byteback-shell PRIVATE app.rc)
  if(BYTEBACK_REQUIRE_ADMIN)
    set_property(SOURCE app.rc APPEND PROPERTY COMPILE_DEFINITIONS BYTEBACK_EMBED_ADMIN_MANIFEST)
    if(MSVC)
      target_link_options(byteback-shell PRIVATE /MANIFEST:NO)
    endif()
  endif()
endif()

# Phase 5A platform packaging: .app bundle metadata on macOS, RPATH-relative
# Qt lookup on Linux (the portable folder ships lib/ next to bin/).
if(APPLE)
  set_target_properties(byteback-shell PROPERTIES
    MACOSX_BUNDLE TRUE
    MACOSX_BUNDLE_BUNDLE_NAME "Byteback"
    MACOSX_BUNDLE_GUI_IDENTIFIER "app.byteback"
    MACOSX_BUNDLE_BUNDLE_VERSION "${BYTEBACK_VERSION}"
    MACOSX_BUNDLE_SHORT_VERSION_STRING "${BYTEBACK_VERSION}"
    MACOSX_BUNDLE_COPYRIGHT "Byteback — read-only forensic recovery"
  )
endif()
if(UNIX AND NOT APPLE)
  set_target_properties(byteback-shell PROPERTIES
    INSTALL_RPATH "$ORIGIN/lib"
    BUILD_WITH_INSTALL_RPATH TRUE
  )
endif()

qt_add_resources(byteback-shell "brand"
  PREFIX "/byteback"
  BASE "${CMAKE_CURRENT_SOURCE_DIR}/../resources"
  FILES "${CMAKE_CURRENT_SOURCE_DIR}/../resources/icon.ico"
)

set(signature_dir "${CMAKE_CURRENT_SOURCE_DIR}/../resources")
set(shell_signature_files
  "${signature_dir}/signatures-extended.json"
  "${signature_dir}/signatures-supplement.json"
  "${signature_dir}/signatures-pro.json"
)
if(APPLE)
  add_custom_target(shell-signatures
    COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:byteback-shell>/resources"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${shell_signature_files}
      "$<TARGET_FILE_DIR:byteback-shell>/resources"
    COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:byteback-shell>/../Resources/resources"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${shell_signature_files}
      "$<TARGET_FILE_DIR:byteback-shell>/../Resources/resources"
    VERBATIM
  )
else()
  add_custom_target(shell-signatures
    COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:byteback-shell>/resources"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${shell_signature_files}
      "$<TARGET_FILE_DIR:byteback-shell>/resources"
    VERBATIM
  )
endif()
add_dependencies(byteback-shell shell-signatures)

qt_add_qml_module(byteback-shell
  URI Byteback
  VERSION 1.0
  QML_FILES
    qml/Main.qml
    qml/AppIcon.qml
    qml/AppButton.qml
    qml/AppField.qml
    qml/AppCombo.qml
    qml/AppCheck.qml
    qml/AppSwitch.qml
    qml/AppProgress.qml
    qml/AppSegmented.qml
    qml/AppNotice.qml
    qml/StatusBadge.qml
    qml/StepBar.qml
    qml/DrivePage.qml
    qml/ScanTypePage.qml
    qml/ScanningPage.qml
    qml/ResultsPage.qml
    qml/PreviewPane.qml
    qml/RecoveryPage.qml
    qml/SessionsPage.qml
    qml/MediaRepairPage.qml
    qml/ExpertPage.qml
    qml/ExpertDrivePage.qml
    qml/ExpertResultsPage.qml
    qml/ExpertImagePage.qml
    qml/RaidPage.qml
    qml/RemoteConnectDialog.qml
    qml/Format.js
    qml/Theme.js
  SOURCES
    src/drives_model.h
    src/drives_model.cpp
    src/results_model.h
    src/results_model.cpp
    src/scan_controller.h
    src/scan_controller.cpp
    src/session_store.h
    src/session_store.cpp
    src/report_exporter.h
    src/report_exporter.cpp
    src/hex_inspector.h
    src/hex_inspector.cpp
    src/media_audio_player.h
    src/media_audio_player.cpp
    src/thumbnail_decoder.h
    src/thumbnail_decoder.cpp
    src/preview_provider.h
    src/preview_provider.cpp
    src/pdf_preview.h
    src/pdf_preview.cpp
    src/file_reader.h
    src/file_reader.cpp
    src/video_preview.h
    src/video_preview.cpp
    src/recovery_model.h
    src/recovery_model.cpp
    src/expert_format.h
    src/expert_format.cpp
    src/expert_tools.h
    src/expert_tools.cpp
    src/unlock_policy.h
    src/unlock_policy.cpp
    src/virtual_mount_win.h
    src/virtual_mount_win.cpp
    src/health_vault_service.h
    src/health_vault_service.cpp
)

target_include_directories(byteback-shell PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/include
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/src
)
target_link_libraries(byteback-shell PRIVATE
  byteback-core
  Qt6::Concurrent
  Qt6::Quick
  Qt6::QuickControls2
  Qt6::QuickDialogs2
)
if(WIN32)
  # WinRT (Windows.Data.Pdf) only exists on Windows; the POSIX pdf_preview is a stub.
  target_link_libraries(byteback-shell PRIVATE dwmapi WindowsApp winmm windowscodecs ole32 shell32 advapi32 user32 mfplat mfreadwrite mfuuid)
  if(MSVC)
    # Delay-load Media Foundation DLLs so byteback-shell still boots cleanly inside
    # minimal WinPE rescue environments that lack mfplat.dll / mfreadwrite.dll.
    target_link_libraries(byteback-shell PRIVATE delayimp)
    target_link_options(byteback-shell PRIVATE /DELAYLOAD:mfplat.dll /DELAYLOAD:mfreadwrite.dll)
  endif()
endif()

# Standalone lightweight Qt6Core-only background Recovery Vault & SMART agent.
# Ships asInvoker (no UAC elevation block at Windows logon) and zero GUI/MF/WinRT
# dependencies (safe for Session 0 Windows Service & minimal WinPE).
add_executable(byteback-vault-agent
  src/vault_agent_main.cpp
  src/health_vault_service.h
  src/health_vault_service.cpp
)
target_include_directories(byteback-vault-agent PRIVATE
  "${CMAKE_CURRENT_BINARY_DIR}"
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/include
)
target_link_libraries(byteback-vault-agent PRIVATE
  byteback-core
  Qt6::Core
  Qt6::Concurrent
)
if(WIN32)
  target_link_libraries(byteback-vault-agent PRIVATE shell32 advapi32 user32)
endif()
if(UNIX AND NOT APPLE)
  set_target_properties(byteback-vault-agent PROPERTIES
    INSTALL_RPATH "$ORIGIN/lib"
    BUILD_WITH_INSTALL_RPATH TRUE
  )
endif()

add_executable(shell-scan-fixture-writer
  tests/write_scan_fixture.cpp
)
target_include_directories(shell-scan-fixture-writer PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/include
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/tests
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/third_party/zlib
)

add_executable(shell-scan-controller-lifecycle
  tests/scan_controller_lifecycle.cpp
  src/diagnostics.cpp
  src/language_manager.cpp
  src/results_model.cpp
  src/recovery_model.cpp
  src/expert_format.cpp
  src/unlock_policy.cpp
  src/expert_tools.cpp
  src/scan_controller.cpp
  src/session_store.cpp
  src/report_exporter.cpp
  src/hex_inspector.cpp
  src/media_audio_player.h
  src/media_audio_player.cpp
  src/pdf_preview.cpp
  src/file_reader.cpp
  src/virtual_mount_win.cpp
)
target_include_directories(shell-scan-controller-lifecycle PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/include
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/src
)
target_link_libraries(shell-scan-controller-lifecycle PRIVATE
  Qt6::Concurrent
  byteback-core
  Qt6::Core
  Qt6::Qml
  Qt6::Gui
)
if(WIN32)
  target_link_libraries(shell-scan-controller-lifecycle PRIVATE WindowsApp winmm ole32 shell32 advapi32 user32 mfplat mfreadwrite mfuuid)
endif()

enable_testing()
set(shell_smoke_env "QT_QPA_PLATFORM=offscreen")
if(WIN32)
  # The build tree does not deploy Qt DLLs; let the smoke binary resolve them
  # without depending on the developer machine's global PATH.
  list(APPEND shell_smoke_env "PATH=$<TARGET_FILE_DIR:Qt6::Core>")
endif()
add_executable(shell-diagnostics tests/diagnostics.cpp src/diagnostics.cpp)
target_include_directories(shell-diagnostics PRIVATE src)
target_link_libraries(shell-diagnostics PRIVATE Qt6::Core)
add_test(NAME shell_diagnostics
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-diagnostics>
)
add_test(NAME shell_diagnostics_export
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-scan-controller-lifecycle> diagnostics-export unused
)
add_test(NAME shell_local_path
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-scan-controller-lifecycle> local-path unused
)
add_test(NAME shell_scan_hex_interpreter_and_csv
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-scan-controller-lifecycle> hex-interpreter-and-csv unused
)
set_tests_properties(shell_scan_hex_interpreter_and_csv PROPERTIES
  TIMEOUT 15
  PASS_REGULAR_EXPRESSION "HEX_INTERPRETER_AND_CSV_OK"
)
add_test(NAME shell_vault_agent_version
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:byteback-vault-agent> --version
)
set_tests_properties(shell_vault_agent_version PROPERTIES
  TIMEOUT 15
  PASS_REGULAR_EXPRESSION "byteback-vault-agent"
)
add_test(NAME shell_smoke
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:byteback-shell> --smoke
)
set_tests_properties(shell_smoke PROPERTIES TIMEOUT 60 PASS_REGULAR_EXPRESSION "SMOKE_OK")

set(shell_scan_fixture_image "${CMAKE_BINARY_DIR}/shell_scan_fixture.img")
add_test(NAME shell_scan_fixture
  COMMAND $<TARGET_FILE:shell-scan-fixture-writer> ${shell_scan_fixture_image}
)
set_tests_properties(shell_scan_fixture PROPERTIES
  TIMEOUT 10
  FIXTURES_SETUP shell_scan_image
)
add_test(NAME shell_scan_smoke
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:byteback-shell> --smoke ${shell_scan_fixture_image}
)
set_tests_properties(shell_scan_smoke PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "SMOKE_OK files=1([^0-9]|$)"
  FIXTURES_REQUIRED shell_scan_image
)
add_test(NAME shell_scan_fixture_cleanup
  COMMAND ${CMAKE_COMMAND} -E rm -f ${shell_scan_fixture_image}
)
set_tests_properties(shell_scan_fixture_cleanup PROPERTIES
  FIXTURES_CLEANUP shell_scan_image
)

set(shell_scan_lifecycle_image "${CMAKE_BINARY_DIR}/shell_scan_lifecycle.img")
add_test(NAME shell_scan_lifecycle_fixture
  COMMAND $<TARGET_FILE:shell-scan-fixture-writer> ${shell_scan_lifecycle_image} --lifecycle
)
set_tests_properties(shell_scan_lifecycle_fixture PROPERTIES
  TIMEOUT 10
  FIXTURES_SETUP shell_scan_lifecycle_image
)
foreach(scan_lifecycle_case IN ITEMS event-ordering db-placement pause-cancel pause-resume-reset teardown sessions)
  string(REPLACE "-" "_" scan_lifecycle_name "${scan_lifecycle_case}")
  add_test(NAME shell_scan_${scan_lifecycle_name}
    COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env}
      $<TARGET_FILE:shell-scan-controller-lifecycle> ${scan_lifecycle_case} ${shell_scan_lifecycle_image}
  )
endforeach()
set_tests_properties(shell_scan_event_ordering PROPERTIES
  TIMEOUT 10
  PASS_REGULAR_EXPRESSION "EVENT_ORDERING_OK"
  FIXTURES_REQUIRED shell_scan_lifecycle_image
)
set_tests_properties(shell_scan_db_placement PROPERTIES
  TIMEOUT 10
  PASS_REGULAR_EXPRESSION "DB_PLACEMENT_OK"
  FIXTURES_REQUIRED shell_scan_lifecycle_image
)
set_tests_properties(shell_scan_pause_cancel PROPERTIES
  TIMEOUT 25
  PASS_REGULAR_EXPRESSION "PAUSE_CANCEL_OK"
  FIXTURES_REQUIRED shell_scan_lifecycle_image
)
set_tests_properties(shell_scan_pause_resume_reset PROPERTIES
  TIMEOUT 40
  PASS_REGULAR_EXPRESSION "PAUSE_RESUME_RESET_OK"
  FIXTURES_REQUIRED shell_scan_lifecycle_image
)
set_tests_properties(shell_scan_teardown PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "TEARDOWN_OK"
  FIXTURES_REQUIRED shell_scan_lifecycle_image
)
set_tests_properties(shell_scan_sessions PROPERTIES
  TIMEOUT 35
  PASS_REGULAR_EXPRESSION "SESSIONS_OK"
  FIXTURES_REQUIRED shell_scan_lifecycle_image
)
add_test(NAME shell_scan_lifecycle_fixture_cleanup
  COMMAND ${CMAKE_COMMAND} -E rm -f ${shell_scan_lifecycle_image}
)
set_tests_properties(shell_scan_lifecycle_fixture_cleanup PROPERTIES
  FIXTURES_CLEANUP shell_scan_lifecycle_image
)

add_executable(shell-results-paging
  tests/results_paging.cpp
  src/results_model.cpp
)
target_include_directories(shell-results-paging PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/include
)
target_link_libraries(shell-results-paging PRIVATE
  Qt6::Core
  Qt6::Qml
)
add_test(NAME shell_results_paging
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-results-paging>
)
set_tests_properties(shell_results_paging PROPERTIES
  TIMEOUT 10
  PASS_REGULAR_EXPRESSION "RESULTS_PAGING_OK"
)

add_test(NAME shell_plain_language
  COMMAND ${CMAKE_COMMAND} -DQML_DIR=${CMAKE_CURRENT_SOURCE_DIR}/qml
          -DTS_FILE=${CMAKE_CURRENT_SOURCE_DIR}/translations/byteback_tr.ts
          -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_plain_language.cmake
)
set_tests_properties(shell_plain_language PROPERTIES TIMEOUT 30)

add_executable(shell-preview-decode
  tests/preview_decode.cpp
  src/thumbnail_decoder.cpp
)
target_include_directories(shell-preview-decode PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(shell-preview-decode PRIVATE
  Qt6::Core
  Qt6::Gui
)
if(WIN32)
  target_link_libraries(shell-preview-decode PRIVATE windowscodecs ole32)
endif()
add_test(NAME shell_preview_decode
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-preview-decode>
)
set_tests_properties(shell_preview_decode PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "THUMBNAIL_DECODE_OK"
)
add_executable(shell-pdf-preview
  tests/pdf_preview.cpp
  src/pdf_preview.cpp
)
target_include_directories(shell-pdf-preview PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(shell-pdf-preview PRIVATE
  Qt6::Core
  Qt6::Gui
)
if(WIN32)
  target_link_libraries(shell-pdf-preview PRIVATE WindowsApp)
endif()
add_test(NAME shell_pdf_preview
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-pdf-preview>
)
set_tests_properties(shell_pdf_preview PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "PDF_PREVIEW_OK"
)

add_executable(shell-video-preview
  tests/video_preview.cpp
  src/video_preview.cpp
)
target_include_directories(shell-video-preview PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(shell-video-preview PRIVATE
  Qt6::Core
  Qt6::Gui
)
add_test(NAME shell_video_preview
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-video-preview>
)
set_tests_properties(shell_video_preview PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "VIDEO_PREVIEW_OK"
)


add_executable(shell-expert-format
  tests/expert_format.cpp
  src/expert_format.cpp
)
target_include_directories(shell-expert-format PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(shell-expert-format PRIVATE
  Qt6::Core
)
add_test(NAME shell_expert_format
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-expert-format>
)
set_tests_properties(shell_expert_format PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "EXPERT_FORMAT_OK"
)

add_executable(shell-unlock-policy
  tests/unlock_policy.cpp
  src/unlock_policy.cpp
)
target_include_directories(shell-unlock-policy PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/include
)
target_link_libraries(shell-unlock-policy PRIVATE
  Qt6::Core
)
add_test(NAME shell_unlock_policy
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-unlock-policy>
)
set_tests_properties(shell_unlock_policy PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "UNLOCK_POLICY_OK"
)

add_executable(shell-ssd-gate
  tests/ssd_gate.cpp
)
target_compile_definitions(shell-ssd-gate PRIVATE
  BYTEBACK_QML_DIR="${CMAKE_CURRENT_SOURCE_DIR}/qml"
)
target_link_libraries(shell-ssd-gate PRIVATE
  Qt6::Qml
  Qt6::Quick
  Qt6::QuickControls2
)
add_test(NAME shell_ssd_gate
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-ssd-gate>
)
set_tests_properties(shell_ssd_gate PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "SSD_GATE_OK"
)

add_executable(shell-i18n tests/i18n.cpp)
target_link_libraries(shell-i18n PRIVATE Qt6::Core)
add_test(NAME shell_i18n
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-i18n> "${BYTEBACK_TR_QM}" "${CMAKE_CURRENT_SOURCE_DIR}/translations/byteback_tr.ts"
)
set_tests_properties(shell_i18n PROPERTIES TIMEOUT 30)

add_executable(shell-health-vault
  tests/health_vault_and_mount.cpp
  src/health_vault_service.cpp
  src/virtual_mount_win.cpp
)
target_include_directories(shell-health-vault PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/include
  ${CMAKE_CURRENT_SOURCE_DIR}/../engine/src
)
target_link_libraries(shell-health-vault PRIVATE
  byteback-core
  Qt6::Concurrent
  Qt6::Core
)
if(WIN32)
  target_link_libraries(shell-health-vault PRIVATE shell32 advapi32 user32 ole32)
endif()
add_test(NAME shell_health_vault
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:shell-health-vault>
)
set_tests_properties(shell_health_vault PROPERTIES
  TIMEOUT 30
  PASS_REGULAR_EXPRESSION "HEALTH_VAULT_AND_MOUNT_OK"
)
