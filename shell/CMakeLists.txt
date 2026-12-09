cmake_minimum_required(VERSION 3.20)
project(byteback_shell LANGUAGES CXX)

# Local build:
#   cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64 -DBYTEBACK_STANDALONE=ON
#   cmake --build shell/build --config Release
#   ctest --test-dir shell/build -C Release --output-on-failure
# Qt is dynamically linked. CI's Qt action prepends Qt's bin directory to PATH.

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 6.8.3 EXACT REQUIRED COMPONENTS Concurrent Quick QuickControls2)
qt_standard_project_setup()
qt_policy(SET QTP0001 NEW)
qt_policy(SET QTP0004 NEW)

set(BYTEBACK_STANDALONE ON CACHE BOOL "Build byteback-core without the node.js addon" FORCE)
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../native ${CMAKE_BINARY_DIR}/native-build)

qt_add_executable(byteback-shell
  src/main.cpp
)

qt_add_qml_module(byteback-shell
  URI Byteback
  VERSION 1.0
  QML_FILES
    qml/Main.qml
  SOURCES
    src/drives_model.h
    src/drives_model.cpp
)

target_include_directories(byteback-shell PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../native/include
)
target_link_libraries(byteback-shell PRIVATE
  byteback-core
  Qt6::Concurrent
  Qt6::Quick
  Qt6::QuickControls2
)

enable_testing()
set(shell_smoke_env "QT_QPA_PLATFORM=offscreen")
if(WIN32)
  # The build tree does not deploy Qt DLLs; let the smoke binary resolve them
  # without depending on the developer machine's global PATH.
  list(APPEND shell_smoke_env "PATH=$<TARGET_FILE_DIR:Qt6::Core>")
endif()
add_test(NAME shell_smoke
  COMMAND ${CMAKE_COMMAND} -E env ${shell_smoke_env} $<TARGET_FILE:byteback-shell> --smoke
)
set_tests_properties(shell_smoke PROPERTIES TIMEOUT 15 PASS_REGULAR_EXPRESSION "SMOKE_OK")
