# Verify BYTEBACK_STANDALONE configures and builds byteback-core without the node addon.
# node_modules is not renamed (too invasive) and the tree is not copied (too heavy).
# Proof instead combines a successful fresh configure, no node-addon-api reference in
# configure output, no generated addon project or node include paths in the core
# project, source inspection for the guard, and a throwaway parent-project
# add_subdirectory consumer build matching the planned Qt shell shape.
$ErrorActionPreference = 'Stop'

$NativeDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$BuildDir = Join-Path $NativeDir 'build-standalone-test'
$CMakeLists = Join-Path $NativeDir 'CMakeLists.txt'

if (Test-Path $BuildDir) {
  Remove-Item -Recurse -Force $BuildDir
}
New-Item -ItemType Directory -Path $BuildDir | Out-Null

$configureArgs = @(
  '-S', $NativeDir,
  '-B', $BuildDir,
  '-A', 'x64',
  '-DBYTEBACK_STANDALONE=ON',
  '-DBYTEBACK_BUILD_TESTS=ON'
)
# Windows PowerShell converts native stderr to ErrorRecords; do not let a
# configure warning abort capture before the checks below can report it.
$ErrorActionPreference = 'Continue'
$configureOutput = & cmake @configureArgs 2>&1 | Out-String
$configureExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
Write-Host $configureOutput

if ($configureExit -ne 0) {
  throw "standalone configure failed"
}
if ($configureOutput -match 'node-addon-api') {
  throw "standalone configure referenced node-addon-api"
}

$cmakeText = Get-Content $CMakeLists -Raw
if ($cmakeText -notmatch 'option\(BYTEBACK_STANDALONE\s+"Build byteback-core without node\.js addon"\s+OFF\)') {
  throw "BYTEBACK_STANDALONE option missing"
}
if ($cmakeText -notmatch '(?ms)if\(NOT BYTEBACK_STANDALONE\).*?node-addon-api.*?endif\(\)') {
  throw "node-addon-api resolution is not inside if(NOT BYTEBACK_STANDALONE)"
}

if (Test-Path (Join-Path $BuildDir 'byteback_engine.vcxproj')) {
  throw "shared node addon target was generated in standalone mode"
}
$coreProjectPath = Join-Path $BuildDir 'byteback-core.vcxproj'
if (-not (Test-Path $coreProjectPath)) {
  throw "byteback-core target was not generated"
}
$coreProject = Get-Content $coreProjectPath -Raw
if ($coreProject -match 'node-addon-api|\.cmake-js') {
  throw "byteback-core still carries node include paths in standalone mode"
}
if (-not (Test-Path (Join-Path $BuildDir 'byteback_tests.vcxproj'))) {
  throw "byteback_tests target was not generated"
}

& cmake --build $BuildDir --config Release --target byteback-core
if ($LASTEXITCODE -ne 0) {
  throw "byteback-core standalone build failed"
}

# Prove the planned shell consumption shape: a parent project adds native as a
# subproject and links a trivial facade consumer against byteback-core.
$ConsumerRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("byteback-standalone-consumer-" + [System.IO.Path]::GetRandomFileName())
$ConsumerBuild = Join-Path $ConsumerRoot 'build'
New-Item -ItemType Directory -Path $ConsumerRoot | Out-Null
$NativeDirForward = $NativeDir.Replace([char]92, [char]47)

$consumerCMake = @"
cmake_minimum_required(VERSION 3.20)
project(byteback_standalone_consumer LANGUAGES CXX)

set(BYTEBACK_STANDALONE ON CACHE BOOL "" FORCE)
add_subdirectory("$NativeDirForward" native-build)

add_executable(standalone_consumer main.cpp)
target_include_directories(standalone_consumer PRIVATE "$NativeDirForward/include")
target_link_libraries(standalone_consumer PRIVATE byteback-core)
"@

$consumerMain = @'
#include <cstdio>
#include "byteback_api.h"

namespace {
void countDrive(const bb_drive_info*, void* user) {
  ++(*static_cast<int*>(user));
}
}

int main() {
  int callbackCount = 0;
  const int result = bb_list_drives(countDrive, &callbackCount);
  std::printf("consumer_result=%d callback_count=%d\n", result, callbackCount);
  return result < 0 ? 1 : 0;
}
'@

[System.IO.File]::WriteAllText((Join-Path $ConsumerRoot 'CMakeLists.txt'), $consumerCMake, [System.Text.Encoding]::ASCII)
[System.IO.File]::WriteAllText((Join-Path $ConsumerRoot 'main.cpp'), $consumerMain, [System.Text.Encoding]::ASCII)

try {
  & cmake -S $ConsumerRoot -B $ConsumerBuild -A x64
  if ($LASTEXITCODE -ne 0) {
    throw "add_subdirectory consumer configure failed"
  }
  if (Test-Path (Join-Path (Join-Path $ConsumerBuild 'native-build') 'byteback_engine.vcxproj')) {
    throw "shared node addon target was generated in add_subdirectory mode"
  }

  & cmake --build $ConsumerBuild --config Release --target standalone_consumer
  if ($LASTEXITCODE -ne 0) {
    throw "add_subdirectory consumer build failed"
  }
} finally {
  Remove-Item -Recurse -Force $ConsumerRoot -ErrorAction SilentlyContinue
}

Write-Host "standalone verification passed: direct and add_subdirectory consumer builds succeeded"
