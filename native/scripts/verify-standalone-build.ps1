# Verify BYTEBACK_STANDALONE configures and builds byteback-core without the node addon.
# node_modules is not renamed (too invasive) and the tree is not copied (too heavy).
# Proof instead combines a successful fresh configure, no node-addon-api reference in
# configure output, no generated addon project or node include paths in the core
# project, and source inspection for the guard.
$ErrorActionPreference = 'Stop'

$NativeDir = Resolve-Path (Join-Path $PSScriptRoot '..')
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

Write-Host "standalone verification passed: byteback-core built without the node addon"
