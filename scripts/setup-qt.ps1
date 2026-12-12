# Provision the pinned Qt kit used by the Byteback shell.
# Idempotent: an existing complete C:\Qt\6.8.3\msvc2022_64 install is reused.
$ErrorActionPreference = 'Stop'

$QtVersion = '6.8.3'
$QtArch = 'win64_msvc2022_64'
$QtKitDir = 'msvc2022_64'
$QtRoot = 'C:\Qt'
$AqtPackage = 'aqtinstall'
$AqtVersion = '3.3.0'
$AqtSpec = "$AqtPackage==$AqtVersion"
# Exact pin only: --require-hashes needs a large generated multi-interpreter lock
# because aqtinstall's dependency closure uses platform/Python-version-specific wheels.

$QtHome = Join-Path $QtRoot (Join-Path $QtVersion $QtKitDir)
$QmakePath = Join-Path $QtHome 'bin\qmake.exe'
$QtQuickConfigPath = Join-Path $QtHome 'lib\cmake\Qt6Quick\Qt6QuickConfig.cmake'
$QtQuickControls2ConfigPath = Join-Path $QtHome 'lib\cmake\Qt6QuickControls2\Qt6QuickControls2Config.cmake'

function Test-CommandSuccess {
  param(
    [string]$Command,
    [string[]]$Arguments
  )

  if (-not (Get-Command $Command -ErrorAction SilentlyContinue)) {
    return $false
  }

  $ErrorActionPreference = 'Continue'
  & $Command @Arguments *> $null
  $success = ($LASTEXITCODE -eq 0)
  $ErrorActionPreference = 'Stop'
  return $success
}

function Get-PythonPackageVersion {
  param(
    [string]$Python,
    [string]$Package
  )

  $ErrorActionPreference = 'Continue'
  $output = & $Python -c 'import importlib.metadata as m, sys; print(m.version(sys.argv[1]))' $Package 2>$null
  $exitCode = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($exitCode -ne 0 -or -not $output) {
    return $null
  }
  return ($output | Select-Object -First 1).Trim()
}

function Resolve-Python {
  foreach ($candidate in @('python', 'py')) {
    if (Test-CommandSuccess $candidate @('-c', 'import sys, pip; sys.exit(0 if sys.version_info >= (3, 9) else 1)')) {
      return $candidate
    }
  }

  throw 'Python 3.9+ with pip was not found. Install Python or enable the py launcher, then re-run scripts/setup-qt.ps1.'
}

if (Test-Path $QmakePath) {
  Write-Host "Qt $QtVersion already exists at $QtHome; skipping download."
} else {
  $python = Resolve-Python

  Write-Host "Ensuring $AqtSpec with pip..."
  & $python -m pip install --user --upgrade $AqtSpec
  if ($LASTEXITCODE -ne 0) {
    throw "pip failed to install $AqtSpec. Re-run scripts/setup-qt.ps1 after fixing the pip error above."
  }

  $installedAqtVersion = Get-PythonPackageVersion $python $AqtPackage
  if ($installedAqtVersion -ne $AqtVersion) {
    throw "$AqtPackage $AqtVersion is required, but Python reports version '$installedAqtVersion'. Fix the pip environment, then re-run scripts/setup-qt.ps1."
  }
  if (-not (Test-CommandSuccess $python @('-m', 'aqt', 'version'))) {
    throw "$AqtPackage $AqtVersion is installed but '$python -m aqt' cannot run. Reinstall it with: $python -m pip install --user --force-reinstall $AqtSpec"
  }

  Write-Host "Installing Qt $QtVersion ($QtArch) to $QtRoot..."
  Write-Host 'This downloads several gigabytes and can take a long time.'
  $installArgs = @(
    '-m',
    'aqt',
    'install-qt',
    'windows',
    'desktop',
    $QtVersion,
    $QtArch,
    '-O',
    $QtRoot,
    '--modules',
    'qtimageformats'
  )
  & $python @installArgs
  if ($LASTEXITCODE -ne 0) {
    throw "aqt install-qt failed with exit code $LASTEXITCODE. Re-run scripts/setup-qt.ps1; the existing-file check makes retry safe."
  }
}

if (-not (Test-Path $QmakePath)) {
  throw "Qt install finished but $QmakePath is missing. Remove $QtHome and re-run scripts/setup-qt.ps1."
}
foreach ($QtCmakeConfig in @($QtQuickConfigPath, $QtQuickControls2ConfigPath)) {
  if (-not (Test-Path $QtCmakeConfig)) {
    throw "Qt Quick cmake config is missing at $QtCmakeConfig. The $QtKitDir desktop install is incomplete; remove $QtHome and re-run scripts/setup-qt.ps1."
  }
}

$qmakeVersion = (& $QmakePath -v | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
  throw "qmake exists but failed to run: $QmakePath"
}
if ($qmakeVersion -notmatch [regex]::Escape("Qt version $QtVersion")) {
  throw "qmake did not report Qt $QtVersion. Output: $qmakeVersion"
}

Write-Host $qmakeVersion
Write-Host "Qt Quick cmake packages verified: $QtQuickConfigPath, $QtQuickControls2ConfigPath"
$QtPrefixPath = $QtHome -replace '\\', '/'
Write-Host "CMAKE_PREFIX_PATH=$QtPrefixPath"
Write-Host "Use: cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=$QtPrefixPath -DBYTEBACK_STANDALONE=ON"
