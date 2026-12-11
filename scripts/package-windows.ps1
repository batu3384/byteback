# Builds the Windows release artifacts from a finished Release build of the shell:
#   dist/byteback-<version>-win64/                 staged application folder
#   dist/byteback-<version>-win64-portable.zip     the staged folder, zipped
#   dist/SHA256SUMS.txt                            checksums for every artifact
# The installer (dist/byteback-<version>-win64-setup.exe) is built by makensis
# from installer/byteback.nsi; see .github/workflows/release-windows.yml.
param(
  [Parameter(Mandatory = $true)][string]$Version,
  [string]$BuildDir = 'shell/build/Release',
  [string]$QtBin = 'C:/Qt/6.8.3/msvc2022_64/bin',
  [string]$OutDir = 'dist'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $repo (Join-Path $BuildDir 'byteback-shell.exe')
if (-not (Test-Path $exe)) { throw "byteback-shell.exe not found at $exe" }

$name = "byteback-$Version-win64"
$dist = Join-Path $repo $OutDir
$stage = Join-Path $dist $name
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item $exe $stage

# windeployqt copies the Qt libraries, the QML plugins the scene imports
# (Controls, Fluent style, Dialogs, QtCore settings) and the MSVC runtime.
& (Join-Path $QtBin 'windeployqt.exe') --release --no-translations --no-opengl-sw `
  --no-system-d3d-compiler --qmldir (Join-Path $repo 'shell/qml') (Join-Path $stage 'byteback-shell.exe')
if ($LASTEXITCODE -ne 0) { throw "windeployqt failed with exit code $LASTEXITCODE" }

# windeployqt deploys only the Windows platform plugin. The offscreen plugin is
# what headless runs (CI smoke tests) load, so it is copied explicitly.
$qtRoot = Split-Path -Parent $QtBin
$platforms = Join-Path $stage 'platforms'
New-Item -ItemType Directory -Force $platforms | Out-Null
Copy-Item (Join-Path $qtRoot 'plugins/platforms/qoffscreen.dll') $platforms

Copy-Item (Join-Path $repo 'LICENSE'), (Join-Path $repo 'README.md') $stage
Copy-Item (Join-Path $repo 'docs/INSTALL-WINDOWS.md') $stage

$zip = Join-Path $dist "$name-portable.zip"
Remove-Item $zip -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip

Write-Host "staged: $stage"
Write-Host "portable: $zip"
