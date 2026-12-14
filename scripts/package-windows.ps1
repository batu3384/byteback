# Builds the Windows release artifacts from a finished Release build of the shell
# configured with the same -DBYTEBACK_VERSION as -Version:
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
if ((Get-Item -LiteralPath $exe).VersionInfo.ProductVersion -ne $Version) {
  throw "byteback-shell.exe version does not match $Version. Reconfigure with -DBYTEBACK_VERSION=$Version."
}

$name = "byteback-$Version-win64"
$dist = Join-Path $repo $OutDir
$stage = Join-Path $dist $name
if (Test-Path -LiteralPath $stage) {
  Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction Stop
}
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item $exe $stage

# windeployqt copies the Qt libraries, the QML plugins the scene imports
# (Controls, Fluent style, Dialogs) and platform plugins.
& (Join-Path $QtBin 'windeployqt.exe') --release --no-translations --no-opengl-sw `
  --no-system-d3d-compiler --qmldir (Join-Path $repo 'shell/qml') (Join-Path $stage 'byteback-shell.exe')
if ($LASTEXITCODE -ne 0) { throw "windeployqt failed with exit code $LASTEXITCODE" }

# windeployqt deploys only the Windows platform plugin. The offscreen plugin is
# what headless runs (CI smoke tests) load, so it is copied explicitly.
$qtRoot = Split-Path -Parent $QtBin
$platforms = Join-Path $stage 'platforms'
New-Item -ItemType Directory -Force $platforms | Out-Null
Copy-Item (Join-Path $qtRoot 'plugins/platforms/qoffscreen.dll') $platforms

# Ensure WebP, TIFF, JPEG, GIF, ICO, and SVG image format plugins are bundled for preview decoding.
$imgFmtDir = Join-Path $stage 'imageformats'
New-Item -ItemType Directory -Force $imgFmtDir | Out-Null
foreach ($imgDll in @('qjpeg.dll', 'qgif.dll', 'qico.dll', 'qsvg.dll', 'qtiff.dll', 'qwebp.dll')) {
  $srcImg = Join-Path $qtRoot "plugins/imageformats/$imgDll"
  if (Test-Path -LiteralPath $srcImg) {
    Copy-Item -LiteralPath $srcImg $imgFmtDir -Force
  }
}

# Preserve standard Qt Turkish dialog translations (Open/Cancel/Yes/No) alongside app translations.
$qtTr = Join-Path $qtRoot 'translations/qtbase_tr.qm'
if (Test-Path -LiteralPath $qtTr) {
  $trDir = Join-Path $stage 'translations'
  New-Item -ItemType Directory -Force $trDir | Out-Null
  Copy-Item -LiteralPath $qtTr $trDir
}

# Verify MSVC C++ runtime DLLs are staged so the portable zip works on clean Windows installs.
$requiredRuntime = @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll')
$sys32 = Join-Path $env:WINDIR 'System32'
foreach ($dll in $requiredRuntime) {
  $destDll = Join-Path $stage $dll
  if (-not (Test-Path -LiteralPath $destDll)) {
    $srcDll = Join-Path $sys32 $dll
    if (Test-Path -LiteralPath $srcDll) {
      Copy-Item -LiteralPath $srcDll $destDll
    } else {
      throw "Required MSVC runtime DLL missing from stage and System32: $dll"
    }
  }
}

Copy-Item (Join-Path $repo 'LICENSE'), (Join-Path $repo 'README.md') $stage
Copy-Item (Join-Path $repo 'docs/INSTALL-WINDOWS.md') $stage
$resources = Join-Path $stage 'resources'
New-Item -ItemType Directory -Force $resources | Out-Null
Copy-Item (Join-Path $repo 'resources/signatures-extended.json'), `
          (Join-Path $repo 'resources/signatures-supplement.json'), `
          (Join-Path $repo 'resources/signatures-pro.json') $resources
$scriptsDir = Join-Path $stage 'scripts'
New-Item -ItemType Directory -Force $scriptsDir | Out-Null
Copy-Item (Join-Path $repo 'scripts/build-winpe-usb.ps1') $scriptsDir

# Zip with a top-level folder so extraction never scatters DLLs into the target directory.
$zip = Join-Path $dist "$name-portable.zip"
if (Test-Path -LiteralPath $zip) {
  Remove-Item -Force -LiteralPath $zip -ErrorAction Stop
}
Compress-Archive -Path $stage -DestinationPath $zip

# Emit SHA256SUMS.txt covering portable archive and any matching installer in dist/.
$checksumPath = Join-Path $dist 'SHA256SUMS.txt'
$targets = @($zip)
$setupExe = Join-Path $dist "$name-setup.exe"
if (Test-Path -LiteralPath $setupExe) { $targets += $setupExe }
$lines = foreach ($item in $targets) {
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $item).Hash.ToLowerInvariant()
  "$h  $(Split-Path -Leaf $item)"
}
Set-Content -LiteralPath $checksumPath -Value $lines -Encoding ASCII

Write-Host "staged: $stage"
Write-Host "portable: $zip"
Write-Host "checksums: $checksumPath"
