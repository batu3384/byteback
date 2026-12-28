# Builds the Windows release artifacts from a finished Release build of the shell
# configured with the same -DBYTEBACK_VERSION as -Version:
#   dist/byteback-<version>-win64/                 staged application folder
#   dist/byteback-<version>-win64-portable.zip     the staged folder, zipped
#   dist/SHA256SUMS.txt                            checksums for every artifact
# Use -SkipZip to stage binaries/DLLs first (e.g. for Authenticode signing before
# archiving), then -ZipOnly to package the signed staging folder into the portable
# zip and emit SHA256SUMS.txt.
# The installer (dist/byteback-<version>-win64-setup.exe) is built by makensis
# from installer/byteback.nsi; see .github/workflows/release-windows.yml.
param(
  [Parameter(Mandatory = $true)][string]$Version,
  [string]$BuildDir = 'shell/build/Release',
  [string]$QtBin = 'C:/Qt/6.8.3/msvc2022_64/bin',
  [string]$OutDir = 'dist',
  [switch]$SkipZip,
  [switch]$ZipOnly
)

$ErrorActionPreference = 'Stop'
if ($SkipZip -and $ZipOnly) {
  throw '-SkipZip and -ZipOnly cannot be combined.'
}

$repo = Split-Path -Parent $PSScriptRoot
$name = "byteback-$Version-win64"
$dist = Join-Path $repo $OutDir
$stage = Join-Path $dist $name

if (-not $ZipOnly) {
  $exe = Join-Path $repo (Join-Path $BuildDir 'byteback-shell.exe')
  if (-not (Test-Path -LiteralPath $exe)) { throw "byteback-shell.exe not found at $exe" }
  if ((Get-Item -LiteralPath $exe).VersionInfo.ProductVersion -ne $Version) {
    throw "byteback-shell.exe version does not match $Version. Reconfigure with -DBYTEBACK_VERSION=$Version."
  }

  $vaultAgentExe = Join-Path $repo (Join-Path $BuildDir 'byteback-vault-agent.exe')
  if (-not (Test-Path -LiteralPath $vaultAgentExe)) {
    throw "byteback-vault-agent.exe not found at $vaultAgentExe"
  }

  # Locate remote LAN recovery agent (byteback-agent.exe) across multi-config and single-config build layouts.
  $buildParent = Split-Path -Parent $BuildDir
  $agentCandidates = @(
    (Join-Path $repo (Join-Path $BuildDir 'byteback-agent.exe')),
    (Join-Path $repo (Join-Path $BuildDir 'engine-build/Release/byteback-agent.exe')),
    (Join-Path $repo (Join-Path $BuildDir 'engine-build/byteback-agent.exe'))
  )
  if ($buildParent) {
    $agentCandidates += (Join-Path $repo (Join-Path $buildParent 'engine-build/Release/byteback-agent.exe'))
    $agentCandidates += (Join-Path $repo (Join-Path $buildParent 'engine-build/byteback-agent.exe'))
  }
  $agentCandidates += (Join-Path $repo 'engine/build/Release/byteback-agent.exe')
  $agentCandidates += (Join-Path $repo 'engine/build/byteback-agent.exe')
  $agentExe = $agentCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

  if (Test-Path -LiteralPath $stage) {
    Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction Stop
  }
  New-Item -ItemType Directory -Force $stage | Out-Null
  Copy-Item -LiteralPath $exe $stage
  Copy-Item -LiteralPath $vaultAgentExe $stage
  if ($agentExe) {
    Copy-Item -LiteralPath $agentExe $stage
  } else {
    Write-Warning 'byteback-agent.exe not found in build directories; omitting remote LAN agent from stage.'
  }

  # windeployqt copies the Qt libraries, the QML plugins the scene imports
  # (Controls, Fluent style, Dialogs) and platform plugins.
  $windeployqt = Join-Path $QtBin 'windeployqt.exe'
  & $windeployqt --release --no-translations --no-opengl-sw `
    --no-system-d3d-compiler --qmldir (Join-Path $repo 'shell/qml') (Join-Path $stage 'byteback-shell.exe')
  if ($LASTEXITCODE -ne 0) { throw "windeployqt failed for byteback-shell.exe with exit code $LASTEXITCODE" }

  # Ensure Qt6Core/Qt6Concurrent imports required by byteback-vault-agent.exe are deployed in the same folder.
  & $windeployqt --release --no-translations --no-opengl-sw `
    --no-system-d3d-compiler (Join-Path $stage 'byteback-vault-agent.exe')
  if ($LASTEXITCODE -ne 0) { throw "windeployqt failed for byteback-vault-agent.exe with exit code $LASTEXITCODE" }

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

  # Verify byteback-vault-agent.exe launches cleanly against the staged Qt6Core/CRT DLLs
  # with Qt stripped from PATH.
  $savedPath = $env:PATH
  try {
    $normalizedQtBin = $QtBin.Replace('/', '\').TrimEnd('\')
    $env:PATH = (($env:PATH -split ';') | Where-Object {
      $_ -and ($_ -notmatch '(?i)[/\\]Qt[/\\]') -and ($_.Replace('/', '\').TrimEnd('\') -ine $normalizedQtBin)
    }) -join ';'
    $stagedVaultAgent = Join-Path $stage 'byteback-vault-agent.exe'
    $vaultOut = & $stagedVaultAgent --version 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $vaultOut -notmatch '(?m)^byteback-vault-agent\b') {
      throw "staged byteback-vault-agent.exe failed DLL self-check: $vaultOut"
    }
  } finally {
    $env:PATH = $savedPath
  }

  Write-Host "staged: $stage"
}

if (-not $SkipZip) {
  if (-not (Test-Path -LiteralPath (Join-Path $stage 'byteback-shell.exe'))) {
    throw "Staged directory incomplete or missing at $stage; run without -ZipOnly first."
  }
  if (-not (Test-Path -LiteralPath (Join-Path $stage 'byteback-vault-agent.exe'))) {
    throw "Staged byteback-vault-agent.exe missing at $stage; run without -ZipOnly first."
  }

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

  Write-Host "portable: $zip"
  Write-Host "checksums: $checksumPath"
}
