<#
.SYNOPSIS
  Builds a bootable Windows PE (WinPE) rescue USB drive or ISO containing Byteback.
.DESCRIPTION
  Uses the Windows Assessment and Deployment Kit (ADK) WinPE add-on (copype / dism / MakeWinPEMedia)
  to stage a minimal read-only Windows PE rescue image with byteback-shell.exe, Qt runtime DLLs,
  and signature catalogs configured to launch automatically at boot via startnet.cmd with software
  Qt Quick rendering enabled (works in WinPE without GPU drivers).
.PARAMETER SourceDir
  Folder containing byteback-shell.exe and deployed Qt DLLs (e.g. dist\byteback-2.0.0-win64 or Release dir).
.PARAMETER IsoPath
  Output bootable ISO path (mutually exclusive with -UsbDrive).
.PARAMETER UsbDrive
  Target removable USB drive letter (e.g. "E:") to format as bootable WinPE media (mutually exclusive with -IsoPath).
#>
param(
  [string]$SourceDir = "",
  [string]$IsoPath = "",
  [string]$UsbDrive = ""
)

$ErrorActionPreference = 'Stop'

# Verify Administrator elevation required by DISM and MakeWinPEMedia.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  throw "Administrator privileges are required to build WinPE boot media. Re-run PowerShell as Administrator."
}

if ([string]::IsNullOrWhiteSpace($IsoPath) -and [string]::IsNullOrWhiteSpace($UsbDrive)) {
  throw "Specify either -IsoPath <file.iso> or -UsbDrive <X:>."
}
if (-not [string]::IsNullOrWhiteSpace($IsoPath) -and -not [string]::IsNullOrWhiteSpace($UsbDrive)) {
  throw "Specify only one of -IsoPath or -UsbDrive."
}

# Reject cmd metacharacters in IsoPath so environment-passed paths are always safe.
if (-not [string]::IsNullOrWhiteSpace($IsoPath)) {
  if ($IsoPath -match '["&|<>^;`\r\n]') {
    throw "Invalid characters in -IsoPath: '$IsoPath'"
  }
}

# Strict removable-drive validation for -UsbDrive: refuse C:, fixed internal disks, or invalid letters.
$validatedUsb = ""
if (-not [string]::IsNullOrWhiteSpace($UsbDrive)) {
  $drv = $UsbDrive.Trim().ToUpper().TrimEnd('\')
  if ($drv.Length -eq 1) { $drv = "${drv}:" }
  if ($drv -notmatch '^[D-Z]:$') {
    throw "Invalid USB drive letter '$UsbDrive'. Must be a removable drive letter between D: and Z: (C: is forbidden)."
  }
  $di = New-Object System.IO.DriveInfo($drv)
  if (-not $di.IsReady) {
    throw "Drive $drv is not ready or does not exist."
  }
  if ($di.DriveType -ne [System.IO.DriveType]::Removable) {
    throw "Refusing to format $drv because DriveType is '$($di.DriveType)' (only Removable USB drives are permitted)."
  }
  $validatedUsb = $drv
}

$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($SourceDir)) {
  $candidates = @(
    $PSScriptRoot,
    (Split-Path -Parent $PSScriptRoot),
    (Join-Path $repo 'dist/byteback-2.0.0-win64'),
    (Join-Path $repo 'shell/build/Release')
  )
  foreach ($c in $candidates) {
    if (Test-Path -LiteralPath (Join-Path $c 'byteback-shell.exe')) {
      $SourceDir = $c
      break
    }
  }
}
if ([string]::IsNullOrWhiteSpace($SourceDir) -or -not (Test-Path -LiteralPath (Join-Path $SourceDir 'byteback-shell.exe'))) {
  throw "byteback-shell.exe not found. Run scripts/package-windows.ps1 first or pass -SourceDir."
}

# Locate Windows ADK WinPE tools.
$adkRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\Assessment and Deployment Kit"
$winpeRoot = Join-Path $adkRoot "Windows Preinstallation Environment"
$dandiset = Join-Path $adkRoot "Deployment Tools\DandISetEnv.bat"
if (-not (Test-Path -LiteralPath $winpeRoot) -or -not (Test-Path -LiteralPath $dandiset)) {
  throw "Windows ADK + WinPE add-on not found at '$adkRoot'. Install 'Windows ADK' and 'Windows PE add-on for the Windows ADK' from Microsoft Learn, then re-run."
}

$workDir = Join-Path $env:TEMP ("byteback-winpe-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
$mountDir = Join-Path $workDir "mount"
Write-Host "[Byteback WinPE] Staging WinPE amd64 workspace in $workDir ..."

# Pass all paths via environment variables instead of string interpolation into cmd.exe.
$env:BB_DANDI = $dandiset
$env:BB_WORKDIR = $workDir
& cmd.exe /d /s /c 'call "%BB_DANDI%" && copype amd64 "%BB_WORKDIR%"'
if ($LASTEXITCODE -ne 0) { throw "copype failed with exit code $LASTEXITCODE" }

$bootWim = Join-Path $workDir "media\sources\boot.wim"
try {
  Write-Host "[Byteback WinPE] Mounting boot.wim ..."
  & dism.exe /Mount-Image /ImageFile:"$bootWim" /Index:1 /MountDir:"$mountDir"
  if ($LASTEXITCODE -ne 0) { throw "DISM mount failed." }

  $bbTarget = Join-Path $mountDir "Program Files\Byteback"
  New-Item -ItemType Directory -Force -Path $bbTarget | Out-Null
  Write-Host "[Byteback WinPE] Copying Byteback binaries and signature catalogs ..."
  Copy-Item -Path (Join-Path $SourceDir '*') -Destination $bbTarget -Recurse -Force

  # Force Qt Quick software renderer inside WinPE where Direct3D/GPU drivers are absent.
  $startnet = Join-Path $mountDir "Windows\System32\startnet.cmd"
  @"
@echo off
wpeinit
set QT_QUICK_BACKEND=software
echo Starting Byteback Read-Only Recovery Environment...
cd /d "X:\Program Files\Byteback"
start "" "X:\Program Files\Byteback\byteback-shell.exe"
"@ | Set-Content -LiteralPath $startnet -Encoding ASCII

  Write-Host "[Byteback WinPE] Committing boot.wim ..."
  & dism.exe /Unmount-Image /MountDir:"$mountDir" /Commit
  if ($LASTEXITCODE -ne 0) { throw "DISM unmount/commit failed." }

  if (-not [string]::IsNullOrWhiteSpace($IsoPath)) {
    Write-Host "[Byteback WinPE] Creating bootable ISO at $IsoPath ..."
    $env:BB_ISOOUT = $IsoPath
    & cmd.exe /d /s /c 'call "%BB_DANDI%" && MakeWinPEMedia /ISO /F "%BB_WORKDIR%" "%BB_ISOOUT%"'
    if ($LASTEXITCODE -ne 0) { throw "MakeWinPEMedia /ISO failed." }
    Write-Host "[Byteback WinPE] Success: $IsoPath"
  } else {
    Write-Host "[Byteback WinPE] Writing bootable USB drive $validatedUsb ..."
    $env:BB_USBOUT = $validatedUsb
    & cmd.exe /d /s /c 'call "%BB_DANDI%" && MakeWinPEMedia /UFD /F "%BB_WORKDIR%" %BB_USBOUT%'
    if ($LASTEXITCODE -ne 0) { throw "MakeWinPEMedia /UFD failed." }
    Write-Host "[Byteback WinPE] Success: bootable WinPE USB ready on $validatedUsb"
  }
} finally {
  if (Test-Path -LiteralPath (Join-Path $mountDir "Windows")) {
    & dism.exe /Unmount-Image /MountDir:"$mountDir" /Discard | Out-Null
  }
  if (Test-Path -LiteralPath $workDir) {
    Remove-Item -Recurse -Force -LiteralPath $workDir -ErrorAction SilentlyContinue
  }
}
