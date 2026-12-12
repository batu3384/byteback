param([Parameter(Mandatory = $true)][string]$Setup)

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramW6432 'Byteback'
$key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Byteback'
$override = Join-Path $env:RUNNER_TEMP 'byteback-forbidden-install'
if ((Test-Path $root) -or (Test-Path $key) -or (Test-Path $override)) {
    throw 'installer smoke requires a clean Windows runner'
}

function Invoke-Setup([string]$Arguments) {
    (Start-Process -FilePath $Setup -ArgumentList $Arguments -Wait -PassThru).ExitCode
}

$result = Invoke-Setup "/S /D=$override"
if ($result -eq 0 -or (Test-Path $override) -or (Test-Path $root)) {
    throw 'installer accepted a writable custom installation path'
}
if ((Invoke-Setup '/S') -ne 0) { throw 'installation failed' }

$uninstaller = Join-Path $root 'uninstall.exe'
try {
    $registration = Get-ItemProperty -LiteralPath $key
    if ($registration.InstallLocation -ne $root) { throw 'incorrect machine-wide registration' }
    $app = Join-Path $root 'byteback-shell.exe'
    foreach ($path in @($root, $app, (Join-Path $root 'resources/signatures-extended.json'))) {
        $acl = Get-Acl -LiteralPath $path
        $trusted = @('S-1-5-18', 'S-1-5-32-544')
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        $ownerRights = $rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-3-4' }
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -and
            ($path -eq $root -or -not $ownerRights)) {
            throw "unexpected owner: $path"
        }
        $write = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $write) -and
                $rule.IdentityReference.Value -notin $trusted) { throw "writable by untrusted users: $path" }
        }
    }
    if ((Invoke-Setup '/S') -eq 0) { throw 'installer reused an existing directory' }
    $env:QT_QPA_PLATFORM = 'offscreen'
    $out = & $app --smoke 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $out -notmatch '(?m)^SMOKE_OK\b') {
        throw "installed application failed smoke: $out"
    }
} finally {
    if (Test-Path -LiteralPath $uninstaller) {
        $exitCode = (Start-Process -FilePath $uninstaller -ArgumentList '/S' -Wait -PassThru).ExitCode
        if ($exitCode -ne 0) { throw "uninstallation failed: $exitCode" }
    }
}

if ((Test-Path $root) -or (Test-Path $key)) { throw 'uninstallation left the root or registration' }
