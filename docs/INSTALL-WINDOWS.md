# Installing Byteback on Windows

Byteback runs on Windows 10 and 11, 64-bit (and boots in minimal WinPE
environments thanks to `/DELAYLOAD:mfplat.dll` and `/DELAYLOAD:mfreadwrite.dll`).
Each release offers two Windows downloads:

- `byteback-<version>-win64-setup.exe` — machine-wide installer. It requires
  administrator rights and installs exclusively into `%ProgramFiles%\Byteback`
  with a protected read-only ACL for ordinary users.
- `byteback-<version>-win64-portable.zip` — extract to a private folder and
  run `byteback-shell.exe`. No installer is needed.

Both packages include `byteback-shell.exe` (desktop UI, `requireAdministrator`
for raw physical disk reads), `byteback-agent.exe` (read-only TLS 1.3 LAN
agent), and `byteback-vault-agent.exe` (lightweight `Qt6Core`-only, `asInvoker`
background agent for Recovery Vault snapshots and SMART monitoring). Do not run
the portable application from a directory shared with untrusted users.

## Windows SmartScreen warning

Unless built with configured Authenticode signing secrets, the installer is
unsigned, so Windows SmartScreen may show **"Windows protected your PC"** the
first time you run it. This is expected for free open-source software without a
paid certificate. To continue:

1. Click **More info**.
2. Click **Run anyway**.

Only do this for a file you downloaded from the official GitHub Releases page
of this project.

## Check the download

Each Windows release lists SHA-256 checksums in `SHA256SUMS-windows.txt`
(matching `.github/workflows/release-windows.yml`). Compare them before you run
anything:

```powershell
Get-FileHash .\byteback-2.1.0-win64-setup.exe -Algorithm SHA256
Get-Content .\SHA256SUMS-windows.txt
```

The hash printed must match the line for that file in `SHA256SUMS-windows.txt`.

## Uninstall

Use **Settings → Apps → Installed apps → Byteback → Uninstall**. If you enabled
the optional Recovery Vault Windows service, the uninstaller cleans it up
safely. For the portable version, delete the folder.

## Upgrade from 1.0

Uninstall the old per-user 1.0 copy through Windows Settings, then install the
new version. The machine-wide installer does not copy executables, DLLs, or
configuration from the old directory and does not remove the old copy
automatically. For later upgrades, uninstall the existing machine-wide copy
first. Uninstall leaves user settings and recovered files outside the
installation directory alone.

## Where things are stored

- Program files: `%ProgramFiles%\Byteback` (installer) or the folder you
  unzipped to (portable).
- Saved scan sessions (scan database, metadata, and hash-chained activity log)
  are stored under `%LOCALAPPDATA%\Byteback\sessions` (off the evidence drive
  whenever another drive is available) so paused or interrupted searches can be
  reopened or resumed. Sessions are kept until you delete them in **Recent
  sessions** or automatically pruned after 30 days. Recovered files go only to
  the folder you choose.
- Optional Recovery Vault / SMART background service configuration is stored
  under `%PROGRAMDATA%\Byteback\vault.ini` so the Session 0
  `byteback-vault-agent` service stays synced with the desktop app while
  verifying `%ProgramFiles%` non-reparse ACL integrity.
- **About Byteback → Save diagnostics** exports the latest application events
  to a new text file. Diagnostics stay in memory until you export them. The
  report includes the app version, timestamps, and event names — never disk
  contents, file names, paths, or passwords. Save it away from the drive you
  want to recover.
