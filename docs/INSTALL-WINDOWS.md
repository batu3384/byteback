# Installing Byteback on Windows

Byteback runs on Windows 10 and 11, 64-bit. Each release offers two downloads:

- `byteback-<version>-win64-setup.exe` — machine-wide installer. Starting
  with 1.1, it needs administrator rights and installs only in
  `%ProgramFiles%\Byteback`.
- `byteback-<version>-win64-portable.zip` — extract to a private folder and
  run `byteback-shell.exe`. No installer is needed.

Byteback 1.1 and later request administrator rights when the application
starts. Windows requires these rights for raw physical disk reads. Do not
run the portable application from a directory shared with untrusted users.

## Windows SmartScreen warning

The installer is not code-signed, so Windows SmartScreen may show
**"Windows protected your PC"** the first time you run it. This is expected for
free open-source software without a paid certificate. To continue:

1. Click **More info**.
2. Click **Run anyway**.

Only do this for a file you downloaded from the official GitHub Releases page
of this project.

## Check the download

Each release lists SHA-256 checksums in `SHA256SUMS-merged.txt`. Compare them before
you run anything:

```powershell
Get-FileHash .\byteback-2.0.0-win64-setup.exe -Algorithm SHA256
```

The hash printed must match the line for that file in `SHA256SUMS-merged.txt`.

## Uninstall

Use **Settings → Apps → Installed apps → Byteback → Uninstall**. For the
portable version, delete the folder.

## Upgrade from 1.0

Uninstall the old per-user copy through Windows Settings, then install 1.1.
The new installer does not copy executables, DLLs or configuration from the
old directory. It does not remove the old copy automatically. For later
upgrades, uninstall the existing machine-wide copy first. Uninstall leaves
user settings and recovered files outside the installation directory alone.

## Where things are stored

- Program files: `%ProgramFiles%\Byteback` (installer) or the folder you
  unzipped to (portable).
- Saved scan sessions (scan database, metadata, and activity log) are stored
  under `%LOCALAPPDATA%\Byteback\sessions` (off the evidence drive whenever
  another drive is available) so paused or interrupted searches can be reopened
  or resumed. Sessions are kept until you delete them in **Recent sessions** or
  automatically pruned after 30 days. Recovered files go only to the folder you
  choose.
- **About Byteback → Save diagnostics** exports the latest application events
  to a new text file. Diagnostics stay in memory until you export them. The
  report includes the app version, timestamps and event names, not disk
  contents, file names, paths or passwords. Save it away from the drive you
  want to recover.
