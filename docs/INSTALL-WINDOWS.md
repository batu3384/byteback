# Installing Byteback on Windows

Byteback runs on Windows 10 and 11, 64-bit. Each release offers two downloads:

- `byteback-<version>-win64-setup.exe` — installer. Installs for your user
  account only; no administrator rights are needed.
- `byteback-<version>-win64-portable.zip` — unzip anywhere and run
  `byteback-shell.exe`. Nothing is written to the registry.

## Windows SmartScreen warning

The installer is not code-signed, so Windows SmartScreen may show
**"Windows protected your PC"** the first time you run it. This is expected for
free open-source software without a paid certificate. To continue:

1. Click **More info**.
2. Click **Run anyway**.

Only do this for a file you downloaded from the official GitHub Releases page
of this project.

## Check the download

Each release lists SHA-256 checksums in `SHA256SUMS.txt`. Compare them before
you run anything:

```powershell
Get-FileHash .\byteback-1.0.0-win64-setup.exe -Algorithm SHA256
```

The hash printed must match the line for that file in `SHA256SUMS.txt`.

## Uninstall

Use **Settings → Apps → Installed apps → Byteback → Uninstall**. For the
portable version, delete the folder.

## Where things are stored

- Program files: `%LOCALAPPDATA%\Programs\Byteback` (installer) or the folder you
  unzipped to (portable).
- Scan results and the activity log are kept in a temporary folder while a
  search runs and are removed when the app closes. Recovered files go only to the
  folder you choose.
