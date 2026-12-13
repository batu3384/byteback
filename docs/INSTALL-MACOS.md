# Installing Byteback on macOS

Byteback runs on macOS 13 (Ventura) and later, on Apple silicon. Each release
offers one download:

- `byteback-<version>-macos.dmg` — open it and drag `byteback-shell.app` to
  Applications, or run it directly from the mounted image.

## Gatekeeper warning

The application is not signed with an Apple Developer certificate, so
Gatekeeper may refuse to open it the first time. This is expected for free
open-source software without a paid certificate. To open it:

1. Right-click (or Control-click) `byteback-shell.app` in Finder.
2. Choose **Open**.
3. Confirm with **Open** in the dialog.

Only do this for a file you downloaded from the official GitHub Releases
page of this project.

## Raw disk access needs root

Reading physical drives requires root. Launch the shell from Terminal with
sudo when you scan physical disks:

```
sudo /Applications/byteback-shell.app/Contents/MacOS/byteback-shell
```

Scanning disk *image files* needs no elevated rights. Run unprivileged
whenever you work with images — that is the safer habit.

On macOS you may additionally need to grant the disk or Terminal
**Full Disk Access** in System Settings → Privacy & Security before raw
devices open successfully.

## Check the download

Each release lists SHA-256 checksums for every platform in `SHA256SUMS-merged.txt`.
Compare the line for the `.dmg` you downloaded:

```
shasum -a 256 byteback-2.0.0-macos.dmg
grep dmg SHA256SUMS-merged.txt
```
