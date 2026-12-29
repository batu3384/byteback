# Troubleshooting

## Qt not found when configuring the shell

Install Qt 6.8.3 (MSVC 2022, 64-bit) with `scripts/setup-qt.ps1`, then pass its location:

```powershell
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
```

## The app does not start (missing Qt DLLs)

Add `C:\Qt\6.8.3\msvc2022_64\bin` to `PATH` for development runs, or run the portable build from `dist/byteback-2.1.0-win64/`, which bundles all required Qt DLLs, MSVC runtime files, `byteback-agent.exe`, and `byteback-vault-agent.exe`.

## Checksum file not found in release downloads

Each platform publishes its own SHA-256 checksum file:

- Windows: `SHA256SUMS-windows.txt`
- Linux: `SHA256SUMS-linux.txt`
- macOS: `SHA256SUMS-macos.txt`
- Bootable Rescue ISO: `SHA256SUMS.txt`

## Physical drives cannot be scanned (non-admin notice)

Windows requires administrator rights for raw physical disk reads (Linux and macOS require `sudo` / `CAP_SYS_RAWIO` and macOS **Full Disk Access**). On Windows, click **Restart as admin** in the status bar on the Drives page or launch the installed application from the Start Menu. Disk images can always be scanned without administrator rights.

## SSD TRIM banner reports zeroed free space

On SSDs, Byteback runs a 0.5-second hardware TRIM/DRAT/DZAT + entropy pre-flight check (`bb_probe_trim_status`) before scanning. If the banner reports that deleted sectors are hardware-zeroed, those blocks have already been erased by the SSD controller; stop writing to the drive immediately and check whether Recovery Vault snapshots, VSS shadow copies, or an older backup exist.

## The application shows no drives

Click **Refresh**. If a newly connected USB drive does not appear, verify it is visible in Windows Disk Management (or `lsblk` / `diskutil list`) and click **Refresh** again.

## Recovery says the folder cannot be used

The destination folder must exist, be writable, have enough free space, and live on a **different physical drive** from the one being recovered. Network shares and protected OS folders are rejected by design.

## Background Recovery Vault or SMART service does not start

Background protection runs in the standalone `Qt6Core`-only, `asInvoker` **`byteback-vault-agent.exe`** executable (never `byteback-shell.exe`). For Windows Session 0 SCM mode, ensure Byteback is installed in the protected `%ProgramFiles%\Byteback` directory (no reparse points) and check `%PROGRAMDATA%\Byteback\vault.ini` for synced vault settings.

## Previews are missing for some files (or in WinPE)

Built-in previews decode JPEG/PNG/GIF/BMP/ICO/SVG, WIC formats (HEIC/AVIF/TIFF/RAW), Grid PDF and video thumbnails (with a 64 MiB LRU cache), inline UTF-8 text, OLE2 (`.doc`/`.xls`/`.ppt`) & Office XML (`DOCX/XLSX/PPTX/ODT/ODS/ODP`), archive listings (ZIP/TAR/7z), and 100% in-memory synced video+audio playback. In minimal WinPE images without Media Foundation, `byteback-shell.exe` still boots cleanly thanks to `/DELAYLOAD:mfplat.dll` and `/DELAYLOAD:mfreadwrite.dll`, while audio/video playback gracefully falls back when system codecs are absent.

## Engine or shell tests fail after a clean checkout

Ensure the build trees are configured cleanly and run CTest:

```powershell
# Engine suite (1,653+ GoogleTest cases; 4 optional/admin skipped on non-admin shells)
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
cmake --build engine/build --config Release --target byteback_tests --parallel 4
ctest --test-dir engine/build -C Release -j 8 --output-on-failure

# Qt 6.8.3 shell suite (27 CTest checks)
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
cmake --build shell/build --config Release --parallel 4
ctest --test-dir shell/build -C Release --output-on-failure
```
