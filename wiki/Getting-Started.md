# Getting Started

## Download & Verify (v2.1.0)

Download the matching release package and per-platform SHA-256 checksum file from GitHub Releases:

- **Windows 10/11 (x64):** `byteback-2.1.0-win64-setup.exe` or `byteback-2.1.0-win64-portable.zip` + `SHA256SUMS-windows.txt` — [install guide](../docs/INSTALL-WINDOWS.md)
- **Linux (amd64):** `byteback-2.1.0-linux-amd64.deb` or portable archive + `SHA256SUMS-linux.txt` — [install guide](../docs/INSTALL-LINUX.md)
- **macOS 13+ (Apple silicon):** `byteback-2.1.0-macos.dmg` + `SHA256SUMS-macos.txt` — [install guide](../docs/INSTALL-MACOS.md)
- **Bootable Rescue ISO:** `byteback-rescue-2.1.0-amd64.iso` + `SHA256SUMS.txt`

Verify on Windows PowerShell before running:

```powershell
Get-FileHash .\byteback-2.1.0-win64-setup.exe -Algorithm SHA256
Get-Content .\SHA256SUMS-windows.txt
```

Because releases are unsigned unless signing secrets are configured, SmartScreen (Windows) or Gatekeeper (macOS) may warn on first run.

## Complete Your First Recovery

1. **Choose a source:** Pick a physical drive, partition, mobile backup/MTP source, or drag-and-drop a disk image (`.img`, `.dd`, `.raw`, `.e01`, `.aff4`, `.vhd`, `.vhdx`, `.vmdk`, `.vdi`, `.qcow2`, `.dmg`).
2. **Review SSD / encryption status:** On SSDs, Byteback runs a 0.5-second hardware TRIM/DRAT/DZAT + entropy pre-flight check and shows a clear diagnostic banner. If the volume is encrypted (BitLocker, VeraCrypt, LUKS1/2, FileVault2, OpenZFS native, eCryptFS, WD Bridge, encrypted iOS backup), unlock it in memory before scanning.
3. **Choose search depth:** Run **Quick search** (fast filesystem metadata recovery across 20 filesystems) or **Deep search** (also scans free space with 400+ streaming parsers, BGC 2.0, and ACR 2.0 camera video reconstruction; supports pause & resume).
4. **Browse, preview, and restore:** Filter with the hierarchical expandable tri-state folder tree, browse Grid image/PDF/video thumbnails or step through previews with the arrow keys, pick a destination folder on a **different physical drive**, and click **Start recovery**.

Toggle **Expert mode** in the left sidebar at any time — even before scanning — for direct access to the Hex Inspector + live Data Interpreter, undo-backed sector/template patching, RAID/LVM2/LDM/Storage Spaces/ZFS/Fusion assembly, OpenSuperClone-class RAW/Split-RAW/E01/AFF4 imaging, SMART health & standalone `byteback-vault-agent` Recovery Vault controls, USN timeline, WinFsp virtual drive mount, interactive Mobile SQLite / Duplicate / Disk Space tables (with CSV export), content search, and HTML forensic reports.

## Build from Source

Requirements (Windows): Windows 10/11 (x64), Visual Studio 2022 (MSVC), CMake 3.20+, Qt 6.8.3 (`msvc2022_64`). Run `scripts/setup-qt.ps1` to install Qt 6.8.3 to `C:\Qt\6.8.3\msvc2022_64`.

```powershell
# Build & test Qt shell + byteback-vault-agent (27 CTest checks)
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
cmake --build shell/build --config Release --parallel 4
ctest --test-dir shell/build -C Release --output-on-failure
shell\build\Release\byteback-shell.exe

# Build & test engine (1,653+ GoogleTest cases)
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
cmake --build engine/build --config Release --target byteback_tests --parallel 4
ctest --test-dir engine/build -C Release -j 8 --output-on-failure
```
