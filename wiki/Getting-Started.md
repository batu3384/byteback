# Getting Started

## Use Byteback (Windows 10/11, 64-bit)

1. Download `byteback-<version>-win64-setup.exe` (or `byteback-<version>-win64-portable.zip`) and `SHA256SUMS.txt` from GitHub Releases.
2. Verify the SHA-256 checksum (`Get-FileHash .\byteback-1.1.0-win64-setup.exe -Algorithm SHA256`).
3. Run Byteback. Because releases are currently unsigned, SmartScreen may warn on first run — see [docs/INSTALL-WINDOWS.md](../docs/INSTALL-WINDOWS.md).
4. Pick a physical drive or drag-and-drop a disk image (`.img`, `.dd`, `.raw`, `.e01`, `.vhd`, `.vhdx`, `.vmdk`, `.vdi`, `.qcow2`, `.dmg`).
5. Choose **Quick search** (checks filesystem metadata fast) or **Deep search** (also scans free space by file type; supports pause & resume).
6. Filter, preview, and select the files you want, pick a destination folder on a **different drive**, and click **Start recovery**.

Toggle **Expert mode** in the left sidebar for raw hex inspection, RAID/LVM2/LDM volume assembly, disk imaging, SMART health, USN journal timeline, content search, CSV export, and HTML forensic reports.

## Build from Source

Requirements: Windows 10/11 (x64), Visual Studio 2022 (MSVC), CMake 3.20+, Qt 6.8.3 (`msvc2022_64`). Run `scripts/setup-qt.ps1` to install Qt 6.8.3 to `C:\Qt\6.8.3\msvc2022_64`.

```powershell
# Build & test Qt shell
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
cmake --build shell/build --config Release --parallel 4
ctest --test-dir shell/build -C Release --output-on-failure
shell\build\Release\byteback-shell.exe

# Build & test engine (1,064 GoogleTest cases)
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
cmake --build engine/build --config Release --target byteback_tests --parallel 4
ctest --test-dir engine/build -C Release -j 8 --output-on-failure
```
