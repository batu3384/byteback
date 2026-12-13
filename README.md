# Byteback

Free, open-source, read-only data recovery for Windows, macOS, and Linux. Pick a physical drive or disk image, run a quick or deep search, preview recovered candidates, and restore files safely to a separate destination — or recover a PC over the LAN with the read-only `byteback-agent`, or boot the machine from the Byteback rescue media.

## Key Capabilities

- **Read-only & evidence-safe by design.** Source media are opened strictly read-only. Recovery, CSV/HTML reports, and disk imaging refuse destinations on the scanned physical disk, and scan databases stay off the evidence drive whenever another volume is available.
- **Honest per-file reporting.** Every selected file is reported as recovered or not recovered with a plain-language reason — never silently truncated or handed back unverified.
- **Studio-grade Qt 6 / QML desktop UI.** Recessed left navigation rail, Carbon Studio (Dark) and Swiss Alabaster (Light) themes with automatic Windows 11 DWM titlebar sync, 100% English & Turkish localization (`446/446` strings), live results streaming, collapsible folder tree, inline image/RAW/Office/text preview, and keyboard shortcuts (`Ctrl+F`, `Ctrl+A`, `Esc`).
- **Resumable 30-day sessions.** Deep scans persist under `%LOCALAPPDATA%\Byteback\sessions` so paused or interrupted searches can be reopened, browsed, or resumed cleanly (including password-protected encrypted sessions).
- **Integrated Expert & Forensic Suite.** Toggle *Expert mode* in the left sidebar for:
  - Raw source and selected-file hex inspector with Shannon entropy and hex/ASCII pattern search
  - Multi-disk RAID `0 / 1 / 1E / 5 / 6 / 10 / JBOD`, LVM2, and Windows LDM assembly with degraded (`missing`) reconstruction and live boot-signature preview
  - Resumable RAW and Expert Witness (`.E01`) disk imaging with bad-sector telemetry and dual MD5 + SHA-256 verification
  - Lost-partition discovery, SMART (ATA + NVMe) health telemetry, NTFS USN journal timeline, stoppable file-content search (literal & regex), tamper-evident SHA-256 activity-log verification, CSV export, and HTML forensic case reports

## Supported Targets & Formats (v1.1.0)

| Layer | Supported |
|---|---|
| **Sources & Virtual Disks** | Physical drives, `.img`, `.dd`, `.raw`, `.e01`, `.vhd`, `.vhdx` (streaming >64 MiB), `.vmdk`, `.vdi`, `.qcow2`, `.dmg`, whole-drive or per-partition scans |
| **Filesystems** | NTFS (MFT, `$ATTRIBUTE_LIST`, LZNT1 compression, ADS, USN v2/v3, VSS), FAT12/16/32, exFAT (`NoFatChain`, Allocation Bitmap), ext2/3/4 (64-bit GDT, inline data, jbd2 journal), XFS (v4/v5, unlinked AGI), Btrfs (chunks, subvolumes, inline extents, stale roots), APFS (container/volume OMAP, catalog B-tree, checkpoints), HFS+/HFSX, ISO 9660, UDF, ReFS (container translation, metadata B+tree walk), ZFS (+RAID-Z) |
| **Carving** | 600+ built-in and curated JSON signatures (`resources/signatures-extended.json`, `signatures-supplement.json`) with structural size parsers, nonzero-offset magic matching (DICOM, LHA), and Bifragment Gap Carving (BGC) |
| **Encryption** | BitLocker (password `0x2000`, 48-digit recovery key `0x0800`, FVEK hex), LUKS1/LUKS2 passphrases, and APFS FileVault2 with runtime x86-64 AES-NI acceleration |
| **Multi-Disk** | RAID 0/1/1E/5/6/10/JBOD, mdadm, Intel IMSM, SNIA DDF, LVM2, Windows LDM, Storage Spaces, ZFS RAID-Z |
| **Remote & Media** | `byteback-agent` read-only LAN scanning over TLS 1.3 (one-time pairing token), bootable Debian rescue ISO with kiosk autostart |

### Known Limitations

- Metadata-free RAID 5/6 parity guesses require explicit layout verification and live preview before scanning or imaging.
- BitLocker TPM-only protectors without a user password, recovery key, or FVEK are not bypassed.
- VeraCrypt support is partial (standard volumes, SHA-256/SHA-512/BLAKE2s derivation paths).

## Download

Releases are published on the GitHub Releases page with `SHA256SUMS.txt` and build-provenance attestations:

- Windows 10/11 (64-bit): `byteback-<version>-win64-setup.exe` installer or `byteback-<version>-win64-portable.zip` — [install notes](docs/INSTALL-WINDOWS.md)
- Linux (amd64): `byteback-<version>-linux-amd64.deb` or portable tree — [install notes](docs/INSTALL-LINUX.md)
- macOS 13+ (Apple silicon): `byteback-<version>-macos.dmg` — [install notes](docs/INSTALL-MACOS.md)
- Rescue media: `byteback-rescue-<version>-amd64.iso` — bootable USB image for offline recovery

Releases are currently unsigned, so Windows SmartScreen and macOS Gatekeeper may warn on first run.

## Build from Source

Requirements: Windows 10/11 (x64), Visual Studio 2022 (MSVC C++ tools), CMake 3.20+, and Qt 6.8.3 (`msvc2022_64`). Run `scripts/setup-qt.ps1` to install Qt 6.8.3 to `C:\Qt\6.8.3\msvc2022_64`.

```powershell
# Engine unit tests (1,064 GoogleTest cases)
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
cmake --build engine/build --config Release --target byteback_tests --parallel 4
ctest --test-dir engine/build -C Release -j 8 --output-on-failure

# Qt 6 desktop shell and test suite (22 CTest checks)
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
cmake --build shell/build --config Release --parallel 4
ctest --test-dir shell/build -C Release --output-on-failure
```

Run locally: `shell\build\Release\byteback-shell.exe`.

## Repository Layout

| Path | Contents |
|---|---|
| `engine/` | C++17 recovery engine (`byteback-core`), C ABI facade (`include/byteback_api.h`), GoogleTest suite, libFuzzer harnesses |
| `shell/` | Qt 6.8 / QML desktop application, C++ controllers, EN/TR translations, QML & lifecycle tests |
| `resources/` | Application icons and curated file-signature JSON overlays |
| `installer/` | NSIS machine-wide Windows installer script (`byteback.nsi`) |
| `scripts/` | Qt provisioning, Windows packaging, installer verification, fixture generation, git identity setup |
| `docs/` | Architecture, security model, install guide, competitor-parity roadmap (`docs/COMPETITOR_PARITY_ROADMAP.md`), design specs |
| `wiki/` | User and developer wiki pages synced to the GitHub Wiki |
| `PLAN.md` | v1.1.0 engineering audit & delivery ledger |

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Engine/facade/shell architecture and threading model
- [docs/COMPETITOR_PARITY_ROADMAP.md](docs/COMPETITOR_PARITY_ROADMAP.md) — Phase-by-phase engineering plan for v1.2–v2.0 parity with commercial leaders
- [docs/dev/SECURITY-MODEL.md](docs/dev/SECURITY-MODEL.md) — Privilege boundaries, threat model, and sanitizer checks
- [docs/INSTALL-WINDOWS.md](docs/INSTALL-WINDOWS.md) — Windows installation, checksum verification, and SmartScreen notes
- [AGENTS.md](AGENTS.md) — Developer & AI agent build/test conventions
- [CHANGELOG.md](CHANGELOG.md) — Release history

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) (run `scripts/setup-git-identity.ps1` to configure author identity). Licensed under the [MIT License](LICENSE).
