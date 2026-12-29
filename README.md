# Byteback

Free, open-source, evidence-safe data recovery for Windows, macOS, and Linux. Pick a physical drive, partition, disk image, mobile backup, or RAID/NAS array, run a quick or deep search, preview recovered candidates, and restore files safely to a separate destination — or recover a PC over the LAN with the read-only `byteback-agent`, or boot the machine from the Byteback rescue media.

## Key Capabilities

- **Read-only by default & forensically bounded.** Source media are opened strictly read-only (`GENERIC_READ` / `O_RDONLY`). Recovery, CSV/HTML reports, and disk imaging refuse destinations on the scanned physical disk, and scan databases stay off the evidence drive whenever another volume is available. Expert write tools (hex sector/template patching, MBR/GPT partition-table repair, raw disk cloning) are strictly opt-in, enforce fail-closed multi-disk OS/EFI/boot/pagefile guards, require a unique non-existent undo backup outside the source, and record hash-chained entries in `AuditLogger`.
- **Honest per-file reporting & 0.5s SSD TRIM diagnostics.** Every selected file is reported as recovered or not recovered with a plain-language reason — never silently truncated or handed back unverified. Before scanning an SSD, a 0.5-second hardware TRIM/DRAT/DZAT and stratified free-space entropy probe (`bb_probe_trim_status`) reports actual recovery likelihood up front.
- **Modular Qt 6.8.3 / QML desktop UI.** Recessed left navigation rail with pre-scan access to all Expert tools, visual drive pickers, Carbon Studio (Dark) and Swiss Alabaster (Light) themes with automatic Windows 11 DWM titlebar sync, 100% English & Turkish localization (`896/896` strings, `0` unfinished, `0` mojibake), hierarchical tri-state folder tree, grid PDF/Video thumbnails with 64 MiB LRU cache, arrow-key preview sync, interactive Mobile SQLite / Duplicate / Disk Space tables with CSV export, and keyboard shortcuts (`Ctrl+F`, `Ctrl+A`, `Esc`).
- **50M-file scale & resumable 30-day sessions.** Deep scans persist under `%LOCALAPPDATA%\Byteback\sessions` with an $O(\log N)$ AVL interval-tree deduplicator, $O(1)$-RAM keyset resume (`bb_scan_resume`), external-content FTS5 indexing, lock-free 128-bit MD5 + Bloom NSRL filtering, and full password-protected session reopening.
- **Lightweight background protection (`byteback-vault-agent`).** Standalone `Qt6Core`-only, `asInvoker` agent for immutable versioned Recovery Vault snapshots (with retention and quota pruning) and SMART health monitoring — runs safely as a logon daemon without UAC prompts or as a hardened Windows Session 0 SCM service synced via `%PROGRAMDATA%\Byteback\vault.ini`.
- **Integrated Expert & Forensic Suite.** Toggle *Expert mode* in the left sidebar at any time for:
  - Raw source and selected-file hex inspector with live Data Interpreter, 20+ structural templates, undo-backed sector/template patching, Shannon entropy, and hex/ASCII pattern search
  - Multi-disk RAID `0 / 1 / 1E / 4 / 5 / 5E / 6 / 10 / 50 / 60 / JBOD` (plus reverse/parity-delay and analytical solver), LVM2 (`dm-raid`/`dm-thin`), Windows LDM, Storage Spaces, OpenZFS RAID-Z/Z2/Z3, and Apple Fusion Drive assembly with degraded reconstruction and live boot-signature preview
  - OpenSuperClone-class bad-sector disk imaging (`RAW`, Split-RAW, authentic `libewf`-compatible `.E01`, streaming `AFF4 v1.0`) with Direct SCSI/ATA Pass-Through, volatile SCT ERC, weak-head `SlowZoneLearner`, $O(\log R)$ `RescueMap`, 64+ TiB sparse `RuntimeImageVolume`, thermal auto-pause, and dual MD5 + SHA-256 verification
  - Lost-partition discovery & undo-backed MBR/GPT repair, full ATA/NVMe SMART attribute table & verdict, NTFS USN journal timeline, hardened WinFsp read-only virtual drive mount, stoppable file-content search (literal & regex), SQLite/iOS/WhatsApp mobile forensics, tamper-evident SHA-256 activity-log verification, CSV export, and HTML forensic case reports

## Supported Targets & Formats (v2.1.0)

| Layer | Supported |
|---|---|
| **Sources & Containers** | Physical drives (512e, 4Kn, 520/524/528-byte SAS/SAN), optical drives, `.img`/`.dd`/`.raw`/Split-RAW, authentic EnCase `.E01` (`libewf`-compatible reader/writer + read-only legacy fallback), full `AFF4 v1.0` (Zip64, multi-bevy, `aff4:Map`, Snappy/LZ4/Deflate, O(1)-RAM streaming writer), streaming dirty-log/differencing `.vhdx`/`.vhd`/`.vdi`, text-descriptor `.vmdk`, `.qcow2`, encrypted `.dmg` v2 (`encrcdsa`), iOS encrypted/plain backups, Android `.ab` & read-only Win32 WPD COM MTP |
| **20 Real-Spec Filesystems** | NTFS (real LFS `'RSTR'`/`'RCRD'` `$LogFile`, `$MFT` Record 0 `$ATTRIBUTE_LIST`, `$I30`, live `thumbcache`, WOF XPRESS/LZX-32K, EFS `.PFX`, MS-DEDUP `CKHR`/XPRESS, LZNT1, ADS, USN v2/v3, raw+live VSS), FAT12/16/32 & exFAT (4Kn + `SetChecksum` orphan dir carving), ext2/3/4 (`meta_bg`, JBD2 disk-extent recovery, 64-bit, inline data, `/Lost`), XFS (v4/v5, sparse, `0xFFFF` slack, `inobt`/`xlog`), Btrfs (degraded RAID1/5/6 live recovery, subvolumes, inline compressed, CoW dedup, stale roots), OpenZFS (multi-vdev, recursive datasets/snapshots, dynamic SA `LAYOUTS`, `BP_IS_EMBEDDED`, gang blocks, ZSTD, native encryption), ReFS 3.14 (real Container Table + `RefsPageChecksum` CRC64/CRC32C + ADS + Dedup), APFS (FileVault2 `nx_omap` `APSB` + `CRYPTO_SW_ID`, `decmpfs` LZVN/zlib, OMAP `ok_xid` checkpoints, multi-level Fusion Middle Tree), HFS+/HFSX (`>16 MiB` streaming journal, `decmpfs`, hard links), F2FS (ping-pong `nat_bitmap` + `nat_journal` + `i_nid[2..4]`), VMFS-5 & VMFS-6 (64-bit `Le64` + 512 MiB LFB + multi-extent), BSD UFS1/UFS2 (`ib[2]`), ISO 9660 (4Kn multi-extent), UDF (`long_ad`, AED, deleted FIDs) |
| **Carving, BGC 2.0 & ACR 2.0** | 400+ streaming structural parsers with `>1 MiB` `StreamWindow`, zero-I/O in-buffer `"BM"`/`AC-3` pre-filter, 64 MiB work-stealing parallel carver, BGC 2.0 algebraic ZIP/PDF & PNG/JPEG break-point solvers, ACR 2.0 camera video reconstruction (multi-slice, B-frame `ctts`, 10-bit 4:2:2 `hvcC`, 96 kHz LPCM `srat`, GoPro/DJI/Sony telemetry demuxer, Canon `.crm`, AV1 OBU, standalone JPEG/TIFF/PNG/MP4 repair) |
| **Encryption** | BitLocker (Elephant diffuser + 4Kn + password `0x2000`, 48-digit recovery key `0x0800`, `.BEK`, Clear Key, FVEK hex), full VeraCrypt (AES/Serpent bit-sliced/Twofish MDS/Camellia + official cascades + system encryption + PIM/keyfiles + Whirlpool/SHA-256/512/BLAKE2s + hidden volume), LUKS1/LUKS2 (`sha1`/`sha512`, `aes-cbc-essiv`, `iv-large-sectors`, Argon2id), APFS FileVault2, OpenZFS native (PBKDF2-SHA256 + HKDF-SHA512 + AES-GCM/CCM), real Linux eCryptFS, real WD USB Bridge (`WDv1`/`SYMW`/`INIC`/`OXFD`), encrypted iOS 10.2+ backups, encrypted DMG v2 |
| **Multi-Disk & RAID** | RAID `0/1/1E/4/5/5E/6/10/50/60/JBOD` + reverse/parity-delay + AVX2/SSSE3/SSE2/NEON $\text{GF}(2^8)$ RAID-6, mdadm (auto-assembly/SHR), Intel IMSM, SNIA DDF, LVM2 (`dm-raid`/`dm-thin`), Windows LDM, Storage Spaces (tiered + multi-parity + `"SJRN"`), OpenZFS RAID-Z/Z2/Z3, Apple Fusion Drive, analytical RAID detector |
| **Remote, Vault & Media** | `byteback-agent` read-only LAN scanning over TLS 1.3 (defaults to `127.0.0.1`, 128-bit min PSK, session pool max 8, peer-IP `AuthThrottle`), standalone `byteback-vault-agent`, WinPE-compatible Windows binaries (`/DELAYLOAD:mfplat.dll;mfreadwrite.dll`), bootable Debian rescue ISO |

### Known Limitations

- Metadata-free RAID 5/6 parity guesses require explicit layout verification and live preview before scanning or imaging.
- BitLocker TPM-only protectors without a user password, recovery key, `.BEK`, Clear Key, or FVEK — and Apple T2/Silicon hardware-bound Secure Enclave keys — are not bypassed.
- SSD blocks already zeroed by hardware TRIM/DZAT cannot be recovered by any software tool; the 0.5-second pre-flight probe warns transparently when TRIM erasure is detected.

## Download

Releases are published on the GitHub Releases page with per-platform SHA-256 checksums, CycloneDX SBOMs, and build-provenance attestations:

- Windows 10/11 (64-bit): `byteback-<version>-win64-setup.exe` or `byteback-<version>-win64-portable.zip` + `SHA256SUMS-windows.txt` — [install notes](docs/INSTALL-WINDOWS.md)
- Linux (amd64): `byteback-<version>-linux-amd64.deb` or portable archive + `SHA256SUMS-linux.txt` — [install notes](docs/INSTALL-LINUX.md)
- macOS 13+ (Apple silicon): `byteback-<version>-macos.dmg` + `SHA256SUMS-macos.txt` — [install notes](docs/INSTALL-MACOS.md)
- Rescue media: `byteback-rescue-<version>-amd64.iso` + `SHA256SUMS.txt` — bootable USB image for offline recovery

Releases are currently unsigned unless signing secrets are configured, so Windows SmartScreen and macOS Gatekeeper may warn on first run.

## Build from Source

Requirements: Windows 10/11 (x64), Visual Studio 2022 (MSVC C++ tools), CMake 3.20+, and Qt 6.8.3 (`msvc2022_64`). Run `scripts/setup-qt.ps1` to install Qt 6.8.3 to `C:\Qt\6.8.3\msvc2022_64`.

```powershell
# Engine unit tests (1,653+ GoogleTest cases; 1,653/1,657 passed, 4 optional/admin skipped)
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
cmake --build engine/build --config Release --target byteback_tests --parallel 4
ctest --test-dir engine/build -C Release -j 8 --output-on-failure

# Qt 6 desktop shell, byteback-vault-agent, and test suite (27 CTest checks)
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
cmake --build shell/build --config Release --parallel 4
ctest --test-dir shell/build -C Release --output-on-failure
```

Run locally: `shell\build\Release\byteback-shell.exe`.

## Repository Layout

| Path | Contents |
|---|---|
| `engine/` | C++17 recovery engine (`byteback-core`), layout-pinned C ABI facade (`include/byteback_api.h` — 80 public `bb_*` functions, 23 pinned structs), `byteback-agent`, 1,653+ GoogleTest suite, libFuzzer harnesses |
| `shell/` | Qt 6.8.3 / QML desktop application (`byteback-shell`), standalone `Qt6Core`-only `byteback-vault-agent`, modular C++ controllers, EN/TR translations (`896/896`), 27 CTest checks |
| `resources/` | Application icons and curated file-signature JSON overlays |
| `installer/` | NSIS machine-wide Windows installer script (`byteback.nsi`) |
| `scripts/` | Qt provisioning, Windows/Linux packaging, WinPE & Debian Rescue ISO builders, installer verification, fixture generation, git identity setup |
| `docs/` | Architecture, security model, install guides (Windows/Linux/macOS), v2.1.0 engineering audit master plan, competitor-parity roadmap, design specs |
| `wiki/` | User and developer wiki pages synced to the GitHub Wiki |
| `PLAN.md` | v1.1–v2.0 delivery ledger (see `docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md` for the v2.1.0 Waves 0–7 audit & remediation ledger) |

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Engine/facade/shell/vault-agent architecture, C ABI surface, and threading model
- [docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md](docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md) — v2.1.0 Waves 0–7 engineering audit & remediation master plan
- [docs/COMPETITOR_PARITY_ROADMAP.md](docs/COMPETITOR_PARITY_ROADMAP.md) — Historical v1.2–v2.0 competitor-parity engineering roadmap
- [docs/dev/SECURITY-MODEL.md](docs/dev/SECURITY-MODEL.md) — Privilege boundaries, read/write forensic contracts, threat model, and sanitizer checks
- [docs/INSTALL-WINDOWS.md](docs/INSTALL-WINDOWS.md) | [docs/INSTALL-LINUX.md](docs/INSTALL-LINUX.md) | [docs/INSTALL-MACOS.md](docs/INSTALL-MACOS.md) — Platform installation & SHA-256 checksum verification
- [AGENTS.md](AGENTS.md) — Developer & AI agent build/test conventions and engineering invariants
- [CHANGELOG.md](CHANGELOG.md) — Release history

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) (run `scripts/setup-git-identity.ps1` to configure author identity). Licensed under the [MIT License](LICENSE).
