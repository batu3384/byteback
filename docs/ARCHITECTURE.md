# Architecture

Byteback separates its C++17 storage/recovery engine from the desktop UI and background protection daemon across a single stable, layout-pinned C ABI boundary.

```text
Qt 6.8.3 / QML Shell (shell/)                Carbon Studio (Dark) & Swiss Alabaster (Light) UI
   |  Modular C++ controllers: ScanController, session_store, report_exporter,
   |  hex_inspector (with live Data Interpreter), media_audio_player, ResultsModel,
   |  FolderTreeModel (hierarchical tri-state), RecoveryModel, DrivesModel,
   |  async ExpertTools, UiSettings, PreviewImageProvider (64 MiB LRU), WinFsp mount
   |  Coordinated via unified SessionReadLease
   |
   |  Standalone daemon (shell/): byteback-vault-agent (Qt6Core-only, asInvoker)
   |     Recovery Vault snapshots (retention/quota pruning, root folderTag) + SMART monitor
   |     Logon daemon (no UAC block) or Session 0 SCM (%PROGRAMDATA%\Byteback\vault.ini)
   v
C ABI Facade (engine/include/byteback_api.h)
   80 pinned public bb_* functions, 23 layout-pinned structs (api_layout_pins.cpp)
   Opaque session handles, fail-closed canonical destination & forensic write guards
   v
Engine (engine/, static library byteback-core + byteback-agent)
   - 20 real-spec filesystems (NTFS w/ LFS $LogFile/WOF/EFS/Dedup/VSS, FAT12/16/32,
     exFAT, ext2/3/4 w/ JBD2 & meta_bg, XFS, Btrfs w/ degraded RAID1/5/6, OpenZFS,
     ReFS 3.14 w/ Dedup, APFS w/ FileVault2 & Fusion, HFS+/HFSX, F2FS, VMFS-5/6,
     BSD UFS1/2, ISO 9660, UDF)
   - Streaming Carver (400+ parsers, >1 MiB StreamWindow, 64 MiB work-stealing)
     + BGC 2.0 (algebraic ZIP/PDF & PNG/JPEG solvers) + ACR 2.0 camera video engine
   - Crypto: BitLocker (Elephant/4Kn/BEK/Clear Key), full VeraCrypt (Serpent/Twofish/
     Camellia/cascades/system/hidden), LUKS1/2, FileVault2, OpenZFS native, eCryptFS,
     WD Bridge, encrypted iOS 10.2+ backups & DMG v2 (DSE-proof volatile key scrubbing)
   - Multi-Disk: AVX2/SSSE3/SSE2/NEON GF(2^8) RAID-6, RAID 0/1/1E/4/5/5E/6/10/50/60/
     JBOD + reverse/delay, OpenZFS RAID-Z2/Z3, Storage Spaces, LDM, LVM2 dm-raid/dm-thin,
     analytical RAID detector
   - Hardware I/O & Containers: FILE_FLAG_NO_BUFFERING/O_DIRECT, Direct SCSI/ATA
     Pass-Through, SCT ERC, WedgedIoReaper, SlowZoneLearner, O(log R) RescueMap,
     64+ TiB 2-level sparse RuntimeImageVolume, 0.5s SSD TRIM/DZAT probe
     (bb_probe_trim_status), authentic EnCase EWF-E01 + legacy fallback, full AFF4 v1.0,
     streaming VHDX/VHD/VDI/VMDK/QCOW2/DMG v2
   - Scale & Forensics: O(log N) AVL DedupIndex, O(1)-RAM keyset bb_scan_resume,
     SQLite WAL + external-content FTS5, lock-free 128-bit MD5 + Bloom NSRL,
     chained SHA-256 AuditLogger, SQLite/iOS 16–18/WhatsApp & Win32 WPD COM MTP,
     read-only TLS 1.3 byteback-agent
```

## Threading & Lifecycle

- Engine scan, recovery, imaging, and content-search callbacks fire on worker threads. `ScanController` and `ExpertTools` marshal every callback to the Qt GUI thread via queued invocations with monotonic generation counters so stale results are dropped cleanly.
- Scan progress and phase telemetry are isolated per session (`ScanPhaseState`), eliminating global scan-phase atomics.
- Heavy shell work — KDF unlock, NSRL loading, EFS `.PFX` unlock, mobile SQLite extraction, duplicate/space analytics, hex reads/searches, and in-memory audio/video decoding — runs asynchronously off the GUI thread and supports clean cancellation.
- Concurrent session consumers in the shell share a unified `SessionReadLease` so `bb_scan_destroy` waits deterministically until every in-flight reader and engine worker exits.
- Image, PDF, and video thumbnails run on a bounded thread pool behind `PreviewGate` (`std::shared_mutex`) backed by a 64 MiB LRU cache and monotonic `sessionToken` isolation so cached pixmaps never bleed across sessions.
- `DiskReader` serializes I/O under `ioMutex_`, supports `FILE_FLAG_NO_BUFFERING` / `O_DIRECT` aligned reads, Direct SCSI/ATA Pass-Through with volatile SCT ERC, and `WedgedIoReaper` for stuck overlapped I/O. Never call locking wrappers from `*Unlocked()` helpers.

## Results, UX & Sessions

- All discovered records live in the scan SQLite database (WAL mode, `PRAGMA synchronous = FULL`, external-content `files_fts` FTS5 index, composite indexes). `ResultsModel` holds a single page of 500 rows at a time so UI memory stays constant even at 50M-file scale.
- `DedupIndex` uses an $O(\log N)$ AVL interval tree, and `bb_scan_resume` uses $O(1)$-RAM keyset pagination.
- Scan sessions persist for 30 days under `%LOCALAPPDATA%\Byteback\sessions\<uuid>` (off the scanned physical disk whenever another volume exists) and can be reopened read-only (`Completed` browse mode with optional one-click resume) or resumed directly via `bb_scan_open_ex`.
- All Expert tools are directly reachable from the left rail prior to starting a scan (no Catch-22 locks), using visual `DrivesModel` pickers, a live Hex Data Interpreter, a 0.5-second SSD TRIM diagnostic banner on `ScanTypePage`, a hierarchical expandable tri-state `FolderTreeModel`, keyboard arrow-key `PreviewPane` sync, interactive Mobile SQLite / Duplicate / Disk Space tables with CSV export, and a hardened WinFsp read-only virtual drive mount (Win32 path sanitization, Unicode case folding, 250K entry cap).

## Recovery, Forensic Boundary & Background Agent

- Physical drives and evidence images open read-only by default (`GENERIC_READ` / `O_RDONLY`).
- `bb_recover_files_ex` takes file IDs (never raw paths), validates the canonical destination directory synchronously (rejecting the scanned physical disk, protected OS folders, and network paths), and reports per-file outcomes in request order. CSV exports, HTML case reports, diagnostics, runtime copies, and disk images enforce the same canonical non-evidence destination guard.
- Opt-in expert write APIs (`bb_apply_sector_patch`, `bb_patch_hex_template_field`, `bb_apply_partition_table_repair`, `bb_clone_disk_raw`) enforce mandatory unique non-existent `undo_backup_path != source`, hash-chained `AuditLogger` write entries, multi-disk OS/EFI/boot/pagefile guards, fail-closed `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME`, 4Kn Primary + Secondary GPT updates, and POSIX `S_ISBLK` symlink guards.
- Background Recovery Vault protection and SMART monitoring run in the separate lightweight `Qt6Core`-only, `asInvoker` **`byteback-vault-agent`** executable — never inside the elevated GUI `byteback-shell` binary — supporting both UAC-free user logon mode and hardened Windows Session 0 SCM operation via `%PROGRAMDATA%\Byteback\vault.ini` and `%ProgramFiles%` non-reparse ACL validation.
- Windows builds link `/DELAYLOAD:mfplat.dll` and `/DELAYLOAD:mfreadwrite.dll` so `byteback-shell.exe` boots cleanly in minimal WinPE environments.

## Build & Verification

- `engine/` builds with CMake; `-DBYTEBACK_BUILD_TESTS=ON` builds the **1,653+ GoogleTest suite** (`1,653/1,657` passed, `4` optional/admin skipped, `0` failed, `~51 s` Release), and `-DBYTEBACK_SANITIZERS=ON` enables ASan/UBSan.
- `shell/` builds against Qt 6.8.3, links `byteback-core` directly, produces `byteback-shell` and `byteback-vault-agent`, and runs **27 CTest checks** (`27/27` passed, `~6.3 s` Release), including `shell_smoke`, `shell_scan_smoke`, `shell_plain_language`, `shell_ssd_gate`, `shell_i18n` (enforcing `896/896` EN/TR strings, `0` unfinished, `0` mojibake), `shell_health_vault`, `shell_results_paging`, `shell_scan_hex_interpreter_and_csv`, and `shell_vault_agent_version`.
- CI runs Windows/Linux/macOS engine & shell builds and tests (including embedded Windows manifest verification), Linux POSIX syntax proof (`engine/scripts/posix-syntax-check.sh`), Windows ASan, Linux Clang ASan/UBSan, QEMU boot verification for the Debian Rescue ISO, and scheduled libFuzzer runs.
