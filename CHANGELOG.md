# Changelog

All notable changes to this project are documented here. Version `0.1.x` is pre-1.0;
pre-1.0 during the consumer/Qt transition.

## [2.0.0] - 2026-12-13

Cross-platform release: native macOS and Linux builds, LAN remote recovery,
bootable rescue media, ReFS full recovery, APFS FileVault2, and streaming
virtual-disk images.

### Added

- **macOS & Linux native applications:** POSIX disk enumeration, evidence-disk
  protection (`volume_mapper_posix`), ATA/NVMe SMART via `SG_IO`/`NVME_IOCTL`
  (Linux) and IOKit (macOS), physical-drive imaging, full engine + shell CI on
  ubuntu and macOS, and release packaging (`.deb` + portable tree, `.app`/`dmg`).
- **LAN remote recovery (read-only):** `byteback-agent` serves a PC's drives
  over TLS 1.3 PSK with a one-time pairing token; the shell connects through the
  Remote dialog and scans the remote drive like a local image. Read-only by
  protocol — no write opcode exists.
- **Bootable rescue ISO:** Debian bookworm live image with the shell in an
  autologin kiosk, CI-validated by booting in QEMU and requiring serial markers.
- **ReFS full B+tree recovery:** container-translation, metadata-block walk,
  directory/file records and data runs — replaces the heuristic probe.
- **APFS FileVault2 + snapshots:** keybag unwrap, XTS volume decryption in scan
  and recovery, snapshot best-effort omap resolution.
- **Streaming virtual disks:** VMDK/QCOW2/VDI/DMG stream read (no 64 MiB RAM
  cap), compressed extents (deflate, bzip2/UDBZ), backing-file chains.
- **LUKS2 unlock:** Argon2i/Argon2id v1.3 (vendored CC0 reference implementation)
  and PBKDF2-SHA256 keyslots, AES-XTS-plain64 with dm-crypt-compatible 512-byte
  tweak units for 4096-byte sectors, AFmerge stripes, sha256 checksum/digest
  validation. Verified against real cryptsetup images, not only self-fixtures.
- **VeraCrypt unlock:** AES-256-XTS file-hosted normal and hidden volumes,
  PBKDF2-HMAC-SHA512/SHA256/BLAKE2s derivation. Verified against real VeraCrypt
  images. Cascade ciphers, keyfiles, PIM and system encryption are out of scope.
- **Signature catalog expansion:** 600+ file-type signatures including 203 ISOBMFF
  brand variants, nonzero-offset magic matching (DICOM at 128, LHA at 2), and
  structural parsers for BigTIFF, multi-member LHA chains, AU, SWF, pcap.
- **Supply-chain hardening:** CycloneDX SBOM and build-provenance attestation on
  every release artifact; code signing wired for Windows/macOS when certificates
  are configured.
- **mdadm RAID auto-assembly:** partition-scoped mdadm superblock probing with
  automatic assembly of matching RAID sets (Synology SHR-style partitioned
  member layout) — multi-disk arrays are detected without manual RAID
  reconstruction.

### Fixed

- POSIX semantic parity: memory-image overrun reads zero-fill like Windows,
  backslash path-shape validation is host-independent, traversal normalization
  covers `\` on POSIX.
- macOS imaging crash: libc++ `unique_ptr` null-before-delete race in the
  completion callback (latent on all platforms, exposed on ARM64).
- Linux remote-agent hang: `close()` does not wake a blocking `recv()`/`accept()`
  in another thread on Linux — sockets are now `shutdown()` first.

## [1.1.0] - 2026-12-12

Major consumer UI redesign, engine performance optimization, and full expert/forensic suite release for Windows.

### Added

- **Studio-grade Qt 6 / QML interface:** recessed left navigation rail with Carbon Studio (Dark) and Swiss Alabaster (Light) palettes + native Windows 11 DWM titlebar sync, shared reactive `UiSettings`, EN/TR hot-switch (`446/446` strings + `qtbase_tr.qm`), responsive compact rail with tooltips and close-confirmation guard for running operations, one-click **Restart as admin** relaunch, encrypted-session password prompt on Drives page, collapsible **Explorer Folder Tree** (`bb_query_folders`), debounced search & keyboard shortcuts (`Ctrl+F`, `Ctrl+A`, `Esc`), size/date/duplicates filters, async text & Office (`DOCX/XLSX/PPTX/ODT/ODS/ODP`) + Camera RAW/TIFF embedded-JPEG preview (up to 4 MiB / 1024px), session-isolated thumbnail caching, and per-file recovery re-run & stopped state badges.
- **Saved sessions & crash recovery:** scans persist under `%LOCALAPPDATA%\Byteback\sessions` (30-day retention) with strict session-ID allowlist, symlink-safe delete, browse, reopen, encrypted-session unlock, and crash-orphaned scan reclamation via `bb_scan_open_ex`.
- **Multi-disk volume builder:** RAID 0/1/5/6/10/JBOD/1E controls with degraded `"missing"` disk slot reconstruction, live boot-signature preview (`bb_raid_preview_candidate`), plus 1..16-disk LVM2 (`lvm:`) and Windows LDM (`ldm:`) logical volume assembly.
- **Expert hex inspector & forensic telemetry:** asynchronous selected-file and raw-source hex viewer (`bb_read_source_range`), validated hex/ASCII pattern search (`bb_hex_search_source`), Shannon entropy indicator (`bb_calc_entropy`), scan bad-sector LBA map (`bb_scan_bad_sectors`), and NTFS USN journal timeline (`bb_query_timeline`).
- **Disk imaging & forensic reporting:** `.part` resume/start-fresh control (`bb_image_start_ex`), `.E01` MD5 digest verification (`bb_ewf_verify`), dual MD5 + SHA-256 digests (`bb_image_sha256`, `bb_recover_file_hashes`), persistent case metadata (`bb_case_info_get`/`set`) preserving agency, exclusive `NewOnly` CSV/HTML report exports, and direct selection of content-search matches.
- **Full Turkish & English localization:** 100% translated (`446/446`) UI and controller messages with plain-language vocabulary enforcement for both English QML and Turkish consumer translations.

### Performance & Engine Hardening

- **Virtual disk streaming & security:** fixed-size/dynamic VHD/VHDX streaming block readers (lifting the 64 MiB RAM cap), strict integer-overflow and allocation bounds across VHD/VHDX/VMDK/VDI/QCOW2/DMG, and safe UTF-8 / canonical path checks.
- **Real-world filesystem & crypto fixes:** real MS-BITLOCKER 8×6 base-11 salted `PasswordKeyData` recovery key derivation (`0x100000` rounds) + volatile key scrubbing, LUKS1 keyslot XTS sector-0 tweak fix, NTFS `SectorIntervalSet` (eliminating OOM on large drives) + safe data-run decoding, Btrfs real 160B `btrfs_inode_item` / `+176` `bytenr` / `256 GiB` backup SB + inline extent recovery, ext4 `EXT4_INLINE_DATA_FL` + 64-bit GDT/dirent bounds, APFS spec offsets + depth/underflow guards, FAT12 cross-sector & FAT12/16 subdir walk, ReFS recursion guard, and 4Kn-safe LDM/LVM bounds.
- **Carver structural size parsers:** revived 18 exact structural size-bounding parsers (OLE2 `.doc/.xls/.ppt/.msg`, RAR4/RAR5, GZIP via zlib, BZ2, XZ, ZSTD, PSD/PSB, PE `.exe/.dll`, ELF, PCAP, PCAPNG, EVTX, AIFF, MIDI, WOFF/WOFF2, FLV, ASF/WMV), tightened `.db` SQLite dispatch, synced renamed subtype extensions, and fixed BGC mid-sector offset math.
- **End-to-end engineering audit fixes (engine & shell):** fixed NTFS LZNT1 compression-unit framing & multi-chunk capacity underflow, `USN_RECORD_V3`, `$ATTRIBUTE_LIST` multi-record `$DATA` merge, batched unallocated INDX scan, ext4 root inode 2 / 128 MiB extents / 64-bit block bitmap, exFAT `NoFatChain` & Allocation Bitmap, XFS `agblklog + inopblog` inode addressing & non-power-of-2 `FsbToByteOffset`, Btrfs `DUP`/`RAID1` chunk translation, APFS volume OMAP + catalog B-tree walk, HFS+/HFSX B-tree header & TN1150 offsets, EXIF-thumbnail JPEG carve guard, ISOBMFF brand extension preservation, `DedupIndex` resume sorting & `clear()`, FTS5 `fts.files_fts MATCH ?`, `exportCsv` lock release, RAID-1E odd×odd capacity & RAID-6 double-disk reconstruction, BitLocker detached-tag AES-CCM & 12-byte `FVE_DATUM_KEY`, VMDK `GD_AT_END`/zero-grain, QCOW2 zero/compressed clusters, DMG `DataOffset`, VHDX `state==7` bitmap, Win32 `OVERLAPPED` IOCTLs, NVMe SMART `FIELD_OFFSET`/`512000` TBW, `openSession(false)` browse-mode deadlock, Results folder sidebar keys, RAID 5 parity selector order, and cross-session thumbnail cache isolation.

## [1.0.0] - 2026-12-11

First public release for Windows: a Qt 6 / QML application on the C++ recovery engine.

### Added

- Consumer flow: choose a drive, run a quick or deep search, watch files appear
  as they are found, and browse them in pages.
- Thumbnails for images and a preview pane for the selected file.
- Recovery wizard: select files, choose an output folder, and see the outcome of
  each file (recovered, data no longer on the drive, could not be saved, or stopped).
- Pause and resume for deep searches.
- Encrypted drives: a BitLocker password or recovery key, or a LUKS1 passphrase,
  unlocks a container that starts at the beginning of a drive or image.
- SSD notice before a search of an SSD, or of a drive that cannot be confirmed as a hard disk.
- Expert mode: raw bytes of a file, a check of the tamper-evident activity log,
  and a CSV export of every result.
- Windows distribution: per-user installer (no administrator rights), portable zip,
  and SHA-256 checksums for every artifact.

### Changed

- The Electron shell and the N-API bridge are removed. The Qt 6 / QML shell replaces them.

### Known limitations

- Encrypted partitions behind a partition table are not detected.
- Expert imaging, RAID assembly, SMART health, content search and report generation
  are not in this release.
- The installer is not code-signed; SmartScreen warns on first run (see `docs/INSTALL-WINDOWS.md`).
- macOS is not supported yet.

## [Unreleased]

### Added (expert view, after 1.0.0)

- Disk image of a source (raw or E01 with an MD5 digest). Refused when the
  destination exists, lies on the source disk, cannot be classified, or lacks room.
  A stopped image is not saved under its file name.
- Lost-partition search: a signature scan of the whole source for partitions the
  table no longer lists. It can be stopped; a stopped search starts over next time.
- RAID sets of member images can be scanned, previewed, recovered, imaged and
  searched as one volume. RAID5/6 guesses based on parity are not opened
  automatically. The report shows candidate stripe sizes; enter verified
  settings manually. Manual settings also support RAID0 without metadata.
- Lost-partition search and the expert partition table also work on a RAID set.
- Expert drive details: partition table of the scanned source and SMART health
  (Windows, physical drives), read off the GUI thread.
- Expert results table: one page of results with selection, paging and the
  file's path, size and confidence.
- HTML report: the results of a finished scan and the state of the activity log.
- Content search of a finished scan: a literal or regex match over the files,
  run off the GUI thread. The search cannot be cancelled and closing the window
  waits for it to finish.

### Added (phase 3A simple flow, 2026-12-11)

- Consumer page flow in the Qt shell: pick a drive, choose quick or deep
  search in plain language, watch progress, then browse results. Expert
  vocabulary is kept out of every user-visible string and checked in CI.
- Paged results: one page of 500 rows is held at a time, with previous and
  next navigation. Memory no longer grows with scan size.
- SSD notice: drives that are SSDs, or cannot be confirmed as hard disks,
  need one acknowledgement before a search starts.
- Facade: `bb_query_files` reads scan results in keyset pages, and
  `bb_drive_info.is_ssd` reports the drive class (unknown is never reported
  as a hard disk; removable drives with a seek-penalty answer are unknown).

### Fixed (phase 3A simple flow, 2026-12-11)

- A failed RESET clear now fails closed: `bb_query_files` refuses every
  page after it, so no rows of an uncleared generation are served.

### Added (phase 2 Qt shell, 2026-12-09)

- Qt6/QML shell skeleton (`shell/`): Fluent-style window, live drive
  enumeration, scan progress, streamed results, and cancellation.
- End-to-end image scans through the `byteback_api` facade, with offscreen
  smoke coverage for completion, RESET absorption, lifecycle ordering, and
  teardown.
- Standalone `byteback-core` CMake build (`BYTEBACK_STANDALONE=ON`) without
  Node.js/node-addon-api, so the Qt shell links the engine directly.
- Facade concurrency hardening: lifecycle entry points are serialized
  end-to-end; pause/resume/cancel races cannot resurrect stopped scans or
  reorder terminal lifecycle callbacks.

### Added (parity round, 2026-11-26)

- Btrfs parser: superblock with backup fallback, chunk-map logical→physical
  translation, subvolume/root/fs-tree walk, real INODE_REF paths, extent runs,
  deleted recovery from older-generation backup roots (`btrfs_stale_root`).
  Multi-device RAID5/6 metadata is refused honestly instead of mistranslated.
- Carve signature table expanded to ~230 formats: executables (ELF, Mach-O,
  DEX, .pyc, BEAM), archives (WIM, LHA, cpio, LZFSE), embedded images
  (SquashFS, UBIFS, Android sparse/boot, CHD, WBFS, RVZ), media (MXF, R3D,
  DPX, CAF, RF64, DTS) and forensic artifacts (hibernation, minidump/full
  dump, NTFS INDX/RCRD/RSTR, index.dat, bplist, keychain, fsevents, LUKS,
  BitLocker, Android backup).
- RFC 3394 AES Key Wrap/unwrap — FileVault2 KEK prerequisite.

### Fixed (remediation rounds K1–K7 / Y1–Y9, 2026-11-23..26)

- APFS: real B-tree parse (kvloc/kvoff table-of-contents, hashed dir keys,
  omap oid→paddr deferred resolution, checkpoint/stale scan, parent-oid path
  reconstruction) — previously no file was recoverable from a real APFS disk.
- ext4: correct jbd2 tag layout, 256 MiB journal budget, all-group inode table
  walk, deleted dirent recovery from directory slack, real paths.
- NTFS: LZNT1 decompression per 64 KiB compression unit; overwritten-cluster
  detection rescales confidence via live/deleted run overlap.
- FAT12/16/32: real directory paths; deleted-file chains stop at live-owned
  clusters instead of gluing foreign data.
- Imaging: ddrescue-style skip-ahead after 8 consecutive dead chunks, trim
  pass retries merged failed-run edges and patches `.part` in place with a
  re-hash; granular bad-sector bisect in recovery reads.
- Lost-partition scan: filesystem sizes parsed from boot/superblock fields,
  1 MiB stepping with 63-sector fallback, HFS+/APFS/XFS/ReFS/Btrfs/LDM/LVM
  signatures; unread sectors no longer scan as empty.
- Honesty: all-zero (TRIMmed/overwritten) recovery reports failure with an
  explanation; ReFS is discovery-only rather than fabricated content; carving
  drops text-magic signatures that produced phantom files.
- e2e: spawned Electron strips inherited `ELECTRON_RUN_AS_NODE` (CI bug that
  failed all 45 specs as "process failed to launch").


### Fixed (audit 2026-11-21)

- Audit log: a relaunch continues the hash chain from the last link (it restarted from zeros, so every second session verified as broken).
- Non-ASCII (UTF-8) paths: CSV export, NSRL list, signature JSON and the audit log open under folders such as `Masaüstü`.
- Carve stop/resume: a stop mid-carve stays resumable, the resume point never skips unscanned or half-read files, parallel carve progress is no longer over-counted.
- Database: `files_fts` triggers made every `files` DELETE fail; repaired on open. A scan resumed in its metadata phase no longer lists every file twice.
- Imaging: one completion tick after the image is final; a stopped run reports cancelled; unreadable sectors are shown; the fake latency chart is gone.
- RAID: RAID 5 right-symmetric and the four Linux md RAID 6 layouts follow `drivers/md/raid5.c`; RAID carve rows stay recoverable.
- Safety: a PhysicalDrive holding Windows or the Byteback data folder cannot be wiped.
- UI: image-scan results can be previewed/recovered; report uses local date and "allocated" excludes carved rows; hex view shows full 4Kn sectors; RAID scans start on request (quick or deep).

### Fixed (adversarial review, 2026-11-22)

- RAID 6 detection without metadata now scores all four mdadm layouts; parity
  ties prefer the symmetric (mdadm-default) variant and FS signatures still
  refine the choice.
- Parallel carve: a dead worker no longer stores a "complete" position —
  progress and the resume cursor stop where work actually finished.
- Wipe guard resolves the Windows system volume via `GetSystemDirectoryW`
  (new `getSystemDriveLetter` binding), not a spoofable env var.
- Imaging: the cancel signal is an explicit native `stopped` flag; a finished
  image is no longer inferred from a missing MD5.
- `clearScanRecords` only tolerates a missing content-index table at prepare;
  a failing delete is a real error. Audit reopen accepts a chain hash only at
  end of line. Carve-family source prefix now has a single definition.
  Paused quick scans explain why resume is disabled.

### Security & reliability (audit 2026-10-28)

- Filename search: `contentRegexQueryOk` guard in native bridge and metadata store (ReDoS parity with content search); IPC pre-check via `src/shared/content-regex-query.ts`.
- Case DB: SQLite WAL with `PRAGMA synchronous=FULL`; `WalSyncFullVsNormalBulkInsertEvaluation` measures FULL vs NORMAL bulk insert cost (default 25k rows; `BYTEBACK_WAL_EVAL_ROWS` for 2M scale).
- Physical wipe: re-read drive serial immediately before write (IPC post-dialog + native worker).
- Renderer: root `AppErrorBoundary` with tests.

### Architecture & CI

- IPC split: scan DB/search, recover/preview, shared utils, evidence context, audit bridge.
- Native: `vhdx_source.cpp` extracted from `vhd_source.cpp`; POSIX syntax CI uses `find`-derived TU set (not hand list).
- Shared VHD expand cap: `kVhdFamilyMaxExpandBytes` in `vhd_source_internal.h` (64 MiB; not streaming).
- Fuzz: `test_fuzz_vhd_extract.cpp` (mutated VHD/VHDX headers must not throw).
- README: local E01 chains only; HTTP Range not wired to file picker or IPC.
- Supply chain: electron-vite 6 / vite 8; vitest 4.1.12; CI runs full `npm audit`.
- Phase 4 gates (operator): `npm run phase4:status`, `npm run verify:goal`; log/checklist parity checks (no fake `[x]`).

### Still open (not claimed fixed)

- Field USB rows A/B/C, Authenticode signing, NSIS clean-box smoke, streaming virtual-disk read.
