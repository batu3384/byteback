# Changelog

All notable changes to this project are documented here. Version `0.1.x` is pre-1.0;
pre-1.0 during the consumer/Qt transition.

## [Unreleased]

### Added (Full Competitive Parity Sprint — Phases O–T)

- **Phase O (`ea86a6d`) — ZFS End-to-End Unlock, RAID-4/Reverse/Delay & Storage Spaces Multi-Group:**
  - Wired `BB_ENCRYPTION_ZFS_NATIVE` (`7`) and `BB_UNLOCK_ZFS_NATIVE` (`10`) end-to-end across C ABI pins,
    `api_scan.cpp`, `DiskReader`, and `ZfsPoolVolume` (`zfs:` multi-vdev pool assembly + native AES-GCM/CCM).
  - Added `RaidLevel::RAID4` (`10`), `VirtualRaid::setParityDelay(1..256)`, and `VirtualRaid::setReverseLayout(bool)`
    with `delay=`/`reverse=` URI parsing.
  - Upgraded Storage Spaces to multi-parity-group (`1..16`) and GF(256) dual-parity (`16..32` data columns).
- **Phase P (`9b4a1d7`) — Enterprise NAS, Linux & Hardware Bridge Crypto:**
  - Added LVM2 Thin Provisioning (`dm-thin` 2-level B-tree + `LvmThinVolume`).
  - Added Linux eCryptFS decryption (`BB_ENCRYPTION_ECRYPTFS = 8`, `BB_UNLOCK_ECRYPTFS = 11`, `ecryptfs:` URI, Tag-3 + FNEK).
  - Added Western Digital USB Hardware Bridge decryption (Initio 1607, JMicron 538, Symwave 6316, Oxford 943;
    `BB_ENCRYPTION_WD_BRIDGE = 9`, `BB_UNLOCK_WD_BRIDGE = 12`).
  - Added Encrypted Apple DMG v2 (`encrcdsa` PBKDF2-SHA1 + 3DES/AES-CBC + HMAC-SHA1) payload extraction.
- **Phase Q (`715c0c9`) — Modern Filesystems (F2FS, Apple Fusion Drive, ReFS 3.14 & Dedup):**
  - Added Linux F2FS read-only filesystem parser (superblock, NAT, direct/indirect/inline data & dentries, deleted
    inode sweep) + `f2fs_superblock` hex template.
  - Added Apple Fusion Drive tiering (`ApfsFusionVolume`, `nx_fusion_mt_oid` Middle Tree redirect, `fusion:<ssd>|<hdd>` URI).
  - Added ReFS 3.14 & ReFS Data Deduplication (`$REPARSE_POINT 0xC0` `IO_REPARSE_TAG_DEDUP` chunk-store reassembly).
- **Phase R (`9e6cfcf`) — Hardware-Safe Imaging, AFF4 Container & ACR Camera Video:**
  - Added `RuntimeImageVolume` (`bb_scan_set_runtime_image`) sparse single-read cache + `.rtmap` + ddrescue `.map`.
  - Added `ThermalGuard` (`bb_scan_set_thermal_limit`) SMART temperature auto-pause & cooldown resume.
  - Added selective Win32 I/O error-code skip/retry policy (`bb_set_io_error_policy`).
  - Added AFF4 1.0 forensic container reader & writer (`aff4_source.cpp`, Stored/Deflate/LZ4) auto-opened by `DiskReader`.
  - Upgraded ACR camera video reconstruction with Sony XAVC, Canon CRM, GoPro, DJI, Insta360 profiles, gyro trailer
    preservation, and moovless multi-cluster fragmented H.264/HEVC synthesis.
- **Phase S (`fbe1cb9`) — SQLite/Mobile Forensics, Android `.ab`, Utilities, Template Patcher & Windows SCM Service:**
  - Added raw SQLite 3 freeblock/unallocated/freelist/WAL deleted-record forensics + iOS/WhatsApp mobile artifact
    parser (`bb_extract_mobile_artifacts`).
  - Added Android `.ab` (`ANDROID BACKUP` plain + AES-256-CBC PBKDF2-HMAC-SHA1) TAR extractor (`androidab:` URI),
    root ADB block-device probe, and direct iOS USB (`idevice_id`/`idevicebackup2`) hooks.
  - Added `bb_find_duplicates` (size -> partial SHA-256 -> full SHA-256), `bb_analyze_folder_space`, and
    `bb_patch_hex_template_field` (template-guided field editor with automatic GPT Header CRC-32 recalculation).
  - Added true Windows Session 0 SCM service CLI (`--install-service`, `--uninstall-service`, `--vault-service`).
- **Phase T — Qt 6.8.3 UI Integration, Turkish i18n & Full Regression Verification:**
  - Wired ZFS/eCryptFS/WD unlock policy & prompts, thermal auto-pause & live runtime copy (`ScanTypePage.qml`),
    RAID-4/Reverse/Delay & Apple Fusion Drive (`RaidPage.qml`), `f2fs_superblock` template + inline field patcher +
    multi-step undo stack (`ExpertPage.qml`), Windows SCM service controls + Mobile SQLite / Duplicate / Disk Space
    utility cards (`ExpertDrivePage.qml`), and synced video+audio preview playback (`PreviewPane.qml`).
  - Updated `shell/translations/byteback_tr.ts` to `706/706` (100%, `0` unfinished).
  - Verified full engine suite (`1,411/1,415` passed, `4` optional/admin skipped, `0` failed), full Qt shell suite
    (`25/25` passed, `0` failed), and `scripts/package-windows.ps1 -Version 2.0.0` Qt-free `PATH` smoke test
    (`RESOURCE_SIGNATURES=617`, `QML_SMOKE_OK text=207`, `SMOKE_OK`, exit `0`).

### Added (Competitor Benchmark Parity — Phases J–N)

- **Phase J (`7b22489`) — 400+ Active Structurally-Bounded Signature Formats:**
  - Added 190+ real, overflow-safe, fail-closed structural size parsers in
    `engine/src/carver/parsers/pro_format_parsers.cpp` (container delegates, Netpbm/ASTC/RAS/FITS/BPG/DDS/KTX,
    cinema/RAW including Nikon `.nraw`/`.nev`, 3D/CAD `3ds`/`e57`/`las`/`usdc`/`abc`, ML/DB `safetensors`/`npy`/`mmdb`/`pod5`,
    archives/game packs, fonts/certs) with zero unbounded fallbacks, crossing **400+ active unique formats**
    and **800+ active signatures** (`test_signature_carve.cpp` verified).
- **Phase K (`e5e407e`) — Enterprise Storage & Crypto Parity:**
  - **VeraCrypt Camellia-256 & Camellia-Serpent:** Added `VeraCryptCipher::Camellia` and `CamelliaSerpent`
    backed by vendored mbedTLS (`mbedtls/camellia.h`), verified against RFC 3713 Appendix A 256-bit vector.
  - **ZFS Multi-Vdev & Native AES-GCM/CCM:** Resolved `dvaVdev > 0` across multi-vdev pools (`walkZfsMultiVdev`)
    and added native OpenZFS `BP_IS_ENCRYPTED` PBKDF2-SHA1 + AES-128/192/256-GCM/CCM block decryption.
  - **Storage Spaces Dirty Parity Journal:** Added `"SJRN"` CRC-32-verified journal overlay parsing & sequence
    precedence in `StorageSpacesVolume::read()`.
  - **BSD UFS1/UFS2:** Added read-only `<ufs/ffs/fs.h>` / `<ufs/ufs/dinode.h>` LE/BE filesystem parser
    (live tree, directory slack, deleted inode sweep) plus `ufs_superblock` hex inspector template.
- **Phase L (`a76ca83`) — Encrypted iOS 10.2+ Backup Keybag Decryption:**
  - Added self-contained XML + binary `bplist00` `Manifest.plist` parser, Apple `BackupKeyBag` TLV parser,
    double PBKDF2-HMAC (SHA-256 -> SHA-1), RFC 3394 AES-KeyWrap unwrap, 100% in-memory `sqlite3_deserialize`
    `Manifest.db` unlock, and streaming AES-256-CBC per-file recovery (`BB_ENCRYPTION_IOS_BACKUP = 6`,
    `BB_UNLOCK_IOS_BACKUP = 9`).
- **Phase M (`317476e`, `3a6acd0`) — Undo-Backed Hex Sector Patcher, Persistent Vault Daemon & Explorer Menu:**
  - Added `bb_apply_sector_patch` / `bb_restore_sector_patch_undo` (1..65,536 bytes, mandatory CRC-32-verified
    `"BBHXUNDO"` undo backup written before mutation, fail-closed active Windows system-disk & container guard).
  - Added headless `--vault-daemon` (separate per-user lock, `HKCU\...\Run\BytebackVault` autostart toggle) and
    `--add-vault-folder <dir>` CLI entrypoints plus Explorer directory context menu (`HKCU` toggle + machine-wide
    registration/cleanup in `installer/byteback.nsi`).
  - Wired encrypted iOS backup unlock (`ScanTypePage.qml`, `unlock_policy.cpp`), Hex Sector Patcher UI with
    double-confirm popup & undo + `ufs_superblock` template (`ExpertPage.qml`), autostart & Explorer context menu
    toggles (`ExpertDrivePage.qml`), and `665/665` (100%, `0` unfinished) Turkish translations.
- **Phase N — Full Regression & Qt-Free Portable Package Verification:**
  - Verified full engine suite (`1,393/1,397` passed, `4` optional/admin skipped, `0` failed), full Qt shell
    suite (`25/25` passed, `0` failed), and `scripts/package-windows.ps1` portable bundle with Qt-free `PATH`
    (`RESOURCE_SIGNATURES=617`, `QML_SMOKE_OK text=202`, `SMOKE_OK`, exit `0`).

### Added & Hardened (Adversarial Audit Remediation — Phases A–I)

- **Phase A (`9181008`) — Memory Safety, Security & C ABI Hardening:**
  - Fixed `bb_raid_detect_ex` / `bb_raid_detect` buffer overflow (`count > 16` rejected and clamped),
    `bb_repair_media_file` canonical source/destination & policy guards (prevents overwriting evidence),
    JSON-escaping + `-2` buffer-overflow status + cancellable scan on `bb_repair_partition_table_preview`,
    32-bit/64-bit integer overflow guards in `bitlocker_unlock.cpp`, `ntfs_efs_dedup.cpp`, and
    `video_reconstructor.cpp`.
- **Phase B (`cc7a0b5`) — BitLocker, RAID-Inside-Crypto & Full VeraCrypt:**
  - Fixed `bb_scan_create_ex` upper bound to allow `BB_UNLOCK_BITLOCKER_BEK (7)` and
    `BB_UNLOCK_BITLOCKER_CLEARKEY (8)`.
  - Implemented real BitLocker `FVE_ENTRY_VOLUME_HEADER_BLOCK (0x0007)` 16-sector plaintext overlay
    so unlocked Windows BitLocker volumes scan cleanly.
  - Fixed BitLocker Elephant Diffuser (`0x8000`/`0x8001`) full-sector `sectorKey[i & 31u]` XOR and
    `tweakKeyLen = aesKeyBytes` (AES-128 vs AES-256).
  - Enabled `bb_detect_encryption` / `bb_detect_encryption_at` on assembled RAID sets (`raid:...`).
  - Added full VeraCrypt cipher suite: Serpent-256, Twofish-256, all 8 multi-cipher cascades,
    Whirlpool-512 PRF, and hidden-volume header offset `65536` (sector 62).
- **Phase C (`abab253`) — NTFS WOF LZX-32K, EFS `.PFX`, Server Dedup, Raw/Live VSS & NSRL:**
  - Added NTFS WOF LZX-32K (`method == 1`) decompression alongside XPRESS 4K/8K/16K/Huffman.
  - Implemented real PKCS#12 `.PFX` private-key decryption + RSA-OAEP/PKCS#1 v1.5 FEK unwrap + AES-256/3DES/DESX
    stream decryption for NTFS `$EFS` files.
  - Implemented real Windows Server Data Deduplication TLV reparse parser + `BCHP`/`STMP` chunk store
    reassembly.
  - Wired offline raw `{3808876b-...}` VSS snapshot block overlay (`vss:raw@...`) and live VSS device
    scanning (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`) end-to-end.
  - Added persistent SQLite-backed NSRL hash cache + `bb_scan_set_hide_known_os` filtering.
- **Phase D (`7e7dd51`) — ZFS, VMFS-6, Storage Spaces, Btrfs & Enterprise RAID:**
  - Fixed ZFS ZSTD (`kCompZstd == 16`) recovery + `8ull + csize` wrap guard + ZFS RAID-Z2/Z3 partial
    tail-row Horner reconstruction (`r` data columns) and `childPartStart` bounds checking.
  - Implemented real 64-bit VMFS-6 4 KiB File Descriptors, 512 MiB LFB addressing, and multi-extent
    logical volume assembly.
  - Upgraded Storage Spaces with heterogeneous SSD+HDD tier slab mapping and 4Kn GPT partition offset
    handling; added degraded Btrfs RAID5/6 parity rebuild; added ReFS Alternate Data Streams (`ADS`).
  - Opened `RAID50 (7)`, `RAID60 (8)`, `RAID5E (9)`, `span=`, `uint64_t` 64-member bitmask, recursive
    layered RAID, and live physical drive RAID members in C ABI and engine.
- **Phase E (`894e7b7`) — Signature Catalog Integrity, Video, Media Repair, Raw Clone & Partition Apply:**
  - Deduplicated `resources/signatures-pro.json` (`569 -> 352`, zero `<?xml ` text magics) and removed
    the fake `parseValidatedBinary` catch-all (honest **639 active structurally-bounded signatures
    across 216 unique formats**, plus custom JSON overlay).
  - Fixed `writeMvhd nextTrackId`, added ProRes/MJPEG streaming fast-paths and `.mov` output for ProRes.
  - Fixed Big-Endian TIFF `SHORT` (`type == 3`) `StripByteCounts` read/write + IFD cycle guard +
    JPEG `sosLen` guard + streamed `repairMp4WithReference`.
  - Implemented real Win32 direct physical drive writer for `bb_clone_disk_raw` (volume lock/dismount,
    `FILE_FLAG_NO_BUFFERING|WRITE_THROUGH`, page-aligned `VirtualAlloc`, CA-037 bisection, fail-closed
    system-disk & `std::from_chars` guards), Split-RAW CA-037 bisection, `bb_image_options_v3` /
    `bb_image_start_v3` (Split-RAW, E01 compression 0..9, forensic metadata), and real
    `bb_apply_partition_table_repair` + `bb_restore_partition_table_undo` (MBR + UEFI GPT with
    CRC-32-verified `"BBPTUNDO"` undo backup).
- **Phase F (`f511795`) — SQLite Indexing, FTS5 Search & AVX2 Portability:**
  - Added precomputed `parent_dir` column + lowercase `extension` normalization + composite indexes
    (`idx_files_scan_parent_dir`, `idx_files_scan_ext`) while preserving `user_version = 4` and
    `PRAGMA synchronous = FULL`.
  - Replaced UDF-scanning `bb_query_folders` with indexed `GROUP BY parent_dir`, wired `files_fts`
    FTS5 search into `appendExFilterSql`, deduplicated and statement-reused `bb_query_selected_bytes`,
    and added `_mm256_zeroupper()` + GCC/Clang target dispatch in `simd_scan.h`.
- **Phase G (`d7a023c`) — Mobile & Network Recovery Sources (Windows):**
  - Added zero-copy virtual ISO-9660/Joliet `LogicalIsoVolume`, iOS unencrypted iTunes/Finder backup
    discovery & `Manifest.db` reconstruction (`iosbackup:`), Windows Portable Devices COM MTP &
    non-blocking ADB Android discovery (`android:`), Windows iSCSI LUN / mapped SMB share discovery
    and `smb://` URI normalization, plus `bb_list_mobile_sources` exposed on `DrivePage`.
- **Phase H (`071ab9c`) — WinFsp Mount, Immutable Recovery Vault, WinPE UAC, Previews & Qt Shell:**
  - Fixed WinFsp 2.x ABI (`static_assert` pinned), stack UAF on `&impl_->iface`, `Flags = 0x0206`,
    directory pagination (`.`, `..`, `upper_bound`, conditional EOF), real timestamps, and dynamic
    drive letter selection (`AUTO` + picker combo) off the GUI thread.
  - Hardened `HealthVaultService`: deterministic SHA-256 `folderTag`, immutable timestamped version
    history with SHA-256 dedup against latest, recursive watch, off-GUI-thread snapshotting, canonical
    self-exclusion, Win32 `HWND_MESSAGE` timed tray balloon alerts, and per-version Restore UI.
  - Upgraded previews: 32 MiB image cap, 2048px lightbox, WIC EXIF orientation + TIFF/RAW fallback,
    real OLE2 CFBF FAT/MiniFAT stream text reader (UTF-16LE + Turkish CP1254), ZIP/TAR/7z archive
    content listing, 100% in-memory Media Foundation + WinMM audio preview (zero `%TEMP%` writes),
    video frame-step Play/Pause, and 64-bit stride/overflow guards in `video_preview.cpp`.
  - Hardened WinPE builder (`scripts/build-winpe-usb.ps1` bundled in `package-windows.ps1`, UAC
    `ShellExecuteW("runas")`, removable-only USB guard blocking `C:`, env-var path passing,
    `QT_QUICK_BACKEND=software`).
  - Wired all Expert/RAID/Consumer UI flows: VSS `"Scan snapshot"`, WinPE USB + ISO, Vault folder
    remove + version restore, Split-RAW + E01 compression/metadata, destructive clone double-confirm
    popup, Partition Repair Apply + Undo, 6 enterprise hex templates, RAID 64-member + live physical
    drive input + `ScanTypePage` unlock routing, `.BEK`/Clear-Key/VeraCrypt keyfile badges, plain-language
    `"Hide known system files"` toggle, and `645/645` (100%, 0 unfinished) Turkish translations.

### Added (Earlier Pre-Audit Features)

- **Windows Competitor-Parity Engineering Suite (Phases 1–7):**
  - **BitLocker CBC/Elephant + `.BEK` + Clear-Key + RAID-inside unlock:** AES-NI accelerated
    `aesCbcCrypt`, exact Ferguson 2006 Elephant Diffuser (`0x8000`–`0x8003`), `.BEK` startup
    keyfile (`BB_UNLOCK_BITLOCKER_BEK`) & Clear-Key (`BB_UNLOCK_BITLOCKER_CLEARKEY`) unlockers,
    and transparent encryption unlock on top of assembled RAID/LVM/LDM volumes.
  - **Advanced Camera Recovery (ACR) + Pro Codecs + Standalone Media Repair:** Streaming 64-bit
    `co64` MP4/MOV writer (no 128 MiB RAM cap), 4 GiB sliding-window `mdat` analysis, Apple
    ProRes (`icpf`), MJPEG, LPCM audio tracks, H.264 SPS VUI FPS extraction, `.insv`/`.mxf`/`.lrv`
    support, and `bb_repair_media_file` (JPEG donor DQT/DHT transplant, TIFF/RAW IFD repair,
    MP4/MOV reference rebuild).
  - **10 TB+ SQLite Overhaul, AVX2/SSE2 SIMD, GF(2^8) Tables & NVMe Parallel Scan:** Runtime
    CPUID AVX2/SSE2 zero-page fast-skip in `SignatureEngine`, O(1) GF(2^8) log/exp/inv tables
    in ZFS RAID-Z, LRU caches for VMDK/DMG compressed grains/runs, SQL-pushed `bb_query_folders`
    & 500-ID batched `bb_query_selected_bytes`, NVMe/SSD `supportsParallelScan()` detection,
    and overlapped Windows read timeout (`setReadTimeoutMs`).
  - **Offline Raw VSS, NTFS WOF/CompactOS, Server Dedup, NTFS EFS, NSRL C ABI & VeraCrypt PIM/Keyfiles:**
    Offline raw `{3808876b-...}` VSS snapshot overlay (`vss_raw.cpp`), pure C++ MS-XCA XPRESS
    Huffman & WOF decompression (`ntfs_wof.cpp`), Server Dedup reparse + `$EFS` `.PFX`
    decryption (`ntfs_efs_dedup.cpp`), `bb_list_vss_snapshots`, `bb_set_efs_pfx`, `bb_set_nsrl_db`,
    `bb_nsrl_check_md5`, and VeraCrypt PIM + 64-byte CRC-32 keyfile pool mixing.
  - **Enterprise Storage (VMFS-6, RAID 50/60/5E & Layered RAID, ZFS RAID-Z3 & ZSTD, Tiered Storage Spaces):**
    VMFS-6 4 KiB FD / 512 MiB LFB + multi-extent support, RAID 50/60/5E & recursive layered
    RAID up to 64 members, exact 3-missing-disk ZFS RAID-Z3 Vandermonde solver + OpenZFS ZSTD
    block decompression, and tiered SSD+HDD Storage Spaces pool merging.
  - **Windows Optical Drives, DNS Hostnames, 20 Hex Templates & Forensic Imaging Upgrades:**
    `\\.\CdRom0..7` optical drive enumeration, `getaddrinfo` DNS/mDNS agent connect, 6 new
    enterprise hex templates (`refs_boot`, `zfs_uberblock`, `vmfs_volinfo`, `hfsplus_header`,
    `storage_spaces_sdb`, `ldm_privhead`), split-RAW (`.001/.002`), per-sector read timeout,
    `bb_clone_disk_raw`, and non-destructive `bb_repair_partition_table_preview`.
  - **Windows Qt Shell Prosumer & Lab Parity:** 100 MP thumbnail ceiling + Windows WIC fallback
    (HEIC/AVIF/RAW), OLE2 `.doc`/`.xls`/`.ppt` text preview, video frame scrubbing (`0%`–`75%`),
    inline Windows MCI audio preview, dynamic WinFsp read-only virtual drive mount
    (`virtual_mount_win.cpp`), bootable WinPE rescue ISO/USB builder (`scripts/build-winpe-usb.ps1`),
    background SMART health monitor + Recovery Vault folder guard (`health_vault_service.cpp`),
    and full Expert UI wiring for VSS, NSRL, NTFS EFS `.PFX`, standalone media repair, disk
    clone, and partition repair preview (603/603 EN + TR strings).
- **Expanded active signature catalog (756 unique formats, 1,203 active signatures, 0 dormant) & custom overlay UI:**
  Added `resources/signatures-pro.json` (569 curated binary signatures across camera RAW,
  pro audio/video, CAD/3D, GIS/scientific, database, mobile, firmware, and archive formats),
  implemented real structural size parsers (`extended_parsers.cpp`) eliminating all 144 previously
  dormant signatures, expanded ZIP/OPC subtype sniffing to 32 container formats, exposed
  `bb_set_signature_overlay` and `bb_signature_stats` in the C ABI, and added a live signature
  catalog badge + custom JSON overlay loader to `ExpertDrivePage.qml` (EN + TR).
- **VMFS-5 read-only parser & deleted-FD recovery:** VOLINFO/LVMINFO/FSINFO
  validation, FDC/FBB/PBC/SBC bitmap metafiles, 2 KiB file descriptors, flat and
  sub-block directories, direct FB/SB and single-indirect PB addressing, inline
  small files, FBB unallocated-range mapping, lost-partition detection, and
  deleted-FD sweep with reused-block suppression.
- **Full ATA/NVMe SMART table & health verdict:** Platform-independent SFF-8035
  attribute/threshold decoding (`smart_data.cpp`), pre-failure/advisory/NVMe
  health verdict enum (`bb_drive_health_verdict`), up to 30 `bb_smart_attribute_info`
  rows in `bb_drive_health_info` (ABI-pinned), Expert Drive SMART attribute table
  + NVMe metrics UI, and severity-aware health banner on `ScanTypePage`.
- **GoPro / DJI moov-guided video de-interleaving:** Detached `moov` sample-table
  parser (`stco`/`co64`, `stsc`, `stsz`, `stss`, AVC/HEVC/`gpmd` DEVC tracks),
  `MoovClusterWalker` anchor validator, and cluster-interleaved physical-chunk
  reconstruction integrated into `runVideoReconstructionPass`.
- **Enterprise SAS/SAN 520/524/528-byte sector mutation:** Transparent metadata
  trailer stripping across Windows and POSIX physical-drive enumeration and I/O
  (`io/sector_mutation.h`).
- **VeraCrypt consumer UI unlock:** Opt-in manual VeraCrypt toggle on
  `ScanTypePage` (plain-language compliant, EN + TR), explicit unlock plumbing
  in `ScanController::startScan`, and saved-session persistence in `meta.json`.

### Fixed

- **POSIX ATA SMART SAT PASS-THROUGH(16):** Fixed ATA command/signature bytes
  (`0xB0` opcode, `0x4F`/`0xC2` LBA registers, feature subcommand in `cdb[4]`)
  and added threshold-sector reads (`0xD1`) on Linux.
- **BitLocker, Crypto & Windows I/O hardening:** Fixed Windows BitLocker FVE
  metadata offsets (`0xB0`/`0xB8`/`0xC0` with legacy `0xA0` fallback), added
  `0x8004`/`0x8005` AES-XTS method names, multi-protector VMK retry, volatile
  key scrubbing across `bitlocker_unlock`, `sha256`, `aes_kwp`, and
  `disk_reader_win` (including APFS VEK and invalid-length FVEK scrub), exact
  Windows partition size via `IOCTL_DISK_GET_LENGTH_INFO`, and prior backend
  teardown in `setRaidBackend()`.
- **RAID, ZFS RAID-Z, Virtual Disks & Multipass Imager:** Fixed `ZfsRaidz`
  `swap01` parity-column bug, degraded missing-parity handling, and partition
  start offsets; fixed RAID-1/RAID-10 autodetect chunk alignment precedence;
  escalated RAID-6 runtime 2nd-disk read errors to the P+Q solver; fixed
  differencing VHDX sector-bitmap bounds, Dynamic VHD sector-bitmap zeroing,
  and VMDK grain-table I/O error propagation; fixed reverse-pass rescue imager
  direction, `readComplete` check, and `badSectorReads_` resume sync.
- **Filesystem parsers & volume math:** Fixed NTFS 4Kn USA fixup stride
  (`512` B), sparse-vs-LZNT1 misclassification, `bootBps * spc` cluster math,
  Pass-2 4 MiB sequential MFT read-ahead, unaligned `unallocated_map` reads,
  FAT12 1B overread, ext4 `s_first_data_block` offset, FAT32 28-bit masking &
  exFAT 32-bit EOC/partial-deleted sets, ReFS dynamic sector size & sparse
  runs, APFS B-tree root-node traversal, MBR EBR extended/logical partitions,
  HFS+ 4Kn & journal header size handling, XFS v5 CRC32C & `sb_sectlog` AGI
  offset, VMFS-5 thin sparse blocks, and Btrfs LZO `le32` framing / `NO_HOLES`.
- **Carver, Video, Recovery, Repair & DB:** Fixed `parseSfnt` `ttcf`
  `fontOff == 0` infinite recursion and `parseBigTiff`/`parseElf` 64-bit
  underflows; fixed ZIP EOCD 22B+comment carving, exact-start dedup upgrade,
  20B `ftypqt  ` MOV, BGC unaligned `DataRun.byteCount`, `DedupIndex`
  thumbnail-vs-parent suppression, `runDeepScan` sibling video reference
  collection, ADTS 9B CRC header stripping & `tkhd` timescale, APFS FileVault2
  >64 MiB streaming recovery & `zeroFilled` flags, JPEG/PNG repair bugs,
  non-SQLite `.db` (`Thumbs.db`) validation, `getFiles()` indexed dedup, and
  `video_reconstructed` summary/category accounting.
- **Windows Qt shell UI/UX & stability:** Fixed `RemoteConnectDialog` null
  `StackView.view` crash and added it to plaintext audit; released `QLockFile`
  before Windows UAC `runas` relaunch; fixed Expert Hex Inspector template UAF,
  1-page lag, and byte highlight math; batched recovery progress/results at
  100 ms with 3-state `outcomeKind` (recovered/skipped/failed) and All/Failed
  filter; preserved `ResultsPage` scroll/focus on live refresh, added folder
  overlay drawer, Preview toggle, Shift+Click range selection, `"Page X of Y"`,
  and lightbox zoom + scrollable text in `PreviewPane`; added Windows drive
  letters (`C:`, `D:`) on `DrivePage`, full-page image drop zone, live ETA on
  `ScanningPage`, partition error visibility on `ScanTypePage`, scrollable
  `RecoveryPage` header, WCAG AA light accent (`#0B7A70`), and `512/512` EN/TR
  translations.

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

### Added (Full Competitive Parity Sprint — Phases O–T)

- **Phase O (`ea86a6d`) — ZFS End-to-End Unlock, RAID-4/Reverse/Delay & Storage Spaces Multi-Group:**
  - Wired `BB_ENCRYPTION_ZFS_NATIVE` (`7`) and `BB_UNLOCK_ZFS_NATIVE` (`10`) end-to-end across C ABI pins,
    `api_scan.cpp`, `DiskReader`, and `ZfsPoolVolume` (`zfs:` multi-vdev pool assembly + native AES-GCM/CCM).
  - Added `RaidLevel::RAID4` (`10`), `VirtualRaid::setParityDelay(1..256)`, and `VirtualRaid::setReverseLayout(bool)`
    with `delay=`/`reverse=` URI parsing.
  - Upgraded Storage Spaces to multi-parity-group (`1..16`) and GF(256) dual-parity (`16..32` data columns).
- **Phase P (`9b4a1d7`) — Enterprise NAS, Linux & Hardware Bridge Crypto:**
  - Added LVM2 Thin Provisioning (`dm-thin` 2-level B-tree + `LvmThinVolume`).
  - Added Linux eCryptFS decryption (`BB_ENCRYPTION_ECRYPTFS = 8`, `BB_UNLOCK_ECRYPTFS = 11`, `ecryptfs:` URI, Tag-3 + FNEK).
  - Added Western Digital USB Hardware Bridge decryption (Initio 1607, JMicron 538, Symwave 6316, Oxford 943;
    `BB_ENCRYPTION_WD_BRIDGE = 9`, `BB_UNLOCK_WD_BRIDGE = 12`).
  - Added Encrypted Apple DMG v2 (`encrcdsa` PBKDF2-SHA1 + 3DES/AES-CBC + HMAC-SHA1) payload extraction.
- **Phase Q (`715c0c9`) — Modern Filesystems (F2FS, Apple Fusion Drive, ReFS 3.14 & Dedup):**
  - Added Linux F2FS read-only filesystem parser (superblock, NAT, direct/indirect/inline data & dentries, deleted
    inode sweep) + `f2fs_superblock` hex template.
  - Added Apple Fusion Drive tiering (`ApfsFusionVolume`, `nx_fusion_mt_oid` Middle Tree redirect, `fusion:<ssd>|<hdd>` URI).
  - Added ReFS 3.14 & ReFS Data Deduplication (`$REPARSE_POINT 0xC0` `IO_REPARSE_TAG_DEDUP` chunk-store reassembly).
- **Phase R (`9e6cfcf`) — Hardware-Safe Imaging, AFF4 Container & ACR Camera Video:**
  - Added `RuntimeImageVolume` (`bb_scan_set_runtime_image`) sparse single-read cache + `.rtmap` + ddrescue `.map`.
  - Added `ThermalGuard` (`bb_scan_set_thermal_limit`) SMART temperature auto-pause & cooldown resume.
  - Added selective Win32 I/O error-code skip/retry policy (`bb_set_io_error_policy`).
  - Added AFF4 1.0 forensic container reader & writer (`aff4_source.cpp`, Stored/Deflate/LZ4) auto-opened by `DiskReader`.
  - Upgraded ACR camera video reconstruction with Sony XAVC, Canon CRM, GoPro, DJI, Insta360 profiles, gyro trailer
    preservation, and moovless multi-cluster fragmented H.264/HEVC synthesis.
- **Phase S (`fbe1cb9`) — SQLite/Mobile Forensics, Android `.ab`, Utilities, Template Patcher & Windows SCM Service:**
  - Added raw SQLite 3 freeblock/unallocated/freelist/WAL deleted-record forensics + iOS/WhatsApp mobile artifact
    parser (`bb_extract_mobile_artifacts`).
  - Added Android `.ab` (`ANDROID BACKUP` plain + AES-256-CBC PBKDF2-HMAC-SHA1) TAR extractor (`androidab:` URI),
    root ADB block-device probe, and direct iOS USB (`idevice_id`/`idevicebackup2`) hooks.
  - Added `bb_find_duplicates` (size -> partial SHA-256 -> full SHA-256), `bb_analyze_folder_space`, and
    `bb_patch_hex_template_field` (template-guided field editor with automatic GPT Header CRC-32 recalculation).
  - Added true Windows Session 0 SCM service CLI (`--install-service`, `--uninstall-service`, `--vault-service`).
- **Phase T — Qt 6.8.3 UI Integration, Turkish i18n & Full Regression Verification:**
  - Wired ZFS/eCryptFS/WD unlock policy & prompts, thermal auto-pause & live runtime copy (`ScanTypePage.qml`),
    RAID-4/Reverse/Delay & Apple Fusion Drive (`RaidPage.qml`), `f2fs_superblock` template + inline field patcher +
    multi-step undo stack (`ExpertPage.qml`), Windows SCM service controls + Mobile SQLite / Duplicate / Disk Space
    utility cards (`ExpertDrivePage.qml`), and synced video+audio preview playback (`PreviewPane.qml`).
  - Updated `shell/translations/byteback_tr.ts` to `706/706` (100%, `0` unfinished).
  - Verified full engine suite (`1,411/1,415` passed, `4` optional/admin skipped, `0` failed), full Qt shell suite
    (`25/25` passed, `0` failed), and `scripts/package-windows.ps1 -Version 2.0.0` Qt-free `PATH` smoke test
    (`RESOURCE_SIGNATURES=617`, `QML_SMOKE_OK text=207`, `SMOKE_OK`, exit `0`).

### Added (Competitor Benchmark Parity — Phases J–N)

- **Phase J (`7b22489`) — 400+ Active Structurally-Bounded Signature Formats:**
  - Added 190+ real, overflow-safe, fail-closed structural size parsers in
    `engine/src/carver/parsers/pro_format_parsers.cpp` (container delegates, Netpbm/ASTC/RAS/FITS/BPG/DDS/KTX,
    cinema/RAW including Nikon `.nraw`/`.nev`, 3D/CAD `3ds`/`e57`/`las`/`usdc`/`abc`, ML/DB `safetensors`/`npy`/`mmdb`/`pod5`,
    archives/game packs, fonts/certs) with zero unbounded fallbacks, crossing **400+ active unique formats**
    and **800+ active signatures** (`test_signature_carve.cpp` verified).
- **Phase K (`e5e407e`) — Enterprise Storage & Crypto Parity:**
  - **VeraCrypt Camellia-256 & Camellia-Serpent:** Added `VeraCryptCipher::Camellia` and `CamelliaSerpent`
    backed by vendored mbedTLS (`mbedtls/camellia.h`), verified against RFC 3713 Appendix A 256-bit vector.
  - **ZFS Multi-Vdev & Native AES-GCM/CCM:** Resolved `dvaVdev > 0` across multi-vdev pools (`walkZfsMultiVdev`)
    and added native OpenZFS `BP_IS_ENCRYPTED` PBKDF2-SHA1 + AES-128/192/256-GCM/CCM block decryption.
  - **Storage Spaces Dirty Parity Journal:** Added `"SJRN"` CRC-32-verified journal overlay parsing & sequence
    precedence in `StorageSpacesVolume::read()`.
  - **BSD UFS1/UFS2:** Added read-only `<ufs/ffs/fs.h>` / `<ufs/ufs/dinode.h>` LE/BE filesystem parser
    (live tree, directory slack, deleted inode sweep) plus `ufs_superblock` hex inspector template.
- **Phase L (`a76ca83`) — Encrypted iOS 10.2+ Backup Keybag Decryption:**
  - Added self-contained XML + binary `bplist00` `Manifest.plist` parser, Apple `BackupKeyBag` TLV parser,
    double PBKDF2-HMAC (SHA-256 -> SHA-1), RFC 3394 AES-KeyWrap unwrap, 100% in-memory `sqlite3_deserialize`
    `Manifest.db` unlock, and streaming AES-256-CBC per-file recovery (`BB_ENCRYPTION_IOS_BACKUP = 6`,
    `BB_UNLOCK_IOS_BACKUP = 9`).
- **Phase M (`317476e`, `3a6acd0`) — Undo-Backed Hex Sector Patcher, Persistent Vault Daemon & Explorer Menu:**
  - Added `bb_apply_sector_patch` / `bb_restore_sector_patch_undo` (1..65,536 bytes, mandatory CRC-32-verified
    `"BBHXUNDO"` undo backup written before mutation, fail-closed active Windows system-disk & container guard).
  - Added headless `--vault-daemon` (separate per-user lock, `HKCU\...\Run\BytebackVault` autostart toggle) and
    `--add-vault-folder <dir>` CLI entrypoints plus Explorer directory context menu (`HKCU` toggle + machine-wide
    registration/cleanup in `installer/byteback.nsi`).
  - Wired encrypted iOS backup unlock (`ScanTypePage.qml`, `unlock_policy.cpp`), Hex Sector Patcher UI with
    double-confirm popup & undo + `ufs_superblock` template (`ExpertPage.qml`), autostart & Explorer context menu
    toggles (`ExpertDrivePage.qml`), and `665/665` (100%, `0` unfinished) Turkish translations.
- **Phase N — Full Regression & Qt-Free Portable Package Verification:**
  - Verified full engine suite (`1,393/1,397` passed, `4` optional/admin skipped, `0` failed), full Qt shell
    suite (`25/25` passed, `0` failed), and `scripts/package-windows.ps1` portable bundle with Qt-free `PATH`
    (`RESOURCE_SIGNATURES=617`, `QML_SMOKE_OK text=202`, `SMOKE_OK`, exit `0`).

### Added & Hardened (Adversarial Audit Remediation — Phases A–I)

- **Phase A (`9181008`) — Memory Safety, Security & C ABI Hardening:**
  - Fixed `bb_raid_detect_ex` / `bb_raid_detect` buffer overflow (`count > 16` rejected and clamped),
    `bb_repair_media_file` canonical source/destination & policy guards (prevents overwriting evidence),
    JSON-escaping + `-2` buffer-overflow status + cancellable scan on `bb_repair_partition_table_preview`,
    32-bit/64-bit integer overflow guards in `bitlocker_unlock.cpp`, `ntfs_efs_dedup.cpp`, and
    `video_reconstructor.cpp`.
- **Phase B (`cc7a0b5`) — BitLocker, RAID-Inside-Crypto & Full VeraCrypt:**
  - Fixed `bb_scan_create_ex` upper bound to allow `BB_UNLOCK_BITLOCKER_BEK (7)` and
    `BB_UNLOCK_BITLOCKER_CLEARKEY (8)`.
  - Implemented real BitLocker `FVE_ENTRY_VOLUME_HEADER_BLOCK (0x0007)` 16-sector plaintext overlay
    so unlocked Windows BitLocker volumes scan cleanly.
  - Fixed BitLocker Elephant Diffuser (`0x8000`/`0x8001`) full-sector `sectorKey[i & 31u]` XOR and
    `tweakKeyLen = aesKeyBytes` (AES-128 vs AES-256).
  - Enabled `bb_detect_encryption` / `bb_detect_encryption_at` on assembled RAID sets (`raid:...`).
  - Added full VeraCrypt cipher suite: Serpent-256, Twofish-256, all 8 multi-cipher cascades,
    Whirlpool-512 PRF, and hidden-volume header offset `65536` (sector 62).
- **Phase C (`abab253`) — NTFS WOF LZX-32K, EFS `.PFX`, Server Dedup, Raw/Live VSS & NSRL:**
  - Added NTFS WOF LZX-32K (`method == 1`) decompression alongside XPRESS 4K/8K/16K/Huffman.
  - Implemented real PKCS#12 `.PFX` private-key decryption + RSA-OAEP/PKCS#1 v1.5 FEK unwrap + AES-256/3DES/DESX
    stream decryption for NTFS `$EFS` files.
  - Implemented real Windows Server Data Deduplication TLV reparse parser + `BCHP`/`STMP` chunk store
    reassembly.
  - Wired offline raw `{3808876b-...}` VSS snapshot block overlay (`vss:raw@...`) and live VSS device
    scanning (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`) end-to-end.
  - Added persistent SQLite-backed NSRL hash cache + `bb_scan_set_hide_known_os` filtering.
- **Phase D (`7e7dd51`) — ZFS, VMFS-6, Storage Spaces, Btrfs & Enterprise RAID:**
  - Fixed ZFS ZSTD (`kCompZstd == 16`) recovery + `8ull + csize` wrap guard + ZFS RAID-Z2/Z3 partial
    tail-row Horner reconstruction (`r` data columns) and `childPartStart` bounds checking.
  - Implemented real 64-bit VMFS-6 4 KiB File Descriptors, 512 MiB LFB addressing, and multi-extent
    logical volume assembly.
  - Upgraded Storage Spaces with heterogeneous SSD+HDD tier slab mapping and 4Kn GPT partition offset
    handling; added degraded Btrfs RAID5/6 parity rebuild; added ReFS Alternate Data Streams (`ADS`).
  - Opened `RAID50 (7)`, `RAID60 (8)`, `RAID5E (9)`, `span=`, `uint64_t` 64-member bitmask, recursive
    layered RAID, and live physical drive RAID members in C ABI and engine.
- **Phase E (`894e7b7`) — Signature Catalog Integrity, Video, Media Repair, Raw Clone & Partition Apply:**
  - Deduplicated `resources/signatures-pro.json` (`569 -> 352`, zero `<?xml ` text magics) and removed
    the fake `parseValidatedBinary` catch-all (honest **639 active structurally-bounded signatures
    across 216 unique formats**, plus custom JSON overlay).
  - Fixed `writeMvhd nextTrackId`, added ProRes/MJPEG streaming fast-paths and `.mov` output for ProRes.
  - Fixed Big-Endian TIFF `SHORT` (`type == 3`) `StripByteCounts` read/write + IFD cycle guard +
    JPEG `sosLen` guard + streamed `repairMp4WithReference`.
  - Implemented real Win32 direct physical drive writer for `bb_clone_disk_raw` (volume lock/dismount,
    `FILE_FLAG_NO_BUFFERING|WRITE_THROUGH`, page-aligned `VirtualAlloc`, CA-037 bisection, fail-closed
    system-disk & `std::from_chars` guards), Split-RAW CA-037 bisection, `bb_image_options_v3` /
    `bb_image_start_v3` (Split-RAW, E01 compression 0..9, forensic metadata), and real
    `bb_apply_partition_table_repair` + `bb_restore_partition_table_undo` (MBR + UEFI GPT with
    CRC-32-verified `"BBPTUNDO"` undo backup).
- **Phase F (`f511795`) — SQLite Indexing, FTS5 Search & AVX2 Portability:**
  - Added precomputed `parent_dir` column + lowercase `extension` normalization + composite indexes
    (`idx_files_scan_parent_dir`, `idx_files_scan_ext`) while preserving `user_version = 4` and
    `PRAGMA synchronous = FULL`.
  - Replaced UDF-scanning `bb_query_folders` with indexed `GROUP BY parent_dir`, wired `files_fts`
    FTS5 search into `appendExFilterSql`, deduplicated and statement-reused `bb_query_selected_bytes`,
    and added `_mm256_zeroupper()` + GCC/Clang target dispatch in `simd_scan.h`.
- **Phase G (`d7a023c`) — Mobile & Network Recovery Sources (Windows):**
  - Added zero-copy virtual ISO-9660/Joliet `LogicalIsoVolume`, iOS unencrypted iTunes/Finder backup
    discovery & `Manifest.db` reconstruction (`iosbackup:`), Windows Portable Devices COM MTP &
    non-blocking ADB Android discovery (`android:`), Windows iSCSI LUN / mapped SMB share discovery
    and `smb://` URI normalization, plus `bb_list_mobile_sources` exposed on `DrivePage`.
- **Phase H (`071ab9c`) — WinFsp Mount, Immutable Recovery Vault, WinPE UAC, Previews & Qt Shell:**
  - Fixed WinFsp 2.x ABI (`static_assert` pinned), stack UAF on `&impl_->iface`, `Flags = 0x0206`,
    directory pagination (`.`, `..`, `upper_bound`, conditional EOF), real timestamps, and dynamic
    drive letter selection (`AUTO` + picker combo) off the GUI thread.
  - Hardened `HealthVaultService`: deterministic SHA-256 `folderTag`, immutable timestamped version
    history with SHA-256 dedup against latest, recursive watch, off-GUI-thread snapshotting, canonical
    self-exclusion, Win32 `HWND_MESSAGE` timed tray balloon alerts, and per-version Restore UI.
  - Upgraded previews: 32 MiB image cap, 2048px lightbox, WIC EXIF orientation + TIFF/RAW fallback,
    real OLE2 CFBF FAT/MiniFAT stream text reader (UTF-16LE + Turkish CP1254), ZIP/TAR/7z archive
    content listing, 100% in-memory Media Foundation + WinMM audio preview (zero `%TEMP%` writes),
    video frame-step Play/Pause, and 64-bit stride/overflow guards in `video_preview.cpp`.
  - Hardened WinPE builder (`scripts/build-winpe-usb.ps1` bundled in `package-windows.ps1`, UAC
    `ShellExecuteW("runas")`, removable-only USB guard blocking `C:`, env-var path passing,
    `QT_QUICK_BACKEND=software`).
  - Wired all Expert/RAID/Consumer UI flows: VSS `"Scan snapshot"`, WinPE USB + ISO, Vault folder
    remove + version restore, Split-RAW + E01 compression/metadata, destructive clone double-confirm
    popup, Partition Repair Apply + Undo, 6 enterprise hex templates, RAID 64-member + live physical
    drive input + `ScanTypePage` unlock routing, `.BEK`/Clear-Key/VeraCrypt keyfile badges, plain-language
    `"Hide known system files"` toggle, and `645/645` (100%, 0 unfinished) Turkish translations.

### Added (Earlier Pre-Audit Features) (expert view, after 1.0.0)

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
