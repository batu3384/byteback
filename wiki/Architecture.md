# Architecture

Byteback's C++17 storage engine, desktop shell, and standalone background agent meet across a single stable, layout-pinned C ABI boundary. See `docs/ARCHITECTURE.md` for the full threading rules, forensic contracts, and recovery/expert paths.

```text
Qt 6.8.3 / QML shell (shell/)     +  byteback-vault-agent (Qt6Core-only, asInvoker)
  ScanController, session_store,       Recovery Vault snapshots & SMART monitoring
  report_exporter, hex_inspector,      (%PROGRAMDATA%\Byteback\vault.ini, Session 0 SCM
  media_audio_player, ResultsModel,    or UAC-free logon daemon)
  FolderTreeModel, async ExpertTools,
  unified SessionReadLease, WinFsp
        |
C ABI facade (engine/include/byteback_api.h)
  80 pinned public bb_* functions, 23 layout-pinned structs
        |
Engine (engine/, byteback-core static library + byteback-agent TLS 1.3 server)
```

- **Engine (`byteback-core`):** 20 real-spec filesystems (NTFS w/ LFS `$LogFile`/WOF/EFS/Dedup/VSS, FAT12/16/32, exFAT, ext2/3/4 w/ JBD2 & `meta_bg`, XFS, Btrfs w/ degraded RAID1/5/6, OpenZFS, ReFS 3.14, APFS w/ FileVault2 & Fusion, HFS+/HFSX, F2FS, VMFS-5/6, BSD UFS1/2, ISO 9660, UDF), 400+ streaming signature parsers (`>1 MiB` `StreamWindow`, 64 MiB work-stealing) + BGC 2.0 + ACR 2.0 camera video reconstruction, AVX2/SSSE3/SSE2/NEON $\text{GF}(2^8)$ RAID-6 & multi-disk volume managers (RAID `0/1/1E/4/5/5E/6/10/50/60/JBOD`, OpenZFS RAID-Z2/Z3, Storage Spaces, LDM, LVM2 `dm-raid`/`dm-thin`), full BitLocker/VeraCrypt/LUKS1-2/FileVault2/OpenZFS/eCryptFS/WD Bridge crypto, OpenSuperClone-class hardware I/O + 0.5s SSD TRIM/DZAT probe (`bb_probe_trim_status`), authentic EnCase EWF-E01 + full AFF4 v1.0 + streaming virtual disks, $O(\log N)$ AVL `DedupIndex`, $O(1)$-RAM keyset resume, SQLite WAL + external-content FTS5, Bloom NSRL, hash-chained `AuditLogger`, and SQLite/iOS/WhatsApp/WPD COM MTP forensics.
- **Facade (`byteback_api.h`):** 80 pinned public `bb_*` functions and 23 layout-pinned structs (`api_layout_pins.cpp` & `test_api_header.cpp`) with opaque session handles and fail-closed canonical destination/write guards. Worker callbacks marshal cleanly to the Qt GUI thread.
- **Shell (`byteback-shell`) & Vault Agent (`byteback-vault-agent`):** Consumer flow plus pre-scan access to all Expert tools from the left rail, modular C++ controllers coordinated under `SessionReadLease`, 64 MiB LRU thumbnail cache (images, PDFs, videos), live Hex Data Interpreter, hardened WinFsp mount, WinPE `/DELAYLOAD:mfplat.dll;mfreadwrite.dll`, and a lightweight `Qt6Core`-only `asInvoker` background vault/SMART daemon.

## Tests

| Layer | Command | Verified Count (v2.1.0) |
|---|---|---|
| Engine | `ctest --test-dir engine/build -C Release -j 8 --output-on-failure` | `1,653/1,657` passed (`4` optional/admin skipped, `0` failed; `~51s`) |
| Shell | `ctest --test-dir shell/build -C Release --output-on-failure` | `27/27` passed (`0` failed; `~6.3s`; `896/896` EN/TR, `0` unfinished, `0` mojibake) |
| POSIX syntax proof | `bash engine/scripts/posix-syntax-check.sh` (CI, Linux) | All platform-independent `engine/src/**` TUs (`gnu++17`) |
| Sanitizers & Fuzzing | Windows ASan, Linux Clang ASan/UBSan, `engine/fuzz/` | Required CI gates before release packaging |
