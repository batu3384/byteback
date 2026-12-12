# Architecture

Byteback separates its storage/recovery engine from the desktop UI across a single stable C ABI boundary.

```text
Qt 6.8 / QML shell (shell/)          Carbon Studio (Dark) & Swiss Alabaster (Light) UI
        |  C++ controllers: ScanController, ResultsModel, RecoveryModel,
        |  DrivesModel, ExpertTools, UiSettings, PreviewImageProvider
        v
C facade (engine/include/byteback_api.h)    Stable C ABI, opaque handles, layout-pinned
        |
        v
Engine (engine/, static library byteback-core)
   Filesystem parsers, signature carver + BGC, RAID/LVM2/LDM, BitLocker/LUKS,
   virtual disk readers, scan coordinator, recovery engine, SQLite WAL store,
   chained SHA-256 audit log, disk imager (RAW/E01), SMART monitor, preview reader
```

## Threading & Lifecycle

- Engine scan, recovery, imaging, and content-search callbacks fire on worker threads. `ScanController` and `ExpertTools` marshal every callback to the Qt GUI thread via queued invocations with monotonic generation counters so stale results are dropped cleanly.
- `bb_scan_destroy` joins engine workers and blocks until no callback is in flight.
- Image thumbnails and text previews run on a bounded thread pool behind `PreviewGate` (`std::shared_mutex`) and carry a monotonic `sessionToken` so cached pixmaps never bleed across sessions.
- `DiskReader` serializes I/O under `ioMutex_` and uses `OVERLAPPED` async I/O with explicit timeout/cancel on Windows raw handles (`FILE_FLAG_OVERLAPPED`).

## Results & Sessions

- All discovered records live in the scan SQLite database (WAL mode, FTS5 full-text index). `ResultsModel` holds a single page of 500 rows at a time so UI memory remains constant regardless of scan size.
- Scan sessions persist for 30 days under `%LOCALAPPDATA%\Byteback\sessions\<uuid>` (off the scanned physical disk whenever another volume exists) and can be reopened read-only (`Completed` browse mode with optional one-click resume) or resumed directly via `bb_scan_open_ex`.

## Recovery & Evidence Safety

- `bb_recover_files_ex` takes file IDs (never raw paths), validates the canonical destination directory synchronously (rejecting the scanned physical disk, protected OS folders, and network paths), and reports per-file outcomes in request order.
- CSV exports, HTML case reports, diagnostics, and disk images enforce the same canonical non-evidence destination guard.

## Build & Verification

- `engine/` builds with CMake; `-DBYTEBACK_BUILD_TESTS=ON` builds the 1,064-case GoogleTest suite and `-DBYTEBACK_SANITIZERS=ON` enables ASan/UBSan.
- `shell/` builds against Qt 6.8.3, links `byteback-core` directly, and runs 22 CTest checks (including `shell_smoke`, `shell_plain_language`, `shell_ssd_gate`, `shell_i18n`, lifecycle ordering, and session tests).
- CI runs Windows engine tests, Windows Qt shell tests (with embedded manifest verification), Linux POSIX syntax proof (`engine/scripts/posix-syntax-check.sh`), Windows ASan, Linux Clang ASan/UBSan, and scheduled libFuzzer runs.
