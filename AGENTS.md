# Byteback — Agent & Developer Guide

## Dev Loop

| Goal | Command | Cost |
|---|---|---|
| Configure Qt shell | `cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64` | seconds |
| Build Qt shell (`byteback-shell` + `byteback-vault-agent`) | `cmake --build shell/build --config Release --parallel 4` | ~1–3 min |
| Qt shell tests (27 tests) | `ctest --test-dir shell/build -C Release --output-on-failure` | ~6.3 sec |
| One shell test | `ctest --test-dir shell/build -C Release -R "<pattern>" --output-on-failure` | seconds |
| Copy, i18n/mojibake, SSD, and vault gates | `ctest --test-dir shell/build -C Release -R "shell_plain_language\|shell_ssd_gate\|shell_i18n\|shell_health_vault\|shell_vault_agent_version"` | seconds |
| Update Turkish `.ts` | `C:/Qt/6.8.3/msvc2022_64/bin/lupdate.exe shell/src shell/qml -ts shell/translations/byteback_tr.ts -no-obsolete` | seconds |
| Configure engine tests | `cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON` | seconds |
| Build engine tests | `cmake --build engine/build --config Release --target byteback_tests --parallel 4` | ~2–4 min first time |
| Full engine suite (1,653+ tests; 1,653/1,657 passed, 4 optional/admin skipped) | `ctest --test-dir engine/build -C Release -j 8 --output-on-failure` | ~51 sec |
| One engine suite | `ctest --test-dir engine/build -C Release -R "<pattern>" --output-on-failure` | seconds |

Qt 6.8.3 is the pinned toolchain. `scripts/setup-qt.ps1` installs it to `C:\Qt\6.8.3\msvc2022_64`. Qt ships Release imports only as `RelWithDebInfo`, so `shell/CMakeLists.txt` maps Release to it (`CMAKE_MAP_IMPORTED_CONFIG_RELEASE`).

## Build Heat & Defender Exclusions (Windows)

Cap parallelism on laptops with `--parallel 4`. Excluding the repository from Windows Defender real-time scanning saves 30–50% build time (run once in an **admin** PowerShell):

```powershell
Add-MpPreference -ExclusionPath "C:\Users\Batuhan\Desktop\byteback"
```

## Engine Invariants

- The engine builds as a static library (`byteback-core`) plus the C facade `engine/include/byteback_api.h` (**80 pinned public `bb_*` functions** and **23 layout-pinned structs**). The shell links it directly.
- **POSIX portability gate:** `engine/scripts/posix-syntax-check.sh` compiles all platform-independent TUs with `g++ -fsyntax-only` on Linux CI. `uint64_t` is `unsigned long` on Linux but `unsigned long long` on Windows — always use explicit template arguments (`std::min<uint64_t>`, `std::max<size_t>`) when mixing with `ull` literals.
- The gate mirrors the real build's `gnu++17` mode: gcc predefines `unix`/`linux` as macros there — never use them as identifiers. Third-party C libraries compile in the real build but NOT through the gate (it covers `src/**` only).
- CI runner facts (Dec 2026): Qt 6.8.3 linux arch is `linux_gcc_64` (not `gcc_64`); `macos-14` is retired (jobs insta-cancel with no runner — use `macos-15+`); ubuntu-26.04 Qt6::Quick pulls GLX into the link closure and `CMAKE_MAP_IMPORTED_CONFIG_RELEASE` breaks the plain-`IMPORTED_LOCATION` fallback on OpenGL targets — the GLVND workaround in `shell/CMakeLists.txt` copies the location into the mapped config; GLX dev packages (`libglx-dev libopengl-dev`) are required too.
- **Real on-disk specs only:** All 20 filesystems (NTFS, FAT12/16/32, exFAT, ext2/3/4, XFS, Btrfs, OpenZFS, ReFS 3.14, APFS, HFS+/HFSX, F2FS, VMFS-5/6, BSD UFS1/2, ISO 9660, UDF), containers (EnCase EWF-E01 `libewf`-compatible + read-only legacy fallback, AFF4 v1.0, VHD/VHDX/VMDK/VDI/QCOW2/DMG v2), crypto (BitLocker, VeraCrypt, LUKS1/2, FileVault2, OpenZFS native, eCryptFS, WD Bridge), and RAID fixtures must follow real kernel headers/specifications, never invented layouts.
- **Facade ABI stability:** Every public struct or enum change in `engine/include/byteback_api.h` must update `engine/src/api/api_layout_pins.cpp` and `engine/tests/test_api_header.cpp` in the same commit.
- **Forensic read-only default & hardened expert write contract:** Sources open read-only by default (`GENERIC_READ` / `O_RDONLY`). Expert write APIs (`bb_apply_sector_patch`, `bb_patch_hex_template_field`, `bb_apply_partition_table_repair`, `bb_clone_disk_raw`) must enforce unique non-existent `undo_backup_path != source`, hash-chained `AuditLogger` write entries, multi-disk OS/EFI/boot/pagefile guards, fail-closed `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME`, 4Kn Primary + Secondary GPT, and POSIX `S_ISBLK` symlink checks.
- **Crypto & process hygiene:** Scrub every key/passphrase buffer with DSE-proof `volatile` zeroing (`scrubBytes`); never invoke elevated `SearchPathW("adb.exe")` or write `%TEMP%` plaintext `.ab` files (keep extraction in-memory via `MemoryTarIsoVolume`); keep scan phase state session-scoped (`ScanPhaseState`), never in global atomics.
- **No non-recursive mutex re-entry:** `DiskReader::closeDriveUnlocked()` runs with `ioMutex_` held; never call locking wrappers (e.g. `clearXtsFvek()`) from `*Unlocked()` helpers.

## Shell Invariants

- **Plain-language gate (`shell_plain_language`):** Consumer copy in QML/JS (all files except `Expert*.qml`) and consumer strings in `shell/translations/byteback_tr.ts` must never contain expert jargon (`mft`, `sector`, `carve`, `carving`, `fvek`, `e01`, `nsrl`, `audit`, `hash`, `lba`, `checkpoint`, `hex`, `unallocated`, `fragment`).
- **Plain-text enforcement (`shell_smoke`):** Every user-visible `Text { ... }` across all production QML files must declare `textFormat: Text.PlainText` directly inside the `Text` block and use integer `font.pixelSize`.
- **Zero unfinished & zero mojibake translations (`shell_i18n`):** Run `lupdate` after adding or changing `qsTr`/`tr` strings and translate 100% of entries in `shell/translations/byteback_tr.ts` (`896/896`, `0` `type="unfinished"`, `0` mojibake).
- **Modular controllers & unified session lock:** `ScanController`, `session_store`, `report_exporter`, `hex_inspector` (with live Data Interpreter), `media_audio_player`, and async `ExpertTools` coordinate session access through a unified `SessionReadLease` without blocking the GUI thread.
- **Standalone background agent (`byteback-vault-agent`):** Background Recovery Vault & SMART monitoring lives in the lightweight `Qt6Core`-only, `asInvoker` `byteback-vault-agent` binary (verified by `shell_health_vault` and `shell_vault_agent_version`) using `%PROGRAMDATA%\Byteback\vault.ini` and `%ProgramFiles%` non-reparse ACL checks for Session 0 SCM — never launch the GUI `byteback-shell.exe` as a Session 0 service.
- **WinPE compatibility:** Keep `/DELAYLOAD:mfplat.dll` and `/DELAYLOAD:mfreadwrite.dll` on Windows builds so the shell boots cleanly in minimal WinPE images lacking Media Foundation.
- **Theme & settings:** Colors come solely from `shell/qml/Theme.js` tokens (QML `#AARRGGBB` alpha-first format; text pairs meet WCAG AA 4.5:1). Persistent UI settings (`themeMode`, `expertMode`) live in the shared reactive C++ `UiSettings` (`shell/src/ui_settings.h`) exposed as `uiSettings` — always guard `typeof uiSettings !== "undefined" && uiSettings` in standalone-tested pages (`ScanTypePage.qml`).
- **Standalone SSD gate (`shell_ssd_gate`):** Preserve `objectName`s `quickStart`, `deepStart`, `ssdNotice`, `ssdAck` (inheriting `Button`), and `secretField` in `shell/qml/ScanTypePage.qml`.

## Repo Hygiene & Planning

- `engine/build/`, `shell/build/`, and `dist/` are gitignored and regenerable.
- Never commit disk images, test residue (`.E01`, `.dd`, `.db`, `.sqlite`, `.log`), or AI/tool attribution in commit messages.
- Architectural plans:
  - v2.1.0 Waves 0–7 comprehensive audit & remediation ledger: [docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md](docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md)
  - v1.1–v2.0 audit & delivery ledger: [PLAN.md](PLAN.md)
  - v1.2–v2.0 competitor-parity engineering roadmap: [docs/COMPETITOR_PARITY_ROADMAP.md](docs/COMPETITOR_PARITY_ROADMAP.md)
  - Design specs: [docs/superpowers/specs/](docs/superpowers/specs/)
