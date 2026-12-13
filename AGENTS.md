# Byteback — Agent & Developer Guide

## Dev Loop

| Goal | Command | Cost |
|---|---|---|
| Configure Qt shell | `cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64` | seconds |
| Build Qt shell | `cmake --build shell/build --config Release --parallel 4` | ~1–3 min |
| Qt shell tests (22 tests) | `ctest --test-dir shell/build -C Release --output-on-failure` | ~10 sec |
| One shell test | `ctest --test-dir shell/build -C Release -R "<pattern>" --output-on-failure` | seconds |
| Copy, i18n, and SSD gates | `ctest --test-dir shell/build -C Release -R "shell_plain_language\|shell_ssd_gate\|shell_i18n"` | seconds |
| Update Turkish `.ts` | `C:/Qt/6.8.3/msvc2022_64/bin/lupdate.exe shell/src shell/qml -ts shell/translations/byteback_tr.ts -no-obsolete` | seconds |
| Configure engine tests | `cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON` | seconds |
| Build engine tests | `cmake --build engine/build --config Release --target byteback_tests --parallel 4` | ~2–4 min first time |
| Full engine suite (1,064 tests) | `ctest --test-dir engine/build -C Release -j 8 --output-on-failure` | ~75 sec |
| One engine suite | `ctest --test-dir engine/build -C Release -R "<pattern>" --output-on-failure` | seconds |

Qt 6.8.3 is the pinned toolchain. `scripts/setup-qt.ps1` installs it to `C:\Qt\6.8.3\msvc2022_64`. Qt ships Release imports only as `RelWithDebInfo`, so `shell/CMakeLists.txt` maps Release to it (`CMAKE_MAP_IMPORTED_CONFIG_RELEASE`).

## Build Heat & Defender Exclusions (Windows)

Cap parallelism on laptops with `--parallel 4`. Excluding the repository from Windows Defender real-time scanning saves 30–50% build time (run once in an **admin** PowerShell):

```powershell
Add-MpPreference -ExclusionPath "C:\Users\Batuhan\Desktop\byteback"
```

## Engine Invariants

- The engine builds as a static library (`byteback-core`) plus the C facade `engine/include/byteback_api.h`. The shell links it directly.
- **POSIX portability gate:** `engine/scripts/posix-syntax-check.sh` compiles all platform-independent TUs with `g++ -fsyntax-only` on Linux CI. `uint64_t` is `unsigned long` on Linux but `unsigned long long` on Windows — always use explicit template arguments (`std::min<uint64_t>`, `std::max<size_t>`) when mixing with `ull` literals.
- The gate mirrors the real build's `gnu++17` mode: gcc predefines `unix`/`linux` as macros there — never use them as identifiers. Third-party C libraries compile in the real build but NOT through the gate (it covers `src/**` only).
- CI runner facts (Dec 2026): Qt 6.8.3 linux arch is `linux_gcc_64` (not `gcc_64`); `macos-14` is retired (jobs insta-cancel with no runner — use `macos-15+`); ubuntu-26.04 Qt6::Quick pulls GLX into the link closure and `CMAKE_MAP_IMPORTED_CONFIG_RELEASE` breaks the plain-`IMPORTED_LOCATION` fallback on OpenGL targets — the GLVND workaround in `shell/CMakeLists.txt` copies the location into the mapped config; GLX dev packages (`libglx-dev libopengl-dev`) are required too.
- **Real on-disk specs only:** NTFS, ext4, XFS, Btrfs, APFS, HFS+, BitLocker, LUKS, VHD/VHDX/VMDK/QCOW2/DMG, and RAID fixtures must follow real kernel headers/specifications, never invented layouts.
- **Facade ABI stability:** Every public struct or enum change in `engine/include/byteback_api.h` must update `engine/src/api/api_layout_pins.cpp` and `engine/tests/test_api_header.cpp` in the same commit.
- **No non-recursive mutex re-entry:** `DiskReader::closeDriveUnlocked()` runs with `ioMutex_` held; never call locking wrappers (e.g. `clearXtsFvek()`) from `*Unlocked()` helpers.

## Shell Invariants

- **Plain-language gate (`shell_plain_language`):** Consumer copy in QML/JS (all files except `Expert*.qml`) and consumer strings in `shell/translations/byteback_tr.ts` must never contain expert jargon (`mft`, `sector`, `carve`, `carving`, `fvek`, `e01`, `nsrl`, `audit`, `hash`, `lba`, `checkpoint`, `hex`, `unallocated`, `fragment`).
- **Plain-text enforcement (`shell_smoke`):** Every user-visible `Text { ... }` across all 22 production QML files must declare `textFormat: Text.PlainText` directly inside the `Text` block.
- **Zero unfinished translations (`shell_i18n`):** Run `lupdate` after adding or changing `qsTr`/`tr` strings and translate 100% of entries in `shell/translations/byteback_tr.ts` (`0` `type="unfinished"`).
- **Theme & settings:** Colors come solely from `shell/qml/Theme.js` tokens (QML `#AARRGGBB` alpha-first format; text pairs meet WCAG AA 4.5:1). Persistent UI settings (`themeMode`, `expertMode`) live in the shared reactive C++ `UiSettings` (`shell/src/ui_settings.h`) exposed as `uiSettings` — always guard `typeof uiSettings !== "undefined" && uiSettings` in standalone-tested pages (`ScanTypePage.qml`).
- **Standalone SSD gate (`shell_ssd_gate`):** Preserve `objectName`s `quickStart`, `deepStart`, `ssdNotice`, `ssdAck` (inheriting `Button`), and `secretField` in `shell/qml/ScanTypePage.qml`.

## Repo Hygiene & Planning

- `engine/build/`, `shell/build/`, and `dist/` are gitignored and regenerable.
- Never commit disk images, test residue (`.E01`, `.dd`, `.db`, `.sqlite`, `.log`), or AI/tool attribution in commit messages.
- Architectural plans:
  - v1.1.0 audit & completion ledger: [PLAN.md](PLAN.md)
  - v1.2–v2.0 competitor-parity engineering roadmap: [docs/COMPETITOR_PARITY_ROADMAP.md](docs/COMPETITOR_PARITY_ROADMAP.md)
  - Design specs: [docs/superpowers/specs/](docs/superpowers/specs/)
