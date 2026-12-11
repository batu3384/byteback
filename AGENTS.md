# Byteback — Agent & Developer Guide

## Dev loop

| Goal | Command | Cost |
|---|---|---|
| Configure Qt shell | `cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64` | seconds |
| Build Qt shell | `cmake --build shell/build --config Release` | ~1-5 min |
| Qt shell tests | `ctest --test-dir shell/build -C Release --output-on-failure` | ~1 min |
| One shell test | `ctest --test-dir shell/build -C Release -R "<pattern>" --output-on-failure` | seconds |
| Copy and SSD gate only | `ctest --test-dir shell/build -C Release -R "shell_plain_language\|shell_ssd_gate"` | seconds |
| Configure engine tests | `cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON` | seconds |
| Build engine tests | `cmake --build engine/build --config Release --target byteback_tests` | ~5 min first time |
| One engine suite | `ctest --test-dir engine/build -C Release -R "<pattern>" --output-on-failure` | seconds |

The full gate (engine suite, shell suite, POSIX syntax proof) is CI's job.
Locally run it once before pushing a finished chunk, not after every edit.

Qt 6.8.3 is the pinned toolchain. `scripts/setup-qt.ps1` installs it to
`C:\Qt\6.8.3\msvc2022_64`. Qt ships Release imports only as RelWithDebInfo, so
`shell/CMakeLists.txt` maps Release to it (`CMAKE_MAP_IMPORTED_CONFIG_RELEASE`).

## Build heat on laptops

`cmake --build` uses all cores by default. Cap parallelism when thermals matter:

```powershell
cmake --build engine/build --config Release --parallel 4
```

## Windows Defender (the hidden build killer)

Real-time scanning inspects every object file during builds. Excluding the
repository typically saves 30-50% build time, at the cost of that folder no
longer being scanned. Run once in an **admin** PowerShell:

```powershell
Add-MpPreference -ExclusionPath "C:\Users\Batuhan\Desktop\byteback"
# verify:
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
```

## Engine notes

- The engine is a static library (`byteback-core`) plus the C facade
  `engine/include/byteback_api.h`. The shell links it directly.
- POSIX portability gate: `engine/scripts/posix-syntax-check.sh` compiles all
  platform-independent TUs with g++ `-fsyntax-only` on CI. `uint64_t` is
  `unsigned long` on Linux but `unsigned long long` on Windows — always use
  explicit template args in `std::min/max` when mixing with `ull` literals.
- Btrfs/APFS/ext4 fixtures must copy the real on-disk layout (kernel headers /
  specs), never invented assumptions.
- Facade ABI changes: every public struct or enum change updates
  `engine/src/api/api_layout_pins.cpp` in the same commit.

## Shell notes

- Consumer copy in QML must never show expert vocabulary. The check
  `shell_plain_language` enforces it; `Expert*.qml` is the one exempt family.
- Every user-visible `Text` sets `textFormat: Text.PlainText`. The production
  smoke audits this on the live object tree and in the QML source.
- Colours come from `shell/qml/Theme.js` tokens only. Text pairs meet 4.5:1.
- Settings (expert mode) use `QtCore.Settings` under organisation and
  application name `Byteback`.

## Repo hygiene

- `engine/build/`, `shell/build/` are gitignored build trees; they can be
  deleted and regenerated at any time.
- Never commit disk images, test residue, or tool attribution in commit messages.
- Design specs and plans live in `docs/superpowers/` and are kept as records.
