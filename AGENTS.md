# Byteback — Agent & Developer Guide

## Dev loop — fast iteration (use these, not the full gate)

| Goal | Command | Cost |
|---|---|---|
| One renderer unit test file | `npx vitest run src/renderer/components/ResultsView` | seconds |
| One main-process test file | `npx vitest run src/main/<file>` | seconds |
| One native test suite | `ctest --test-dir native/build -C Release -R "<pattern>" --output-on-failure` | seconds |
| One e2e spec | `npx playwright test e2e/<spec>.spec.ts` | ~10-60s |
| Typecheck only | `npm run typecheck` | ~10s |
| Configure Qt shell | `cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64 -DBYTEBACK_STANDALONE=ON` | seconds |
| Build Qt shell | `cmake --build shell/build --config Release` | ~1-5 min |
| Qt shell smoke | `ctest --test-dir shell/build -C Release` | seconds |
| Qt shell copy and SSD gate | `ctest --test-dir shell/build -C Release -R "shell_plain_language\|shell_ssd_gate"` | seconds |
| Pin e2e window geometry | `BYTEBACK_E2E_HEIGHT=420 npx playwright test ...` | reproduces small-screen clipping |

Qt shell rows require Qt 6.8.3 at `C:/Qt/6.8.3/msvc2022_64` (see README requirements).

**Full gate (typecheck + vitest + ctest + e2e + build) is CI's job.** Locally run it
once before pushing a finished chunk, not after every edit.

## Build heat on laptops

`cmake --build` uses all cores by default. Cap parallelism when thermals matter:

```bash
# bash
CMAKE_BUILD_PARALLEL_LEVEL=4 npm run build:native
# powershell
$env:CMAKE_BUILD_PARALLEL_LEVEL=4; npm run build:native
```

Capping can even be faster on thin laptops — no thermal throttling.

## Windows Defender (the hidden build killer)

Real-time scanning inspects every object file and node_modules write during
builds. Excluding dev folders typically saves 30-50% build time — at the cost
of that folder no longer being scanned. Run once in an **admin** PowerShell:

```powershell
Add-MpPreference -ExclusionPath "C:\Users\Batuhan\Desktop\byteback"
Add-MpPreference -ExclusionPath "$env:LOCALAPPDATA\ms-playwright"
# verify:
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
```

## Native notes

- `test:native` reconfigures CMake every run — for repeated test-only
  iterations, build once then use `ctest` directly (table above).
- Posix portability gate: `native/scripts/posix-syntax-check.sh` compiles all
  platform-independent TUs with g++ `-fsyntax-only` on CI. `uint64_t` is
  `unsigned long` on Linux but `unsigned long long` on Windows — always use
  explicit template args in `std::min/max` when mixing with `ull` literals.
- Btrfs/APFS/ext4 fixtures must copy the real on-disk layout (kernel headers /
  specs), never invented assumptions.

## Audit gate policy (2026-12-06, owner decision)

 = prod dependencies zero-tolerance (found 0 vulnerabilities)
+ dev dependencies fail only at **critical** ().
Rationale: dev-only packaging tooling (electron-builder chain) accumulates
moderate/high CVEs with no upstream fixes (e.g. tar 8 breaks cmake-js API)
and never ships in the product. Revisit when the Qt shell retires the toolchain.

## Repo hygiene

- `release/`, `test-results/` are gitignored build artifacts — safe to wipe.
- Never commit disk images, test residue, or tools attribution in commit messages.
- History was rewritten 2026-11-26 to strip co-author trailers — clones older
  than that must be re-cloned.
