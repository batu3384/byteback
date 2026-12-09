# Phase 2 — Qt Skeleton Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Qt6/QML shell that compiles in CI, lists real drives, and runs an end-to-end scan of a single filesystem image through the Phase 1 facade, displaying results in a minimal QML view.

**Architecture:** New `shell/` directory — a Qt6 CMake project that builds `byteback-core` standalone (no Node.js) via `add_subdirectory(../native)` and links the facade statically. Qt Quick Controls 2 with the Fluent style. A C++ `ScanController` QObject drives the facade from a worker object; facade callbacks (engine threads) marshal into the Qt main thread via queued invocation. Results flow into a `QAbstractListModel`.

**Tech Stack:** Qt 6.8.3 (pinned, win64_msvc2022_64, dynamic linking for LGPL compliance), CMake 3.20+, existing `byteback-core` static lib.

**Spec:** `docs/superpowers/specs/2026-12-04-consumer-recovery-qt-design.md` (Phase 2 section). Phase 1 plan: `docs/superpowers/plans/2026-12-04-phase1-core-extraction.md` (completed).

## Global Constraints

- Qt version pinned exactly: **6.8.3**, arch `win64_msvc2022_64`. Never floating.
- LGPL compliance: dynamic linking only; never static-link Qt.
- Windows fully finished before any macOS work (owner decision).
- No forensic jargon in any user-visible string (spec: consumer surface).
- No tool attribution in commit messages, ever.
- POSIX syntax gate must keep passing: platform-independent native sources compile with g++ `-fsyntax-only`. New engine-side code must stay portable or be properly `#ifdef`'d.
- Facade threading contract (verbatim from `byteback_api.h`): callbacks fire on engine worker threads; `bb_scan_destroy` joins workers; no `bb_*` call from inside a callback for the same session.
- Scan terminal signal is the `BB_SCAN_EVENT_*` event, NEVER progress reaching 100%.
- `BB_SCAN_EVENT_RESET` invalidates every file_id streamed before it.

## Review Focus

1. **Callback-thread lifetime race** — facade callbacks fire on engine threads; if the QObject receiving a queued invocation is destroyed first, Qt must not deliver to a dangling object (expected: `QMetaObject::invokeMethod` with context object auto-cancels).
2. **RESET while user is selecting rows** — a reset mid-scan must clear the model completely; stale file_ids must never reach `bb_recover_files` (expected: model reset on the event, generation tracked).
3. **Scan of a tiny fixture finishing before the UI subscribes** — terminal event delivered before QML connections exist must not leave the UI stuck in "scanning" (expected: controller is the source of truth, QML binds to its state property).
4. **Drive enumeration on a machine with zero non-system drives** — empty list must render a helpful empty state, not a blank window or crash.
5. **Standalone build without Node installed** — `BYTEBACK_STANDALONE=ON` must configure and build `byteback-core` with no `node_modules` present at all.

---

### Task 1: Facade residual fixes (Phase 1 parked items)

**Files:**
- Modify: `native/src/api/api_scan.cpp` (audit lifecycle wiring, RESET ordering, forward-slash classifier)
- Modify: `native/src/api/api_recovery.cpp` or the audit-owning TU (per-db audit)
- Modify: `native/include/byteback_api.h` (layout pinning asserts go in a .cpp, not the header — the header stays pure C)
- Test: `native/tests/test_api_scan.cpp`, `native/tests/test_api_recovery.cpp`

**Interfaces:**
- Consumes: existing facade implementation and its gtest suites.
- Produces: no API change — behavior and pinning only. Later tasks rely on the corrected semantics.

Context from Phase 1 final re-review (`.superpowers/sdd/2026-12-04-phase1-core-extraction/final-wave-rereview.md`):
1. Audit singleton cross-db contamination + SCAN_START/SCAN_END inversion (`api_scan.cpp:482-486`, `audit_logger.cpp:218-252`): audit events may write to the wrong `.audit.log` across sequential scans in different db paths. Fix: audit binding must be per-scan-db, reinitialized (or keyed) per db_path, and event order must be SCAN_START before SCAN_END.
2. Forward-slash device spellings (`//?/PhysicalDrive0`, `//./PhysicalDrive0`, forward-slash GLOBALROOT) still image-classify. Fix: normalize slashes before classification, extend classifier.
3. RESET-clear race (`api_scan.cpp:210-211`): a recovery batch resolving ids concurrently with a reset can resolve pre-reset rows. Fix: generation check inside the resolution lock, or document-and-test why the window is unreachable — prefer the lock.
4. `bb_recover_result` / `bb_file_entry` / enums have no ABI pinning. Add `static_assert`s for size/offset of every public struct and enum values in one .cpp (e.g. `native/src/api/api_layout_pins.cpp`).

- [ ] **Step 1: Write failing tests**

For each of the four items, one test:
- `TEST(ApiScanAudit, EventsLandInScanDbLogAndStartPrecedesEnd)` — scan into db A, scan into db B; assert each db's `.audit.log` contains its own SCAN_START before SCAN_END.
- `TEST(ApiScanClassifier, ForwardSlashDeviceSpellingNeverImageClassifies)` — probe classifier with `//?/PhysicalDrive0` and `//./PhysicalDrive0` spellings; assert rejection.
- `TEST(ApiScanReset, RecoveryCannotResolvePreResetIds)` — drive reset, then resolve a pre-reset id; assert failure. If genuinely unreachable, document in code why and skip with a comment.
- `TEST(ApiLayoutPins, PublicStructsAndEnumsMatchPinnedLayout)` — compiles only if all static_asserts hold; runtime asserts `sizeof` equality against pinned constants.

- [ ] **Step 2: Run tests, verify each fails** — `ctest --test-dir native/build -C Release -R "ApiScanAudit|ApiScanClassifier|ApiScanReset|ApiLayoutPins" --output-on-failure`

- [ ] **Step 3: Implement the four fixes** — smallest change each, matching existing code style in `native/src/api/`.

- [ ] **Step 4: Run the four tests plus full `ctest` — all pass (1004+ baseline)**

- [ ] **Step 5: Commit** — `fix: facade residuals — per-db audit, slash-normalized device guard, reset race, ABI pins`

### Task 2: Standalone core build (no Node.js)

**Files:**
- Modify: `native/CMakeLists.txt` (top: node-addon-api resolution, addon target, test wiring)
- Test: configure-time proof, no unit test possible — use a cmake configure+build verification step.

**Interfaces:**
- Produces: `BYTEBACK_STANDALONE=ON` configure option. When ON: node-addon-api is not required, the `${PROJECT_NAME}` SHARED addon target and everything referencing `CMAKE_JS_*`/napi is skipped, `byteback-core` still builds, gtest suite still builds when `BYTEBACK_BUILD_TESTS=ON`. When OFF (default): exactly today's behavior.

- [ ] **Step 1: Write the failing verification** — a script `native/scripts/verify-standalone-build.ps1` that copies nothing, configures a fresh build dir with `-DBYTEBACK_STANDALONE=ON -DBYTEBACK_BUILD_TESTS=ON`, builds `byteback-core`, and fails if node-addon-api was required. Run it: expected FAIL today (hard `FATAL_ERROR`).

- [ ] **Step 2: Implement the guard** — wrap the node-addon-api resolution block and the addon target in `if(NOT BYTEBACK_STANDALONE)`. Bridge sources (`src/bridge/**`) must be excluded from `byteback-core`'s source list regardless — verify they already are; the guard only affects the addon target.

- [ ] **Step 3: Run verification — PASS.** Then run the normal build (`npm run build:native` path, standalone OFF) and full ctest: no regression.

- [ ] **Step 4: POSIX gate self-check** — confirm `.github/workflows/build.yml` POSIX job is unaffected (it compiles TUs directly; standalone flag must not change which TUs are platform-independent).

- [ ] **Step 5: Commit** — `feat: standalone byteback-core build without node.js`

### Task 3: Qt provisioning — local script + CI

**Files:**
- Create: `scripts/setup-qt.ps1` — installs aqtinstall (pip) if needed, runs `aqt install-qt windows desktop 6.8.3 win64_msvc2022_64 -O C:\Qt` idempotently, prints the `CMAKE_PREFIX_PATH` line to use.
- Modify: `.github/workflows/build.yml` — new job `Build (Qt shell)` using `jurplel/install-qt-action@v4` with `version: '6.8.3'`, `arch: 'win64_msvc2022_64'`, `cache: 'true'`. For Task 3 the job only compiles a trivial `shell/` hello target if present, or skips gracefully — full wiring lands in Task 4; simplest: add the job in Task 4 entirely and let Task 3 be local-provisioning only. **Decision: add the CI job in Task 4; Task 3 is local provisioning + docs only.**
- Modify: `README.md` (build-from-source section) + `AGENTS.md` (dev loop table: shell build commands).

- [ ] **Step 1: Write `scripts/setup-qt.ps1`** — pinned version constants at top, idempotent (skip if `C:\Qt\6.8.3\msvc2022_64\bin\qmake.exe` exists), clear error messages.

- [ ] **Step 2: Run it locally** — verify Qt 6.8.3 lands and `qmake -v` reports 6.8.3. (~5GB download — expected.)

- [ ] **Step 3: Docs** — README build section gains the Qt prerequisite; AGENTS.md dev-loop table gains `cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64` style rows.

- [ ] **Step 4: Commit** — `build: qt 6.8.3 provisioning script and dev docs`

### Task 4: Shell skeleton — window + real drive list, CI job

**Files:**
- Create: `shell/CMakeLists.txt` — `qt_add_executable(byteback-shell ...)`, `qt_add_qml_module(URI Byteback)`, `add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../native ${CMAKE_BINARY_DIR}/native-build)` with `BYTEBACK_STANDALONE=ON` forced via `set(... CACHE BOOL ... FORCE)`, link `byteback-core`, include `native/include`.
- Create: `shell/src/main.cpp` — `QQuickStyle::setStyle("Fluent")` before app creation; registers types; loads `qrc:/qt/qml/Byteback/qml/Main.qml`; supports `--smoke` flag (used in Task 5; stub returns 0 for now).
- Create: `shell/src/drives_model.h/.cpp` — `QAbstractListModel` with roles `driveId`, `label`, `sizeBytes`, `isRemovable`, `isSystem`; populated by calling `bb_list_drives` on a worker thread, marshaling results to the main thread. System drives included but flagged via role (QML renders them de-emphasized per spec — consumer must not nuke their OS disk by accident).
- Create: `shell/qml/Main.qml` — ApplicationWindow, Fluent style, ListView of drives with empty-state text ("No external drives found — connect a USB drive") when count is 0.
- Test: `shell/tests/smoke_drives.cpp` or simpler: ctest running `byteback-shell --smoke` with `QT_QPA_PLATFORM=offscreen`, asserting exit 0. The smoke path lists drives and prints count to stdout.
- Modify: `.github/workflows/build.yml` — `Build (Qt shell)` job: install-qt-action, configure `cmake -S shell -B shell/build -DBYTEBACK_STANDALONE=ON`, build, run ctest with offscreen platform.

**Interfaces:**
- Consumes: `bb_list_drives(bb_drive_cb, void*) -> int` from `native/include/byteback_api.h`.
- Produces: `DrivesModel` QML-visible type name `DrivesModel`; shell binary name `byteback-shell`; `--smoke` CLI contract (exit 0 + prints `SMOKE_OK` on success) — Task 5 extends it.

- [ ] **Step 1: Failing smoke test first** — ctest entry expecting `byteback-shell --smoke` exit 0; fails (no binary).

- [ ] **Step 2: Implement skeleton** — CMake, main.cpp, DrivesModel, Main.qml. Queued marshaling: facade callback thread → `QMetaObject::invokeMethod(model, ..., Qt::QueuedConnection)` with the model as context object so destruction auto-cancels delivery.

- [ ] **Step 3: Local build + smoke pass** — configure with `-DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64 -DBYTEBACK_STANDALONE=ON`; run offscreen smoke; also run once windowed and eyeball the drive list.

- [ ] **Step 4: CI job** — add `Build (Qt shell)` to build.yml; push; job green.

- [ ] **Step 5: Commit** — `feat: qt shell skeleton with live drive enumeration`

### Task 5: End-to-end scan — ScanController + ResultsModel + smoke scan

**Files:**
- Create: `shell/src/scan_controller.h/.cpp` — QObject with QML properties: `state` (enum Idle/Scanning/Paused/Completed/Failed), `progress` (0-1), `filesFound` (int), `resultsModel` (constant pointer). Slots: `startScan(driveId)`, `cancel()`, `pause()`, `resume()`. Owns the `bb_scan_session*` lifecycle; scan runs via facade (engine already has worker threads — controller does NOT need its own thread for scanning, only for the blocking `bb_scan_destroy` join if it ever blocks the UI; document the choice made).
- Create: `shell/src/results_model.h/.cpp` — `QAbstractListModel`, roles: `fileId`, `path`, `name`, `sizeBytes`, `confidenceTier`, `typeTag`. Batch append (facade delivers batches); full reset on `BB_SCAN_EVENT_RESET`.
- Modify: `shell/qml/Main.qml` — scan button on a drive row → scanning view with progress bar, live count, results ListView, cancel button. Minimal polish — Phase 3 owns the real consumer UX.
- Modify: `shell/src/main.cpp` — `--smoke <image-path>`: creates controller, scans the image with a temp db path, waits for terminal event with timeout, prints `SMOKE_OK files=N`, exit 0 iff COMPLETED and N>0. RESET handling: if RESET arrives, model clears and re-fills (assert final count > 0 still).
- Test: ctest entry generating a programmatic volume fixture — reuse `native/tests/fixtures/volume_fixtures.h` (add native/tests to include path of the shell smoke target, or better: the smoke mode itself accepts any image and the ctest entry first runs a tiny fixture-writer step already available in the native test binary output; simplest correct: ctest `FIXTURE` dependency — native tests already generate fixtures in temp; replicate minimal generation inside the shell smoke harness by including `volume_fixtures.h`).

**Interfaces:**
- Consumes: `bb_scan_create/start/cancel/pause/resume/destroy`, `bb_scan_options{source_id, deep, db_path}`, all callback types from `byteback_api.h`.
- Produces: `ScanController` QML type; smoke contract extended to `--smoke <image>`; proof of end-to-end scan through the facade.

- [ ] **Step 1: Failing smoke scan test** — ctest: fixture image → `byteback-shell --smoke <img>` must print `SMOKE_OK` and exit 0. Fails (no scan wiring).

- [ ] **Step 2: Implement ScanController + ResultsModel + main.cpp smoke path.** Key pinning: callbacks capture no raw `this` across threads unsafely — marshal through `QMetaObject::invokeMethod(this, ..., Qt::QueuedConnection)`; `bb_scan_destroy` called only after terminal event or during controller teardown, never inside a callback; on RESET the model resets in the same queued delivery order (events and batches share one marshaling path so ordering is preserved).

- [ ] **Step 3: Local pass** — offscreen smoke scan of fixture green; windowed manual scan of a small USB/image visually sane.

- [ ] **Step 4: QML wiring** — scan button → progress → results visible.

- [ ] **Step 5: CI green** — Qt shell job runs smoke scan offscreen.

- [ ] **Step 6: Commit** — `feat: end-to-end scan through facade in qt shell`

### Task 6: Final gate + docs

- [ ] **Step 1:** Full local gate: ctest (native), shell smoke, `npm run typecheck`, `npx vitest run` — all green.
- [ ] **Step 2:** Push; all CI jobs green including new Qt job.
- [ ] **Step 3:** Update README screenshot section placeholder + AGENTS.md dev-loop rows for shell. CHANGELOG entry under Unreleased.
- [ ] **Step 4: Commit** — `docs: phase 2 qt skeleton status`

## Self-Review Notes

- Spec coverage: Phase 2 of the spec = CI-compilable Qt skeleton + end-to-end scan on single filesystem → Tasks 3-5. Task 1-2 are prerequisites (parked correctness + standalone build) the spec assumes.
- Type consistency: `DrivesModel`, `ResultsModel`, `ScanController` names consistent across tasks; `--smoke` contract defined once in Task 4 and extended in Task 5.
- Proportion: signatures and wiring decisions pinned, bodies left to implementer.
