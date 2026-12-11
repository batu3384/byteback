# Phase 3A — Simple Flow and Paged Results Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Qt shell becomes a consumer flow: pick a drive, choose quick or deep scan in plain language, see an honest SSD notice when it applies, watch results appear in a paged list that stays bounded in memory for any scan size. Expert vocabulary never renders.

**Architecture:** Three layers change. The C facade gains a paged read (`bb_query_files`, keyset on `file_id`, separate read connection) and a drive `is_ssd` flag. The shell's `ResultsModel` stops holding every streamed row: streamed batches advance the count, and rows are fetched on demand through the facade, one generation at a time. `Main.qml` becomes a `StackView` of plain-language pages (drive, scan type, scanning, results). Nothing in the engine's scan or recovery logic changes.

**Tech Stack:** Qt 6.8.3 (pinned) via `shell/`, C facade in `native/include/byteback_api.h`, existing GoogleTest and ctest suites, the Phase 2 `shell_*` ctest entries.

**Spec:** `docs/superpowers/specs/2026-12-04-consumer-recovery-qt-design.md` (UI structure, settled product mappings: quick = metadata, deep = metadata + unallocated carve, pause = checkpoint-stop). Phase 2 plan: `docs/superpowers/plans/2026-12-09-phase2-qt-skeleton.md`. Phase 3B (preview) and 3C (unlock, recovery wizard, adoption) are planned after 3A closes.

## Global Constraints

- Qt pinned at **6.8.3**, `win64_msvc2022_64`. Never floating.
- No expert vocabulary in any user-visible string: no `MFT`, `sector`, `carve`, `carving`, `FVEK`, `E01`, `NSRL`, `audit`, `hash`, `LBA`, `checkpoint`, `hex`, `unallocated`, `fragment`. Quick/deep explanations use plain words only.
- Every user-controlled string renders with `textFormat: Text.PlainText`. No `Text.AutoText`, no `Label` with rich text.
- Facade threading contract unchanged: callbacks fire on engine worker threads; `bb_scan_destroy` joins workers; no `bb_*` call from inside a callback for the same session.
- `bb_query_files` is read-only and never blocks on the scan lifecycle locks. It uses its own read connection.
- Scan database is WAL-mode with busy timeout (Phase 2 I1). The read connection must honor both.
- Generation rule (ABI, already documented): ids streamed before `BB_SCAN_EVENT_RESET` are invalid. Paged results carry the generation they were read in.
- ABI changes are allowed before release (no consumers), but every public struct and enum change updates `native/src/api/api_layout_pins.cpp` in the same commit.
- POSIX syntax gate must keep passing for `native/src/api/*.cpp` (no Windows-only constructs outside `#ifdef _WIN32`).
- No tool attribution in commit messages.

## Review Focus

1. **Keyset paging under a live scan:** rows inserted between two page reads must not be skipped or duplicated. Expected: keyset on monotonic `file_id` gives each row exactly once per generation.
2. **Query across RESET:** a page read after `BB_SCAN_EVENT_RESET` must not mix generations. Expected: the model discards pages whose generation differs from the current one and refetches.
3. **Query with no scan db yet:** `bb_query_files` before `bb_scan_start`, or against a missing db file. Expected: negative return with `bb_last_error()` set, never a created empty db at an unexpected path.
4. **SSD detection false negative on USB-attached SSD:** a removable SSD reported as HDD would skip the TRIM notice. Expected: `is_ssd` is `1` or `-1` (unknown) for any drive the OS cannot positively classify as HDD; the UI treats unknown like SSD.
5. **Back navigation during an active scan:** pressing Back on the results page while `Scanning`/`Paused`. Expected: back is disabled or cancels first, never orphans the session.

---

### Task 1: Facade paged query (`bb_query_files`)

**Files:**
- Modify: `native/include/byteback_api.h` (new function + doc block; pins in Task 1 only)
- Modify: `native/src/api/api_scan.cpp` (implementation next to the existing session code)
- Modify: `native/src/api/api_layout_pins.cpp` (no new struct; add a `bb_query_files` signature-level check if the pattern allows, otherwise none)
- Test: `native/tests/test_api_scan.cpp`

**Interfaces:**
- Consumes: scan db schema written by the engine scan path (find the file-row table and its `id` column in the scan metadata store; do not invent a schema).
- Produces:
  ```c
  // Keyset page of scan rows in ascending file_id order, strictly after
  // after_file_id (pass 0 for the first page). Fills out[0..*count) with at
  // most limit rows and sets *generation to the current results generation.
  // Returns 0 on success, negative on error (bb_last_error set).
  int bb_query_files(bb_scan_session*, uint64_t after_file_id, uint32_t limit,
                     bb_file_entry* out, uint32_t* count, uint32_t* generation);
  ```
  `bb_file_entry` is the existing struct (layout pinned). `generation` is a counter the session increments on every RESET; the same counter is exposed to the shell through this call only.

- [ ] **Step 1: Write failing tests**
  - `TEST(ApiQuery, PagesAreKeysetOrderedAndExhaustive)` — scan a fixture with N known files, page with limit 2, assert union equals the streamed id set, no duplicates, ascending.
  - `TEST(ApiQuery, RowsInsertedBetweenPagesAreNeitherSkippedNorDuplicated)` — read page 1, insert rows through the scan path, read page 2, assert every id appears exactly once across pages.
  - `TEST(ApiQuery, GenerationIncrementsOnReset)` — drive a resumed scan through RESET (reuse the Phase 2 reset fixture), assert `*generation` changes and old ids are not returned.
  - `TEST(ApiQuery, NoScanDbReturnsErrorWithoutCreatingFile)` — session created with a db path that does not exist yet; assert negative return and the path still does not exist.
- [ ] **Step 2: Run the new tests, verify they fail** — `ctest --test-dir native/build -C Release -R ApiQuery --output-on-failure`
- [ ] **Step 3: Implement** — open a separate read-only connection on first call (WAL + busy timeout matching the scan path), keyset `WHERE id > ? ORDER BY id LIMIT ?`, map rows through the same `bb_file_entry` conversion used by the streaming path so the two cannot drift. Keep the existing conversion helper; do not duplicate it.
- [ ] **Step 4: Run tests green and full native ctest** — baseline 1016 total, 0 failed, 4 skipped.
- [ ] **Step 5: Commit** — `feat: facade paged query over scan rows`

### Task 2: Drive `is_ssd` flag

**Files:**
- Modify: `native/include/byteback_api.h` (`bb_drive_info` gains `int is_ssd;` at the end, with doc: `1` SSD, `0` HDD, `-1` unknown)
- Modify: `native/src/api/api_drives.cpp` (classification) and `native/src/api/api_layout_pins.cpp` (size/offset pins updated)
- Test: `native/tests/test_api_header.cpp` (layout pin test) and a `TEST(ApiDrives, IsSsdIsUnknownNotHddWhenUndetermined)` in `native/tests/test_api_scan.cpp` or the drives suite

**Interfaces:**
- Consumes: the existing drive enumeration in `api_drives.cpp`.
- Produces: `bb_drive_info.is_ssd` in `{-1, 0, 1}`. Windows: classify via `IOCTL_STORAGE_QUERY_PROPERTY` with `StorageDeviceSeekPenaltyProperty` (no admin needed); `IncursSeekPenalty` FALSE → `1` (SSD), TRUE → `0` (HDD), query failure → `-1`. Removable drives (`is_removable == 1`): TRUE → `-1` (untrusted, USB bridges can misreport SSDs), FALSE → `1`. POSIX: `-1` (this phase does not port drive classification).

- [ ] **Step 1: Write failing pin + behavior tests** — layout test expects the new size; a behavior test asserts a failed property query yields `-1`, never `0`.
- [ ] **Step 2: Run, verify red.**
- [ ] **Step 3: Implement** the classification; any query failure or unexpected output maps to `-1`.
- [ ] **Step 4: Green + native ctest** (baseline after Task 1 governs).
- [ ] **Step 5: Commit** — `feat: drive is_ssd classification with unknown default`

### Task 3: Paged `ResultsModel` (replaces the 10000 cap)

**Files:**
- Modify: `shell/src/results_model.h`, `shell/src/results_model.cpp`
- Modify: `shell/src/scan_controller.h`, `shell/src/scan_controller.cpp` (batch callback only advances counts and marks rows available; no row copies)
- Test: `shell/tests/` — adapt the Phase 2 generation/absorption tests to the paged contract; add `shell_results_paging` ctest entry

**Interfaces:**
- Consumes: `bb_query_files` from Task 1.
- Produces: `ResultsModel` holds exactly one page (500 rows) and navigates with `nextPage()`, `prevPage()`, `reload()` (cursor stack of `after_file_id` values; `pageIndex`, `hasNext`, `hasPrev`). `totalCount` is the facade-known count (advanced by streamed batches). A generation mismatch restarts the walk from `after_file_id=0`. A failed read keeps the page on screen and sets `loadFailed`. `kMaxRows` is removed. Truncation notice removed from QML.
- Deviation (round 1 review, F4/H1): infinite scroll with `canFetchMore`/`fetchMore` was replaced by page navigation. Held rows are bounded by construction, and re-entrant navigation is refused during a load.

- [ ] **Step 1: Write failing tests** — `PagedModelLoadsOnlyRequestedPages` (memory bound: loaded row count never exceeds fetched pages), `GenerationMismatchDiscardsAndRefetches`, `TotalCountTracksStreamedBatchesWithoutRowCopies`.
- [ ] **Step 2: Run, verify red.**
- [ ] **Step 3: Implement** the paged model; keep `beginResetModel`/`endResetModel` around every clear so QML views stay consistent.
- [ ] **Step 4: Green** — `ctest --test-dir shell/build -C Release` (baseline 11/11 from Phase 2 final wave, adjusted for removed/renamed tests — every removed test must be replaced by its paged equivalent, count noted in the report).
- [ ] **Step 5: Commit** — `feat: paged results model over facade query`

### Task 4: Simple-flow pages (StackView)

**Files:**
- Create: `shell/qml/DrivePage.qml`, `shell/qml/ScanTypePage.qml`, `shell/qml/ScanningPage.qml`, `shell/qml/ResultsPage.qml`
- Modify: `shell/qml/Main.qml` (becomes the `StackView` host and window chrome only)
- Modify: `shell/CMakeLists.txt` (`qt_add_qml_module` QML file list)
- Test: extend the production-QML smoke in `shell/src/main.cpp` (`--smoke` path) to instantiate every page; the existing offscreen ctest entry runs it.

**Interfaces:**
- Consumes: `DrivesModel` (`label`, `driveId`, `sizeBytes`, `isRemovable`, `isSystem`, `isSsd` from Task 2), `ScanController` (`startScan`, `cancel`, `pause`, `resume`, `state`, `progress`, `filesFound`, `resultsModel`, `scanDbOnEvidence`, `errorMessage`).
- Produces: page flow Drive → ScanType → Scanning → Results. Back from ScanType returns to Drive. Back from Scanning is disabled while a scan is `Scanning` or `Paused`; the only exit is Cancel, which first stops the scan.

Copy (binding, plain language):
- Quick scan: "Checks the drive's file list. Fast. Finds files that are still listed."
- Deep scan: "Also looks through free space for files that were deleted. Takes longer."
- Scanning title: "Looking for files…" (never "Scanning…" with jargon elsewhere).
- Results empty while complete: "No recoverable files were found on this drive."

- [ ] **Step 1: Write failing smoke** — the `--smoke` production QML path fails if any page fails to instantiate.
- [ ] **Step 2: Run, verify red.**
- [ ] **Step 3: Implement** the four pages and the StackView host. Drive icons: plain `Rectangle` glyphs (USB rectangle, internal rectangle, system rectangle with a lock mark) — no image assets, no emoji.
- [ ] **Step 4: Green** — smoke passes offscreen; windowed run once, eyeball the flow.
- [ ] **Step 5: Commit** — `feat: simple-mode page flow with plain-language copy`

### Task 5: SSD notice gate and evidence wording

**Files:**
- Modify: `shell/qml/ScanTypePage.qml` (notice + confirm gate), `shell/qml/ScanningPage.qml` (evidence notice wording)
- Test: `shell_ssd_gate` ctest entry — a QML-level check that the Start button stays disabled until the notice is acknowledged for `isSsd != 0`, and is enabled immediately for `isSsd == 0`.

**Interfaces:**
- Consumes: `isSsd` role (Task 2), `ScanController.scanDbOnEvidence`.
- Produces: a required acknowledgement before scanning any drive where `isSsd` is `1` or `-1`.

SSD notice copy (binding): "This drive is an SSD, or we could not confirm it is not. On SSDs, deleted files are often erased quickly and may not be recoverable. Recovery is still worth trying." Button: "I understand, continue". HDD: no notice.

Evidence notice copy (binding, replaces the Phase 2 text): "Scan data is being saved on the drive being scanned, because no other drive is available. Saving can overwrite deleted files on that drive. Connect a second drive to avoid this."

- [ ] **Step 1: Write failing gate test** — both branches (SSD requires acknowledgement; HDD does not).
- [ ] **Step 2: Run, verify red.**
- [ ] **Step 3: Implement** the gate and the wording.
- [ ] **Step 4: Green.**
- [ ] **Step 5: Commit** — `feat: ssd notice gate and plain evidence wording`

### Task 6: Jargon guard and gate

**Files:**
- Create: `shell/tests/check_plain_language.cmake` (or a small script) that greps `shell/qml/*.qml` string literals against the forbidden list in Global Constraints and fails on a match.
- Modify: `shell/CMakeLists.txt` (ctest entry `shell_plain_language`).

- [ ] **Step 1: Write the check, prove it fails on a planted forbidden word** (temporary edit, reverted in the same step).
- [ ] **Step 2: Run on the real tree, expect pass.**
- [ ] **Step 3: Commit** — `test: guard shell copy against expert vocabulary`

### Task 7: Phase gate and docs

- [ ] **Step 1:** Full local gate: native ctest (all green, count recorded), shell ctest (all green, count recorded), `npm run typecheck`, `npx vitest run` (Electron suite untouched — must still be 499/499).
- [ ] **Step 2:** Push; all four CI jobs green including the Qt shell job.
- [ ] **Step 3:** `AGENTS.md` dev-loop rows updated for any new shell test entries. `CHANGELOG.md` Unreleased entries for: paged results, simple-mode flow, SSD notice, plain-language guard.
- [ ] **Step 4: Commit** — `docs: phase 3a simple flow status`

## Self-Review Notes

- Spec coverage: simple-mode drive picker, quick/deep scan wizard, live results grid (paging replaces the Phase 2 cap), SSD/TRIM consent (I4), scan-db evidence wording (C2 residual) are all covered. Thumbnails/preview (3B), unlock and recovery wizard and scan adoption (I3) are explicitly deferred to 3B/3C.
- Type consistency: `bb_query_files` signature is defined once in Task 1 and consumed unchanged in Task 3. `is_ssd` is defined once in Task 2 and consumed in Tasks 4-5.
- Proportion: signatures, copy, and gates pinned; bodies left to implementers.
