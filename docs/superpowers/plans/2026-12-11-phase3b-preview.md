# Phase 3B — Preview and Thumbnails Implementation Plan

> **For agentic workers:** Execute task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Results show a thumbnail for each image the engine can preview, and a larger preview on selection. Every other file shows a plain "no preview" state. The UI thread never reads the disk.

**Architecture:** The C facade gains one synchronous read-only call, `bb_read_preview`, that reuses the engine's `readFilePreview` through the same per-record reader binding recovery uses. The shell decodes bytes on a worker (QtConcurrent), caches thumbnails by `(file id, generation)`, and serves them to QML through a `QQuickAsyncImageProvider`. Nothing in the scan or recovery path changes.

**Tech Stack:** Qt 6.8.3 (pinned) with the default imageformats plugins (jpeg, png, gif, ico, svg, bmp). WebP and TIFF are not installed, so those files show the honest "no preview" state. Video first-frame is out of scope for v1 (no ffmpeg bundle, per spec).

**Spec:** `docs/superpowers/specs/2026-12-04-consumer-recovery-qt-design.md` (Preview scope v1). Phase 3A plan: `docs/superpowers/plans/2026-12-11-phase3a-simple-flow.md`.

## Global Constraints

- Qt pinned at **6.8.3**. No new third-party dependencies.
- Preview reads are bounded: `kPreviewMaxBytes` (64 KB) from the engine. No full-file reads for preview.
- `bb_read_preview` takes no lifecycle lock (`lifecycleOpMu`, `lifecycleMu`). It resolves the id through the same `resolveIds` path as recovery (short `resolveMu` hold, generation-atomic), verifies physical media like recovery, and uses its own reader per call.
- `bb_read_preview` never runs external tools: `readFilePreview(..., allowExternalTools=false)` skips the ffmpeg path (PATH lookup of an executable is a consumer security risk).
- Generation rule: a file id from before a RESET is refused. A session with `resetFailed` set refuses every preview (same fail-closed rule as `bb_query_files`).
- Every user-visible string renders with `textFormat: Text.PlainText`. Plain-language guard (`shell_plain_language`) must keep passing.
- Image decode is hostile-input code: use `QImageReader` with an allocation limit and a size cap; a corrupt or truncated file must yield "no preview", never a crash.
- ABI changes: every new public struct or enum updates `engine/src/api/api_layout_pins.cpp` in the same commit.
- No tool attribution in commit messages.

## Review Focus

1. **Hostile image bytes:** a truncated JPEG, a PNG with a huge declared size, a file that is not an image but has an image extension. Expected: no crash, "no preview", bounded memory.
2. **Stale id after RESET:** a thumbnail requested for an id of an older generation must never show another file's content. Expected: refused by the facade, rendered as "no preview" or dropped.
3. **Reset while previewing:** a preview read in flight while the scan resets or the session is destroyed. Expected: the reader is per call and the session pointer is not used after destroy.
4. **UI thread disk access:** a grid of 500 thumbnails must not block the UI. Expected: all reads and decodes run on a worker.
5. **Cache growth:** scrolling many pages must not grow memory without bound. Expected: LRU cache with a fixed entry limit.

---

### Task 1: Facade `bb_read_preview`

**Files:**
- Modify: `engine/include/byteback_api.h` (new struct, enum, function, doc block)
- Modify: `engine/src/api/api_scan.cpp` or a new `engine/src/api/api_preview.cpp` (implementation; new file only if it keeps `api_scan.cpp` from growing past its current structure)
- Modify: `engine/src/api/api_layout_pins.cpp` (pin the new struct and enum)
- Test: `engine/tests/test_api_scan.cpp` (new `ApiPreview` cases)

**Interfaces:**
- Consumes: `byteback::readFilePreview`, `byteback::bindReaderForRecord`, `kPreviewMaxBytes` from `engine/include/recovery/preview_reader.h` and `byteback_recovery.h`; the record lookup used by recovery (`getFileById` on the session's scan db); the session's volume binding used by recovery (`driveIndex`, `volumePath`).
- Produces:
  ```c
  typedef enum {
    BB_PREVIEW_NONE = 0,  // no preview for this file type
    BB_PREVIEW_IMAGE = 1, // bytes are an image container (decode in the shell)
    BB_PREVIEW_TEXT = 2,
    BB_PREVIEW_OTHER = 3  // pdf, audio, video, binary: shell shows a plain label
  } bb_preview_kind;
  typedef struct {
    bb_preview_kind kind;
    char mime[64];   // empty when unknown
    char note[256];  // plain-language detail, empty when none
  } bb_preview_info;
  // Reads up to cap bytes of the file's preview prefix into buf and fills info.
  // Returns the byte count (0 for BB_PREVIEW_NONE) or a negative error with
  // bb_last_error set. file_id must belong to the current generation.
  int bb_read_preview(bb_scan_session*, uint64_t file_id, uint8_t* buf,
                      uint32_t cap, bb_preview_info* info);
  ```
  Callers pass `cap >= kPreviewMaxBytes`; a smaller cap is an error (`-1`), not a truncated result.

- [ ] **Step 1: Write failing tests**
  - `ApiPreview.ImagePrefixReturnsBytesAndImageKind` — scan a fixture containing a known PNG, call `bb_read_preview` with its id, assert kind IMAGE, mime `image/png`, and the first bytes equal the PNG signature.
  - `ApiPreview.UnknownIdFails` — id `999999` returns negative and sets `bb_last_error`.
  - `ApiPreview.PreGenerationIdRefusedAfterReset` — reuse the Phase 3A reset fixture: take an id before RESET, assert `bb_read_preview` returns negative after RESET.
  - `ApiPreview.RefusedAfterFailedReset` — reuse the injected clear-failure fixture (`FailedResetServesNoPageAfterwards`); assert preview is refused.
  - `ApiPreview.SmallCapIsAnError` — cap 1024 returns negative.
- [ ] **Step 2: Run, verify red** — `ctest --test-dir engine/build -C Release -R ApiPreview --output-on-failure`
- [ ] **Step 3: Implement.** Look up the record through the existing record path, bind a fresh `DiskReader` with `bindReaderForRecord` (same arguments recovery uses), call `readFilePreview`, copy at most `cap` bytes, map `kind` strings (`image`, `text`, `pdf`, `audio`, `binary`) to the enum. Check `resetFailed` and generation before reading.
- [ ] **Step 4: Layout pins** — add `static_assert`s for `bb_preview_info` size and offsets and the enum values.
- [ ] **Step 5: Run `ApiPreview` green, then full engine ctest** (baseline 1024 total, 0 failed, 4 skipped).
- [ ] **Step 6: Commit** — `feat: facade bb_read_preview over the engine preview reader`

### Task 2: Shell thumbnail provider with worker decode and LRU cache

**Files:**
- Create: `shell/src/preview_provider.h`, `shell/src/preview_provider.cpp`
- Modify: `shell/src/main.cpp` (register the provider with the engine)
- Modify: `shell/CMakeLists.txt` (sources, plus test target `shell-preview-decode`)
- Test: `shell/tests/preview_decode.cpp` (new executable, ctest entry `shell_preview_decode`)

**Interfaces:**
- Consumes: `bb_read_preview` (Task 1) through a `PreviewReader` callable bound to the live `bb_scan_session*` (same binding pattern as `ResultsModel::setPageReader`).
- Produces: `QQuickAsyncImageProvider` registered under `image://preview/`. The image id is `<fileId>/<generation>`. The provider runs the read and decode on `QtConcurrent::run`, and returns a `QImage` scaled to at most 160 px. Results are cached in a `QCache<QString, QImage>` with 256 entries. A failed or unsupported preview returns an empty image, and QML shows the "no preview" placeholder.

Decode rules (binding):
- `QImageReader` with `setAutoTransform(true)` and `setAllocationLimit(32)` (MB).
- Only `BB_PREVIEW_IMAGE` kinds are decoded. Everything else returns empty without a decode attempt.
- Any decode error, or a truncated prefix, yields empty.

- [ ] **Step 1: Write failing decode tests** — a valid PNG fixture decodes to a non-empty image at most 160 px; a truncated JPEG prefix yields null; random bytes yield null; a PNG with a declared huge size yields null without exceeding the allocation limit; the cache evicts beyond 256 entries.
- [ ] **Step 2: Run, verify red.**
- [ ] **Step 3: Implement** the provider and decode helper.
- [ ] **Step 4: Green** — `ctest --test-dir shell/build -C Release -R shell_preview_decode`.
- [ ] **Step 5: Commit** — `feat: async thumbnail provider with bounded decode and cache`

### Task 3: Results grid with thumbnails and selection preview

**Files:**
- Modify: `shell/qml/ResultsPage.qml` (ListView becomes a GridView of thumbnails; selecting a tile opens a preview pane)
- Create: `shell/qml/PreviewPane.qml` (larger image, file name, plain caption)
- Modify: `shell/CMakeLists.txt` (QML file list)
- Modify: `shell/src/main.cpp` (production QML smoke instantiates `PreviewPane.qml` with probe arguments and includes it in the plain-text inventory)

**Interfaces:**
- Consumes: `ResultsModel` roles `fileId`, `name`, `path`, `sizeBytes`, the provider id `image://preview/<fileId>/<generation>` (generation from `resultsModel.generation`).
- Produces: placeholder text for empty thumbnails: "No preview" (plain). The pane caption reads "Preview of <name>" and, for non-image kinds, "No preview is available for this file type yet."

Copy (binding): no expert words; file types are shown only through the caption above.

- [ ] **Step 1: Write failing smoke assertion** — the production QML smoke fails if `PreviewPane.qml` does not instantiate.
- [ ] **Step 2: Run, verify red.**
- [ ] **Step 3: Implement** the grid, placeholder, and pane. Thumbnails load lazily through the grid's delegate `Image { asynchronous: true }`.
- [ ] **Step 4: Green** — shell ctest all green; `shell_plain_language` passes on the new copy.
- [ ] **Step 5: Commit** — `feat: thumbnail grid and selection preview pane`

### Task 4: Phase gate and docs

- [ ] **Step 1:** Full local gate: engine ctest (baseline + ApiPreview), shell ctest (all green, count recorded), `npm run typecheck`, `npx vitest run` (499/499).
- [ ] **Step 2:** Push; all four CI jobs green.
- [ ] **Step 3:** `AGENTS.md` dev-loop row for `shell_preview_decode`; `CHANGELOG.md` Unreleased entries for preview v1 and the video/WebP residual.
- [ ] **Step 4: Commit** — `docs: phase 3b preview status`

## Residuals (accepted for v1, documented)

- WebP and TIFF thumbnails are not decoded: the pinned Qt install ships no `qwebp`/`qtiff` plugin. Shown as "No preview".
- Video first-frame is not produced (no ffmpeg in the installer budget). Shown as "No preview is available for this file type yet."
- The engine preview is a 64 KB prefix. Some large JPEGs decode with a truncated bottom half or fail. Failed decodes show "No preview".
- Synchronous facade read: each call is bounded by the scan db busy timeout (5 s). Worst-case wait is per thumbnail, off the UI thread.
