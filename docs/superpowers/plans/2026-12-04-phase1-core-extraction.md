# Phase 1 — Core Extraction Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Split the engine into a standalone `byteback-core` library plus a thin Qt-facing C facade, with zero regression in the 970-test native suite and a working Electron build throughout.

**Architecture:** Today's CMake compiles bridge + core + vendored deps into one `.node` addon in a single `SOURCES` list. We split the source lists, introduce a `byteback-core` STATIC target that the addon, the tests, and the future Qt shell all link, then layer a pure-C facade (`byteback_api.h`) over the scan/recovery/drive surface that the N-API bridge currently exposes to Electron.

**Tech Stack:** C++17, CMake 3.20+, GoogleTest, Windows-first (POSIX must keep compiling — CI gate exists).

**Spec:** `docs/superpowers/specs/2026-12-04-consumer-recovery-qt-design.md`

## Global Constraints

- All 970 existing native tests pass after every task — zero regression budget.
- The Electron shell keeps building and working throughout Phase 1 (`npm run rebuild:native` + vitest gates green).
- POSIX g++ syntax-check CI job must stay green — no Windows-only constructs in shared core headers.
- C++17, no new third-party dependencies.
- No commit attribution to any tool, ever (owner rule).
- Facade header must be pure C ABI (`extern "C"`, no STL types across the boundary).

## Review Focus

1. **Static-link CRT mismatch** — `byteback-core` static lib linked into both the `.node` addon and `byteback_tests` can hit CRT/exception-boundary issues on MSVC; expect `/MD` consistency everywhere and verify tests still link.
2. **Duplicate-symbol collisions** — sqlite3/zlib compiled into core must not double-define if anything else links them; verify the addon and test binaries link cleanly.
3. **Callback threading** — scan progress/results arrive on engine worker threads; facade consumers (Qt later) must not receive callbacks after `bb_scan_destroy`; expect tests that destroy mid-scan.
4. **POSIX disk enumeration gap** — `disk_reader_posix.cpp` cannot enumerate physical drives today; facade drive-list API must degrade gracefully (empty list, not crash) so CI stays green.
5. **SQLite threaded access** — scan DB is shared across sessions; facade must serialize or document single-session semantics (matching existing bridge behavior).

---

### Task 1: CMake split — `byteback-core` static library

**Files:**
- Modify: `native/CMakeLists.txt` (source lists + target definitions throughout)

**Interfaces:**
- Produces: target `byteback-core` (STATIC) containing all sources except `src/bridge/*.cpp`; targets `byteback_engine` (the `.node` addon) and `byteback_tests` link it.

- [ ] **Step 1: Split the source lists**

In `native/CMakeLists.txt`, divide `SOURCES` into `CORE_SOURCES` (everything currently in `SOURCES` except the six `src/bridge/*.cpp` files) and `BRIDGE_SOURCES` (`src/bridge/napi_bridge.cpp`, `bridge_drives.cpp`, `bridge_scan.cpp`, `bridge_imager.cpp`, `bridge_wipe.cpp`, `bridge_ops.cpp`). Platform-conditional io sources (`disk_reader_win.cpp`/`volume_mapper_win.cpp` or `disk_reader_posix.cpp`) append to `CORE_SOURCES`.

- [ ] **Step 2: Create the static library target and relink dependents**

```cmake
add_library(byteback-core STATIC ${CORE_SOURCES})
```
Addon becomes `add_library(byteback_engine SHARED ${BRIDGE_SOURCES} ${CMAKE_JS_SRC})` + `target_link_libraries(byteback_engine byteback-core ${CMAKE_JS_LIB})`. The `byteback_tests` executable: replace its compiled core sources with `target_link_libraries(byteback_tests byteback-core ...)` — read how tests currently obtain engine objects (they likely recompile sources; switch them to the lib). Keep sqlite3/zlib inside `byteback-core` only.

- [ ] **Step 3: Build everything and run the full native suite**

Run: `cmake -S native -B native/build -DBYTEBACK_BUILD_TESTS=ON` then `cmake --build native/build --config Release --parallel 4` then `ctest --test-dir native/build --output-on-failure`
Expected: 970/970 pass (or current baseline count — confirm with `ctest` output before starting and match it)

- [ ] **Step 4: Verify the Electron chain still builds**

Run: `npm run rebuild:native` in repo root, then `npx tsc --noEmit` and `npx vitest run` (fast gates)
Expected: all pass

- [ ] **Step 5: Commit**

```bash
git add native/CMakeLists.txt
git commit -m "refactor: split byteback-core static lib from N-API addon"
```

---

### Task 2: Facade header — `byteback_api.h` API surface

**Files:**
- Create: `native/include/byteback_api.h`
- Test: `native/tests/test_api_header.cpp`

**Interfaces:**
- Produces (exact surface, pure C ABI):

```c
// opaque handles
typedef struct bb_scan_session bb_scan_session;

// drive enumeration
typedef struct {
  char id[256];        // stable engine id (\\\\.\\PhysicalDriveN or posix path)
  char label[256];     // friendly name
  uint64_t size_bytes;
  int    is_removable; // 0/1
  int    is_system;    // 0/1
} bb_drive_info;
typedef void (*bb_drive_cb)(const bb_drive_info* drive, void* user);
int bb_list_drives(bb_drive_cb cb, void* user); // returns count or negative error

// scan lifecycle
typedef struct {
  const char* source_id;   // drive id or image path
  int         deep;        // 0 = quick (metadata), 1 = deep (metadata + unallocated carve)
  const char* db_path;     // scan database path
} bb_scan_options;

typedef struct {
  uint64_t bytes_scanned, bytes_total;
  uint32_t files_found;
} bb_scan_progress;
typedef void (*bb_progress_cb)(const bb_scan_progress*, void* user);

typedef struct {
  char     path[1024];
  char     name[256];
  uint64_t size_bytes;
  int      confidence_tier; // 0=poor 1=fair 2=good (mapping decided in impl from existing numeric confidence)
  uint32_t type_tag;        // engine file-type id
} bb_file_entry;
typedef void (*bb_result_cb)(const bb_file_entry* batch, uint32_t count, void* user);

bb_scan_session* bb_scan_create(const bb_scan_options* opts);
int  bb_scan_start(bb_scan_session*, bb_progress_cb prog, bb_result_cb res, void* user);
int  bb_scan_cancel(bb_scan_session*);
int  bb_scan_pause(bb_scan_session*);   // checkpoint-stop semantics per spec
int  bb_scan_resume(bb_scan_session*);
void bb_scan_destroy(bb_scan_session*); // blocks until no callbacks in flight

// recovery
typedef void (*bb_recover_progress_cb)(uint32_t done, uint32_t total, void* user);
int  bb_recover_files(bb_scan_session*, const char** paths, uint32_t count,
                      const char* dest_dir, bb_recover_progress_cb cb, void* user);

// error strings
const char* bb_last_error(void);
```

- [ ] **Step 1: Write the failing compile-test**

`native/tests/test_api_header.cpp`: includes `byteback_api.h` inside `extern "C"` linkage check, static_asserts that `bb_drive_info`/`bb_file_entry` are trivially copyable (POD — required for C ABI safety), references each function signature via function pointer assignment. Add it to the test target in CMakeLists.

- [ ] **Step 2: Build test target, verify failure**

Run: `cmake --build native/build --config Release --target byteback_tests`
Expected: FAIL — `byteback_api.h` not found

- [ ] **Step 3: Write `native/include/byteback_api.h`**

Pure C header: `#ifdef __cplusplus extern "C" {`, fixed-width types via `<stdint.h>`, every struct and signature exactly as the Interfaces block. Doc comments per function: threading contract (callbacks fire on engine worker threads; `bb_scan_destroy` joins them), ownership (caller-owned user pointer, engine copies what it needs), pause = checkpoint-stop per spec.

- [ ] **Step 4: Build — test passes**

Same command; expected PASS.

- [ ] **Step 5: Commit** — `git commit -m "feat: byteback_api.h facade surface for Qt shell"`

---

### Task 3: Facade implementation — drives + scan lifecycle

**Files:**
- Create: `native/src/api/api_drives.cpp`, `native/src/api/api_scan.cpp`, `native/src/api/api_common.h` (error-string thread-local, internal helpers)
- Modify: `native/CMakeLists.txt` (add to CORE_SOURCES)
- Test: `native/tests/test_api_scan.cpp`

**Interfaces:**
- Consumes: existing engine internals — `src/scan_coordinator.cpp` (`ScanCoordinator` class: start/stop/pause-resume semantics, progress reporting), `src/io/disk_reader_win.cpp` drive enumeration (as used by `bridge_drives.cpp`), `src/db/metadata_store.cpp` for scan DB.
- Produces: implementations of every function declared in `byteback_api.h` except `bb_recover_files` (Task 4). Internal model: `bb_scan_session` owns one `ScanCoordinator` instance + callback registration + join state.

- [ ] **Step 1: Write failing tests in `test_api_scan.cpp`**

Tests (using a synthetic image fixture — reuse the existing fixtures the suite already uses for scan tests; look at how `tests/` scan/coordinator tests build sources):
1. `create_start_progress_destroy` — create session on a small fixture image, start with callbacks, expect at least one progress callback and `bb_scan_cancel` + destroy without crash or callback-after-destroy (use atomic flag, sleep 50ms after destroy, assert no more callbacks).
2. `list_drives_returns_without_crash` — `bb_list_drives` returns count >= 0 and never crashes even on POSIX (CI).
3. `double_destroy_safe` — destroying NULL and re-destroy pattern behavior documented; implement as no-op-safe or assert documented contract.
4. `invalid_options_rejected` — `bb_scan_create(NULL)` returns NULL and `bb_last_error()` non-empty.

- [ ] **Step 2: Build — verify tests fail to link** (undefined facade symbols)

- [ ] **Step 3: Implement `api_drives.cpp` and `api_scan.cpp`**

`api_drives.cpp`: reuse the same enumeration path `bridge_drives.cpp` uses (read that file first — it is the reference implementation of the surface being ported); on POSIX return empty list gracefully. `api_scan.cpp`: wrap `ScanCoordinator`; marshal engine progress/result types into the POD structs; confidence_tier mapping: document the thresholds you choose from the engine's numeric confidence in a comment. Threading: callbacks invoked directly on engine threads; `bb_scan_destroy` cancels, joins coordinator, then frees. `bb_scan_pause` = checkpoint-stop per spec (mirror the existing bridge pause semantics in `bridge_scan.cpp`).

- [ ] **Step 4: Build + run full native suite** — all pass including new tests.

- [ ] **Step 5: Commit** — `git commit -m "feat: facade scan+drive implementation over ScanCoordinator"`

---

### Task 4: Facade implementation — recovery + verification gates

**Files:**
- Create: `native/src/api/api_recovery.cpp`
- Modify: `native/CMakeLists.txt`
- Test: `native/tests/test_api_recovery.cpp`

**Interfaces:**
- Consumes: `src/recovery/recovery_engine.cpp` (as wired in `bridge_scan.cpp`/bridge recovery path — read bridge for reference), Task 3 session model.
- Produces: `bb_recover_files` implementation.

- [ ] **Step 1: Write failing test** — scan a fixture with known recoverable files (reuse fixture from Task 3), recover one file into a temp dir via `bb_recover_files`, assert output file exists and size matches the entry's `size_bytes`; assert progress callback fired at least once; assert recovery into a non-existent/unwritable dest returns negative error and `bb_last_error` non-empty.

- [ ] **Step 2-4: Implement, verify pass, run full suite.**

- [ ] **Step 5: Full verification gate**

Run in order: `ctest --test-dir native/build --output-on-failure` (all green), `npm run rebuild:native`, `npx tsc --noEmit`, `npx vitest run`. Then push and confirm CI: all three jobs green (`gh run list --limit 3`).

- [ ] **Step 6: Commit + push** — `git commit -m "feat: facade recovery implementation; phase 1 core extraction complete"`

---

## Self-review notes

- Spec coverage: Phase 1 of the spec maps to Tasks 1-4 (core extraction + facade designed/documented/tested, Electron unaffected, 970 tests green). Facade "documented in-tree" = doc comments in `byteback_api.h`; a fuller facade consumer guide is a Phase 2 artifact.
- Review Focus item 3 (callback-after-destroy) is test-pinned in Task 3 Step 1 test 1. Items 1/2/5 are verified by the build/link steps themselves. Item 4 is test-pinned in Task 3 test 2.
- Out of scope here (later phases): Qt shell, simple-mode UI, macOS.
