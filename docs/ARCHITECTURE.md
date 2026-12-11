# Architecture

Byteback has two layers that meet at one C interface.

```
Qt 6.8 / QML shell (shell/)         consumer and expert views, Windows-first
        |  C++ controllers: ScanController, ResultsModel, RecoveryModel,
        |  PreviewImageProvider, thumbnail decoder, expert formatting
        v
C facade (engine/include/byteback_api.h)   stable C ABI, opaque session handle
        |
        v
Engine (engine/, static library byteback-core)
   filesystem parsers, carving, scan coordinator, recovery engine,
   scan database (SQLite, WAL), audit log, preview reader
```

## Threading

- Facade callbacks fire on engine worker threads. The shell marshals every
  callback to the GUI thread with queued invocations, so Qt objects are only
  touched there.
- `bb_scan_destroy` joins the engine workers and blocks until no callback is
  in flight. The shell relies on this: a session is never destroyed while a
  preview or recovery callback can still reach it.
- Preview reads run on the global thread pool. They use a shared gate
  (`PreviewGate`): the controller nulls the session pointer under the exclusive
  lock before destroying the session, so a late read sees null.

## Results

- The scan database holds every result. The UI holds one page of 500 rows
  (`ResultsModel`) and walks pages with keyset cursors on the stable file id.
- A file id is valid only within its results generation. A reset starts a new
  generation; selection is dropped with it.

## Recovery

- `bb_recover_files` takes file ids, not paths. It validates the destination
  synchronously (existing folder, not the evidence drive, canonical path) and
  reports one outcome per file in request order.
- Outcomes are recovered, data no longer on the drive, could not be saved, or
  stopped before this file.

## Expert view

- Raw bytes (`bb_read_prefix`), the activity log check (`bb_audit_verify`), and a
  CSV export walk the same pages as the results view. CSV cells that start with a
  formula character are neutralised.

## Build and test

- `engine/` builds with CMake; `BYTEBACK_BUILD_TESTS=ON` adds the GoogleTest suite.
- `shell/` builds against Qt 6.8.3 and pulls in `engine/` with `add_subdirectory`.
- CI runs the engine suite, the shell suite, and a POSIX syntax proof for
  platform-independent engine sources.
