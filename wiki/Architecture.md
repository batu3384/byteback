# Architecture

Two layers meet at one C interface. See `docs/ARCHITECTURE.md` for the full
description, threading rules and the recovery and expert paths.

```
Qt 6.8 / QML shell (shell/)
        |
C facade (engine/include/byteback_api.h)
        |
Engine (engine/, byteback-core static library)
```

- **Engine:** filesystem parsers, carving, scan coordinator, recovery, scan
  database (SQLite, WAL), audit log, preview reader.
- **Facade:** a stable C ABI with an opaque session handle. Callbacks run on
  engine threads; the shell marshals them to the GUI thread.
- **Shell:** QML pages for the consumer flow, plus an expert view. Controllers
  in C++ own the session and the models.

## Tests

| Layer | Command |
|---|---|
| Engine | `ctest --test-dir engine/build -C Release` |
| Shell | `ctest --test-dir shell/build -C Release` |
| POSIX syntax proof | `bash engine/scripts/posix-syntax-check.sh` (CI, Linux) |
