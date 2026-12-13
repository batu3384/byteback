# Third-party sources (vendored)

## SQLite

- `sqlite3.c` / `sqlite3.h` — official SQLite amalgamation (3.45.x), committed for reproducible CI and clone builds.
- Do not delete; CMake links this into `byteback_engine`.

## Argon2

- `argon2/` — P-H-C/phc-winner-argon2 tag `20190702`, reference C implementation.
- Only the portable `ref.c` path, public API/encoding helpers, threading shim and BLAKE2b files are vendored.
