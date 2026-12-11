# Byteback

Free, open-source file recovery for Windows. Pick the drive you lost files
from, run a quick or deep search, preview what was found, and recover the
files you want to a folder you choose.

- **Honest results.** Each file is reported as recovered, or as not recovered
  with the reason. A file is never handed back in a state the app cannot vouch for.
- **Live results.** Files appear as they are found, with thumbnails for images.
- **Safe by design.** Recovery refuses to write onto the drive being scanned,
  and the scan database stays off the evidence drive whenever another drive exists.
- **Expert view when you need it.** Raw bytes of a file, a check of the
  tamper-evident activity log, and a CSV export of every result. Turn it on
  with *Expert mode* on the first screen.

## Download

Windows 10 and 11, 64-bit. Releases are published on the GitHub Releases page
with SHA-256 checksums. The installer is not code-signed, so Windows
SmartScreen may warn on first run; the install guide explains how to proceed.

## Status

Version 1.0 scope: drive selection, quick and deep search, live results,
image thumbnails and previews, the recovery wizard with per-file outcomes,
pause and resume for deep searches, and the expert view described above.

Encrypted drives: a BitLocker password or recovery key, or a LUKS1 passphrase,
unlocks a drive or image whose encrypted container starts at the beginning of
the source. Encrypted partitions behind a partition table are not detected in
this release.

Not in version 1.0:

- RAID stripe size is inferred from parity. When only the first stripe carries a
  filesystem signature, the largest consistent size can be chosen; check the RAID
  report and the recovered files before trusting a set. RAID 0 sets are detected
  only when they carry metadata.
- Disk imaging, lost-partition search, content search, reports, drive details, the
  results table and the RAID layout check are in the current source and ship in
  the next release (not in 1.0.0)
- Encrypted partitions behind a partition table
- macOS and Linux builds

## Build from source

Requirements: Windows 10/11, Visual Studio 2022 (MSVC C++ tools), CMake 3.20+,
and Qt 6.8.3 (MSVC 2022, 64-bit). `scripts/setup-qt.ps1` installs Qt 6.8.3 to
`C:\Qt\6.8.3\msvc2022_64` with a pinned `aqtinstall`.

```powershell
# Engine unit tests (GoogleTest)
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
cmake --build engine/build --config Release --target byteback_tests
ctest --test-dir engine/build -C Release --output-on-failure

# Application and its tests
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
cmake --build shell/build --config Release
ctest --test-dir shell/build -C Release --output-on-failure
```

Run the app: `shell\build\Release\byteback-shell.exe`.

## Repository layout

| Path | Contents |
| --- | --- |
| `engine/` | The recovery engine (C++): filesystem parsers, carving, scan database, C facade `include/byteback_api.h` |
| `shell/` | The Qt 6 / QML application and its tests |
| `docs/` | Design specs and implementation plans (`docs/superpowers/`), architecture notes |
| `scripts/` | Qt provisioning, fixture generation, git identity setup |
| `wiki/` | User and developer wiki pages (synced to the GitHub wiki) |

## Testing

The engine suite covers filesystem parsers, carving, recovery, the scan
pipeline and the C facade. The shell suite covers the scan lifecycle under
concurrency, paged results, recovery, previews, the SSD gate, and the
plain-language check on user-visible copy. Both run in CI on every push.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Commits are made under the owner's
identity; `scripts/setup-git-identity.ps1` configures it.

## License

See [LICENSE](LICENSE).
