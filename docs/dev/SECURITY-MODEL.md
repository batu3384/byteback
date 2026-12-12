# Byteback security model

Byteback recovers data from drives and images. It does not make an image safe
to parse, guarantee a correct reconstruction, or keep a failing device from
deteriorating during reads.

## Windows privilege boundary

- The packaged application requests administrator rights for raw drive access.
  Image-only development builds can opt out. The current production design
  does not isolate disk parsing or Qt previews in an unprivileged process.
- Treat the executable, DLLs, Qt plugins and signature resources as one
  trusted package. Verify the official package checksum before running it.
  Do not run a package from a directory writable by untrusted users.
- The 1.1 installer creates a fresh, protected Program Files directory with
  administrator ownership and a read-only ACL for ordinary users. It refuses
  alternate installation roots and does not reuse an existing directory.
  Upgrading from the old per-user build requires uninstalling it separately.
- The preview path uses internal readers and decoders. It does not launch
  external tools. The production core does not link the shredder or the
  external-process utility.

## Source and destination boundaries

- Open physical drives and evidence images for reading only. On Windows,
  `FILE_SHARE_WRITE` can allow other processes to keep their existing access;
  it does not grant Byteback a write handle or make a live drive immutable.
- Treat partition tables, filesystem records, file names, and image metadata
  as untrusted. Sanitize recovered path components before creating files.
- Apply destination checks to the canonical directory, not to the input
  spelling. Reject protected locations, network destinations and destinations
  on the scanned physical disk. Image-based scans do not identify the
  physical disk that originally held the evidence.
- Metadata-free RAID5/6 parity confirms consistency, not exact geometry.
  Manual settings must come from independent evidence. Preview a known file
  and compare the reconstructed data with a trusted copy when possible.
- Do not mistake incomplete or zero-filled output for a successful recovery.
  Stopping a recovery can leave a partial file. A drive or controller can
  delay completion of an outstanding read.

## Local data

- Scan databases and forensic activity logs can contain sensitive file names,
  paths, and recovery destinations. Saved sessions persist under
  `%LOCALAPPDATA%\Byteback\sessions` (or an off-evidence fallback directory) for
  up to 30 days until explicitly deleted by the user. Treat saved session
  directories and any exported CSV/HTML report as sensitive.
- Passwords and recovery keys entered to unlock BitLocker or LUKS sources are
  held only in memory during the active session and are never written to
  `meta.json`, `scan.db`, or diagnostics exports.
- The diagnostics export is separate from forensic activity logs. It includes
  event codes, timestamps and the version. It does not collect raw scan
  errors, media contents, paths or passwords. Inspect reports before sharing.

## Verification

Use synthetic images to verify negative parser cases and byte-exact recovery.
Run platform tests and sanitizer checks before release. Passing tests do not
establish that all third-party formats or hardware controllers behave alike.
Keep privilege, installer and hardware checks separate from image-only smoke
tests; neither substitutes for the other.

Run Windows ASan from an x64 Visual Studio developer terminal:

```powershell
cmake -S engine -B engine/build-asan -A x64 -DBYTEBACK_BUILD_TESTS=ON -DBYTEBACK_SANITIZERS=ON
cmake --build engine/build-asan --config RelWithDebInfo --target byteback_tests
ctest --test-dir engine/build-asan -C RelWithDebInfo --output-on-failure --no-tests=error
```

Linux CI builds the same target with Clang ASan and UBSan and runs selected
portable reader and parser suites. Windows and Linux sanitizer jobs must pass
before the Windows release workflow packages artifacts.
