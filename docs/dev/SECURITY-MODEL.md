# Byteback security model

Byteback recovers data from drives and images. It does not make an image safe
to parse, guarantee a correct reconstruction, or keep a failing device from
deteriorating during reads.

## Windows & cross-platform privilege boundary

- The packaged Windows desktop shell (`byteback-shell.exe`) embeds a
  `requireAdministrator` manifest for raw physical drive access. Image-only
  development builds can opt out (`-DBYTEBACK_REQUIRE_ADMIN=OFF`), and on
  Linux/macOS image scanning runs unprivileged. The current production design
  does not isolate disk parsing or Qt previews in a separate unprivileged
  sandbox process.
- Background Recovery Vault protection and SMART monitoring are isolated into a
  separate lightweight, `Qt6Core`-only, `asInvoker` executable
  (**`byteback-vault-agent`**). The elevated GUI binary is never registered as
  a Session 0 service or logon autostart target. In Session 0 SCM mode,
  `byteback-vault-agent` enforces a `%ProgramFiles%` non-reparse ACL check,
  reads shared configuration from `%PROGRAMDATA%\Byteback\vault.ini`, preserves
  root `folderTag` identity, and enforces retention and quota pruning. In user
  logon mode, it runs without triggering UAC prompts.
- Treat the executables, DLLs, Qt plugins, and signature resources as one
  trusted package. Verify the official per-platform checksum file
  (`SHA256SUMS-windows.txt`, `SHA256SUMS-linux.txt`, `SHA256SUMS-macos.txt`,
  or Rescue ISO `SHA256SUMS.txt`) before running it. Do not run a portable
  package from a directory writable by untrusted users.
- The NSIS installer creates a fresh, protected `%ProgramFiles%\Byteback`
  directory with administrator ownership and a read-only ACL for ordinary
  users. It refuses alternate installation roots and does not reuse an existing
  directory. Windows builds delay-load `mfplat.dll` and `mfreadwrite.dll`
  (`/DELAYLOAD`) for minimal WinPE compatibility.
- File previews and mobile/archive extraction use internal in-process decoders
  with strict size, depth, and overflow bounds. Byteback does not invoke
  elevated `SearchPathW("adb.exe")` lookups, does not write plaintext Android
  `.ab` payloads to `%TEMP%` (extraction stays strictly in memory via
  `MemoryTarIsoVolume`), and does not ship or link a shredder module.

## Source, destination & hardened expert write boundaries

- **Read-only default:** Physical drives, partitions, virtual disks, and
  forensic containers open strictly read-only (`GENERIC_READ` / `O_RDONLY`). On
  Windows, `FILE_SHARE_WRITE` fallback can allow other processes to keep their
  existing access on a live volume; it never grants Byteback a write handle or
  makes a live drive immutable. Use hardware write blockers or the read-only
  Byteback Rescue ISO for forensic acquisitions.
- **Hardened opt-in expert write APIs:** `bb_apply_sector_patch`,
  `bb_patch_hex_template_field`, `bb_apply_partition_table_repair`, and
  `bb_clone_disk_raw` are strictly opt-in expert operations that enforce:
  - A mandatory, unique, non-existent `undo_backup_path` whose canonical path
    differs from the source (`undo_backup_path != source`, `!exists`).
  - A mandatory hash-chained write entry appended to `AuditLogger` before
    mutation.
  - Multi-disk Windows OS, EFI System Partition, boot volume, and pagefile
    protection (fail-closed) plus fail-closed `FSCTL_LOCK_VOLUME` /
    `FSCTL_DISMOUNT_VOLUME` before physical writes.
  - Proper 4Kn alignment with both Primary and Secondary GPT header and
    partition-array updates on partition-table repair.
  - POSIX `S_ISBLK` symlink verification so symbolic links cannot redirect raw
    writes to unintended targets.
- **Untrusted metadata & canonical destinations:** Treat partition tables,
  filesystem records, SQLite pages, file names, and image metadata as
  untrusted. Sanitize recovered path components before creating files and
  inside WinFsp virtual mounts (Win32 path sanitization, Unicode case folding,
  250K entry cap). Apply destination checks to the canonical directory,
  rejecting protected OS locations, network destinations, and destinations on
  the scanned physical disk. Image-based scans do not identify the physical
  disk that originally held the evidence.
- **Honest recovery limits:** Metadata-free RAID 5/6 parity confirms
  consistency, not exact geometry — verify candidate layouts via live preview
  before scanning or imaging. Never mistake incomplete or zero-filled output
  for a successful recovery; hardware TRIM/DZAT erasure is surfaced via the
  0.5-second `bb_probe_trim_status` pre-flight check.

## Network & remote agent security

- **`byteback-agent` (LAN remote recovery):** Binds to `127.0.0.1` by default
  (explicit opt-in required to expose on a LAN interface), serves a strictly
  read-only protocol (no write opcode exists) over TLS 1.3 with a minimum
  128-bit pre-shared key (PSK), limits concurrency with a bounded session
  worker pool (max 8) and socket timeouts, and rate-limits failed
  authentication attempts by peer IP (`AuthThrottle`, capped at 4,096 entries).
- **HTTP byte source:** Blocks SSRF targets (including decimal, octal, and
  IPv4-mapped IPv6 loopbacks/private ranges) and refuses HTTP redirects.

## Local data & cryptographic hygiene

- Scan databases and forensic activity logs can contain sensitive file names,
  paths, and recovery destinations. Saved sessions persist under
  `%LOCALAPPDATA%\Byteback\sessions` (or an off-evidence fallback directory) for
  up to 30 days until explicitly deleted by the user. Treat saved session
  directories and any exported CSV/HTML report as sensitive.
- Passwords, passphrases, recovery keys, `.BEK`/keyfiles, `.PFX` credentials,
  and derived volume keys (BitLocker, VeraCrypt, LUKS1/2, FileVault2, OpenZFS
  native, eCryptFS, WD Bridge, encrypted iOS backups, encrypted DMG v2) are
  held strictly in memory during the active session, wiped with DSE-proof
  `volatile` zeroing (`scrubBytes`) across all crypto modules, and never
  written to `meta.json`, `scan.db`, `%TEMP%`, or diagnostics exports.
- The diagnostics export is separate from forensic activity logs. It includes
  event codes, timestamps, and the version. It does not collect raw scan
  errors, media contents, paths, or passwords. Inspect reports before sharing.

## Verification

Use synthetic and real-spec negative/corrupt/boundary images to verify parser
hardening and byte-exact recovery. Run platform tests (`1,653+` engine
GoogleTest cases, `27` Qt shell CTest checks including `shell_i18n` mojibake
and `shell_plain_language` gates), sanitizer checks, and fuzz harnesses before
release. Passing tests do not establish that all third-party formats or
hardware controllers behave alike. Keep privilege, installer, and hardware
checks separate from image-only smoke tests; neither substitutes for the other.

Run Windows ASan from an x64 Visual Studio developer terminal:

```powershell
cmake -S engine -B engine/build-asan -A x64 -DBYTEBACK_BUILD_TESTS=ON -DBYTEBACK_SANITIZERS=ON
cmake --build engine/build-asan --config RelWithDebInfo --target byteback_tests
ctest --test-dir engine/build-asan -C RelWithDebInfo --output-on-failure --no-tests=error
```

Linux CI builds the same target with Clang ASan and UBSan and runs portable
reader and parser suites alongside `engine/scripts/posix-syntax-check.sh`.
Windows and Linux sanitizer jobs must pass before the Windows release workflow
packages artifacts.
