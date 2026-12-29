# Security

For the full engineering threat model and sanitizer instructions, see [docs/dev/SECURITY-MODEL.md](../docs/dev/SECURITY-MODEL.md).

## Privilege & package boundary

- Packaged Windows desktop builds (`byteback-shell.exe`) embed a `requireAdministrator` manifest for read-only raw physical disk access, and delay-load `mfplat.dll` and `mfreadwrite.dll` (`/DELAYLOAD`) so minimal WinPE environments boot cleanly. On Linux and macOS, scanning disk images runs unprivileged.
- Background Recovery Vault snapshots and SMART monitoring are isolated into a separate lightweight, `Qt6Core`-only, `asInvoker` binary (**`byteback-vault-agent`**). In Windows Session 0 SCM mode, it verifies `%ProgramFiles%` non-reparse ACL integrity and syncs settings via `%PROGRAMDATA%\Byteback\vault.ini` with root `folderTag` preservation and retention/quota pruning; in user logon mode, it runs without UAC blocking.
- The machine-wide NSIS installer installs exclusively into `%ProgramFiles%\Byteback` with a protected administrator-owned ACL (read-only for standard users) and refuses custom or pre-existing directories.
- All file previews and archive/mobile extractors run in-process with strict size, depth, and overflow bounds. Byteback never invokes elevated `SearchPathW("adb.exe")`, never writes plaintext Android `.ab` files to `%TEMP%` (extraction stays strictly in memory via `MemoryTarIsoVolume`), scrubs all cryptographic keys with DSE-proof `volatile` zeroing (`scrubBytes`), and does not ship a shredder module.

## Read-only default & hardened expert write policy

- **Read-only default:** Physical drives and evidence images open read-only (`GENERIC_READ` / `O_RDONLY`). On Windows, `FILE_SHARE_WRITE` fallback may allow other processes to keep existing handles on a live volume — it never grants Byteback write access; use hardware write blockers or the read-only Rescue ISO for forensic acquisitions.
- **Recovery & exports:** Writes only to user-chosen directories (recovery, disk imaging, runtime copies, CSV/HTML reports) after canonical-path verification rejecting the scanned evidence disk, protected OS folders, and network paths. Hardened WinFsp read-only virtual mounts enforce Win32 path sanitization, Unicode case folding, and a 250K entry cap.
- **Hardened opt-in expert write APIs:** `bb_apply_sector_patch`, `bb_patch_hex_template_field`, `bb_apply_partition_table_repair`, and `bb_clone_disk_raw` require a unique, non-existent `undo_backup_path != source`, record a mandatory hash-chained write entry in `AuditLogger`, enforce multi-disk OS/EFI/boot/pagefile guards and fail-closed `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME`, update both Primary and Secondary GPT headers on 4Kn disks, and verify POSIX `S_ISBLK` symlinks.
- **Network & remote agent (`byteback-agent`):** Binds to `127.0.0.1` by default, serves a strictly read-only TLS 1.3 protocol with a 128-bit minimum PSK, bounded concurrent worker pool (max 8), socket timeouts, and peer-IP `AuthThrottle` (cap 4,096). HTTP sources block decimal/octal/IPv4-mapped IPv6 SSRF addresses and redirects.
- **Local sessions:** Saved scan databases and SHA-256 chained audit logs live under `%LOCALAPPDATA%\Byteback\sessions` (30-day retention, user-deletable). Unlock passphrases, keys, and `.PFX` secrets are never persisted to disk.

## Documented product limits (not vulnerabilities)

- **BitLocker & Apple hardware keys:** Supports BitLocker password (`0x2000`), 48-digit recovery key (`0x0800`), `.BEK`, Clear Key, and FVEK hex — no TPM-only bypass, and no Apple T2/Silicon Secure Enclave hardware-key bypass.
- **SSD TRIM / DZAT:** Blocks already zeroed by hardware TRIM cannot be recovered by software. `ScanTypePage` runs a 0.5-second hardware TRIM/DRAT/DZAT + entropy pre-flight probe (`bb_probe_trim_status`) and displays an explicit notice before scanning SSDs or unconfirmed drives.
- **Metadata-free RAID 5/6 guesses:** Candidate layouts inferred solely from parity require manual verification and live preview before scanning or imaging.

## Reporting

Report suspected security issues privately via GitHub Security Advisories or a maintainer-confidential channel. Do not attach live FVEK keys, passphrases, or sensitive disk images to public issues.
