# Security

For the full engineering threat model and sanitizer instructions, see [docs/dev/SECURITY-MODEL.md](../docs/dev/SECURITY-MODEL.md).

## Privilege & package boundary

- Packaged Windows builds (`1.1.0+`) embed a `requireAdministrator` manifest so Byteback can perform read-only raw physical disk access.
- The machine-wide NSIS installer installs exclusively into `%ProgramFiles%\Byteback` with a protected administrator-owned ACL (read-only for standard users) and refuses custom or pre-existing directories.
- All file previews and image thumbnails are decoded in-process by internal C++/Qt decoders with strict size and recursion limits; no external tools are launched.
- The production shell links `byteback-core` directly without the legacy Electron shell, shredder, or external-process utilities.

## Engine read/write policy

- **Read:** evidence disks and disk images are opened read-only (`GENERIC_READ`). `FILE_SHARE_WRITE` fallback may allow other processes to keep existing handles on a live volume — it never grants Byteback write access; use hardware write blockers for forensic acquisitions.
- **Write:** only to user-chosen directories (recovery, disk imaging, CSV/HTML reports) after canonical-path verification rejecting the scanned evidence disk, protected OS folders, and network paths.
- **Local sessions:** saved scan databases and SHA-256 chained audit logs live under `%LOCALAPPDATA%\Byteback\sessions` (30-day retention, user-deletable). Unlock passphrases/keys are never persisted to disk.

## Documented product limits (not vulnerabilities)

- **BitLocker:** FVEK hex, **0x0800 recovery password**, or **0x2000 user password** — no TPM-only / startup-key bypass.
- **APFS:** B-tree and checkpoint walk with partial extent recovery — full snapshot mount is not shipped.
- **VSS:** shadow-copy enumeration for NTFS scans — not a full snapshot mount workflow.
- **SSD TRIM:** deep carving after TRIM is physically unreliable — the UI displays an explicit notice before scanning SSDs or unconfirmed drives.
- **RAID5/6 parity-only guesses:** candidate layouts without metadata require manual verification and preview before scanning.

## Reporting

Report suspected security issues privately via GitHub Security Advisories or a maintainer-confidential channel. Do not attach live FVEK keys, passphrases, or sensitive disk images to public issues.
