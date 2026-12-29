# FAQ

## What is Byteback?

Free, open-source, evidence-safe data recovery for Windows, macOS, and Linux: a C++17 recovery and forensic engine paired with a modular Qt 6.8.3 / QML desktop interface (100% English & Turkish `896/896`, Light/Dark/Auto themes), a read-only TLS 1.3 LAN agent (`byteback-agent`), a standalone `Qt6Core`-only background agent (`byteback-vault-agent`), and a bootable Debian rescue ISO. No subscriptions, no telemetry.

## Does it write to the disk being recovered?

All physical drives and disk images open strictly read-only (`GENERIC_READ` / `O_RDONLY`) by default. Recovery, disk images, runtime copies, CSV exports, and HTML reports refuse destinations on the scanned physical drive, and scan databases are placed off the evidence drive whenever another volume exists.

Opt-in Expert write tools (hex sector/template patching, MBR/GPT partition-table repair, and raw disk cloning) are disabled in normal scanning and require explicit confirmation, a unique non-existent undo backup outside the source, a hash-chained `AuditLogger` entry, and fail-closed OS/EFI/boot/pagefile and lock/dismount protection.

## Which encryption formats are supported?

- **BitLocker:** password (`0x2000`), 48-digit recovery key (`0x0800`), `.BEK` startup keyfile, Clear Key, and FVEK hex, including Elephant Diffuser and 4Kn sectors (with x86-64 AES-NI acceleration).
- **VeraCrypt:** full cipher suite (AES, bit-sliced Serpent, MDS Twofish, Camellia, all official cascades), Whirlpool/SHA-256/SHA-512/BLAKE2s, PIM/keyfiles, system encryption, and hidden volumes.
- **LUKS1 / LUKS2:** `sha1`/`sha512`, `aes-cbc-essiv`, `iv-large-sectors`, PBKDF2 and Argon2i/Argon2id.
- **Apple & Enterprise:** APFS FileVault2 (`nx_omap` `APSB`, `CRYPTO_SW_ID`), OpenZFS native encryption (`PBKDF2-SHA256` + `HKDF-SHA512` + AES-GCM/CCM), real Linux eCryptFS, real Western Digital USB hardware bridges (`WDv1`/`SYMW`/`INIC`/`OXFD`), encrypted iOS 10.2+ backups, and encrypted DMG v2 (`encrcdsa`).

Byteback never bypasses BitLocker TPM-only protectors or Apple T2/Silicon Secure Enclave hardware keys, and all passphrases/keys stay strictly in memory with DSE-proof `volatile` zeroing.

## Is macOS or Linux supported?

Yes. Native releases are built and tested for **Windows 10/11 (x64)**, **Linux (amd64)** (`.deb` + portable archive), **macOS 13+ (Apple silicon)** (`.dmg`), plus a **bootable Debian rescue ISO** (`byteback-rescue-<version>-amd64.iso`) and `byteback-agent` for read-only LAN recovery.

## How many filesystems and file signatures are supported?

- **20 real-spec filesystems:** NTFS (real LFS `'RSTR'`/`'RCRD'` `$LogFile`, `$MFT` Record 0 `$ATTRIBUTE_LIST`, `$I30`, live `thumbcache`, WOF XPRESS/LZX-32K, EFS `.PFX`, MS-DEDUP, USN v2/v3, raw+live VSS), FAT12/16/32, exFAT (4Kn + `SetChecksum` orphan dir carving), ext2/3/4 (`meta_bg`, JBD2, 64-bit, `/Lost`), XFS, Btrfs (live degraded RAID1/5/6, inline compressed, CoW dedup), OpenZFS (recursive datasets/snapshots, gang blocks), ReFS 3.14 (Container Table + CRC64/CRC32C + Dedup), APFS (`decmpfs`, OMAP checkpoints, Fusion), HFS+/HFSX (`>16 MiB` streaming journal), F2FS, VMFS-5/6, BSD UFS1/UFS2, ISO 9660, and UDF.
- **400+ streaming signature parsers:** Structurally bounded with `>1 MiB` `StreamWindow` (plus custom JSON overlays), paired with **BGC 2.0** (algebraic ZIP/PDF & PNG/JPEG break-point solvers) and **ACR 2.0** fragmented camera video reconstruction (GoPro, DJI, Sony XAVC, Canon `.crm`, ProRes, 10-bit 4:2:2 HEVC, AV1 OBU).

## Can I recover from a RAID, NAS, LVM2, Storage Spaces, or Fusion Drive?

Yes. Toggle **Expert mode** in the left sidebar at any time (even before scanning) to open **RAID & Volumes**: auto-detect (including mdadm/SHR, Intel IMSM, SNIA DDF, and analytical entropy-filtered RAID solver) or manually assemble RAID `0/1/1E/4/5/5E/6/10/50/60/JBOD` (with reverse/parity-delay and AVX2/SSSE3/SSE2/NEON $\text{GF}(2^8)$ RAID-6), OpenZFS RAID-Z/Z2/Z3, Storage Spaces, Windows LDM, LVM2 `dm-raid`/`dm-thin`, and Apple Fusion Drives with live boot-signature preview.

## Why does Byteback run a 0.5-second check on SSDs?

When files are deleted on an SSD with TRIM/DZAT active, the drive controller can immediately return zeros for freed blocks. Before you spend hours scanning an already-erased drive, `bb_probe_trim_status` checks ATA `IDENTIFY` word 69 / NVMe `DLFEAT` and stratified free-space entropy in ~0.5 seconds and displays an honest diagnostic banner on the Scan Type page.

## What is `byteback-vault-agent`?

`byteback-vault-agent` is a lightweight, `Qt6Core`-only, `asInvoker` companion executable that runs background Recovery Vault snapshots (with root `folderTag` preservation plus retention and quota pruning) and SMART health monitoring. Separating it from the elevated GUI `byteback-shell` prevents UAC prompts on logon and allows safe Windows Session 0 SCM service operation synced via `%PROGRAMDATA%\Byteback\vault.ini`.

## Where are saved scans stored?

Under `%LOCALAPPDATA%\Byteback\sessions` (off the evidence drive whenever possible) for up to 30 days, or until you delete them from **Recent sessions**.

## Open source?

MIT License. Repository: https://github.com/batu3384/byteback

## How do I update the wiki?

Edit files in `wiki/` in the main repo, then run `scripts/sync-wiki.sh`. See `wiki/README.md`.
