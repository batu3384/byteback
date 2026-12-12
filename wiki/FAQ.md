# FAQ

## What is Byteback?

Free, open-source disk recovery for Windows: a read-only C++ engine paired with a clean Qt 6 / QML desktop interface (English and Turkish, Light/Dark themes). No subscriptions, no telemetry.

## Does it write to the disk being recovered?

No writes are made to source media. Recovery, disk images, CSV exports, and reports refuse destinations on the scanned physical drive, and scan databases are placed off the evidence drive whenever another drive exists.

## BitLocker & LUKS?

Supports BitLocker (**0x0800 recovery key**, **0x2000 user password**, or **FVEK hex**) and **LUKS1/2** passphrases on drives, disk images, and partitions, with hardware AES-NI acceleration on x86-64. No TPM-only bypass or password cracking.

## macOS / Linux?

Windows 10/11 (64-bit) first. Core engine sources are continuously verified for POSIX portability on Linux CI (`g++ -fsyntax-only` + Clang ASan/UBSan); native macOS/Linux desktop builds follow in Phase 6.

## How many file signatures?

Over 230 built-in and curated JSON signatures (`resources/signatures-extended.json` and `signatures-supplement.json`); noisy text-magic signatures are deliberately excluded to avoid phantom files.

## Can I recover from a RAID, LVM2, or Windows LDM volume?

Yes. Enable **Expert mode** and open **RAID & Volumes** to detect or configure virtual RAID 0/1/5/6/10 arrays (with live boot-signature preview), or assemble LVM2 and Windows LDM disk image sets.

## Is APFS / Btrfs / ext4 supported?

Yes: NTFS, FAT12/16/32, exFAT, ext2/3/4 (including journal), HFS+, Btrfs, APFS (B-tree and checkpoint walk), XFS, and ReFS discovery.

## Where are saved scans stored?

Under `%LOCALAPPDATA%\Byteback\sessions` (off the evidence drive whenever possible) for up to 30 days, or until you delete them from **Recent sessions**.

## Open source?

MIT License. Repository: https://github.com/batu3384/byteback

## How do I update the wiki?

Edit files in `wiki/` in the main repo, then run `scripts/sync-wiki.sh`. See `wiki/README.md`.
