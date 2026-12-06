# FAQ

## What is Byteback?

Free, open-source disk recovery: a read-only C++ engine with professional-grade
depth, being rebuilt into a simple consumer app (Qt6 shell). No subscriptions,
no telemetry.

## Does it write to the disk being recovered?

No intentional writes to source media. Recovery and images go to paths you choose.

## BitLocker?

Detect and scan with **FVEK hex** or **clear-key recovery password** only. No TPM/password cracking.

## macOS / Linux?

Windows-first. macOS follows after the Windows release is complete (phase 6 of
the roadmap). POSIX stub exists for memory/EWF tests only.

## How many file signatures?

~230 built-in plus curated JSON sets; text-magic signatures deliberately excluded
so phantom results are never shown.

## Can I recover from a RAID array?

Virtual RAID 0/1/5/6/10. Mark failed members with `fail_disk`. Not hardware RAID controller firmware.

## Is APFS fully supported?

Discovery + partial extent recovery. Full APFS container snapshot walk is **not** shipped — documented limit.

## Where are scans stored?

`<userData>/byteback.db` in the app data folder.

## Open source?

MIT License. Repository: https://github.com/batu3384/byteback

## How do I update the wiki?

Edit files in `wiki/` in the main repo, then run `scripts/sync-wiki.sh`. See `wiki/README.md`.
