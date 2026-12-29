# Roadmap

## Delivered Milestones (v1.0.0 – v2.1.0)

| Release | Status | What it delivered |
|---|---|---|
| **v1.0.0** (2026-12-11) | Done | `byteback-core` static library, layout-pinned C facade (`byteback_api.h`), native Qt 6 / QML consumer flow, 500-row paged results, SSD notice, plain-language CI gate, BitLocker & LUKS1 unlock |
| **v1.1.0** (2026-12-12) | Done | Carbon Studio (Dark) & Swiss Alabaster (Light) UI with Win11 DWM titlebar sync, 100% EN/TR localization, 30-day saved sessions, Expert suite (hex inspector, RAID `0/1/1E/5/6/10/JBOD` + LVM2 + LDM, RAW/E01 imaging, ATA/NVMe SMART, USN timeline, content search, CSV/HTML reports), protected Program Files NSIS installer |
| **v2.0.0** (2026-12-13) | Done | Cross-platform native macOS (`.dmg`) & Linux (`.deb`/portable) builds, read-only TLS 1.3 LAN `byteback-agent`, QEMU-verified bootable Debian rescue ISO, ReFS B+tree recovery, APFS FileVault2, LUKS2 Argon2id, streaming virtual disks, CycloneDX SBOMs & provenance attestations |
| **v2.1.0** (2026-12-29) | Done | **Waves 0–7 engineering audit & competitive parity:** 20 real-spec filesystems (NTFS LFS `$LogFile`/WOF/EFS/Dedup/VSS, FAT/exFAT 4Kn, ext2/3/4 `meta_bg`/JBD2, XFS, Btrfs degraded RAID1/5/6, OpenZFS, ReFS 3.14, APFS Fusion/`decmpfs`, HFS+, F2FS, VMFS-5/6, BSD UFS1/2, ISO 9660, UDF); authentic `libewf`-compatible EnCase EWF-E01 & full AFF4 v1.0; full BitLocker/VeraCrypt/LUKS/FileVault2/OpenZFS/eCryptFS/WD Bridge crypto + AVX2/NEON $\text{GF}(2^8)$ RAID-6; OpenSuperClone-class hardware I/O & 0.5s SSD TRIM/DZAT probe (`bb_probe_trim_status`); 400+ streaming parsers + BGC 2.0 + ACR 2.0; $O(\log N)$ AVL `DedupIndex` + $O(1)$-RAM keyset resume + SQLite/iOS 16–18/WhatsApp/WPD COM MTP; modular Qt 6.8.3 controllers, pre-scan Expert access, standalone `Qt6Core`-only `asInvoker` `byteback-vault-agent`, WinPE `/DELAYLOAD`, **80 pinned C ABI functions / 23 pinned structs**, **1,653+ engine tests**, **27 shell tests**, **896/896 (100%) EN/TR (`0` mojibake)** |

## Engineering Plans & Audit Ledgers

- **v2.1.0 Waves 0–7 Audit & Remediation Master Plan:** [docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md](../docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md)
- **v1.2–v2.0 Historical Competitor-Parity Roadmap:** [docs/COMPETITOR_PARITY_ROADMAP.md](../docs/COMPETITOR_PARITY_ROADMAP.md)
- **v1.1–v2.0 Delivery Ledger:** [PLAN.md](../PLAN.md)

## Forward Backlog (Post-v2.1.0)

- **Code Signing & Notarization:** Activate Authenticode (Windows) and Apple Developer signing/notarization (macOS) once release certificates are provisioned.
- **macOS Universal2 Packaging:** Ship dual arm64 + x86_64 `.dmg` bundles alongside Apple silicon builds.
- **Expanded Continuous Fuzzing Corpora:** Maintain and grow persistent libFuzzer corpora across all 20 filesystem parsers, containers, and carver modules.
- **Out-of-Process Parser Sandboxing (Research):** Evaluate privilege-separated parser workers for untrusted disk images on desktop platforms.
