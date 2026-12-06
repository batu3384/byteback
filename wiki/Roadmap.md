# Roadmap

**Status legend:** **Done** | **Now** | **Next** | **Later**

Byteback is becoming a **free, open-source consumer disk recovery application** —
simple wizard for everyone, professional-grade engine underneath, no subscriptions.
Full rationale: `docs/superpowers/specs/2026-12-04-consumer-recovery-qt-design.md`.

## Direction (settled 2026-12-04)

- Consumer-first product: pick drive → scan → preview → recover. No jargon.
- Shell rebuilt from Electron to native **Qt6/QML** (fast startup, low memory,
  small installer). The C++17 recovery engine is unchanged and stays.
- Windows is finished completely first — macOS work starts only after.
- Free + open source (MIT). Windows ships unsigned in v1; macOS signed/notarized.

## Phases (strict order, each separately shippable)

| Phase | Status | Scope |
|-------|--------|-------|
| 1. Core extraction | Now | `byteback-core` static lib + C facade (`byteback_api.h`); Electron unaffected; 979 native tests green |
| 2. Qt skeleton | Next | Qt6 shell builds in CI, drives one real end-to-end scan |
| 3. Consumer flow | Next | Drive picker, scan wizard, live results grid with thumbnails, preview, recover wizard |
| 4. Expert mode port | Later | Power surface parity in QML; Electron retired after this |
| 5. Windows distribution | Later | Installer + portable zip, field-test benchmark rows, v1 |
| 6. macOS | Later | Disk-access layer, signed+notarized CI build |

Detailed implementation plan for the active phase:
`docs/superpowers/plans/2026-12-04-phase1-core-extraction.md`.

## Done (selected milestones)

| Item | Notes |
|------|-------|
| Engine depth: 8 filesystem families | NTFS, FAT/exFAT, ext4, XFS, Btrfs, HFS+, APFS, ISO/UDF |
| Carving with structural validation | ~230 signatures, phantom-free by design |
| Virtual RAID 0/1/5/6/10 | GF(2^8) Reed–Solomon, all mdadm RAID 6 layouts |
| BitLocker/LUKS unlock | FVEK / recovery password / user password |
| RAW + E01 imaging | Inline hashing, multi-segment chains |
| CI green on `main` | Typecheck, POSIX syntax gate, Windows native + tests |

## Where to track work

- **Bugs / features:** https://github.com/batu3384/byteback/issues
- **Security:** [Security](Security.md) page
- **Detailed plans:** `docs/superpowers/plans/` in the repository (not duplicated here)
