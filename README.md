# Byteback

[![Build and Test](https://github.com/batu3384/byteback/actions/workflows/build.yml/badge.svg)](https://github.com/batu3384/byteback/actions/workflows/build.yml)

**Free, open-source disk recovery for everyone.** Byteback brings professional-grade
recovery depth to a simple consumer experience: pick a drive, scan, preview your
files, recover. No subscriptions, no feature locks, no telemetry — and the source
is right here, so you never have to take a recovery tool on faith.

Windows first; macOS follows once the Windows release is complete.

> **Status — architectural transition.** Byteback's recovery engine is mature
> (1015 native tests, 8 filesystem families, ~230 carving signatures). The shell
> is being rebuilt from Electron to a native **Qt6/QML** application for fast
> startup, low memory, and a small installer. The Qt shell skeleton now
> enumerates drives and scans end-to-end through the engine facade; Electron
> remains the transition-era shell. Design:
> [docs/superpowers/specs/2026-12-04-consumer-recovery-qt-design.md](docs/superpowers/specs/2026-12-04-consumer-recovery-qt-design.md).

## Why Byteback

- **Honest recovery** — files are validated, not just found. Compressed,
  trimmed, or overwritten data is reported as what it is, in plain language.
  You will not be sold a "recovered" file that is actually corrupt.
- **Preview before you commit** — thumbnails and previews during the scan, so
  you recover what matters instead of everything that vaguely matches.
- **Depth when you need it** — the engine underneath handles NTFS, FAT/exFAT,
  ext4, XFS, Btrfs, HFS+, APFS, ISO/UDF, virtual RAID 0/1/5/6/10, BitLocker/LUKS
  unlock, disk imaging, and signature carving — capabilities normally reserved
  for paid professional tools.
- **Free means free** — open source under the MIT license, no recovery size
  limits, no watermarking, no upsell.

## Engine capabilities

The C++17 recovery engine (see `engine/`):

- **Filesystems** — NTFS (MFT walk, ADS, USN journal, sparse, LZNT1), FAT12/16/32
  /exFAT, ext4, XFS, Btrfs (incl. deleted-file recovery via backup roots), HFS+,
  APFS, ReFS metadata discovery, ISO 9660/Joliet/Rock Ridge, UDF.
- **Carving** — ~230 signatures with structural validation (JPEG/PNG/ZIP/PDF/
  GZIP/RIFF) and clustered fragment recovery; text-magic signatures deliberately
  excluded so phantom results are never shown.
- **RAID** — virtual assembly of 0/1/5/6/10 with GF(2^8) Reed–Solomon double
  parity, all four mdadm RAID 6 layouts, degraded-member tolerance.
- **Encryption unlock** — BitLocker (FVEK / recovery password / user password)
  and LUKS; encrypted consumer drives stay recoverable.
- **Imaging** — RAW (dd) and E01 with inline hashing; scan the image instead of
  a failing disk.
- **Integrity** — SHA-256 hash-chained operation log and per-file verification
  run underneath every recovery, so "recovered" means provably intact.
- **Health** — SMART/NVMe attributes with SSD/TRIM awareness and honest warnings.

## Repository layout

```
byteback/
├── .github/workflows/     # CI
├── docs/                  # architecture, specs, plans, field-test protocol
├── engine/                # C++17 recovery engine + GoogleTest suite
├── shell/                 # Qt6/QML shell (in progress)
├── src/                   # transition-era Electron shell
├── e2e/                   # shell smoke tests
├── resources/             # icon, signature JSON
└── README.md
```

## Requirements

- Visual Studio 2022 Build Tools ("Desktop development with C++")
- Node.js 20+ (transition-era shell)
- CMake 3.20+
- Qt 6.8.3 (`win64_msvc2022_64`) for the new shell — provision with
  `powershell -ExecutionPolicy Bypass -File scripts/setup-qt.ps1`
  (downloads several GB to `C:\Qt`; safe to re-run)

## Quick start (developers)

```bash
git clone https://github.com/batu3384/byteback.git
cd byteback
powershell -ExecutionPolicy Bypass -File scripts/setup-git-identity.ps1
npm install
npm run dev
```

Run as **Administrator** for `\\.\PhysicalDriveN` access.

## Commands

```bash
npm run build:native   # build C++ engine (cmake-js)
npm run build          # native + shell production build
npm run typecheck      # tsc (web + node)
npm run test           # Vitest (shell)
npm run test:native    # GoogleTest via ctest -C Release
npm run test:e2e       # Playwright smoke (requires npm run build)
npm run dist           # NSIS x64 installer (release/)
```

> `build:native` resets the test generator cache. Before `test:native`, configure
> with `cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON`. Some tests
> skip when optional fixtures are unset (e.g. `BYTEBACK_EWFINFO`).

## Documented limits (no false claims)

- BitLocker unlock via **FVEK** (64/128 hex), **0x0800 recovery password**, or
  **0x2000 user password**; TPM-only/startup-key protectors produce an explicit
  error, not silent failure.
- APFS: `nx_fs_oid` + first 256 blocks + recursive omap btree — not a full
  container snapshot walk.
- SSD TRIM makes many deleted clusters physically unrecoverable on flash — the
  app says so instead of pretending otherwise.
- Recovery writes only to user-chosen destinations, never to the scanned source.

## Security

- Source media is opened read-only (`GENERIC_READ`). Recovery and imaging write
  only to user-selected destination paths.
- Crash dumps stay on disk — no telemetry, no upload.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). CI: GitHub Actions
[`build.yml`](.github/workflows/build.yml) on every push to `main`.

## License

MIT License
