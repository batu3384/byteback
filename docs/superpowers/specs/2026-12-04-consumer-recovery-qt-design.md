# Byteback Consumer Recovery — Qt Redesign (2026-12-04)

## Intent and the why

Byteback becomes a **consumer-facing disk recovery application** that beats the
incumbent tools (Disk Drill, EaseUS, R-Studio class) on all five fronts users
complain about: recovery success rate, speed/progress clarity, UI quality,
price (free), and preview-before-recovery. Free and open source — openness
itself is a trust feature: users hand their disk to this tool, and verifiable
source is the strongest possible answer to "why should I trust it".

The forensic-grade features already built (audit chain, E01 writing, NSRL,
honesty banners) are not dropped: they keep running under the hood and surface
in an expert mode — a differentiator no consumer tool has.

## Owner decisions (settled, 2026-12-04)

- **Qt pivot supersedes the Electron v1.0 release immediately.** The Electron
  line is never released; no parallel maintenance. It stays buildable in-tree
  only as a reference harness until expert-mode parity, then is retired.
- **Platform sequencing is strict: Windows is finished completely first —
  consumer flow, expert parity, distribution — before any macOS work begins.**
- **Signing:** macOS uses the owner's existing Apple Developer account
  (Developer ID + notarization). Windows ships **unsigned** in v1 — SmartScreen
  warnings accepted, mitigated with honest install documentation.
- **Electron data compatibility: clean break.** The app was never released;
  there is no installed user base to migrate.

## Goals

- Consumer-simple guided flow: pick drive → scan → preview → recover. No
  forensic jargon anywhere in the default path.
- Recovery depth at least equal to current engine (8 filesystems, carving,
  RAID, imaging) — the engine is the asset and does not regress.
- Live results streaming into the UI while the scan runs; honest progress.
- Preview-first triage: thumbnails/photos visible before recovery; quality
  indication in plain language ("recoverable: good/poor") not raw percentages.
- Native lightweight shell: fast startup, low RAM, small installer.
- Windows first, macOS after Windows completion.

## Non-goals

- Rewriting the engine in Rust (or anything else). The engine stays C++.
- Linux support (Qt makes it cheap later; the disk-access layer does not).
- Mobile platforms.
- Enterprise/forensic positioning as the primary surface — it becomes expert mode.
- An Electron v1.0 release of any kind.

## Anti-goals (failure even if it technically works)

- A consumer opening the app and not knowing what to click within 5 seconds.
- Hiding scan reality: fake progress, silent failures, "recovered" files that
  are corrupt without warning — the honesty features are load-bearing.
- A worse recovery result than the current Electron build produces today.
- Installer > 100 MB or idle RAM > 200 MB.

## Constraints

- **macOS raw disk access is heavily restricted** (root + Full Disk Access,
  SIP-era entitlements). macOS v1 scope: external/USB/SD media, disk images,
  and non-system volumes; internal system-disk recovery is best-effort with
  limitations surfaced honestly in-app. No privileged-helper architecture in
  v1 — direct-linked engine with documented user-consent flows; helper is a
  later decision if Apple enforcement demands it.
- No Mac hardware on the dev machine — macOS builds come from CI
  (GitHub `macos-latest` runners).
- Qt under LGPL: dynamic linking, license notices shipped, no Qt source edits.
- Solo developer + AI agents: dev velocity and small test surface matter.

## Architecture (approach A, chosen)

```
+----------------------------------------------------+
| Qt6 shell (C++ / QML)                              |
|  +- Simple mode: consumer wizard (default)         |
|  +- Expert mode: forensic surface (port)           |
+----------------------------------------------------+
| Engine API layer (thin, plain C++ facade)          |
|  - scan session control, progress callbacks,       |
|    streaming result batches, cancel/pause/resume   |
+----------------------------------------------------+
| byteback core engine (EXISTING, unchanged logic)   |
|  fs parsers, carver, imaging, RAID, crypto, db     |
+----------------------------------------------------+
```

### Engine reorganization (the only invasive part)

- Today the engine is compiled as a Node N-API addon; the N-API bridge
  (`native/src/bridge/*`) is the only Node-coupled layer. The core below it is
  already bridge-independent.
- Split the build into: `byteback-core` (static/shared lib, no Node) +
  thin facades. The N-API addon keeps building from the same core as long as
  the Electron shell lives, then is retired at cutover.
- The engine API facade exposed to Qt: opaque session handle, callbacks for
  progress/result batches, plain types at the boundary. Designed once,
  documented in-tree.
- All 970 existing native tests keep passing untouched — they test the core,
  not the shell.

### Settled product mappings (designer's calls, owner may override)

- **Scan modes in simple UI:** "quick scan" = metadata/journal-based fast scan
  of the volume; "deep scan" = the engine's existing `deep` mode (metadata +
  unallocated carve). `full_carve`/`carve_only` stay expert-only. Default scan
  target is the logical volume the user picks; whole-physical-disk, RAID,
  disk images, and hex-level work live in expert mode. BitLocker/LUKS unlock
  stays reachable in simple mode via a plain password prompt — encrypted
  consumer drives are common.
- **Pause/resume** means the existing checkpoint-stop-and-resume model
  (stop safely, resume from the scan database later). True freeze-in-place
  pause is not v1.
- **Preview scope v1:** full-fidelity image thumbnails/preview (already
  engine-supported formats) + video first-frame where it is cheap. No ffmpeg
  bundle (installer budget); no PDF/Office rendering in v1.
- **Expert-mode parity** is a platform-appropriate honest subset, Windows
  first: results table, hex viewer, disk map, imaging, RAID assembly, audit
  chain, reports, content search, lost partitions, encryption unlock,
  SMART view, export. Windows-only features (VSS, shredding) are not ported
  to macOS; anything not portable is documented, not silently dropped.
- **Benchmark evidence:** the existing field-test rows (physical USB rows
  A/B/C from the release checklist) remain canonical and are re-run against
  the Qt shell — "no worse than the Electron build" and "beats incumbents"
  claims are measured there, plus documented competitor comparisons on the
  same media.

## UI structure

- **Simple mode (default):** drive picker with friendly names and icons,
  scan-type choice reduced to "quick scan / deep scan" with plain-language
  explanation, live results grid (thumbnails for images), recover button with
  destination wizard. Expert vocabulary never rendered.
- **Expert mode:** port of the current examiner surface (results table, hex
  viewer, disk map, imaging, RAID tools, audit chain, reports). Rebuilt in
  QML against the same facade.
- Mode switch in settings + first-run asks nothing (defaults to simple).

### Key UI/UX decisions

- Scan results stream live into the grid as the engine emits batches —
  users judge tools in the first 30 seconds.
- Confidence presentation: plain-language tiers with tooltip detail,
  numeric confidence kept in expert mode.
- Honesty banners (compressed/trimmed/overwritten reality) kept, translated
  to plain language in simple mode.

## Migration phases (strict order; each separately shippable)

1. **Core extraction** — split `byteback-core` lib out of the N-API build;
   engine API facade designed + documented; all 970 tests green; Electron app
   unaffected. (Foundation everything else sits on.)
2. **Qt skeleton (Windows)** — Qt6 shell builds in CI, drives a real scan
   through the facade end-to-end on one filesystem. Proves the vertical slice.
3. **Consumer flow (Windows)** — simple mode complete: drive picker, scan
   wizard, live results grid with thumbnails, preview, recover with
   destination wizard.
4. **Expert mode port (Windows)** — forensic surface parity in QML.
   Electron shell retired after this phase.
5. **Windows distribution** — unsigned installer + portable zip, SmartScreen
   guidance docs, README/site distribution, field-test benchmark rows
   executed, v1 shipped.
6. **macOS** — engine disk-access layer for macOS, CI build on macos-latest,
   signed + notarized with owner's Apple Developer account, documented
   Full-Disk-Access consent flow, scope per Constraints.

## Testing strategy

- Native core: unchanged GoogleTest suite (970 tests) — zero regression budget.
- Facade: contract tests at the API boundary (progress ordering, cancellation,
  pause/resume semantics).
- Qt/QML: Qt Test for logic; UI flows validated manually per phase — the
  Playwright e2e harness dies with the Electron shell and is not ported.
- CI: windows-latest gate active from phase 2; macos-latest added in phase 6.

## Open product decisions left as owner's calls

- "Extra features" beyond parity (S.M.A.R.T. health view, disk cloning,
  scheduled scans are candidates) — prioritized after v1.
- Branding: Byteback name kept unless owner renames.
