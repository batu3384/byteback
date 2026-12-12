# Byteback Wiki

**Byteback** is a free, open-source, read-only disk recovery application for Windows: a C++17 recovery and forensic engine paired with a native Qt 6.8 / QML desktop interface (English and Turkish, Dark/Light/Auto themes).

| Page | Description |
|---|---|
| [Getting Started](Getting-Started.md) | Install, build, run, and complete your first recovery |
| [Architecture](Architecture.md) | Engine layers, C ABI facade, Qt shell, and test commands |
| [Security](Security.md) | Privilege boundaries, read/write policy, threat model, and limits |
| [Roadmap](Roadmap.md) | Delivered milestones (v1.0–v1.1) and upcoming v1.2–v2.0 parity roadmap |
| [Troubleshooting](Troubleshooting.md) | Common build and runtime issues |
| [FAQ](FAQ.md) | Concise answers to common questions |

## Links

- **Repository:** https://github.com/batu3384/byteback
- **Issues:** https://github.com/batu3384/byteback/issues
- **Security:** see [Security](Security.md) and `docs/dev/SECURITY-MODEL.md`
- **Contributing:** see `CONTRIBUTING.md` in the repository root

## Current Status (v1.1.0)

| Area | State |
|---|---|
| Engine test suite | 1,064 CTest cases (`byteback_tests`) — 100% passing (4 optional hardware/tool skips) |
| Qt 6 shell test suite | 22 CTest cases — 100% passing (`shell_smoke`, `shell_plain_language`, `shell_ssd_gate`, `shell_i18n`) |
| Localization | 100% English & Turkish (`446/446` strings, `0` unfinished) |
| Windows distribution | Portable ZIP + protected Program Files NSIS installer + `SHA256SUMS.txt` |
| Next milestone | v1.2–v2.0 Competitor Parity (`docs/COMPETITOR_PARITY_ROADMAP.md`) |
