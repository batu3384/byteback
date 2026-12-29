# Byteback Wiki

**Byteback** is a free, open-source, evidence-safe data recovery application for Windows, macOS, and Linux: a C++17 recovery and forensic engine paired with a modular Qt 6.8.3 / QML desktop interface (English and Turkish, Dark/Light/Auto themes), a read-only TLS 1.3 LAN agent (`byteback-agent`), a standalone `Qt6Core`-only background agent (`byteback-vault-agent`), and bootable Debian rescue media.

| Page | Description |
|---|---|
| [Getting Started](Getting-Started.md) | Install, verify checksums, build, run, and complete your first recovery |
| [Architecture](Architecture.md) | Engine layers, 80-function C ABI facade, modular Qt 6.8.3 shell, `byteback-vault-agent`, and test suites |
| [Security](Security.md) | Privilege boundaries, read-only default & hardened expert write contract, threat model, and limits |
| [Roadmap](Roadmap.md) | Delivered milestones (v1.0–v2.1.0) and forward engineering priorities |
| [Troubleshooting](Troubleshooting.md) | Common build, runtime, WinPE, Vault, and TRIM diagnostic issues |
| [FAQ](FAQ.md) | Concise answers to common questions |

## Links

- **Repository:** https://github.com/batu3384/byteback
- **Issues:** https://github.com/batu3384/byteback/issues
- **Security:** see [Security](Security.md) and `docs/dev/SECURITY-MODEL.md`
- **Engineering Audit Ledger (v2.1.0):** see `docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md`
- **Contributing:** see `CONTRIBUTING.md` in the repository root

## Current Status (v2.1.0 — 2026-12-29)

| Area | State |
|---|---|
| Engine test suite | **1,653+ GoogleTest cases** (`1,653/1,657` passed, `4` optional/admin skipped, `0` failed; `~51s` Release) |
| Qt 6.8.3 shell test suite | **27 CTest checks** (`27/27` passed, `0` failed; `~6.3s` Release — `shell_smoke`, `shell_scan_smoke`, `shell_plain_language`, `shell_ssd_gate`, `shell_i18n`, `shell_health_vault`, `shell_results_paging`, `shell_scan_hex_interpreter_and_csv`, `shell_vault_agent_version`) |
| C ABI surface | **80 pinned public `bb_*` functions** and **23 layout-pinned structs** (`api_layout_pins.cpp` & `test_api_header.cpp`) |
| Localization | **100% English & Turkish** (`896/896` strings, `0` unfinished, `0` mojibake) |
| Filesystems & containers | **20 real-spec filesystems**, authentic EnCase `.E01` (`libewf`-compatible + read-only legacy fallback), full `AFF4 v1.0`, streaming `.vhdx`/`.vhd`/`.vdi`/`.vmdk`/`.qcow2`/encrypted `.dmg` v2 |
| Distribution & checksums | Windows (`SHA256SUMS-windows.txt`), Linux (`SHA256SUMS-linux.txt`), macOS (`SHA256SUMS-macos.txt`), Rescue ISO (`SHA256SUMS.txt`), CycloneDX SBOMs & provenance attestations |
