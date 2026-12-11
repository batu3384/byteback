# Byteback Wiki

**Byteback** is a free, open-source disk recovery application:
professional-grade C++17 recovery engine, being rebuilt into a simple
consumer app with a native Qt6 shell. Windows first, macOS after.

| Page | Description |
|------|-------------|
| [Getting Started](Getting-Started.md) | Install, build, run, first scan |
| [Architecture](Architecture.md) | Engine layers, modules, data flow |
| [Security](Security.md) | Trust boundaries, threat model, limits |
| [Roadmap](Roadmap.md) | Now / Next / Later milestones |
| [Troubleshooting](Troubleshooting.md) | Common failures and fixes |
| [FAQ](FAQ.md) | Short answers |

## Links

- **Repository:** https://github.com/batu3384/byteback
- **Issues:** https://github.com/batu3384/byteback/issues
- **Security:** report via [Security](Security.md) (private repo — contact maintainer)
- **Contributing:** see `CONTRIBUTING.md` in the repo (git identity required)

## Status snapshot

| Area | State |
|------|--------|
| Native tests | 979 `ctest` cases green (few optional fixture skips) |
| Qt shell | CTest suite, QML plain-language and SSD gates |
| CI workflow | All three jobs green on `main` |
| Direction | Consumer recovery pivot — Qt6 shell in progress (phase 1) |
