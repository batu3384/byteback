# Installing Byteback on Linux

Byteback runs on 64-bit Linux with a glibc-based distribution (Debian 12+,
Ubuntu 22.04+, Fedora 38+ and similar). Each release offers two Linux downloads:

- `byteback-<version>-linux-amd64.deb` — system-wide package. Installs into
  `/opt/byteback` with a `byteback` command on the `PATH`.
- `byteback-<version>-linux-amd64/` portable tree (inside the release
  archive) — extract anywhere and run `./byteback-shell`. Nothing is
  installed.

## Raw disk access needs root

Reading physical drives requires root or `CAP_SYS_RAWIO`. Run the shell with
`sudo` when you scan physical disks:

```bash
sudo byteback
```

Scanning disk *image files* needs no elevated rights. Run unprivileged
whenever you work with images — that is the safer habit.

## Check the download

Each Linux release lists SHA-256 checksums in `SHA256SUMS-linux.txt` (matching
`.github/workflows/release-linux.yml`; `--ignore-missing` skips files you did
not download):

```bash
sha256sum -c SHA256SUMS-linux.txt --ignore-missing
```

For the bootable Rescue ISO (`byteback-rescue-2.1.0-amd64.iso`), verify against
the rescue image checksum file `SHA256SUMS.txt` (produced by
`scripts/build-rescue-iso.sh`):

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## System dependencies

The portable tree and the `.deb` bundle the Qt 6.8.3 runtime; the only system
requirements are glibc, X11 (or XWayland), and Mesa. On a minimal system
install:

```bash
sudo apt install libgl1 libegl1 libxkbcommon0 libxcb-cursor0 libglib2.0-0 fontconfig
```

## byteback-agent (remote recovery)

`byteback-agent` is included in both packages. Run it on the PC whose drives
you want to recover, then connect from Byteback on another machine over the
LAN — see `byteback-agent --help`. The agent binds to `127.0.0.1` by default,
enforces a 128-bit minimum PSK over TLS 1.3 with bounded concurrency (max 8
sessions) and peer-IP authentication throttling, and is strictly read-only by
protocol (no write opcode exists).

## Rescue media

The rescue ISO (`byteback-rescue-2.1.0-amd64.iso`, verified with `SHA256SUMS.txt`)
boots a minimal Debian live system straight into Byteback with every block
device forced read-only by `udev` — write it to a USB stick with `dd` or any
image writer and boot the PC you want to recover from it.
