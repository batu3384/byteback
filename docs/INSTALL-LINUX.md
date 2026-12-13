# Installing Byteback on Linux

Byteback runs on 64-bit Linux with a glibc-based distribution (Debian 12+,
Ubuntu 22.04+, Fedora 38+ and similar). Each release offers two downloads:

- `byteback-<version>-linux-amd64.deb` — system-wide package. Installs into
  `/opt/byteback` with a `byteback` command on the PATH.
- `byteback-<version>-linux-amd64/` portable tree (inside the release
  archive) — extract anywhere and run `./byteback-shell`. Nothing is
  installed.

## Raw disk access needs root

Reading physical drives requires root or `CAP_SYS_RAWIO`. Run the shell with
sudo when you scan physical disks:

```
sudo byteback
```

Scanning disk *image files* needs no elevated rights. Run unprivileged
whenever you work with images — that is the safer habit.

## Check the download

Each release lists SHA-256 checksums for every platform in `SHA256SUMS-merged.txt`
(the file covers all assets; `--ignore-missing` skips the ones you did not download):

```
sha256sum -c SHA256SUMS-merged.txt --ignore-missing
```

## Smartcard of dependencies

The portable tree and the .deb bundle the Qt runtime; the only system
requirements are glibc, X11 (or XWayland) and mesa. On a minimal system
install:

```
sudo apt install libgl1 libegl1 libxkbcommon0 libxcb-cursor0 libglib2.0-0 fontconfig
```

## byteback-agent (remote recovery)

`byteback-agent` is included in both packages. Run it on the PC whose drives
you want to recover, then connect from Byteback on another machine over the
LAN — see `byteback-agent --help`. The agent is read-only by protocol; it
cannot write to the drives it serves.

## Rescue media

The rescue ISO (`byteback-rescue-<version>-amd64.iso`) boots a minimal Debian
live system straight into Byteback — write it to a USB stick with `dd` or any
image writer and boot the PC you want to recover from it.
