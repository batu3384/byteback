#!/usr/bin/env bash
# build-rescue-iso.sh — reproducible Byteback bootable rescue ISO (Phase 5D).
#
# Debian Live (bookworm) minimal image that boots straight into byteback-shell
# in kiosk mode. The forensic invariant: the OS never mounts evidence media —
# read-only udev rule forces every block device ro, and no automounter exists.
#
# Prerequisites (debian/ubuntu host or CI runner):
#   apt-get install live-build xorriso isolinux syslinux-common grub-efi-amd64-bin mtools dosfstools
# Plus a prebuilt Linux byteback-shell tree (engine static lib + Qt6 runtime):
#   either pass --shell-root <dir> containing bin/byteback-shell and the Qt6
#   runtime it links against, or let the script invoke the in-repo build
#   (requires Qt6 dev packages on the host).
#
# Output: out/byteback-rescue-<version>-amd64.iso + SHA256SUMS.txt
# Reproducibility: bookworm package set is pinned by live-build to the dated
# snapshot mirror when BYTEBACK_SNAPSHOT is set (default: snapshot.debian.org
# timestamp of SOURCE_DATE_EPOCH, or the latest snapshot when unset).
set -euo pipefail

VERSION="${BYTEBACK_VERSION:-2.1.0}"
ARCH="amd64"
WORK="$(pwd)/out/rescue-build"
OUT="$(pwd)/out"
SHELL_ROOT=""
DEBIAN_MIRROR="http://deb.debian.org/debian"

while (($#)); do
  case "$1" in
    --shell-root) SHELL_ROOT="$2"; shift 2 ;;
    --version)    VERSION="$2"; shift 2 ;;
    --workdir)    WORK="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

# Pin the package set to a snapshot mirror for reproducibility. When
# SOURCE_DATE_EPOCH is exported (CI sets it from the commit date) use the
# closest snapshot; otherwise use the rolling release — output then varies
# with the mirror, which is expected and documented.
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  SNAP_DATE="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y%m%dT000000Z 2>/dev/null || true)"
  if [[ -n "${SNAP_DATE}" ]]; then
    DEBIAN_MIRROR="https://snapshot.debian.org/archive/debian/${SNAP_DATE}"
  fi
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing tool: $1" >&2; exit 1; }; }
PATH="$PATH:/sbin:/usr/sbin"
need lb
need xorriso
need mformat
need mkfs.vfat

# --shell-root is usually passed relative; the build cd's into $WORK below,
# so resolve it to an absolute path first.
if [[ -n "$SHELL_ROOT" ]]; then
  SHELL_ROOT="$(cd "$SHELL_ROOT" && pwd)" || { echo "--shell-root not found" >&2; exit 1; }
fi

echo "rescue-iso: version=$VERSION mirror=$DEBIAN_MIRROR"
rm -rf "$WORK"
mkdir -p "$WORK/config/includes.chroot/opt/byteback" \
         "$WORK/config/includes.chroot/etc/udev/rules.d" \
         "$WORK/config/includes.chroot/etc/xdg/autostart" \
         "$OUT"
cd "$WORK"

# --- payload: byteback-shell + Qt runtime --------------------------------
if [[ -n "$SHELL_ROOT" ]]; then
  cp -a "$SHELL_ROOT/." "config/includes.chroot/opt/byteback/"
else
  echo "rescue-iso: --shell-root is required" >&2
  echo "hint: build the shell for linux, stage bin/byteback-shell plus its Qt6" >&2
  echo "      runtime into a directory, then pass --shell-root <staging dir>" >&2
  exit 1
fi
[[ -x config/includes.chroot/opt/byteback/byteback-shell ]] || {
  echo "rescue-iso: opt/byteback/byteback-shell missing or not executable" >&2
  exit 1
}

# --- forensic invariant: everything block-shaped is read-only ------------
# No udisks/automount exists in the image at all; this rule is the second
# line of defence so even a manual mount attempt starts read-only.
cat > config/includes.chroot/etc/udev/rules.d/90-byteback-readonly.rules <<'EOF'
# Byteback rescue media: never write to evidence. Every block device is
# forced read-only as soon as it appears.
ACTION=="add", SUBSYSTEM=="block", ENV{UDEV_DISABLE_PERSISTENT_STORAGE}="1", \
  RUN+="/sbin/blockdev --setro %E{DEVNAME}"
EOF

# Recovery destination escape hatch: the analyst marks exactly one disk
# writable, everything else stays read-only.
mkdir -p config/includes.chroot/usr/local/bin
cat > config/includes.chroot/usr/local/bin/byteback-allow-destination <<'EOF'
#!/bin/sh
# Usage: sudo byteback-allow-destination /dev/sdX
# Lifts the read-only enforcement from ONE destination disk. Evidence
# protection is byteback's own guard; this only re-enables writes to the
# disk the analyst explicitly chose as the recovery target.
[ -b "$1" ] || { echo "usage: byteback-allow-destination /dev/sdX" >&2; exit 2; }
exec /sbin/blockdev --setrw "$1"
EOF
chmod +x config/includes.chroot/usr/local/bin/byteback-allow-destination

# --- kiosk permissions: raw disk read access + narrowly scoped sudoers ----
# Grant the live `user` membership in the `disk` group (for raw block-device
# read access while 90-byteback-readonly.rules keeps every evidence disk ro
# at the kernel level). Configure both live-config's default groups and a
# boot-time live-config hook + chroot hook so `disk` membership is guaranteed.
mkdir -p config/includes.chroot/etc/live/config.conf.d \
         config/includes.chroot/usr/lib/live/config \
         config/includes.chroot/etc/sudoers.d \
         config/hooks/live
cat > config/includes.chroot/etc/live/config.conf.d/10-byteback-user.conf <<'EOF'
LIVE_USER_DEFAULT_GROUPS="audio cdrom dip floppy video plugdev netdev powerdev scanner bluetooth disk"
EOF

cat > config/includes.chroot/usr/lib/live/config/9990-byteback-disk-group <<'EOF'
#!/bin/sh
set -e
if id -u user >/dev/null 2>&1; then
    usermod -aG disk user
fi
mkdir -p /var/lib/live/config
touch /var/lib/live/config/byteback-disk-group
EOF
chmod 0755 config/includes.chroot/usr/lib/live/config/9990-byteback-disk-group

cat > config/includes.chroot/etc/sudoers.d/byteback-kiosk <<'EOF'
# Byteback rescue kiosk: narrowly scoped privileges for raw disk access,
# SMART queries, and explicit recovery-destination unlock. Evidence devices
# remain kernel read-only via /etc/udev/rules.d/90-byteback-readonly.rules.
Defaults:user !requiretty
Defaults:user env_keep += "DISPLAY XAUTHORITY QT_QUICK_BACKEND LIBGL_ALWAYS_SOFTWARE"
user ALL=(root) NOPASSWD: /opt/byteback/byteback-shell, /usr/local/bin/byteback-allow-destination, /usr/sbin/smartctl
EOF
chmod 0440 config/includes.chroot/etc/sudoers.d/byteback-kiosk

cat > config/hooks/live/0090-byteback-permissions.hook.chroot <<'EOF'
#!/bin/sh
set -e
if [ -f /etc/sudoers.d/byteback-kiosk ]; then
    chown root:root /etc/sudoers.d/byteback-kiosk
    chmod 0440 /etc/sudoers.d/byteback-kiosk
    visudo -cf /etc/sudoers.d/byteback-kiosk
fi
if id -u user >/dev/null 2>&1; then
    usermod -aG disk user
fi
EOF
chmod 0755 config/hooks/live/0090-byteback-permissions.hook.chroot

# --- kiosk: autologin + shell straight into byteback-shell ---------------
mkdir -p config/includes.chroot/etc/systemd/system/getty@tty1.service.d
cat > config/includes.chroot/etc/systemd/system/getty@tty1.service.d/autologin.conf <<'EOF'
[Service]
ExecStart=
# tty1 autologin can beat the boot-marker service's chmod; make serial
# writable before the login shell redirects the X chain there.
ExecStartPre=-/bin/chmod 666 /dev/ttyS0
# live-boot's default user is `user` — the autologin must match or the kiosk
# chain silently never starts.
ExecStart=-/sbin/agetty --autologin user --noclear %I $TERM
EOF

# Rootless X on a minimal image: the stock wrapper refuses non-root users
# without an active logind seat, which the live autologin does not always
# provide early enough. `anybody` is safe here — the image is console-only
# single-user kiosk media with no remote attack surface.
mkdir -p config/includes.chroot/etc/X11
cat > config/includes.chroot/etc/X11/Xwrapper.config <<'EOF'
allowed_users=anybody
needs_root_rights=yes
EOF

mkdir -p config/includes.chroot/etc/skel/.config/openbox
cat > config/includes.chroot/etc/skel/.xsession <<'EOF'
#!/bin/sh
# Kiosk: openbox keeps the window manager chrome minimal; byteback-shell owns
# the full screen. sshd is absent — this media is console-only by design.
echo BYTEBACK_XSESSION_RAN > /dev/ttyS0 2>/dev/null || true
echo BYTEBACK_X_STARTED > /dev/ttyS0 2>/dev/null || true
# Rescue targets often lack a usable GL driver; use Qt raster and Mesa swrast.
export QT_QUICK_BACKEND=software
export LIBGL_ALWAYS_SOFTWARE=1
openbox-session &
echo BYTEBACK_OPENBOX_STARTED > /dev/ttyS0 2>/dev/null || true
/opt/byteback/byteback-shell -platform xcb >/dev/ttyS0 2>&1 &
SHELL_PID=$!
echo BYTEBACK_SHELL_STARTED > /dev/ttyS0 2>/dev/null || true
# Kiosk-alive marker for the QEMU gate: the shell surviving 30s past startup
# means the bundled Qt runtime resolved and cold-start renderer failures had time to surface.
( sleep 30
  if kill -0 "$SHELL_PID" 2>/dev/null; then
      echo BYTEBACK_KIOSK_OK > /dev/ttyS0 2>/dev/null || true
  fi ) &
wait "$SHELL_PID"
EOF
chmod +x config/includes.chroot/etc/skel/.xsession

# Nothing else starts X in this minimal image — chain startx off the tty1
# autologin shell. The .xsession above owns the kiosk from there.
cat > config/includes.chroot/etc/skel/.profile <<'EOF'
if [ -z "$DISPLAY" ] && [ "$(tty)" = "/dev/tty1" ]; then
    echo BYTEBACK_PROFILE_RAN > /dev/ttyS0 2>/dev/null || true
    # Never let a serial permission race kill the kiosk; fall back to an
    # undiagnosed startx rather than no startx at all.
    if [ -w /dev/ttyS0 ]; then
        exec startx >/dev/ttyS0 2>&1
    fi
    exec startx
fi
EOF

# Serial-console marker for the automated QEMU boot gate: once multi-user is
# up, announce on ttyS0 so CI can prove the image booted end-to-end.
mkdir -p config/includes.chroot/etc/systemd/system/multi-user.target.wants
cat > config/includes.chroot/etc/systemd/system/byteback-boot-marker.service <<'EOF'
[Unit]
Description=Byteback boot marker (serial console)
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo BYTEBACK_BOOT_OK > /dev/ttyS0; chmod 666 /dev/ttyS0'

[Install]
WantedBy=multi-user.target
EOF
ln -sf ../byteback-boot-marker.service   config/includes.chroot/etc/systemd/system/multi-user.target.wants/byteback-boot-marker.service

# --- package set ----------------------------------------------------------
mkdir -p config/package-lists
cat > config/package-lists/byteback.list.chroot <<'EOF'
xserver-xorg-core
xserver-xorg-legacy
xserver-xorg-video-fbdev
xserver-xorg-video-vesa
xserver-xorg-input-libinput
xinit
xauth
x11-utils
openbox
dbus-x11
user-setup
libgl1
libopengl0
libgl1-mesa-dri
libegl1
libxkbcommon0
libxkbcommon-x11-0
libxcb-cursor0
libxcb-icccm4
libxcb-image0
libxcb-keysyms1
libxcb-randr0
libxcb-render-util0
libxcb-shape0
libxcb-sync1
libxcb-xfixes0
libxcb-xinerama0
libxcb-xkb1
fonts-dejavu-core
smartmontools
isolinux
syslinux
syslinux-common
grub-efi-amd64-bin
mtools
dosfstools
sudo
EOF

# --- live-build configuration --------------------------------------------
# live-build's stock isolinux.cfg uses timeout 0: the vesamenu splash waits
# for a key forever, so non-interactive QEMU never reaches the kernel. Overlay
# only this file; binary_syslinux copies the stock theme first, then this.
# serial must be first for the bootloader itself to mirror output to ttyS0.
mkdir -p config/bootloaders/isolinux
cat > config/bootloaders/isolinux/isolinux.cfg <<'EOF'
serial 0 115200
include menu.cfg
default vesamenu.c32
prompt 0
timeout 50
EOF

# UEFI (grub-efi) shares live-build's grub-pc template via binary_grub_cfg.
# Copy the stock template and configure a 5-second auto-boot timeout plus
# conditional serial mirror so QEMU (BIOS & UEFI) and real hardware both boot
# non-interactively.
if [[ -d /usr/share/live/build/bootloaders/grub-pc ]]; then
  mkdir -p config/bootloaders/grub-pc
  cp -a /usr/share/live/build/bootloaders/grub-pc/. config/bootloaders/grub-pc/
  cat >> config/bootloaders/grub-pc/config.cfg <<'EOF'

# Byteback rescue media: non-interactive 5-second auto-boot with serial console mirror.
if serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1; then
  terminal_input --append serial
  terminal_output --append serial
fi
set default=0
set timeout=5
EOF
fi

# Requires debian's live-build (>= 20230502); ubuntu's 3.0~a57 fork predates
# bookworm (wrong security suite names, no --bootloaders). Hybrid BIOS+UEFI
# (syslinux + grub-efi) supports both legacy BIOS and modern UEFI systems.
# live-config's xinit component otherwise installs a profile.d startx loop
# that runs before ~/.profile; the kiosk .profile owns startx instead.
lb config \
  --distribution bookworm \
  --architectures "$ARCH" \
  --binary-images iso-hybrid \
  --bootloaders "syslinux,grub-efi" \
  --debian-installer none \
  --mirror-bootstrap "$DEBIAN_MIRROR" \
  --mirror-binary "$DEBIAN_MIRROR" \
  --keyring-packages "debian-archive-keyring" \
  --archive-areas "main contrib non-free-firmware" \
  --linux-flavours amd64 \
  --iso-application "Byteback Rescue $VERSION" \
  --iso-preparer "byteback build-rescue-iso.sh" \
  --bootappend-live "boot=live components console=ttyS0 nox11autologin byteback.kiosk=1" \
  --apt-recommends false \
  --firmware-binary false \
  --firmware-chroot false

echo "rescue-iso: building (this downloads the bookworm package set once)"
lb build

ISO="byteback-rescue-${VERSION}-${ARCH}.iso"
if [[ -f live-image-amd64.hybrid.iso ]]; then
  mv live-image-amd64.hybrid.iso "$OUT/$ISO"
elif [[ -f binary.hybrid.iso ]]; then
  mv binary.hybrid.iso "$OUT/$ISO"
else
  echo "rescue-iso: no iso produced" >&2
  exit 1
fi
cd "$OUT"
sha256sum "$ISO" > SHA256SUMS.txt
echo "rescue-iso: $OUT/$ISO"
echo "rescue-iso: hashes in $OUT/SHA256SUMS.txt"
echo "rescue-iso: boot test: qemu-system-x86_64 -m 2048 -cdrom $OUT/$ISO -serial stdio"
