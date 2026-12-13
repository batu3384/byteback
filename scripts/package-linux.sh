#!/usr/bin/env bash
# package-linux.sh — stage the Linux byteback-shell into dist/ as a portable
# AppDir, an .AppImage (when appimagetool is available) and a .deb package.
# Phase 5A. Must run after `cmake --build shell/build`.
set -euo pipefail

VERSION=""
QT_BIN=""
while (($#)); do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --qt-bin)  QT_BIN="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$VERSION" ]] || { echo "--version is required" >&2; exit 2; }

EXE=""
for cand in shell/build/byteback-shell shell/build/Release/byteback-shell; do
  [[ -x "$cand" ]] && EXE="$cand" && break
done
[[ -n "$EXE" ]] || { echo "byteback-shell binary not found — build the shell first" >&2; exit 1; }

STAGE="dist/byteback-${VERSION}-linux-amd64"
rm -rf "$STAGE"
mkdir -p "$STAGE" dist

cp "$EXE" "$STAGE/byteback-shell"
# Signature database: the shell resolves resources/ next to the binary and
# refuses to scan without it.
for cand in "$(dirname "$EXE")/resources" shell/build/resources shell/build/Release/resources; do
  [[ -d "$cand" ]] && cp -a "$cand" "$STAGE/resources" && break
done
[[ -d "$STAGE/resources" ]] || { echo "signature resources not found next to the binary" >&2; exit 1; }
# Agent ships alongside — the whole point of the LAN feature is running it on
# the remote PC.
for cand in shell/build/engine-build/byteback-agent shell/build/byteback-agent engine/build/byteback-agent; do
  [[ -x "$cand" ]] && cp "$cand" "$STAGE/byteback-agent" && break
done

# Qt runtime: linuxdeployqt is the canonical answer but is unreliable on
# modern Qt6; copy the libraries the binary actually links against plus the
# QML imports the shell needs. LD_LIBRARY_PATH wrapping happens in the
# launcher script.
LIBDIR="$STAGE/lib"
mkdir -p "$LIBDIR" "$STAGE/plugins" "$STAGE/qml"
if [[ -n "$QT_BIN" && -d "$QT_BIN/../lib" ]]; then
  QT_LIB="$QT_BIN/../lib"
  QT_QML="$QT_BIN/../qml"
  QT_PLUGINS="$QT_BIN/../plugins"
  # Compiler runtimes: a binary built on a newer distro (CI ubuntu) needs a
  # newer libstdc++ than bookworm-era systems ship. Bundling them is what
  # makes the portable tree work there — glibc itself stays a system
  # requirement (its symbol floor is low for C++17).
  CXXRT="$(gcc -print-file-name=libstdc++.so.6 2>/dev/null || true)"
  GCCRT="$(gcc -print-file-name=libgcc_s.so.1 2>/dev/null || true)"
  [[ -f "$CXXRT" ]] && cp -L "$CXXRT" "$LIBDIR/" 2>/dev/null || true
  [[ -f "$GCCRT" ]] && cp -L "$GCCRT" "$LIBDIR/" 2>/dev/null || true
  # Core Qt6 shared libraries the shell links (copy what exists — modules
  # vary by Qt packaging).
  # libQt6XcbQpa is mandatory since Qt 6.5 — libqxcb.so links it, and the
  # kiosk dies at startup without it. libQt6DBus is xcb's runtime companion
  # for session integration.
  for lib in libQt6Core libQt6Gui libQt6Quick libQt6QuickControls2 libQt6Qml \
             libQt6QmlModels libQt6QmlMeta libQt6QmlWorkerScript \
             libQt6Network libQt6Concurrent libQt6Pdf \
             libQt6Svg libQt6OpenGL libQt6QuickLayouts libQt6QuickTemplates2 \
             libQt6QuickControls2Impl libQt6QuickControls2Basic \
             libQt6QuickControls2BasicStyleImpl libQt6QuickControls2Fusion \
             libQt6QuickControls2FusionStyleImpl \
             libQt6QuickControls2FluentWinUI3StyleImpl libQt6QuickDialogs2 \
             libQt6QuickDialogs2QuickImpl libQt6QuickDialogs2Utils \
             libQt6QuickShapes libQt6QuickEffects \
             libQt6XcbQpa libQt6DBus libQt6Widgets \
             libQt6LabsFolderListModel libicui18n libicuuc libicudata; do
    for f in "$QT_LIB/${lib}".so*; do
      [[ -e "$f" ]] && cp -L "$f" "$LIBDIR/" 2>/dev/null || true
    done
  done
  cp -a "$QT_PLUGINS/platforms" "$STAGE/plugins/" 2>/dev/null || true
  cp -a "$QT_PLUGINS/xcbglintegrations" "$STAGE/plugins/" 2>/dev/null || true
  cp -a "$QT_PLUGINS/imageformats" "$STAGE/plugins/" 2>/dev/null || true
  cp -a "$QT_PLUGINS/iconengines" "$STAGE/plugins/" 2>/dev/null || true
  # QML modules the shell imports.
  for mod in QtQuick QtQuick/Controls QtQuick/Layouts QtQuick/Dialogs QtQml Qt; do
    [[ -d "$QT_QML/$mod" ]] && mkdir -p "$STAGE/qml/$(dirname "$mod")" 2>/dev/null && cp -a "$QT_QML/$mod" "$STAGE/qml/$(dirname "$mod")/" 2>/dev/null || true
  done
fi

# Launcher: the binary name itself is a script trampoline in the portable
# folder so users can run either.
mv "$STAGE/byteback-shell" "$STAGE/byteback-shell.bin"
cat > "$STAGE/byteback-shell" <<'EOF'
#!/bin/sh
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export LD_LIBRARY_PATH="$here/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export QT_PLUGIN_PATH="$here/plugins"
export QML2_IMPORT_PATH="$here/qml"
exec "$here/byteback-shell.bin" "$@"
EOF
chmod +x "$STAGE/byteback-shell"

# --- .deb package ----------------------------------------------------------
DEBROOT="dist/debroot"
rm -rf "$DEBROOT"
mkdir -p "$DEBROOT/opt/byteback" "$DEBROOT/usr/bin" "$DEBROOT/usr/share/applications" \
         "$DEBROOT/usr/share/icons/hicolor/256x256/apps" "$DEBROOT/DEBIAN"
cp -a "$STAGE/." "$DEBROOT/opt/byteback/"
ln -sf /opt/byteback/byteback-shell "$DEBROOT/usr/bin/byteback"
ln -sf /opt/byteback/byteback-agent "$DEBROOT/usr/bin/byteback-agent" 2>/dev/null || true
cat > "$DEBROOT/DEBIAN/control" <<EOF
Package: byteback
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Byteback
Description: Recover deleted files and lost partitions safely
 Byteback scans drives, disk images and RAIDs read-only and recovers
 files to a safe destination. The byteback-agent command serves a PC's
 drives to a Byteback scan over the LAN (read-only, TLS 1.3).
EOF
cat > "$DEBROOT/usr/share/applications/byteback.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Byteback
Comment=Recover deleted files and lost partitions
Exec=byteback
Icon=byteback
Categories=Utility;System;
Terminal=false
EOF
dpkg-deb --build "$DEBROOT" "dist/byteback-${VERSION}-linux-amd64.deb" 2>/dev/null || \
  echo "warning: dpkg-deb unavailable or failed — skipping .deb" >&2

# --- .AppImage (best effort) ------------------------------------------------
if command -v appimagetool >/dev/null 2>&1; then
  APPDIR="dist/appdir"
  rm -rf "$APPDIR"
  mkdir -p "$APPDIR/usr/bin"
  cp -a "$STAGE/." "$APPDIR/usr/bin/"
  cp "$DEBROOT/usr/share/applications/byteback.desktop" "$APPDIR/"
  cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec "$here/usr/bin/byteback-shell" "$@"
EOF
  chmod +x "$APPDIR/AppRun"
  appimagetool "$APPDIR" "dist/byteback-${VERSION}-linux-amd64.AppImage" || \
    echo "warning: appimagetool failed — skipping .AppImage" >&2
else
  echo "note: appimagetool not on PATH — portable folder + .deb only" >&2
fi

echo "package-linux: staged in $STAGE"
ls -la dist/ | grep -i byteback || true
