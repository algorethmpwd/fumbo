#!/bin/sh
# Fumbo Linux install (free, no root needed for user install).
# Usage: ./install-linux.sh [prefix]   default ~/.local
set -eu
PREFIX="${1:-$HOME/.local}"
mkdir -p "$PREFIX/bin" "$PREFIX/share/applications"
install -m 755 fumbo "$PREFIX/bin/fumbo"
install -m 755 fumbo-desktop "$PREFIX/bin/fumbo-desktop"
cat > "$PREFIX/share/applications/fumbo.desktop" <<DESKTOP
[Desktop Entry]
Name=Fumbo
Comment=Free intercepting proxy and web security toolkit
Exec=$PREFIX/bin/fumbo-desktop
Icon=fumbo
Terminal=false
Type=Application
Categories=Development;Security;Network;
DESKTOP
echo "Installed to $PREFIX/bin. Launch: fumbo-desktop (or Fumbo in your app menu)"
# .deb when dpkg-deb exists: ./install-linux.sh --deb
if [ "${1:-}" = "--deb" ] && command -v dpkg-deb >/dev/null; then
  rm -rf /tmp/fumbo-deb && mkdir -p /tmp/fumbo-deb/DEBIAN /tmp/fumbo-deb/usr/bin /tmp/fumbo-deb/usr/share/applications
  install -m 755 fumbo /tmp/fumbo-deb/usr/bin/fumbo
  install -m 755 fumbo-desktop /tmp/fumbo-deb/usr/bin/fumbo-desktop
  printf 'Package: fumbo\nVersion: 0.7.0\nSection: net\nPriority: optional\nArchitecture: amd64\nMaintainer: Fumbo\nDescription: Free Rust intercepting proxy and web security toolkit\n' > /tmp/fumbo-deb/DEBIAN/control
  dpkg-deb --build /tmp/fumbo-deb fumbo_0.7.0_amd64.deb
  echo "Built fumbo_0.7.0_amd64.deb (unsigned; verify SHA256SUMS)"
fi
