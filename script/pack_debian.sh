#!/bin/bash
set -e

VERSION="$1"
ARCH="$2"
SUFFIX=""
[[ $3 == "systemqt" ]] && SUFFIX="-system-qt"

# Private staging dir so pack_release.sh can build every package concurrently.
PKG=$(mktemp -d)
trap 'rm -rf "$PKG"' EXIT
chmod 0755 "$PKG"

mkdir -p "$PKG/DEBIAN" "$PKG/opt"
cp -r "linux-$ARCH$SUFFIX" "$PKG/opt/Rawline"
rm -f "$PKG/opt/Rawline/Rawline.debug"

# The headless service (docs and script/ci/e2e/linux_packages.sh): installed disabled, its environment a conffile.
DIST="${ROOT:-$(cd "$(dirname "$0")/.." && pwd)}/dist/linux"
install -Dm0644 "$DIST/rawline.service" "$PKG/usr/lib/systemd/system/rawline.service"
install -Dm0644 "$DIST/rawline.env" "$PKG/etc/rawline/rawline.env"
echo /etc/rawline/rawline.env >"$PKG/DEBIAN/conffiles"

# basic
cat >"$PKG/DEBIAN/control" <<-EOF
Package: rawline
Version: $VERSION
Conflicts: qthrone
Replaces: qthrone
Architecture: $ARCH
Maintainer: Rawline maintainers
Depends: desktop-file-utils$([[ $3 == "systemqt" ]] && echo ", libqt6core6, libqt6gui6, libqt6network6, libqt6widgets6, qt6-qpa-plugins, qt6-wayland, qt6-gtk-platformtheme, qt6-xdgdesktopportal-platformtheme, libxcb-cursor0, fonts-noto-color-emoji")
Description: Qt based cross-platform GUI proxy configuration manager (backend: sing-box)
EOF

cat >"$PKG/DEBIAN/postinst" <<-EOF
cat >/usr/share/applications/Rawline.desktop<<-END
[Desktop Entry]
Name=Rawline
Comment=Qt based cross-platform GUI proxy configuration manager (backend: sing-box)
Exec=sh -c "PATH=/opt/Rawline:\$PATH /opt/Rawline/Rawline -appdata"
Icon=/opt/Rawline/Rawline.png
Terminal=false
Type=Application
Categories=Network;Application;
END

update-desktop-database
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  # An upgrade restarts a running service on the new binaries; a disabled one stays off.
  systemctl try-restart rawline.service >/dev/null 2>&1 || true
fi
EOF

cat >"$PKG/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl disable --now rawline.service >/dev/null 2>&1 || true
fi
EOF

cat >"$PKG/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
case "$1" in
  remove|purge)
    rm -f /usr/share/applications/Rawline.desktop
    if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database || true; fi
    if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
    ;;
esac
# dpkg removes the conffile on purge; the directory goes with it.
if [ "$1" = purge ]; then rm -rf /etc/rawline; fi
EOF

chmod 0755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/prerm" "$PKG/DEBIAN/postrm"

# desktop && PATH

dpkg-deb --root-owner-group --build "$PKG" "Rawline-$VERSION-debian-$ARCH$SUFFIX.deb"
