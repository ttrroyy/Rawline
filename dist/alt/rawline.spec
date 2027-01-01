Name: rawline
Version: @VERSION@
Release: @RELEASE@

Summary: Cross-platform graphical proxy manager powered by sing-box
License: GPL-3.0-or-later
Group: Networking/Other
Url: https://github.com/ttrroyy/Rawline

Obsoletes: qthrone
Conflicts: qthrone

Source0: @ARCHIVE@
Source1: rawline
Source2: Rawline.desktop
Source3: rawline.service
Source4: rawline-user.service
Source5: rawline.env
Source6: caps.conf

AutoReqProv: no
%brp_strip_none %_libexecdir/%name/*
%set_verify_elf_method skip
%define __find_debuginfo_files %nil

Requires: zlib
Requires: libssl3
Requires: libstdc++6
Requires: libdbus
Requires: fontconfig
Requires: libfreetype
Requires: libGL
Requires: libEGL
Requires: libOpenGL
Requires: libxkbcommon-x11
Requires: libICE
Requires: libSM
Requires: libXrender
Requires: libxcbutil-image
Requires: libxcbutil-keysyms
Requires: libxcbutil-icccm
Requires: libxcb-render-util
Requires: libwayland-client
Requires: libgtk+3
Requires: icon-theme-hicolor
Requires: desktop-file-utils
Requires: polkit
Requires: libcap-utils

%description
Cross-platform graphical proxy configuration manager powered by sing-box.

%prep
%setup -T -c -n %name-%version
unzip -q "%SOURCE0"

%install
install -d "%buildroot%_libexecdir/%name"
cp -a Rawline/. "%buildroot%_libexecdir/%name/"

# The release omits the library for obsolete wl_shell; modern Wayland uses xdg-shell.
rm -f "%buildroot%_libexecdir/%name/usr/plugins/wayland-shell-integration/libwl-shell-plugin.so"
rm -f "%buildroot%_libexecdir/%name/Rawline.debug"

for binary in \
    Rawline RawlineCore RawlineUpdater qwdtt freeturn-client olcrtc \
    openflux openfluxkey csqtt-transport csqttr-transport csqttr3-transport csqtt26-transport csqtt-compat \
    mrtt-transport mdtt-client dnstun masterdns cottendns soar s3bypass \
    slipstream-client aivpn-client wdttplus-client sstp-client; do
    if [ -f "%buildroot%_libexecdir/%name/$binary" ]; then
        chmod 755 "%buildroot%_libexecdir/%name/$binary"
    fi
done

install -Dm755 "%SOURCE1" "%buildroot%_bindir/%name"
install -Dm644 "%SOURCE2" "%buildroot%_desktopdir/Rawline.desktop"
install -Dm644 Rawline/Rawline.png "%buildroot%_iconsdir/hicolor/192x192/apps/%name.png"

install -Dm644 "%SOURCE3" "%buildroot%_unitdir/%name.service"
install -Dm644 "%SOURCE4" "%buildroot%_userunitdir/%name.service"
sed -i 's|/opt/Rawline/Rawline|%_libexecdir/%name/Rawline|g' \
    "%buildroot%_unitdir/%name.service" \
    "%buildroot%_userunitdir/%name.service"
install -Dm644 "%SOURCE5" "%buildroot%_sysconfdir/%name/rawline.env"
install -Dm644 "%SOURCE6" caps.conf

%files
%doc caps.conf
%_bindir/%name
%_libexecdir/%name/
%_desktopdir/Rawline.desktop
%_iconsdir/hicolor/192x192/apps/%name.png
%_unitdir/%name.service
%_userunitdir/%name.service
%dir %_sysconfdir/%name
%config(noreplace) %_sysconfdir/%name/rawline.env

%changelog
* @CHANGELOG_DATE@ Rawline maintainers <maintainers@rawline.local> @VERSION@-@RELEASE@
- Automated ALT Linux package for release @TAG@.
