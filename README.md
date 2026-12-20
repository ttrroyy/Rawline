<div align="center">

<img src="docs/screenshots/icon-tun.png" width="128" alt="Rawline">

# Rawline

**Клиент для Windows, Linux и macOS на ядрах sing-box и Xray**

![Windows](https://img.shields.io/badge/Windows-24292f?style=flat-square&logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iIzRDQzJGRiI+PHBhdGggZD0iTTAgMGgxMS40djExLjRIMHpNMTIuNiAwSDI0djExLjRIMTIuNnpNMCAxMi42aDExLjRWMjRIMHpNMTIuNiAxMi42SDI0VjI0SDEyLjZ6Ii8+PC9zdmc+)
![Linux](https://img.shields.io/badge/Linux-24292f?style=flat-square&logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PGVsbGlwc2UgY3g9IjEyIiBjeT0iMTMuNSIgcng9IjciIHJ5PSI5LjUiIGZpbGw9IiNkMGQ3ZGUiLz48ZWxsaXBzZSBjeD0iMTIiIGN5PSIxNS41IiByeD0iNC42IiByeT0iNi41IiBmaWxsPSIjZmZmZmZmIi8+PGNpcmNsZSBjeD0iMTAiIGN5PSI4IiByPSIxLjEiIGZpbGw9IiMyNDI5MmYiLz48Y2lyY2xlIGN4PSIxNCIgY3k9IjgiIHI9IjEuMSIgZmlsbD0iIzI0MjkyZiIvPjxwYXRoIGQ9Ik0xMC4yIDEwaDMuNkwxMiAxMi4yeiIgZmlsbD0iI0ZDQzYyNCIvPjxlbGxpcHNlIGN4PSI4LjMiIGN5PSIyMi4zIiByeD0iMy4zIiByeT0iMS41IiBmaWxsPSIjRkNDNjI0Ii8+PGVsbGlwc2UgY3g9IjE1LjciIGN5PSIyMi4zIiByeD0iMy4zIiByeT0iMS41IiBmaWxsPSIjRkNDNjI0Ii8+PC9zdmc+)
![macOS](https://img.shields.io/badge/macOS-24292f?style=flat-square&logo=apple&logoColor=white)
![Qt](https://img.shields.io/badge/Qt-24292f?style=flat-square&logo=qt&logoColor=41CD52&logoSize=auto)
![Go](https://img.shields.io/badge/Go-24292f?style=flat-square&logo=go&logoColor=00ADD8&logoSize=auto)
[![sing-box](https://img.shields.io/badge/sing--box-24292f?style=flat-square)](https://github.com/SagerNet/sing-box)
[![Xray](https://img.shields.io/badge/Xray-24292f?style=flat-square)](https://github.com/XTLS/Xray-core)
[![Telegram](https://img.shields.io/badge/Telegram-%40raw__comm-30363d?style=flat-square&logo=telegram&logoColor=26A5E4&labelColor=24292f)](https://t.me/raw_comm)

</div>

Помимо стандартных протоколов sing-box и Xray поддерживает MRTT, qWDTT, WDTT Plus, CSQTT 2.5.0 Legacy, FreeTurn, SSTP, olcRTC, OpenFlux, DNSTT, VayDNS, SlipStream, MasterDNS, CottenDNS, Soar, S3 Bypass и обфускацию WireGuard (wg-obfuscator, Phobos, wgobfs) - с подписками, тестом пинга и раздельной маршрутизацией.

<p align="center">
  <img src="docs/screenshots/screenshot-main.png" width="800" alt="Главное окно Rawline с профилями разных протоколов">
</p>

## Скачать

Свежая версия - в [Releases](https://github.com/ttrroyy/Rawline/releases/latest).

- Windows: установщик `windows-universal-installer.exe` или архивы `windows64`, `windows-arm64`, `windows32`. Для старых систем - `windowslegacy64`.
- Linux: пакеты `.deb`, `.rpm`, Arch (`.pkg.tar.zst`) и архивы `linux-amd64` / `linux-arm64`. Сборки `system-qt` используют Qt из системы.
- macOS: `macos-arm64`, `macos-amd64`, для старых версий - `macoslegacy-amd64`.

Клиент сам сообщает о новых версиях.

## Особенности

**Новые протоколы.** MRTT, qWDTT, WDTT Plus, CSQTT 2.5.0 Legacy, FreeTurn, olcRTC, OpenFlux, DNS-туннели и S3 Bypass запускаются через оригинальные клиенты этих проектов. Работают как обычные профили: с маршрутизацией, цепочками, TUN-режимом и тестом пинга. Тест пинга не рвёт текущее подключение.

**Привязка аккаунтов VK и MAX.** Звонки для MRTT, qWDTT, WDTT Plus и CSQTT можно получать автоматически из общей привязки qWDTT. CSQTT Auto JS также получает токен этой привязки без обязательного ручного ввода. В поле хешей можно вставить и сам хеш, и полную ссылку на звонок VK.

**Деплой сервера.** Сервер MRTT, qWDTT, WDTT Plus, CSQTT 2.5.0 Legacy или FreeTurn можно развернуть на VPS по SSH прямо из клиента и сразу получить ссылку на профиль - в том же формате, что и у оригинальных деплоев.

## Протоколы

| Тип | Протоколы |
|---|---|
| Стандартные | VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, SOCKS, HTTP(S), SSH |
| QUIC | Hysteria, Hysteria2, TUIC, MASQUE |
| VPN | WireGuard, AmneziaWG, OpenVPN, OpenConnect, SSTP |
| Другие прокси | ShadowTLS, NaïveProxy, AnyTLS, Mieru, Snell, Juicity, TrustTunnel |
| VK и WebRTC | MRTT, qWDTT, WDTT Plus, CSQTT 2.5.0 Legacy, FreeTurn, olcRTC, OpenFlux |
| DNS-туннели | DNSTT, VayDNS, SlipStream, MasterDNS (и StormDNS), CottenDNS, Soar |
| Обфускация WireGuard | wg-obfuscator (маскировка STUN и MEDIA под видеозвонок), Phobos (STUN, MEDIA, TLS, режим SOCKS5), wgobfs |
| S3-хранилище | S3 Bypass |

Также поддерживаются пользовательские outbound, полные конфиги sing-box и Xray, цепочки прокси и дополнительные ядра.

## Как добавить профиль

Меню «+» в главном окне: из буфера обмена, по QR-коду с экрана или с картинки, из файла, по ссылке на подписку или вручную. Понимает ссылки всех перечисленных протоколов - в том числе `mrtt://`, `freeturn://`, `qwdtt://`, `csqtt://`, `olcrtc://`, `openflux://`, `dnst://`, `slipnet://`, `masterdns://`, `stormdns://`, `cottendns://`, `soar://` и `phobos://`, - а также JSON-конфиги sing-box и Xray (S3 Bypass импортируется из Xray-конфига с outbound `fedarisha`). Из файла также добавляются конфиги MasterDnsVPN (`client_config.toml`), профили WhiteDNS и конфиги Phobos. Обфускатор WireGuard и ключ Phobos задаются и вручную, в редакторе профиля.

## Сборка

Релизы собирает CI: [`.github/workflows/build.yml`](.github/workflows/build.yml). Нативные клиенты протоколов собираются из закреплённых коммитов оригинальных репозиториев; ревизии и контрольные суммы записаны в [`transport-sources.lock.json`](transport-sources.lock.json), а `script/fetch_pinned_source.py` скачивает и проверяет исходники перед сборкой.

## Лицензия

[GPL-3.0](LICENSE). У клиентов сторонних протоколов свои лицензии - они лежат в сборке рядом с бинарниками.

## Благодарности

- Ядра: [SagerNet/sing-box](https://github.com/SagerNet/sing-box), [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
- Основа клиента: [Throne](https://github.com/throneproj/Throne), [NekoRay](https://github.com/MatsuriDayo/nekoray)
- VK и WebRTC: [MRTT](https://github.com/ttrroyy/mrtt), [free-turn-proxy](https://github.com/hackdiaz-dev/free-turn-proxy), [proxy-turn-vk-android](https://github.com/SpaceNeuroX/proxy-turn-vk-android), [CSQTT 2.5.0 Legacy](https://github.com/ttrroyy/MRTT/releases/tag/v2.5.0-legacy), [WDTT Plus](https://github.com/Ivan4537/WDTT-Plus), [olcRTC](https://github.com/openlibrecommunity/olcrtc), [OpenFlux](https://github.com/p1neappleXpress/OpenFlux)
- DNS-туннели: [dnstt](https://www.bamsoftware.com/software/dnstt/), [VayDNS](https://github.com/net2share/vaydns), [slipstream-rust](https://github.com/Mygod/slipstream-rust), [MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN), [CottenDNS](https://github.com/TaJirax/cottenDNS), [Soar](https://github.com/getlantern/soar), [dnst-url-spec](https://github.com/net2share/dnst-url-spec), [SlipNet](https://github.com/anonvector/SlipNet), [WhiteDNS](https://github.com/WhiteDNS/WhiteDNS-Android)
- S3 Bypass и TrustTunnel: [s3-bypass](https://github.com/SpaceNeuroX/s3-bypass), [Xray-core-fedarisha](https://github.com/Fedarisha/Xray-core-fedarisha), [sing-trusttunnel](https://github.com/xchacha20-poly1305/sing-trusttunnel), [TrustTunnelClient](https://github.com/TrustTunnel/TrustTunnelClient)
- SSTP: [SwiftSSTP](https://github.com/alichdrdzn/swiftsstp)
- Обфускация WireGuard: [wg-obfuscator](https://github.com/ClusterM/wg-obfuscator), [Phobos](https://github.com/Ground-Zerro/Phobos), [xt_wgobfs](https://github.com/infinet/xt_wgobfs), [rs-wgobfs](https://github.com/infinet/rs-wgobfs)
- Прочее: [routeprofiles](https://github.com/throneproj/routeprofiles), [sing-box-dashboard](https://github.com/SagerNet/sing-box-dashboard)

Версия для Android - [RawlineMobile](https://github.com/ttrroyy/RawlineMobile).

## Обсуждение и поддержка

[Группа в Telegram](https://t.me/raw_comm)

Понравилось - ставь ⭐ репозиторию: это помогает другим найти проект.
