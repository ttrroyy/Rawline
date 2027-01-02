#!/usr/bin/env python3
"""Puts the newest DPI bypass strategies into the core: core/internal/dpi/assets/sources.zip.

The same data the apps fetch on "update": Flowseal's strategies, lists and fakes, ByeByeDPI's list, the names of Telegram's
WebSocket. Programs and scripts of those projects are never taken.
"""
import io
import pathlib
import tarfile
import urllib.request
import zipfile

FLOWSEAL = "https://codeload.github.com/Flowseal/zapret-discord-youtube/tar.gz/refs/heads/main"
SINGLE = {
    "byedpi.list": "https://raw.githubusercontent.com/romanvht/ByeByeDPI/master/app/src/main/assets/proxytest_strategies.list",
    "telegram.txt": "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt",
}


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def target(name):
    folder, _, base = name.rpartition("/")
    if not folder and base.startswith("general") and base.endswith(".bat"):
        return "strategies/" + base
    if folder == "lists" and base.endswith((".txt", ".txt.backup")):
        return "lists/" + base
    if folder == "bin" and base.endswith(".bin"):
        return "bin/" + base
    return {"lua/blobs.lua": "blobs.lua", ".service/version.txt": "version"}.get(name)


content = {name: fetch(url) for name, url in SINGLE.items()}
with tarfile.open(fileobj=io.BytesIO(fetch(FLOWSEAL)), mode="r:gz") as archive:
    for member in archive:
        name = target(member.name.partition("/")[2]) if member.isfile() else None
        if name:
            content[name] = archive.extractfile(member).read()
out = pathlib.Path(__file__).resolve().parent.parent / "core/internal/dpi/assets/sources.zip"
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for name in sorted(content):
        archive.writestr(zipfile.ZipInfo(name, (2027, 1, 1, 0, 0, 0)), content[name], zipfile.ZIP_DEFLATED, 9)
print(out, out.stat().st_size, "bytes,", len(content), "files, version", content["version"].decode().strip())
