"""A few paused downloads must not stop a whole tunnel.

What a paused download holds counts against the window all streams of a connection share. With 6-8 MB for a stream
and 15-20 MB for the connection, three or four paused videos stopped Hysteria2, TUIC, HTTP/3 and gRPC
(core/internal/pausedflows). The connection's default grows to 96 MB; a stream's stays, so speed does not change.
QUIC still announces the old value in its first packet, which is a fingerprint (Hysteria2 imitates Chrome there), and
raises it inside the encrypted connection after the first read. A window set by hand is respected.

Mieru's cache against replayed packets serves its server only, yet a client filled it as well: over UDP with an entry
for every packet, kept 6-12 minutes, up to hundreds of megabytes.
"""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess

CONNECTION = 96 << 20
MIERU = "github.com/enfein/mieru/v3"
QUIC = ("github.com/sagernet/quic-go", "github.com/apernet/quic-go")


def replace(path: Path, before: str, after: str):
    text = path.read_text(encoding="utf-8")
    if text.count(before) != 1:
        raise ValueError(f"{path} changed upstream; review script/patch_windows.py: {before!r}")
    path.write_text(text.replace(before, after), encoding="utf-8", newline="\n")


def copy_module(work, module, modfile, cwd):
    go = os.environ.get("GOCMD", "go")
    flags = [f"-modfile={modfile.as_posix()}"] if modfile else []
    info = json.loads(subprocess.check_output([go, "mod", "download", *flags, "-json", module], text=True, cwd=cwd))
    target = (work / module.split("/", 1)[1].replace("/", "-")).resolve()
    if target.exists():
        shutil.rmtree(target, onerror=lambda remove, path, _: (os.chmod(path, stat.S_IWRITE), remove(path)))
    shutil.copytree(info["Dir"], target, copy_function=shutil.copyfile)
    # The module cache is read-only, and a copied directory keeps that: no file could be added to it.
    for directory in [target, *(path for path in target.rglob("*") if path.is_dir())]:
        directory.chmod(directory.stat().st_mode | stat.S_IWUSR)
    subprocess.check_call([go, "mod", "edit", f"-replace={module}={target.as_posix()}",
                           *([str(modfile)] if modfile else [])], cwd=cwd)
    return target


def patch_quic(work, module, modfile, cwd):
    target = copy_module(work, module, modfile, cwd)
    replace(target / "connection.go",
            "\t\tprotocol.ByteCount(c.config.MaxConnectionReceiveWindow),\n",
            "\t\tsharedReceiveWindow(c.perspective, protocol.ByteCount(c.config.MaxConnectionReceiveWindow)),\n")
    replace(target / "flow_controller_connection.go", "\t\t\treceiveWindowSize:    receiveWindow,\n",
            "\t\t\t// Announced as configured, raised to the whole window with the first update.\n"
            "\t\t\treceiveWindowSize:    max(receiveWindow, maxReceiveWindow),\n")
    (target / "rawline_window.go").write_text(f"""package quic

import "{module}/internal/protocol"

// sharedReceiveWindow replaces the default windows of quic-go (15 MB) and Hysteria (20 MB) for a client, which
// three paused downloads fill. See Rawline's script/patch_windows.py.
func sharedReceiveWindow(perspective protocol.Perspective, configured protocol.ByteCount) protocol.ByteCount {{
	if perspective == protocol.PerspectiveClient && (configured == 15<<20 || configured == 20<<20) {{
		return {CONNECTION >> 20} << 20
	}}
	return configured
}}
""", encoding="utf-8", newline="\n")


def patch_mieru(work, modfile, cwd):
    target = copy_module(work, MIERU, modfile, cwd) / "pkg/protocol"
    replace(target / "underlay_packet.go", "\t\tif packetReplayCache.IsDuplicate(", "\t\tif !u.isClient && packetReplayCache.IsDuplicate(")
    path = target / "underlay_stream.go"
    text = path.read_text(encoding="utf-8")
    if text.count("if streamReplayCache.IsDuplicate(") != 3:
        raise ValueError(f"{path} changed upstream; review script/patch_windows.py")
    path.write_text(text.replace("if streamReplayCache.IsDuplicate(", "if !t.isClient && streamReplayCache.IsDuplicate("),
                    encoding="utf-8", newline="\n")


def patch_windows(work, sing_box, modfile=None, cwd=None):
    patch_mieru(work, modfile, cwd)
    for module in QUIC:
        patch_quic(work, module, modfile, cwd)
    replace(sing_box / "transport/http2client/client_conn.go",
            "defaultConnectionWindow = 16 << 20", f"defaultConnectionWindow = {CONNECTION >> 20} << 20")
    # The DNS tunnel: 1 MB for a stream of 4 MB for all of them.
    replace(sing_box / "transport/dnstt/session.go", "\tsmuxConfig.MaxStreamBuffer = maxStreamBuffer\n",
            "\tsmuxConfig.MaxStreamBuffer = maxStreamBuffer\n\tsmuxConfig.MaxReceiveBuffer = 16 * maxStreamBuffer\n")
