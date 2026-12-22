"""Patch the pinned sing SOCKS client for authenticated, source-bound loopback UDP (desktop core).

The same patch as RawlineMobile scripts/patch_mobile_socks.py: the SSTP and FreeTurn helpers accept UDP
ASSOCIATE only for a loopback source port fixed before authentication.

Remote SOCKS clients retain upstream NAT-compatible behavior. Sources are copied from
the checksummed Go module cache; this never mutates a shared module cache.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

MODULE = "github.com/sagernet/sing"
SOURCE = "github.com/throneproj/sing"
VERSION = "v0.9.4-0.20261216045219-ebb6ef6d4610"
SUM = "h1:3tiak30r82MBhnFb5WP/QKl9aB2S//XcSmaQ7X/y2rQ="
MOD_SUM = "h1:K3Owt3xPhHugvlnlPPxZJ/exXdaJfEPOTNorGk4AXjo="


def replace_once(path: Path, before: str, after: str):
    text = path.read_text()
    if text.count(before) != 1:
        raise ValueError(f"Pinned SOCKS source changed; review {path.name}")
    path.write_text(text.replace(before, after), newline="\n")


def copy_writable(source, destination):
    path = Path(destination)
    if path.exists():
        path.chmod(stat.S_IREAD | stat.S_IWRITE)
    return shutil.copyfile(source, destination)


def patch(core: Path, modfile: Path):
    # The core is built with -modfile (script/reality_overlay.py): that copy holds the go line the legacy Go 1.26
    # accepts and is the one the build reads, so the replacement goes there and core/go.mod stays as it is.
    go = os.environ.get("GOCMD", "go")
    flags = [f"-modfile={modfile.as_posix()}"]
    current = json.loads(subprocess.check_output([go, "mod", "edit", "-json", str(modfile)], cwd=core))
    replacement = next((item["New"] for item in current.get("Replace", [])
                        if item["Old"]["Path"] == MODULE), None)
    target = core / ".rawline" / "sing"
    if replacement not in ({"Path": SOURCE, "Version": VERSION},
                           {"Path": SOURCE, "Version": "v0.9.4-0.20261002235655-c4c9e6e3b2c1"},
                           {"Path": target.as_posix()}):
        raise ValueError("Core sing replacement changed; review the pinned UDP patch")
    info = json.loads(subprocess.check_output(
        [go, "mod", "download", *flags, "-json", SOURCE + "@" + VERSION], cwd=core))
    if info.get("Sum") != SUM or info.get("GoModSum") != MOD_SUM:
        raise ValueError("Pinned sing source checksum mismatch")
    if target.exists():
        shutil.rmtree(target, onerror=lambda remove, path, _: (os.chmod(path, stat.S_IWRITE), remove(path)))
    shutil.copytree(info["Dir"], target, copy_function=copy_writable)
    client = target / "protocol" / "socks" / "client.go"
    before = "\tcase Version5:\n\t\tvar response socks5.Response"
    replace_once(client, before,
        "\tcase Version5:\n"
        "\t\tif command == socks5.CommandUDPAssociate && c.serverAddr.Addr.IsLoopback() {\n"
        "\t\t\treturn c.dialLoopbackUDP(ctx, tcpConn, address)\n"
        "\t\t}\n\t\tvar response socks5.Response")
    handshake = target / "protocol" / "socks" / "handshake.go"
    signature = "func ClientHandshake5(conn io.ReadWriter, command byte, destination M.Socksaddr, username string, password string) (socks5.Response, error) {"
    replace_once(handshake, signature,
        signature + "\n\treturn clientHandshake5(conn, command, destination, username, password, false)\n}\n\n"
        "func clientHandshake5(conn io.ReadWriter, command byte, destination M.Socksaddr, username string, password string, sourceBound bool) (socks5.Response, error) {")
    replace_once(handshake, "\tif command == socks5.CommandUDPAssociate {",
        "\tif command == socks5.CommandUDPAssociate && !sourceBound {")
    replace_once(handshake,
        "\tif authResponse.Method == socks5.AuthTypeUsernamePassword {",
        "\tif sourceBound && authResponse.Method != method {\n"
        "\t\treturn socks5.Response{}, E.New(\"socks5: server selected an unoffered authentication method\")\n"
        "\t}\n\tif authResponse.Method == socks5.AuthTypeUsernamePassword {")
    replace_once(handshake, "\t\tcase socks5.CommandUDPAssociate:\n\t\t\tvar (",
        "\t\tcase socks5.CommandUDPAssociate:\n"
        "\t\t\tvar authenticatedSource M.Socksaddr\n"
        "\t\t\tif authenticator != nil {\n"
        "\t\t\t\tauthenticatedSource, err = authenticatedLoopbackUDPSource(conn, request.Destination)\n"
        "\t\t\t\tif err != nil { return err }\n"
        "\t\t\t}\n\t\t\tvar (")
    packet_conn = "\t\t\tserverConn := bufio.NewServerPacketConn(udpConn)"
    replace_once(handshake, packet_conn,
        "\t\t\tif authenticatedSource.IsValid() {\n"
        "\t\t\t\tudpConn = &sourceBoundPacketConn{PacketConn: udpConn, source: authenticatedSource}\n"
        "\t\t\t}\n" + packet_conn)
    helper_dir = target / "protocol" / "socks"
    helper_dir.chmod(helper_dir.stat().st_mode | stat.S_IWUSR)
    for source in (Path(__file__).resolve().parent / "socks_udp").glob("*.go"):
        copy_writable(source, helper_dir / source.name)
    subprocess.run([go, "mod", "edit", "-replace=" + MODULE + "=" + target.as_posix(), str(modfile)], cwd=core, check=True)


if __name__ == "__main__":
    core = Path(sys.argv[1]).resolve()
    patch(core, (core / sys.argv[2]).resolve())
