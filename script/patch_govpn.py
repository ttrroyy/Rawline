"""Let Rawline route the IKE socket through its existing underlay."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess


MODULE = "github.com/bclswl0827/govpn"


def patch_govpn(work, modfile=None, cwd=None):
    go = os.environ.get("GOCMD", "go")
    flags = [f"-modfile={modfile.as_posix()}"] if modfile else []
    info = json.loads(subprocess.check_output([go, "mod", "download", *flags, "-json", f"{MODULE}@v0.4.3"], text=True, cwd=cwd))
    target = (work / "govpn").resolve()
    if target.exists():
        shutil.rmtree(target, onerror=lambda remove, path, _: (os.chmod(path, stat.S_IWRITE), remove(path)))
    shutil.copytree(info["Dir"], target, copy_function=shutil.copyfile)
    for protocol, receiver, remote, probe in [
        ("ikev2", "client", "ikeAddr", "outboundIPv4"),
        ("l2tp", "c", "remote", "outboundIP"),
    ]:
        types = target / "protocols" / protocol / "types.go"
        text = types.read_text(encoding="utf-8")
        text = text.replace('import (\n', 'import (\n\t"context"\n', 1)
        text = text.replace("type Config struct {\n", "type Config struct {\n"
                            "\tOpenUnderlay func(context.Context, *net.UDPAddr) (*net.UDPConn, net.IP, error)\n", 1)
        types.write_text(text, encoding="utf-8", newline="\n")
        client = types.with_name("client.go")
        text = client.read_text(encoding="utf-8")
        original = (f"\tlocalIP, err := {probe}(settings.{remote})\n"
                    "\tif err != nil {\n\t\treturn nil, err\n\t}\n"
                    '\tconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})\n')
        replacement = (f"\tvar localIP net.IP\n\tvar conn *net.UDPConn\n"
                       f"\tif {receiver}.Config.OpenUnderlay != nil {{\n"
                       f"\t\tconn, localIP, err = {receiver}.Config.OpenUnderlay(ctx, settings.{remote})\n"
                       "\t} else {\n" + original.replace("\n\t", "\n\t\t").replace("localIP, err :=", "localIP, err =")
                       .replace("conn, err :=", "conn, err =").replace("\tlocalIP", "\t\tlocalIP", 1) + "\t}\n")
        if text.count(original) != 1:
            raise ValueError(f"{protocol} underlay changed upstream")
        client.write_text(text.replace(original, replacement), encoding="utf-8", newline="\n")
    answer_cookie(target / "protocols" / "ikev2" / "client.go")
    subprocess.check_call([go, "mod", "edit", f"-replace={MODULE}={target.as_posix()}", *([str(modfile)] if modfile else [])], cwd=cwd)


def answer_cookie(client):
    """A server with several unfinished logins answers the first message with a cookie to send back (RFC 7296 2.6)."""
    text = client.read_text(encoding="utf-8")
    first = "\tmessage1, err := marshalMessage(header, []payload{\n"
    end = ("client.settings.ikeAddr.IP, client.settings.ikeAddr.Port)),\n\t})\n"
           "\tif err != nil {\n\t\treturn nil, 0, err\n\t}\n"
           "\tmessage2, from, err := client.exchange(ctx, message1, client.settings.ikeAddr, false, exchangeIKEInit, 0)\n"
           "\tif err != nil {\n\t\treturn nil, 0, err\n\t}\n"
           "\theader2, err := parseIKEHeader(message2)\n"
           "\tif err != nil {\n\t\treturn nil, 0, err\n\t}\n")
    if text.count(first) != 1 or text.count(end) != 1:
        raise ValueError("ikev2 first message changed upstream")
    text = text.replace(first, "\tinit := []payload{\n")
    text = text.replace(end, end.replace("\t})\n", "\t}\n\tmessage1, err := marshalMessage(header, init)\n", 1) + """\
\tfor tries := 0; header2.initiatorSPI == spi && header2.responderSPI == 0 && tries < 3; tries++ {
\t\trefusal, err := parseMessagePayloads(message2, header2)
\t\tif err != nil {
\t\t\treturn nil, 0, err
\t\t}
\t\tif err := notifyError(refusal); err != nil {
\t\t\treturn nil, 0, err
\t\t}
\t\tvar cookie []byte
\t\tfor _, item := range refusal {
\t\t\tif kind, data, ok := notifyType(item); ok && kind == 16390 && len(data) > 0 && len(data) <= 64 {
\t\t\t\tcookie = append([]byte(nil), data...)
\t\t\t}
\t\t}
\t\tif cookie == nil {
\t\t\tbreak
\t\t}
\t\tif message1, err = marshalMessage(header, append([]payload{notifyPayload(16390, cookie)}, init...)); err != nil {
\t\t\treturn nil, 0, err
\t\t}
\t\tif message2, from, err = client.exchange(ctx, message1, client.settings.ikeAddr, false, exchangeIKEInit, 0); err != nil {
\t\t\treturn nil, 0, err
\t\t}
\t\tif header2, err = parseIKEHeader(message2); err != nil {
\t\t\treturn nil, 0, err
\t\t}
\t}
""")
    client.write_text(text, encoding="utf-8", newline="\n")
