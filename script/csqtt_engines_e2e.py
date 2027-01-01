"""Which CSQTT engine reaches which server: every client of the package against every server, over a local TURN relay.

usage (as root, Linux): csqtt_engines_e2e.py <folder with the <engine>-client and <engine>-server programs>

Only made-up addresses and passwords; a pair works when a ping through the tunnel comes back."""
import http.server
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(sys.argv[1]).resolve()
ENGINES = ["csqtt", "csqtt-compat", "csqttr", "csqttr3", "csqtt26"]
# What must work: each client with its own server.
NEEDED = {(name, name) for name in ENGINES}
PASSWORD = "engines-check"


def address():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]


HOST = address()


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ping(source, target):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 7, 1) + b"rawline"
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 1, 0, 64, 1, 0, socket.inet_aton(source), socket.inet_aton(target))
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + icmp


class Turn(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"u": "u", "p": "p", "urls": [f"turn:{HOST}:3478?transport=udp", f"turn:{HOST}:3478?transport=tcp"]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def stop(process):
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def attempt(engine, port, listen, folder):
    """None when the tunnel carries a ping, otherwise what the client said last."""
    config = folder / "client.json"
    config.write_text(json.dumps({
        "peer": f"{HOST}:{port}", "listen": f"127.0.0.1:{listen}", "password": PASSWORD, "hashes": ["rawlinevkteamsguest"],
        "hash_source": "manual", "vk_anon_path": "vkcalls", "workers": 10, "generation": time.time_ns() // 1_000_000,
        "salt": os.urandom(16).hex(), "turn_transport": "udp", "obfs": "unified", "captcha_mode": "auto", "srtp_mode": "auto",
        "fingerprint": "firefox", "client_ids": "8202606"}))
    env = os.environ | {"CSQTT_EVENTS": "1", "CSQTT_CONFIG_FILE": str(config), "CSQTT_DEVICE_KEY": "0123456789abcdef" * 2,
                        "RAWLINE_TURN_ACCOUNT_URL": "http://127.0.0.1:18099/turn", "RAWLINE_TURN_ACCOUNT_KEY": "k"}
    client = subprocess.Popen([ROOT / f"{engine}-client"], cwd=folder, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    lines, seen = [], {}

    def read():
        for line in client.stdout:
            lines.append(line.rstrip())
            if "|CONFIG|" in line:
                found = re.search(r"TUNCONF:([\d.]+)", line)
                if found:
                    seen["ip"] = found[1]
            if "|READY|" in line:
                seen["ready"] = True

    threading.Thread(target=read, daemon=True).start()
    try:
        until = time.monotonic() + 25
        while time.monotonic() < until and client.poll() is None and not ("ip" in seen and "ready" in seen):
            time.sleep(0.1)
        if "ip" in seen and "ready" in seen:
            gateway = seen["ip"].rsplit(".", 1)[0] + ".1"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tunnel:
                tunnel.settimeout(1)
                for _ in range(8):
                    tunnel.sendto(ping(seen["ip"], gateway), ("127.0.0.1", listen))
                    try:
                        if b"rawline" in tunnel.recv(2048):
                            return None
                    except TimeoutError:
                        pass
            return "connected, no ping"
        words = [line for line in lines if re.search(r"FATAL|DENIED|ОШИБКА|failed|error|таймаут|timeout", line, re.I)]
        return ((words or lines or ["silent"])[-1])[-160:]
    finally:
        try:
            client.stdin.write("STOP\n")
            client.stdin.close()
            client.wait(5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        stop(client)


def main():
    threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", 18099), Turn).serve_forever, daemon=True).start()
    relay = subprocess.Popen(["turnserver", "-n", "--no-cli", "--no-tls", "--no-dtls", "--listening-ip", HOST, "--relay-ip", HOST, "--lt-cred-mech",
                              "--realm", "rawline.test", "--user", "u:p", "--log-file", "/dev/null"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results = {}
    try:
        time.sleep(1)
        assert relay.poll() is None, "the TURN relay does not run"
        for number, server in enumerate(ENGINES):
            port = 46000 + 10 * number
            folder = pathlib.Path(tempfile.mkdtemp(prefix="engine-"))
            (folder / "config").mkdir()
            log = (folder / "server.log").open("w")
            process = subprocess.Popen([ROOT / f"{server}-server", "--listen", f"{HOST}:{port}", "--web-port", str(port + 1), "--config-dir", folder / "config",
                                        "--password", PASSWORD, "--web-pass", PASSWORD, "--dns", "1.1.1.1"], cwd=folder, stdout=log, stderr=log)
            time.sleep(3)
            if process.poll() is not None:
                print(f"{server}-server ended: " + (folder / "server.log").read_text(errors="replace")[-600:])
            for index, client in enumerate(ENGINES):
                results[client, server] = attempt(client, port, 19000 + 10 * number + index, folder) if process.poll() is None else "no server"
            if results.get((server, server)):
                print(f"-- {server}-server:\n" + (folder / "server.log").read_text(errors="replace")[-3000:])
            stop(process)
            shutil.rmtree(folder, ignore_errors=True)
    finally:
        stop(relay)
    for (client, server), result in results.items():
        print(f"client {client:13} server {server:13} {'works' if result is None else result}")
    bad = [pair for pair in NEEDED if results[pair]]
    print("FAILED: " + ", ".join(client for client, _ in bad) if bad else "Every engine works with its own server")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
