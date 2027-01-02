#!/usr/bin/env python3
"""Every protocol against a live server, through the packaged Linux build run headless (Actions only).

Env: RAWLINE_DIR, RUNNER_TEMP, E2E_PROTOCOLS (a repository secret): base64 of a gzipped list of {"name", "profile" | "link" | "hops"
[, "tcp": true] [, "slow": true] [, "direct": true: a DPI bypass, which has no server]}, each profile as Rawline stores it. Prints names, times and verdicts, never a server: see subscription_e2e.mask().
"""
import base64, gzip, json, os, re, shutil, socket, struct, sys, time

os.environ.setdefault("E2E_SUB_URL", "")
import subscription_e2e as e2e

say = e2e.say


def secrets_of(value):
    if isinstance(value, dict):
        for key, inner in value.items():
            if key in ("name", "tag", "type", "method", "network", "mode", "version") and isinstance(inner, (str, int)):
                continue
            secrets_of(inner)
    elif isinstance(value, list):
        for inner in value:
            secrets_of(inner)
    elif isinstance(value, str) and len(value) > 6:
        e2e.hidden.add(value)


def ntp(port):
    """A UDP question and answer through the SOCKS port; DNS would be answered by the client itself."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as control:
        control.sendall(b"\x05\x01\x00")
        if control.recv(2) != b"\x05\x00":
            return None
        control.sendall(b"\x05\x03\x00\x01" + b"\0" * 6)
        answer = control.recv(64)
        if len(answer) < 10 or answer[1] != 0:
            return None
        relay = ("127.0.0.1", struct.unpack(">H", answer[8:10])[0])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            for _ in range(4):
                udp.sendto(b"\0\0\0\x01" + socket.inet_aton("162.159.200.1") + struct.pack(">H", 123) + b"\x1b" + b"\0" * 47, relay)
                try:
                    data = udp.recv(2048)
                except OSError:
                    continue
                if len(data) >= 58 and data[10] & 7 == 4:
                    return True
    return False


def main():
    servers = json.loads(gzip.decompress(base64.b64decode(os.environ["E2E_PROTOCOLS"])))
    only = [n for n in os.environ.get("ONLY", "").split(",") if n.strip()]
    if only:
        servers = [s for s in servers if any(n.strip() in s["name"] for n in only)]
    secrets_of(servers)
    shutil.rmtree(e2e.WORK, ignore_errors=True)
    os.makedirs(e2e.DATA)
    failed = []
    app = e2e.Rawline()
    try:
        gid = app.call("POST", "/v1/groups", {"name": "e2e"})["group"]["id"]
        ids = {}

        def bring(name, text):
            had = {p["id"] for p in app.call("GET", "/v1/profiles", query={"group": str(gid)})["profiles"]}
            app.call("POST", "/v1/import", {"as": "profiles", "text": text, "group": gid, "wait": True, "timeout": 60})
            new = [p["id"] for p in app.call("GET", "/v1/profiles", query={"group": str(gid)})["profiles"] if p["id"] not in had]
            if len(new) != 1:
                raise RuntimeError(f"{len(new)} profiles imported")
            return new[0]

        add = lambda profile: "rawline://add/" + base64.urlsafe_b64encode(json.dumps(profile).encode()).decode().rstrip("=")
        chains = []
        for server in servers:
            try:
                if "hops" in server:
                    chains.append((server["name"], [bring(server["name"], add(hop)) for hop in server["hops"]]))
                else:
                    ids[server["name"]] = bring(server["name"], server.get("link") or add(server["profile"]))
            except Exception as error:
                say("FAIL", server["name"], "import:", error)
                failed.append(server["name"])
        if chains:
            app.stop()
            ids.update(e2e.add_profiles([(name, "chain", lambda _, hops=hops: {"type": "chain", "list": hops}) for name, hops in chains], gid))
            app = e2e.Rawline()
        for server in servers:
            name = server["name"]
            if name not in ids:
                continue
            mark = os.path.getsize(os.path.join(e2e.WORK, "run.log"))
            start, page, speed, udp, problem = time.time(), False, "", None, ""
            try:
                app.call("PUT", "/v1/connection", {"profile": ids[name], "restart": True, "wait": True, "timeout": 60})
                status = app.call("GET", "/v1/status")
                if status["state"] != "running":
                    problem = "state " + status["state"]
                else:
                    port = status["inbound"]["port"]
                    for _ in range(4):
                        text = e2e.curl(port, e2e.TRACE, limit=15)
                        if text and "ip=" in text:
                            page = True
                            exit_ip = re.search(r"ip=(\S+)", text)[1]
                            if not server.get("direct") and exit_ip not in json.dumps(servers):
                                problem = "the page came past the server"
                            break
                        time.sleep(1)
                    if page:
                        size = 200_000 if server.get("slow") else 5_000_000  # a tunnel in DNS answers
                        got = e2e.curl(port, f"https://speed.cloudflare.com/__down?bytes={size}", "-o", "/dev/null", "-w", "%{speed_download} %{size_download}", limit=60)
                        if got and float(got.split()[1]) >= size:
                            speed = "%.2f MB/s" % (float(got.split()[0]) / 1e6)
                        udp = ntp(port)
            except Exception as error:
                problem = str(error)
            ok = page and speed and not problem and (udp or server.get("tcp"))
            say("PASS" if ok else "FAIL", name, "page" if page else "no page", speed or "no file", "udp" if udp else "no udp", "%.0f s" % (time.time() - start), problem)
            if not ok:
                failed.append(name)
                with open(os.path.join(e2e.WORK, "run.log"), "rb") as log:
                    log.seek(mark)
                    for line in log.read().decode(errors="replace").splitlines()[-14:]:
                        say("    |", line[:300])
    finally:
        try:
            app.stop()
        except Exception as error:
            say("stop:", error)
    say(len(servers) - len(failed), "of", len(servers), "pass; failed:", ", ".join(failed) or "nothing")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
