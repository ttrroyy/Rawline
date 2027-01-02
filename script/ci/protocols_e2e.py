#!/usr/bin/env python3
"""Every protocol against a live server, through the packaged Linux build run headless (Actions only).

Env: RAWLINE_DIR, RUNNER_TEMP, E2E_PROTOCOLS (a repository secret): base64 of a gzipped list of {"name", "profile" | "link" | "hops"
[, "tcp": true] [, "slow": true] [, "direct": true: a DPI bypass, which has no server]}, each profile as Rawline stores it. WAYS: besides "alone" (the default), "rule" (a routing rule leads one site to the profile, all the
rest goes directly), "first" and "last" (in a chain with a SOCKS server), "selector" (the only member of an auto selector). Prints names, times and verdicts, never a server: see subscription_e2e.mask().
"""
import base64, gzip, json, os, re, shutil, socket, sqlite3, struct, sys, time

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


def mixed(servers, ids, groups, ways, other):
    """Every profile where it is not the main one. A combination that Rawline refuses with a reason is told, not failed."""
    rows, tries = [("nothing", "direct", lambda _: {"type": "direct"})], []
    for server in servers:
        name = server["name"]
        if name not in ids or "hops" in server:
            continue
        if "rule" in ways:
            tries.append((name, "rule", "nothing"))
        for way, hops in (("first", [ids[name], other]), ("last", [other, ids[name]])):
            if way in ways and ids[name] != other:
                rows.append((f"{name} {way}", "chain", lambda _, hops=hops: {"type": "chain", "list": hops}))
                tries.append((name, way, f"{name} {way}"))
        if "selector" in ways and not server.get("direct"):
            rows.append((name + " selector", "autoselector", lambda _, g=groups[name]: {"type": "autoselector", "gids": [g], "interval_sec": 60}))
            tries.append((name, "selector", name + " selector"))
    made = e2e.add_profiles(rows, groups[servers[0]["name"]])
    text, failed, by = json.dumps(servers), [], {s["name"]: s for s in servers}
    app = e2e.Rawline()
    try:
        for name, way, profile in tries:
            if way == "rule":
                app.stop()
                e2e.rule_to(ids[name], "www.cloudflare.com")
                app = e2e.Rawline()
            mark, started = os.path.getsize(os.path.join(e2e.WORK, "run.log")), time.time()
            page, problem, refused = None, "", ""
            try:
                app.call("PUT", "/v1/connection", {"profile": made[profile], "restart": True, "wait": True, "timeout": 60})
                status = app.call("GET", "/v1/status")
                if status["state"] != "running":
                    refused = "state " + status["state"]
                else:
                    port = status["inbound"]["port"]
                    for _ in range(5):
                        page = e2e.curl(port, e2e.TRACE, limit=15)
                        if page and "ip=" in page:
                            break
                        time.sleep(1)
                    found = re.search(r"ip=(\S+)", page or "")
                    if not found:
                        problem = "no page"
                    elif not by[name].get("direct") and found[1] not in text:
                        problem = "the page came past the server"
                    elif way == "rule" and not by[name].get("direct"):
                        # Another site keeps to the main profile.
                        rest = e2e.curl(port, "https://one.one.one.one/cdn-cgi/trace", limit=15)
                        rest = re.search(r"ip=(\S+)", rest or "")
                        if not rest or rest[1] in text:
                            problem = "the other sites " + ("went to the server too" if rest else "do not open")
            except Exception as error:
                refused = str(error)
            if way == "rule":
                app.stop()
                db = sqlite3.connect(os.path.join(e2e.DATA, "config", "rawline.db"))
                db.execute("DELETE FROM route_rules WHERE name = 'e2e'")
                db.commit()
                db.close()
                app = e2e.Rawline()
            say("FAIL" if problem else "NOT TAKEN" if refused else "PASS", way, name, "%.0f s" % (time.time() - started), problem or refused)
            if problem or refused:
                if problem:
                    failed.append(f"{way} {name}")
                with open(os.path.join(e2e.WORK, "run.log"), "rb") as log:
                    log.seek(mark)
                    for line in log.read().decode(errors="replace").splitlines()[-10 if problem else -4:]:
                        say("    |", line[:300])
    finally:
        app.stop()
    say(len(tries) - len(failed), "of", len(tries), "pass or are refused with a reason; failed:", ", ".join(failed) or "nothing")
    return failed


def main():
    servers = json.loads(gzip.decompress(base64.b64decode(os.environ["E2E_PROTOCOLS"])))
    socks = next(s["profile"] for s in servers if s["name"] == "socks5")
    only = [n for n in os.environ.get("ONLY", "").split(",") if n.strip()]
    if only:
        servers = [s for s in servers if any(n.strip() in s["name"] for n in only)]
    ways = [w.strip() for w in os.environ.get("WAYS", "").split(",") if w.strip()] or ["alone"]
    secrets_of(servers)
    shutil.rmtree(e2e.WORK, ignore_errors=True)
    os.makedirs(e2e.DATA)
    failed = []
    app = e2e.Rawline()
    try:
        groups = {}

        def group_of(name):
            # An auto selector takes whole groups, so every server has its own.
            if name not in groups:
                groups[name] = app.call("POST", "/v1/groups", {"name": "e2e " + str(len(groups))})["group"]["id"]
            return groups[name]

        gid = group_of(servers[0]["name"])
        ids = {}

        def bring(name, text):
            gid = group_of(name)
            had = {p["id"] for p in app.call("GET", "/v1/profiles", query={"group": str(gid)})["profiles"]}
            app.call("POST", "/v1/import", {"as": "profiles", "text": text, "group": gid, "wait": True, "timeout": 60})
            new = [p["id"] for p in app.call("GET", "/v1/profiles", query={"group": str(gid)})["profiles"] if p["id"] not in had]
            if len(new) != 1:
                raise RuntimeError(f"{len(new)} profiles imported")
            return new[0]

        add = lambda profile: "rawline://add/" + base64.urlsafe_b64encode(json.dumps(profile).encode()).decode().rstrip("=")
        chains = []
        # The other hop of the chains.
        other = bring("the other hop", add(socks)) if {"first", "last"} & set(ways) else None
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
        for server in servers if "alone" in ways else []:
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
    if "alone" in ways:
        say(len(servers) - len(failed), "of", len(servers), "pass; failed:", ", ".join(failed) or "nothing")
    ways = [way for way in ways if way != "alone"]
    if ways:
        failed += mixed(servers, ids, groups, ways, other)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
