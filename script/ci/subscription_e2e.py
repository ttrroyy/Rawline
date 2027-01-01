#!/usr/bin/env python3
"""A real subscription through the packaged Linux build, run headless and driven over its own API (Actions only).

Env: RAWLINE_DIR, E2E_SUB_URL (a repository secret), RUNNER_TEMP. Prints kinds, countries, times and verdicts, never a server:
every line goes through mask(), and Rawline's own log is shown only on a failure, masked too.
"""
import base64, hashlib, hmac, json, os, re, secrets, shutil, socket, sqlite3, struct, subprocess, sys, time
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

WORK = os.path.join(os.environ.get("RUNNER_TEMP", "/tmp"), "rawline-sub-e2e")
DATA = os.path.join(WORK, "data")
RAWLINE = os.path.join(os.environ["RAWLINE_DIR"], "Rawline")
SUB = os.environ["E2E_SUB_URL"].strip()
LISTEN = ("127.0.0.1", 19095)
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
hidden = set()


def mask(text):
    text = str(text)
    for value in sorted(hidden, key=len, reverse=True):
        text = text.replace(value, "***")
    text = re.sub(r"[a-z][a-z0-9+.-]*://\S+", "<url>", text, flags=re.I)
    text = re.sub(r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b", "<uuid>", text, flags=re.I)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", text)
    text = re.sub(r"\[?(?:[0-9a-f]{0,4}:){3,}[0-9a-f]{0,4}\]?", "<ip6>", text, flags=re.I)
    text = re.sub(r"\b(?:[a-z0-9_-]+\.)+[a-z]{2,}\b", lambda m: m[0] if m[0].endswith((".cpp", ".go", ".json", ".log")) else "<host>", text, flags=re.I)
    return re.sub(r"[A-Za-z0-9+/_=-]{28,}", "<token>", text)


def say(*parts):
    print(mask(" ".join(map(str, parts))), flush=True)


class Api:
    def __init__(self, key):
        self.sock = socket.create_connection(LISTEN, timeout=200)
        server, client = self.read(16), secrets.token_bytes(16)
        self.sock.sendall(b"\x01" + client)
        derive = lambda way: ChaCha20Poly1305(hmac.new(key, b"rawline-api/1 " + way + server + client, hashlib.sha256).digest())
        self.seal, self.open, self.sent, self.got = derive(b"c2s"), derive(b"s2c"), 0, 0

    def read(self, size):
        data = b""
        while len(data) < size:
            part = self.sock.recv(size - len(data))
            if not part:
                raise ConnectionError("the API closed the connection")
            data += part
        return data

    def call(self, method, path, body=None, query=None):
        request = {"method": method, "path": path}
        if body is not None:
            request["body"] = body
        if query:
            request["query"] = query
        plain = json.dumps(request).encode()
        header = struct.pack(">I", len(plain) + 16)
        self.sock.sendall(header + self.seal.encrypt(b"\0\0\0\0" + struct.pack(">Q", self.sent), plain, header))
        self.sent += 1
        header = self.read(4)
        answer = self.open.decrypt(b"\0\0\0\0" + struct.pack(">Q", self.got), self.read(struct.unpack(">I", header)[0]), header)
        self.got += 1
        answer = json.loads(answer)
        if answer["status"] >= 400:
            raise RuntimeError(f"{method} {path}: {answer['status']} {answer.get('error')}")
        return answer.get("body")


class Rawline:
    def __init__(self):
        self.log = open(os.path.join(WORK, "run.log"), "ab")
        self.process = subprocess.Popen([RAWLINE, "--headless", "--data-dir", DATA, "--api-listen", "%s:%d" % LISTEN, "--log-format",
                                         "plain", "--no-resume"], stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(90):
            if self.process.poll() is not None:
                if self.process.returncode == 127:  # the loader's own line, nothing of the subscription
                    missing = subprocess.run(["ldd", RAWLINE], capture_output=True, text=True).stdout
                    print("missing:", ", ".join(re.findall(r"(\S+) => not found", missing)), flush=True)
                raise RuntimeError("Rawline exited with %s" % self.process.returncode)
            if subprocess.run([RAWLINE, "--health", "--data-dir", DATA], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Rawline is not healthy within 90 s")
        out = subprocess.run([RAWLINE, "--print-connection", "--data-dir", DATA], capture_output=True, text=True, check=True).stdout
        path = re.search(r"RAWLINE_KEY_FILE=(.*)", out)[1].strip().strip("'\"")
        text = open(path).read().strip()
        self.key = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

    def call(self, *args, **kw):
        api = Api(self.key)
        try:
            return api.call(*args, **kw)
        finally:
            api.sock.close()

    def stop(self):
        self.process.terminate()
        self.process.wait(60)
        self.log.close()


def curl(port, url, *more, limit=25):
    done = subprocess.run(["curl", "-sS", "--max-time", str(limit), "-x", f"socks5h://127.0.0.1:{port}", *more, url], capture_output=True, text=True)
    return done.stdout if done.returncode == 0 else None


exits = {}


def through(app, profile, title):
    """Connects [profile] and loads through it: True when a page and 5 MB came through."""
    mark = os.path.getsize(os.path.join(WORK, "run.log"))
    where = speed = None
    try:
        app.call("PUT", "/v1/connection", {"profile": profile, "restart": True, "wait": True, "timeout": 90})
        status = app.call("GET", "/v1/status")
        if status["state"] == "running":
            port = status["inbound"]["port"]
            for _ in range(5):
                text = curl(port, TRACE)
                if text and "loc=" in text:
                    where = re.search(r"loc=(\w+)", text)[1]
                    break
                time.sleep(2)
            if where:
                speed = curl(port, "https://speed.cloudflare.com/__down?bytes=5000000", "-o", "/dev/null", "-w", "%{speed_download} %{size_download}", limit=60)
        else:
            say("  state", status["state"])
    except Exception as error:
        say("  ", error)
    ok = bool(where and speed and float(speed.split()[1]) >= 5_000_000)
    exits[title] = where
    say("PASS" if ok else "FAIL", title, "exit " + where if where else "no answer", "%.1f MB/s" % (float(speed.split()[0]) / 1e6) if speed else "")
    if not ok:
        with open(os.path.join(WORK, "run.log"), "rb") as log:
            log.seek(mark)
            for line in log.read().decode(errors="replace").splitlines()[-25:]:
                say("    |", line[:400])
    return ok


def xray_full(link):
    """A whole Xray config of a VLESS link, as a provider would hand it out."""
    url, q = urlsplit(link), {k: v[0] for k, v in parse_qs(urlsplit(link).query).items()}
    network, security = q.get("type", "tcp"), q.get("security", "none")
    stream = {"network": "raw" if network == "tcp" else network, "security": security}
    if security == "tls":
        stream["tlsSettings"] = {"serverName": q.get("sni") or q.get("host") or url.hostname, "fingerprint": q.get("fp", "chrome")}
        if q.get("alpn"):
            stream["tlsSettings"]["alpn"] = q["alpn"].split(",")
    elif security == "reality":
        stream["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"), "publicKey": q.get("pbk", ""),
                                     "shortId": q.get("sid", ""), "spiderX": q.get("spx", "")}
    if network == "xhttp":
        stream["xhttpSettings"] = {"path": q.get("path", "/"), "host": q.get("host", ""), "mode": q.get("mode", "auto")}
        if q.get("extra"):
            stream["xhttpSettings"]["extra"] = json.loads(q["extra"])
    user = {"id": unquote(url.username), "encryption": q.get("encryption", "none")}
    if q.get("flow"):
        user["flow"] = q["flow"]
    return json.dumps({"log": {"loglevel": "warning"},
                       "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": 10808}],
                       "outbounds": [{"tag": "proxy", "protocol": "vless", "streamSettings": stream,
                                      "settings": {"vnext": [{"address": url.hostname, "port": url.port, "users": [user]}]}},
                                     {"tag": "direct", "protocol": "freedom"}],
                       "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}]}})


def add_profiles(rows, gid):
    """Chains and auto selectors have no link, so they go into the database while Rawline is stopped."""
    db = sqlite3.connect(os.path.join(DATA, "config", "rawline.db"))
    first = db.execute("SELECT max(id) FROM profiles").fetchone()[0] + 1
    ids = {}
    for offset, (name, kind, make) in enumerate(rows):
        ids[name] = first + offset
        outbound = {"name": name, **make(ids)}
        db.execute("INSERT INTO profiles (id, type, name, gid, outbound_json) VALUES (?, ?, ?, ?, ?)", (ids[name], kind, name, gid, json.dumps(outbound)))
    stored = json.loads(db.execute("SELECT profiles_json FROM groups WHERE id = ?", (gid,)).fetchone()[0] or "[]")
    db.execute("UPDATE groups SET profiles_json = ? WHERE id = ?", (json.dumps(stored + list(ids.values())), gid))
    db.commit()
    db.close()
    return ids


def rule_to(profile, domain):
    """A rule of the routing profile in use, which leads [domain] to [profile]. Rawline is stopped meanwhile."""
    db = sqlite3.connect(os.path.join(DATA, "config", "rawline.db"))
    order = db.execute("SELECT coalesce(max(rule_order), -1) + 1 FROM route_rules WHERE route_profile_id = 1").fetchone()[0]
    db.execute("INSERT INTO route_rules (route_profile_id, rule_order, name, domain_json, outbound_id, action) VALUES (1, ?, 'e2e', ?, ?, 'route')",
               (order, json.dumps([domain]), profile))
    db.commit()
    db.close()


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(DATA)
    hidden.add(SUB)
    failed = []
    app = Rawline()
    try:
        made = app.call("POST", "/v1/groups", {"name": "sub", "url": SUB, "wait": True, "timeout": 90})
        update = made.get("update") or {}
        say("subscription:", update.get("ok"), "servers", update.get("added"), "" if update.get("ok") else update.get("error"))
        gid = made["group"]["id"]
        profiles = [p for p in app.call("GET", "/v1/profiles", query={"group": str(gid)})["profiles"]]
        nodes = []
        for number, profile in enumerate(profiles, 1):
            config = app.call("GET", f"/v1/profiles/{profile['id']}/config")
            link = config["link"]
            url = urlsplit(link)
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            for value in [profile["name"], profile["address"], url.hostname, url.username, q.get("sni"), q.get("host"), q.get("pbk"), q.get("sid"), q.get("path")]:
                if value and len(value) > 3:
                    hidden.add(value)
            kind = "/".join(filter(None, [profile["type"], q.get("type"), q.get("security"), q.get("flow")]))
            nodes.append({"id": profile["id"], "title": f"#{number} {kind}", "link": link, "kind": kind})

        job = app.call("POST", "/v1/tests", {"kind": "latency", "group": gid, "wait": True, "timeout": 180})
        while job["state"] == "running":
            time.sleep(3)
            job = app.call("GET", f"/v1/tests/{job['id']}")
        latency = {r["id"]: r["latency_ms"] for r in job.get("results", [])}
        for node in nodes:
            say("latency", node["title"], latency.get(node["id"]))
        for node in nodes:
            node["ok"] = through(app, node["id"], node["title"])
            if not node["ok"]:
                failed.append(node["title"])

        good = [n for n in nodes if n["ok"] and "vless" in n["kind"]]
        if len(good) < 2:
            raise RuntimeError("fewer than two VLESS servers work, so no chain can be tried")
        # A hop from a server in Russia to one abroad crosses the same filters as the user's own, and may freeze after the
        # first kilobytes. So the fixed pairs start abroad, and the other way round is only reported.
        home = [n for n in good if exits[n["title"]] == "RU"]
        good.sort(key=lambda n: n in home)
        xhttp = [n for n in good if "xhttp" in n["kind"]]
        halves = [good[::2], good[1::2]]
        groups = []
        for name, part in zip("AB", halves):
            group = app.call("POST", "/v1/groups", {"name": name})["group"]["id"]
            app.call("POST", "/v1/import", {"as": "profiles", "text": "\n".join(n["link"] for n in part), "group": group, "wait": True, "timeout": 60})
            groups.append(group)
        app.stop()

        a, b = groups
        full = (xhttp or good)[:2]
        rows = [
            ("selA", "autoselector", lambda ids: {"type": "autoselector", "gids": [a], "interval_sec": 60, "stall_check": True}),
            ("selB", "autoselector", lambda ids: {"type": "autoselector", "gids": [b], "interval_sec": 60, "stall_check": True}),
            ("balance", "autoselector", lambda ids: {"type": "autoselector", "gids": [b], "interval_sec": 60, "stall_check": True, "balance": True}),
            ("fullA", "custom", lambda ids: {"type": "custom", "subtype": "xrayfullconfig", "config": xray_full(full[0]["link"])}),
            ("fullB", "custom", lambda ids: {"type": "custom", "subtype": "xrayfullconfig", "config": xray_full(full[-1]["link"])}),
        ]
        chains = {
            "selector > selector": ["selA", "selB"],
            "selector > balancer": ["selA", "balance"],
            "balancer > selector > selector": ["balance", "selA", "selB"],
            "server > selector": [good[0]["id"], "selB"],
            "selector > server": ["selB", good[0]["id"]],
            "server > selector > server": [good[0]["id"], "selB", good[-1]["id"]],
            "Xray config > Xray config": ["fullA", "fullB"],
            "Xray config > selector > Xray config": ["fullA", "selB", "fullB"],
            "selector > Xray config": ["selA", "fullB"],
        }
        # A server that failed is tried once more as a whole Xray config: that tells a dead server from a fault of ours.
        again = [n for n in nodes if not n["ok"] and "vless" in n["kind"]]
        for node in again:
            rows.append(("Xray " + node["title"], "custom", lambda ids, n=node: {"type": "custom", "subtype": "xrayfullconfig", "config": xray_full(n["link"])}))
        told = {}
        if home and len(xhttp) > 1 and xhttp[0] not in home:
            first = next((n for n in home if "xhttp" in n["kind"]), home[0])
            told = {"from Russia abroad": [first["id"], xhttp[0]["id"]], "from abroad to abroad": [xhttp[0]["id"], xhttp[1]["id"]]}
        for title, hops in {**chains, **told}.items():
            rows.append((title, "chain", lambda ids, hops=hops: {"type": "chain", "list": [ids.get(h, h) for h in hops]}))
        ids = add_profiles(rows, a)
        app = Rawline()
        for title in ["selA", "selB", "balance", "fullA", *chains]:
            if not through(app, ids[title], title):
                failed.append(title)
        for title in told:
            through(app, ids[title], "(told only) " + title)
        for node in again:
            through(app, ids["Xray " + node["title"]], "Xray " + node["title"])
        # The page goes by a rule to the second Xray config, the file through the started one: both have to run.
        app.stop()
        rule_to(ids["fullB"], urlsplit(TRACE).hostname)
        app = Rawline()
        if not through(app, ids["fullA"], "Xray config + a rule to another Xray config"):
            failed.append("rule to an Xray config")
    finally:
        try:
            app.stop()
        except Exception as error:
            say("stop:", error)
        text = open(os.path.join(WORK, "run.log"), errors="replace").read()
        say("the subscription's address in Rawline's own log:", "YES" if any(len(part) > 7 and part in text for part in [SUB, *urlsplit(SUB).path.split("/")]) else "no")
    say("failed:", ", ".join(failed) or "nothing")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
