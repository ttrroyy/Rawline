"""MRTT 2.5's go_client on desktops and in Rawline Mobile: the transport stays as it is.

Rawline adds what its app's VpnService and VK sign-in do: a private launch file (-config), an
in-process IPv4 stack behind a loopback SOCKS5 instead of a TUN descriptor, and TURN of the
bound VK or MAX account (qwdtt/turn_account.go).
"""
from pathlib import Path
import shutil
import sys

client = Path(sys.argv[1])
rawline = Path(__file__).resolve().parent.parent
# listen.go: the plain listener of qWDTT; the original sets SO_REUSEADDR through a Unix-only call.
for name in ("bridge_socks.go", "raw_netstack.go", "netstack_tuning.go", "turn_account.go", "account_dns.go", "listen.go"):
    shutil.copy(rawline / "qwdtt" / name, client / name)
shutil.copy(rawline / "mrtt" / "mrtt_config.go", client / "mrtt_config.go")
shutil.copy(rawline / "mrtt" / "mrtt_config_test.go", client / "mrtt_config_test.go")


def patch(name, old, new, count=1):
    path = client / name
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == count, f"MRTT {name} changed: {old[:60]!r}"
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


# Match the upstream cross-process lock on Windows as well.
store = "creds_teams_store.go"
source = (client / store).read_text(encoding="utf-8")
start = source.index("func lockTeamsStore()")
lock = source[start:source.index("func saveTeamsStored", start)]
patch(store, lock, "")
patch(store, '"golang.org/x/sys/unix"', "")
(client / "teams_lock_unix.go").write_text(
    '//go:build !windows\n\npackage main\n\nimport ("os"; "golang.org/x/sys/unix")\n\n' + lock,
    encoding="utf-8", newline="\n")
shutil.copy(rawline / "mrtt" / "teams_lock_windows.go", client / "teams_lock_windows.go")
patch("tun_fd.go", "package main\n", "//go:build !windows\n\npackage main\n")
(client / "tun_fd_windows.go").write_text('''package main

import (
	"context"
	"fmt"
	"os"
)

func recvTunFD(context.Context, string) (*os.File, error) {
	return nil, fmt.Errorf("Android FD mode is unavailable on Windows; use -config")
}
''', encoding="utf-8", newline="\n")
patch("main.go", "\tflag.Parse()\n", '''\trawlineConfig := flag.String("config", "", "private Rawline configuration")
\tflag.Parse()
\tif *rawlineConfig != "" {
\t\tif err := applyMRTTConfig(*rawlineConfig); err != nil {
\t\t\tlog.Fatalf("[MRTT] Config: %v", err)
\t\t}
\t}
''')
patch("main.go", '\t\t\tif strings.HasPrefix(rawConf, "RAWCONF:") {\n', '''\t\t\tif *rawlineConfig != "" && strings.HasPrefix(rawConf, "RAWCONF:") {
\t\t\t\tif err := rawlineServeRaw(ctx, disp, rawConf); err != nil {
\t\t\t\t\tlog.Printf("[MRTT] RAW bridge: %v", err)
\t\t\t\t}
\t\t\t\tcancel()
\t\t\t\treturn
\t\t\t}
\t\t\tif strings.HasPrefix(rawConf, "RAWCONF:") {
''')
# A refused or expired TURN comes again from the bound account, never from a dialog.
patch("vk_account.go", '''func fetchAccountVkCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
''', '''func fetchAccountVkCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
\tif activeTurnAccount != nil {
		if _, _, _, ok := getInjectedTurnCreds(link); !ok {
\t\t\tu, p, urls, err := activeTurnAccount.lease(ctx, link)
\t\t\tif err != nil {
\t\t\t\treturn "", "", nil, err
\t\t\t}
\t\t\tinjectTurnCreds(link, u, p, urls)
\t\t}
\t}
''')
patch("vk_account.go", '''\tdelete(injectedCredsByLink, link)
\tinjectedCredsMu.Unlock()
''', '''\tdelete(injectedCredsByLink, link)
\tinjectedCredsMu.Unlock()
\tif activeTurnAccount != nil {
\t\tactiveTurnAccount.forget(link)
\t}
''')

# Drop this block with the pin past MRTT 7aeedca, which has it.
# A guest request that reached no server (sleep, DNS, a network change) made no guest, so it must not use up
# the 20 registrations per 10 minutes: qwdtt/creds_teams.go has the same.
teams = "creds_teams.go"
patch(teams, "\t\tteamsRecent = append(teamsRecent, teamsLastFetch)\n", """\t\tif !errors.Is(err, errTeamsNotSent) {
\t\t\tteamsRecent = append(teamsRecent, teamsLastFetch)
\t\t}
""")
patch(teams, '\t"encoding/json"\n', '\t"encoding/json"\n\t"errors"\n')
patch(teams, "\t\treq, err := fhttp.NewRequestWithContext(", """\t\tvar connected atomic.Bool
\t\tctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
\t\t\tGotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
\t\t})
\t\treq, err := fhttp.NewRequestWithContext(""")
patch(teams, '\t"sync"\n', '\t"sync"\n\t"sync/atomic"\n')
patch(teams, '\tfhttp "github.com/bogdanfinn/fhttp"\n', '\tfhttp "github.com/bogdanfinn/fhttp"\n\t"github.com/bogdanfinn/fhttp/httptrace"\n')
patch(teams, "var (\n\tteamsMu ", 'var errTeamsNotSent = errors.New("нет соединения с сервером")\n\nvar (\n\tteamsMu ')
patch(teams, """\t\tresp, err := client.Do(req)
\t\tif err != nil {
\t\t\treturn nil, "", err
""", """\t\tresp, err := client.Do(req)
\t\tif err != nil {
\t\t\tif !connected.Load() {
\t\t\t\terr = fmt.Errorf("%w: %w", errTeamsNotSent, err)
\t\t\t}
\t\t\treturn nil, "", err
""")
patch(teams, """\t\tresp, date, err := post(ctx, url, contentType, body, headers)
\t\tif err != nil {
""", """\t\tresp, date, err := post(ctx, url, contentType, body, headers)
\t\tif err != nil && step != "guest" {
\t\t\t// The guest exists by now, so this attempt counts.
\t\t\treturn nil, fmt.Errorf("VK Teams %s: %v", step, err)
\t\t}
\t\tif err != nil {
""")

# The stack and account code build against the versions qWDTT pins.
import re
import subprocess
pinned = (rawline / "qwdtt" / "go.mod").read_text(encoding="utf-8")
modules = []
for module in ("github.com/coder/websocket", "github.com/klauspost/compress", "github.com/pierrec/lz4/v4",
               "github.com/vmihailenco/msgpack/v5", "golang.zx2c4.com/wireguard", "gvisor.dev/gvisor"):
    version = re.search(rf"^\s*{re.escape(module)} (v\S+)", pinned, re.M)
    assert version, f"qWDTT no longer pins {module}"
    modules.append(f"{module}@{version.group(1)}")
subprocess.run(["go", "get", *modules], cwd=client, check=True)
subprocess.run(["go", "mod", "tidy"], cwd=client, check=True)
