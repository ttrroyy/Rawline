"""MRTT 1.5's go_client on desktops and in Rawline Mobile: the transport stays as it is.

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
for name in ("bridge_socks.go", "raw_netstack.go", "netstack_tuning.go", "turn_account.go", "listen.go"):
    shutil.copy(rawline / "qwdtt" / name, client / name)
shutil.copy(rawline / "mrtt" / "mrtt_config.go", client / "mrtt_config.go")
shutil.copy(rawline / "mrtt" / "mrtt_config_test.go", client / "mrtt_config_test.go")


def patch(name, old, new, count=1):
    path = client / name
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == count, f"MRTT {name} changed: {old[:60]!r}"
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


# The packet device is the in-process stack, not an Android descriptor.
patch("dispatcher.go", '\t"os"\n', '\t"io"\n')
patch("dispatcher.go", "tunFile       *os.File", "tunFile       io.ReadWriteCloser")
patch("dispatcher.go", "func (d *Dispatcher) AttachTUN(f *os.File) {", "func (d *Dispatcher) AttachTUN(f io.ReadWriteCloser) {")
patch("dispatcher.go", 'rawDiagf("readLoop: разблокирован, начинаю читать из tunFile (fd=%v)", d.tunFile.Fd())',
      'rawDiagf("readLoop: packet device ready")')
patch("tun_fd.go", "package main\n", "//go:build !windows\n\npackage main\n")
(client / "tun_fd_windows.go").write_text('''package main

import (
	"fmt"
	"os"
)

func recvTunFD(string) (*os.File, error) {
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
