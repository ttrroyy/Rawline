//go:build linux && !android

package dpi

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What a rooted phone runs is a script, so an ordinary shell of root can try it.
func TestLiveRootScript(t *testing.T) {
	site := live(t)
	program, err := readEngine(os.Getenv("DPI_FOLDER"))
	if err != nil {
		t.Skip(err)
	}
	args, err := splitArgs("--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multidisorder:pos=1,midsld")
	if err != nil {
		t.Fatal(err)
	}
	strategy, err := readZapret(args)
	if err != nil {
		t.Fatal(err)
	}
	written, err := strategy.native(openBundled(), (&OutboundOptions{}).settings(), false)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	if err = written.write(folder); err != nil {
		t.Fatal(err)
	}
	program["quic-upgrade.lua"], program["wssize-retry.lua"] = quicUpgradeScript, youtubeScript
	for name, content := range program {
		if err = os.WriteFile(filepath.Join(folder, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const first = 41000
	shell := exec.Command("sh")
	input, _ := shell.StdinPipe()
	output, _ := shell.StdoutPipe()
	if err = shell.Start(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(input, rootScript(folder, first, append([]string{"--qnum=41000", "--fwmark=0x40000000", "--uid=0:0"}, written.args...)))
	said := make(chan string, 1)
	go func() {
		content, _ := io.ReadAll(output)
		said <- string(content)
	}()
	time.Sleep(3 * time.Second)
	rules := func() []byte {
		content, _ := exec.Command("iptables", "-t", "mangle", "-L", "rawline_dpi_41000_o", "-v", "-n").CombinedOutput()
		return content
	}
	before := rules()
	dial := net.Dialer{LocalAddr: &net.TCPAddr{Port: first + 7}, Timeout: 10 * time.Second}
	conn, err := dial.Dial("tcp4", resolve(t, site).String())
	if err == nil {
		err = openSite(t.Context(), conn, site)
	}
	after := rules()
	_ = input.Close()
	done := make(chan string, 1)
	go func() {
		all := <-said
		_ = shell.Wait()
		done <- all
	}()
	select {
	case all := <-done:
		t.Logf("rules before:\n%s\nafter:\n%s\nthe engine said: %s", before, after, all)
	case <-time.After(8 * time.Second):
		_ = shell.Process.Kill()
		t.Error("the shell did not end with its input")
	}
	if err != nil {
		t.Errorf("the site did not open: %v", err)
	}
	left, _ := exec.Command("iptables-save", "-t", "mangle").CombinedOutput()
	if strings.Contains(string(left), "rawline_dpi") {
		t.Errorf("rules were left behind:\n%s", left)
	}
}
