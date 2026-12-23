package relay

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The filter runs in a real shell on a profile as wgcf writes it.
func TestFreeWarpWithoutIPv6(t *testing.T) {
	script, err := buildFreeWarpInstallScript(1280)
	if err != nil || strings.Count(script, "disable_ipv6 2>/dev/null") != 1 {
		t.Fatalf("the IPv4 fallback is not in the installer: %v", err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	const profile = "[Interface]\nPrivateKey = a+b/c=\nAddress = 172.16.0.2/32, 2001:db8::2/128\nDNS = 1.1.1.1\nMTU = 1280\n" +
		"[Peer]\nPublicKey = d+e/f=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408\n"
	for disabled, want := range map[string]string{
		"0": profile,
		"1": strings.NewReplacer(", 2001:db8::2/128", "", ", ::/0", "").Replace(profile),
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "p"), []byte(profile), 0600); err != nil {
			t.Fatal(err)
		}
		c := exec.Command(bash, "-c", "sysctl() { echo "+disabled+"; }\nset -e\nRAW_PROFILE=p\n"+freeWarpIPv4Fallback)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		got, _ := os.ReadFile(filepath.Join(dir, "p"))
		if string(got) != want {
			t.Fatalf("disable_ipv6=%s:\n%s", disabled, got)
		}
	}
}
