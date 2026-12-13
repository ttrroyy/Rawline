package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

func writeMRTTConfig(t *testing.T, c map[string]any) string {
	path := filepath.Join(t.TempDir(), "mrtt.json")
	body, _ := json.Marshal(c)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func baseMRTTConfig() map[string]any {
	return map[string]any{
		"peer": "203.0.113.5:56000", "password": "secret", "device_id": "rawline-device", "workers": 18,
		"listen": "127.0.0.1:40001", "socks": "127.0.0.1:40002", "socks_user": "u", "socks_pass": "p",
	}
}

func TestMRTTConfigNeedsOneSourceOfTURN(t *testing.T) {
	none := baseMRTTConfig()
	if _, err := readMRTTConfig(writeMRTTConfig(t, none)); err == nil {
		t.Fatal("a config without an account or binding was accepted")
	}
	both := baseMRTTConfig()
	both["turn_account"] = map[string]any{"provider": "vk", "token": "t", "device_id": "d"}
	both["binding"] = map[string]any{"provider": "vk", "url": "https://203.0.113.5:56002/api/turn-binding",
		"grant": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "dns": "t.example.com", "dk": "0123456789abcdef"}
	if _, err := readMRTTConfig(writeMRTTConfig(t, both)); err == nil {
		t.Fatal("a config with both sources was accepted")
	}
	delete(both, "turn_account")
	if _, err := readMRTTConfig(writeMRTTConfig(t, both)); err != nil {
		t.Fatalf("server binding rejected: %v", err)
	}
	binding := both["binding"].(map[string]any)
	binding["dns"] = ""
	if _, err := readMRTTConfig(writeMRTTConfig(t, both)); err == nil {
		t.Fatal("partial MDTT settings were accepted")
	}
}

func TestMRTTPinnedHTTPSBinding(t *testing.T) {
	for _, provider := range []string{"vk", "max"} {
		c := baseMRTTConfig()
		b := map[string]any{"provider": provider, "url": "https://203.0.113.5:56002/api/turn-binding", "grant": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "pin": "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
		c["binding"] = b
		if _, err := readMRTTConfig(writeMRTTConfig(t, c)); err != nil {
			t.Fatal(err)
		}
		b["dns"] = "dns.example.org"
		if _, err := readMRTTConfig(writeMRTTConfig(t, c)); err == nil {
			t.Fatal("missing MDTT key accepted")
		}
		delete(b, "dns")
		delete(b, "pin")
		if _, err := readMRTTConfig(writeMRTTConfig(t, c)); err == nil {
			t.Fatal("unpinned HTTPS binding accepted")
		}
	}
}

func TestMRTTServerBindingGoesToTheClientEnvironment(t *testing.T) {
	c := baseMRTTConfig()
	c["binding"] = map[string]any{"provider": "max", "url": "https://203.0.113.5:56002/api/turn-binding",
		"grant": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "pin": "sha256/x", "dns": "t.example.com", "dk": "0123456789abcdef"}
	// main() owns the flags; register the ones a config sets.
	for _, name := range []string{"peer", "password", "device-id", "n", "listen", "vk-auth", "captcha-mode", "go-dns",
		"dns-fallback", "obfs", "notls", "mode", "turn", "diag-key", "diag-ports"} {
		if flag.Lookup(name) == nil {
			flag.String(name, "", "")
		}
	}
	for _, name := range []string{"MRTT_BINDING_PROVIDER", "MRTT_BINDING_URL", "MRTT_BINDING_GRANT", "MRTT_BINDING_PIN",
		"MRTT_BINDING_DNS_DOMAIN", "MRTT_BINDING_DNS_KEY", "MRTT_DNS_TUNNEL_BIN"} {
		t.Setenv(name, "")
	}
	t.Chdir(t.TempDir())
	if err := applyMRTTConfig(writeMRTTConfig(t, c)); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("MRTT_BINDING_PROVIDER") != "max" || os.Getenv("MRTT_BINDING_DNS_DOMAIN") != "t.example.com" ||
		filepath.Base(os.Getenv("MRTT_DNS_TUNNEL_BIN")) == "" || flag.Lookup("vk-auth").Value.String() != "account" ||
		flag.Lookup("mode").Value.String() != "rawtun" || rawlineSOCKS.address != "127.0.0.1:40002" {
		t.Fatal("binding environment or flags missing")
	}
}

func TestMRTTTeamsIsExplicitAndExclusive(t *testing.T) {
	c := baseMRTTConfig()
	c["teams"] = true
	if _, err := readMRTTConfig(writeMRTTConfig(t, c)); err != nil {
		t.Fatal(err)
	}
	c["turn_account"] = map[string]any{"provider": "vk", "token": "t", "device_id": "d"}
	if _, err := readMRTTConfig(writeMRTTConfig(t, c)); err == nil {
		t.Fatal("teams with account accepted")
	}
}
