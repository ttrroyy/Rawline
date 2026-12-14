package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTarvisWindowsUnderlay(t *testing.T) {
	for _, bad := range []string{"", "127.0.0.1", "0.0.0.0", "::1", "2001:db8::1"} {
		if _, err := (tarvisNetwork{v4: 5, dns: net.ParseIP(bad)}).args(nil); err == nil {
			t.Fatal(bad)
		}
	}
	cfg := validWdttPlusConfig()
	args, err := (tarvisNetwork{v4: 5, v6: 7, dns: net.ParseIP("192.0.2.1")}).args(wdttPlusArgs(&cfg))
	if err != nil || !strings.HasSuffix(strings.Join(args, " "), "-underlay-v4 5 -underlay-v6 7 -underlay-dns 192.0.2.1") {
		t.Fatal("missing Windows startup flags", err)
	}
}

func TestTarvisAcceptsCellularLinksAndIPv6OnlyDNS(t *testing.T) {
	for _, c := range []struct {
		ifType         uint32
		usable, onLink bool
	}{{6, true, false}, {71, true, false}, {23, true, true}, {243, true, true}, {244, true, true}, {53, false, false}, {24, false, false}} {
		if usable, onLink := tarvisUnderlay(c.ifType); usable != c.usable || onLink != c.onLink {
			t.Fatalf("type %d: %v %v", c.ifType, usable, onLink)
		}
	}
	if dns := tarvisAdapterDNS(nil); !dns.Equal(tarvisFallbackDNS) {
		t.Fatal("no IPv4 DNS on the adapter must fall back", dns)
	}
	if _, err := (tarvisNetwork{v4: 5, dns: tarvisAdapterDNS(nil)}).args(nil); err != nil {
		t.Fatal(err)
	}
}

func TestTarvisBundledStartup(t *testing.T) {
	binary := os.Getenv("RAWLINE_TEST_TARVIS")
	if binary == "" {
		t.Skip("requires packaged TARVIS binary")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(filepath.Dir(exe), "wdttplus-client.exe")
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dest)
	_, err = file.Write(data)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatal("copy test client", err, closeErr)
	}
	t.Setenv("LocalAppData", t.TempDir())
	reached := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer fixture" {
			select {
			case reached <- struct{}{}:
			default:
			}
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	c := validWdttPlusConfig()
	c.Peer = "127.0.0.1:56000"
	c.Hashes = accountGroups(c.Workers)
	args, err := (tarvisNetwork{v4: 5, dns: net.ParseIP("192.0.2.1")}).args(wdttPlusArgs(&c))
	if err != nil {
		t.Fatal(err)
	}
	child, err := startWdttPlusChild(args, c.DeviceID, wdttPlusStartLine(c.Hashes, c.Password, c.SOCKSUser, c.SOCKSPass), "RAWLINE_TURN_ACCOUNT_URL="+server.URL, "RAWLINE_TURN_ACCOUNT_KEY=fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer child.stop()
	go io.Copy(io.Discard, child.output)
	select {
	case <-reached:
	case <-child.done:
		t.Fatalf("TARVIS exited before TURN request, status %v", child.command.ProcessState)
	case <-time.After(15 * time.Second):
		t.Fatal("no local TURN request")
	}
}
