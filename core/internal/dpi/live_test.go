package dpi

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

// The live checks need the internet and, for the packet engine, root: DPI_LIVE=1. DPI_SITE is a name a filter in front of
// this computer drops; the checks then prove that the strategies get past it.
func live(t *testing.T) string {
	t.Helper()
	if os.Getenv("DPI_LIVE") == "" {
		t.Skip("DPI_LIVE is not set")
	}
	if site := os.Getenv("DPI_SITE"); site != "" {
		return site
	}
	return "www.youtube.com"
}

func openSite(ctx context.Context, conn net.Conn, site string) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	secure := tls.Client(conn, &tls.Config{ServerName: site, NextProtos: []string{"http/1.1"}})
	if err := secure.HandshakeContext(ctx); err != nil {
		return err
	}
	request, _ := http.NewRequest(http.MethodGet, "https://"+site+"/", nil)
	if err := request.Write(secure); err != nil {
		return err
	}
	head := make([]byte, 9)
	if _, err := io.ReadFull(secure, head); err != nil {
		return err
	}
	if !bytes.HasPrefix(head, []byte("HTTP/1.")) {
		return fmt.Errorf("the answer is %q", head)
	}
	return nil
}

func resolve(t *testing.T, site string) netip.AddrPort {
	t.Helper()
	addresses, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", site)
	if err != nil {
		t.Fatal(err)
	}
	return netip.AddrPortFrom(addresses[0].Unmap(), 443)
}

func TestLiveSocketStrategies(t *testing.T) {
	site := live(t)
	to := resolve(t, site)
	raw, err := net.Dial("tcp4", to.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("without a strategy: %v", openSite(t.Context(), raw, site))
	for name, options := range map[string]OutboundOptions{
		"split":    {Engine: EngineByeDPI, Strategy: "-s1+s"},
		"disorder": {Engine: EngineByeDPI, Strategy: "-d1+s"},
		"oob":      {Engine: EngineByeDPI, Strategy: "-o1+s"},
		// On the runners of Actions the site is a few hops away, a fake that lives longer would reach it.
		"fake ttl": {Engine: EngineByeDPI, Strategy: "-f2+s -t1 -n www.google.com"},
		"fake md5": {Engine: EngineByeDPI, Strategy: "-f2+s -S -n www.google.com"},
		"record":   {Engine: EngineByeDPI, Strategy: "-r1+s -s1+s"},
		"auto":     {Engine: EngineByeDPI, Strategy: "-T2 -At,s -s1+s"},
	} {
		p, _, err := options.compile(openBundled())
		if errors.Is(err, errNoFakes) || errors.Is(err, errOnlyLinux) {
			t.Logf("%s: %v", name, err)
			continue
		}
		if err != nil {
			t.Fatal(name, err)
		}
		start := time.Now()
		if err = openSite(t.Context(), through(t, newEngine(p), to), site); err != nil {
			t.Errorf("%s: %v", name, err)
		} else {
			t.Logf("%s: %v", name, time.Since(start).Round(time.Millisecond))
		}
	}
}

func TestLivePacketEngine(t *testing.T) {
	site := live(t)
	if _, err := engineFiles(); err != nil {
		t.Skip(err)
	}
	if err := checkPrivilege(); err != nil {
		t.Skip(err)
	}
	folder := os.Getenv("DPI_FOLDER")
	if folder == "" {
		folder = t.TempDir()
	}
	if engineInstalled(folder) != nil {
		if err := installEngine(t.Context(), http.DefaultClient, folder); err != nil {
			t.Fatal(err)
		}
	}
	to := resolve(t, site)
	source := openBundled()
	var running []*nativeEngine
	failed := 0
	for _, preset := range source.presets() {
		if preset.Engine != EngineZapret {
			continue
		}
		options := OutboundOptions{Engine: EngineZapret, Preset: preset.ID, Hosts: []string{site}, IPSet: "loaded", YouTube: "ws-disorder"}
		_, strategy, err := options.compile(source)
		if err != nil {
			t.Fatal(err)
		}
		n, err := newNativeEngine(t.Context(), log.NewNOPFactory().Logger(), folder, strategy, source, options.settings(), option.DialerOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err = n.start(); err != nil {
			t.Errorf("%s: %v", preset.ID, err)
			continue
		}
		running = append(running, n)
		start := time.Now()
		conn, err := n.DialContext(t.Context(), "tcp", M.SocksaddrFromNetIP(to))
		if err == nil {
			err = openSite(t.Context(), conn, site)
		}
		took := time.Since(start).Round(time.Millisecond)
		if err != nil {
			// Not every strategy suits every network, but without a filter in the way most have to work.
			failed++
			t.Logf("%s: %v after %v", preset.ID, err, took)
		} else {
			t.Logf("%s: %v", preset.ID, took)
		}
		// Two at a time, to see that they do not disturb one another.
		if len(running) == 2 {
			_ = running[0].Close()
			running = running[1:]
		}
	}
	if failed > 4 {
		t.Errorf("%d strategies do not open the site", failed)
	}
	for _, n := range running {
		if err := n.alive(); err != nil {
			t.Error(err)
		}
		_ = n.Close()
	}
	if left, _ := filepath.Glob("/var/tmp/" + runPrefix + "*"); len(left) > 0 {
		t.Error("folders of stopped engines are left: ", left)
	}
}

type plainDialer struct{}

func (plainDialer) DialContext(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, to.String())
}

func (plainDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return net.ListenPacket("udp", "")
}

// TestLiveTelegram asks every data centre for the first step of a key exchange, which needs no account.
func TestLiveTelegram(t *testing.T) {
	live(t)
	for _, cloudflare := range []bool{false, true} {
		owner := newTelegram(log.NewNOPFactory().Logger(), openBundled(), cloudflare, nil)
		for dc := 1; dc <= 5; dc++ {
			to := M.ParseSocksaddrHostPort(telegramAddress[dc], 443)
			conn := owner.conn(plainDialer{}, nil, to)
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
			start := time.Now()
			err := telegramAnswers(conn, int16(dc))
			way := "directly"
			if conn.web != nil {
				way = conn.web.conn.(*tls.Conn).ConnectionState().ServerName
			}
			_ = conn.Close()
			if err != nil {
				t.Errorf("DC%d: %v (%s)", dc, err, way)
				continue
			}
			t.Logf("DC%d, Cloudflare %v: %v through %s", dc, cloudflare, time.Since(start).Round(time.Millisecond), way)
		}
	}
}
