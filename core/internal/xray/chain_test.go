package xray

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A socks server on loopback behind a counter of the connections it took.
func countedSocks(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	inner := freePort(t)
	started(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}]}`, inner))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	hits := new(atomic.Int32)
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func() {
				defer client.Close()
				server, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", inner))
				if err != nil {
					return
				}
				defer server.Close()
				go func() { _, _ = io.Copy(server, client) }()
				_, _ = io.Copy(client, server)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, hits
}

// The config shape both clients build for a balancer inside a chain (XrayBalancers): the balancer is a loopback
// outbound, so an Xray hop can dial through it, and its own servers dial through the next hop.
func TestBalancerRunsAsAChainHop(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "reached") }))
	defer site.Close()
	member, memberHits := countedSocks(t)
	hop, hopHits := countedSocks(t)
	socks := func(tag string, port int, dialer string) string {
		stream := ""
		if dialer != "" {
			stream = fmt.Sprintf(`,"streamSettings":{"sockopt":{"dialerProxy":"%s"}}`, dialer)
		}
		return fmt.Sprintf(`{"tag":"%s","protocol":"socks","settings":{"address":"127.0.0.1","port":%d}%s}`, tag, port, stream)
	}
	const loopback = `{"tag":"%s","protocol":"loopback","settings":{"inboundTag":"rawline-bridge","sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":false}}}`
	const direct = `{"tag":"direct","protocol":"freedom"}`
	for name, outbounds := range map[string]string{
		// Exit balancer: its servers are dialed through the hop.
		"exit": strings.Join([]string{direct, socks("s1", member, "rawline-chain-config-1"), fmt.Sprintf(loopback, "rawline-chain-proxy"), socks("rawline-chain-config-1", hop, "")}, ","),
		// Entry balancer: the hop is dialed through it.
		"entry": strings.Join([]string{direct, socks("s1", member, ""), socks("rawline-chain-proxy", hop, "rawline-chain-config-1"), fmt.Sprintf(loopback, "rawline-chain-config-1")}, ","),
	} {
		t.Run(name, func(t *testing.T) {
			memberHits.Store(0)
			hopHits.Store(0)
			port := freePort(t)
			// The observatory never succeeds here, so only the fallback the clients add keeps the traffic off "direct".
			started(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"socks"}],"outbounds":[%s],
				"observatory":{"subjectSelector":["s1"],"probeURL":"http://127.0.0.1:1/","probeInterval":"1m"},
				"routing":{"balancers":[{"tag":"auto","selector":["s"],"strategy":{"type":"leastPing"},"fallbackTag":"s1"}],"rules":[
				{"type":"field","inboundTag":["in"],"outboundTag":"rawline-chain-proxy"},
				{"type":"field","network":"tcp,udp","balancerTag":"auto"}]}}`, port, outbounds))
			proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
			client := http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 5 * time.Second}
			response, err := client.Get(site.URL)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if string(body) != "reached" {
				t.Fatalf("body %q", body)
			}
			if memberHits.Load() == 0 || hopHits.Load() == 0 {
				t.Fatalf("traffic skipped a hop: balancer %d, hop %d", memberHits.Load(), hopHits.Load())
			}
		})
	}
}

// What XrayBalancers::Prepare repairs: Xray refuses a leastPing balancer without an observatory.
func TestObservedBalancerNeedsAnObservatory(t *testing.T) {
	instance, err := CreateXrayInstance(`{"log":{"loglevel":"none"},"outbounds":[{"tag":"s1","protocol":"freedom"}],"routing":{"balancers":[{"tag":"auto","selector":["s"],"strategy":{"type":"leastPing"}}],"rules":[{"type":"field","network":"tcp,udp","balancerTag":"auto"}]}}`)
	if err == nil {
		err = instance.Start()
		_ = instance.Close()
	}
	t.Logf("without an observatory: %v", err)
}
