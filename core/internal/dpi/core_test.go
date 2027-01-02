package dpi

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxService "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// core runs the profiles the way the clients do: the whole core, started with their JSON.
func core(t *testing.T, profiles ...string) (adapter.OutboundManager, error) {
	t.Helper()
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	Register(outbounds)
	resolvers := dns.NewTransportRegistry()
	local.RegisterTransport(resolvers)
	ctx := box.Context(t.Context(), inbound.NewRegistry(), outbounds, endpoint.NewRegistry(), resolvers, boxService.NewRegistry(), certificate.NewRegistry())
	text := `{"log":{"level":"warn"},"dns":{"servers":[{"type":"local","tag":"dns"}]},"route":{"default_domain_resolver":"dns"},"outbounds":[` + strings.Join(profiles, ",") + `]}`
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance.Outbound(), instance.Start()
}

func liveFolder(t *testing.T) string {
	if folder := os.Getenv("DPI_FOLDER"); folder != "" {
		return strings.ReplaceAll(folder, `\`, "/")
	}
	return strings.ReplaceAll(t.TempDir(), `\`, "/")
}

func openPage(ctx context.Context, way N.Dialer, address string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, to string) (net.Conn, error) {
		return way.DialContext(ctx, network, M.ParseSocksaddr(to))
	}}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	answer, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return err
	}
	return answer.Body.Close()
}

// openQUIC opens the page over HTTP/3 alone.
func openQUIC(ctx context.Context, way N.Dialer, address string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	transport := &http3.Transport{Dial: func(ctx context.Context, to string, secure *tls.Config, config *quic.Config) (*quic.Conn, error) {
		host, _, _ := net.SplitHostPort(to)
		found, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		peer := M.SocksaddrFrom(found[0].Unmap(), 443)
		conn, err := way.ListenPacket(ctx, peer)
		if err != nil {
			return nil, err
		}
		return quic.Dial(ctx, conn, peer.UDPAddr(), secure, config)
	}}
	defer transport.Close()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	answer, err := transport.RoundTrip(request)
	if err != nil {
		return err
	}
	if answer.ProtoMajor != 3 {
		return fmt.Errorf("HTTP/%d", answer.ProtoMajor)
	}
	return answer.Body.Close()
}

func TestLiveCoreByeDPI(t *testing.T) {
	site := "https://" + live(t) + "/"
	strategies := map[string]string{"split": "-s1+s", "disorder": "-d1+s", "record": "-r1+s -s1+s", "auto": "-T2 -At,r,s -s1+s", "udp": "-Ku -a3 -An -s1+s"}
	if decoysSupported {
		strategies["fake"] = "-f-1 -t1 -n www.google.com"
	}
	var profiles []string
	for name, strategy := range strategies {
		profiles = append(profiles, fmt.Sprintf(`{"type":"dpi","tag":%q,"engine":"byedpi","strategy":%q}`, name, strategy))
	}
	profiles = append(profiles, `{"type":"dpi","tag":"telegram","engine":"tgws","cloudflare":true}`)
	outbounds, err := core(t, profiles...)
	if err != nil {
		t.Fatal(err)
	}
	for name := range strategies {
		way, _ := outbounds.Outbound(name)
		if err := openPage(t.Context(), way, site); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := openQUIC(t.Context(), way, "https://www.google.com/generate_204"); err != nil {
			t.Errorf("%s, QUIC: %v", name, err)
		}
	}
	way, _ := outbounds.Outbound("telegram")
	if err := openPage(t.Context(), way, "http://"+telegramCheckHost+"/"); err != nil {
		t.Error("Telegram: ", err)
	}
}

// TestLiveCoreZapret downloads the engine by itself, as at the first connection, and lets it work on TCP and QUIC.
func TestLiveCoreZapret(t *testing.T) {
	site := live(t)
	folder := liveFolder(t)
	profile := func(extra string) string {
		return fmt.Sprintf(`{"type":"dpi","tag":"z","engine":"zapret2","preset":"flowseal:general","hosts":[%q,"google.com"],"ipset":"any","folder":%q%s}`, site, folder, extra)
	}
	if _, unsupported := engineFiles(); unsupported != nil || checkPrivilege() != nil {
		// No spare way: it does not start and says why. Only a test of many profiles goes on, and then this one answers nothing.
		if _, err := core(t, profile("")); err == nil {
			t.Error("it started without the rights")
		} else {
			t.Log(err)
		}
		outbounds, err := core(t, profile(`,"probe":true`), `{"type":"dpi","tag":"b","engine":"byedpi","strategy":"-s1+s"}`)
		if err != nil {
			t.Fatal(err)
		}
		way, _ := outbounds.Outbound("z")
		if err = openPage(t.Context(), way, "https://"+site+"/"); err == nil {
			t.Error("a page was opened past the engine")
		}
		way, _ = outbounds.Outbound("b")
		if err = openPage(t.Context(), way, "https://"+site+"/"); err != nil {
			t.Error("the other profile of the test: ", err)
		}
		return
	}
	start := time.Now()
	outbounds, err := core(t, profile(""))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: started in %v", runtime.GOOS, time.Since(start).Round(time.Millisecond))
	way, _ := outbounds.Outbound("z")
	if err = openPage(t.Context(), way, "https://"+site+"/"); err != nil {
		t.Error(err)
	}
	if err = openQUIC(t.Context(), way, "https://www.google.com/generate_204"); err != nil {
		t.Error("QUIC: ", err)
	}
}
