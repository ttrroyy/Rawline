package obfs

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

// TestLiveProfiles takes the profiles just as the clients export them through the whole core to real servers:
// ppp-e2e.yml runs xl2tpd, pptpd and strongSwan and names them in VPN_SERVER.
func TestLiveProfiles(t *testing.T) {
	server := os.Getenv("VPN_SERVER")
	if server == "" {
		t.Skip("no server")
	}
	ca, err := os.ReadFile(os.Getenv("VPN_CA"))
	if err != nil {
		t.Fatal(err)
	}
	account := func(kind string, port int, more map[string]any) map[string]any {
		profile := map[string]any{"type": kind, "tag": "vpn", "server": server, "server_port": port, "username": "alice", "password": "test-password"}
		for key, value := range more {
			profile[key] = value
		}
		return profile
	}
	for _, test := range []struct {
		name    string
		profile map[string]any
		refused bool
	}{
		{"L2TP", account("l2tp", 1701, map[string]any{"psk": ""}), false},
		{"L2TP with the port of older profiles", account("l2tp", 500, map[string]any{"psk": ""}), false},
		{"L2TP with a wrong password", account("l2tp", 1701, map[string]any{"password": "wrong"}), true},
		{"L2TP over IPsec", account("l2tp", 500, map[string]any{"psk": "test-key"}), false},
		{"L2TP over IPsec with L2TP's port", account("l2tp", 1701, map[string]any{"psk": "test-key"}), false},
		{"L2TP over IPsec with a wrong key", account("l2tp", 500, map[string]any{"psk": "wrong"}), true},
		{"PPTP", account("pptp", 1723, nil), false},
		{"PPTP that does not insist on encryption", account("pptp", 1723, map[string]any{"no_encryption": true}), false},
		{"PPTP with a wrong password", account("pptp", 1723, map[string]any{"password": "wrong"}), true},
		{"IKEv2 with a password", account("ikev2", 500, map[string]any{"psk": "", "local_id": "", "remote_id": "vpn.example", "ca": string(ca)}), false},
		{"IKEv2 with a wrong password", account("ikev2", 500, map[string]any{"password": "wrong", "remote_id": "vpn.example", "ca": string(ca)}), true},
		{"IKEv2 whose certificate nobody vouches for", account("ikev2", 500, map[string]any{"remote_id": "vpn.example", "ca": ""}), true},
		{"IKEv2 with a key", account("ikev2", 500, map[string]any{"username": "", "password": "", "psk": "test-key", "local_id": "phone.example", "remote_id": "vpn.example"}), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			outbounds, endpoints := Registries()
			ctx, cancel := context.WithTimeout(box.Context(context.Background(), include.InboundRegistry(), outbounds, endpoints,
				include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry()), time.Minute)
			defer cancel()
			config, _ := json.Marshal(map[string]any{"log": map[string]any{"disabled": true}, "outbounds": []any{test.profile}})
			options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err = instance.Start(); err != nil {
				t.Fatal(err)
			}
			outbound, found := instance.Outbound().Outbound("vpn")
			if !found {
				t.Fatal("no outbound")
			}
			client := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return outbound.DialContext(ctx, network, M.ParseSocksaddr(address))
			}}, Timeout: 40 * time.Second}
			started := time.Now()
			reply, err := client.Get(os.Getenv("VPN_URL"))
			if test.refused {
				if err == nil {
					_ = reply.Body.Close()
					t.Fatal("it connected")
				}
				_, reason, _ := strings.Cut(err.Error(), `": `)
				t.Logf("refused after %.1f s: %s", time.Since(started).Seconds(), reason)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer reply.Body.Close()
			size, err := io.Copy(io.Discard, reply.Body)
			if err != nil || size != reply.ContentLength {
				t.Fatalf("%d of %d bytes: %v", size, reply.ContentLength, err)
			}
			t.Logf("%d MB, %.0f Mbit/s", size>>20, float64(size)*8/1e6/time.Since(started).Seconds())
		})
	}
}
