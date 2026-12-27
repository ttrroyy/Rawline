// Package dnsorder checks the DNS rules both clients write for a WireGuard profile with several resolvers
// (appendDnsRoute, expandDnsRaces): the first one, the router's own, answers even when a public one is faster, and the
// next takes over when it is silent.
package dnsorder

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

type object = map[string]any

func resolver(t *testing.T, answer string, delay time.Duration, rcode int) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &mDNS.Server{PacketConn: conn, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, request *mDNS.Msg) {
		if answer == "" {
			return
		}
		time.Sleep(delay)
		response := new(mDNS.Msg).SetRcode(request, rcode)
		if rcode == mDNS.RcodeSuccess {
			record, _ := mDNS.NewRR(request.Question[0].Name + " 60 IN A " + answer)
			response.Answer = append(response.Answer, record)
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func TestTheFirstResolverAnswers(t *testing.T) {
	for name, test := range map[string]struct {
		first  string
		rcode  int
		answer string
		within time.Duration
	}{
		"slower":         {"192.0.2.1", mDNS.RcodeSuccess, "192.0.2.1", 1500 * time.Millisecond},
		"unknown name":   {"192.0.2.1", mDNS.RcodeNameError, "", 1500 * time.Millisecond},
		"silent":         {"", mDNS.RcodeSuccess, "192.0.2.2", 4 * time.Second},
		"server failure": {"192.0.2.1", mDNS.RcodeServerFailure, "192.0.2.2", 1500 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			// One at a time: the port freed below for the inbound could go to another case.
			ports := []int{resolver(t, test.first, 300*time.Millisecond, test.rcode), resolver(t, "192.0.2.2", 0, mDNS.RcodeSuccess)}
			listener, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			local := listener.LocalAddr().(*net.UDPAddr)
			_ = listener.Close()
			rules := []any{
				object{"action": "evaluate", "server": "a", "tag": "race0-0", "timeout": "2s"},
				object{"action": "evaluate", "server": "b", "tag": "race0-1"},
			}
			for _, tag := range []string{"race0-0", "race0-1"} {
				for _, rcode := range []string{"NOERROR", "NXDOMAIN"} {
					rules = append(rules, object{"match_response": tag, "response_rcode": rcode, "action": "respond"})
				}
			}
			rules = append(rules, object{"action": "predefined", "rcode": "SERVFAIL"})
			content, _ := json.Marshal(object{
				"log": object{"disabled": true},
				"dns": object{"servers": []any{
					object{"type": "udp", "tag": "a", "server": "127.0.0.1", "server_port": ports[0]},
					object{"type": "udp", "tag": "b", "server": "127.0.0.1", "server_port": ports[1]},
				}, "rules": rules},
				"inbounds": []any{object{"type": "direct", "tag": "in", "listen": "127.0.0.1", "listen_port": local.Port, "network": "udp"}},
				"route":    object{"rules": []any{object{"inbound": "in", "action": "hijack-dns"}}},
			})
			ctx := include.Context(context.Background())
			options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, content)
			if err != nil {
				t.Fatal(err)
			}
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			client := &mDNS.Client{Timeout: 8 * time.Second}
			began := time.Now()
			response, _, err := client.Exchange(new(mDNS.Msg).SetQuestion("example.org.", mDNS.TypeA), local.String())
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if len(response.Answer) > 0 {
				got = response.Answer[0].(*mDNS.A).A.String()
			}
			if got != test.answer || time.Since(began) > test.within {
				t.Fatalf("got %q (%s) after %s, want %q within %s", got, mDNS.RcodeToString[response.Rcode], time.Since(began), test.answer, test.within)
			}
		})
	}
}
