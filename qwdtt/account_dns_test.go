package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestAccountDNSFallsBackToTheSystem(t *testing.T) {
	silent := startFakeDNS(t, "silent", "")
	chain := newDNSChain("test", []dnsUpstream{{kind: "udp", addr: silent.addr()}, {kind: "system", backup: true}})
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return &chainConn{chain: chain, ctx: ctx}, nil
	}}
	query := func() []byte {
		// localhost: система знает его без сети, а Go-резолвер иначе взял бы его из hosts.
		return []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 0, 1, 0, 1}
	}
	reply, err := chain.resolve(context.Background(), query())
	if err != nil {
		t.Fatal(err)
	}
	if silent.count.Load() == 0 {
		t.Error("own DNS was not asked first")
	}
	if n := len(reply); n < 4 || net.IP(reply[n-4:]).String() != "127.0.0.1" {
		t.Errorf("system reply %x", reply)
	}
	answering := startFakeDNS(t, "answer", "192.0.2.7")
	chain.upstreams[0].addr, chain.failedUntil = answering.addr(), map[int]time.Time{}
	addresses, err := resolver.LookupHost(context.Background(), "calls.example.test")
	if err != nil || len(addresses) == 0 || addresses[0] != "192.0.2.7" {
		t.Errorf("own DNS: %v %v", addresses, err)
	}
}

// Таймауты после сна не должны съедать лимит регистраций: гостей они не создают.
func TestTeamsBudgetIgnoresRequestsThatReachedNoServer(t *testing.T) {
	good := fakeTeams(t, time.Now(), goodTurnReply())
	broken := ""
	withFakeSource(t, func(ctx context.Context, url, ct, body string, h map[string]string) (map[string]interface{}, string, error) {
		if broken == "all" || broken == "later" && url == teamsOKURL {
			return nil, "", fmt.Errorf("%w: %w", errTeamsUnreachable, errors.New("i/o timeout"))
		}
		return good(ctx, url, ct, body, h)
	})
	fetch := func() error {
		teamsLastFetch = time.Time{}
		_, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0)
		return err
	}
	broken = "all"
	for range teamsBudget {
		if fetch() == nil {
			t.Fatal("want error")
		}
	}
	if len(teamsRecent) != 0 {
		t.Fatalf("%d of the budget spent on requests that reached no server", len(teamsRecent))
	}
	broken = "later"
	if fetch() == nil || len(teamsRecent) != teamsAttempts {
		t.Fatalf("guests already made were not counted: %d", len(teamsRecent))
	}
	broken, teamsRecent = "", nil
	if err := fetch(); err != nil {
		t.Fatal(err)
	}
}
