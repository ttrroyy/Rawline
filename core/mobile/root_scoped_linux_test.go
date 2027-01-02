package mobile

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRootScopedDNSRules(t *testing.T) {
	c := &rootTunConfig{rejectScopedDNS: true, netID: 100, captureUIDs: []rootUIDRange{{Start: 10000, End: 19999}}}
	rules := rootScopedDNSRules(c)
	if len(rules) != 3 {
		t.Fatal(rules)
	}
	for _, rule := range rules {
		if line := strings.Join(rule, " "); !strings.HasPrefix(line, "-d fe80::/10 ") || !strings.Contains(line, "--mark 0x64/0xffff -j REJECT") {
			t.Fatal(line)
		}
	}
	c.rejectScopedDNS = false
	if rules = rootScopedDNSRules(c); rules != nil {
		t.Fatal("a network with no other server must keep its only one: ", rules)
	}
}

// Needs root and a network namespace of its own: ROOT_SCOPED_DNS is the address of a resolver on a link there, fe80::53%link.
func TestLiveRootScopedDNS(t *testing.T) {
	server := os.Getenv("ROOT_SCOPED_DNS")
	if server == "" {
		t.Skip("ROOT_SCOPED_DNS is not set")
	}
	ask := func() error {
		conn, err := net.Dial("udp6", "["+server+"]:53")
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = conn.Write([]byte("question")); err != nil {
			return err
		}
		_, err = conn.Read(make([]byte, 64))
		return err
	}
	if err := ask(); err != nil {
		t.Fatal("the resolver does not answer: ", err)
	}
	for _, reject := range []string{"false", "true"} {
		session, err := NewRootTun(`{"tproxy_port":7893,"dns_port":5533,"ipv6":true,"capture_uids":[{"start":0,"end":19999}],"reject_scoped_dns":` + reject + `}`)
		if err != nil {
			t.Fatal(err)
		}
		err = ask()
		t.Logf("captured, reject_scoped_dns %s: %v", reject, err)
		if refused := errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ECONNREFUSED); refused != (reject == "true") {
			t.Errorf("reject_scoped_dns %s: %v", reject, err)
		}
		_ = session
		if err = RootCleanup(); err != nil {
			t.Error(err)
		}
		if err = ask(); err != nil {
			t.Error("after the session: ", err)
		}
	}
}
