package scan

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common/control"
)

type openEgress struct{}

func (openEgress) Control() (control.Func, error)              { return nil, nil }
func (openEgress) InterfaceFor(netip.Addr) *control.Interface { return nil }

// Synthetic keys: 32 bytes of 0x01 and 0x02.
const warpTestConfig = `{"type":"wireguard","tag":"p","address":["172.16.0.2/32"],
"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
"peers":[{"address":"127.0.0.1","port":2408,"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","allowed_ips":["0.0.0.0/0"]}]}`

func TestWARPPhaseSilentTarget(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan int, 8)
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, _, err := listener.ReadFrom(buffer)
			if err != nil {
				return
			}
			received <- n
		}
	}()
	port := int32(listener.LocalAddr().(*net.UDPAddr).Port)
	session, release, err := Acquire("warp-phase-test")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	response, err := Probe(session.Context(), session, openEgress{}, ProbeRequest{
		Spec:       Spec{Entries: []Entry{{CIDR: "127.0.0.1", Port: port}}, PortMode: "list"},
		MaxTargets: 1,
		WARP:       WARPOptions{Enabled: true, ConfigJSON: warpTestConfig, Attempts: 2, Timeout: 150 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Results) != 1 {
		t.Fatalf("results: %+v", response.Results)
	}
	result := response.Results[0]
	if result.Passed || result.Sent != 2 || result.Answered != 0 || result.FailedPhase != PhaseWARP || result.Error != "timeout" {
		t.Fatalf("result: %+v", result)
	}
	// A WireGuard handshake initiation is 148 bytes.
	if n := <-received; n != 148 {
		t.Fatalf("handshake is %d bytes", n)
	}
}

func TestWARPPhaseRejects(t *testing.T) {
	ctx := context.Background()
	if _, err := newProbePlan(ctx, ProbeRequest{WARP: WARPOptions{Enabled: true}, DNS: DNSOptions{Enabled: true}}); err == nil {
		t.Fatal("dns and warp ran together")
	}
	if _, err := newProbePlan(ctx, ProbeRequest{WARP: WARPOptions{Enabled: true, ConfigJSON: `{"type":"tailscale"}`}}); err == nil {
		t.Fatal("a tailscale endpoint passed")
	}
}
