package mobile

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	M "github.com/sagernet/sing/common/metadata"
)

func TestLanUseCountsOtherDevices(t *testing.T) {
	now := time.Now()
	connection := func(inbound, source string, closed time.Duration) *trafficcontrol.TrackerMetadata {
		return &trafficcontrol.TrackerMetadata{
			Metadata: adapter.InboundContext{Inbound: inbound, Source: M.ParseSocksaddr(source)}, ClosedAt: now.Add(-closed),
		}
	}
	clients, last := lanUse([]*trafficcontrol.TrackerMetadata{
		connection("mixed-in", "192.168.43.10:5000", 0), connection("http-in", "192.168.43.10:5001", 0),
		connection("mixed-in", "127.0.0.1:5002", 0), connection("tun-in", "172.19.0.1:5003", 0),
	}, []*trafficcontrol.TrackerMetadata{connection("lan-in", "192.168.43.11:5004", 30*time.Second), connection("lan-in", "192.168.43.12:5005", 5*time.Minute)}, now)
	if clients != 2 || !last.Equal(now) {
		t.Fatalf("%d devices, last %v", clients, last)
	}
	clients, last = lanUse([]*trafficcontrol.TrackerMetadata{connection("mixed-in", "127.0.0.1:5002", 0)},
		[]*trafficcontrol.TrackerMetadata{connection("lan-in", "192.168.43.12:5005", 5*time.Minute)}, now)
	if clients != 0 || !last.Equal(now.Add(-5*time.Minute)) {
		t.Fatalf("idle: %d devices, last %v", clients, last)
	}
}
