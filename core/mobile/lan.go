package mobile

import (
	"io"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/common/trafficcontrol"
)

// The inbounds that other devices of the local network connect to, by the names the apps give them.
var lanInbounds = map[string]bool{"mixed-in": true, "http-in": true, "lan-in": true}

// A device between two requests still counts as connected.
const lanClientLinger = time.Minute

// lanUse reads the devices that use the shared proxy and when one last did, the zero time when none has.
func lanUse(open, closed []*trafficcontrol.TrackerMetadata, now time.Time) (clients int, last time.Time) {
	devices := make(map[netip.Addr]bool)
	seen := func(connection *trafficcontrol.TrackerMetadata, at time.Time) {
		source := connection.Metadata.Source.Addr.Unmap()
		if !lanInbounds[connection.Metadata.Inbound] || !source.IsValid() || source.IsLoopback() {
			return
		}
		if at.After(last) {
			last = at
		}
		if now.Sub(at) < lanClientLinger {
			devices[source] = true
		}
	}
	for _, connection := range open {
		seen(connection, now)
	}
	for _, connection := range closed {
		seen(connection, connection.ClosedAt)
	}
	return len(devices), last
}

func (i *Instance) lanState() (clients int, idle time.Duration) {
	if !i.running() || i.traffic == nil {
		return 0, 0
	}
	now := time.Now()
	clients, last := lanUse(i.traffic.Connections(), i.traffic.ClosedConnections(), now)
	i.statusAccess.Lock()
	defer i.statusAccess.Unlock()
	// The list of closed connections is short: what an earlier look saw stays known.
	if i.lanSeen.IsZero() {
		i.lanSeen = now
	}
	if last.After(i.lanSeen) {
		i.lanSeen = last
	}
	return clients, now.Sub(i.lanSeen)
}

// LanClients is how many other devices use the proxy shared with the local network.
func (i *Instance) LanClients() int32 {
	clients, _ := i.lanState()
	return int32(clients)
}

// LanIdleSeconds is how long no other device has used it, counted from the first call at the earliest: ask about once a minute.
func (i *Instance) LanIdleSeconds() int64 {
	_, idle := i.lanState()
	return int64(idle / time.Second)
}

// StopLanSharing closes the iPhone's inbound for other devices, until the next start.
func (i *Instance) StopLanSharing() error {
	if !i.running() {
		return nil
	}
	inbound, _ := i.handle.Inbound().Get("lan-in")
	if listener, open := inbound.(io.Closer); open {
		return listener.Close()
	}
	return nil
}
