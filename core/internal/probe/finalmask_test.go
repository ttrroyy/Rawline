package probe

import (
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func TestFinalMaskRoutes(t *testing.T) {
	socks := func(tag string, port uint16) option.Outbound {
		return option.Outbound{Type: C.TypeSOCKS, Tag: tag, Options: &option.SOCKSOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: port}}}
	}
	options := &option.Options{Outbounds: []option.Outbound{socks("plain", 1001), socks("masked", 1002), socks("dns", 1003), socks("full", 1004)}}
	shared := `{"inbounds":[
		{"tag":"a","listen":"127.0.0.1","protocol":"socks","port":1001},
		{"tag":"b","listen":"127.0.0.1","protocol":"socks","port":1002},
		{"tag":"c","listen":"127.0.0.1","protocol":"socks","port":1003}],
		"outbounds":[{"tag":"p","protocol":"vless"},
		{"tag":"m","protocol":"vless","streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}},
		{"tag":"d","protocol":"vless","streamSettings":{"network":"kcp","finalmask":{"udp":[{"type":"xdns"}]},"sockopt":{"dialerProxy":"m"}}}],
		"routing":{"rules":[{"inboundTag":["a"],"outboundTag":"p"},{"inboundTag":["b"],"outboundTag":"m"},{"inboundTag":["c"],"outboundTag":"d"}]}}`
	full := `{"inbounds":[{"tag":"rawline-bridge","listen":"127.0.0.1","protocol":"socks","port":1004}],
		"outbounds":[{"tag":"x","protocol":"vless"},{"tag":"y","protocol":"vless","streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}}],
		"routing":{"balancers":[{"tag":"auto","selector":["x","y"]}],"rules":[{"balancerTag":"auto","network":"tcp,udp"}]}}`
	routes := CollectXrayProbeRoutes(options, shared, []string{full})
	want := XrayProbeRoutes{"masked": {floor: 10 * time.Second}, "dns": {10 * time.Second, 30 * time.Second}, "full": {floor: 10 * time.Second}}
	if len(routes) != len(want) {
		t.Fatalf("routes = %v, want %v", routes, want)
	}
	for tag, route := range want {
		if routes[tag] != route {
			t.Errorf("%s = %v, want %v", tag, routes[tag], route)
		}
	}
}
