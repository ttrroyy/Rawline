package mobile

import (
	"encoding/json"
	"testing"

	"RawlineCore/internal/routetest"
)

func TestRouteSelectsConfiguredInbound(t *testing.T) {
	const config = `{
		"inbounds": [
			{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080},
			{"type":"http","tag":"http-in","listen":"127.0.0.1","listen_port":2081},
			{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"]}
		],
		"outbounds": [
			{"type":"direct","tag":"proxy-egress"},
			{"type":"direct","tag":"tun-egress"},
			{"type":"direct","tag":"fallback"}
		],
		"route": {
			"rules": [
				{"inbound":["mixed-in","http-in"],"domain":["example.test"],"outbound":"proxy-egress"},
				{"inbound":["tun-in"],"domain":["example.test"],"outbound":"tun-egress"}
			],
			"final":"fallback"
		}
	}`
	for _, tc := range []struct {
		name, inbound, wantInbound, wantOutbound, wantError string
	}{
		{name: "automatic", wantInbound: "tun-in", wantOutbound: "tun-egress"},
		{name: "socks", inbound: "mixed-in", wantInbound: "mixed-in", wantOutbound: "proxy-egress"},
		{name: "http", inbound: "http-in", wantInbound: "http-in", wantOutbound: "proxy-egress"},
		{name: "tun", inbound: "tun-in", wantInbound: "tun-in", wantOutbound: "tun-egress"},
		{name: "unknown", inbound: "missing", wantError: "unknown inbound: missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := TestRoute(nil, &RouteTestRequest{Config: config, Domain: "example.test", Inbound: tc.inbound})
			if err != nil {
				t.Fatal(err)
			}
			var result routetest.Result
			if err := json.Unmarshal([]byte(data), &result); err != nil {
				t.Fatal(err)
			}
			if result.Inbound != tc.wantInbound || result.Outbound != tc.wantOutbound || result.Error != tc.wantError {
				t.Fatalf("unexpected route test response: %s", data)
			}
		})
	}
}

// The per-app VPN rule names the user IDs that may use the tunnel: an app the tester knows by package only used to be
// taken for user 0 and refused, whatever the list said.
func TestRouteKnowsTheAppsUserID(t *testing.T) {
	const config = `{
		"inbounds": [{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"]}],
		"outbounds": [{"type":"direct","tag":"proxy"}],
		"route": {
			"rules": [
				{"type":"logical","mode":"and","rules":[
					{"inbound":"tun-in"},
					{"package_name_regex":[".*"]},
					{"user_id":[1000,10118],"invert":true}
				],"action":"reject"}
			],
			"final":"proxy"
		}
	}`
	for _, tc := range []struct {
		name, app string
		userID    int32
		rejected  bool
	}{
		{name: "allowed app", app: "com.example.music", userID: 10118},
		{name: "excluded app", app: "com.example.bank", userID: 10119, rejected: true},
		{name: "no app", userID: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := TestRoute(nil, &RouteTestRequest{Config: config, PackageName: tc.app, UserID: tc.userID, Network: "udp"})
			if err != nil {
				t.Fatal(err)
			}
			var result routetest.Result
			if err := json.Unmarshal([]byte(data), &result); err != nil {
				t.Fatal(err)
			}
			if result.Error != "" || (result.Action == "reject") != tc.rejected {
				t.Fatalf("unexpected route test response: %s", data)
			}
		})
	}
}
