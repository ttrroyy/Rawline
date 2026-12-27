package routetest

import (
	"net/netip"
	"testing"
)

func TestFamilyOfARouteTest(t *testing.T) {
	both := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	for _, version := range []uint8{4, 6} {
		kept, err := OfFamily(version, "example.com", both)
		if err != nil || len(kept) != 1 || kept[0].Is4() != (version == 4) {
			t.Fatalf("IPv%d kept %v, %v", version, kept, err)
		}
	}
	if kept, err := OfFamily(0, "example.com", both); err != nil || len(kept) != 2 {
		t.Fatalf("no choice kept %v, %v", kept, err)
	}
	if _, err := OfFamily(6, "example.com", both[:1]); err == nil {
		t.Fatal("a domain without IPv6 passed as IPv6")
	}
	if _, err := Parse(Request{IP: "192.0.2.1", Port: 443, IPVersion: 6}); err == nil {
		t.Fatal("an IPv4 address passed as IPv6")
	}
	query, err := Parse(Request{Domain: "example.com", Port: 443, IPVersion: 6})
	if err != nil || query.Metadata.IPVersion != 6 {
		t.Fatalf("the chosen version did not reach the rules: %v, %v", query, err)
	}
}
