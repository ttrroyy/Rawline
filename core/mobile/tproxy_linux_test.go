package mobile

import (
	"net/netip"
	"testing"
	"time"
)

func TestRootTProxyRepliesDropOldest(t *testing.T) {
	ready := make(chan struct{})
	close(ready)
	now := time.Now()
	first, second, opening := netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("192.0.2.2:2"), netip.MustParseAddrPort("192.0.2.3:3")
	replies := rootTProxyReplies{entries: map[netip.AddrPort]*rootTProxyReply{
		first:   {ready: ready, lastUsed: now},
		second:  {ready: ready, lastUsed: now.Add(-time.Second)},
		opening: {ready: make(chan struct{}), lastUsed: now.Add(-time.Minute)},
	}}
	replies.dropOldest()
	if len(replies.entries) != 2 || replies.entries[second] != nil || replies.entries[opening] == nil {
		t.Fatal("the socket idle for the longest must go, one still being opened must stay")
	}
}
