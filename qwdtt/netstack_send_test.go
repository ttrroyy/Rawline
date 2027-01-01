package main

import (
	"fmt"
	"testing"
)

// The size of the send buffer against netstack's own queue of 1024 packets: the log shows what each costs.
func TestNetstackSendBuffer(t *testing.T) {
	most := netstackSendMost
	defer func() { netstackSendMost = most }()
	for _, size := range []int{1 << 20, 2 << 20, 4 << 20} {
		netstackSendMost = size
		t.Run(fmt.Sprintf("%dMB", size>>20), TestRAWPacketNetstackTCPAndUDP)
	}
}
