package amnezia

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
)

func TestOfflineQUICSignature(t *testing.T) {
	for _, host := range []string{"example.org", "https://example.org:443/path", "пример.рф"} {
		ctx, cancel := context.WithTimeout(context.Background(), QUICSignatureTimeout)
		flight, err := QUICSignature(ctx, host)
		cancel()
		if err != nil || len(flight) == 0 || len(flight) > 5 {
			t.Fatalf("%s: %d packets, %v", host, len(flight), err)
		}
		for i, frame := range flight {
			if !strings.HasPrefix(frame, "<b 0x") || !strings.HasSuffix(frame, ">") {
				t.Fatalf("invalid frame %d", i)
			}
			packet, err := hex.DecodeString(frame[5 : len(frame)-1])
			if err != nil || len(packet) == 0 {
				t.Fatalf("invalid packet %d: %v", i, err)
			}
			if i == 0 && (len(packet) < 1200 || packet[0]&0xc0 != 0xc0) {
				t.Fatalf("invalid initial datagram, length %d", len(packet))
			}
			t.Logf("I%d = %d bytes", i+1, len(packet))
		}
	}
	for _, bad := range []string{"", "127.0.0.1", "[::1]"} {
		if _, err := QUICSignature(context.Background(), bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
