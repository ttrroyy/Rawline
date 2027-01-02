package servicecheck

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// The catalog against the real sites: SERVICES_LIVE=1, or the ids to ask.
func TestLiveCatalog(t *testing.T) {
	asked := os.Getenv("SERVICES_LIVE")
	if asked == "" {
		t.Skip("SERVICES_LIVE is not set")
	}
	options := Options{SkipIPInfo: true}
	if asked != "1" {
		options.Only = map[string]bool{}
		for _, id := range strings.Split(asked, ",") {
			options.Only[id] = true
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	var dialer net.Dialer
	result, err := Run(ctx, Default(), &Client{Dial: func(ctx context.Context, network, address string) (net.Conn, error) { return dialer.DialContext(ctx, network, address) }, Timeout: 10 * time.Second}, options)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range result.Checks {
		t.Logf("%-20s %-10s %s", check.ID, check.Status, check.Note)
	}
}
