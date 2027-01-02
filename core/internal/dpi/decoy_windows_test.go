package dpi

import (
	"testing"
	"time"
)

func TestLiveDecoyKinds(t *testing.T) {
	site := live(t)
	to := resolve(t, site)
	options := OutboundOptions{Engine: EngineByeDPI, Strategy: "-f2+s -t1 -n www.google.com"}
	p, _, err := options.compile(openBundled())
	if err != nil {
		t.Fatal(err)
	}
	defer func(flags uint32, wait time.Duration) { transmitFlags, decoyWait = flags, wait }(transmitFlags, decoyWait)
	for _, flags := range []uint32{0x24, 0x20, 0x04, 0} {
		for _, wait := range []time.Duration{1, 3, 10, 25} {
			transmitFlags, decoyWait = flags, wait*time.Millisecond
			for range 2 {
				start := time.Now()
				err = openSite(t.Context(), through(t, newEngine(p), to), site)
				t.Logf("flags %#x, wait %v: %v after %v", flags, decoyWait, err, time.Since(start).Round(time.Millisecond))
			}
		}
	}
}
