package group

import (
	"syscall"
	"testing"
	"time"
)

// The member a group starts on is a guess. Leaving it for a measured one must not cut a download that began in the
// group's first second, while a member that failed still loses its connections.
func TestFirstChoiceKeepsConnections(t *testing.T) {
	for _, failed := range []bool{false, true} {
		now := time.Now()
		s := prioritySelector(t, [][]string{{"guess", "measured"}}, "guess", "measured")
		s.strategy = ""
		s.started = true
		s.interruptExternalConnections = true
		s.selectedTCP.Store(s.outbounds["guess"])
		live := &closeFlag{}
		s.interruptGroup.Add(live, true)
		if failed {
			s.members["guess"].penalize(now, dialBackoff, syscall.ECONNREFUSED)
		}
		s.members["measured"].put(100*time.Millisecond, now)
		s.evaluateLocked(now)
		if got := selectedTag(s); got != "measured" {
			t.Fatalf("selected = %q, want measured", got)
		}
		if live.closed != failed {
			t.Fatalf("failed = %v: the connection on the first choice closed = %v", failed, live.closed)
		}
	}
}
