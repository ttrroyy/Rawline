package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A server behind a network that lets 16 KB through is told from one that delivers, and from one that refuses.
func TestStallCheck(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/freeze":
			_, _ = w.Write(make([]byte, 16*1024))
			w.(http.Flusher).Flush()
			<-release
		case "/refuse":
			w.WriteHeader(http.StatusForbidden)
		default:
			_, _ = w.Write(make([]byte, stallLoadSize))
		}
	}))
	defer server.Close()
	defer close(release)
	previous := stallURLs
	defer func() { stallURLs = previous }()

	for _, c := range []struct {
		path string
		want bool
	}{{"/whole", false}, {"/refuse", false}, {"/freeze", true}} {
		stallURLs = [2]string{server.URL + c.path, server.URL + c.path}
		ctx, cancel := context.WithTimeout(context.Background(), StallTimeout)
		check := &stallCheck{batch: &stallBatch{loading: 1}, client: server.Client(), cold: 10 * time.Millisecond}
		if got := check.run(ctx); got != c.want {
			t.Errorf("%s: stalled = %v, want %v", c.path, got, c.want)
		}
		cancel()
	}
}
