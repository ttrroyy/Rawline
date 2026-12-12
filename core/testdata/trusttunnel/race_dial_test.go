package trusttunnel

import (
	"context"
	"errors"
	"testing"
	"time"
)

type testWinner struct{ clientConn }

func TestDialFallback(t *testing.T) {
	for _, mode := range []string{"fast", "blocked", "silent", "failed"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			a, b := &testWinner{}, &testWinner{}
			blocked := errors.New("blocked")
			primary := func(ctx context.Context) (clientConn, error) {
				if mode == "fast" {
					return a, nil
				}
				if mode == "silent" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return nil, blocked
			}
			backup := func(context.Context) (clientConn, error) {
				if mode == "failed" {
					return nil, blocked
				}
				return b, nil
			}
			delay := time.Hour
			if mode == "silent" {
				delay = time.Millisecond
			}
			conn, err := raceDial(ctx, delay, primary, backup)
			if mode == "failed" {
				if !errors.Is(err, blocked) {
					t.Fatal(err)
				}
				return
			}
			if err != nil || (mode == "fast" && conn != a) || (mode != "fast" && conn != b) {
				t.Fatal("unexpected dial result", err)
			}
		})
	}
}
