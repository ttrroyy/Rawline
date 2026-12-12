package trusttunnel

import (
	"context"
	"errors"
	"time"
)

// Race connection setup only. A CONNECT request is sent once, through the winner.
func raceDial(ctx context.Context, delay time.Duration, primary, backup func(context.Context) (clientConn, error)) (clientConn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn clientConn
		err  error
	}
	results := make(chan result)
	dial := func(f func(context.Context) (clientConn, error)) {
		conn, err := f(ctx)
		select {
		case results <- result{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				conn.Close()
			}
		}
	}
	go dial(primary)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	start := func() {
		if backup != nil {
			go dial(backup)
			backup = nil
		}
	}
	var first error
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			start()
		case r := <-results:
			if r.err == nil {
				return r.conn, nil
			}
			if first != nil {
				return nil, errors.Join(first, r.err)
			}
			first = r.err
			start()
		}
	}
}
