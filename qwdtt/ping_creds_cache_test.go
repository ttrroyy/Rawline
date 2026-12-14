package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPingCredentialsAreSharedThroughTheFileAndRefreshedOnFailure(t *testing.T) {
	dir := t.TempDir()
	previous := pingCredsDir
	pingCredsDir = func() string { return dir }
	t.Cleanup(func() { pingCredsDir = previous })

	fetches := 0
	fetch := func(context.Context, string, int) (string, string, []string, error) {
		fetches++
		return "user", "pass" + string(rune('0'+fetches)), []string{"turn.example:3478"}, nil
	}
	var seen []string
	reject := ""
	probe := func(_ context.Context, c *Credentials) (int64, error) {
		seen = append(seen, c.Pass)
		if c.Pass == reject {
			return 0, errors.New("Allocate error: 401 Unauthorized")
		}
		return 42, nil
	}

	// First ping signs in and stores the credentials.
	f, p := cachedPingCredentials(fetch, probe)
	if delay, err := runPingProbe(context.Background(), []string{"link"}, 5*time.Second, 5*time.Second, f, p); err != nil || delay != 42 {
		t.Fatalf("first ping: %d %v", delay, err)
	}
	// A second ping process of the same link reuses them without VK.
	f, p = cachedPingCredentials(fetch, probe)
	if _, err := runPingProbe(context.Background(), []string{"link"}, 5*time.Second, 5*time.Second, f, p); err != nil || fetches != 1 {
		t.Fatalf("second ping: fetches=%d err=%v", fetches, err)
	}
	// Credentials the relay refuses are dropped and replaced by one fresh sign-in.
	reject = "pass1"
	f, p = cachedPingCredentials(fetch, probe)
	if delay, err := runPingProbe(context.Background(), []string{"link"}, 5*time.Second, 5*time.Second, f, p); err != nil || delay != 42 || fetches != 2 {
		t.Fatalf("refresh: delay=%d fetches=%d err=%v seen=%v", delay, fetches, err, seen)
	}
	// A server that simply does not answer keeps the credentials for the next ping.
	reject = ""
	f, p = cachedPingCredentials(fetch, func(context.Context, *Credentials) (int64, error) { return 0, errors.New("i/o timeout") })
	if _, err := runPingProbe(context.Background(), []string{"link"}, 5*time.Second, 5*time.Second, f, p); err == nil || fetches != 2 {
		t.Fatalf("dead server: fetches=%d err=%v", fetches, err)
	}
	// Another link never sees these credentials.
	f, _ = cachedPingCredentials(fetch, probe)
	if _, _, _, err := f(context.Background(), "other", 999); err != nil || fetches != 3 {
		t.Fatalf("other link: fetches=%d err=%v", fetches, err)
	}
}
