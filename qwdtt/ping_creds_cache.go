package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"
)

// A latency ping runs as a process of its own, so the in-memory TURN credential cache dies with it and every ping
// signed in to VK again: several requests (and the VK call limits) before one TURN/DTLS round trip. Pings of the
// same VK link share the credentials of the last one through a private file until shortly before they expire; a
// ping that fails with them drops the file and signs in again once.

const pingCredsMargin = 2 * time.Minute

// Without an expiry from the source the credentials are reused this long at most.
const pingCredsFallbackTTL = 10 * time.Minute

type pingCredsEntry struct {
	User    string    `json:"user"`
	Pass    string    `json:"pass"`
	URLs    []string  `json:"urls"`
	Expires time.Time `json:"expires"`
}

var pingCredsDir = func() string {
	dir, err := os.UserCacheDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "Rawline", "ping-turn")
}

func pingCredsPath(link string) string {
	dir := pingCredsDir()
	if dir == "" || link == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("rawline qwdtt ping\x00" + getVkAuthMode() + "\x00" + link))
	return filepath.Join(dir, hex.EncodeToString(sum[:16])+".json")
}

func loadPingCreds(link string, now time.Time) (pingCredsEntry, bool) {
	path := pingCredsPath(link)
	if path == "" {
		return pingCredsEntry{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 64*1024 {
		return pingCredsEntry{}, false
	}
	var entry pingCredsEntry
	if json.Unmarshal(data, &entry) != nil || entry.User == "" || entry.Pass == "" || len(entry.URLs) == 0 ||
		!now.Add(pingCredsMargin).Before(entry.Expires) {
		_ = os.Remove(path)
		return pingCredsEntry{}, false
	}
	return entry, true
}

func savePingCreds(link string, entry pingCredsEntry) {
	path := pingCredsPath(link)
	if path == "" || entry.User == "" || entry.Pass == "" || len(entry.URLs) == 0 {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".turn-*")
	if err != nil {
		return
	}
	name := temp.Name()
	_ = temp.Chmod(0o600)
	_, werr := temp.Write(data)
	cerr := temp.Close()
	if werr != nil || cerr != nil || os.Rename(name, path) != nil {
		_ = os.Remove(name)
	}
}

func dropPingCreds(link string) {
	if path := pingCredsPath(link); path != "" {
		_ = os.Remove(path)
	}
}

// streamCredsExpiry is when the credentials just fetched for streamID stop working, as their source said.
func streamCredsExpiry(streamID int, now time.Time) time.Time {
	cache := getStreamCache(streamID)
	cache.mutex.RLock()
	expires := cache.creds.ExpiresAt
	cache.mutex.RUnlock()
	if expires.IsZero() || expires.After(now.Add(6*time.Hour)) {
		return now.Add(pingCredsFallbackTTL)
	}
	return expires
}

type credsFetch func(context.Context, string, int) (string, string, []string, error)
type credsProbe func(context.Context, *Credentials) (int64, error)

// cachedPingCredentials wraps fetch and probe so a ping reuses the file's credentials and, when they no longer
// work, signs in again once for a fresh set.
func cachedPingCredentials(fetch credsFetch, probe credsProbe) (credsFetch, credsProbe) {
	var cachedLink string
	wrappedFetch := func(ctx context.Context, link string, streamID int) (string, string, []string, error) {
		now := time.Now()
		if entry, ok := loadPingCreds(link, now); ok {
			cachedLink = link
			log.Printf("[STREAM %d] [VK Auth] Using cached credentials of an earlier ping, valid for %v", streamID, entry.Expires.Sub(now).Truncate(time.Second))
			return entry.User, entry.Pass, append([]string(nil), entry.URLs...), nil
		}
		cachedLink = ""
		user, pass, urls, err := fetch(ctx, link, streamID)
		if err == nil {
			savePingCreds(link, pingCredsEntry{User: user, Pass: pass, URLs: urls, Expires: streamCredsExpiry(streamID, now)})
		}
		return user, pass, urls, err
	}
	wrappedProbe := func(ctx context.Context, credentials *Credentials) (int64, error) {
		delay, err := probe(ctx, credentials)
		if err == nil || cachedLink == "" || ctx.Err() != nil || !isAuthError(err) {
			return delay, err
		}
		// The relay refused the stored credentials (revoked or expired early): one fresh sign-in, then the verdict.
		// Any other failure is the server's, and a dead server must not cost the sweep another VK sign-in.
		link := cachedLink
		cachedLink = ""
		dropPingCreds(link)
		user, pass, urls, ferr := fetch(ctx, link, credentials.CacheStreamID)
		if ferr != nil {
			return delay, err
		}
		savePingCreds(link, pingCredsEntry{User: user, Pass: pass, URLs: urls, Expires: streamCredsExpiry(credentials.CacheStreamID, time.Now())})
		return probe(ctx, &Credentials{User: user, Pass: pass, TurnURLs: urls, CacheStreamID: credentials.CacheStreamID})
	}
	return wrappedFetch, wrappedProbe
}
