package relay

import (
	"bytes"
	"context"
	"errors"
	"github.com/zalando/go-keyring"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestVKTokenDoesNotOpenBrowserAgainAfterConfirmation(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	p := &protocol{ctx: context.Background(), vkBrowserUsed: true}
	a := account{}
	if err := p.tokenForCalls(&a); err == nil || !strings.Contains(err.Error(), "Повторное окно") {
		t.Fatalf("expected a bounded authorization error, got %v", err)
	}
}

func TestCallsTokenReuseAndHTTPFallback(t *testing.T) {
	now := time.Now().Unix()
	a := account{Token: "cached", Expires: now + 3600}
	called := false
	if err := obtainVKToken(&a, now, func() error { t.Fatal("valid token refreshed"); return nil }, func() error { t.Fatal("valid token opened browser"); return nil }); err != nil {
		t.Fatal(err)
	}
	a.Expires = 0
	if err := obtainVKToken(&a, now, func() error { return errors.New("HTTP unavailable") }, func() error { called = true; a.Token = "browser"; return nil }); err != nil || !called || a.Token != "browser" {
		t.Fatal("HTTP failure did not fall back to the shared account browser")
	}
	called = false
	if err := obtainVKToken(&a, now, func() error { return vkError{Code: 6} }, func() error { called = true; return nil }); err == nil || called {
		t.Fatal("rate limit must not be retried through browser")
	}
}

func TestAutoHashesRefreshRejectedTokenOnce(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	calls, refreshes := 0, 0
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Host, "login.vk.") {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"type":"error"}`)), Header: make(http.Header)}, nil
		}
		body := ""
		if r.URL.Host == "oauth.vk.com" {
			refreshes++
			location := "https://oauth.vk.com/blank.html#" + url.Values{"access_token": {"fresh"}, "state": {r.URL.Query().Get("state")}, "user_id": {"42"}}.Encode()
			return &http.Response{StatusCode: 302, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{"Location": {location}}}, nil
		}
		calls++
		if calls == 1 {
			body = `{"error":{"error_code":5}}`
		} else {
			body = `{"response":{"join_link":"https://vk.ru/call/join/fixture_hash_123456789"}}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	if err := saveAccount(account{Token: "stale", Expires: time.Now().Add(time.Hour).Unix(), User: "42", Cookies: []browserCookie{{Name: "remixsid", Value: "session", Domain: ".vk.ru"}}}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := Run(strings.NewReader("{\"operation\":\"vk-hashes\",\"count\":1}\n"), &output); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || refreshes != 1 || strings.Contains(output.String(), "fresh") || strings.Contains(output.String(), "stale") {
		t.Fatal("rejected token retry or redaction changed")
	}
}

func TestBootstrapUsesOnlyUnambiguousApprovedServer(t *testing.T) {
	s := map[string]string{"kind": "wdttplus", "host": "192.0.2.1", "peerPort": "56000", "sshPort": "22", "user": "root", "hostKey": "SHA256:fixture", "sshPassword": "secret"}
	if wdttPlusBootstrapServer("192.0.2.1:56000", []map[string]string{s}) == nil {
		t.Fatal("approved matching VPS not selected")
	}
	if wdttPlusBootstrapServer("192.0.2.1:56000", []map[string]string{s, s}) != nil {
		t.Fatal("ambiguous VPS selected")
	}
	for _, key := range []string{"hostKey", "sshPassword", "user"} {
		copy := map[string]string{}
		for k, v := range s {
			copy[k] = v
		}
		delete(copy, key)
		if wdttPlusBootstrapServer("192.0.2.1:56000", []map[string]string{copy}) != nil {
			t.Fatal("unapproved/incomplete SSH access selected")
		}
	}
}

func TestDeletingHashesEndsTheirCalls(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	var finished []string
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/method/calls.forceFinish" {
			t.Fatal("unexpected request " + r.URL.String())
		}
		finished = append(finished, r.URL.Query().Get("call_id"))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"response":1}`)), Header: make(http.Header)}, nil
	})
	if err := saveAccount(account{Token: "valid", Expires: time.Now().Add(time.Hour).Unix(), Hashes: []string{"keep_hash_123456789", "drop_hash_123456789", "old_hash_1234567890"},
		CallIDs: map[string]string{"drop_hash_123456789": "call-1"}, Cookies: []browserCookie{{Name: "remixsid", Value: "session", Domain: ".vk.ru"}}}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := Run(strings.NewReader(`{"operation":"vk-hashes-delete","hashes":["drop_hash_123456789","old_hash_1234567890"]}`+"\n"), &output); err != nil {
		t.Fatal(err)
	}
	a, _ := readAccount()
	if len(finished) != 1 || finished[0] != "call-1" || len(a.Hashes) != 1 || a.Hashes[0] != "keep_hash_123456789" || len(a.CallIDs) != 0 || !strings.Contains(output.String(), `"unfinished":1`) {
		t.Fatalf("finished=%v hashes=%v output=%s", finished, a.Hashes, output.String())
	}
}

// proxy-turn-vk-android's scheme: the session cookies give the web token (login.vk.ru/?act=web_token) before any OAuth.
func TestWebTokenComesFirstWithTheAppsRequest(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	oauth := 0
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "login.vk.ru" {
			oauth++
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		}
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		if r.Method != "POST" || r.URL.RawQuery != "act=web_token" || form.Get("version") != "1" || form.Get("app_id") != "6287487" || !form.Has("access_token") ||
			r.Header.Get("Origin") != "https://vk.ru" || r.Header.Get("Referer") != "https://vk.ru/" || r.Header.Get("User-Agent") != "browser-UA" ||
			r.Header.Get("Cookie") != "remixsid=session" {
			t.Fatal("web_token request differs from proxy-turn-vk-android", r.Header, form)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"type":"okay","data":{"access_token":"web","user_id":123456789}}`)), Header: make(http.Header)}, nil
	})
	a := account{UserAgent: "browser-UA", Cookies: []browserCookie{{Name: "remixsid", Value: "session", Domain: ".vk.ru", Path: "/"}, {Name: "host_only", Value: "x", Domain: "vk.ru", Path: "/"}, {Name: "id_session", Value: "y", Domain: "id.vk.com", Path: "/"}}}
	if err := refreshToken(context.Background(), &a); err != nil || a.Token != "web" || a.User != "123456789" || oauth != 0 || a.Expires <= time.Now().Unix() {
		t.Fatal(err, a, oauth)
	}
	if got := vkCookiesFor(a.Cookies, "login.vk.com"); got != "" {
		t.Fatal("vk.ru cookies sent to vk.com:", got)
	}
}
