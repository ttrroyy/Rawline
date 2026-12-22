package relay

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type oauthRoundTrip func(*http.Request) (*http.Response, error)

func (f oauthRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The new address goes first; the old one stands in when it is gone.
func TestTheOldOAuthAddressStandsIn(t *testing.T) {
	saved := http.DefaultTransport
	defer func() { http.DefaultTransport = saved }()
	for name, gone := range map[string]bool{"both answer": false, "new address gone": true} {
		var asked []string
		http.DefaultTransport = oauthRoundTrip(func(r *http.Request) (*http.Response, error) {
			host := r.URL.Hostname()
			asked = append(asked, host)
			if gone && host == "oauth.vk.ru" {
				return nil, errors.New("no such host")
			}
			header := http.Header{}
			if state := r.URL.Query().Get("state"); state != "" {
				header.Set("Location", "https://"+host+"/blank.html#access_token=tok&user_id=7&state="+state)
			}
			return &http.Response{StatusCode: http.StatusFound, Header: header, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		})
		want := "oauth.vk.ru"
		if gone {
			want = "oauth.vk.com"
		}
		// Without a login.* cookie the web token is skipped and the OAuth chain runs.
		a := account{UserAgent: "test", Cookies: []browserCookie{{Name: "remixsid", Value: "12345678", Domain: "vk.com", Path: "/"}}}
		if e := refreshToken(context.Background(), &a); e != nil || a.Token != "tok" || a.User != "7" {
			t.Fatalf("%s: %+v %v", name, a, e)
		}
		if asked[len(asked)-1] != want || asked[0] != "oauth.vk.ru" {
			t.Fatalf("%s: asked %v", name, asked)
		}
		if host := oauthWindowHost(context.Background()); host != want {
			t.Fatalf("%s: window on %s", name, host)
		}
	}
}

func TestOAuthDeadEnds(t *testing.T) {
	for _, c := range []struct {
		raw    string
		status int
		want   bool
	}{
		{"https://oauth.vk.ru/blank.html", 405, true},
		{"https://oauth.vk.ru/blank.html", 200, true},
		{"https://id.vk.ru/auth", 405, true},
		{"https://id.vk.ru/auth", 502, true},
		{"chrome-error://chromewebdata/", 0, true},
		{"https://id.vk.ru/auth", 200, false},
		{"https://oauth.vk.ru/authorize?client_id=1", 0, false},
		{"https://oauth.vk.ru/blank.html#error=access_denied&state=s", 405, false},
		{"https://example.org/blank.html", 405, false},
		{"about:blank", 0, false},
	} {
		if got := oauthDeadEnd(c.raw, c.status); got != c.want {
			t.Errorf("%s %d: %v", c.raw, c.status, got)
		}
	}
}
