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

// The old address stays first; the new one stands in when it is gone.
func TestTheNewOAuthAddressStandsIn(t *testing.T) {
	saved := http.DefaultTransport
	defer func() { http.DefaultTransport = saved }()
	for name, gone := range map[string]bool{"both answer": false, "old address gone": true} {
		var asked []string
		http.DefaultTransport = oauthRoundTrip(func(r *http.Request) (*http.Response, error) {
			host := r.URL.Hostname()
			asked = append(asked, host)
			if gone && host == "oauth.vk.com" {
				return nil, errors.New("no such host")
			}
			header := http.Header{}
			if state := r.URL.Query().Get("state"); state != "" {
				header.Set("Location", "https://"+host+"/blank.html#access_token=tok&user_id=7&state="+state)
			}
			return &http.Response{StatusCode: http.StatusFound, Header: header, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		})
		want := "oauth.vk.com"
		if gone {
			want = "oauth.vk.ru"
		}
		// Without a login.* cookie the web token is skipped and the OAuth chain runs.
		a := account{UserAgent: "test", Cookies: []browserCookie{{Name: "remixsid", Value: "12345678", Domain: "vk.com", Path: "/"}}}
		if e := refreshToken(context.Background(), &a); e != nil || a.Token != "tok" || a.User != "7" {
			t.Fatalf("%s: %+v %v", name, a, e)
		}
		if asked[len(asked)-1] != want || asked[0] != "oauth.vk.com" {
			t.Fatalf("%s: asked %v", name, asked)
		}
		if host := oauthWindowHost(context.Background()); host != want {
			t.Fatalf("%s: window on %s", name, host)
		}
	}
}
