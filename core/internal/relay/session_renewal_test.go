package relay

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func renewalStore(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	keyring.MockInit()
	accountKey, maxKey = "account", "max"
	t.Cleanup(func() { accountKey, maxKey = "account", "max" })
}

// writeRenewed leaves a session as the TURN helper does (acctRenewal.save of qwdtt/turn_account.go).
func writeRenewed(t *testing.T, renewal map[string]string, token string, replaced ...string) {
	t.Helper()
	var hashes []string
	for _, old := range replaced {
		sum := sha256.Sum256([]byte(old))
		hashes = append(hashes, hex.EncodeToString(sum[:]))
	}
	key, _ := base64.StdEncoding.DecodeString(renewal["key"])
	block, e := aes.NewCipher(key)
	if e != nil {
		t.Fatal(e)
	}
	box, _ := cipher.NewGCM(block)
	nonce := make([]byte, box.NonceSize())
	_, _ = rand.Read(nonce)
	plain, _ := json.Marshal(map[string]any{"token": token, "replaced": hashes})
	if e = os.WriteFile(renewal["path"], box.Seal(nonce, nonce, plain, []byte("rawline-max-session")), 0600); e != nil {
		t.Fatal(e)
	}
}

func TestMAXSessionRenewedByTheHelperIsKept(t *testing.T) {
	renewalStore(t)
	first, second, third := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	p := &protocol{ctx: t.Context()}
	bound := maxAccount{Token: first, Group: "-1", DeviceID: "device", Auth: `{"token":"` + first + `","viewerId":7}`,
		UserAgent: maxUserAgent("browser", "ru", "", "")}
	if e := p.bindMax(bound); e != nil {
		t.Fatal(e)
	}
	turn, e := p.accountTurn(true)
	if e != nil || turn["token"] != first || turn["user_agent"].(map[string]string)["headerUserAgent"] != "browser" {
		t.Fatal(turn, e)
	}
	renewal := turn["renewal"].(map[string]string)
	writeRenewed(t, renewal, second, first)
	if turn, e = p.accountTurn(true); e != nil || turn["token"] != second {
		t.Fatal("the renewed session was lost", e)
	}
	a, _ := readMaxAccount()
	var auth map[string]any
	if json.Unmarshal([]byte(a.Auth), &auth) != nil || auth["token"] != second || auth["viewerId"] != float64(7) {
		t.Fatal("the sign-in window would open with the old session")
	}
	// Not a continuation of the stored session.
	writeRenewed(t, renewal, third, first)
	if turn, _ = p.accountTurn(true); turn["token"] != second {
		t.Fatal("a foreign session replaced the stored one")
	}
	// A new binding starts anew: nothing an earlier helper writes reaches it.
	writeRenewed(t, renewal, third, first, second)
	if e = p.bindMax(bound); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(renewal["path"]); !os.IsNotExist(e) {
		t.Fatal("the earlier binding's session is still there")
	}
	writeRenewed(t, renewal, third, first)
	if turn, _ = p.accountTurn(true); turn["token"] != first || turn["renewal"].(map[string]string)["path"] == renewal["path"] {
		t.Fatal("an earlier helper reached the new binding")
	}
}

func answerVK(r *http.Request, body string, cookies ...string) *http.Response {
	return &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Set-Cookie": cookies}, Body: io.NopCloser(strings.NewReader(body))}
}

func TestVKSessionKeepsRenewedCookies(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return answerVK(r, `{"data":{"access_token":"web","user_id":7}}`,
			"remixsid=renewed; Domain=.vk.ru; Path=/; Max-Age=3600; Secure; HttpOnly", "p=2; Path=/",
			"gone=DELETED; Domain=.vk.ru; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT", "remixsid=DELETED; Domain=.vk.ru; Path=/; Max-Age=0",
			"alien=1; Domain=.example.com; Path=/"), nil
	})
	a := account{Cookies: []browserCookie{{Name: "remixsid", Value: "first", Domain: ".vk.ru", Path: "/"}, {Name: "remixsid", Value: "com", Domain: ".vk.com", Path: "/"},
		{Name: "gone", Value: "1", Domain: ".vk.ru", Path: "/"}, {Name: "p", Value: "1", Domain: "login.vk.ru", Path: "/"}}}
	copied := a
	if e := refreshToken(context.Background(), &a); e != nil || a.Token != "web" {
		t.Fatal(e)
	}
	if got := vkCookiesFor(a.Cookies, "login.vk.ru"); got != "remixsid=renewed; p=2" {
		t.Fatal("cookies after the answer:", got)
	}
	if got := vkCookiesFor(a.Cookies, "login.vk.com"); got != "remixsid=com" {
		t.Fatal("the other domain changed:", got)
	}
	if vkCookiesFor(copied.Cookies, "login.vk.ru") != "remixsid=first; gone=1; p=1" {
		t.Fatal("a copy of the account changed")
	}
}

func TestVKTokenWithoutEndServesAfterTheSession(t *testing.T) {
	renewalStore(t)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	revoked := false
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.vk.ru" && r.URL.Path == "/method/users.get" && r.URL.Query().Get("access_token") == "forever" && !revoked {
			return answerVK(r, `{"response":[{"id":7}]}`), nil
		}
		return answerVK(r, `{"error":{"error_code":5}}`), nil
	})
	// As earlier versions stored such a token: valid for a year, never checked again.
	if e := saveAccount(account{Token: "forever", Expires: time.Now().Add(300 * 24 * time.Hour).Unix(), Cookies: []browserCookie{{Name: "remixsid", Value: "over", Domain: ".vk.ru", Path: "/"}}}); e != nil {
		t.Fatal(e)
	}
	a, e := readAccount()
	if e != nil || a.LongToken != "forever" || a.Expires != 0 {
		t.Fatal("the stored token is still taken unchecked", e)
	}
	if e = refreshToken(context.Background(), &a); e != nil || a.Token != "forever" || a.Expires > time.Now().Add(time.Hour).Unix() {
		t.Fatal("the token without an end did not serve", e)
	}
	revoked = true
	if e = refreshToken(context.Background(), &a); e == nil || a.LongToken != "" {
		t.Fatal("a revoked token still serves")
	}
	a.take(account{Token: "day", Expires: time.Now().Add(24 * time.Hour).Unix()})
	if a.LongToken != "" || a.Token != "day" {
		t.Fatal("a token of one day was kept as endless")
	}
}
