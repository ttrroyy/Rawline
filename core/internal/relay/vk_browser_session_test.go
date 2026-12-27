package relay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The account is taken from the browser's cookies even when its page still shows the sign-in form.
func TestASignInIsSeenWhateverThePageShows(t *testing.T) {
	asked, answer := 0, `{"data":{"access_token":"tok","user_id":7}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()
	savedURL := vkWebTokenURL
	defer func() { vkWebTokenURL = savedURL }()
	vkWebTokenURL = func(string) string { return server.URL }

	guest := []browserCookie{{Name: "remixlang", Value: "0", Domain: ".vk.ru", Path: "/"}}
	if _, ok := browserVKSession(context.Background(), guest, "test"); ok || asked != 0 {
		t.Fatal("a guest is not a sign-in, and VK is not asked about it")
	}
	signed := append(guest, browserCookie{Name: "remixsid", Value: "12345678", Domain: ".vk.ru", Path: "/"})
	if vkLoginComplete("https://m.vk.ru/login", signed) {
		t.Fatal("the page alone does not tell")
	}
	a, ok := browserVKSession(context.Background(), signed, "test")
	if !ok || a.Token != "tok" || a.User != "7" || !vkLinked(a) || a.UserAgent != "test" {
		t.Fatalf("%+v %v", a, ok)
	}
	answer = `{"type":"error"}`
	if _, ok = browserVKSession(context.Background(), signed, "test"); ok {
		t.Fatal("a session VK gives no token for is not a sign-in yet")
	}
}
