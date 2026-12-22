package relay

import (
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func TestAccountLabListsSlotsAndGivesTURNAccounts(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	// CI runners have no system keyring; a failure here must not leave the slot switched for later tests.
	keyring.MockInit()
	defer func() { accountKey, maxKey = "account", "max" }()
	session := []browserCookie{{Name: "remixsid", Value: "s", Domain: ".vk.ru"}}
	accountKey = "account-2"
	if e := saveAccount(account{Name: "Второй", Token: "tok2", Expires: time.Now().Add(time.Hour).Unix(), Cookies: session}); e != nil {
		t.Fatal(e)
	}
	old, _ := json.Marshal(maxAccount{Token: "m", Group: "-70000000000001"})
	if e := secureSet("max", string(old)); e != nil {
		t.Fatal(e)
	}
	list, e := accountsList()
	if e != nil || accountKey != "account" {
		t.Fatalf("list: %v, slot left at %q", e, accountKey)
	}
	accounts := list["accounts"].([]map[string]any)
	if len(accounts) != 2 || accounts[0]["id"] != "account-2" || accounts[1]["ready"] != false || list["free_vk"] != "account" || list["free_max"] != "max-2" {
		t.Fatalf("list = %v", list)
	}
	p := &protocol{ctx: t.Context()}
	if _, e = p.accountTurn(true); e == nil {
		t.Fatal("a MAX binding without its device gave TURN")
	}
	accountKey = "account-2"
	defer func() { accountKey = "account" }()
	turn, e := p.accountTurn(false)
	if e != nil || turn["token"] != "tok2" || len(turn["device_id"].(string)) != 36 {
		t.Fatalf("turn = %v %v", turn, e)
	}
	again, _ := p.accountTurn(false)
	if again["device_id"] != turn["device_id"] {
		t.Fatal("the account's device changed between launches")
	}
	for _, bad := range []string{"account-1", "account-10", "servers", "../x"} {
		if accountSlot.MatchString(bad) {
			t.Fatalf("%q accepted as a slot", bad)
		}
	}
}

// The lab binds VK as MRTT does: the OAuth window of client 6287487 with the messages scope,
// a forced account choice, and a token alone is a bound account.
func TestVKBindingIsMRTTs(t *testing.T) {
	u, err := url.Parse(oauthURL("oauth.vk.com", "s1"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("client_id") != "6287487" || q.Get("scope") != "messages" || q.Get("revoke") != "" || q.Get("response_type") != "token" || q.Get("state") != "s1" {
		t.Fatalf("OAuth address %s", u)
	}
	a, ok := oauthToken("https://oauth.vk.com/blank.html#access_token=tok&expires_in=0&user_id=7&state=s1", "s1")
	if !ok || a.Token != "tok" || a.User != "7" || !vkLinked(a) {
		t.Fatalf("token %+v %v", a, ok)
	}
	if _, ok := oauthToken("https://oauth.vk.com/blank.html#access_token=tok&state=other", "s1"); ok {
		t.Fatal("a foreign state was accepted")
	}
	if vkLinked(account{}) {
		t.Fatal("an empty account counts as bound")
	}
}
