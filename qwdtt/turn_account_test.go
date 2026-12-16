package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type fakeCalls struct {
	mu      sync.Mutex
	started []string
	params  map[string]int
	gone    map[string]bool
}

func (f *fakeCalls) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	method := r.Form.Get("method")
	if r.URL.Path == "/vk" {
		if r.Form.Get("access_token") != "vk-token" {
			fmt.Fprint(w, `{"error":{"error_code":5,"error_msg":"auth"}}`)
			return
		}
		fmt.Fprint(w, `{"response":{"token":"call-token"}}`)
		return
	}
	switch method {
	case "auth.anonymLogin":
		fmt.Fprint(w, `{"session_key":"s1"}`)
	case "vchat.startConversation":
		id := r.Form.Get("conversationId")
		f.started = append(f.started, id)
		fmt.Fprintf(w, `{"id":%q}`, id)
	case "vchat.getConversationParams":
		id := r.Form.Get("conversationId")
		if f.gone[id] {
			fmt.Fprint(w, `{"error_code":951,"error_msg":"Call not found"}`)
			return
		}
		f.params[id]++
		fmt.Fprintf(w, `{"turn_server":{"username":"u-%s","credential":"p","urls":["turn:1.2.3.4:3478?transport=udp","stun:x"]}}`, id[:8])
	default:
		http.Error(w, "unexpected", 400)
	}
}

func testLeaser(t *testing.T, account turnAccount) (*accountLeaser, *fakeCalls) {
	fake := &fakeCalls{params: map[string]int{}, gone: map[string]bool{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	l := newAccountLeaser(account)
	l.vkAPI, l.calls = server.URL+"/vk", server.URL+"/fb.do"
	return l, fake
}

func TestAccountGroupsGetTheirOwnCalls(t *testing.T) {
	l, fake := testLeaser(t, turnAccount{Provider: "vk", Token: "vk-token", DeviceID: "device-1"})
	ctx := context.Background()
	user1, pass, urls, err := l.lease(ctx, "account-group-1")
	if err != nil || pass != "p" || len(urls) != 1 || urls[0] != "turn:1.2.3.4:3478?transport=udp" {
		t.Fatalf("lease = %q %q %v %v", user1, pass, urls, err)
	}
	user2, _, _, err := l.lease(ctx, "account-group-2")
	if err != nil || user1 == user2 || len(fake.started) != 2 {
		t.Fatalf("second group shares a call: %q %q started=%d err=%v", user1, user2, len(fake.started), err)
	}
	// Cached until the relay refuses it.
	if _, _, _, err = l.lease(ctx, "account-group-1"); err != nil || len(fake.params) != 2 || fake.params[fake.started[0]] != 1 {
		t.Fatalf("lease was not cached: %v %v", fake.params, err)
	}
	// A refresh right after the fetch hands out the same lease: no new call for a burst of re-asks.
	l.forget("account-group-1")
	if _, _, _, err = l.lease(ctx, "account-group-1"); err != nil || fake.params[fake.started[0]] != 1 {
		t.Fatalf("a fresh lease was dropped: %v %v", fake.params, err)
	}
	l.groups["account-group-1"].fetched = time.Now().Add(-acctRefreshAfter)
	l.forget("account-group-1")
	if _, _, _, err = l.lease(ctx, "account-group-1"); err != nil || fake.params[fake.started[0]] != 2 || len(fake.started) != 2 {
		t.Fatalf("forgotten lease did not reuse its call: %v started=%d %v", fake.params, len(fake.started), err)
	}
}

func TestAccountStartsANewCallWhenItsCallEnded(t *testing.T) {
	ended := "11111111-2222-4333-8444-555555555555"
	l, fake := testLeaser(t, turnAccount{Provider: "vk", Token: "vk-token", DeviceID: "device-1", ConversationID: ended})
	fake.gone[ended] = true
	if _, _, _, err := l.lease(context.Background(), "account-group-1"); err != nil || len(fake.started) != 1 || fake.started[0] == ended {
		t.Fatalf("ended call was not replaced: started=%v err=%v", fake.started, err)
	}
}

func TestAccountRefusalIsAnError(t *testing.T) {
	l, _ := testLeaser(t, turnAccount{Provider: "vk", Token: "revoked", DeviceID: "device-1"})
	if _, _, _, err := l.lease(context.Background(), "account-group-1"); err == nil {
		t.Fatal("a refused token gave TURN")
	}
}

func TestBridgeConfigNumbersAccountGroups(t *testing.T) {
	if got := accountGroups(30); len(got) != 4 || got[0] != "rawline-account-1" {
		t.Fatalf("groups = %v", got)
	}
	if got := accountGroups(500); len(got) != 6 {
		t.Fatalf("groups = %v", got)
	}
	valid := []turnAccount{
		{Provider: "vk", Token: "t", DeviceID: "d"},
		{Provider: "max", Token: "t", DeviceID: "d", GroupID: "-70000000000001"},
	}
	for _, a := range valid {
		if !a.valid() {
			t.Fatalf("%+v rejected", a)
		}
	}
	invalid := []turnAccount{
		{Provider: "vk", Token: "t", DeviceID: "d", GroupID: "1"},
		{Provider: "max", Token: "t", DeviceID: "d"},
		{Provider: "vk", Token: "t x", DeviceID: "d"},
		{Provider: "ok", Token: "t", DeviceID: "d"},
	}
	for _, a := range invalid {
		if a.valid() {
			t.Fatalf("%+v accepted", a)
		}
	}
}

func TestChildClientsGetAccountTURNWithTheKeyOnly(t *testing.T) {
	l, _ := testLeaser(t, turnAccount{Provider: "vk", Token: "vk-token", DeviceID: "device-1"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	address, key, err := serveAccountTURN(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	get := func(auth string) int {
		request, _ := http.NewRequest("GET", address+"?group=rawline-account-1", nil)
		request.Header.Set("Authorization", auth)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	if code := get("Bearer wrong"); code != http.StatusForbidden {
		t.Fatalf("wrong key: %d", code)
	}
	if code := get("Bearer " + key); code != http.StatusOK {
		t.Fatalf("right key: %d", code)
	}
}
