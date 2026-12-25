package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
	"github.com/vmihailenco/msgpack/v5"
)

// fakeMAX accepts one session token at a time and renews it at every LOGIN, as a service that revokes the old one.
type fakeMAX struct {
	mu     sync.Mutex
	valid  string
	next   []string
	agents []string
}

func (f *fakeMAX) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	stream := websocket.NetConn(context.Background(), conn, websocket.MessageBinary)
	for {
		var header [10]byte
		if _, err := io.ReadFull(stream, header[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(header[6:10]))
		if _, err := io.ReadFull(stream, body); err != nil {
			return
		}
		var request map[string]any
		_ = msgpack.Unmarshal(body, &request)
		answer := map[string]any{}
		header[1] = 1
		f.mu.Lock()
		switch binary.BigEndian.Uint16(header[4:6]) {
		case 6:
			profile, _ := request["userAgent"].(map[string]any)
			agent, _ := profile["headerUserAgent"].(string)
			f.agents = append(f.agents, agent+"|"+r.UserAgent())
		case 19:
			if request["token"] != f.valid {
				header[1], answer["error"] = 3, "login.token"
			} else if len(f.next) > 0 {
				f.valid, f.next = f.next[0], f.next[1:]
				answer["tokenAttrs"] = map[string]any{"LOGIN": map[string]any{"token": f.valid}}
			}
		case 158:
			answer["token"] = "call-token"
		}
		f.mu.Unlock()
		body, _ = msgpack.Marshal(answer)
		binary.BigEndian.PutUint32(header[6:10], uint32(len(body)))
		if _, err := stream.Write(append(header[:], body...)); err != nil {
			return
		}
	}
}

func TestAccountRenewedMAXSessionOutlivesTheHelper(t *testing.T) {
	first, second, third := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	fake := &fakeMAX{valid: first, next: []string{second, third}}
	server := httptest.NewServer(fake)
	defer server.Close()
	renewal := &acctRenewal{Path: filepath.Join(t.TempDir(), "max.renewed"), Key: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	helper := func(token string) *accountLeaser {
		l := newAccountLeaser(turnAccount{Provider: "max", Token: token, DeviceID: "device", GroupID: "-1",
			UserAgent: map[string]string{"headerUserAgent": "bound-browser"}, Renewal: renewal})
		l.socket, l.http = "ws"+strings.TrimPrefix(server.URL, "http"), server.Client()
		return l
	}
	ctx := context.Background()
	if token, err := helper(first).maxCallToken(ctx); err != nil || token != "call-token" {
		t.Fatal(token, err)
	}
	data, err := os.ReadFile(renewal.Path)
	if err != nil || bytes.Contains(data, []byte(second)) {
		t.Fatal("the renewed session is missing or readable", err)
	}
	// Another helper still starts with the token of the binding, which MAX no longer takes.
	if _, err := helper(first).maxCallToken(ctx); err != nil {
		t.Fatal("a helper with the replaced token was refused:", err)
	}
	renewed, err := renewal.read()
	if err != nil || renewed.Token != third || !renewed.replaces(first) || !renewed.replaces(second) || renewed.replaces(third) {
		t.Fatalf("renewed = %d replaced, %v", len(renewed.Replaced), err)
	}
	if fake.agents[0] != "bound-browser|bound-browser" {
		t.Fatal("INIT does not name the browser of the binding:", fake.agents[0])
	}
	// A new sign-in is not a continuation of the old session.
	other := helper(strings.Repeat("d", 40))
	if other.adoptRenewed() {
		t.Fatal("a foreign session was taken over")
	}
	other.account.Renewal = &acctRenewal{Path: renewal.Path, Key: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	if _, err := other.account.Renewal.read(); err == nil {
		t.Fatal("the store opened with another key")
	}
}
