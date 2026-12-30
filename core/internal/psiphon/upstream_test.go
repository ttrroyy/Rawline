package psiphon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type echoDialer struct {
	gotDest string
	data    []byte
}

func (e *echoDialer) DialContext(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	e.gotDest = destination.String()
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = c2.Write(e.data)
	}()
	return c1, nil
}

func (*echoDialer) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, io.EOF
}

func TestStartUpstreamProxyAndConfig(t *testing.T) {
	dialer := &echoDialer{data: []byte("hello-via-server")}
	rawURL, closeFn, err := startUpstreamProxy(context.Background(), dialer)
	if err != nil {
		t.Fatalf("startUpstreamProxy: %v", err)
	}
	defer closeFn()

	cfgRaw, err := BuildConfigJSON("DE", t.TempDir(), 0, rawURL)
	if err != nil {
		t.Fatalf("BuildConfigJSON: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if cfg["UpstreamProxyURL"] != rawURL {
		t.Fatalf("UpstreamProxyURL = %v, want %v", cfg["UpstreamProxyURL"], rawURL)
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	pass, _ := u.User.Password()
	user := u.User.Username()

	// Wrong password must be rejected.
	bad, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("dial bad: %v", err)
	}
	_, _ = bad.Write([]byte{0x05, 0x01, 0x02})
	buf := make([]byte, 2)
	_, _ = io.ReadFull(bad, buf)
	_, _ = bad.Write(append(append([]byte{0x01, byte(len(user))}, []byte(user)...), 0x03, 'b', 'a', 'd'))
	_, _ = io.ReadFull(bad, buf)
	_ = bad.Close()
	if buf[0] != 0x01 || buf[1] != 0x01 {
		t.Fatalf("expected auth reject (0x01 0x01), got %v", buf)
	}

	// Valid auth + domain CONNECT forwards through carrier.
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{0x05, 0x01, 0x02})
	if _, err := io.ReadFull(conn, buf); err != nil || buf[1] != 0x02 {
		t.Fatalf("greeting reply = %v, err=%v", buf, err)
	}
	authReq := []byte{0x01, byte(len(user))}
	authReq = append(authReq, []byte(user)...)
	authReq = append(authReq, byte(len(pass)))
	authReq = append(authReq, []byte(pass)...)
	_, _ = conn.Write(authReq)
	if _, err := io.ReadFull(conn, buf); err != nil || buf[1] != 0x00 {
		t.Fatalf("auth reply = %v, err=%v", buf, err)
	}
	host := "example.com"
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, 0x01, 0xbb) // port 443
	_, _ = conn.Write(req)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0x00 {
		t.Fatalf("connect reply = %v, err=%v", reply, err)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read relayed: %v", err)
	}
	if !bytes.Equal(got, dialer.data) {
		t.Fatalf("relayed = %q, want %q", got, dialer.data)
	}
	if dialer.gotDest != "example.com:443" {
		t.Fatalf("carrier dest = %q, want example.com:443", dialer.gotDest)
	}
	var _ N.Dialer = dialer
}
