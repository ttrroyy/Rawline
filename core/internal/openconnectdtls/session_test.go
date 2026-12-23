// Package openconnectdtls holds the check that pion/dtls still fits sing-openconnect.
package openconnectdtls

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
)

// What sing-openconnect keeps for the older AnyConnect DTLS: the session the server handed out over HTTPS,
// which has only an ID and a secret.
type injectedSession struct{ id, secret []byte }

func (s injectedSession) Get([]byte) (dtls.Session, error) {
	return dtls.Session{ID: s.id, Secret: s.secret}, nil
}
func (injectedSession) Set([]byte, dtls.Session) error { return nil }
func (injectedSession) Del([]byte) error               { return nil }

// pion/dtls 3.1.14 and later ignore such a session, and AnyConnect servers of that kind lose DTLS. Raise the version
// only together with a sing-openconnect that fills the rest of dtls.Session.
func TestInjectedSessionIsOffered(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session := injectedSession{bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 48)}
	conn, err := dtls.ClientWithOptions(client, server.LocalAddr(),
		dtls.WithSessionStore(session),
		dtls.WithExtendedMasterSecret(dtls.DisableExtendedMasterSecret),
		dtls.WithCipherSuites(dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
		dtls.WithClientHelloMessageHook(func(hello handshake.MessageClientHello) handshake.Message {
			hello.Extensions = nil
			return &hello
		}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _ = conn.HandshakeContext(ctx) }()
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	hello := make([]byte, 2048)
	n, _, err := server.ReadFrom(hello)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(hello[:n], session.id) {
		t.Fatal("the AnyConnect session ID is missing from ClientHello")
	}
}
