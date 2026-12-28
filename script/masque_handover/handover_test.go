package warpmasque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	M "github.com/sagernet/sing/common/metadata"
)

func handoverSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// The server answers every datagram with the address it came from.
func handoverServer(t *testing.T) net.Addr {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.Listen(handoverSocket(t), &tls.Config{
		NextProtos:   []string{"h3"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			if _, err = conn.ReceiveDatagram(context.Background()); err != nil {
				return
			}
			_ = conn.SendDatagram([]byte(conn.RemoteAddr().String()))
		}
	}()
	return listener.Addr()
}

func askHandoverServer(t *testing.T, conn *quic.Conn) string {
	t.Helper()
	for range 20 {
		if err := conn.SendDatagram([]byte("?")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		reply, err := conn.ReceiveDatagram(ctx)
		cancel()
		if err == nil {
			return string(reply)
		}
		if conn.Context().Err() != nil {
			t.Fatal(context.Cause(conn.Context()))
		}
	}
	t.Fatal("no answer")
	return ""
}

func TestTunnelMovesToAnotherSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	opened, direct := handoverSocket(t), handoverSocket(t)
	handshake, err := HandshakeHTTP3(ctx, OpeningConn(opened), M.SocksaddrFromNet(handoverServer(t)),
		&tls.Config{InsecureSkipVerify: true}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer handshake.Close()
	<-handshake.quicConn.HandshakeComplete()
	if got := askHandoverServer(t, handshake.quicConn); got != opened.LocalAddr().String() {
		t.Fatalf("the tunnel was opened from %s, not %s", got, opened.LocalAddr())
	}
	if err := handOver(ctx, handshake.quicConn, handshake.opening, direct); err != nil {
		t.Fatal(err)
	}
	// The first socket is gone, as a server that drops its UDP session makes it.
	if _, err := opened.WriteTo([]byte{0}, direct.LocalAddr()); err == nil {
		t.Fatal("the socket the tunnel was opened on is still open")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := askHandoverServer(t, handshake.quicConn)
		if got == direct.LocalAddr().String() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the traffic comes from %s, not the direct %s", got, direct.LocalAddr())
		}
	}
	time.Sleep(300 * time.Millisecond)
	askHandoverServer(t, handshake.quicConn)
}

func TestTunnelGivesUpOnASilentLine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	handshake, err := HandshakeHTTP3(ctx, OpeningConn(handoverSocket(t)), M.SocksaddrFromNet(handoverServer(t)),
		&tls.Config{InsecureSkipVerify: true}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer handshake.Close()
	<-handshake.quicConn.HandshakeComplete()
	short, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if err := handOver(short, handshake.quicConn, handshake.opening, silentConn{handoverSocket(t)}); err == nil {
		t.Fatal("a line that answers nothing took the tunnel")
	}
}

type silentConn struct{ net.PacketConn }

func (silentConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
