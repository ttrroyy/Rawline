// Package pausedflows checks that downloads nobody reads (paused videos, apps in the background) do not stop the
// other connections of the same tunnel. What they hold counts against the window all streams share, see
// script/patch_windows.py.
package pausedflows

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "RawlineCore/internal/distro/all"
	"RawlineCore/internal/xray"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"golang.org/x/net/proxy"
)

const (
	id     = "11111111-2222-3333-4444-555555555555"
	paused = 8
)

type object = map[string]any

// freePort returns a port free for both TCP and UDP: Windows keeps ranges of UDP ports to itself.
func freePort(t *testing.T) int {
	t.Helper()
	var udpErr error
	for range 100 {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close() // Held until a port is found, so that the next attempt gets another one.
		var udp net.PacketConn
		if udp, udpErr = net.ListenPacket("udp", tcp.Addr().String()); udpErr == nil {
			udp.Close()
			return tcp.Addr().(*net.TCPAddr).Port
		}
	}
	t.Fatal(udpErr)
	return 0
}

func startBox(t *testing.T, config object) {
	t.Helper()
	config["log"] = object{"disabled": true}
	content, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := include.Context(context.Background())
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, content)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
}

func startXray(t *testing.T, config object) {
	t.Helper()
	config["log"] = object{"loglevel": "none"}
	content, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := xray.CreateXrayInstance(string(content))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
}

// origin sends without an end.
func origin(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				block := make([]byte, 64<<10)
				for {
					if _, err := conn.Write(block); err != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func certificate(t *testing.T) (cert, key, pin string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a.test"}, DNSNames: []string{"a.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	for path, block := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: der}, key: {Type: "PRIVATE KEY", Bytes: encoded}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256(der)
	return cert, key, hex.EncodeToString(sum[:])
}

func TestPausedDownloadsDoNotStopTheTunnel(t *testing.T) {
	cert, key, pin := certificate(t)
	boxPair := func(kind string, users, client object, alpn ...string) func(*testing.T, int, int) {
		return func(t *testing.T, server, local int) {
			in := object{"type": kind, "listen": "127.0.0.1", "listen_port": server, "users": []any{users},
				"tls": object{"enabled": true, "server_name": "a.test", "certificate_path": cert, "key_path": key, "alpn": alpn}}
			out := object{"type": kind, "server": "127.0.0.1", "server_port": server,
				"tls": object{"enabled": true, "server_name": "a.test", "insecure": true, "alpn": alpn}}
			for name, value := range client {
				out[name] = value
				if name == "transport" {
					in[name] = value
				}
			}
			startBox(t, object{"inbounds": []any{in}})
			startBox(t, object{"inbounds": []any{object{"type": "socks", "listen": "127.0.0.1", "listen_port": local}}, "outbounds": []any{out}})
		}
	}
	xhttp := func(t *testing.T, server, local int) {
		stream := func(tls object) object {
			tls["alpn"] = []string{"h3"}
			return object{"network": "xhttp", "security": "tls", "tlsSettings": tls, "xhttpSettings": object{"path": "/x"}}
		}
		startXray(t, object{"inbounds": []any{object{"listen": "127.0.0.1", "port": server, "protocol": "vless",
			"settings":       object{"clients": []any{object{"id": id}}, "decryption": "none"},
			"streamSettings": stream(object{"certificates": []any{object{"certificateFile": cert, "keyFile": key}}})}},
			"outbounds": []any{object{"protocol": "freedom", "settings": object{"finalRules": []any{object{"action": "allow"}}}}}})
		startXray(t, object{"inbounds": []any{object{"listen": "127.0.0.1", "port": local, "protocol": "socks", "settings": object{"udp": false}}},
			"outbounds": []any{object{"protocol": "vless", "settings": object{"address": "127.0.0.1", "port": server, "id": id, "encryption": "none"},
				"streamSettings": stream(object{"serverName": "a.test", "pinnedPeerCertSha256": pin})}}})
	}
	for name, start := range map[string]func(*testing.T, int, int){
		"hysteria2":            boxPair("hysteria2", object{"password": "p"}, object{"password": "p"}),
		"hysteria2 chrome off": boxPair("hysteria2", object{"password": "p"}, object{"password": "p", "disable_chrome_parrot": true}),
		"tuic":                 boxPair("tuic", object{"uuid": id, "password": "p"}, object{"uuid": id, "password": "p", "congestion_control": "bbr"}, "h3"),
		"vless grpc":           boxPair("vless", object{"uuid": id}, object{"uuid": id, "transport": object{"type": "grpc", "service_name": "g"}}, "h2"),
		"xhttp h3":             xhttp,
	} {
		t.Run(strings.ReplaceAll(name, " ", "-"), func(t *testing.T) {
			address, local := origin(t), freePort(t)
			start(t, freePort(t), local)
			dialer, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", itoa(local)), nil, proxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			read := func(size int) error {
				conn, err := dialer.Dial("tcp", address)
				if err != nil {
					return err
				}
				t.Cleanup(func() { _ = conn.Close() })
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				_, err = io.CopyN(io.Discard, conn, int64(size))
				return err
			}
			for i := range paused {
				if err := read(1000); err != nil {
					t.Fatalf("paused download %d: %v", i+1, err)
				}
				time.Sleep(300 * time.Millisecond) // until it fills its window
			}
			if err := read(16 << 20); err != nil {
				t.Fatalf("%d paused downloads stopped the next one: %v", paused, err)
			}
		})
	}
}

func itoa(port int) string { return big.NewInt(int64(port)).String() }
