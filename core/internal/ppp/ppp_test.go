package ppp

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func unhex(text string) []byte {
	out, err := hex.DecodeString(strings.ReplaceAll(text, " ", ""))
	if err != nil {
		panic(err)
	}
	return out
}

// The example of RFC 2759 9.2 and the key RFC 3079 3.5.3 derives from it for what the server sends.
func TestMSCHAPv2Vectors(t *testing.T) {
	authenticator := unhex("5B5D7C7D7B3F2F3E3C2C602132262628")
	peer := unhex("21402324255E262A28295F2B3A337C7E")
	response := ntResponse(authenticator, peer, "User", "clientPass")
	if want := unhex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"); !bytes.Equal(response, want) {
		t.Fatalf("response %X", response)
	}
	if !bytes.Equal(response, ntResponse(authenticator, peer, `OFFICE\User`, "clientPass")) {
		t.Fatal("the domain went into the hash")
	}
	if got := authenticatorResponse(authenticator, peer, response, "User", "clientPass"); got != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Fatal(got)
	}
	_, down := mppeKeys("clientPass", response)
	if want := unhex("8B7CDC149B993A1BA118CB153F56DCCB"); !bytes.Equal(down, want) {
		t.Fatalf("start key %X", down)
	}
}

func TestMPPELateAndLostPackets(t *testing.T) {
	sender, receiver := newMPPE(make([]byte, 16)), newMPPE(make([]byte, 16))
	sealed := make([][]byte, 5000)
	for i := range sealed {
		sealed[i] = sender.seal(protoIP, []byte(fmt.Sprint(i)))
	}
	open := func(i int) bool {
		plain, err := receiver.open(sealed[i])
		return err == nil && string(plain) == "\x00\x21"+fmt.Sprint(i)
	}
	for _, i := range []int{0, 1, 4, 3, 2, 5, 90, 30} {
		if !open(i) {
			t.Fatalf("packet %d", i)
		}
	}
	if open(4) || open(30) {
		t.Fatal("a packet was accepted twice")
	}
	for i := 91; i < len(sealed); i++ { // past the end of the counter
		if !open(i) {
			t.Fatalf("packet %d", i)
		}
	}
	if len(receiver.late) > mppeLate {
		t.Fatalf("%d keys kept", len(receiver.late))
	}
}

// TestLive runs against the real pptpd and xl2tpd that the PPP workflow sets up.
func TestLive(t *testing.T) {
	server := os.Getenv("PPP_SERVER")
	if server == "" {
		t.Skip("no PPP_SERVER")
	}
	ctx := context.Background()
	link := func(ctx context.Context, protocol string) (Link, error) {
		if protocol == "l2tp" {
			socket, err := net.Dial("udp4", net.JoinHostPort(server, "1701"))
			if err != nil {
				return nil, err
			}
			return DialL2TP(ctx, socket)
		}
		call, err := net.Dial("tcp4", net.JoinHostPort(server, "1723"))
		if err != nil {
			return nil, err
		}
		gre, err := net.ListenPacket("ip4:47", call.LocalAddr().(*net.TCPAddr).IP.String())
		if err != nil {
			return nil, RawSocketError(err)
		}
		return DialPPTP(ctx, call, gre, &net.IPAddr{IP: net.ParseIP(server)})
	}
	for _, test := range []struct {
		protocol   string
		encryption bool
	}{{"l2tp", false}, {"pptp", true}} {
		t.Run(test.protocol, func(t *testing.T) {
			for _, password := range []string{"wrong", "test-password"} {
				dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				carrier, err := link(dialCtx, test.protocol)
				if err != nil {
					t.Fatal(err)
				}
				session, err := Dial(dialCtx, carrier, Options{Username: "alice", Password: password, Encryption: test.encryption})
				if password == "wrong" {
					if err == nil {
						t.Fatal("a wrong password was accepted")
					}
					t.Log("wrong password:", err)
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				defer session.Close()
				client := http.Client{Transport: &http.Transport{DialContext: session.DialContext}, Timeout: 2 * time.Minute}
				started := time.Now()
				reply, err := client.Get(os.Getenv("PPP_URL"))
				if err != nil {
					t.Fatal(err)
				}
				size, err := io.Copy(io.Discard, reply.Body)
				_ = reply.Body.Close()
				if err != nil || size != reply.ContentLength {
					waitCtx, stop := context.WithTimeout(ctx, time.Second)
					defer stop()
					t.Fatalf("%d of %d bytes, %v; the link: %v", size, reply.ContentLength, err, session.Wait(waitCtx))
				}
				t.Logf("%s: %d MB, %.0f Mbit/s", session.Addresses()[0], size>>20, float64(size)*8/1e6/time.Since(started).Seconds())
			}
		})
	}
}
