package dpi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// server takes connections and hands each to the next of the given behaviours.
func server(t *testing.T, serve ...func(net.Conn)) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for i := 0; ; i++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve[min(i, len(serve)-1)](conn)
			}()
		}
	}()
	return netip.MustParseAddrPort(listener.Addr().String())
}

func bypass(t *testing.T, strategy string, to netip.AddrPort) net.Conn {
	t.Helper()
	options := OutboundOptions{Engine: EngineByeDPI, Strategy: strategy}
	p, _, err := options.compile(openBundled())
	if err != nil {
		t.Fatal(err)
	}
	return through(t, newEngine(p), to)
}

func through(t *testing.T, e *engine, to netip.AddrPort) net.Conn {
	t.Helper()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", to.String())
	}
	conn, err := dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wrapped := e.wrap(conn, flow{addr: to}, dial)
	t.Cleanup(func() { _ = wrapped.Close() })
	_ = wrapped.SetDeadline(time.Now().Add(20 * time.Second))
	return wrapped
}

var serverHello = append([]byte{0x16, 3, 3, 0, 100, 2}, make([]byte, 99)...)

// Every way to send has to bring the server exactly the bytes of the client: on loopback nothing is lost on the way.
func TestServerGetsTheTruth(t *testing.T) {
	hello, _ := buildHello("blocked.example.com", 700)
	for _, strategy := range []string{"-s1+s", "-s1:3:5+s -s-3", "-d1", "-d1 -s1+s -d3+s -s6+s", "-d1+s -s5 -a1", "-r1+s", "-s1 -r1+s -r5+s", "-n {sni} -Qr -d1:3:2 -a1"} {
		got := make(chan []byte, 1)
		conn := bypass(t, strategy, server(t, func(c net.Conn) {
			b := make([]byte, 4096)
			n := 0
			for plain := 0; plain < len(hello); {
				m, err := c.Read(b[n:])
				if err != nil {
					break
				}
				n += m
				cuts := bytes.Count(b[:n], hello[:3]) - 1
				plain = len(plainHello(b[:n], max(cuts, 0)))
			}
			got <- b[:n]
			_, _ = c.Write(serverHello)
		}))
		// In two pieces, as browsers with long key shares send it.
		if _, err := conn.Write(hello[:100]); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(hello[100:]); err != nil {
			t.Fatalf("%s: %v", strategy, err)
		}
		if _, err := io.ReadFull(conn, make([]byte, len(serverHello))); err != nil {
			t.Fatalf("%s: %v", strategy, err)
		}
		b := <-got
		if !bytes.Equal(b, hello) && !bytes.Equal(plainHello(b, 1), hello) {
			t.Errorf("%s: the server got %d bytes instead of %d, or other ones", strategy, len(b), len(hello))
		}
	}
}

func TestNextGroupAfterTrouble(t *testing.T) {
	hello, _ := buildHello("blocked.example.com", 0)
	reset := func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_ = c.(*net.TCPConn).SetLinger(0)
	}
	silent := func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		time.Sleep(10 * time.Second)
	}
	stub := func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = c.Write([]byte("HTTP/1.1 302 Found\r\nLocation: http://stub/\r\n\r\n"))
	}
	good := func(c net.Conn) {
		b := make([]byte, 4096)
		n := 0
		for n < len(hello) {
			m, err := c.Read(b[n:])
			if err != nil {
				return
			}
			n += m
		}
		if bytes.Equal(b[:n], hello) {
			_, _ = c.Write(serverHello)
		}
	}
	for name, bad := range map[string]func(net.Conn){"reset": reset, "silence": silent, "stub": stub} {
		options := OutboundOptions{Engine: EngineByeDPI, Strategy: "-s1 -T1 -At,r,s,c -s1+s -At,r,s,c -s2+s"}
		p, _, err := options.compile(openBundled())
		if err != nil {
			t.Fatal(err)
		}
		e := newEngine(p)
		to := server(t, bad, bad, good)
		conn := through(t, e, to)
		if _, err := conn.Write(hello); err != nil {
			t.Fatal(err)
		}
		answer := make([]byte, len(serverHello))
		if _, err := io.ReadFull(conn, answer); err != nil || !bytes.Equal(answer, serverHello) {
			t.Errorf("%s: %v", name, err)
		}
		if group, known := e.recall(to); !known || group != 2 {
			t.Errorf("%s: the group that worked is not remembered: %d %v", name, group, known)
		}
	}
	// With nothing left to try the trouble is the user's to see.
	conn := bypass(t, "-s1 -At -s2", server(t, reset))
	_, _ = conn.Write(hello)
	if _, err := conn.Read(make([]byte, 10)); err == nil {
		t.Error("a reset was hidden")
	}
}

func TestServerThatSpeaksFirst(t *testing.T) {
	conn := bypass(t, "-s1 -At -s2", server(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220 ready\r\n"))
		_, _ = io.Copy(c, c)
	}))
	b := make([]byte, 64)
	if n, err := conn.Read(b); err != nil || string(b[:n]) != "220 ready\r\n" {
		t.Fatalf("%q %v", b[:n], err)
	}
	if _, err := conn.Write([]byte("QUIT")); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(b); err != nil || string(b[:n]) != "QUIT" {
		t.Fatalf("%q %v", b[:n], err)
	}
}

func TestFakesGoAheadOfDatagrams(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	p, _, err := (&OutboundOptions{Engine: EngineByeDPI, Strategy: "-a3 -t3"}).compile(openBundled())
	if err != nil {
		t.Fatal(err)
	}
	conn := &bypassPackets{PacketConn: client, engine: newEngine(p)}
	for _, text := range []string{"one", "two"} {
		if _, err = conn.WriteTo([]byte(text), server.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	var sizes []int
	b := make([]byte, 2000)
	for range 5 {
		_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := server.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, n)
	}
	if want := []int{64, 64, 64, 3, 3}; !equal(sizes, want) {
		t.Errorf("%v, want %v", sizes, want)
	}
	if raw, ok := rawConn(client); !ok || readTTL(raw, false) < 32 {
		t.Error("the hop limit was not put back")
	}
}

// The tricks for datagrams work without the packet engine as well.
func TestDatagramsAreChanged(t *testing.T) {
	quic, err := openBundled().blobFile("quic_initial_www_google_com.bin")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		strategy string
		payload  []byte
		want     []int
	}{
		{"--filter-udp=* --payload=all --lua-desync=udplen:increment=5", []byte("hello"), []int{10, 10}},
		{"--filter-udp=* --payload=all --lua-desync=udplen:increment=-2:min=6", []byte("hello"), []int{5, 5}},
		{"--filter-udp=* --payload=all --lua-desync=send:repeats=2", []byte("hello"), []int{5, 5, 5, 5, 5, 5}},
		{"--filter-udp=* --filter-l7=quic --payload=quic_initial --lua-desync=drop", quic, nil},
		{"--filter-udp=* --filter-l7=quic --payload=quic_initial --lua-desync=drop", []byte("hello"), []int{5, 5}},
		{"--filter-udp=* --filter-l7=quic --payload=quic_initial --lua-desync=fake:blob=0x000000:repeats=2", quic, []int{3, 3, len(quic), len(quic)}},
	} {
		p, _, err := (&OutboundOptions{Engine: EngineZapret, Strategy: c.strategy, IPSet: "any"}).compile(openBundled())
		if err != nil || len(p.warnings) > 0 {
			t.Fatal(c.strategy, err, p)
		}
		var sizes []int
		conn := &bypassPackets{engine: newEngine(p)}
		for range 2 {
			n, err := conn.send(netip.MustParseAddrPort("192.0.2.1:443"), c.payload, func(b []byte) error {
				sizes = append(sizes, len(b))
				return nil
			}, nil)
			if err != nil || n != len(c.payload) {
				t.Error(n, err)
			}
		}
		if !equal(sizes, c.want) {
			t.Errorf("%s: %v, want %v", c.strategy, sizes, c.want)
		}
	}
	p, _, err := (&OutboundOptions{Engine: EngineZapret, Strategy: "--filter-tcp=443 --lua-desync=multisplit --lua-desync=drop"}).compile(openBundled())
	if err != nil || len(p.warnings) != 1 {
		t.Error("dropping TCP has to be left out with a word", err)
	}
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func telegramOpening(tag uint32, dc int16) ([]byte, cipher.Stream) {
	init := randomBytes(telegramInit)
	block, _ := aes.NewCipher(init[8:40])
	stream := cipher.NewCTR(block, append([]byte(nil), init[40:56]...))
	keys := make([]byte, telegramInit)
	stream.XORKeyStream(keys, keys)
	var plain [8]byte
	binary.LittleEndian.PutUint32(plain[:], tag)
	binary.LittleEndian.PutUint16(plain[4:], uint16(dc))
	for i, b := range plain {
		init[56+i] = b ^ keys[56+i]
	}
	return init, stream
}

func TestTelegramOpening(t *testing.T) {
	for _, tag := range []uint32{0xefefefef, 0xeeeeeeee, 0xdddddddd} {
		init, stream := telegramOpening(tag, -4)
		m, ok := readInit(init)
		if !ok || m.dc != 4 || !m.media || m.abridged != (tag == 0xefefefef) {
			t.Fatalf("%x: %+v %v", tag, m, ok)
		}
		m.dc, m.media = 2, false
		m.name(init)
		if m, ok = readInit(init); !ok || m.dc != 2 || m.media {
			t.Fatalf("the data centre was not written: %+v", m)
		}
		// Three packets, sent in pieces that fit none of their ends.
		var plain []byte
		var sizes []int
		for _, length := range []int{40, 800, 16} {
			var packet []byte
			switch {
			case tag != 0xefefefef:
				packet = binary.LittleEndian.AppendUint32(nil, uint32(length))
			case length/4 < 127:
				packet = []byte{byte(length / 4)}
			default:
				packet = []byte{127, byte(length / 4), byte(length / 4 >> 8), 0}
			}
			packet = append(packet, make([]byte, length)...)
			sizes = append(sizes, len(packet))
			plain = append(plain, packet...)
		}
		stream.XORKeyStream(plain, plain)
		cut := packets{mtproto: m}
		var got []int
		var all []byte
		for from := 0; from < len(plain); from += 23 {
			for _, message := range cut.push(plain[from:min(from+23, len(plain))]) {
				got = append(got, len(message))
				all = append(all, message...)
			}
		}
		if !equal(got, sizes) || !bytes.Equal(all, plain) {
			t.Errorf("%x: %v, want %v", tag, got, sizes)
		}
	}
	if _, ok := readInit(randomBytes(64)); ok {
		t.Error("noise was taken for Telegram")
	}
	if got := plainDomain("virkgj.com"); !validHost(got) || got == "virkgj.com" {
		t.Error(got)
	}
}

func TestDetourIsRefused(t *testing.T) {
	_, err := newOutbound(t.Context(), nil, nil, "x", func() OutboundOptions {
		o := OutboundOptions{Engine: EngineByeDPI, Strategy: "-s1"}
		o.Detour.Tag = "proxy"
		return o
	}())
	if err == nil || errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
