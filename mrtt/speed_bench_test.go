//go:build linux

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/transport/v4/deadline"
	"github.com/pion/turn/v5"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// The speed of real TCP connections through whole sessions over relays with a delay and a limit of their own, run by
// .github/workflows/mrtt-speed.yml as root: through Rawline's stack in the process, and through a TUN of the system,
// as MRTT's app has it. It is copied next to MRTT's session_bench_test.go and into older clients.

const (
	speedServerIP = "10.77.0.1"
	speedPort     = "9000"
	speedNetns    = "mrttspeed"
	speedQueue    = 150 * time.Millisecond
)

func speedTUN(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	request, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func speedRun(commands ...string) error {
	for _, command := range commands {
		fields := strings.Fields(command)
		if out, err := exec.Command(fields[0], fields[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", command, err, out)
		}
	}
	return nil
}

// speedLink is one direction of one relay: a rate, a queue and a delay, in order.
type speedLink struct {
	mu      sync.Mutex
	free    time.Time
	rate    float64 // bytes a second
	delay   time.Duration
	packets chan speedPacket
	dropped *atomic.Int64
}

type speedPacket struct {
	at   time.Time
	data []byte
}

func newSpeedLink(rate float64, delay time.Duration, dropped *atomic.Int64, deliver func([]byte)) *speedLink {
	l := &speedLink{rate: rate, delay: delay, packets: make(chan speedPacket, 4096), dropped: dropped}
	go func() {
		for p := range l.packets {
			time.Sleep(time.Until(p.at))
			deliver(p.data)
		}
	}()
	return l
}

func (l *speedLink) send(p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.free.Before(now) {
		l.free = now
	}
	if l.free.Sub(now) > speedQueue {
		l.dropped.Add(1)
		return
	}
	l.free = l.free.Add(time.Duration(float64(len(p)) / l.rate * float64(time.Second)))
	select {
	case l.packets <- speedPacket{l.free.Add(l.delay), append([]byte(nil), p...)}:
	default:
		l.dropped.Add(1)
	}
}

// speedServer spreads what comes back over the workers as MRTT's server does (server/raw.go).
type speedServer struct {
	tun       *os.File
	rate      float64
	mu        sync.Mutex
	workers   []*speedLink
	index     int
	count     int
	since     int64
	joined    int
	lost      atomic.Int64
	addresses map[string]*benchPeer
}

func (s *speedServer) downlink() {
	buf := make([]byte, 2048)
	for {
		n, err := s.tun.Read(buf)
		if err != nil {
			return
		}
		if n < 20 || buf[0]>>4 != 4 {
			continue
		}
		s.mu.Lock()
		if len(s.workers) == 0 {
			s.mu.Unlock()
			continue
		}
		s.index %= len(s.workers)
		now := time.Now().UnixMilli()
		if s.since == 0 {
			s.since = now
		} else if now-s.since >= 15 {
			s.index, s.count, s.since = (s.index+1)%len(s.workers), 0, now
		}
		link := s.workers[s.index]
		s.count++
		chunk := 1
		switch {
		case n > 1100:
			chunk = 64
		case n >= 701:
			chunk = 24
		case n >= 301:
			chunk = 8
		case n >= 101:
			chunk = 3
		}
		if s.count >= chunk {
			s.index, s.count, s.since = (s.index+1)%len(s.workers), 0, now
		}
		s.mu.Unlock()
		link.send(buf[:n])
	}
}

func (s *speedServer) serve(peer *benchPeer, config *dtls.Config) {
	defer peer.ended.Store(true)
	conn, err := dtls.Server(peer, peer.addr, config)
	if err != nil {
		return
	}
	defer conn.Close()
	var up, down *speedLink
	defer func() {
		if down == nil {
			return
		}
		s.mu.Lock()
		for i, link := range s.workers {
			if link == down {
				s.workers = append(s.workers[:i], s.workers[i+1:]...)
				break
			}
		}
		s.mu.Unlock()
	}()
	b := make([]byte, 2048)
	for {
		n, err := conn.Read(b)
		if err != nil {
			return
		}
		if n >= 20 && b[0] == 0x45 {
			if up != nil {
				up.send(b[:n])
			}
			continue
		}
		if down == nil {
			s.mu.Lock()
			// 25 to 57 ms one way, no two neighbours alike.
			delay := time.Duration(25+s.joined*3%5*8) * time.Millisecond
			s.joined++
			up = newSpeedLink(s.rate, delay, &s.lost, func(p []byte) { _, _ = s.tun.Write(p) })
			down = newSpeedLink(s.rate, delay, &s.lost, func(p []byte) { _, _ = conn.Write(p) })
			s.workers = append(s.workers, down)
			s.mu.Unlock()
		}
		if strings.HasPrefix(string(b[:n]), "DISCONNECT_RAW:") {
			_, _ = conn.Write([]byte("RAW_DISCONNECTED"))
			return
		}
		reply := b[:n]
		if n > 1 && b[0] == keepaliveByte {
			reply = b[:1]
		} else if strings.HasPrefix(string(b[:n]), "GETCONF_RAW:") {
			reply = []byte("RAWCONF:10.77.0.2|1.1.1.1|1280")
		}
		if _, err := conn.Write(reply); err != nil {
			return
		}
	}
}

func (s *speedServer) peers(socket *net.UDPConn) {
	key, err := deriveWrapKey(benchPassword)
	if err != nil {
		panic(err)
	}
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		panic(err)
	}
	config := &dtls.Config{
		Certificates:           []tls.Certificate{cert},
		ExtendedMasterSecret:   dtls.RequireExtendedMasterSecret,
		CipherSuites:           []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ReplayProtectionWindow: 1024,
	}
	buf := make([]byte, 2048)
	for {
		n, addr, err := socket.ReadFrom(buf)
		if err != nil {
			return
		}
		plain := make([]byte, 2048)
		m, err := obfsUnwrapPacket(key, buf[:n], plain)
		if err != nil {
			continue
		}
		peer := s.addresses[addr.String()]
		if peer == nil || peer.ended.Load() {
			cfg, _ := NewObfsConfig("audio")
			state, _ := NewObfsState()
			peer = &benchPeer{UDPConn: socket, addr: addr, key: key, cfg: cfg, state: state,
				in: make(chan []byte, 2048), expired: deadline.New()}
			s.addresses[addr.String()] = peer
			go s.serve(peer, config)
		}
		select {
		case peer.in <- plain[:m]:
		default:
		}
	}
}

// TestSpeedServer is the other process: a TURN server, MRTT's server and the site.
func TestSpeedServer(t *testing.T) {
	rate, _ := strconv.ParseFloat(os.Getenv("MRTT_SPEED_SERVER"), 64)
	if rate <= 0 {
		t.Skip("started by the speed test")
	}
	log.SetOutput(io.Discard)
	tun, err := speedTUN("mrttspeedsrv")
	if err != nil {
		t.Fatal(err)
	}
	if err := speedRun("ip addr add "+speedServerIP+"/24 dev mrttspeedsrv", "ip link set mrttspeedsrv mtu 1280 up"); err != nil {
		t.Fatal(err)
	}
	site, err := net.Listen("tcp4", speedServerIP+":"+speedPort)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := site.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var kind [1]byte
				if _, err := io.ReadFull(conn, kind[:]); err != nil {
					return
				}
				if kind[0] == 'd' {
					block := make([]byte, 64<<10)
					for {
						if _, err := conn.Write(block); err != nil {
							return
						}
					}
				}
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = udp.(*net.UDPConn).SetReadBuffer(8 << 20)
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: "bench",
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			return ra.Username, turn.GenerateAuthKey(ra.Username, "bench", "p"), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: udp,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = socket.SetReadBuffer(8 << 20)
	s := &speedServer{tun: tun, rate: rate * 1e6 / 8, addresses: map[string]*benchPeer{}}
	go s.downlink()
	go s.peers(socket)
	fmt.Printf("\nBENCH %s - %s\n", udp.LocalAddr(), socket.LocalAddr())
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// speedWG hands packets over as a userspace WireGuard does, for the clients that have one between relays and stack.
type speedWG struct{ tun.Device }

func (d speedWG) Read(p []byte) (int, error) {
	sizes := []int{0}
	if _, err := d.Device.Read([][]byte{p}, sizes, 0); err != nil {
		return 0, err
	}
	return sizes[0], nil
}

func (d speedWG) Write(p []byte) (int, error) {
	if _, err := d.Device.Write([][]byte{p}, 0); err != nil {
		return 0, err
	}
	return len(p), nil
}

type speedDial func(context.Context) (net.Conn, error)

// speedMeasure moves data over some connections at once and tells Mbit/s after the first two seconds.
func speedMeasure(dial speedDial, down bool, flows int, d time.Duration) (float64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var moved atomic.Int64
	var conns []net.Conn
	defer func() {
		for _, conn := range conns {
			conn.Close()
		}
	}()
	for range flows {
		conn, err := dial(ctx)
		if err != nil {
			return 0, err
		}
		conns = append(conns, conn)
		kind := "u"
		if down {
			kind = "d"
		}
		if _, err := conn.Write([]byte(kind)); err != nil {
			return 0, err
		}
		go func() {
			b := make([]byte, 64<<10)
			for {
				var n int
				var err error
				if down {
					n, err = conn.Read(b)
				} else {
					n, err = conn.Write(b)
				}
				moved.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(2 * time.Second)
	before := moved.Load()
	time.Sleep(d)
	return float64(moved.Load()-before) * 8 / d.Seconds() / 1e6, nil
}

// TestSpeedNetnsClient runs in the network namespace that holds the system's TUN.
func TestSpeedNetnsClient(t *testing.T) {
	fields := strings.Fields(os.Getenv("MRTT_SPEED_CLIENT"))
	if len(fields) != 3 {
		t.Skip("started by the speed test")
	}
	flows, _ := strconv.Atoi(fields[1])
	seconds, _ := strconv.Atoi(fields[2])
	speed, err := speedMeasure(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", speedServerIP+":"+speedPort)
	}, fields[0] == "down", flows, time.Duration(seconds)*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("\nSPEED %f\n", speed)
}

func speedInNetns(down bool, flows int, d time.Duration) (float64, error) {
	direction := "up"
	if down {
		direction = "down"
	}
	cmd := exec.Command("ip", "netns", "exec", speedNetns, os.Args[0], "-test.run=^TestSpeedNetnsClient$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("MRTT_SPEED_CLIENT=%s %d %d", direction, flows, int(d.Seconds())))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("%w: %s", err, out)
	}
	for line := range strings.Lines(string(out)) {
		if value, found := strings.CutPrefix(strings.TrimSpace(line), "SPEED "); found {
			return strconv.ParseFloat(value, 64)
		}
	}
	return 0, fmt.Errorf("no speed: %s", out)
}

func startSpeedServer(t *testing.T, rate string) *benchServer {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSpeedServer$", "-test.timeout=20m")
	cmd.Env = append(os.Environ(), "MRTT_SPEED_SERVER="+rate)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	lines := bufio.NewScanner(stdout)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) != 4 || fields[0] != "BENCH" {
			fmt.Println(lines.Text())
			continue
		}
		peer, err := net.ResolveUDPAddr("udp4", fields[3])
		if err != nil {
			t.Fatal(err)
		}
		go io.Copy(io.Discard, stdout)
		return &benchServer{turnUDP: fields[1], peer: peer}
	}
	t.Fatal("the speed server did not start")
	return nil
}

// TestSpeed: MRTT_SPEED is the client's name in the table, MRTT_SPEED_WORKERS and MRTT_SPEED_RATE (Mbit/s of one relay)
// the case, MRTT_SPEED_STACK "rawline", "wireguard" or "system".
func TestSpeed(t *testing.T) {
	name, stack, rate := os.Getenv("MRTT_SPEED"), os.Getenv("MRTT_SPEED_STACK"), os.Getenv("MRTT_SPEED_RATE")
	if name == "" {
		t.Skip("run by mrtt-speed.yml")
	}
	workers, err := strconv.Atoi(os.Getenv("MRTT_SPEED_WORKERS"))
	if err != nil || workers < 1 {
		t.Fatalf("workers: %q", os.Getenv("MRTT_SPEED_WORKERS"))
	}
	server := startSpeedServer(t, rate)
	key, err := deriveWrapKey(benchPassword)
	if err != nil {
		t.Fatal(err)
	}
	hold, options, _ := strings.Cut(os.Getenv("MRTT_SPEED_HOLD"), " ")
	if hold, err := time.ParseDuration(hold); err == nil {
		reorderHold = hold
	}
	log.SetOutput(io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	stats := NewStats()
	d := NewDispatcherPendingTUN(ctx, stats)
	defer d.Shutdown()
	defer cancel()

	measure, counters := speedInNetns, func() string { return "" }
	if stack == "system" {
		tun, err := speedTUN("mrttspeedcli")
		if err != nil {
			t.Fatal(err)
		}
		_ = speedRun("ip netns del " + speedNetns)
		if err := speedRun("ip netns add "+speedNetns, "ip link set mrttspeedcli netns "+speedNetns,
			"ip netns exec "+speedNetns+" ip addr add 10.77.0.2/24 dev mrttspeedcli",
			"ip netns exec "+speedNetns+" ip link set mrttspeedcli mtu 1280 up"); err != nil {
			t.Fatal(err)
		}
		defer speedRun("ip netns del " + speedNetns)
		d.AttachTUN(tun)
	} else {
		device, network, err := startRawNetstack("RAWCONF:10.77.0.2|1.1.1.1|1280")
		if err != nil {
			t.Fatal(err)
		}
		defer device.Close()
		s := stackOf(network)
		for option := range strings.FieldsSeq(options) {
			if ack, found := strings.CutPrefix(option, "ack"); found {
				value, err := time.ParseDuration(ack)
				if err != nil {
					t.Fatal(err)
				}
				reorderAckHold = value
				continue
			}
			if size, found := strings.CutPrefix(option, "snd"); found {
				kib, err := strconv.Atoi(size)
				if err != nil {
					t.Fatal(err)
				}
				value := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: min(kib, 1024) << 10, Max: kib << 10}
				if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &value); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if least, found := strings.CutPrefix(option, "least"); found {
				value, err := time.ParseDuration(least)
				if err != nil {
					t.Fatal(err)
				}
				reorderHoldLeast = value
				continue
			}
			if most, found := strings.CutPrefix(option, "most"); found {
				value, err := time.ParseDuration(most)
				if err != nil {
					t.Fatal(err)
				}
				reorderHoldMost = value
				continue
			}
			switch option {
			case "each":
				reorderLossRun = false
			case "norack":
				value := tcpip.TCPRecovery(0)
				_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &value)
			case "rto":
				value := tcpip.TCPMinRTOOption(600 * time.Millisecond)
				_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &value)
			case "cubic":
				value := tcpip.CongestionControlOption("cubic")
				_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &value)
			default:
				t.Fatalf("unknown option %q", option)
			}
		}
		sent := s.Stats().TCP
		counters = func() string {
			return fmt.Sprintf("sent %d again %d, fast %d, sack %d, timeouts %d, not taken by the queue %d", sent.SegmentsSent.Value(), sent.Retransmits.Value(),
				sent.FastRecovery.Value(), sent.SACKRecovery.Value(), sent.Timeouts.Value(),
				sent.SegmentSendErrors.Value()+s.Stats().IP.OutgoingPacketErrors.Value())
		}
		if stack == "wireguard" {
			device.tun = newReorderTUN(device.tun)
			d.AttachTUN(speedWG{device.tun})
		} else {
			d.AttachTUN(device)
		}
		measure = func(down bool, flows int, d time.Duration) (float64, error) {
			return speedMeasure(func(ctx context.Context) (net.Conn, error) {
				return network.DialContext(ctx, "tcp4", speedServerIP+":"+speedPort)
			}, down, flows, d)
		}
	}
	ended := make(chan error, workers)
	for id := range workers {
		go func() {
			_, err := RunSession(ctx, &TurnParams{RawMode: true, NativeSRTP: "dtls", WrapKey: key, ObfsMode: "audio", Transport: "udp"},
				server.peer, d, "", false, nil, id+1, 0,
				&Credentials{User: "u", Pass: "p", TurnURLs: []string{"turn:" + server.turnUDP + "?transport=udp"}},
				"bench-device", benchPassword, stats, nil, nil)
			ended <- err
		}()
	}
	for start := time.Now(); int(stats.ActiveConnections.Load()) < workers; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-ended:
			t.Fatalf("a session ended while connecting: %v", err)
		default:
		}
		if time.Since(start) > time.Minute {
			t.Fatalf("%d of %d sessions are connected", stats.ActiveConnections.Load(), workers)
		}
	}
	time.Sleep(time.Second)
	row := fmt.Sprintf("| %s | %s | %d x %s |", name, stack, workers, rate)
	for _, down := range []bool{true, false} {
		for _, flows := range []int{1, 6} {
			speed, err := measure(down, flows, 8*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			row += fmt.Sprintf(" %.1f |", speed)
			fmt.Printf("\nCOUNT %s %s down=%v flows=%d: %s\n", os.Getenv("MRTT_SPEED_HOLD"), rate, down, flows, counters())
			time.Sleep(time.Second)
		}
	}
	fmt.Println("\nROW " + row)
}
