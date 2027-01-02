package dpi

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Telegram's apps speak MTProto over bare TCP to addresses that filters know. The same servers take the same stream inside
// the WebSocket of the web version, which looks like any other site. The stream itself stays as it is, encrypted by the app.

const (
	telegramInit    = 64
	telegramGateway = "149.154.167.220"
	telegramPath    = "/apiws"
	telegramHello   = 300 * time.Millisecond
	telegramDirect  = 5 * time.Second
	telegramHurry   = 1500 * time.Millisecond
	telegramGood    = 10 * time.Minute
)

type telegramPlace struct {
	dc    int
	media bool
}

// Addresses the apps have built in or get from the servers.
var telegramPlaces = func() map[netip.Addr]telegramPlace {
	places := map[netip.Addr]telegramPlace{}
	for place, addresses := range map[telegramPlace]string{
		{1, false}:   "149.154.175.50 149.154.175.51 149.154.175.53 149.154.175.54 149.154.175.55 149.154.175.57 2001:b28:f23d:f001::a",
		{1, true}:    "149.154.175.52 149.154.175.211",
		{2, false}:   "149.154.167.41 149.154.167.50 149.154.167.51 149.154.167.220 95.161.76.100 2001:67c:4e8:f002::a",
		{2, true}:    "149.154.167.151 149.154.167.222 149.154.167.223 149.154.162.123",
		{3, false}:   "149.154.175.100 149.154.175.101 149.154.175.117 2001:b28:f23d:f003::a",
		{3, true}:    "149.154.175.102",
		{4, false}:   "149.154.167.91 149.154.167.92 2001:67c:4e8:f004::a",
		{4, true}:    "149.154.164.250 149.154.166.120 149.154.166.121 149.154.167.118 149.154.165.111 149.154.165.96 149.154.167.43",
		{5, false}:   "91.108.56.100 91.108.56.101 91.108.56.116 91.108.56.126 91.108.56.130 91.108.56.149 91.108.56.190 149.154.171.5 2001:b28:f23f:f005::a",
		{5, true}:    "91.108.56.102 91.108.56.128 91.108.56.151",
		{203, false}: "91.105.192.100",
	} {
		for _, address := range strings.Fields(addresses) {
			places[netip.MustParseAddr(address)] = place
		}
	}
	return places
}()

var telegramNetworks = func() []netip.Prefix {
	var out []netip.Prefix
	for _, text := range strings.Fields("91.108.4.0/22 91.108.8.0/22 91.108.12.0/22 91.108.16.0/22 91.108.20.0/22 91.108.56.0/22 91.105.192.0/23 " +
		"149.154.160.0/20 185.76.151.0/24 95.161.64.0/20 2001:b28:f23d::/48 2001:b28:f23f::/48 2001:67c:4e8::/48 2001:b28:f23c::/48 2a0a:f280::/32") {
		out = append(out, netip.MustParsePrefix(text))
	}
	return out
}()

// Where a data centre answers bare TCP, for a destination that is itself closed.
var telegramAddress = map[int]string{1: "149.154.175.50", 2: "149.154.167.51", 3: "149.154.175.100", 4: "149.154.167.91", 5: "149.154.171.5", 203: "91.105.192.100"}

func isTelegram(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, network := range telegramNetworks {
		if network.Contains(addr) {
			return true
		}
	}
	return false
}

type telegram struct {
	logger     logger.ContextLogger
	cloudflare bool
	domains    []string

	access sync.Mutex
	// The way that worked last for a data centre, so that the next connection does not search again.
	good map[telegramPlace]telegramRoute
}

type telegramRoute struct {
	host, address string
	until         time.Time
}

func newTelegram(logger logger.ContextLogger, source files, cloudflare bool, own []string) *telegram {
	t := &telegram{logger: logger, cloudflare: cloudflare, good: map[telegramPlace]telegramRoute{}}
	for _, name := range own {
		if name = strings.ToLower(strings.TrimSpace(name)); validHost(name) {
			t.domains = append(t.domains, name)
		}
	}
	if len(t.domains) == 0 {
		content, _ := source.read("telegram.txt")
		for _, line := range strings.Fields(string(content)) {
			if name := plainDomain(line); validHost(name) {
				t.domains = append(t.domains, name)
			}
		}
	}
	return t
}

// plainDomain reads the list of Flowseal's proxy, where the names are shifted by the number of their letters.
func plainDomain(text string) string {
	name, coded := strings.CutSuffix(text, ".com")
	if !coded {
		return text
	}
	letters := 0
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			letters++
		}
	}
	shift := func(r, base rune) rune { return (r-base-rune(letters%26)+26)%26 + base }
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return shift(r, 'a')
		case r >= 'A' && r <= 'Z':
			return shift(r, 'A')
		}
		return r
	}, name) + ".co.uk"
}

// mtproto is what the first 64 bytes of an app say about its stream.
type mtproto struct {
	abridged bool
	dc       int
	media    bool
	stream   cipher.Stream // past the first 64 bytes
	keys     []byte        // the key stream of those bytes
}

func readInit(init []byte) (*mtproto, bool) {
	if len(init) < telegramInit {
		return nil, false
	}
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		return nil, false
	}
	m := &mtproto{stream: cipher.NewCTR(block, init[40:56]), keys: make([]byte, telegramInit)}
	m.stream.XORKeyStream(m.keys, m.keys)
	plain := make([]byte, 8)
	for i := range plain {
		plain[i] = init[56+i] ^ m.keys[56+i]
	}
	switch binary.LittleEndian.Uint32(plain) {
	case 0xefefefef:
		m.abridged = true
	case 0xeeeeeeee, 0xdddddddd:
	default:
		return nil, false
	}
	m.dc = int(int16(binary.LittleEndian.Uint16(plain[4:])))
	if m.dc < 0 {
		m.dc, m.media = -m.dc, true
	}
	return m, true
}

func (m *mtproto) known() bool { return m.dc >= 1 && m.dc <= 5 || m.dc == 203 }

// name writes the data centre into the opening: some apps leave it random on a direct connection.
func (m *mtproto) name(init []byte) {
	number := int16(m.dc)
	if m.media {
		number = -number
	}
	var plain [2]byte
	binary.LittleEndian.PutUint16(plain[:], uint16(number))
	init[60], init[61] = plain[0]^m.keys[60], plain[1]^m.keys[61]
}

// packets cuts the client's stream at the ends of MTProto packets: a WebSocket message has to hold whole ones.
type packets struct {
	*mtproto
	cipher, plain []byte
}

func (p *packets) push(b []byte) [][]byte {
	plain := make([]byte, len(b))
	p.stream.XORKeyStream(plain, b)
	p.cipher, p.plain = append(p.cipher, b...), append(p.plain, plain...)
	var out [][]byte
	for {
		size := p.next()
		if size == 0 || size > len(p.plain) {
			if size > 16<<20 {
				// Not a stream we understand: pass it on as it comes.
				out = append(out, p.cipher)
				p.cipher, p.plain = nil, nil
			}
			return out
		}
		out = append(out, append([]byte(nil), p.cipher[:size]...))
		p.cipher, p.plain = p.cipher[size:], p.plain[size:]
	}
}

func (p *packets) next() int {
	if p.abridged {
		if len(p.plain) == 0 {
			return 0
		}
		length := int(p.plain[0] & 0x7f)
		if length != 0x7f {
			return 1 + length*4
		}
		if len(p.plain) < 4 {
			return 0
		}
		return 4 + 4*(int(p.plain[1])|int(p.plain[2])<<8|int(p.plain[3])<<16)
	}
	if len(p.plain) < 4 {
		return 0
	}
	return 4 + int(binary.LittleEndian.Uint32(p.plain)&0x7fffffff)
}

// telegramConn waits for the opening, then goes to a WebSocket or stays with the connection it has.
type telegramConn struct {
	owner  *telegram
	dialer N.Dialer
	to     M.Socksaddr
	ctx    context.Context
	cancel context.CancelFunc

	access   sync.Mutex
	direct   net.Conn // nil when the address is closed
	web      *webSocket
	cut      *packets
	opening  []byte
	timer    *time.Timer
	err      error
	decided  chan struct{}
	done     bool
	deadline time.Time
}

func (t *telegram) wrap(_ context.Context, dialer N.Dialer, conn net.Conn, to M.Socksaddr) net.Conn {
	if address := M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap(); !isTelegram(address.Addr) {
		return conn
	} else if to.IsDomain() {
		to = address
	}
	return t.conn(dialer, conn, to)
}

func (t *telegram) without(_ context.Context, dialer N.Dialer, to M.Socksaddr) net.Conn {
	if !to.IsIP() || !isTelegram(to.Addr) {
		return nil
	}
	return t.conn(dialer, nil, to)
}

func (t *telegram) conn(dialer N.Dialer, direct net.Conn, to M.Socksaddr) *telegramConn {
	c := &telegramConn{owner: t, dialer: dialer, to: to, direct: direct, decided: make(chan struct{})}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c
}

func (c *telegramConn) Write(b []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if !c.done {
		c.opening = append(c.opening, b...)
		if len(c.opening) < telegramInit && !isHTTP(c.opening) && !isTLSHello(c.opening) {
			if c.timer == nil {
				c.timer = time.AfterFunc(telegramHello, func() {
					c.access.Lock()
					defer c.access.Unlock()
					if !c.done && c.err == nil {
						c.stay()
					}
				})
			}
			return len(b), nil
		}
		c.decide()
		return len(b), c.err
	}
	if c.web != nil {
		for _, message := range c.cut.push(b) {
			if err := c.web.write(message); err != nil {
				return 0, err
			}
		}
		return len(b), nil
	}
	return c.direct.Write(b)
}

// stay leaves the stream on the connection it came for. Called with the lock.
func (c *telegramConn) stay() {
	c.done = true
	if c.direct == nil {
		c.err = errors.New("Telegram's server does not answer")
	} else {
		_ = c.direct.SetDeadline(c.deadline)
		_, c.err = c.direct.Write(c.opening)
	}
	c.opening = nil
	close(c.decided)
}

func (c *telegramConn) decide() {
	if c.timer != nil {
		c.timer.Stop()
	}
	m, ok := readInit(c.opening)
	if !ok {
		c.stay()
		return
	}
	if place, known := telegramPlaces[c.to.Addr.Unmap()]; known && (!m.known() || m.dc != place.dc) {
		m.dc, m.media = place.dc, place.media
		m.name(c.opening)
	}
	if !m.known() {
		c.stay()
		return
	}
	web, err := c.owner.open(c.ctx, c.dialer, telegramPlace{m.dc, m.media})
	if err != nil {
		c.owner.logger.Warn("Telegram DC", m.dc, " over WebSocket: ", err, "; going directly")
		if c.direct == nil {
			ctx, cancel := context.WithTimeout(c.ctx, telegramDirect)
			c.direct, _ = c.dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(telegramAddress[m.dc], 443))
			cancel()
		}
		c.stay()
		return
	}
	c.web, c.cut = web, &packets{mtproto: m}
	_ = web.conn.SetDeadline(c.deadline)
	if c.direct != nil {
		_ = c.direct.Close()
	}
	c.done = true
	if c.err = web.write(c.opening[:telegramInit]); c.err == nil {
		for _, message := range c.cut.push(c.opening[telegramInit:]) {
			if c.err = web.write(message); c.err != nil {
				break
			}
		}
	}
	c.opening = nil
	close(c.decided)
}

func (c *telegramConn) Read(b []byte) (int, error) {
	c.access.Lock()
	deadline := c.deadline
	c.access.Unlock()
	var expired <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		expired = timer.C
	}
	select {
	case <-c.decided:
	case <-c.ctx.Done():
		return 0, net.ErrClosed
	case <-expired:
		return 0, context.DeadlineExceeded
	}
	if c.web != nil {
		return c.web.Read(b)
	}
	if c.direct == nil {
		return 0, c.err
	}
	return c.direct.Read(b)
}

func (c *telegramConn) Close() error {
	c.cancel()
	c.access.Lock()
	defer c.access.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
	if c.err == nil {
		c.err = net.ErrClosed
	}
	if c.web != nil {
		return c.web.Close()
	}
	if c.direct != nil {
		return c.direct.Close()
	}
	return nil
}

func (c *telegramConn) socket() net.Conn {
	if c.web != nil {
		return c.web.conn
	}
	return c.direct
}

func (c *telegramConn) LocalAddr() net.Addr {
	c.access.Lock()
	defer c.access.Unlock()
	if socket := c.socket(); socket != nil {
		return socket.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (c *telegramConn) RemoteAddr() net.Addr { return c.to.TCPAddr() }

func (c *telegramConn) SetDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	c.deadline = t
	if socket := c.socket(); socket != nil && c.done {
		return socket.SetDeadline(t)
	}
	return nil
}

func (c *telegramConn) SetReadDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	if socket := c.socket(); socket != nil && c.done {
		return socket.SetReadDeadline(t)
	}
	c.deadline = t
	return nil
}

func (c *telegramConn) SetWriteDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	if socket := c.socket(); socket != nil && c.done {
		return socket.SetWriteDeadline(t)
	}
	return nil
}

// open finds a WebSocket to a data centre: the last good way, Telegram's own gateway, then the names behind Cloudflare.
func (t *telegram) open(ctx context.Context, dialer N.Dialer, place telegramPlace) (*webSocket, error) {
	t.access.Lock()
	route, known := t.good[place]
	t.access.Unlock()
	if known && time.Now().Before(route.until) {
		if web, err := dialWebSocket(ctx, dialer, route.host, route.address); err == nil {
			return web, nil
		}
	}
	dc := place.dc
	if dc == 203 {
		dc = 2
	}
	label := fmt.Sprintf("kws%d", dc)
	if place.media {
		label += "-1"
	}
	type answer struct {
		web   *webSocket
		err   error
		route telegramRoute
	}
	own := label + ".web.telegram.org"
	tries := []telegramRoute{{host: own, address: telegramGateway}}
	if dc != 2 && dc != 4 {
		// The gateway of the others is the one their name gives.
		tries[0].address = own
	}
	if t.cloudflare {
		start := randomInt(max(1, len(t.domains)))
		for i := range min(len(t.domains), 4) {
			host := fmt.Sprintf("kws%d.%s", dc, t.domains[(start+i)%len(t.domains)])
			tries = append(tries, telegramRoute{host: host, address: host})
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	answers := make(chan answer, len(tries))
	started, finished := 0, 0
	launch := func() {
		route := tries[started]
		started++
		go func() {
			web, err := dialWebSocket(ctx, dialer, route.host, route.address)
			answers <- answer{web, err, route}
		}()
	}
	launch()
	hurry := time.NewTicker(telegramHurry)
	defer hurry.Stop()
	var failures []error
	for finished < len(tries) {
		select {
		case <-hurry.C:
			if started < len(tries) {
				launch()
			}
		case got := <-answers:
			finished++
			if got.err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", got.route.host, got.err))
				if started < len(tries) {
					launch()
				}
				continue
			}
			go func(rest int) {
				for range rest {
					if late := <-answers; late.web != nil {
						_ = late.web.Close()
					}
				}
			}(started - finished)
			got.route.until = time.Now().Add(telegramGood)
			t.access.Lock()
			t.good[place] = got.route
			t.access.Unlock()
			return got.web, nil
		}
	}
	return nil, errors.Join(failures...)
}

// webSocket is the client's half of RFC 6455, with binary messages only.
type webSocket struct {
	conn    net.Conn
	reader  *bufio.Reader
	sending sync.Mutex
	left    uint64
}

func dialWebSocket(ctx context.Context, dialer N.Dialer, host, address string) (*webSocket, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	raw, err := dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(address, 443))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	conn := tls.Client(raw, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
	fail := func(err error) (*webSocket, error) {
		_ = raw.Close()
		return nil, err
	}
	if err = conn.HandshakeContext(ctx); err != nil {
		return fail(err)
	}
	key := base64.StdEncoding.EncodeToString(randomBytes(16))
	_, err = io.WriteString(conn, "GET "+telegramPath+" HTTP/1.1\r\nHost: "+host+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "+key+
		"\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nOrigin: https://web.telegram.org\r\n"+
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36\r\n\r\n")
	if err != nil {
		return fail(err)
	}
	reader := bufio.NewReaderSize(conn, 16<<10)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		return fail(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		return fail(fmt.Errorf("the server answered %s", response.Status))
	}
	if !stop() {
		return fail(ctx.Err())
	}
	return &webSocket{conn: conn, reader: reader}, nil
}

func (w *webSocket) write(message []byte) error { return w.frame(2, message) }

func (w *webSocket) frame(code byte, content []byte) error {
	out := make([]byte, 0, len(content)+14)
	out = append(out, 0x80|code)
	switch {
	case len(content) < 126:
		out = append(out, 0x80|byte(len(content)))
	case len(content) < 1<<16:
		out = binary.BigEndian.AppendUint16(append(out, 0x80|126), uint16(len(content)))
	default:
		out = binary.BigEndian.AppendUint64(append(out, 0x80|127), uint64(len(content)))
	}
	mask := randomBytes(4)
	out = append(out, mask...)
	for i, b := range content {
		out = append(out, b^mask[i%4])
	}
	w.sending.Lock()
	defer w.sending.Unlock()
	_, err := w.conn.Write(out)
	return err
}

func (w *webSocket) Read(b []byte) (int, error) {
	for w.left == 0 {
		if err := w.nextFrame(); err != nil {
			return 0, err
		}
	}
	if uint64(len(b)) > w.left {
		b = b[:w.left]
	}
	n, err := w.reader.Read(b)
	w.left -= uint64(n)
	return n, err
}

func (w *webSocket) nextFrame() error {
	var head [2]byte
	if _, err := io.ReadFull(w.reader, head[:]); err != nil {
		return err
	}
	size := uint64(head[1] & 0x7f)
	switch size {
	case 126:
		var wide [2]byte
		if _, err := io.ReadFull(w.reader, wide[:]); err != nil {
			return err
		}
		size = uint64(binary.BigEndian.Uint16(wide[:]))
	case 127:
		var wide [8]byte
		if _, err := io.ReadFull(w.reader, wide[:]); err != nil {
			return err
		}
		size = binary.BigEndian.Uint64(wide[:])
	}
	if head[1]&0x80 != 0 {
		return errors.New("a masked frame from the server")
	}
	switch code := head[0] & 0x0f; code {
	case 0, 1, 2:
		w.left = size
		return nil
	case 8, 9, 10:
		if size > 125 {
			return errors.New("a control frame too large")
		}
		content := make([]byte, size)
		if _, err := io.ReadFull(w.reader, content); err != nil {
			return err
		}
		if code == 8 {
			return io.EOF
		}
		if code == 9 {
			return w.frame(10, content)
		}
		return nil
	default:
		return errors.New("unknown frame")
	}
}

func (w *webSocket) Close() error { return w.conn.Close() }
