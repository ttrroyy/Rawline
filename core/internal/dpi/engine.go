package dpi

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

const (
	maxReplay     = 64 << 10
	helloWait     = 200 * time.Millisecond
	tlsPatience   = 6 * time.Second
	redialLimit   = 10 * time.Second
	maxRemembered = 4096
)

// engine applies a plan to connections, and remembers which group got through to an address.
type engine struct {
	plan     *plan
	access   sync.Mutex
	remember map[netip.AddrPort]remembered
}

type remembered struct {
	group   int
	expires time.Time
}

func newEngine(p *plan) *engine { return &engine{plan: p, remember: map[netip.AddrPort]remembered{}} }

func (e *engine) recall(addr netip.AddrPort) (int, bool) {
	e.access.Lock()
	defer e.access.Unlock()
	entry, known := e.remember[addr]
	if known && time.Now().After(entry.expires) {
		delete(e.remember, addr)
		known = false
	}
	return entry.group, known
}

func (e *engine) store(addr netip.AddrPort, group int) {
	e.access.Lock()
	defer e.access.Unlock()
	if len(e.remember) >= maxRemembered {
		clear(e.remember)
	}
	e.remember[addr] = remembered{group, time.Now().Add(e.plan.cacheTTL)}
}

// first picks the group a new flow starts with; nil leaves the flow alone.
func (e *engine) first(f flow) *group {
	if at, known := e.recall(f.addr); known && e.plan.groups[at].matches(f) {
		return e.plan.groups[at]
	}
	for i, g := range e.plan.groups {
		if (i == 0 || g.detect == 0) && g.matches(f) {
			return g
		}
	}
	return nil
}

func (e *engine) next(f flow, tried uint64, trouble int) *group {
	for _, g := range e.plan.groups {
		if tried&(1<<g.id) == 0 && (g.detect == 0 || g.detect&trouble != 0) && g.matches(f) {
			return g
		}
	}
	return nil
}

func (e *engine) watches(tried uint64, trouble int) bool {
	for _, g := range e.plan.groups {
		if tried&(1<<g.id) == 0 && g.detect&trouble != 0 {
			return true
		}
	}
	return false
}

// bypassConn holds the first payload back until it can be cut, and the answer until it is known to come from the server.
type bypassConn struct {
	engine *engine
	flow   flow
	dial   func(ctx context.Context) (net.Conn, error)
	ctx    context.Context
	cancel context.CancelFunc

	access   sync.Mutex
	conn     net.Conn
	held     []byte
	timer    *time.Timer
	replay   []byte
	started  bool // the first payload is out
	settled  bool // nothing is left to decide
	closed   bool
	learned  bool
	group    *group
	tried    uint64
	armed    bool // the read deadline is ours
	deadline time.Time
}

func (e *engine) wrap(conn net.Conn, f flow, dial func(ctx context.Context) (net.Conn, error)) *bypassConn {
	c := &bypassConn{engine: e, flow: f, dial: dial, conn: conn}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c
}

func (c *bypassConn) current() net.Conn {
	c.access.Lock()
	defer c.access.Unlock()
	return c.conn
}

func (c *bypassConn) Write(b []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.settled && c.held == nil {
		return c.conn.Write(b)
	}
	if c.started {
		if len(c.replay)+len(b) <= maxReplay {
			c.replay = append(c.replay, b...)
		} else {
			// Too much to say again: what comes now is final.
			c.settle()
		}
		return c.conn.Write(b)
	}
	c.held = append(c.held, b...)
	if helloIncomplete(c.held) && len(c.held) < maxReplay {
		if c.timer == nil {
			c.timer = time.AfterFunc(helloWait, func() {
				c.access.Lock()
				defer c.access.Unlock()
				if !c.started && !c.closed && len(c.held) > 0 {
					_ = c.begin()
				}
			})
		}
		return len(b), nil
	}
	if err := c.begin(); err != nil {
		return 0, err
	}
	return len(b), nil
}

// begin sends what was held. Called with the lock.
func (c *bypassConn) begin() error {
	if c.timer != nil {
		c.timer.Stop()
	}
	c.started = true
	c.replay, c.held = c.held, nil
	c.flow.kind = payloadKind(c.replay, false)
	if host := hostOf(c.replay); host != "" {
		c.flow.host = host
	}
	if c.settled {
		_, err := c.conn.Write(c.replay)
		c.replay = nil
		return err
	}
	c.group = c.engine.first(c.flow)
	err := c.launch()
	// The reset may come while the pieces are still going out.
	if err != nil && !c.settled && wasCut(err) && c.again(detectReset) {
		return nil
	}
	return err
}

func (c *bypassConn) launch() error {
	if c.group != nil && c.group.refuse {
		return errors.New("the strategy refuses this connection")
	}
	var a *actions
	if c.group != nil {
		c.tried |= 1 << c.group.id
		if c.group.rounds[0] <= 1 {
			a = c.group.actionsFor(c.flow.kind)
		}
	}
	var err error
	if a != nil {
		err = a.send(c.conn, c.replay)
	} else {
		_, err = c.conn.Write(c.replay)
	}
	const troubles = detectReset | detectRedirect | detectTLS | detectConnect
	if c.group == nil || !c.engine.watches(c.tried, troubles) {
		c.settle()
		return err
	}
	patience := c.engine.plan.timeout
	if patience == 0 && c.flow.kind == payloadTLS {
		// A server answers a ClientHello at once; filters that swallow it give no error for minutes.
		patience = tlsPatience
	}
	if patience > 0 && c.engine.watches(c.tried, detectReset) {
		limit := time.Now().Add(patience)
		if c.deadline.IsZero() || limit.Before(c.deadline) {
			c.armed = true
			_ = c.conn.SetReadDeadline(limit)
		}
	}
	return err
}

// settle ends the watching: from here on the connection is a plain one. Called with the lock.
func (c *bypassConn) settle() {
	c.settled = true
	c.replay = nil
	if c.armed {
		c.armed = false
		_ = c.conn.SetReadDeadline(c.deadline)
	}
}

func (c *bypassConn) Read(b []byte) (int, error) {
	for {
		conn := c.current()
		n, err := conn.Read(b)
		c.access.Lock()
		if c.settled && n > 0 && conn == c.conn {
			c.learn()
		}
		if c.settled || c.closed || conn != c.conn {
			changed := conn != c.conn && !c.closed
			c.access.Unlock()
			if changed && n == 0 {
				continue
			}
			return n, err
		}
		if n > 0 {
			trouble := 0
			if c.started {
				if isForeignRedirect(c.replay, b[:n]) {
					trouble = detectRedirect
				} else if isForeignHello(c.replay, b[:n]) {
					trouble = detectTLS
				}
			}
			if trouble == 0 || !c.again(trouble) {
				if trouble == 0 {
					c.learn()
				}
				c.settle()
				c.access.Unlock()
				return n, err
			}
			c.access.Unlock()
			continue
		}
		if err == nil {
			c.access.Unlock()
			return 0, nil
		}
		ours := c.armed && errors.Is(err, os.ErrDeadlineExceeded) && (c.deadline.IsZero() || time.Now().Before(c.deadline))
		if c.started && (ours || wasCut(err)) && c.again(detectReset) {
			c.access.Unlock()
			continue
		}
		c.settle()
		c.access.Unlock()
		if ours {
			err = errors.New("no answer: the filter drops this connection")
		}
		return 0, err
	}
}

// learn remembers the group the server has answered through. Called with the lock.
func (c *bypassConn) learn() {
	if c.group != nil && c.group.id != 0 && !c.learned {
		c.engine.store(c.flow.addr, c.group.id)
	}
	c.learned = true
}

func wasCut(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ETIMEDOUT) || errors.Is(err, syscall.EPIPE) || isSystemReset(err)
}

// again says the same to the server through the next group. Called with the lock.
func (c *bypassConn) again(trouble int) bool {
	for {
		if c.closed || c.group == nil || c.group.noRetry && c.group.detect != 0 {
			return false
		}
		next := c.engine.next(c.flow, c.tried, trouble)
		if next == nil {
			return false
		}
		_ = c.conn.Close()
		ctx, cancel := context.WithTimeout(c.ctx, redialLimit)
		conn, err := c.dial(ctx)
		cancel()
		if err != nil {
			c.tried |= 1 << next.id
			trouble |= detectConnect
			continue
		}
		c.conn, c.group, c.armed = conn, next, false
		_ = conn.SetDeadline(c.deadline)
		if c.launch() == nil {
			return true
		}
	}
}

func (c *bypassConn) Close() error {
	c.cancel()
	// Not under the lock first: a dial in progress holds it and ends by the cancelled context.
	c.access.Lock()
	defer c.access.Unlock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	return c.conn.Close()
}

func (c *bypassConn) CloseWrite() error {
	c.access.Lock()
	defer c.access.Unlock()
	if !c.started && len(c.held) > 0 {
		_ = c.begin()
	}
	c.settle()
	if half, ok := c.conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

func (c *bypassConn) LocalAddr() net.Addr  { return c.current().LocalAddr() }
func (c *bypassConn) RemoteAddr() net.Addr { return c.current().RemoteAddr() }

func (c *bypassConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *bypassConn) SetReadDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	c.deadline = t
	if c.armed && (t.IsZero() || t.After(time.Now().Add(tlsPatience))) {
		return nil
	}
	c.armed = false
	return c.conn.SetReadDeadline(t)
}

func (c *bypassConn) SetWriteDeadline(t time.Time) error { return c.current().SetWriteDeadline(t) }

// Once nothing is left to decide the copying loops may use the socket itself.
func (c *bypassConn) ready() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.settled && c.started && len(c.held) == 0
}

func (c *bypassConn) ReaderReplaceable() bool { return c.ready() }
func (c *bypassConn) WriterReplaceable() bool { return c.ready() }
func (c *bypassConn) UpstreamReader() any     { return c.current() }
func (c *bypassConn) UpstreamWriter() any     { return c.current() }

// bypassPackets sends the fakes of a strategy ahead of the first datagram to every address.
type bypassPackets struct {
	net.PacketConn
	engine *engine
	host   string
	access sync.Mutex
	seen   map[netip.AddrPort]*group
}

func (c *bypassPackets) WriteTo(b []byte, addr net.Addr) (int, error) {
	udp, ok := addr.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		return c.PacketConn.WriteTo(b, addr)
	}
	return c.send(udp.AddrPort(), b, func(datagram []byte) error {
		_, err := c.PacketConn.WriteTo(datagram, addr)
		return err
	}, c.PacketConn)
}

// send puts the fakes ahead of the first datagram to an address and changes the datagram itself when the strategy wants it.
func (c *bypassPackets) send(to netip.AddrPort, b []byte, write func([]byte) error, socket any) (int, error) {
	to = netip.AddrPortFrom(to.Addr().Unmap(), to.Port())
	c.access.Lock()
	g, known := c.seen[to]
	c.access.Unlock()
	if !known {
		g = c.open(to, b, write, socket)
		c.access.Lock()
		if c.seen == nil {
			c.seen = map[netip.AddrPort]*group{}
		}
		if len(c.seen) < maxRemembered {
			c.seen[to] = g
		}
		c.access.Unlock()
	}
	size := len(b)
	if g != nil && g.shapesUDP {
		if a := g.actionsFor(payloadKind(b, true)); a != nil && a.udpShape != nil {
			if a.udpShape.drop {
				return size, nil
			}
			b = a.udpShape.apply(b)
			for range a.udpShape.copies {
				if err := write(b); err != nil {
					return 0, err
				}
			}
		}
	}
	return size, write(b)
}

// open returns the group of the flow, nil when the strategy is not for it.
func (c *bypassPackets) open(to netip.AddrPort, first []byte, write func([]byte) error, socket any) *group {
	f := flow{addr: to, udp: true, host: c.host, kind: payloadKind(first, true)}
	if f.kind == payloadQUIC {
		if host := quicHost(first); host != "" {
			f.host = host
		}
	}
	g := c.engine.first(f)
	if g == nil {
		return nil
	}
	a := g.actionsFor(f.kind)
	if a == nil || len(a.udpFakes) == 0 {
		return g
	}
	if a.udpFakeTTL {
		raw, ok := rawConn(socket)
		if !ok {
			return g
		}
		ttl := a.ttl
		if ttl == 0 {
			ttl = 8
		}
		v6 := to.Addr().Is6()
		was := readTTL(raw, v6)
		if was <= 1 {
			was = 64
		}
		if writeTTL(raw, v6, ttl) != nil {
			return g
		}
		defer writeTTL(raw, v6, was)
	}
	for _, fake := range a.udpFakes {
		if write(fake) != nil {
			break
		}
	}
	return g
}

// bypassDatagrams is the same for a connected socket.
type bypassDatagrams struct {
	net.Conn
	packets *bypassPackets
	to      netip.AddrPort
}

func (c *bypassDatagrams) Write(b []byte) (int, error) {
	return c.packets.send(c.to, b, func(datagram []byte) error {
		_, err := c.Conn.Write(datagram)
		return err
	}, c.Conn)
}
