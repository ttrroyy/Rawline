package dpi

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/sagernet/sing/common"
)

var errNoDecoy = errors.New("this system sends no fake packets")

// tcpSocket does what net.TCPConn does not: a hop limit for one write, urgent data, a segment that changes when it is sent again.
type tcpSocket struct {
	conn *net.TCPConn
	raw  syscall.RawConn
	peer netip.AddrPort
	ttl  int // the system's own, to put back
}

func openSocket(conn net.Conn) (*tcpSocket, bool) {
	native, ok := common.Cast[*net.TCPConn](conn)
	if !ok {
		return nil, false
	}
	raw, err := native.SyscallConn()
	if err != nil {
		return nil, false
	}
	peer, _ := netip.ParseAddrPort(native.RemoteAddr().String())
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	s := &tcpSocket{conn: native, raw: raw, peer: peer}
	if s.ttl = readTTL(raw, peer.Addr().Is6()); s.ttl <= 1 {
		s.ttl = 64
	}
	return s, true
}

func (s *tcpSocket) setTTL(ttl int) error { return writeTTL(s.raw, s.peer.Addr().Is6(), ttl) }

func onSocket(raw syscall.RawConn, do func(fd uintptr) error) error {
	var inner error
	if err := raw.Control(func(fd uintptr) { inner = do(fd) }); err != nil {
		return err
	}
	return inner
}

// place turns a position of a strategy into an index of the data; -1 when the data has no such place.
func place(o offset, b []byte, from int) int {
	pos := o.pos
	if o.base != 0 {
		host, length, tls := hostRange(b)
		if length == 0 || o.base == 's' && !tls {
			return -1
		}
		pos += host
		switch o.part {
		case 'e':
			pos += length
		case 'm':
			pos += length / 2
		case 'r':
			pos += randomInt(length)
		}
		return pos
	}
	switch {
	case o.part == 'r':
		pos += from + randomInt(len(b)-from)
	case o.part == 'm':
		pos += len(b) / 2
	case pos < 0 || o.part == 'e':
		pos += len(b)
	}
	return pos
}

func repeats(o offset) int { return max(o.repeat, 1) }

// prepare changes the bytes themselves: the Host line, the version of the record, the records.
func (a *actions) prepare(b []byte) []byte {
	if a.http != (httpChanges{}) && isHTTP(b) {
		b = changeHTTP(b, a.http)
	}
	if !isTLSHello(b) {
		return b
	}
	if a.tlsMinor >= 0 {
		b = append([]byte(nil), b...)
		b[2] = byte(a.tlsMinor)
	}
	done, cuts := 0, 0
	for _, record := range a.records {
		for i := range repeats(record) {
			// Positions are counted in the hello as it was, without the headers added so far.
			pos := cuts*5 + place(record, plainHello(b, cuts), 0) + record.skip*i
			if record.pos < 0 || record.base != 0 || record.part != 0 {
				pos -= 5
			}
			if pos < done {
				return b
			}
			tail, ok := splitRecord(b[done:], pos-done)
			if !ok {
				return b
			}
			b = append(append([]byte(nil), b[:done]...), tail...)
			done = pos + 5
			cuts++
		}
	}
	return b
}

// plainHello puts the records back together, to find the server name again.
func plainHello(b []byte, cuts int) []byte {
	if cuts == 0 {
		return b
	}
	out := append([]byte(nil), b[:5]...)
	for p := 0; p+5 <= len(b); {
		size := 5 + int(b[p+3])<<8 + int(b[p+4])
		end := min(p+size, len(b))
		out = append(out, b[p+5:end]...)
		p = end
	}
	out[3], out[4] = byte((len(out)-5)>>8), byte(len(out)-5)
	return out
}

// decoy is what goes out in place of real data for a server that never sees it.
func (a *actions) decoy(b []byte) []byte {
	fake := a.fakeData
	if fake == nil {
		fake = defaultFakeTLS
		if isHTTP(b) {
			fake = defaultFakeHTTP
		}
	}
	size := a.fakeSize
	if size < 0 {
		size += len(b)
	}
	if size <= 0 || size > len(b) {
		size = len(b)
	}
	if a.fakeOwn && isTLSHello(b) {
		fake = b
	}
	if len(a.fakeNames) > 0 && isTLSHello(fake) {
		fake = renameHello(fake, a.fakeNames[randomInt(len(a.fakeNames))], size)
	}
	out := make([]byte, max(len(b), len(fake)))
	copy(out, fake)
	if a.fakeRandom {
		randomizeHello(out)
	}
	if a.fakeOffset != nil {
		if at := place(*a.fakeOffset, b, 0); at > 0 && at < len(out) {
			out = out[at:]
		}
	}
	return out
}

// send writes the first payload the way the strategy wants it.
func (a *actions) send(conn net.Conn, b []byte) error {
	b = a.prepare(b)
	if len(a.steps) == 0 && !a.dropSACK {
		_, err := conn.Write(b)
		return err
	}
	s, ok := openSocket(conn)
	if !ok {
		return errors.New("the bypass needs a direct connection: put this profile first in a chain")
	}
	if a.dropSACK && setDropSACK(s.raw, true) == nil {
		defer setDropSACK(s.raw, false)
	}
	done := 0
steps:
	for _, one := range a.steps {
		for i := range repeats(one.at) {
			pos := place(one.at, b, done)
			if pos >= 0 {
				pos += one.at.skip * i
			}
			if pos < done {
				break steps
			}
			pos = min(pos, len(b))
			if err := a.piece(s, one.kind, b, done, pos, i); err != nil {
				return err
			}
			done = pos
		}
	}
	if done < len(b) {
		_, err := s.conn.Write(b[done:])
		return err
	}
	return nil
}

func (a *actions) piece(s *tcpSocket, kind stepKind, b []byte, from, to, turn int) error {
	chunk := b[from:to]
	urgent := func() error {
		// The urgent byte goes after the chunk and is not part of the data.
		mark := a.urgent
		if mark == 0 {
			mark = 'a'
		}
		return sendUrgent(s.raw, append(append([]byte(nil), chunk...), mark))
	}
	switch kind {
	case stepFake:
		if len(chunk) == 0 {
			return nil
		}
		fake := a.decoy(b)
		if len(fake) < len(chunk) {
			fake = append(fake, make([]byte, len(chunk)-len(fake))...)
		}
		ttl := a.ttl
		if ttl == 0 {
			ttl = 8
		}
		err := s.sendDecoy(fake[:len(chunk)], chunk, ttl, a.md5)
		if !errors.Is(err, errNoDecoy) {
			return err
		}
		// Without fakes the nearest thing is a piece that arrives out of order.
		kind = stepDisorder
		fallthrough
	case stepDisorder, stepDisorderOOB:
		lost := turn%2 == 0
		if lost {
			if err := s.setTTL(1); err != nil {
				return err
			}
		}
		var err error
		if kind == stepDisorderOOB {
			err = urgent()
		} else if len(chunk) > 0 {
			_, err = s.conn.Write(chunk)
		}
		s.waitSent()
		if lost {
			err = errors.Join(err, s.setTTL(s.ttl))
		}
		return err
	case stepOOB:
		err := urgent()
		s.waitSent()
		return err
	default:
		if len(chunk) == 0 {
			return nil
		}
		_, err := s.conn.Write(chunk)
		s.waitSent()
		return err
	}
}

const sendWait = 500 * time.Millisecond
