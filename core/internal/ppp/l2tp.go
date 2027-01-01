package ppp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

// ErrTunnelPassword: the tunnel itself is protected, which home routers and providers do not do.
var ErrTunnelPassword = errors.New("the L2TP server asks for a tunnel password")

const (
	l2tpRequest   = 1
	l2tpReply     = 2
	l2tpConnected = 3
	l2tpStop      = 4
	l2tpCall      = 10
	l2tpCallReply = 11
	l2tpCallUp    = 12
	l2tpCallEnd   = 14

	l2tpResend = time.Second
	l2tpTries  = 8
)

type attribute struct {
	kind  uint16
	value []byte
}

type l2tpLink struct {
	socket                 net.Conn
	tunnel, session        uint16 // ours: what the server writes to us
	peerTunnel, peerCallID uint16

	access   sync.Mutex
	sent     uint16 // the number of our next message
	received uint16 // the number of the server's next one
	acked    chan struct{}
	waiting  bool

	replies  chan map[uint16][]byte
	frames   chan []byte
	failed   chan struct{}
	failure  error
	failOnce sync.Once
}

// DialL2TP opens an L2TPv2 tunnel with one call in it over a UDP socket connected to the server. It is not encrypted.
func DialL2TP(ctx context.Context, socket net.Conn) (Link, error) {
	l := &l2tpLink{
		socket: socket, tunnel: uint16(1 + rand.IntN(65535)), session: uint16(1 + rand.IntN(65535)),
		replies: make(chan map[uint16][]byte, 4), frames: make(chan []byte, 1024), failed: make(chan struct{}),
	}
	go l.read()
	if err := l.dial(ctx); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (l *l2tpLink) dial(ctx context.Context) error {
	err := l.control(ctx, 0, l2tpRequest, attribute{2, u16(0x0100)}, attribute{7, []byte("rawline")},
		attribute{3, u32(3)}, attribute{9, u16(l.tunnel)}, attribute{10, u16(8)})
	if err != nil {
		return err
	}
	reply, err := l.reply(ctx, l2tpReply)
	if err != nil {
		return err
	}
	if len(reply[9]) != 2 {
		return errors.New("l2tp: the server gave no tunnel number")
	}
	if reply[11] != nil {
		return ErrTunnelPassword
	}
	l.setPeer(binary.BigEndian.Uint16(reply[9]), 0)
	if err = l.control(ctx, 0, l2tpConnected); err != nil {
		return err
	}
	if err = l.control(ctx, 0, l2tpCall, attribute{14, u16(l.session)}, attribute{15, u32(1)}); err != nil {
		return err
	}
	if reply, err = l.reply(ctx, l2tpCallReply); err != nil {
		return err
	}
	if len(reply[14]) != 2 {
		return errors.New("l2tp: the server gave no call number")
	}
	call := binary.BigEndian.Uint16(reply[14])
	l.setPeer(l.peerTunnel, call)
	return l.control(ctx, call, l2tpCallUp, attribute{24, u32(100000000)}, attribute{19, u32(1)})
}

func (l *l2tpLink) setPeer(tunnel, call uint16) {
	l.access.Lock()
	l.peerTunnel, l.peerCallID = tunnel, call
	l.access.Unlock()
}

func (l *l2tpLink) reply(ctx context.Context, kind uint16) (map[uint16][]byte, error) {
	for {
		select {
		case message := <-l.replies:
			if binary.BigEndian.Uint16(message[0]) == kind {
				return message, nil
			}
		case <-l.failed:
			return nil, l.failure
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// header writes a control message's header; the caller holds the lock.
func (l *l2tpLink) header(session uint16, number uint16, body []byte) []byte {
	out := make([]byte, 12, 12+len(body))
	binary.BigEndian.PutUint16(out, 0xc802)
	binary.BigEndian.PutUint16(out[2:], uint16(12+len(body)))
	binary.BigEndian.PutUint16(out[4:], l.peerTunnel)
	binary.BigEndian.PutUint16(out[6:], session)
	binary.BigEndian.PutUint16(out[8:], number)
	binary.BigEndian.PutUint16(out[10:], l.received)
	return append(out, body...)
}

func attributes(kind uint16, list []attribute) []byte {
	var body []byte
	for _, a := range append([]attribute{{0, u16(kind)}}, list...) {
		body = append(body, u16(0x8000|uint16(6+len(a.value)))...)
		body = append(append(append(body, 0, 0), u16(a.kind)...), a.value...)
	}
	return body
}

// control sends one message and waits until the server has it: there is never a second one on the way.
func (l *l2tpLink) control(ctx context.Context, session, kind uint16, list ...attribute) error {
	body := attributes(kind, list)
	l.access.Lock()
	number := l.sent
	l.sent++
	l.acked, l.waiting = make(chan struct{}), true
	acked := l.acked
	l.access.Unlock()
	for try := 0; try < l2tpTries; try++ {
		l.access.Lock()
		packet := l.header(session, number, body)
		l.access.Unlock()
		if _, err := l.socket.Write(packet); err != nil {
			return err
		}
		select {
		case <-acked:
			return nil
		case <-l.failed:
			return l.failure
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(l2tpResend):
		}
	}
	return errors.New("the server does not answer")
}

func (l *l2tpLink) read() {
	buffer := make([]byte, 65536)
	refused := 0
	for {
		n, err := l.socket.Read(buffer)
		if err != nil {
			// A refused packet on a connected socket: the port may open yet, the tries of control count.
			var closed bool
			select {
			case <-l.failed:
				closed = true
			default:
			}
			if refused++; !closed && refused < l2tpTries && !errors.Is(err, net.ErrClosed) {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			l.fail(err)
			return
		}
		refused = 0
		if err = l.handle(buffer[:n]); err != nil {
			l.fail(err)
			return
		}
	}
}

func (l *l2tpLink) handle(packet []byte) error {
	if len(packet) < 6 {
		return nil
	}
	flags := binary.BigEndian.Uint16(packet)
	if flags&0x000f != 2 {
		return nil
	}
	at := 2
	if flags&0x4000 != 0 {
		length := int(binary.BigEndian.Uint16(packet[2:]))
		if length < 8 || length > len(packet) {
			return nil
		}
		packet, at = packet[:length], 4
	}
	if len(packet) < at+4 || binary.BigEndian.Uint16(packet[at:]) != l.tunnel {
		return nil
	}
	session := binary.BigEndian.Uint16(packet[at+2:])
	at += 4
	var number, ack uint16
	if flags&0x0800 != 0 {
		if len(packet) < at+4 {
			return nil
		}
		number, ack = binary.BigEndian.Uint16(packet[at:]), binary.BigEndian.Uint16(packet[at+2:])
		at += 4
	}
	if flags&0x8000 == 0 {
		if flags&0x0200 != 0 {
			if len(packet) < at+2 {
				return nil
			}
			at += 2 + int(binary.BigEndian.Uint16(packet[at:]))
		}
		if session != l.session || at >= len(packet) {
			return nil
		}
		select {
		case l.frames <- append([]byte(nil), packet[at:]...):
		default:
		}
		return nil
	}
	if flags&0x4800 != 0x4800 {
		return nil
	}
	l.access.Lock()
	if l.waiting && ack == l.sent {
		l.waiting = false
		close(l.acked)
	}
	if at == len(packet) { // only an acknowledgement
		l.access.Unlock()
		return nil
	}
	fresh := number == l.received
	if fresh {
		l.received++
	}
	message, ok := readAttributes(packet[at:])
	if fresh && ok {
		// The tunnel's number is needed for the acknowledgement already.
		if binary.BigEndian.Uint16(message[0]) == l2tpReply && len(message[9]) == 2 {
			l.peerTunnel = binary.BigEndian.Uint16(message[9])
		}
	}
	empty := l.header(0, l.sent, nil)
	l.access.Unlock()
	_, _ = l.socket.Write(empty)
	if !fresh || !ok {
		return nil
	}
	switch binary.BigEndian.Uint16(message[0]) {
	case l2tpReply, l2tpCallReply:
		select {
		case l.replies <- message:
		default:
		}
	case l2tpStop, l2tpCallEnd:
		return closedBy(message)
	}
	return nil
}

func closedBy(message map[uint16][]byte) error {
	result := message[1]
	if len(result) > 4 {
		return fmt.Errorf("the server closed the connection: %q", result[4:])
	}
	if len(result) >= 2 {
		return fmt.Errorf("the server closed the connection, code %d", binary.BigEndian.Uint16(result))
	}
	return errors.New("the server closed the connection")
}

func readAttributes(body []byte) (map[uint16][]byte, bool) {
	out := make(map[uint16][]byte)
	for len(body) > 0 {
		if len(body) < 6 {
			return nil, false
		}
		head := binary.BigEndian.Uint16(body)
		length := int(head & 0x03ff)
		if length < 6 || length > len(body) {
			return nil, false
		}
		// Hidden values need the tunnel password, and other vendors' ones say nothing to us.
		if head&0x4000 == 0 && body[2] == 0 && body[3] == 0 {
			out[binary.BigEndian.Uint16(body[4:])] = append([]byte{}, body[6:length]...)
		}
		body = body[length:]
	}
	return out, len(out[0]) == 2
}

func (l *l2tpLink) fail(err error) {
	l.failOnce.Do(func() {
		l.failure = err
		close(l.failed)
		_ = l.socket.Close()
	})
}

func (l *l2tpLink) Send(frame []byte) error {
	l.access.Lock()
	tunnel, call := l.peerTunnel, l.peerCallID
	l.access.Unlock()
	out := make([]byte, 8, 8+len(frame))
	binary.BigEndian.PutUint16(out, 0x4002)
	binary.BigEndian.PutUint16(out[2:], uint16(8+len(frame)))
	binary.BigEndian.PutUint16(out[4:], tunnel)
	binary.BigEndian.PutUint16(out[6:], call)
	_, err := l.socket.Write(append(out, frame...))
	return err
}

func (l *l2tpLink) Receive() ([]byte, error) {
	select {
	case frame := <-l.frames:
		return frame, nil
	case <-l.failed:
		return nil, l.failure
	}
}

// Close tells the server once: it need not keep a dead call until its own timeout.
func (l *l2tpLink) Close() error {
	select {
	case <-l.failed:
		return nil
	default:
	}
	l.access.Lock()
	var goodbye []byte
	if l.peerTunnel != 0 {
		goodbye = l.header(0, l.sent, attributes(l2tpStop, []attribute{{9, u16(l.tunnel)}, {1, u16(1)}}))
		l.sent++
	}
	l.access.Unlock()
	if goodbye != nil {
		_, _ = l.socket.Write(goodbye)
	}
	l.fail(net.ErrClosed)
	return nil
}
