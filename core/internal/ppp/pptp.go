package ppp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"time"
)

var (
	// ErrRawSocket: GRE is neither TCP nor UDP, and systems give such a socket only to an administrator.
	ErrRawSocket = errors.New("PPTP needs administrator rights for its GRE packets")
)

const (
	pptpMagic = 0x1a2b3c4d

	pptpStart     = 1
	pptpStarted   = 2
	pptpStop      = 3
	pptpEcho      = 5
	pptpEchoReply = 6
	pptpCall      = 7
	pptpCallReply = 8
	pptpCallEnd   = 13
	pptpLinkInfo  = 15

	pptpWindow = 64
	pptpEchoes = 60 * time.Second
)

type pptpLink struct {
	control net.Conn
	gre     net.PacketConn
	server  *net.IPAddr
	call    uint16 // ours
	peer    uint16 // the server's

	write  sync.Mutex // control messages
	frames chan []byte

	access   sync.Mutex
	sent     uint32
	last     uint32 // the newest packet of the server's
	heard    bool
	unacked  int
	ackTimer *time.Timer

	failed   chan struct{}
	failure  error
	failOnce sync.Once
}

// DialPPTP places a call over the control connection to TCP port 1723. gre is a raw socket for IP protocol 47.
func DialPPTP(ctx context.Context, control net.Conn, gre net.PacketConn, server *net.IPAddr) (Link, error) {
	l := &pptpLink{control: control, gre: gre, server: server, call: uint16(1 + rand.IntN(65535)), frames: make(chan []byte, 4096), failed: make(chan struct{})}
	enlargeBuffer(gre, 4<<20)
	stop := context.AfterFunc(ctx, func() { _ = control.SetDeadline(time.Unix(1, 0)) })
	err := l.dial()
	if !stop() && err != nil {
		err = ctx.Err()
	}
	if err != nil {
		l.fail(err)
		return nil, err
	}
	go l.read()
	go l.watch()
	go l.echo()
	return l, nil
}

func (l *pptpLink) dial() error {
	hello := make([]byte, 144)
	binary.BigEndian.PutUint16(hello, 0x0100)
	binary.BigEndian.PutUint32(hello[4:], 3) // framing: both
	binary.BigEndian.PutUint32(hello[8:], 3) // bearer: both
	copy(hello[16:], "rawline")
	copy(hello[80:], "rawline")
	if err := l.tell(pptpStart, hello); err != nil {
		return err
	}
	reply, err := l.expect(pptpStarted, 4)
	if err != nil {
		return err
	}
	if reply[2] != 1 {
		return fmt.Errorf("the PPTP server refused the connection, code %d", reply[2])
	}
	call := make([]byte, 156)
	binary.BigEndian.PutUint16(call, l.call)
	binary.BigEndian.PutUint16(call[2:], 1)
	binary.BigEndian.PutUint32(call[4:], 300)
	binary.BigEndian.PutUint32(call[8:], 1000000000)
	binary.BigEndian.PutUint32(call[12:], 3)
	binary.BigEndian.PutUint32(call[16:], 3)
	binary.BigEndian.PutUint16(call[20:], pptpWindow)
	if err = l.tell(pptpCall, call); err != nil {
		return err
	}
	if reply, err = l.expect(pptpCallReply, 6); err != nil {
		return err
	}
	if reply[4] != 1 {
		return fmt.Errorf("the PPTP server refused the call, code %d", reply[4])
	}
	l.peer = binary.BigEndian.Uint16(reply)
	info := make([]byte, 12)
	binary.BigEndian.PutUint16(info, l.peer)
	binary.BigEndian.PutUint64(info[4:], 0xffffffffffffffff)
	return l.tell(pptpLinkInfo, info)
}

func (l *pptpLink) tell(kind uint16, body []byte) error {
	out := make([]byte, 12, 12+len(body))
	binary.BigEndian.PutUint16(out, uint16(12+len(body)))
	binary.BigEndian.PutUint16(out[2:], 1)
	binary.BigEndian.PutUint32(out[4:], pptpMagic)
	binary.BigEndian.PutUint16(out[8:], kind)
	l.write.Lock()
	defer l.write.Unlock()
	_, err := l.control.Write(append(out, body...))
	return err
}

// next reads a message, answering the server's questions about our being there.
func (l *pptpLink) next() (uint16, []byte, error) {
	for {
		head := make([]byte, 12)
		if _, err := io.ReadFull(l.control, head); err != nil {
			if errors.Is(err, io.EOF) {
				err = errors.New("the server closed the connection")
			}
			return 0, nil, err
		}
		length := int(binary.BigEndian.Uint16(head))
		if binary.BigEndian.Uint32(head[4:]) != pptpMagic || length < 12 || length > 1024 {
			return 0, nil, errors.New("the server does not speak PPTP")
		}
		body := make([]byte, length-12)
		if _, err := io.ReadFull(l.control, body); err != nil {
			return 0, nil, err
		}
		kind := binary.BigEndian.Uint16(head[8:])
		if kind == pptpEcho && len(body) >= 4 {
			if err := l.tell(pptpEchoReply, append(append([]byte(nil), body[:4]...), 1, 0, 0, 0)); err != nil {
				return 0, nil, err
			}
			continue
		}
		return kind, body, nil
	}
}

func (l *pptpLink) expect(want uint16, size int) ([]byte, error) {
	for {
		kind, body, err := l.next()
		if err != nil {
			return nil, err
		}
		switch {
		case kind == want && len(body) >= size:
			return body, nil
		case kind == pptpStop:
			return nil, errors.New("the server closed the connection")
		}
	}
}

func (l *pptpLink) watch() {
	for {
		kind, _, err := l.next()
		if err != nil {
			l.fail(err)
			return
		}
		if kind == pptpStop || kind == pptpCallEnd {
			l.fail(errors.New("the server closed the connection"))
			return
		}
	}
}

// echo keeps the control connection alive in the routers on the way.
func (l *pptpLink) echo() {
	ticker := time.NewTicker(pptpEchoes)
	defer ticker.Stop()
	for id := uint32(1); ; id++ {
		select {
		case <-l.failed:
			return
		case <-ticker.C:
			if err := l.tell(pptpEcho, u32(id)); err != nil {
				l.fail(err)
				return
			}
		}
	}
}

// packet builds an enhanced GRE packet, RFC 2637 4.1, with the acknowledgement that is due; the caller holds the lock.
func (l *pptpLink) packet(frame []byte) []byte {
	out := make([]byte, 8, 16+len(frame))
	out[1] = 1
	binary.BigEndian.PutUint16(out[2:], 0x880b)
	binary.BigEndian.PutUint16(out[4:], uint16(len(frame)))
	binary.BigEndian.PutUint16(out[6:], l.peer)
	out[0] = 0x20
	if frame != nil {
		out[0] |= 0x10
		out = append(out, u32(l.sent)...)
		l.sent++
	}
	if l.unacked > 0 {
		out[1] |= 0x80
		out = append(out, u32(l.last)...)
		l.unacked = 0
	}
	return append(out, frame...)
}

func (l *pptpLink) Send(frame []byte) error {
	// Numbered and sent under one lock, so that packets leave in order.
	l.access.Lock()
	defer l.access.Unlock()
	_, err := l.gre.WriteTo(l.packet(frame), l.server)
	return err
}

func (l *pptpLink) acknowledge() {
	l.access.Lock()
	defer l.access.Unlock()
	if l.unacked > 0 {
		_, _ = l.gre.WriteTo(l.packet(nil), l.server)
	}
}

func (l *pptpLink) Receive() ([]byte, error) {
	select {
	case frame := <-l.frames:
		return frame, nil
	case <-l.failed:
		return nil, l.failure
	}
}

// read empties the socket as fast as it can and drops what is too much by itself: where the buffer runs over, Linux
// tells the server that nobody speaks GRE here, and the server hangs up.
func (l *pptpLink) read() {
	buffer := make([]byte, 65536)
	for {
		n, from, err := l.gre.ReadFrom(buffer)
		if err != nil {
			l.fail(err)
			return
		}
		if ip, ok := from.(*net.IPAddr); !ok || !ip.IP.Equal(l.server.IP) {
			continue
		}
		if frame := l.open(buffer[:n]); frame != nil {
			select {
			case l.frames <- frame:
			default:
			}
		}
	}
}

func (l *pptpLink) open(packet []byte) []byte {
	if len(packet) < 8 || packet[0]&0xe0 != 0x20 || packet[1]&7 != 1 || binary.BigEndian.Uint16(packet[2:]) != 0x880b ||
		binary.BigEndian.Uint16(packet[6:]) != l.call {
		return nil
	}
	length, at := int(binary.BigEndian.Uint16(packet[4:])), 8
	if packet[0]&0x10 == 0 {
		return nil // only an acknowledgement
	}
	if packet[1]&0x80 != 0 {
		at = 12
	}
	at += 4
	if length == 0 || len(packet) < at+length {
		return nil
	}
	number := binary.BigEndian.Uint32(packet[8:])
	l.access.Lock()
	if !l.heard || int32(number-l.last) > 0 {
		l.last, l.heard = number, true
	}
	if l.unacked++; l.unacked >= 8 {
		_, _ = l.gre.WriteTo(l.packet(nil), l.server)
	} else if l.unacked == 1 {
		if l.ackTimer == nil {
			l.ackTimer = time.AfterFunc(50*time.Millisecond, l.acknowledge)
		} else {
			l.ackTimer.Reset(50 * time.Millisecond)
		}
	}
	l.access.Unlock()
	return append([]byte(nil), packet[at:at+length]...)
}

func (l *pptpLink) fail(err error) {
	l.failOnce.Do(func() {
		l.failure = err
		close(l.failed)
		_ = l.control.Close()
		_ = l.gre.Close()
	})
}

func (l *pptpLink) Close() error {
	select {
	case <-l.failed:
		return nil
	default:
	}
	_ = l.control.SetWriteDeadline(time.Now().Add(time.Second))
	_ = l.tell(12, append(u16(l.call), 0, 0)) // Call-Clear-Request
	_ = l.tell(pptpStop, []byte{1, 0, 0, 0})
	l.fail(net.ErrClosed)
	return nil
}

// RawSocketError puts a refused raw socket into words.
func RawSocketError(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return ErrRawSocket
	}
	return err
}
