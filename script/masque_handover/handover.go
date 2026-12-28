package warpmasque

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// How long the direct line may take to answer before the tunnel is given up.
const handOverTimeout = 5 * time.Second

// openingConn is the socket a tunnel is opened on when it is going to move to another one. After the move it may go
// away: quic-go would take its end for the end of the connection, so the reader is held until the connection closes.
type openingConn struct {
	net.PacketConn
	left      chan struct{}
	closed    chan struct{}
	leaveOnce sync.Once
	closeOnce sync.Once
}

// OpeningConn marks the socket of a handshake that HandOver leaves later.
func OpeningConn(packetConn net.PacketConn) net.PacketConn {
	return &openingConn{PacketConn: packetConn, left: make(chan struct{}), closed: make(chan struct{})}
}

func (c *openingConn) hasLeft() bool {
	select {
	case <-c.left:
		return true
	default:
		return false
	}
}

func (c *openingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, address, err := c.PacketConn.ReadFrom(p)
	if err != nil && c.hasLeft() {
		<-c.closed
		return 0, nil, net.ErrClosed
	}
	return n, address, err
}

func (c *openingConn) WriteTo(p []byte, address net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, address)
	if err != nil && c.hasLeft() {
		return len(p), nil
	}
	return n, err
}

func (c *openingConn) leave() {
	c.leaveOnce.Do(func() {
		close(c.left)
		c.PacketConn.Close()
	})
}

func (c *openingConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

// HandOver moves an open HTTP/3 tunnel to a socket from listen and lets the one it was opened on go.
func HandOver(ctx context.Context, conn Conn, listen func(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error)) error {
	tunnel, isHTTP3 := conn.(*http3Conn)
	if !isHTTP3 {
		return E.New("only an HTTP/3 tunnel can move to another line")
	}
	packetConn, err := listen(ctx, M.SocksaddrFromNet(tunnel.quicConn.RemoteAddr()))
	if err != nil {
		return err
	}
	return handOver(ctx, tunnel.quicConn, tunnel.opening, packetConn)
}

func handOver(ctx context.Context, quicConn *quic.Conn, opening *openingConn, packetConn net.PacketConn) error {
	ctx, cancel := context.WithTimeout(ctx, handOverTimeout)
	defer cancel()
	transport := &quic.Transport{Conn: packetConn, ConnectionIDLength: 20}
	transport.SetCreatedConn(true)
	path, err := quicConn.AddPath(transport)
	if err == nil {
		err = path.Probe(ctx)
	}
	if err == nil {
		err = path.Switch()
	}
	if err != nil {
		transport.Close()
		return err
	}
	// The connection's context ends after its last packet has left.
	context.AfterFunc(quicConn.Context(), func() { transport.Close() })
	if opening != nil {
		opening.leave()
	}
	return nil
}
