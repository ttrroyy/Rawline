//go:build !linux

package ppp

import "net"

func enlargeBuffer(socket net.PacketConn, size int) {
	if conn, ok := socket.(interface{ SetReadBuffer(int) error }); ok {
		_ = conn.SetReadBuffer(size)
	}
}
