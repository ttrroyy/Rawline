package ppp

import (
	"net"
	"syscall"
)

// enlargeBuffer asks past the system's limit, which the rights a raw socket needs allow.
func enlargeBuffer(socket net.PacketConn, size int) {
	raw, ok := socket.(syscall.Conn)
	if !ok {
		return
	}
	if conn, err := raw.SyscallConn(); err == nil {
		_ = conn.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, size) })
	}
}
