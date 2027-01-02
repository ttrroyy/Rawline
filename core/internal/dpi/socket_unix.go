//go:build unix

package dpi

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

func readTTL(raw syscall.RawConn, v6 bool) int {
	value := 0
	_ = onSocket(raw, func(fd uintptr) (err error) {
		if v6 {
			value, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS)
		} else {
			value, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL)
		}
		return err
	})
	return value
}

func writeTTL(raw syscall.RawConn, v6 bool, ttl int) error {
	return onSocket(raw, func(fd uintptr) error {
		if v6 {
			// An IPv6 socket may carry IPv4; the second call only matters then.
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
			return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
		}
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
	})
}

func sendUrgent(raw syscall.RawConn, b []byte) error {
	var inner error
	err := raw.Write(func(fd uintptr) bool {
		for {
			var n int
			n, inner = unix.SendmsgN(int(fd), b, nil, nil, unix.MSG_OOB)
			if errors.Is(inner, unix.EINTR) {
				continue
			}
			if inner == nil && n < len(b) {
				b = b[n:]
				continue
			}
			return !errors.Is(inner, unix.EAGAIN)
		}
	})
	return errors.Join(err, inner)
}

func isSystemReset(error) bool { return false }
