package dpi

import (
	"errors"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const decoysSupported, linuxTricks = true, true

// waitSent returns once the kernel has handed the last write to the network, so that what follows cannot join it.
func (s *tcpSocket) waitSent() {
	for end := time.Now().Add(sendWait); time.Now().Before(end); time.Sleep(time.Millisecond) {
		waiting := false
		err := onSocket(s.raw, func(fd uintptr) error {
			info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			waiting = err == nil && info.State == 1 && info.Notsent_bytes != 0
			return err
		})
		if err != nil || !waiting {
			return
		}
	}
}

// sendDecoy lends the kernel a page with the fake, lets it go out with a hop limit too small for the server (or a signature
// the server drops), and only then puts the real bytes in the page: what is sent again is the truth.
func (s *tcpSocket) sendDecoy(fake, real []byte, ttl int, md5 bool) error {
	page, err := unix.Mmap(-1, 0, len(fake), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return err
	}
	defer unix.Munmap(page)
	copy(page, fake)
	var pipe [2]int
	if err = unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	if err = s.setTTL(ttl); err != nil {
		return err
	}
	if md5 {
		if err = s.signature(true); err != nil {
			// Kernels without the option still have the hop limit.
			md5 = false
		}
	}
	defer func() {
		if md5 {
			_ = s.signature(false)
		}
		_ = s.setTTL(s.ttl)
	}()
	sent := 0
	for sent < len(page) {
		vector := unix.Iovec{Base: &page[sent]}
		vector.SetLen(len(page) - sent)
		n, err := unix.Vmsplice(pipe[1], []unix.Iovec{vector}, unix.SPLICE_F_GIFT|unix.SPLICE_F_NONBLOCK)
		if err != nil {
			return os.NewSyscallError("vmsplice", err)
		}
		for left := n; left > 0; {
			var moved int
			var inner error
			err = s.raw.Write(func(fd uintptr) bool {
				// Its count is an int on 32-bit systems and an int64 on the others.
				count, failed := unix.Splice(pipe[0], nil, int(fd), nil, left, unix.SPLICE_F_NONBLOCK)
				moved, inner = int(count), failed
				return !errors.Is(inner, unix.EAGAIN)
			})
			if err = errors.Join(err, inner); err != nil {
				return os.NewSyscallError("splice", err)
			}
			if moved == 0 {
				return errors.New("splice moved nothing")
			}
			left -= moved
		}
		sent += n
	}
	s.waitSent()
	copy(page, real)
	return nil
}

func (s *tcpSocket) signature(on bool) error {
	key := unix.TCPMD5Sig{}
	if on {
		key.Keylen = 5
	}
	return onSocket(s.raw, func(fd uintptr) error {
		size := uint32(unsafe.Sizeof(key.Addr))
		if _, _, errno := unix.Syscall(unix.SYS_GETPEERNAME, fd, uintptr(unsafe.Pointer(&key.Addr)), uintptr(unsafe.Pointer(&size))); errno != 0 {
			return errno
		}
		return unix.SetsockoptTCPMD5Sig(int(fd), unix.IPPROTO_TCP, unix.TCP_MD5SIG, &key)
	})
}

// setDropSACK hides selective acknowledgements from our own kernel, so that it sends everything again and not just the gap.
func setDropSACK(raw syscall.RawConn, on bool) error {
	return onSocket(raw, func(fd uintptr) error {
		if !on {
			return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0)
		}
		code := []unix.SockFilter{
			{Code: 0x30, K: 0x0c}, {Code: 0x74, K: 4}, {Code: 0x35, Jf: 3, K: 0x0b}, {Code: 0x30, K: 0x22},
			{Code: 0x15, Jf: 1, K: 5}, {Code: 0x06}, {Code: 0x06, K: 0x40000},
		}
		return unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(code)), Filter: &code[0]})
	})
}
