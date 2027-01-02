package dpi

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const decoysSupported, linuxTricks = true, false

const (
	ipTTL         = 4
	ipv6UnicastHL = 4
	msgOOB        = 1
)

func readTTL(raw syscall.RawConn, v6 bool) int {
	value := 0
	_ = onSocket(raw, func(fd uintptr) (err error) {
		if v6 {
			value, err = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastHL)
		} else {
			value, err = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipTTL)
		}
		return err
	})
	return value
}

func writeTTL(raw syscall.RawConn, v6 bool, ttl int) error {
	return onSocket(raw, func(fd uintptr) error {
		if v6 {
			return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastHL, ttl)
		}
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipTTL, ttl)
	})
}

func sendUrgent(raw syscall.RawConn, b []byte) error {
	return onSocket(raw, func(fd uintptr) error {
		var sent uint32
		buffer := windows.WSABuf{Len: uint32(len(b)), Buf: &b[0]}
		return os.NewSyscallError("wsasend", windows.WSASend(windows.Handle(fd), &buffer, 1, &sent, msgOOB, nil, nil))
	})
}

func (s *tcpSocket) waitSent() { time.Sleep(time.Millisecond) }

// sendDecoy gives the system a file to transmit, and writes the real bytes into the file once the fake has left.
func (s *tcpSocket) sendDecoy(fake, real []byte, ttl int, _ bool) error {
	file, err := os.CreateTemp("", "rl")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	defer file.Close()
	if _, err = file.Write(fake); err != nil {
		return err
	}
	if _, err = file.Seek(0, 0); err != nil {
		return err
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	// TF_USE_KERNEL_APC. ByeDPI adds TF_WRITE_BEHIND, with which today's Windows repeats the fake instead of the real bytes.
	const flags = 0x20
	// The low bit keeps the completion away from the port Go's network poller listens to.
	overlapped := &windows.Overlapped{HEvent: event | 1}
	if err = s.setTTL(ttl); err != nil {
		return err
	}
	err = onSocket(s.raw, func(fd uintptr) error {
		return windows.TransmitFile(windows.Handle(fd), windows.Handle(file.Fd()), uint32(len(fake)), uint32(len(fake)), overlapped, nil, flags)
	})
	pending := errors.Is(err, windows.ERROR_IO_PENDING)
	if err != nil && !pending {
		_ = s.setTTL(s.ttl)
		return os.NewSyscallError("transmitfile", err)
	}
	time.Sleep(3 * time.Millisecond)
	_, err = file.WriteAt(real, 0)
	err = errors.Join(err, s.setTTL(s.ttl))
	// The data has to stay until the server has it: a lost fake is sent again from the file.
	if state, _ := windows.WaitForSingleObject(event, 10_000); state != windows.WAIT_OBJECT_0 && pending {
		_ = s.conn.Close()
		_, _ = windows.WaitForSingleObject(event, windows.INFINITE)
		return errors.New("the fake packet was not accepted in time")
	}
	return err
}

func setDropSACK(syscall.RawConn, bool) error { return errNoDecoy }

func isSystemReset(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAECONNABORTED) || errors.Is(err, windows.WSAETIMEDOUT)
}
