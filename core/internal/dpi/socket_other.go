//go:build !linux && !windows

package dpi

import (
	"syscall"
	"time"
)

const decoysSupported, linuxTricks = false, false

func (s *tcpSocket) waitSent() { time.Sleep(time.Millisecond) }

func (s *tcpSocket) sendDecoy([]byte, []byte, int, bool) error { return errNoDecoy }

func setDropSACK(syscall.RawConn, bool) error { return errNoDecoy }
