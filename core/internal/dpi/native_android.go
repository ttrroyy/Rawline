package dpi

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// On Android the engine needs root, which the app itself never has: a shell of su sets up the queue and runs it.
const (
	engineProgram = "nfqws2"
	engineReady   = "initializing raw sockets"
	engineMark    = 0x40000000
)

// findSU looks where the root managers put it, which is not always on the app's PATH.
func findSU() string {
	for _, folder := range append(strings.Split(os.Getenv("PATH"), ":"), "/system/bin", "/system/xbin", "/sbin", "/su/bin", "/data/adb/ksu/bin", "/data/adb/ap/bin") {
		if path := filepath.Join(folder, "su"); folder != "" && unix.Access(path, unix.X_OK) == nil {
			return path
		}
	}
	return ""
}

func checkPrivilege() error {
	if findSU() == "" {
		return errors.New("the zapret2 engine needs root on Android")
	}
	return nil
}

// protectedFolder is in the app's own storage, closed to other apps.
func protectedFolder(base string) (string, error) {
	old, _ := filepath.Glob(filepath.Join(base, runPrefix+"*"))
	for _, folder := range old {
		if info, err := os.Stat(folder); err == nil && time.Since(info.ModTime()) > 7*24*time.Hour {
			_ = os.RemoveAll(folder)
		}
	}
	return os.MkdirTemp(base, runPrefix)
}

func (n *nativeEngine) openCapture() ([]string, io.Closer, error) {
	return []string{fmt.Sprintf("--qnum=%d", n.first), fmt.Sprintf("--fwmark=0x%x", engineMark), "--uid=0:0", "--bind-fix4", "--bind-fix6"}, nil, nil
}

func engineCommand(folder string, args []string) *exec.Cmd {
	command := exec.Command(findSU())
	command.Dir = folder
	return command
}

func attachChild(*exec.Cmd) {}

func stopEngine(command *exec.Cmd, done <-chan struct{}) {
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = command.Process.Kill()
	}
}

func reusePort(network, _ string, raw syscall.RawConn) error {
	return onSocket(raw, func(fd uintptr) error {
		if len(network) < 3 || network[:3] != "tcp" {
			return nil
		}
		return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	})
}

func portTaken(err error) bool {
	return errors.Is(err, unix.EADDRINUSE) || errors.Is(err, unix.EADDRNOTAVAIL)
}
