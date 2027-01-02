//go:build !linux && !windows

package dpi

import (
	"errors"
	"io"
	"os/exec"
	"syscall"
)

const engineProgram, engineReady = "", ""

var errNoEngine = errors.New("zapret2 does not work on this system; choose ByeDPI")

func checkPrivilege() error { return errNoEngine }

func (n *nativeEngine) openCapture() ([]string, io.Closer, error) { return nil, nil, errNoEngine }

func protectedFolder(string) (string, error) { return "", errNoEngine }

func engineCommand(string, []string) *exec.Cmd { return nil }

func stopEngine(*exec.Cmd, <-chan struct{}) {}

func attachChild(*exec.Cmd) {}

func reusePort(string, string, syscall.RawConn) error { return nil }

func portTaken(error) bool { return false }
