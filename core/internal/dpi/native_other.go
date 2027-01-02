//go:build !linux && !windows

package dpi

import (
	"errors"
	"io"
	"os/exec"
	"syscall"
)

const engineProgram, engineReady = "", ""

var errNoEngine = errors.New("the packet engine does not run on this system; switch it off to use the strategy without it")

func checkPrivilege() error { return errNoEngine }

func (n *nativeEngine) openCapture() ([]string, io.Closer, error) { return nil, nil, errNoEngine }

func protectedFolder(string) (string, error) { return "", errNoEngine }

func engineCommand(string, []string) *exec.Cmd { return nil }

func stopEngine(*exec.Cmd, <-chan struct{}) {}

func attachChild(*exec.Cmd) {}

func reusePort(string, string, syscall.RawConn) error { return nil }

func portTaken(error) bool { return false }
