package psiphon

import (
	"os/exec"
	"runtime"
	"syscall"
)

// startGuarded starts cmd so that it dies with this process, a killed one included. The kernel watches the thread that
// started it, not the process, so that thread is kept until done is closed.
func startGuarded(cmd *exec.Cmd, done <-chan struct{}) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	started := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		started <- err
		if err == nil {
			<-done
		}
	}()
	return <-started
}
