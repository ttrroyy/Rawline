//go:build !linux && !windows && !ios

package psiphon

import "os/exec"

func startGuarded(cmd *exec.Cmd, _ <-chan struct{}) error { return cmd.Start() }
