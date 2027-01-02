//go:build windows || (linux && !android)

package dpi

import (
	"os"
	"os/exec"
	"path/filepath"
)

// plainCommand runs the engine as a child of the core.
func plainCommand(folder string, args []string) *exec.Cmd {
	command := exec.Command(filepath.Join(folder, engineProgram), args...)
	command.Dir = folder
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "TEMP=" + os.Getenv("TEMP")}
	return command
}

func stopEngine(command *exec.Cmd, _ <-chan struct{}) { _ = command.Process.Kill() }
