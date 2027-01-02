package dpi

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	engineProgram = "winws2.exe"
	engineReady   = "capture is started"
)

func checkPrivilege() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("the zapret2 engine needs administrator rights")
	}
	return nil
}

// protectedFolder makes a folder only the system and administrators can open. What an earlier run could not delete, because
// the driver was still loaded from it, goes now.
func protectedFolder(string) (string, error) {
	root, err := windows.GetWindowsDirectory()
	if err != nil {
		return "", err
	}
	root = filepath.Join(root, "Temp")
	old, _ := filepath.Glob(filepath.Join(root, runPrefix+"*"))
	for _, folder := range old {
		if os.Remove(filepath.Join(folder, "WinDivert64.sys")) == nil || onlyEmpty(folder) {
			_ = os.RemoveAll(folder)
		}
	}
	rights, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return "", err
	}
	folder := filepath.Join(root, runPrefix+hex.EncodeToString(randomBytes(8)))
	name, err := windows.UTF16PtrFromString(folder)
	if err != nil {
		return "", err
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: rights}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	return folder, windows.CreateDirectory(name, &attributes)
}

func onlyEmpty(folder string) bool {
	left, err := os.ReadDir(folder)
	return err == nil && len(left) == 0
}

// openCapture limits WinDivert to the ports of this profile.
func (n *nativeEngine) openCapture() ([]string, io.Closer, error) {
	n.allowTimestamps()
	from, to := n.first, n.first+portsEach-1
	filter := ""
	for _, protocol := range []string{"tcp", "udp"} {
		for _, side := range []string{"SrcPort", "DstPort"} {
			if filter != "" {
				filter += " or "
			}
			filter += fmt.Sprintf("(%s.%s >= %d and %s.%s <= %d)", protocol, side, from, protocol, side, to)
		}
	}
	return []string{"--wf-raw-filter=" + filter}, nil, nil
}

// allowTimestamps turns on TCP timestamps, as Flowseal's start script does. Windows leaves them off, and then a fake that
// is spoiled by its timestamp goes out whole: the server takes it for real data and the site does not open.
func (n *nativeEngine) allowTimestamps() {
	if !slices.ContainsFunc(n.strategy.args, func(arg string) bool { return strings.Contains(arg, "tcp_ts=") }) {
		return
	}
	system, err := windows.GetSystemDirectory()
	if err == nil {
		command := exec.Command(filepath.Join(system, "netsh.exe"), "interface", "tcp", "set", "global", "timestamps=enabled")
		command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		err = command.Run()
	}
	if err != nil {
		n.logger.Warn("TCP timestamps were not turned on: ", err)
	}
}

func engineCommand(folder string, args []string) *exec.Cmd {
	command := plainCommand(folder, args)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return command
}

// A job that ends with the core: a driver left without it would go on changing packets.
var childJob = sync.OnceValue(func() windows.Handle {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	return job
})

func attachChild(command *exec.Cmd) {
	job := childJob()
	if job == 0 {
		return
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(command.Process.Pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(process)
	_ = windows.AssignProcessToJobObject(job, process)
}

func reusePort(string, string, syscall.RawConn) error { return nil }

func portTaken(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE) || errors.Is(err, windows.WSAEACCES) || errors.Is(err, windows.WSAEADDRNOTAVAIL)
}
