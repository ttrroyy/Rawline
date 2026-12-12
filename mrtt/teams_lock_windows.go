package main

import (
	"golang.org/x/sys/windows"
	"os"
)

func lockTeamsStore() (*os.File, error) {
	file, err := os.OpenFile(teamsCacheFile+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &windows.Overlapped{}); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
