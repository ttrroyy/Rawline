package main

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Far above any release, so only a damaged or forged archive meets it.
const maxUnpacked = 4 << 30

func userData(name string) bool {
	// Windows drops trailing dots and spaces.
	name = strings.TrimRight(strings.ToLower(name), ". ")
	for _, suffix := range []string{".db", ".db-wal", ".db-shm", ".db-journal"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return name == "config" || name == "profiles" || name == "system_proxy.json"
}

func extract(archive, stage string) error {
	z, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer z.Close()
	left := int64(maxUnpacked)
	for _, f := range z.File {
		name := strings.TrimPrefix(f.Name, "Rawline/")
		if f.Name == "Rawline/" {
			continue
		}
		if name == f.Name || strings.ContainsAny(name, "\\:") || filepath.IsAbs(name) || filepath.Clean(name) == ".." || strings.HasPrefix(filepath.Clean(name), ".."+string(filepath.Separator)) || f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("invalid archive entry %q", f.Name)
		}
		target := filepath.Join(stage, name)
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := extractFile(f, target, &left); err != nil {
			return err
		}
	}
	return nil
}

func extractFile(f *zip.File, target string, left *int64) error {
	in, err := f.Open()
	if err != nil {
		return err
	}
	defer in.Close()
	mode := f.Mode().Perm()
	if mode == 0 {
		mode = 0644
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(out, io.LimitReader(in, *left+1))
	if *left -= written; copyErr == nil && *left < 0 {
		copyErr = fmt.Errorf("the archive unpacks to more than %d bytes", int64(maxUnpacked))
	}
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

// putBack undoes a half-made update; the error it returns also names the files that could not go back.
func putBack(cause error, installed, saved []string, backup string) error {
	for _, name := range installed {
		os.RemoveAll(name)
	}
	errs := []error{cause}
	for _, name := range saved {
		if err := os.Rename(filepath.Join(backup, name), name); err != nil {
			errs = append(errs, fmt.Errorf("%s was not put back and stays in %s: %w", name, backup, err))
		}
	}
	// Only when empty: a file that could not go back stays there.
	os.Remove(backup)
	return errors.Join(errs...)
}

func update() error {
	if len(os.Args) > 1 {
		pid, err := strconv.Atoi(os.Args[1])
		if err != nil || pid <= 0 {
			return fmt.Errorf("invalid parent PID")
		}
		if err := waitParent(pid); err != nil {
			return err
		}
	}
	stage, err := os.MkdirTemp(".", ".rawline-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := extract("Rawline.zip", stage); err != nil {
		return err
	}
	executable := "Rawline"
	core := "RawlineCore"
	if runtime.GOOS == "windows" {
		executable += ".exe"
		core += ".exe"
	}
	for _, name := range []string{executable, core} {
		if info, err := os.Stat(filepath.Join(stage, name)); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("missing release executable %s", name)
		}
	}
	backup, err := os.MkdirTemp(".", ".rawline-backup-")
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(stage)
	if err != nil {
		os.Remove(backup)
		return err
	}
	var installed, saved []string
	rollback := func(cause error) error { return putBack(cause, installed, saved, backup) }
	for _, entry := range entries {
		name := entry.Name()
		// Portable user data is never part of a release archive.
		if userData(name) {
			return rollback(fmt.Errorf("release contains user data"))
		}
		if _, err := os.Lstat(name); err == nil {
			if err := os.Rename(name, filepath.Join(backup, name)); err != nil {
				return rollback(fmt.Errorf("backup %s: %w", name, err))
			}
			saved = append(saved, name)
		} else if !os.IsNotExist(err) {
			return rollback(err)
		}
		if err := os.Rename(filepath.Join(stage, name), name); err != nil {
			return rollback(err)
		}
		installed = append(installed, name)
	}
	os.RemoveAll(backup)
	os.Remove("Rawline.zip")
	// The elevated helper starts the app itself, with the user's own rights (CoreElevation.cpp).
	if os.Getenv("RAWLINE_UPDATER_NO_START") != "" {
		return nil
	}
	return exec.Command("./" + executable).Start()
}

func main() {
	if err := update(); err != nil {
		message := fmt.Sprintf("Rawline update failed: %v\n", err)
		os.WriteFile("Rawline-update-error.log", []byte(message), 0600)
		fmt.Fprint(os.Stderr, message)
		os.Exit(1)
	}
}
