package main

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func archiveFor(t *testing.T, entry string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "release.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	e, err := w.Create(entry)
	if err != nil {
		t.Fatal(err)
	}
	e.Write([]byte("release payload"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExtractRejectsTraversal(t *testing.T) {
	for _, entry := range []string{"Rawline/../escape", "Rawline/../../escape", "../Rawline/file", "Throne/Rawline.exe", "Rawline/..\\escape", "Rawline/Rawline.exe:stream"} {
		t.Run(entry, func(t *testing.T) {
			if err := extract(archiveFor(t, entry), t.TempDir()); err == nil {
				t.Fatal("accepted unsafe entry")
			}
		})
	}
}

func TestExtractRelease(t *testing.T) {
	stage := t.TempDir()
	if err := extract(archiveFor(t, "Rawline/usr/lib/test.dll"), stage); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(stage, "usr", "lib", "test.dll"))
	if err != nil || string(data) != "release payload" {
		t.Fatalf("payload: %q, %v", data, err)
	}
}

func TestUserDataIsNeverReplaced(t *testing.T) {
	for _, name := range []string{"config", "Config", "Profiles", "rawline.db", "Rawline.DB"} {
		if !userData(name) {
			t.Fatalf("%s is user data", name)
		}
	}
	if userData("Rawline.exe") {
		t.Fatal("the program is not user data")
	}
}

func TestExtractStopsAtLimit(t *testing.T) {
	z, err := zip.OpenReader(archiveFor(t, "Rawline/file"))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	left := int64(3)
	if err := extractFile(z.File[0], filepath.Join(t.TempDir(), "file"), &left); err == nil {
		t.Fatal("unpacked past the limit")
	}
}

func TestPutBackNamesWhatStaysInTheBackup(t *testing.T) {
	t.Chdir(t.TempDir())
	// A directory in the place of the second file keeps it from going back.
	for _, dir := range []string{"backup", filepath.Join("stuck", "busy")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"Rawline", filepath.Join("backup", "Rawline"), filepath.Join("backup", "stuck")} {
		if err := os.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cause := errors.New("install failed")
	err := putBack(cause, []string{"Rawline"}, []string{"Rawline", "stuck"}, "backup")
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "stuck was not put back and stays in backup") {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile("Rawline"); string(data) != filepath.Join("backup", "Rawline") {
		t.Fatalf("the old file is not back: %q", data)
	}
	if _, err = os.Stat(filepath.Join("backup", "stuck")); err != nil {
		t.Fatal("the file that could not go back is lost:", err)
	}
}
