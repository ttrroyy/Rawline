package main

import (
	"archive/zip"
	"os"
	"path/filepath"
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
