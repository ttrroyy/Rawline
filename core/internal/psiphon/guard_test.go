//go:build linux || windows

package psiphon

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The test binary plays all three parts: a core that starts a helper and is killed, and the helper, which beats into a file.
func TestMain(m *testing.M) {
	switch beat := os.Getenv("RAWLINE_TEST_BEAT"); os.Getenv("RAWLINE_TEST_ROLE") {
	case "helper":
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			_ = os.WriteFile(beat, []byte(time.Now().String()), 0o600)
		}
		return
	case "core":
		self, _ := os.Executable()
		helper := exec.Command(self)
		helper.Env = append(os.Environ(), "RAWLINE_TEST_ROLE=helper")
		if err := startGuarded(helper, make(chan struct{})); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Println("started")
		time.Sleep(20 * time.Second)
		return
	}
	os.Exit(m.Run())
}

func TestHelperDiesWithAKilledCore(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	beat := filepath.Join(t.TempDir(), "beat")
	core := exec.Command(self)
	core.Env = append(os.Environ(), "RAWLINE_TEST_ROLE=core", "RAWLINE_TEST_BEAT="+beat)
	out, err := core.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = core.Start(); err != nil {
		t.Fatal(err)
	}
	if line, _ := bufio.NewReader(out).ReadString('\n'); line != "started\n" {
		t.Fatalf("the helper did not start: %q", line)
	}
	read := func() string { data, _ := os.ReadFile(beat); return string(data) }
	for i := 0; read() == ""; i++ {
		if i > 100 {
			t.Fatal("the helper does not run")
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = core.Process.Kill()
	_ = core.Wait()
	time.Sleep(time.Second)
	last := read()
	time.Sleep(time.Second)
	if read() != last {
		t.Fatal("the helper outlived the killed core")
	}
}

func TestStaleStateIsRemoved(t *testing.T) {
	root, old := t.TempDir(), time.Now().Add(-30*24*time.Hour)
	for _, name := range []string{"rawline-psiphon-old", "rawline-psiphon-busy", "rawline-psiphon-new", "other"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A long-running one: an old folder with a file written just now.
	if err := os.WriteFile(filepath.Join(root, "rawline-psiphon-busy", "db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rawline-psiphon-old", "rawline-psiphon-busy", "other"} {
		if err := os.Chtimes(filepath.Join(root, name), old, old); err != nil {
			t.Fatal(err)
		}
	}
	removeStaleState(root)
	for name, want := range map[string]bool{"rawline-psiphon-old": false, "rawline-psiphon-busy": true, "rawline-psiphon-new": true, "other": true} {
		if _, err := os.Stat(filepath.Join(root, name)); (err == nil) != want {
			t.Fatalf("%s: kept=%v", name, err == nil)
		}
	}
}
