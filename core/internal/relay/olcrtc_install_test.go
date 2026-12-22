package relay

import (
	"os/exec"
	"strings"
	"testing"
)

// The script runs with `set -u`: an argument check that names a dropped variable ends the install.
func TestOLCRTCInstallAcceptsItsArguments(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	script := strings.ReplaceAll(olcRTCInstaller, "\r\n", "\n")
	checks, _, ok := strings.Cut(script, "case \"$(uname -m)\" in")
	if !ok {
		t.Fatal("the argument checks moved")
	}
	// Nothing outside the checks may run here.
	checks = "install() { :; }; flock() { :; }\n" +
		strings.Replace(checks, "exec 9>/opt/rawline-olcrtc/.install.lock\n", "", 1) + "\necho accepted\n"
	const id = "00000000-0000-4000-8000-000000000001"
	for name, c := range map[string]struct {
		args []string
		want bool
	}{
		"jitsi":                {[]string{"https://meet.example.org/room", "jitsi"}, true},
		"vkteams":              {[]string{"", "vkteams", "Z28="}, true},
		"vkteams invite":       {[]string{"https://calls.myteam.mail.ru/join/abc", "vkteams", "Z28="}, true},
		"vkteams without code": {[]string{"", "vkteams"}, false},
	} {
		cmd := exec.Command(bash, append([]string{"-s", "--", "install", id}, c.args...)...)
		cmd.Stdin = strings.NewReader(checks)
		out, err := cmd.CombinedOutput()
		if got := err == nil && strings.Contains(string(out), "accepted"); got != c.want {
			t.Errorf("%s: accepted=%v, %v: %s", name, got, err, out)
		}
	}
}
