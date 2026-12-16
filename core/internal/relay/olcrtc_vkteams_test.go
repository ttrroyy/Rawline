package relay

import (
	"os"
	"strings"
	"testing"
)

// The installer builds the provider from these copies; script/olcrtc/patch is what the clients build.
func TestOLCRTCTeamsPatchMatchesClients(t *testing.T) {
	for embedded, name := range map[string]string{olcRTCTeamsAuth: "vkteams.go", olcRTCTeamsEngine: "vkteams_engine.go"} {
		source, err := os.ReadFile("../../../script/olcrtc/patch/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ReplaceAll(string(source), "\r\n", "\n") != strings.ReplaceAll(embedded, "\r\n", "\n") {
			t.Fatalf("core/internal/relay copy of %s differs from script/olcrtc/patch", name)
		}
	}
}

func TestOLCRTCTeamsInvite(t *testing.T) {
	if !olcRTCTeamsInvite.MatchString("https://calls.myteam.mail.ru/join/42m0mOTS_rL-OS") {
		t.Fatal("a VK Teams invite was refused")
	}
	for _, bad := range []string{"https://calls.myteam.mail.ru/join/", "https://evil.example/join/abc", "https://calls.myteam.mail.ru/join/a b"} {
		if olcRTCTeamsInvite.MatchString(bad) {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestOLCRTCTeamsRoomTakesTheBareCode(t *testing.T) {
	if got := olcRTCTeamsRoom(" 42m0mOTS_rL-OS "); got != "https://calls.myteam.mail.ru/join/42m0mOTS_rL-OS" {
		t.Fatal(got)
	}
	if got := olcRTCTeamsRoom("https://evil.example/join/x"); got != "" {
		t.Fatal(got)
	}
}
