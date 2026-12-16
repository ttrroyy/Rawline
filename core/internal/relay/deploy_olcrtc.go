package relay

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed olcrtc_install.sh
var olcRTCInstaller string

// Rawline's VK Teams provider for olcRTC (script/olcrtc/patch): the installer builds it into the server.
//
//go:embed olcrtc_vkteams.go.txt
var olcRTCTeamsAuth string

//go:embed olcrtc_vkteams_engine.go.txt
var olcRTCTeamsEngine string

var olcRTCRoom = regexp.MustCompile(`^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/[a-zA-Z0-9._/-]+$`)
var olcRTCTeamsInvite = regexp.MustCompile(`^https://calls\.myteam\.mail\.ru/join/[a-zA-Z0-9_-]+$`)
var olcRTCTeamsCode = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// olcRTCTeamsRoom takes a VK Teams invite or its bare code, as the provider itself does; "" for anything else.
func olcRTCTeamsRoom(value string) string {
	value = strings.TrimSpace(value)
	if olcRTCTeamsCode.MatchString(value) {
		value = "https://calls.myteam.mail.ru/join/" + value
	}
	if olcRTCTeamsInvite.MatchString(value) {
		return value
	}
	return ""
}

var olcRTCDeploymentID = regexp.MustCompile(`^[a-fA-F0-9-]{36}$`)
var olcRTCKey = regexp.MustCompile(`(?m)^OLCRTC_KEY=([a-f0-9]{64})\r?$`)
var olcRTCRoomLine = regexp.MustCompile(`(?m)^OLCRTC_ROOM=(https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/[a-zA-Z0-9._/-]+)\r?$`)

func (p *protocol) deployOLCRTC(client *ssh.Client, s map[string]string, install bool) error {
	action := "remove"
	room := strings.TrimSpace(s["olcRoom"])
	if install {
		action = "install"
	}
	p.emit("progress", "olcRTC: подготовка сервиса на VPS", 20)
	// The service: a Jitsi room the user gives, or VK Teams, whose guest call the server makes when none is given.
	provider, transport := "jitsi", "datachannel"
	if s["olcService"] == "vkteams" {
		provider, transport = "vkteams", "vp8channel"
		if room != "" {
			room = olcRTCTeamsRoom(room)
		}
	}
	command := "bash -c " + quote(strings.ReplaceAll(olcRTCInstaller, "\r\n", "\n")) + " olcrtc " +
		quote(action) + " " + quote(s["id"]) + " " + quote(room)
	if provider == "vkteams" {
		command += " vkteams " + base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(olcRTCTeamsAuth, "\r\n", "\n"))) +
			" " + base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(olcRTCTeamsEngine, "\r\n", "\n")))
	}
	output, err := p.run(client, s, asRoot(command), 20*time.Minute, false)
	if err != nil {
		return fmt.Errorf("olcRTC: %w", err)
	}
	link := ""
	if install {
		key := olcRTCKey.FindStringSubmatch(output)
		if len(key) != 2 {
			return fmt.Errorf("Установщик olcRTC не вернул ключ подключения")
		}
		if created := olcRTCRoomLine.FindStringSubmatch(output); len(created) > 1 {
			room = created[1]
		}
		if room == "" {
			return fmt.Errorf("Установщик olcRTC не вернул звонок VK Teams")
		}
		link = "olcrtc://" + provider + "?" + transport + "@" + room + "#" + key[1] + "$" + url.PathEscape(s["name"])
	}
	p.emit("config", "", link)
	p.emit("progress", "Готово", 100)
	return nil
}
