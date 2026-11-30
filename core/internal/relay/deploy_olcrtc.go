package relay

import (
	_ "embed"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed olcrtc_install.sh
var olcRTCInstaller string

var olcRTCRoom = regexp.MustCompile(`^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/[a-zA-Z0-9._/-]+$`)
var olcRTCDeploymentID = regexp.MustCompile(`^[a-fA-F0-9-]{36}$`)
var olcRTCKey = regexp.MustCompile(`(?m)^OLCRTC_KEY=([a-f0-9]{64})\r?$`)

func (p *protocol) deployOLCRTC(client *ssh.Client, s map[string]string, install bool) error {
	action := "remove"
	room := strings.TrimSpace(s["olcRoom"])
	if install {
		action = "install"
	}
	p.emit("progress", "olcRTC: подготовка сервиса на VPS", 20)
	command := "bash -c " + quote(strings.ReplaceAll(olcRTCInstaller, "\r\n", "\n")) + " olcrtc " +
		quote(action) + " " + quote(s["id"]) + " " + quote(room)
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
		link = "olcrtc://jitsi?datachannel@" + url.PathEscape(room) + "#" + key[1] + "$" + url.PathEscape(s["name"])
	}
	p.emit("config", "", link)
	p.emit("progress", "Готово", 100)
	return nil
}
