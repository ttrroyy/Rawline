package relay

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

var addressPattern = regexp.MustCompile(`^[A-Za-z0-9.:_-]+$`)
var userPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
var panelPattern = regexp.MustCompile(`^[A-Za-z0-9]+$`)
var adminPinPattern = regexp.MustCompile(`WDTT_ADMIN_PIN\|(sha256/[A-Za-z0-9+/=]+)`)
var dnsListPattern = regexp.MustCompile(`^[0-9a-fA-F:.,]{1,255}$`)

func uploadFile(files *sftp.Client, path string, data []byte) error {
	// The names in /tmp are known in advance: whatever another user of the server put there is not written through.
	_ = files.Remove(path)
	f, e := files.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if e != nil {
		return e
	}
	if e = f.Chmod(0600); e != nil {
		f.Close()
		return e
	}
	_, e = f.Write(data)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	return closeErr
}

func port(s map[string]string, key string) (string, error) {
	n, e := strconv.Atoi(s[key])
	if e != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("Некорректный порт: %s", key)
	}
	return strconv.Itoa(n), nil
}
func validateServer(s map[string]string, install bool) error {
	if s["kind"] == "freeturn" {
		return validateFreeturn(s, install)
	}
	if s["kind"] == "mrtt" {
		return validateMRTT(s, install)
	}
	if s["kind"] != "qwdtt" && s["kind"] != "csqtt" && s["kind"] != "wdttplus" && s["kind"] != "olcrtc" {
		return fmt.Errorf("Неизвестный протокол")
	}
	if !addressPattern.MatchString(s["host"]) || !userPattern.MatchString(s["user"]) {
		return fmt.Errorf("Укажите IP/домен и логин SSH")
	}
	if s["kind"] == "olcrtc" {
		if _, e := port(s, "sshPort"); e != nil {
			return e
		}
		if !olcRTCDeploymentID.MatchString(s["id"]) {
			return fmt.Errorf("Неверный идентификатор olcRTC")
		}
		room := strings.TrimSpace(s["olcRoom"])
		if s["olcService"] == "vkteams" {
			// VK Teams: the server makes its own guest call, unless an invite is given.
			if install && room != "" && olcRTCTeamsRoom(room) == "" {
				return fmt.Errorf("Укажите приглашение VK Teams (https://calls.myteam.mail.ru/join/код или сам код) или оставьте поле пустым")
			}
		} else if install && !olcRTCRoom.MatchString(room) {
			return fmt.Errorf("Укажите адрес комнаты Jitsi вида https://сервер/комната")
		}
		if (s["auth"] == "key" && s["key"] == "") || (s["auth"] != "key" && s["sshPassword"] == "") {
			return fmt.Errorf("Укажите данные для входа по SSH")
		}
		return nil
	}
	keys := []string{"sshPort", "peerPort"}
	switch s["kind"] {
	case "qwdtt":
		keys = append(keys, "wgPort", "rawPort", "adminPort", "directPort")
	case "wdttplus":
		keys = append(keys, "wgPort", "localPort")
	default:
		keys = append(keys, "webPort")
	}
	for _, k := range keys {
		if _, e := port(s, k); e != nil {
			return e
		}
	}
	if s["kind"] == "csqtt" {
		if e := csqttPortConflict(s); e != nil {
			return e
		}
	}
	if s["auth"] == "key" {
		if s["key"] == "" {
			return fmt.Errorf("Загрузите SSH-ключ")
		}
	} else if s["sshPassword"] == "" {
		return fmt.Errorf("Введите пароль SSH")
	}
	if !install {
		return nil
	}
	if s["password"] == "" || strings.Contains(s["password"], "|") {
		return fmt.Errorf("Задайте пароль туннеля")
	}
	for _, k := range []string{"password", "webUser", "webPassword", "botToken", "adminToken", "adminId", "deviceId"} {
		if strings.ContainsAny(s[k], "\r\n\x00") {
			return fmt.Errorf("Некорректное значение: %s", k)
		}
	}
	if s["kind"] == "wdttplus" {
		// The main password of WDTT Plus's own deploy form.
		if n := len([]rune(s["password"])); n < 8 || n > 256 {
			return fmt.Errorf("Главный пароль: от 8 до 256 символов")
		}
		if s["dns"] != "" {
			if e := wdttPlusDNSList(s["dns"]); e != nil {
				return e
			}
		}
	} else if s["kind"] == "csqtt" {
		if !panelPattern.MatchString(s["webUser"]) || !panelPattern.MatchString(s["webPassword"]) {
			return fmt.Errorf("Логин и пароль панели: латиница и цифры")
		}
		// Both importers reject a link whose password holds whitespace: the deploy would leave nothing to import.
		if strings.IndexFunc(s["password"], unicode.IsSpace) >= 0 {
			return fmt.Errorf("Пароль туннеля CSQTT не должен содержать пробелов")
		}
	} else {
		for _, k := range []string{"dns1", "dns2"} {
			if ip := net.ParseIP(s[k]); ip == nil || ip.To4() == nil {
				return fmt.Errorf("DNS должен быть IPv4-адресом")
			}
		}
		if s["adminToken"] == "" {
			return fmt.Errorf("Не задан токен панели")
		}
	}
	return nil
}

// qwdttForeignInstallProbe finds WDTT Plus's own markers on the paths qWDTT's installer cleans: its
// server-installer's ownership file, the unit its deploy writes and the marker of its kept data.
func qwdttForeignInstallProbe(prefix string) string {
	return `p=` + quote(strings.TrimRight(prefix, "/")) + `
unit="$p/etc/systemd/system/wdtt.service"
if [ -e "$p/var/lib/wdtt-server-installer/ownership" ] || [ -L "$p/var/lib/wdtt-server-installer/ownership" ] ||
   [ -e "$p/etc/wdtt/.android-deploy-preserved" ] || [ -L "$p/etc/wdtt/.android-deploy-preserved" ] ||
   { [ -f "$unit" ] && grep -Eq '^# (Managed by WDTT Plus|WDTT deploy compatibility:)' "$unit"; }; then
  printf 'QWDTT_FOREIGN=1\n'
else
  printf 'QWDTT_FOREIGN=0\n'
fi`
}

const qwdttForeignRefusal = "На сервере установлен WDTT Plus или хранятся его ключи: установщик qWDTT использует те же файлы и удалил бы их. " +
	"Выберите другой VPS или сначала удалите WDTT Plus из Rawline, сохранив резервную копию"

// qwdttGuardedInstall runs installer (qWDTT's deploy.sh install) after copying the server it replaces: its
// cleanup stops and deletes wdtt.service, the binary and /etc/wdtt before the new version is prepared. Without
// WDTT_DEPLOY_OK the copy goes back and the old service starts again; WDTT_RESTORED says whether it did.
func qwdttGuardedInstall(installer, prefix string) string {
	return `set -u
p=` + quote(strings.TrimRight(prefix, "/")) + `
unit="$p/etc/systemd/system/wdtt.service"; bin="$p/usr/local/bin/wdtt-server"; conf="$p/etc/wdtt"
keep="$p/var/backups/rawline-qwdtt"; log="$keep.log"
had=0
if [ -f "$unit" ] && [ ! -L "$unit" ] && [ -f "$bin" ] && [ ! -L "$bin" ]; then
  rm -rf "$keep" && mkdir -p "$keep" && chmod 700 "$keep" &&
    cp -p "$unit" "$keep/wdtt.service" && cp -p "$bin" "$keep/wdtt-server" &&
    { [ ! -d "$conf" ] || cp -a "$conf" "$keep/wdtt"; } || { echo 'WDTT_BACKUP_FAILED=1'; exit 70; }
  had=1
fi
` + installer + ` 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
if [ "$rc" = 0 ] && grep -q WDTT_DEPLOY_OK "$log"; then
  rm -rf "$keep" "$log"
  exit 0
fi
rm -f "$log"
if [ "$had" = 1 ]; then
  systemctl stop wdtt >/dev/null 2>&1 || true
  rm -rf "$conf" && { [ ! -d "$keep/wdtt" ] || cp -a "$keep/wdtt" "$conf"; } &&
    mkdir -p "$(dirname "$bin")" && cp -p "$keep/wdtt-server" "$bin" && cp -p "$keep/wdtt.service" "$unit" &&
    systemctl daemon-reload && systemctl enable --now wdtt >/dev/null 2>&1 &&
    { rm -rf "$keep"; echo 'WDTT_RESTORED=1'; } || echo 'WDTT_RESTORED=0'
fi
exit 1`
}

// csqttPortConflict refuses before SSH what CSQTT's validate_distinct_network_ports refuses on the server.
func csqttPortConflict(s map[string]string) error {
	peer, web, ssh := s["peerPort"], s["webPort"], s["sshPort"]
	switch {
	case peer == ssh:
		return fmt.Errorf("Порт туннеля совпадает с портом SSH")
	case peer == "80":
		return fmt.Errorf("Порт туннеля не может быть 80: его не принимает установщик CSQTT")
	case web == ssh:
		return fmt.Errorf("Порт панели совпадает с портом SSH")
	case peer == web:
		return fmt.Errorf("Порт туннеля совпадает с портом панели")
	}
	return nil
}

// wdttPlusDNSList parses WDTT_DNS as WDTT Plus's deploy.sh does: one to four addresses, no empty entries.
func wdttPlusDNSList(value string) error {
	if !dnsListPattern.MatchString(value) {
		return fmt.Errorf("DNS: адреса через запятую")
	}
	parts := strings.Split(value, ",")
	if len(parts) > 4 {
		return fmt.Errorf("DNS: не больше четырёх адресов")
	}
	for _, part := range parts {
		if net.ParseIP(part) == nil {
			return fmt.Errorf("DNS: некорректный адрес %q", part)
		}
	}
	return nil
}

func artifact(ctx context.Context, kind string) (*zip.Reader, error) {
	source, digest := "https://github.com/SpaceNeuroX/proxy-turn-vk-android/releases/download/v1.5.1/qwdtt-1.5.1-universal.apk", "f2fd464e22083fa7e60c5d5fc83ab1596e2e35789e97ebe25fc9411c40ee5f9a"
	if kind == "csqtt" {
		source = "https://github.com/ttrroyy/MRTT/releases/download/v2.5.0-legacy/CSQTT-universal.apk"
		digest = "bbc261eff2fce56b0ee774271416b0764b34ee16349e9e250ce3c8d45d660d0f"
	} else if kind == "wdttplus" {
		source = "https://github.com/Ivan4537/WDTT-Plus/releases/download/v24/TARVIS-v24-arm64-v8a-release.apk"
		digest = "24b9da1b25d7f39592a51bafd459605ca7e6e6dbfdf78dbed7186cfe42245261"
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	request, e := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if e != nil {
		return nil, e
	}
	response, e := client.Do(request)
	if e != nil {
		return nil, e
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("Загрузка установщика: HTTP %d", response.StatusCode)
	}
	data, e := io.ReadAll(io.LimitReader(response.Body, 250*1024*1024+1))
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256(data)
	if len(data) > 250*1024*1024 || hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("SHA-256 установщика не совпадает")
	}
	return zip.NewReader(bytes.NewReader(data), int64(len(data)))
}
func zipEntry(z *zip.Reader, name string) ([]byte, error) {
	for _, f := range z.File {
		if f.Name == name {
			if f.UncompressedSize64 == 0 || f.UncompressedSize64 > 30_000_000 {
				return nil, fmt.Errorf("Некорректный размер файла установщика")
			}
			r, e := f.Open()
			if e != nil {
				return nil, e
			}
			defer r.Close()
			return io.ReadAll(io.LimitReader(r, 30_000_001))
		}
	}
	return nil, fmt.Errorf("Нет файла установщика: %s", name)
}
func (p *protocol) deploy(r Request) error {
	s := r.Server
	install := r.Operation == "deploy"
	if e := validateServer(s, install); e != nil {
		return e
	}
	for _, k := range []string{"sshPassword", "key", "keyPassword", "sudoPassword", "password", "webPassword", "botToken", "adminToken"} {
		p.secrets = append(p.secrets, s[k])
	}
	p.emit("progress", "Подключение к VPS", 5)
	client, e := p.dial(s, true)
	if e != nil {
		return e
	}
	defer client.Close()
	if s["kind"] == "olcrtc" {
		return p.deployOLCRTC(client, s, install)
	}
	exec := func(command string) (string, error) { return p.run(client, s, command, 30*time.Minute, true) }
	machine, e := exec("uname -m")
	if e != nil {
		return e
	}
	machine = strings.TrimSpace(machine)
	if s["kind"] == "wdttplus" {
		return p.deployWdttPlus(client, s, install, machine, exec)
	}
	if s["kind"] == "freeturn" {
		return p.deployFreeturn(client, s, install)
	}
	if s["kind"] == "mrtt" {
		return p.deployMRTT(client, s, install, machine)
	}
	binary := "assets/server"
	if s["kind"] == "qwdtt" && machine != "x86_64" && install {
		return fmt.Errorf("Официальный сервер qWDTT поддерживает x86_64")
	}
	if s["kind"] == "qwdtt" {
		// qWDTT's deploy.sh cleans wdtt.service, /usr/local/bin/wdtt-server and /etc/wdtt, which WDTT Plus uses too.
		out, e := exec(asRoot(qwdttForeignInstallProbe("")))
		if e != nil || wdttPlusMarker(out, "QWDTT_FOREIGN") != "0" {
			if e == nil && wdttPlusMarker(out, "QWDTT_FOREIGN") == "1" {
				return fmt.Errorf(qwdttForeignRefusal)
			}
			return fmt.Errorf("Не удалось проверить, чья установка WDTT на сервере. Операция qWDTT остановлена до изменений")
		}
	}
	if s["kind"] == "csqtt" {
		switch machine {
		case "x86_64", "amd64":
			binary = "assets/csqtt-linux-amd64"
		case "aarch64", "arm64":
			binary = "assets/csqtt-linux-arm64"
		case "armv7l", "armv7":
			binary = "assets/csqtt-linux-armv7"
		default:
			return fmt.Errorf("Архитектура VPS не поддерживается: %s", machine)
		}
	}
	p.emit("progress", "Загрузка официального установщика", 10)
	apk, e := artifact(p.ctx, s["kind"])
	if e != nil {
		return e
	}
	files, e := sftp.NewClient(client)
	if e != nil {
		return e
	}
	defer files.Close()
	upload := func(path string, data []byte) error {
		return uploadFile(files, path, data)
	}
	script, e := zipEntry(apk, "assets/deploy.sh")
	if e != nil {
		return e
	}
	// Once deploy.sh runs, it takes these files itself.
	installerStarted := false
	defer func() {
		if !installerStarted {
			p.removeUpload(client, s, asRoot("rm -f /tmp/wdtt-main.password /tmp/wdtt-admin.token /tmp/wdtt-bot.token /tmp/.csqtt-upload-web.env /tmp/.csqtt-upload-overrides.json"))
		}
	}()
	if e = upload("/tmp/deploy.sh", script); e != nil {
		return e
	}
	if install {
		p.emit("progress", "Передача файлов на VPS", 30)
		data, e := zipEntry(apk, binary)
		if e != nil {
			return e
		}
		target := "/tmp/.csqtt-upload-server"
		if s["kind"] == "qwdtt" {
			target = "/tmp/wdtt-server"
			if bytes.Contains(data, []byte("/etc/wireguard")) || (bytes.Contains(data, []byte("wg0")) && !bytes.Contains(data, []byte("wdtt0"))) {
				return fmt.Errorf("Устаревший сервер qWDTT: требуется wdtt0 и /etc/wdtt")
			}
		}
		if e = upload(target, data); e != nil {
			return e
		}
		uploads := map[string][]byte{}
		if s["kind"] == "qwdtt" {
			uploads["/tmp/wdtt-main.password"] = []byte(s["password"])
			uploads["/tmp/wdtt-admin.token"] = []byte(s["adminToken"])
			uploads["/tmp/wdtt-bot.token"] = []byte(s["botToken"])
		} else {
			uploads["/tmp/.csqtt-upload-web.env"] = []byte("CSQTT_WEB_USER=" + s["webUser"] + "\nCSQTT_WEB_PASS=" + s["webPassword"] + "\n")
			uploads["/tmp/.csqtt-upload-overrides.json"], _ = json.Marshal(map[string]string{"main_password": s["password"], "device_id": s["deviceId"]})
		}
		for path, data := range uploads {
			if e = upload(path, data); e != nil {
				return e
			}
		}
	}
	env := "CSQTT_PEER_PORT=" + s["peerPort"] + " CSQTT_WEB_PORT=" + s["webPort"] + " CSQTT_SSH_PORT=" + s["sshPort"] + " CSQTT_DEPLOY_MODE=systemd"
	if s["docker"] == "true" {
		env = strings.Replace(env, "=systemd", "=docker", 1)
	}
	if s["kind"] == "qwdtt" {
		env = "WDTT_DTLS_PORT=" + s["peerPort"] + " WDTT_WG_PORT=" + s["wgPort"] + " WDTT_RAW_PORT=" + s["rawPort"] + " WDTT_DIRECT_PORT=" + s["directPort"] + " WDTT_ADMIN_PORT=" + s["adminPort"] + " WDTT_SSH_PORT=" + s["sshPort"] + " WDTT_ADMIN_ID=" + quote(s["adminId"]) + " WDTT_DNS_SERVERS=" + quote(s["dns1"]+","+s["dns2"])
	}
	action := "install"
	if !install {
		action = "uninstall"
	}
	root := asRoot("env " + env + " bash /tmp/deploy.sh " + action)
	if s["kind"] == "qwdtt" && install {
		// deploy.sh removes the running server before the new one is ready: keep it to put back on a failure.
		root = asRoot(qwdttGuardedInstall("env "+env+" bash /tmp/deploy.sh install", ""))
	}
	p.emit("progress", "Выполнение установщика", 45)
	installerStarted = true
	output, e := exec(root)
	if e != nil {
		if s["kind"] == "qwdtt" && install {
			switch {
			case strings.Contains(output, "WDTT_BACKUP_FAILED=1"):
				return fmt.Errorf("Не удалось сохранить копию работающего сервера qWDTT. Установка не начиналась, сервис не изменён")
			case strings.Contains(output, "WDTT_RESTORED=1"):
				return fmt.Errorf("Установка новой версии qWDTT не удалась; прежний сервер восстановлен и запущен (%w)", e)
			case strings.Contains(output, "WDTT_RESTORED=0"):
				return fmt.Errorf("Установка qWDTT не удалась, и прежний сервер не запустился. Копия осталась в /var/backups/rawline-qwdtt (%w)", e)
			}
		}
		return fmt.Errorf("Установщик завершился с ошибкой: %w", e)
	}
	if install {
		marker := "CSQTT_DEPLOY_OK"
		if s["kind"] == "qwdtt" {
			marker = "WDTT_DEPLOY_OK"
			pin := adminPinPattern.FindStringSubmatch(output)
			if len(pin) != 2 {
				return fmt.Errorf("Не получен TLS-отпечаток панели")
			}
			p.emit("admin-pin", pin[1], nil)
		}
		if !strings.Contains(output, marker) {
			return fmt.Errorf("Установщик не подтвердил запуск сервиса")
		}
		p.emit("config", "", deploymentLink(s))
	} else {
		p.emit("config", "", "")
	}
	p.emit("progress", "Готово", 100)
	return nil
}

// sshAuth reads the server's SSH login: a key (with its passphrase) or a password.
func sshAuth(s map[string]string) (ssh.AuthMethod, error) {
	if s["auth"] != "key" {
		return ssh.Password(s["sshPassword"]), nil
	}
	var signer ssh.Signer
	var e error
	if s["keyPassword"] != "" {
		signer, e = ssh.ParsePrivateKeyWithPassphrase([]byte(s["key"]), []byte(s["keyPassword"]))
	} else {
		signer, e = ssh.ParsePrivateKey([]byte(s["key"]))
	}
	if e != nil {
		return nil, fmt.Errorf("Не удалось прочитать SSH-ключ")
	}
	return ssh.PublicKeys(signer), nil
}

// dial opens SSH to the server. The host key remembered at the first deploy is the only one
// accepted; only a deploy (trustNew) may ask the user to trust a server seen for the first time.
func (p *protocol) dial(s map[string]string, trustNew bool) (*ssh.Client, error) {
	if !trustNew && s["hostKey"] == "" {
		return nil, fmt.Errorf("Ключ SSH сервера не сохранён: сначала выполните деплой")
	}
	auth, e := sshAuth(s)
	if e != nil {
		return nil, e
	}
	cfg := &ssh.ClientConfig{User: s["user"], Auth: []ssh.AuthMethod{auth}, Timeout: 30 * time.Second, HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		if s["hostKey"] != "" {
			if fingerprint != s["hostKey"] {
				return fmt.Errorf("SSH-ключ сервера изменился")
			}
			return nil
		}
		p.emit("trust", fingerprint, nil)
		var answer string
		select {
		case answer = <-p.commands:
		case <-p.ctx.Done():
			return p.ctx.Err()
		case <-time.After(2 * time.Minute):
			return fmt.Errorf("SSH-ключ не подтверждён")
		}
		if answer != "approve" {
			return fmt.Errorf("SSH-ключ сервера не подтверждён")
		}
		p.emit("host-key", fingerprint, nil)
		// A rollback after a failed WDTT Plus update reconnects with the key just trusted.
		s["hostKey"] = fingerprint
		return nil
	}}
	address := net.JoinHostPort(strings.Trim(s["host"], "[]"), s["sshPort"])
	connection, e := (&net.Dialer{Timeout: 30 * time.Second}).DialContext(p.ctx, "tcp", address)
	if e != nil {
		return nil, e
	}
	_ = connection.SetDeadline(time.Now().Add(150 * time.Second))
	sshConnection, channels, requests, e := ssh.NewClientConn(connection, address, cfg)
	if e != nil {
		connection.Close()
		return nil, e
	}
	_ = connection.SetDeadline(time.Time{})
	client := ssh.NewClient(sshConnection, channels, requests)
	go func() { <-p.ctx.Done(); _ = client.Close() }()
	return client, nil
}

// run executes one command with the sudo password on its stdin. A logged run streams the
// output (secrets redacted) to the deploy console; a quiet one only returns it.
func (p *protocol) run(client *ssh.Client, s map[string]string, command string, timeout time.Duration, logged bool, stdinLines ...string) (string, error) {
	password := s["sudoPassword"]
	if password == "" {
		password = s["sshPassword"]
	}
	input := password + "\n"
	for _, line := range stdinLines {
		input += line + "\n"
	}
	var console *deployWriter
	if logged {
		console = &deployWriter{p: p, buffer: &bytes.Buffer{}, kind: s["kind"]}
	}
	return p.execute(client, command, input, timeout, console)
}

// removeUpload deletes an installation's files with its secrets from the server, also after the user stopped it.
func (p *protocol) removeUpload(client *ssh.Client, s map[string]string, command string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cleanup := &protocol{output: json.NewEncoder(io.Discard), ctx: ctx}
	if p.ctx.Err() == nil {
		if _, e := cleanup.run(client, s, command, 30*time.Second, false); e == nil {
			return
		}
	}
	// Stopping closes the connection, so the files are removed over a new one.
	client, e := cleanup.dial(s, false)
	if e != nil {
		return
	}
	defer client.Close()
	_, _ = cleanup.run(client, s, command, 30*time.Second, false)
}

// runInput executes one command quietly with exactly the given stdin.
func (p *protocol) runInput(client *ssh.Client, command, input string, timeout time.Duration) (string, error) {
	return p.execute(client, command, input, timeout, nil)
}

func (p *protocol) execute(client *ssh.Client, command, input string, timeout time.Duration, console *deployWriter) (string, error) {
	session, e := client.NewSession()
	if e != nil {
		return "", e
	}
	defer session.Close()
	stdin, e := session.StdinPipe()
	if e != nil {
		return "", e
	}
	var output *bytes.Buffer
	var writer io.Writer
	if console != nil {
		output = console.buffer
		writer = console
	} else {
		output = &bytes.Buffer{}
		writer = &limitedBuffer{buffer: output}
	}
	session.Stdout = writer
	session.Stderr = writer
	if e = session.Start(command); e != nil {
		return "", e
	}
	go func() {
		_, _ = io.WriteString(stdin, input)
		_ = stdin.Close()
	}()
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case e = <-done:
	case <-time.After(timeout):
		_ = session.Close()
		e = fmt.Errorf("Превышено время выполнения команды на VPS")
	case <-p.ctx.Done():
		_ = session.Close()
		e = p.ctx.Err()
	}
	if console != nil {
		console.flush()
		console.mu.Lock()
		defer console.mu.Unlock()
	} else {
		writer.(*limitedBuffer).mu.Lock()
		defer writer.(*limitedBuffer).mu.Unlock()
	}
	return output.String(), e
}

// limitedBuffer keeps a quiet command's output without letting a server fill memory.
type limitedBuffer struct {
	mu     sync.Mutex
	buffer *bytes.Buffer
}

func (w *limitedBuffer) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buffer.Len() < 8*1024*1024 {
		w.buffer.Write(b)
	}
	return len(b), nil
}

// asRoot runs a command as root: directly for root, through sudo (password on stdin) otherwise.
func asRoot(command string) string {
	return "if [ \"$(id -u)\" = 0 ]; then bash -c " + quote(command) + "; else sudo -S -p '' bash -c " + quote(command) + "; fi"
}

type deployWriter struct {
	p       *protocol
	buffer  *bytes.Buffer
	mu      sync.Mutex
	pending string
	kind    string
}

func (w *deployWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buffer.Len() < 2*1024*1024 {
		w.buffer.Write(b)
	}
	w.pending += string(b)
	for {
		at := strings.IndexByte(w.pending, '\n')
		if at < 0 {
			break
		}
		line := w.pending[:at+1]
		w.p.emit("log", line, nil)
		// The panel installer names its phases with "==> ".
		if step, ok := strings.CutPrefix(strings.TrimSpace(line), "==> "); ok {
			w.p.emit("progress", step, nil)
		}
		parts := strings.SplitN(strings.TrimSpace(line), "|", 3)
		prefix := "WDTT_PROGRESS"
		if w.kind == "csqtt" {
			prefix = "CSQTT_PROGRESS"
		} else if w.kind == "mrtt" {
			prefix = "MRTT_PROGRESS"
		}
		if len(parts) == 3 && parts[0] == prefix {
			if value, e := strconv.ParseFloat(parts[1], 64); e == nil && !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 1 {
				w.p.emit("progress", parts[2], int(value*99))
			}
		}
		w.pending = w.pending[at+1:]
	}
	if len(w.pending) > 1024*1024 {
		w.pending = ""
		w.p.emit("log", "[Слишком длинная строка установщика]\n", nil)
	}
	return len(b), nil
}
func (w *deployWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending != "" {
		w.p.emit("log", w.pending, nil)
		w.pending = ""
	}
}

// deploymentLink is the link the original apps give for a deployed server. qWDTT:
// the admin tab's qwdtt://config (name, peer, hashes, workers=18, port=9000, pass;
// no tunnel mode, so the client's default WG applies). CSQTT: the web panel's
// csqtt://connect?v=2, with the version installed here: a link that names none
// takes the client's own import default. Neither names a device: the server is bound to this
// computer's device ID, the one new profiles take.
func deploymentLink(s map[string]string) string {
	if s["kind"] == "qwdtt" {
		name := s["name"]
		if name == "" {
			// Not the password, as the original does: the name is shown in the list.
			name = "qWDTT " + s["host"]
		}
		ports := ""
		if s["rawPort"] != "" {
			ports += "&raw=" + url.QueryEscape(s["rawPort"])
		}
		if s["directPort"] != "" {
			ports += "&direct=" + url.QueryEscape(s["directPort"])
		}
		// URLEncoder.encode of the original app.
		return "qwdtt://config?name=" + url.QueryEscape(name) +
			"&peer=" + url.QueryEscape(net.JoinHostPort(s["host"], s["peerPort"])) +
			ports +
			"&hashes=&workers=18&port=9000&pass=" + url.QueryEscape(s["password"])
	}
	return "csqtt://connect?v=2&host=" + encodeURIComponent(s["host"]) +
		"&peer=" + encodeURIComponent(s["peerPort"]) + "&password=" + encodeURIComponent(s["password"]) +
		"&csqtt_version=2.5.0"
}

// encodeURIComponent of the CSQTT web panel.
func encodeURIComponent(value string) string {
	var b strings.Builder
	for _, c := range []byte(value) {
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
