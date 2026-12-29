package relay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// MRTT's own server release: deploy.sh, the server and MDTT for each architecture.
const (
	mrttServerBundle       = "https://github.com/ttrroyy/MRTT/releases/download/v2.8/mrtt_server-v2.8.tar.gz"
	mrttServerBundleSHA256 = "72a5f39863a9b003708c3979d7f43cb050065d61ba6349a1b4ab780bdd463e26"
	mrttBundleDir          = "mrtt-server-v2.8/"
	// The server's own account store, as ProviderSharing.kt of the app calls it.
	mrttAccountCommand = "/usr/local/bin/mrtt-server --provider-accounts-dir /etc/mrtt/max-accounts --provider-key-file /etc/mrtt/max.key"
	mrttBindings       = " --turn-bindings /etc/mrtt/turn-bindings.json"
)

var (
	mrttTunnelPassword = regexp.MustCompile(`^[^|\s\p{Cc}]+$`)
	mrttDomain         = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	mrttAccountID      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// What a server before 2.7 answers to several accounts of one service.
	mrttOneAccount     = regexp.MustCompile(`expected one built-in account per provider|invalid binding request`)
	mrttPinLine        = regexp.MustCompile(`(?m)^MRTT_ADMIN_PIN\|(sha256/[A-Za-z0-9+/=]{44})\s*$`)
	mrttKeyLine        = regexp.MustCompile(`(?m)^MRTT_DNS_KEY\|([0-9a-f]{32})\s*$`)
	mrttDNSError       = regexp.MustCompile(`(?m)^MRTT_DNS_ERROR\|(.*)$`)
)

func validateMRTT(s map[string]string, install bool) error {
	if !addressPattern.MatchString(s["host"]) || strings.Contains(s["host"], ":") || !userPattern.MatchString(s["user"]) {
		return fmt.Errorf("Укажите IP/домен и логин SSH")
	}
	for _, k := range []string{"sshPort", "peerPort", "adminPort"} {
		if _, e := port(s, k); e != nil {
			return e
		}
	}
	if s["manualPorts"] == "true" && s["mrttRawPort"] != "" {
		raw, err := port(s, "mrttRawPort")
		if err != nil {
			return err
		}
		peer, _ := port(s, "peerPort")
		if raw == peer {
			return fmt.Errorf("UDP-порты RAW и MRTT должны различаться")
		}
	}
	if s["peerPort"] == s["adminPort"] || s["peerPort"] == s["sshPort"] || s["adminPort"] == s["sshPort"] {
		return fmt.Errorf("Порты MRTT, API и SSH должны различаться")
	}
	if domain := s["mdttDomain"]; domain != "" && (len(domain) > 120 || !mrttDomain.MatchString(domain)) {
		return fmt.Errorf("Некорректный домен MDTT")
	}
	if s["auth"] == "key" && s["key"] == "" {
		return fmt.Errorf("Загрузите SSH-ключ")
	}
	if s["auth"] != "key" && s["sshPassword"] == "" {
		return fmt.Errorf("Введите пароль SSH")
	}
	if install && len(s["adminToken"]) < 32 {
		return fmt.Errorf("Нет токена API: создайте сервер заново")
	}
	return nil
}

func mrttDeployed(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == "MRTT_DEPLOY_OK" {
			return true
		}
	}
	return false
}

// Why the installer stopped: die() prints "MRTT_DEPLOY_ERROR|reason" after "[✗] reason". MRTT 2.6 then cleans a
// failed first install and logs its own "[✗]" when that fails, so the die line wins over the last "[✗]".
func mrttDeployFailure(output string) string {
	reason, died, cleanupFailed := "", "", false
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "MRTT_DEPLOY_ERROR|"); ok && strings.TrimSpace(after) != "" {
			died = strings.TrimSpace(after)
		}
		if trimmed == "MRTT_DEPLOY_CLEANUP_FAILED" {
			cleanupFailed = true
		}
		if _, after, ok := strings.Cut(line, "[✗]"); ok && strings.TrimSpace(after) != "" {
			reason = strings.TrimSpace(after)
		}
	}
	if died != "" {
		reason = died
	}
	if len(reason) > 360 {
		reason = strings.ToValidUTF8(reason[:360], "")
	}
	if reason == "" {
		reason = "Установщик не подтвердил запуск MRTT"
	}
	if cleanupFailed {
		reason += ". Частичную установку убрать не удалось: проверьте службы mrtt и mdtt на VPS"
	}
	return reason
}

func mrttServerArch(machine string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(machine)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	case "armv7l", "armv7", "armhf":
		return "armv7", nil
	}
	return "", fmt.Errorf("Архитектура VPS %s пока не поддерживается. Поддерживаются: x86_64, aarch64, armv7l", strings.TrimSpace(machine))
}

func (p *protocol) mrttBundle() (map[string][]byte, error) {
	request, e := http.NewRequestWithContext(p.ctx, http.MethodGet, mrttServerBundle, nil)
	if e != nil {
		return nil, e
	}
	response, e := (&http.Client{Timeout: 5 * time.Minute}).Do(request)
	if e != nil {
		return nil, e
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("Загрузка файлов сервера: HTTP %d", response.StatusCode)
	}
	data, e := io.ReadAll(io.LimitReader(response.Body, 200*1024*1024+1))
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != mrttServerBundleSHA256 {
		return nil, fmt.Errorf("SHA-256 файлов сервера не совпадает")
	}
	return mrttUnpack(data)
}

func mrttUnpack(data []byte) (map[string][]byte, error) {
	unpacked, e := gzip.NewReader(bytes.NewReader(data))
	if e != nil {
		return nil, e
	}
	files := map[string][]byte{}
	archive := tar.NewReader(unpacked)
	for {
		header, e := archive.Next()
		if e == io.EOF {
			return files, nil
		}
		if e != nil {
			return nil, e
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		if files[strings.TrimPrefix(header.Name, mrttBundleDir)], e = io.ReadAll(archive); e != nil {
			return nil, e
		}
	}
}

// mrttEnvironment is what DeployTab.kt of the app passes to deploy.sh.
func mrttEnvironment(s map[string]string, dir string) string {
	docker := "0"
	if s["docker"] == "true" {
		docker = "1"
	}
	dns := strings.Trim(s["dns1"]+","+s["dns2"], ",")
	if dns == "" {
		dns = "1.1.1.1,1.0.0.1"
	}
	raw := ""
	if s["manualPorts"] == "true" && s["mrttRawPort"] != "" {
		if n, err := port(s, "mrttRawPort"); err == nil {
			raw = " MRTT_RAW_PORT=" + n
		}
	}
	return "env MRTT_UPLOAD_DIR=" + quote(dir) + " MRTT_DNS_SERVERS=" + quote(dns) + " MRTT_DTLS_PORT=" + s["peerPort"] + raw +
		" MRTT_ADMIN_PORT=" + s["adminPort"] + " MRTT_DOCKER=" + docker + " MRTT_SSH_PORT=" + s["sshPort"] +
		" MRTT_DNS_TUNNEL_DOMAIN=" + quote(s["mdttDomain"])
}

func (p *protocol) deployMRTT(client *ssh.Client, s map[string]string, install bool, machine string) error {
	arch, e := mrttServerArch(machine)
	if install && e != nil {
		return e
	}
	p.emit("progress", "Загрузка файлов сервера", 5)
	bundle, e := p.mrttBundle()
	if e != nil {
		return e
	}
	// A private folder of the SSH user: SFTP writes there without root, deploy.sh reads it as root.
	dir, e := p.run(client, s, "mktemp -d /tmp/mrtt-deploy.XXXXXXXX", 30*time.Second, false)
	dir = strings.TrimSpace(dir)
	if e != nil || !regexp.MustCompile(`^/tmp/mrtt-deploy\.[A-Za-z0-9]{8}$`).MatchString(dir) {
		return fmt.Errorf("Не удалось создать временную папку на VPS")
	}
	defer p.removeUpload(client, s, asRoot("rm -rf "+quote(dir)))
	files, e := sftp.NewClient(client)
	if e != nil {
		return e
	}
	defer files.Close()
	upload := map[string][]byte{"deploy.sh": bundle["deploy.sh"]}
	if install {
		upload["mrtt-server"] = bundle["mrtt-server-linux-"+arch]
		upload["mrtt-admin.token"] = []byte(s["adminToken"])
		if s["mdttDomain"] != "" {
			upload["mdtt-server"] = bundle["mdtt-server-linux-"+arch]
		}
	}
	for name, data := range upload {
		if len(data) == 0 {
			return fmt.Errorf("В релизе MRTT нет файла %s", name)
		}
		if e = uploadFile(files, dir+"/"+name, data); e != nil {
			return e
		}
	}
	if !install {
		p.emit("progress", "Удаление через deploy.sh", 30)
		// deploy.sh and sudo report a failure by the exit code only: the server is not marked removed then.
		if _, e = p.run(client, s, asRoot(mrttEnvironment(s, dir)+" bash "+quote(dir+"/deploy.sh")+" uninstall"), 10*time.Minute, true); e != nil {
			if p.ctx.Err() != nil {
				return p.ctx.Err()
			}
			return fmt.Errorf("Удаление MRTT завершилось с ошибкой. Проверьте журнал и пароль sudo, затем повторите удаление")
		}
		p.emit("config", "", "")
		p.emit("progress", "Готово", 100)
		return nil
	}
	p.emit("progress", "Установка сервера", 15)
	output, e := p.run(client, s, asRoot(mrttEnvironment(s, dir)+" bash "+quote(dir+"/deploy.sh")+" install"), 30*time.Minute, true)
	if e != nil || !mrttDeployed(output) {
		return fmt.Errorf("%s", mrttDeployFailure(output))
	}
	pin := mrttPinLine.FindStringSubmatch(output)
	if len(pin) != 2 {
		return fmt.Errorf("Не получен TLS-отпечаток API")
	}
	p.emit("admin-pin", pin[1], nil)
	key := ""
	if found := mrttKeyLine.FindStringSubmatch(output); len(found) == 2 && s["mdttDomain"] != "" {
		key = found[1]
	} else if failed := mrttDNSError.FindStringSubmatch(output); len(failed) == 2 {
		p.emit("log", "MDTT не установлен: "+strings.TrimSpace(failed[1])+"\n", nil)
	}
	p.emit("mdtt-key", key, nil)
	// MRTT 2.1+ has no owner password: as in the original app the deploy gives the server's API,
	// and configs are made on the server, each with a password the server generates.
	p.emit("log", "Сервер установлен. Создайте конфиг в управлении сервером: пароль выдаёт сервер.\n", nil)
	p.emit("config", "", "")
	p.emit("progress", "Готово", 100)
	return nil
}

// mrttLink is LegacyMrttLink.shareProfile of the app for a config of this server, with
// serverAccessJson: the API pin, its port when not the default, and MDTT when it is set up.
func mrttLink(s map[string]string, password, name, pin, dnsKey, diagKey string) (string, error) {
	if name == "" {
		name = "MRTT " + s["host"]
	}
	if len([]rune(name)) > 100 {
		name = string([]rune(name)[:100])
	}
	fields := []string{"v=2", "name=" + url.QueryEscape(name), "host=" + url.QueryEscape(s["host"]), "peer=" + s["peerPort"],
		"password=" + url.QueryEscape(password), "client=9000", "workers=9"}
	if diagKey != "" {
		fields = append(fields, "dk="+url.QueryEscape(diagKey))
	}
	if pin != "" {
		access := map[string]any{"pin": pin}
		if apiPort, _ := strconv.Atoi(s["adminPort"]); apiPort != 56002 && apiPort > 0 {
			access["bp"] = apiPort
		}
		if s["mdttDomain"] != "" && dnsKey != "" {
			access["dns"], access["dk"] = s["mdttDomain"], dnsKey
			if provider := s["linkProvider"]; provider == "max" || provider == "vk" {
				access["prov"] = provider
			} else {
				access["server_selected"] = false
			}
		}
		raw, _ := json.Marshal(access)
		fields = append(fields, "sa="+url.QueryEscape(string(raw)))
	}
	return mrttEncrypt("connect?" + strings.Join(fields, "&"))
}

// UiUtils.kt of MRTT: nonce (HMAC of the text) || AES-256-GCM ciphertext || tag, key = SHA-256 of the seed.
func mrttEncrypt(plain string) (string, error) {
	key := sha256.Sum256([]byte("mrtt-chiper-key"))
	block, e := aes.NewCipher(key[:])
	if e != nil {
		return "", e
	}
	gcm, e := cipher.NewGCM(block)
	if e != nil {
		return "", e
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(plain))
	nonce := mac.Sum(nil)[:gcm.NonceSize()]
	return "mrtt://" + base64.RawURLEncoding.EncodeToString(gcm.Seal(append([]byte{}, nonce...), nonce, []byte(plain), nil)), nil
}

// providerImportCommand of MaxOwnerDialog.kt: the first account also creates the key and the binding registry.
func mrttImportScript(id string) string {
	return `set -eu
umask 077
test -x /usr/local/bin/mrtt-server
exec 9>/run/lock/mrtt-max-owner
flock -x 9
restart=0
test -f /etc/mrtt/turn-bindings.json && test -d /etc/mrtt/max-accounts || restart=1
install -d -m 0700 /etc/mrtt/max-accounts
if [ ! -e /etc/mrtt/max.key ]; then
    key=$(mktemp /etc/mrtt/.max-key.XXXXXXXX)
    trap 'rm -f -- "$key"' EXIT
    openssl rand -base64 32 > "$key"
    mv -T -- "$key" /etc/mrtt/max.key
fi
` + mrttAccountCommand + ` --provider-import '` + id + `'
if [ ! -e /etc/mrtt/turn-bindings.json ]; then
    registry=$(mktemp /etc/mrtt/.bindings.XXXXXXXX)
    printf '%s\n' '{"grants":{}}' > "$registry"
    mv -T -- "$registry" /etc/mrtt/turn-bindings.json
fi
if [ "$restart" = 1 ]; then systemctl restart mrtt; fi
systemctl is-active --quiet mrtt`
}

// mrttServerAccount is a lab account as the server stores it (provider_accounts.go of MRTT).
// MAX binds the session to the device only; the agent is the desktop web client's.
func mrttServerAccount(turn map[string]any) map[string]any {
	if turn["provider"] == "max" {
		if agent, ok := turn["user_agent"].(map[string]string); ok {
			return map[string]any{"transport": "web", "token": turn["token"], "device_id": turn["device_id"], "group_id": turn["group_id"], "user_agent": agent}
		}
		return map[string]any{"transport": "web", "token": turn["token"], "device_id": turn["device_id"], "group_id": turn["group_id"],
			"user_agent": map[string]string{"deviceType": "WEB", "pushDeviceType": "WEBPUSH", "appVersion": "26.12.1", "deviceName": "Chrome",
				"osVersion": "Windows", "locale": "ru", "deviceLocale": "ru", "timezone": "Europe/Moscow", "screen": "1080x1920 1.0x",
				"headerUserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"}}
	}
	return map[string]any{"transport": "vk", "token": turn["token"], "device_id": turn["device_id"]}
}

// mrttServerID names a lab slot on the server: account-2 → vk-2, max → max.
func mrttServerID(slot string) string {
	if rest, ok := strings.CutPrefix(slot, "account"); ok {
		return "vk" + rest
	}
	return slot
}

// mrttRoot runs a root command that reads a JSON request on stdin; sudo takes its password line first.
//
//go:embed mrtt_outbound.py
var mrttOutboundScript string

func (p *protocol) mrttRoot(client *ssh.Client, s map[string]string, script string, payload []byte) (string, error) {
	input := ""
	if s["user"] != "root" {
		password := s["sudoPassword"]
		if password == "" {
			password = s["sshPassword"]
		}
		if strings.ContainsAny(password, "\r\n\x00") {
			return "", fmt.Errorf("Проверьте пароль sudo")
		}
		input = password + "\n__MRTT_PAYLOAD__\n"
		// With passwordless sudo the first line is still present.
		script = `IFS= read -r line || exit 97
if [[ $line != __MRTT_PAYLOAD__ ]]; then IFS= read -r line || exit 97; fi
[[ $line == __MRTT_PAYLOAD__ ]] || exit 97
` + script
	}
	output, e := p.runInput(client, asRootStdin("bash -c "+quote(script)), input+string(payload), 4*time.Minute)
	if e != nil {
		message := strings.TrimSpace(output)
		if len(message) > 300 {
			message = message[len(message)-300:]
		}
		if message == "" {
			message = "Команда MRTT на VPS завершилась с ошибкой. Обновите сервер."
		}
		return "", fmt.Errorf("%s", message)
	}
	return output, nil
}

func mrttPeer(s map[string]string) string { return net.JoinHostPort(s["host"], s["peerPort"]) }

// mrttAdmin is the app's server account management over SSH; the configs go through the HTTPS API (qwdtt-admin).
func (p *protocol) mrttAdmin(s map[string]string, raw string) (any, error) {
	var request struct {
		Rules []struct {
			Exit      string   `json:"exit"`
			Selectors []string `json:"selectors"`
		} `json:"rules"`
		Action    string   `json:"action"`
		Slot      string   `json:"slot"`
		ID        string   `json:"id"`
		Accounts  []string `json:"accounts"`
		Days      int      `json:"days"`
		Password  string   `json:"password"`
		Passwords []string `json:"passwords"`
		Name      string   `json:"name"`
		DiagKey   string   `json:"diag_key"`
	}
	if e := json.Unmarshal([]byte(raw), &request); e != nil {
		return nil, fmt.Errorf("Некорректный запрос")
	}
	if e := validateMRTT(s, false); e != nil {
		return nil, e
	}
	if request.Action == "subscription-nodes" || request.Action == "subscription-sources" || request.Action == "subscription-new" {
		return p.manageSubscriptions(s, raw)
	}
	if request.Action == "create-exit" {
		var config struct {
			Host string
			Port int
			Kind string
		}
		if json.Unmarshal([]byte(raw), &config) != nil || request.Password == "" || len(request.Password) > 512*1024 || (config.Kind != "mrtt" && config.Kind != "xray") {
			return nil, fmt.Errorf("Проверьте параметры исходящего")
		}
		p.secrets = append(p.secrets, request.Password)
		bundle, e := p.mrttBundle()
		if e != nil {
			return nil, e
		}
		client, e := p.dial(s, false)
		if e != nil {
			return nil, e
		}
		defer client.Close()
		params := map[string]any{"script": string(bundle["cascade-exit.sh"]), "name": request.Name, "host": config.Host, "port": config.Port, "kind": config.Kind, "secret": request.Password}
		var binary []byte
		if config.Kind == "mrtt" {
			machine, e := p.run(client, s, "uname -m", 30*time.Second, false)
			if e != nil {
				return nil, e
			}
			arch, e := mrttServerArch(strings.TrimSpace(machine))
			if e != nil {
				return nil, e
			}
			binary = bundle["cascade-linux-"+arch]
			params["size"] = len(binary)
			params["digest"] = fmt.Sprintf("%x", sha256.Sum256(binary))
		}
		data, _ := json.Marshal(params)
		_, e = p.mrttRoot(client, s, "python3 -c "+quote(mrttOutboundScript), append(append(data, '\n'), binary...))
		if e != nil {
			return nil, e
		}
		return true, nil
	}
	if request.Action == "link" {
		// A config's link: the password of a config made on the server.
		if request.Password == "" || len(request.Password) > 128 || !mrttTunnelPassword.MatchString(request.Password) {
			return nil, fmt.Errorf("Некорректный пароль конфига")
		}
		if len(request.DiagKey) > 512 {
			return nil, fmt.Errorf("Некорректный запрос")
		}
		query, _ := json.Marshal(map[string]any{"action": "binding-list", "passwords": []string{request.Password}})
		reply, err := p.mrttAdmin(s, string(query))
		if err != nil {
			return nil, err
		}
		rows, ok := reply.([]map[string]string)
		if !ok {
			return nil, fmt.Errorf("Не удалось прочитать привязку MRTT")
		}
		config := make(map[string]string, len(s)+1)
		for k, v := range s {
			config[k] = v
		}
		delete(config, "linkProvider")
		if len(rows) > 0 {
			for _, provider := range []string{"vk", "max"} {
				if rows[0][provider] != "" {
					if s["adminPin"] == "" || s["mdttKey"] == "" || s["mdttDomain"] == "" {
						return nil, fmt.Errorf("Проверьте домен и ключ MDTT для привязки аккаунта сервера")
					}
					config["linkProvider"] = provider
					break
				}
			}
		}
		return mrttLink(config, request.Password, request.Name, s["adminPin"], s["mdttKey"], request.DiagKey)
	}
	for _, id := range append(append([]string{}, request.Accounts...), request.ID) {
		if id != "" && !mrttAccountID.MatchString(id) {
			return nil, fmt.Errorf("Некорректный ID аккаунта")
		}
	}
	var payload []byte
	var turn map[string]any
	switch request.Action {
	case "ping-exit":
		target, err := url.Parse(request.Name)
		if err != nil || len(request.Name) > 2048 || target.Hostname() == "" || target.User != nil || target.Fragment != "" || (target.Scheme != "https" && target.Scheme != "http") || !regexp.MustCompile("^[a-f0-9]{8}$").MatchString(request.ID) {
			return nil, fmt.Errorf("Проверьте адрес проверки и идентификатор выхода")
		}
		files, err := p.mrttBundle()
		if err != nil {
			return nil, err
		}
		payload = files["cascade-exit.sh"]
		if len(payload) == 0 {
			return nil, fmt.Errorf("В архиве отсутствует cascade-exit.sh")
		}
	case "routing-save":
		if len(request.Rules) > 64 || strings.TrimSpace(request.Name) == "" || !regexp.MustCompile("^[a-f0-9]{8}$").MatchString(request.ID) {
			return nil, fmt.Errorf("Проверьте название и число правил")
		}
		rules := make([]map[string]any, 0, len(request.Rules))
		numeric := regexp.MustCompile(`^[0-9./-]+$`)
		for _, rule := range request.Rules {
			if len(rule.Selectors) == 0 || len(rule.Selectors) > 64 {
				return nil, fmt.Errorf("В правиле должно быть от 1 до 64 адресов")
			}
			var networks, domains []string
			for _, value := range rule.Selectors {
				if numeric.MatchString(value) {
					networks = append(networks, value)
				} else {
					domains = append(domains, value)
				}
			}
			rules = append(rules, map[string]any{"selectors": rule.Selectors, "exit": rule.Exit, "domains": domains, "networks": networks})
		}
		payload, _ = json.Marshal(map[string]any{"op": "routing-save", "routing": map[string]any{"name": request.Name, "id": request.ID, "rules": rules}})
	case "routes", "config", "routing-config":
		if request.Password == "" || len(request.Password) > 256 || len(request.ID) > 128 {
			return nil, fmt.Errorf("Некорректный запрос маршрутизации")
		}
		p.secrets = append(p.secrets, request.Password)
		if request.Action == "routes" {
			payload, _ = json.Marshal(map[string]any{"op": "get", "passwords": []string{request.Password}})
		} else {
			key := "exit"
			if request.Action == "routing-config" {
				key = "routing_id"
			}
			payload, _ = json.Marshal(map[string]string{"op": request.Action, "password": request.Password, key: request.ID})
		}
	case "accounts", "account-remove":
	case "account-import":
		if !accountSlot.MatchString(request.Slot) {
			return nil, fmt.Errorf("Неизвестный аккаунт")
		}
		defer func() { accountKey, maxKey = "account", "max" }()
		isMax := strings.HasPrefix(request.Slot, "max")
		if isMax {
			maxKey = request.Slot
		} else {
			accountKey = request.Slot
		}
		var e error
		if turn, e = p.accountTurn(isMax); e != nil {
			return nil, e
		}
		payload, _ = json.Marshal(mrttServerAccount(turn))
		p.secrets = append(p.secrets, fmt.Sprint(turn["token"]))
	case "binding-issue":
		if request.Password == "" || len(request.Accounts) > 64 || slices.ContainsFunc(request.Accounts, func(id string) bool { return !mrttAccountID.MatchString(id) }) {
			return nil, fmt.Errorf("Некорректный запрос")
		}
		days := min(max(request.Days, 1), 365)
		payload, _ = json.Marshal(map[string]any{"accounts": append([]string{}, request.Accounts...), "peer": mrttPeer(s), "days": days, "password": request.Password})
	case "binding-list":
		if len(request.Passwords) == 0 || len(request.Passwords) > 1000 {
			return nil, fmt.Errorf("Некорректный запрос")
		}
		payload, _ = json.Marshal(map[string]any{"passwords": request.Passwords})
	default:
		return nil, fmt.Errorf("Некорректный запрос")
	}
	client, e := p.dial(s, false)
	if e != nil {
		return nil, e
	}
	defer client.Close()
	switch request.Action {
	case "ping-exit":
		output, err := p.mrttRoot(client, s, "bash -s -- ping "+quote(request.ID)+" "+quote(request.Name), payload)
		if err != nil {
			return nil, err
		}
		seconds, err := strconv.ParseFloat(strings.TrimSpace(output), 64)
		if err != nil || !(seconds >= 0 && seconds <= 120) {
			return nil, fmt.Errorf("Выход не ответил")
		}
		return int(seconds*1000 + 0.5), nil
	case "routes", "config", "routing-config", "routing-save":
		output, err := p.mrttRoot(client, s, "/usr/local/bin/mrtt-server --exits", payload)
		if err != nil {
			return nil, err
		}
		var result map[string]any
		if json.Unmarshal([]byte(strings.TrimSpace(output)), &result) != nil || result == nil || result["error"] != nil {
			return nil, fmt.Errorf("Не удалось прочитать маршруты. Обновите сервер MRTT до 2.4")
		}
		return result, nil
	case "accounts":
		output, e := p.mrttRoot(client, s, "test -d /etc/mrtt/max-accounts && test -s /etc/mrtt/max.key || { echo '{}'; exit 0; }\n"+mrttAccountCommand+" --provider-list", nil)
		if e != nil {
			return nil, e
		}
		var list map[string]string
		if json.Unmarshal([]byte(strings.TrimSpace(output)), &list) != nil {
			return nil, fmt.Errorf("Сервер не вернул список аккаунтов. Обновите MRTT на VPS.")
		}
		return list, nil
	case "account-import":
		id := mrttServerID(request.Slot)
		if _, e = p.mrttRoot(client, s, mrttImportScript(id), payload); e != nil {
			return nil, e
		}
		return id, nil
	case "account-remove":
		_, e = p.mrttRoot(client, s, mrttAccountCommand+mrttBindings+" --provider-remove '"+request.ID+"'", nil)
		return true, e
	case "binding-issue":
		_, e = p.mrttRoot(client, s, mrttAccountCommand+mrttBindings+" --issue-turn-binding", payload)
		if e != nil && mrttOneAccount.MatchString(e.Error()) {
			return nil, fmt.Errorf("Несколько аккаунтов одного сервиса поддерживает сервер MRTT 2.7 и новее. Обновите сервер.")
		}
		return true, e
	}
	output, e := p.mrttRoot(client, s, "test -s /etc/mrtt/turn-bindings.json || { echo '[]'; exit 0; }\n/usr/local/bin/mrtt-server"+mrttBindings+" --list-turn-bindings", payload)
	if e != nil {
		return nil, e
	}
	var list []map[string]string
	if json.Unmarshal([]byte(strings.TrimSpace(output)), &list) != nil {
		return nil, fmt.Errorf("Сервер не вернул привязки. Обновите MRTT на VPS.")
	}
	return list, nil
}
