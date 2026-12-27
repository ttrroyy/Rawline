package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// qwdttAdminPaths are the admin API calls of the original qWDTT app's AdminApiClient.
var qwdttAdminPaths = map[string]bool{
	"/admin/passwords": true, "/admin/passwords/update": true, "/admin/passwords/activate": true,
	"/admin/passwords/deactivate": true, "/admin/passwords/unbind-device": true, "/admin/passwords/delete": true,
}

func mrttProxyPath(path string) bool {
	return path == "/admin/local-proxy" || path == "/admin/local-proxy/activate" || path == "/admin/local-proxy/delete"
}

type qwdttAdminCall struct {
	Data map[string]any    `json:"data"`
	Path string            `json:"path"`
	Form map[string]string `json:"form"`
}

// qwdttAdminClient speaks HTTPS to the admin port with the certificate pinned to the
// fingerprint the installer printed (sha256/<base64 of the DER certificate>).
func qwdttAdminClient(pin string, dial func(ctx context.Context, network, address string) (net.Conn, error)) (*http.Client, error) {
	if !strings.HasPrefix(pin, "sha256/") {
		return nil, errors.New("Отпечаток админ-панели не сохранён. Обновите сервер.")
	}
	expected, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pin, "sha256/"))
	if err != nil || len(expected) != sha256.Size {
		return nil, errors.New("Отпечаток админ-панели не сохранён. Обновите сервер.")
	}
	verify := func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("Сервер не прислал сертификат")
		}
		actual := sha256.Sum256(raw[0])
		if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
			return errors.New("Сертификат сервера не совпадает с сохранённым")
		}
		return nil
	}
	// The pin replaces the CA and host name checks, as in the original app.
	if dial == nil {
		dial = (&net.Dialer{Timeout: 8 * time.Second}).DialContext
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: verify, MinVersion: tls.VersionTLS12},
		Proxy: nil, DialContext: dial, TLSHandshakeTimeout: 8 * time.Second}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}, nil
}

func (p *protocol) qwdttAdmin(s map[string]string, raw string) (any, error) {
	var call qwdttAdminCall
	if json.Unmarshal([]byte(raw), &call) != nil {
		return nil, errors.New("Некорректный запрос к серверу")
	}
	if s["kind"] == "mrtt" && mrttProxyPath(call.Path) && call.Form == nil && (call.Path == "/admin/local-proxy" || call.Data != nil) {
		return p.adminRequest(s, call, call.Data)
	}
	if call.Data != nil || (!qwdttAdminPaths[call.Path] &&
		!(call.Path == "/admin/subscriptions" && s["kind"] == "mrtt" && call.Form == nil)) {
		return nil, errors.New("Некорректный запрос к серверу")
	}
	return p.adminRequest(s, call, nil)
}

// adminConnect opens the admin API of a deployed server: its client, base address and the function that closes both.
func (p *protocol) adminConnect(s map[string]string) (*http.Client, string, func(), error) {
	if s["adminToken"] == "" || !addressPattern.MatchString(s["host"]) {
		return nil, "", nil, errors.New("Доступно после установки сервера из приложения")
	}
	adminPort, err := port(s, "adminPort")
	if err != nil {
		return nil, "", nil, err
	}
	var dial func(ctx context.Context, network, address string) (net.Conn, error)
	closeTunnel := func() {}
	if s["kind"] == "mrtt" {
		// MRTT's API port is often filtered on the way to the VPS: the call goes through SSH to its loopback, still pinned.
		tunnel, err := p.dial(s, false)
		if err != nil {
			return nil, "", nil, err
		}
		closeTunnel = func() { tunnel.Close() }
		dial = func(context.Context, string, string) (net.Conn, error) {
			return tunnel.Dial("tcp", net.JoinHostPort("127.0.0.1", adminPort))
		}
	}
	client, err := qwdttAdminClient(s["adminPin"], dial)
	if err != nil {
		closeTunnel()
		return nil, "", nil, err
	}
	return client, "https://" + net.JoinHostPort(strings.Trim(s["host"], "[]"), adminPort), func() {
		client.CloseIdleConnections()
		closeTunnel()
	}, nil
}

func (p *protocol) adminRequest(s map[string]string, call qwdttAdminCall, data map[string]any) (any, error) {
	client, base, closeClient, err := p.adminConnect(s)
	if err != nil {
		return nil, err
	}
	defer closeClient()
	address := base + call.Path
	var request *http.Request
	if data != nil {
		if s["kind"] != "mrtt" || (call.Path != "/admin/subscriptions" && !mrttProxyPath(call.Path)) {
			return nil, errors.New("Некорректный запрос")
		}
		encoded, e := json.Marshal(data)
		if e != nil {
			return nil, e
		}
		request, err = http.NewRequestWithContext(p.ctx, http.MethodPost, address, bytes.NewReader(encoded))
		if err == nil {
			request.Header.Set("Content-Type", "application/json")
		}
	} else if call.Form == nil {
		request, err = http.NewRequestWithContext(p.ctx, http.MethodGet, address, nil)
	} else {
		form := url.Values{}
		for key, value := range call.Form {
			form.Set(key, value)
		}
		request, err = http.NewRequestWithContext(p.ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
		if request != nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+s["adminToken"])
	response, err := client.Do(request)
	if err != nil {
		if p.ctx.Err() != nil {
			return nil, p.ctx.Err()
		}
		if strings.Contains(err.Error(), "Сертификат") {
			return nil, errors.New("Сертификат сервера не совпадает с сохранённым")
		}
		return nil, errors.New("Сервер не отвечает: проверьте адрес и порт админ-панели")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	var value map[string]any
	if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &value) != nil {
		return nil, fmt.Errorf("Сервер вернул не JSON (HTTP %d)", response.StatusCode)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		if message, _ := value["error"].(string); message != "" {
			return nil, errors.New(message)
		}
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	if value == nil {
		value = map[string]any{}
	}
	if call.Path == "/admin/subscriptions" {
		// Admission tokens and source passwords are only used by the issuing server.
		rows, _ := value["subscriptions"].([]any)
		for _, row := range rows {
			sub, _ := row.(map[string]any)
			delete(sub, "admission")
			members, _ := sub["members"].([]any)
			for _, item := range members {
				member, _ := item.(map[string]any)
				delete(member, "source")
			}
		}
	}
	return value, nil
}

type wdttPlusAdminCall struct {
	Args    []string `json:"args"`
	Timeout int      `json:"timeout"`
}

// wdttPlusAdminCommand is the server's admin entry point; the request comes on stdin.
const wdttPlusAdminCommand = "/usr/local/bin/wdtt-server admin --config-dir /etc/wdtt --request-stdin"

// wdttPlusAdminInput is sudo's password (only for a non-root login) then the request line.
func wdttPlusAdminInput(s map[string]string, args []string) string {
	request, _ := json.Marshal(map[string]any{"main_password": s["password"], "args": args})
	input := ""
	if s["user"] != "root" {
		password := s["sudoPassword"]
		if password == "" {
			password = s["sshPassword"]
		}
		input = password + "\n" + wdttPlusAdminMark + "\n"
	}
	return input + string(request) + "\n"
}

const wdttPlusAdminMark = "__WDTT_REQUEST__"

// wdttPlusAdminScript drops the password line when sudo did not ask for it, as mrttRoot does.
func wdttPlusAdminScript(s map[string]string) string {
	if s["user"] == "root" {
		return wdttPlusAdminCommand
	}
	return "bash -c " + quote(`IFS= read -r line || exit 97
if [[ $line != `+wdttPlusAdminMark+` ]]; then IFS= read -r line || exit 97; fi
[[ $line == `+wdttPlusAdminMark+` ]] || exit 97
exec `+wdttPlusAdminCommand)
}

// wdttPlusAdminAnswer reads the server's last JSON line and its verdict.
func wdttPlusAdminAnswer(output string) (map[string]any, error) {
	lines := strings.Split(output, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			continue
		}
		var value map[string]any
		if json.Unmarshal([]byte(line), &value) != nil {
			continue
		}
		if ok, _ := value["ok"].(bool); !ok {
			message, _ := value["message"].(string)
			if message == "" {
				message = line
			}
			return nil, errors.New(wdttPlusFriendly(message))
		}
		return value, nil
	}
	if strings.TrimSpace(output) == "" {
		output = "сервер не вернул ответ"
	}
	return nil, errors.New(wdttPlusFriendly(output))
}

func wdttPlusFriendly(raw string) string {
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "no_passwords_json"):
		return "На сервере не найдена база WDTT Plus. Сначала выполните деплой."
	case strings.Contains(lower, "admin_socket_unavailable"):
		return "Сервер не поддерживает управление без перезапуска. Обновите сервер."
	case strings.Contains(lower, "main_password") || strings.Contains(lower, "unauthorized"):
		return "Главный пароль не подходит к серверу."
	}
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if len([]rune(last)) > 300 {
		last = string([]rune(last)[:300])
	}
	return last
}

func (p *protocol) wdttPlusAdmin(s map[string]string, raw string) (any, error) {
	var call wdttPlusAdminCall
	if json.Unmarshal([]byte(raw), &call) != nil || len(call.Args) == 0 {
		return nil, errors.New("Некорректный запрос к серверу")
	}
	if s["password"] == "" {
		return nil, errors.New("Доступно после установки сервера из приложения")
	}
	timeout := 45 * time.Second
	if call.Timeout > 0 && call.Timeout <= 600 {
		timeout = time.Duration(call.Timeout) * time.Second
	}
	if strings.ContainsAny(s["sudoPassword"]+s["sshPassword"], "\r\n\x00") {
		return nil, errors.New("Проверьте пароль sudo")
	}
	client, err := p.dial(s, false)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	output, err := p.runInput(client, asRootStdin(wdttPlusAdminScript(s))+" 2>&1", wdttPlusAdminInput(s, call.Args), timeout)
	if p.ctx.Err() != nil {
		return nil, p.ctx.Err()
	}
	answer, answerErr := wdttPlusAdminAnswer(output)
	if answerErr != nil && err != nil && strings.TrimSpace(output) == "" {
		return nil, err
	}
	return answer, answerErr
}

// asRootStdin runs a command that reads stdin as root; for a non-root login sudo takes the
// first stdin line as its password.
func asRootStdin(command string) string {
	return "if [ \"$(id -u)\" = 0 ]; then " + command + "; else sudo -S -p '' " + command + "; fi"
}
