package rpc

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// transportFailure keeps the reason a helper gives for failing to start, so the user
// sees it instead of a bare timeout or "exited". It is fed for every transport,
// FreeTurn and SSTP included, and is not a watchdog: it never restarts anything.
// Only fixed texts reach the user; the helper's own wording stays in the log.
type transportFailure struct {
	mu        sync.Mutex
	final     string
	temporary string
	// permanent: the server refused this account (password, expiry, device, access, protocol):
	// starting the helper again cannot help, unlike a local failure or a storage hiccup.
	permanent bool
	finalSeen chan struct{}
}

// transportRefusal is a helper's own refusal. A permanent one ends reconnecting.
type transportRefusal struct {
	reason    string
	permanent bool
}

func (e *transportRefusal) Error() string { return e.reason }

// permanentRefusal tells a server's verdict on the account from a failure the next launch may pass:
// a local port, a storage error on the server, a TLS or relay error.
func permanentRefusal(line string) bool {
	if m := rejectionCode.FindStringSubmatch(line); m != nil {
		return m[1] != "server_storage"
	}
	return strings.Contains(line, "FATAL_AUTH:") || strings.Contains(line, "FATAL_PROTOCOL:") ||
		strings.Contains(line, "Пароль CSQTT привязан к другому устройству") ||
		strings.Contains(line, "Сервер отказал в авторизации CSQTT") ||
		strings.Contains(line, "Клиент и сервер CSQTT несовместимы") ||
		strings.Contains(line, "SSTP_AUTH_FAILED") || aivpnRefused.MatchString(line)
}

func newTransportFailure() *transportFailure {
	return &transportFailure{finalSeen: make(chan struct{})}
}

const deviceBoundElsewhere = "Пароль уже привязан к другому устройству. Для этого устройства или клиента создайте на сервере отдельный доступ или сбросьте привязку"

// rejectionMessage names a server's public refusal code (WDTT Plus SERVER_REJECTED_V1, DENIED:<code>).
func rejectionMessage(code string) string {
	switch code {
	case "wrong_password":
		return "Сервер отклонил пароль подключения. Проверьте пароль в профиле"
	case "expired":
		return "Срок действия пароля истёк. Продлите доступ на сервере"
	case "device_mismatch":
		return deviceBoundElsewhere
	case "deactivated":
		return "Доступ отключён на сервере"
	case "server_storage":
		return "Сервер не смог сохранить привязку устройства. Повторите позже или проверьте сервер"
	case "protocol":
		return "Клиент и сервер несовместимы по версии протокола. Обновите сервер или клиент"
	default:
		return "Сервер отказал в доступе"
	}
}

var rejectionCode = regexp.MustCompile(`(?:SERVER_REJECTED_V1\||DENIED:)([a-z_]+)`)

// The AIVPN client writes this and stops for good; a key switched off for a while is asked again and has no such line.
var aivpnRefused = regexp.MustCompile(`Handshake rejected by server: (.*) — not retrying`)

func aivpnRefusal(reason string) string {
	switch reason {
	case "one-time key already used":
		return "Одноразовый ключ AIVPN уже использован. Получите новый ключ на сервере"
	case "client expired":
		return "Срок действия ключа AIVPN истёк. Продлите доступ на сервере"
	case "access revoked":
		return "Доступ по этому ключу AIVPN отозван на сервере"
	case "mTLS certificate rejected":
		return "Сервер AIVPN не принял сертификат устройства"
	}
	return "Сервер AIVPN отказал в доступе"
}

// olcRTCFailures are the fixed words the olcRTC helper ends with, as the user reads them.
var olcRTCFailures = map[string]string{
	"key":         "Ключ olcRTC не подходит к серверу. Возьмите у владельца сервера новую ссылку",
	"protocol":    "Версии olcRTC у клиента и сервера несовместимы. Обновите сервер olcRTC",
	"server-key":  "В комнате отвечает другой сервер olcRTC: его ключ не совпал с ключом из ссылки",
	"guests":      "Контур.Толк не пускает гостей в эту комнату. Разрешите вход без регистрации или возьмите другую комнату",
	"room":        "Контур.Толк не знает такой комнаты. Проверьте ссылку",
	"no-server":   "В комнате olcRTC нет сервера. Проверьте, что он запущен и вошёл в эту же комнату",
	"silent":      "Сервер olcRTC в комнате есть, но не отвечает. Перезапустите или обновите его",
	"certificate": "Сертификат сервиса olcRTC не прошёл проверку. Проверьте дату на устройстве и не подменяет ли сеть сертификаты",
	"unreachable": "Контур.Толк не отвечает из этой сети",
}

var olcRTCFailed = regexp.MustCompile(`^(FATAL_OLCRTC|OLCRTC_FAILED): ([a-z-]+)$`)

// The FreeTurn client prints only these fixed sentences.
var freeTurnFailures = map[string]bool{
	"Cannot read FreeTurn launch configuration":   true,
	"Invalid FreeTurn relay configuration":        true,
	"Cannot load FreeTurn client ID":              true,
	"Cannot initialize FreeTurn WireGuard tunnel": true,
	"Cannot open FreeTurn local SOCKS listener":   true,
	"Cannot initialize FreeTurn relay session":    true,
	"FreeTurn relay session ended with an error":  true,
}

func boundElsewhere(line string) bool {
	return strings.Contains(line, "привязан к другому устройству") || strings.Contains(line, "уже привязан")
}

// transportFailureReason picks the helper's own explanation out of a log line. A final
// reason (a server refusal) ends the wait at once; a temporary one (MRTT could not get
// TURN credentials this round) only explains a later failure and is dropped on progress.
func transportFailureReason(line string) (reason string, final bool) {
	switch {
	case strings.Contains(line, "FATAL_AUTH:") && boundElsewhere(line),
		strings.Contains(line, "Пароль CSQTT привязан к другому устройству"):
		return deviceBoundElsewhere, true
	case rejectionCode.MatchString(line):
		return rejectionMessage(rejectionCode.FindStringSubmatch(line)[1]), true
	case strings.Contains(line, "Клиент и сервер CSQTT несовместимы"), strings.Contains(line, "FATAL_PROTOCOL:"):
		return rejectionMessage("protocol"), true
	case strings.Contains(line, "Сервер отказал в авторизации CSQTT"):
		return "Сервер отклонил авторизацию: проверьте пароль, срок доступа и привязку устройства", true
	case strings.Contains(line, "FATAL_AUTH:"):
		text := strings.ToLower(line[strings.Index(line, "FATAL_AUTH:")+len("FATAL_AUTH:"):])
		switch {
		case strings.TrimSpace(text) == "":
			return "", false
		case strings.Contains(text, "срок действия пароля истёк"):
			return rejectionMessage("expired"), true
		case strings.Contains(text, "неверный пароль"):
			return rejectionMessage("wrong_password"), true
		}
		return "Сервер отклонил авторизацию: проверьте пароль, срок доступа и привязку устройства", true
	case strings.Contains(line, "FATAL_FREETURN:"):
		text := strings.TrimSpace(line[strings.Index(line, "FATAL_FREETURN:")+len("FATAL_FREETURN:"):])
		if freeTurnFailures[text] {
			return "Ошибка FreeTurn: " + text, true
		}
		return "Ошибка FreeTurn. Подробности в журнале", true
	case olcRTCFailed.MatchString(strings.TrimSpace(line)):
		m := olcRTCFailed.FindStringSubmatch(strings.TrimSpace(line))
		return olcRTCFailures[m[2]], m[1] == "FATAL_OLCRTC" && olcRTCFailures[m[2]] != ""
	case aivpnRefused.MatchString(line):
		return aivpnRefusal(aivpnRefused.FindStringSubmatch(line)[1]), true
	case strings.Contains(line, "SSTP_AUTH_FAILED"):
		return "Сервер SSTP отклонил авторизацию: проверьте имя пользователя и пароль", true
	case strings.Contains(line, "SSTP_TLS_FAILED"):
		return "Ошибка TLS SSTP: проверьте сертификат сервера и SNI", true
	case strings.Contains(line, "FATAL_SSTP:"):
		if strings.Contains(line, "server did not provide DNS") {
			return "Сервер SSTP не выдал DNS: отключите DNS сервера VPN или укажите DNS вручную", true
		}
		return "Ошибка SSTP. Подробности в журнале", true
	case strings.Contains(line, "Ошибка кредов:"):
		text := strings.TrimSpace(line[strings.Index(line, "Ошибка кредов:")+len("Ошибка кредов:"):])
		switch {
		case text == "":
			return "", false
		case strings.Contains(text, "getCallToken"):
			return "Не удалось получить TURN-доступ: VPS не получил токен звонка VK", false
		case strings.Contains(text, "MDTT"):
			return "Не удалось получить TURN-доступ: сервер не выдал TURN через MDTT", false
		}
		return "Не удалось получить TURN-доступ. Подробности в журнале", false
	}
	return "", false
}

// transportProgress is a line that shows the helper got past the failure it reported earlier.
func transportProgress(line string) bool {
	if m := activeWorkers.FindStringSubmatch(line); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			return true
		}
	}
	return strings.Contains(line, "[READY]") || strings.Contains(line, "Креды OK") ||
		strings.Contains(line, "SOCKS ready") || strings.Contains(line, "SOCKS bridge ready") || strings.Contains(line, "[CSQTT diagnostic] READY")
}

func (f *transportFailure) accept(line string) {
	reason, final := transportFailureReason(line)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case reason != "" && final:
		if f.final == "" {
			f.final = reason
			f.permanent = permanentRefusal(line)
			close(f.finalSeen)
		}
	case reason != "":
		f.temporary = reason
	case transportProgress(line):
		f.temporary = ""
	}
}

// reason is the final refusal if there was one, else the temporary failure still standing.
func (f *transportFailure) reason() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.final != "" {
		return f.final
	}
	return f.temporary
}

// refused is closed once the helper reports a refusal it will not get past.
func (f *transportFailure) refused() <-chan struct{} { return f.finalSeen }

// refusal is the helper's final refusal, nil before one.
func (f *transportFailure) refusal() *transportRefusal {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.final == "" {
		return nil
	}
	return &transportRefusal{reason: f.final, permanent: f.permanent}
}
