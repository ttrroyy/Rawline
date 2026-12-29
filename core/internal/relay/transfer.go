package relay

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/zalando/go-keyring"
	"golang.org/x/crypto/pbkdf2"
)

const (
	transferPrefix     = "rawline-acc://v1/"
	transferMagic      = "RWA1"
	transferAAD        = "rawline-acc-v1"
	transferIterations = 100000
	transferMaxBytes   = 256 * 1024
)

type transferBundle struct {
	Version  int               `json:"v"`
	Accounts []transferAccount `json:"accounts"`
}

type transferCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	HTTPOnly bool   `json:"http_only,omitempty"`
}

type transferAccount struct {
	Provider  string            `json:"provider"`
	Token     string            `json:"token,omitempty"`
	LongToken string            `json:"long_token,omitempty"`
	Expires   int64             `json:"expires,omitempty"`
	User      string            `json:"user,omitempty"`
	Name      string            `json:"name,omitempty"`
	DeviceID  string            `json:"device_id,omitempty"`
	UserAgent string            `json:"user_agent,omitempty"`
	Cookies   []transferCookie  `json:"cookies,omitempty"`
	Group     string            `json:"group,omitempty"`
	MaxUA     map[string]string `json:"max_ua,omitempty"`
}

func essentialVKCookie(name string) bool {
	switch name {
	case "remixsid", "remixnsid", "remixdsid", "remixstid", "remixstlid", "remixlang", "remixdmgr", "remixuac":
		return true
	}
	return false
}

func encryptTransferBundle(bundle transferBundle, password string) (string, error) {
	if len(password) < 4 {
		return "", fmt.Errorf("Пароль должен содержать не менее 4 символов")
	}
	rawJSON, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	var gzBuf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := gz.Write(rawJSON); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	key := pbkdf2.Key([]byte(password), salt, transferIterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, gzBuf.Bytes(), []byte(transferAAD))
	out := make([]byte, 0, len(transferMagic)+len(salt)+len(nonce)+len(sealed))
	out = append(out, transferMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return transferPrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

func decryptTransferBundle(payload, password string) (transferBundle, error) {
	var bundle transferBundle
	trimmed := strings.TrimSpace(payload)
	if !strings.HasPrefix(trimmed, transferPrefix) {
		return bundle, fmt.Errorf("Некорректный формат файла или QR-кода привязки")
	}
	encoded := strings.TrimPrefix(trimmed, transferPrefix)
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		data, err = base64.URLEncoding.DecodeString(encoded)
	}
	if err != nil || len(data) < 4+16+12+16 || string(data[:4]) != transferMagic {
		return bundle, fmt.Errorf("Повреждённый пакет привязки")
	}
	salt := data[4:20]
	nonce := data[20:32]
	ciphertext := data[32:]
	key := pbkdf2.Key([]byte(password), salt, transferIterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return bundle, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return bundle, err
	}
	plainGZ, err := gcm.Open(nil, nonce, ciphertext, []byte(transferAAD))
	if err != nil {
		return bundle, fmt.Errorf("Неверный пароль или повреждённые данные")
	}
	gz, err := gzip.NewReader(bytes.NewReader(plainGZ))
	if err != nil {
		return bundle, fmt.Errorf("Повреждённые сжатые данные")
	}
	defer gz.Close()
	rawJSON, err := io.ReadAll(io.LimitReader(gz, transferMaxBytes))
	if err != nil {
		return bundle, fmt.Errorf("Не удалось распаковать данные")
	}
	if err := json.Unmarshal(rawJSON, &bundle); err != nil || bundle.Version != 1 || len(bundle.Accounts) == 0 {
		return bundle, fmt.Errorf("Неподдерживаемая версия пакета привязки")
	}
	return bundle, nil
}

func collectTransferSlot(slot string) (transferAccount, bool, error) {
	if strings.HasPrefix(slot, "max") {
		prev := maxKey
		maxKey = slot
		defer func() { maxKey = prev }()
		a, err := readMaxAccount()
		if err != nil || a.Token == "" || a.Group == "" {
			return transferAccount{}, false, nil
		}
		return transferAccount{
			Provider: "max",
			Token:    a.Token,
			Group:    a.Group,
			DeviceID: a.DeviceID,
			MaxUA:    a.UserAgent,
		}, true, nil
	}
	prev := accountKey
	accountKey = slot
	defer func() { accountKey = prev }()
	a, err := readAccount()
	if err != nil || !vkLinked(a) {
		return transferAccount{}, false, nil
	}
	var cookies []transferCookie
	for _, c := range a.Cookies {
		if essentialVKCookie(c.Name) {
			cookies = append(cookies, transferCookie{
				Name:     c.Name,
				Value:    c.Value,
				Domain:   c.Domain,
				Path:     c.Path,
				Secure:   c.Secure,
				HTTPOnly: c.HTTPOnly,
			})
		}
	}
	return transferAccount{
		Provider:  "vk",
		Token:     a.Token,
		LongToken: a.LongToken,
		Expires:   a.Expires,
		User:      a.User,
		Name:      a.Name,
		DeviceID:  a.DeviceID,
		UserAgent: a.UserAgent,
		Cookies:   cookies,
	}, true, nil
}

func exportAccountsTransfer(slot, password string) (map[string]any, error) {
	var accounts []transferAccount
	if slot != "" {
		acc, ok, err := collectTransferSlot(slot)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("Выбранный аккаунт не привязан")
		}
		accounts = append(accounts, acc)
	} else {
		for _, provider := range []string{"account", "max"} {
			for i := 1; i <= 9; i++ {
				s := provider
				if i > 1 {
					s = fmt.Sprintf("%s-%d", provider, i)
				}
				if acc, ok, _ := collectTransferSlot(s); ok {
					accounts = append(accounts, acc)
				}
			}
		}
	}
	if len(accounts) == 0 {
		return nil, fmt.Errorf("Нет привязанных аккаунтов для экспорта")
	}
	payload, err := encryptTransferBundle(transferBundle{Version: 1, Accounts: accounts}, password)
	if err != nil {
		return nil, err
	}
	return map[string]any{"payload": payload, "count": len(accounts)}, nil
}

func findImportSlot(provider, matchID string) (string, error) {
	prefix := "account"
	if provider == "max" {
		prefix = "max"
	}
	firstFree := ""
	for i := 1; i <= 9; i++ {
		slot := prefix
		if i > 1 {
			slot = fmt.Sprintf("%s-%d", prefix, i)
		}
		raw, err := secureGet(slot)
		if errors.Is(err, keyring.ErrNotFound) || (err == nil && raw == "") {
			if firstFree == "" {
				firstFree = slot
			}
			continue
		}
		if err != nil {
			continue
		}
		if provider == "max" {
			var m maxAccount
			if json.Unmarshal([]byte(raw), &m) == nil && matchID != "" && m.Group == matchID {
				return slot, nil
			}
		} else {
			var a account
			if json.Unmarshal([]byte(raw), &a) == nil && matchID != "" && a.User == matchID {
				return slot, nil
			}
		}
	}
	if firstFree == "" {
		return "", fmt.Errorf("Нет свободного слота для аккаунта %s (максимум 9)", strings.ToUpper(provider))
	}
	return firstFree, nil
}

func importAccountsTransfer(payload, password string) (map[string]any, error) {
	bundle, err := decryptTransferBundle(payload, password)
	if err != nil {
		return nil, err
	}
	var slots []string
	for _, acc := range bundle.Accounts {
		switch acc.Provider {
		case "vk":
			if acc.Token == "" && acc.LongToken == "" && len(acc.Cookies) == 0 {
				continue
			}
			slot, err := findImportSlot("vk", acc.User)
			if err != nil {
				return nil, err
			}
			var cookies []browserCookie
			for _, c := range acc.Cookies {
				cookies = append(cookies, browserCookie{
					Name:     c.Name,
					Value:    c.Value,
					Domain:   c.Domain,
					Path:     c.Path,
					Secure:   c.Secure,
					HTTPOnly: c.HTTPOnly,
				})
			}
			prev := accountKey
			accountKey = slot
			a := account{
				Token:     acc.Token,
				LongToken: acc.LongToken,
				Expires:   acc.Expires,
				User:      acc.User,
				Name:      acc.Name,
				DeviceID:  acc.DeviceID,
				UserAgent: acc.UserAgent,
				Cookies:   cookies,
			}
			if a.DeviceID == "" {
				a.DeviceID = newDeviceID()
			}
			saveErr := saveAccount(a)
			accountKey = prev
			if saveErr != nil {
				return nil, saveErr
			}
			slots = append(slots, slot)
		case "max":
			if acc.Token == "" || acc.Group == "" {
				continue
			}
			slot, err := findImportSlot("max", acc.Group)
			if err != nil {
				return nil, err
			}
			prev := maxKey
			maxKey = slot
			m := maxAccount{
				Token:     acc.Token,
				Group:     acc.Group,
				DeviceID:  acc.DeviceID,
				UserAgent: acc.MaxUA,
			}
			raw, mErr := json.Marshal(m)
			var saveErr error
			if mErr == nil {
				saveErr = secureSet(slot, string(raw))
			} else {
				saveErr = mErr
			}
			maxKey = prev
			if saveErr != nil {
				return nil, saveErr
			}
			slots = append(slots, slot)
		}
	}
	if len(slots) == 0 {
		return nil, fmt.Errorf("В пакете не найдено ни одного корректного аккаунта")
	}
	return map[string]any{"imported": len(slots), "slots": slots}, nil
}
