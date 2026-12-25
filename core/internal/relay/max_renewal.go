package relay

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// MAX may renew the session at any sign-in of the TURN helper (qwdtt/turn_account.go). The page of web.max.ru keeps
// such a token itself; here the helper leaves it in a file next to the vault, encrypted with the account's RenewKey,
// and the account takes it over before the next use.

const maxRenewalAAD = "rawline-max-session"

func maxRenewalPath(key string) (string, error) {
	path, e := vaultPath(maxKey)
	if e != nil {
		return "", e
	}
	// Named by its key: a helper of an earlier binding never writes over the file of the new one.
	id := sha256.Sum256([]byte(key))
	return filepath.Join(filepath.Dir(path), maxKey+".renewed-"+hex.EncodeToString(id[:8])), nil
}

// dropMaxRenewals removes what helpers left for this slot; the binding is gone or replaced.
func dropMaxRenewals() {
	path, e := vaultPath(maxKey)
	if e != nil {
		return
	}
	files, _ := os.ReadDir(filepath.Dir(path))
	for _, file := range files {
		if strings.HasPrefix(file.Name(), maxKey+".renewed-") {
			_ = os.Remove(filepath.Join(filepath.Dir(path), file.Name()))
		}
	}
}

// adoptRenewed takes over the session a helper renewed, when it continues the one stored here.
func (a *maxAccount) adoptRenewed() bool {
	key, e := base64.StdEncoding.DecodeString(a.RenewKey)
	if e != nil || len(key) != 32 {
		return false
	}
	path, e := maxRenewalPath(a.RenewKey)
	if e != nil {
		return false
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return false
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return false
	}
	box, e := cipher.NewGCM(block)
	if e != nil || len(data) < box.NonceSize() {
		return false
	}
	plain, e := box.Open(nil, data[:box.NonceSize()], data[box.NonceSize():], []byte(maxRenewalAAD))
	if e != nil {
		return false
	}
	var renewed struct {
		Token    string   `json:"token"`
		Replaced []string `json:"replaced"`
	}
	old := sha256.Sum256([]byte(a.Token))
	if json.Unmarshal(plain, &renewed) != nil || !validMaxToken(renewed.Token) || renewed.Token == a.Token ||
		!slices.Contains(renewed.Replaced, hex.EncodeToString(old[:])) {
		return false
	}
	a.Token = renewed.Token
	// The sign-in window restores this record of the page: it must open with the living session.
	var auth map[string]json.RawMessage
	if json.Unmarshal([]byte(a.Auth), &auth) == nil && auth != nil {
		auth["token"], _ = json.Marshal(a.Token)
		if text, e := json.Marshal(auth); e == nil {
			a.Auth = string(text)
		}
	}
	return true
}

// maxForUse is the stored account with its newest session and a place for the helper to leave the next one.
func maxForUse(ctx context.Context) (maxAccount, string, error) {
	unlock, e := vaultLock(ctx, maxKey)
	if e != nil {
		return maxAccount{}, "", e
	}
	defer unlock()
	a, e := readMaxAccount()
	if e != nil {
		return a, "", e
	}
	changed := a.adoptRenewed()
	if a.RenewKey == "" {
		key := make([]byte, 32)
		if _, e = rand.Read(key); e != nil {
			return a, "", e
		}
		a.RenewKey, changed = base64.StdEncoding.EncodeToString(key), true
	}
	if changed {
		encoded, _ := json.Marshal(a)
		if e = secureSet(maxKey, string(encoded)); e != nil {
			return a, "", e
		}
	}
	path, e := maxRenewalPath(a.RenewKey)
	return a, path, e
}

// keepMaxSession stores the session web.max.ru itself renewed in the sign-in window, when old is still the stored one.
func (p *protocol) keepMaxSession(old, next, auth, device string) error {
	unlock, e := vaultLock(p.ctx, maxKey)
	if e != nil {
		return e
	}
	defer unlock()
	a, e := readMaxAccount()
	if e != nil {
		return e
	}
	a.adoptRenewed()
	if a.Token != old {
		return errors.New("the binding has changed")
	}
	a.Token, a.Auth, a.DeviceID = next, auth, device
	encoded, _ := json.Marshal(a)
	return secureSet(maxKey, string(encoded))
}

func (p *protocol) bindMax(a maxAccount) error {
	unlock, e := vaultLock(p.ctx, maxKey)
	if e != nil {
		return e
	}
	defer unlock()
	encoded, _ := json.Marshal(a)
	if e = secureSet(maxKey, string(encoded)); e == nil {
		dropMaxRenewals()
	}
	return e
}

// maxUserAgent is MRTT's user_agent of a web binding.
func maxUserAgent(agent, locale, screen, zone string) map[string]string {
	if agent == "" {
		return nil
	}
	system := map[string]string{"windows": "Windows", "darwin": "macOS"}[runtime.GOOS]
	if system == "" {
		system = "Linux"
	}
	values := map[string]string{"deviceType": "WEB", "pushDeviceType": "WEBPUSH", "appVersion": "26.12.1", "deviceName": "Chrome",
		"osVersion": system, "locale": "ru", "deviceLocale": "ru", "timezone": "Europe/Moscow", "screen": "1080x1920 1.0x", "headerUserAgent": agent}
	if locale != "" {
		values["locale"], values["deviceLocale"] = locale, locale
	}
	if screen != "" {
		values["screen"] = screen
	}
	if zone != "" {
		values["timezone"] = zone
	}
	return values
}
