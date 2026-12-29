package relay

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/zalando/go-keyring"
)

// accountsList is the account lab: every bound VK and MAX slot in order, and the next free slot of each.
func accountsList() (map[string]any, error) {
	var list []map[string]any
	free := map[string]string{}
	for _, provider := range []string{"account", "max"} {
		for i := 1; i <= 9; i++ {
			slot := provider
			if i > 1 {
				slot = fmt.Sprintf("%s-%d", provider, i)
			}
			raw, e := secureGet(slot)
			if errors.Is(e, keyring.ErrNotFound) || (e == nil && raw == "") {
				if free[provider] == "" {
					free[provider] = slot
				}
				continue
			}
			if e != nil {
				// Keep a damaged/unreadable slot visible for re-login without hiding all other bound accounts.
				entry := map[string]any{"id": slot, "linked": false, "ready": false}
				if provider == "max" {
					entry["provider"], entry["name"], entry["group"] = "max", "MAX", ""
				} else {
					entry["provider"], entry["name"], entry["user"], entry["hashes"] = "vk", "", "", 0
				}
				list = append(list, entry)
				continue
			}
			entry := map[string]any{"id": slot}
			if provider == "max" {
				maxKey = slot
				// An unreadable binding stays in the list as one to sign in again, never as no account at all.
				a, _ := readMaxAccount()
				entry["provider"], entry["name"], entry["group"] = "max", "MAX "+a.Group, a.Group
				entry["linked"] = a.Token != "" && a.Group != ""
				entry["ready"] = a.DeviceID != ""
			} else {
				accountKey = slot
				a, e := readAccount()
				if e != nil {
					a = account{}
				}
				entry["provider"], entry["name"], entry["user"] = "vk", a.Name, a.User
				entry["linked"] = vkLinked(a)
				entry["ready"] = entry["linked"]
				entry["hashes"] = len(a.Hashes)
			}
			list = append(list, entry)
		}
	}
	accountKey, maxKey = "account", "max"
	return map[string]any{"accounts": list, "free_vk": free["account"], "free_max": free["max"]}, nil
}

// accountTurn is the turn_account of a launch config: the bound account, as MRTT 1.3 imports it on a server.
func (p *protocol) accountTurn(isMax bool) (map[string]any, error) {
	if isMax {
		if a, e := readMaxAccount(); e != nil || a.Token == "" {
			return nil, fmt.Errorf("Аккаунт MAX не привязан")
		}
		a, renewal, e := maxForUse(p.ctx)
		if e != nil {
			return nil, e
		}
		if a.DeviceID == "" {
			return nil, fmt.Errorf("Привяжите аккаунт MAX заново: нужна сессия нового входа")
		}
		turn := map[string]any{"provider": "max", "token": a.Token, "device_id": a.DeviceID, "group_id": a.Group,
			"renewal": map[string]string{"path": renewal, "key": a.RenewKey}}
		if len(a.UserAgent) > 0 {
			turn["user_agent"] = a.UserAgent
		}
		return turn, nil
	}
	unlock, e := vaultLock(p.ctx, accountKey)
	if e != nil {
		return nil, e
	}
	defer unlock()
	a, e := readAccount()
	if e != nil || !vkLinked(a) {
		return nil, fmt.Errorf("Сначала привяжите аккаунт VK")
	}
	if a.RetryAfter > time.Now().Unix() {
		return nil, fmt.Errorf("VK ограничил запросы. Повторите позже")
	}
	if e = p.tokenForCalls(&a); e != nil {
		return nil, e
	}
	if a.DeviceID == "" {
		a.DeviceID = newDeviceID()
		if e = saveAccount(a); e != nil {
			return nil, e
		}
	}
	return map[string]any{"provider": "vk", "token": a.Token, "device_id": a.DeviceID}, nil
}

func newDeviceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
