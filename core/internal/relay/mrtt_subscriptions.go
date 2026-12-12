package relay

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
)

func subscriptionAddress(s map[string]string) string {
	return net.JoinHostPort(strings.Trim(s["host"], "[]"), s["adminPort"])
}

func (p *protocol) manageSubscriptions(owner map[string]string, raw string) (any, error) {
	var req struct {
		Action, Name, Provider string
		Days, Limit            int
		Nodes                  []string
		Sources                map[string][]string
	}
	if json.Unmarshal([]byte(raw), &req) != nil || owner["kind"] != "mrtt" {
		return nil, fmt.Errorf("Некорректный запрос подписки")
	}
	all, err := savedDeployServers()
	if err != nil {
		return nil, err
	}
	primary := subscriptionAddress(owner)
	hosts := map[string]map[string]string{primary: owner}
	for _, s := range all {
		k := subscriptionAddress(s)
		if k != primary && s["kind"] == "mrtt" && s["adminToken"] != "" && s["adminPin"] != "" && validateMRTT(s, false) == nil {
			if _, exists := hosts[k]; exists {
				hosts[k] = nil
			} else {
				hosts[k] = s
			}
		}
	}
	if req.Action == "subscription-nodes" {
		other := []string{}
		for k, s := range hosts {
			if k != primary && s != nil {
				other = append(other, k)
			}
		}
		sort.Strings(other)
		return append([]string{primary}, other...), nil
	}
	if len(req.Nodes) == 0 || req.Nodes[0] != primary {
		return nil, fmt.Errorf("Выберите текущий сервер")
	}
	seen := map[string]bool{}
	for _, addr := range req.Nodes {
		s := hosts[addr]
		if s == nil || seen[addr] {
			return nil, fmt.Errorf("Проверьте список серверов")
		}
		seen[addr] = true
		for _, k := range []string{"sshPassword", "key", "keyPassword", "sudoPassword", "password", "adminToken"} {
			p.secrets = append(p.secrets, s[k])
		}
	}
	if req.Action == "subscription-sources" {
		result := map[string]any{}
		for _, addr := range req.Nodes {
			s := hosts[addr]
			reply, e := p.adminRequest(s, qwdttAdminCall{Path: "/admin/passwords"}, nil)
			if e != nil {
				return nil, fmt.Errorf("%s: %w", addr, e)
			}
			entries, _ := reply.(map[string]any)["passwords"].([]any)
			list := []map[string]string{}
			for _, entry := range entries {
				m, _ := entry.(map[string]any)
				pass, _ := m["password"].(string)
				label, _ := m["label"].(string)
				if pass != "" && pass != s["password"] && m["deactivated"] != true {
					list = append(list, map[string]string{"password": pass, "label": label})
				}
			}
			result[addr] = list
		}
		return result, nil
	}
	if req.Days < 0 || req.Days > 365 || req.Limit < 0 || req.Limit > 10000 || strings.TrimSpace(req.Name) == "" || (req.Provider != "vk" && req.Provider != "max") {
		return nil, fmt.Errorf("Проверьте параметры подписки")
	}
	for _, addr := range req.Nodes {
		if len(req.Sources[addr]) == 0 {
			return nil, fmt.Errorf("Выберите конфиг на %s", addr)
		}
		p.secrets = append(p.secrets, req.Sources[addr]...)
	}
	var random [48]byte
	if _, e := rand.Read(random[:]); e != nil {
		return nil, e
	}
	id, token := hex.EncodeToString(random[:16]), hex.EncodeToString(random[16:])
	p.secrets = append(p.secrets, token)
	return saveSubscription(id, token, owner["adminPin"], req.Nodes, req.Sources, req.Name, req.Provider, req.Days, req.Limit,
		func(addr string, data map[string]any) (any, error) {
			return p.adminRequest(hosts[addr], qwdttAdminCall{Path: "/admin/subscriptions"}, data)
		})
}

func saveSubscription(id, token, pin string, nodes []string, sources map[string][]string, name, provider string, days, limit int, send func(string, map[string]any) (any, error)) (any, error) {
	var touched []string
	rollback := func(cause error) error {
		var check []string
		for i := len(touched) - 1; i >= 0; i-- {
			if _, e := send(touched[i], map[string]any{"op": "delete", "id": id}); e != nil {
				check = append(check, touched[i])
			}
		}
		if len(check) > 0 {
			return fmt.Errorf("%w. Проверьте подписку на %s", cause, strings.Join(check, ", "))
		}
		return cause
	}
	var expiry float64
	for i, addr := range nodes {
		data := map[string]any{"op": "save", "id": id, "name": name, "provider": provider, "enabled": false, "max_devices": limit, "sources": sources[addr], "nodes": nodes}
		if len(nodes) > 1 {
			admission := map[string]string{"token": token}
			if i > 0 {
				admission["endpoint"] = nodes[0]
				admission["pin"] = pin
			}
			data["admission"] = admission
		}
		if i == 0 {
			data["days"] = days
		} else {
			data["shared_expiry"] = expiry
		}
		touched = append(touched, addr)
		reply, e := send(addr, data)
		if e != nil {
			return nil, rollback(e)
		}
		obj, _ := reply.(map[string]any)
		subs, _ := obj["subscriptions"].([]any)
		ok := false
		for _, entry := range subs {
			m, _ := entry.(map[string]any)
			if m["id"] == id {
				if i == 0 {
					expiry, _ = m["expires_at"].(float64)
				}
				ok = true
				break
			}
		}
		if !ok || (days > 0 && expiry <= 0) {
			return nil, rollback(fmt.Errorf("Проверьте срок и сохранение подписки на %s", addr))
		}
	}
	for _, addr := range nodes {
		if _, e := send(addr, map[string]any{"op": "enable", "id": id, "enabled": true}); e != nil {
			return nil, rollback(e)
		}
	}
	return id, nil
}
