package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const mrttMonitoringInterval = 3 * time.Second

var errMrttNoMonitoring = errors.New("Мониторинг есть на сервере MRTT 2.7 и новее. Обновите сервер.")

// mrttMonitoring follows the load of an MRTT 2.7 server over one SSH connection until its window closes: a "monitoring"
// event every three seconds and a "server-log" event for each "log" line on stdin.
func (p *protocol) mrttMonitoring(s map[string]string) error {
	if s["kind"] != "mrtt" {
		return errors.New("Некорректный запрос к серверу")
	}
	connect := func() (func(string) (map[string]any, error), func(), error) {
		client, base, closeClient, err := p.adminConnect(s)
		if err != nil {
			return nil, nil, err
		}
		return func(path string) (map[string]any, error) { return mrttStats(p.ctx, client, base+path, s["adminToken"]) }, closeClient, nil
	}
	return p.watchMrtt(connect, mrttMonitoringInterval)
}

// A lost connection is opened again once per answer received, so a server that is gone is not hammered with SSH logins.
func (p *protocol) watchMrtt(connect func() (func(string) (map[string]any, error), func(), error), every time.Duration) error {
	get, closeClient, err := connect()
	if err != nil {
		return err
	}
	defer func() { closeClient() }()
	answered := false
	ask := func(path string) (map[string]any, error) {
		value, e := get(path)
		if e == nil {
			answered = true
			return value, nil
		}
		var refused mrttRefusal
		if p.ctx.Err() != nil || !answered || errors.As(e, &refused) {
			return nil, e
		}
		answered = false
		closeClient()
		closeClient = func() {}
		freshGet, freshClose, e := connect()
		if e != nil {
			return nil, e
		}
		get, closeClient = freshGet, freshClose
		if value, e = get(path); e == nil {
			answered = true
		}
		return value, e
	}
	for {
		value, e := ask("/admin/monitoring")
		if p.ctx.Err() != nil {
			return nil // The window is closed.
		}
		if e != nil {
			return e
		}
		p.emit("monitoring", "", value)
		next := time.After(every)
		for waiting := true; waiting; {
			select {
			case <-p.ctx.Done():
				return nil
			case line, open := <-p.commands:
				if !open {
					return nil
				}
				if line != "log" {
					continue
				}
				reply, e := ask("/admin/log")
				if p.ctx.Err() != nil {
					return nil
				}
				if e != nil {
					return e
				}
				p.emit("server-log", "", p.serverLogText(reply))
			case <-next:
				waiting = false
			}
		}
	}
}

// The newest lines come first; the secrets of this server never leave the helper with them.
func (p *protocol) serverLogText(reply map[string]any) string {
	rows, _ := reply["lines"].([]any)
	lines := make([]string, 0, len(rows))
	for i := len(rows) - 1; i >= 0; i-- {
		if line, ok := rows[i].(string); ok {
			lines = append(lines, line)
		}
	}
	text := strings.Join(lines, "\n")
	for _, secret := range p.secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[скрыто]")
		}
	}
	return text
}

// mrttRefusal is an answer of the server itself: asking again over a new connection would change nothing.
type mrttRefusal struct{ error }

func mrttStats(ctx context.Context, client *http.Client, address, token string) (map[string]any, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		if strings.Contains(err.Error(), "Сертификат") {
			return nil, mrttRefusal{errors.New("Сертификат сервера не совпадает с сохранённым")}
		}
		return nil, errors.New("Сервер не отвечает: проверьте адрес и порт админ-панели")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusNotFound {
		return nil, mrttRefusal{errMrttNoMonitoring}
	}
	var value map[string]any
	parsed := json.Unmarshal(body, &value) == nil && value != nil
	if response.StatusCode < 200 || response.StatusCode > 299 {
		if message, _ := value["error"].(string); message != "" {
			return nil, mrttRefusal{errors.New(message)}
		}
		return nil, mrttRefusal{fmt.Errorf("HTTP %d", response.StatusCode)}
	}
	if !parsed {
		return nil, mrttRefusal{fmt.Errorf("Сервер вернул не JSON (HTTP %d)", response.StatusCode)}
	}
	return value, nil
}
