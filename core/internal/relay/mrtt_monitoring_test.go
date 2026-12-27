package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMrttStatsAnswers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		switch r.URL.Path {
		case "/admin/monitoring":
			io.WriteString(w, `{"cpu_percent":12.5,"devices":3}`)
		case "/bad":
			io.WriteString(w, "<html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	value, err := mrttStats(t.Context(), server.Client(), server.URL+"/admin/monitoring", "token")
	if err != nil || value["devices"] != float64(3) {
		t.Fatalf("%v %v", value, err)
	}
	// A server before 2.7 answers with a plain 404 page.
	var refused mrttRefusal
	if _, err = mrttStats(t.Context(), server.Client(), server.URL+"/admin/log", "token"); !errors.As(err, &refused) || err.Error() != errMrttNoMonitoring.Error() {
		t.Fatalf("404: %v", err)
	}
	if _, err = mrttStats(t.Context(), server.Client(), server.URL+"/bad", "token"); !errors.As(err, &refused) {
		t.Fatalf("not JSON: %v", err)
	}
	if _, err = mrttStats(t.Context(), server.Client(), server.URL+"/admin/monitoring", "other"); err == nil || err.Error() != "unauthorized" {
		t.Fatalf("token: %v", err)
	}
	server.Close()
	if _, err = mrttStats(t.Context(), server.Client(), server.URL+"/admin/monitoring", "token"); err == nil || errors.As(err, &refused) {
		t.Fatalf("a lost connection must allow another try: %v", err)
	}
}

func TestMrttMonitoringKeepsOneConnection(t *testing.T) {
	var output bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &protocol{output: json.NewEncoder(&output), ctx: ctx, commands: make(chan string, 1), secrets: []string{"hunter22"}}
	p.commands <- "log"
	connections, closed, asked := 0, 0, 0
	connect := func() (func(string) (map[string]any, error), func(), error) {
		connections++
		return func(path string) (map[string]any, error) {
			if path == "/admin/log" {
				return map[string]any{"lines": []any{"old", "new hunter22"}}, nil
			}
			asked++
			switch asked {
			case 3:
				return nil, errors.New("lost") // Opened again once, then the answer comes.
			case 6:
				cancel()
			}
			return map[string]any{"devices": asked}, nil
		}, func() { closed++ }, nil
	}
	if err := p.watchMrtt(connect, 5*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if connections != 2 || closed != 2 {
		t.Fatalf("%d connections, %d closed", connections, closed)
	}
	text := output.String()
	if strings.Count(text, `"monitoring"`) != 4 || !strings.Contains(text, `new [скрыто]\nold`) || strings.Contains(text, "hunter22") {
		t.Fatalf("events: %s", text)
	}
}

func TestMrttMonitoringStops(t *testing.T) {
	run := func(commands chan string, get func(string) (map[string]any, error)) (int, error) {
		connections := 0
		p := &protocol{output: json.NewEncoder(io.Discard), ctx: t.Context(), commands: commands}
		return connections, p.watchMrtt(func() (func(string) (map[string]any, error), func(), error) {
			connections++
			if connections > 2 {
				t.Fatal("a dead server is asked for ever")
			}
			return get, func() {}, nil
		}, time.Millisecond)
	}
	// The window is gone and its pipe with it.
	closed := make(chan string)
	close(closed)
	if _, err := run(closed, func(string) (map[string]any, error) { return map[string]any{}, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := run(make(chan string), func(string) (map[string]any, error) { return nil, mrttRefusal{errMrttNoMonitoring} }); err == nil {
		t.Fatal("an old server is not reported")
	}
	answers := 0
	if _, err := run(make(chan string), func(string) (map[string]any, error) {
		if answers++; answers == 1 {
			return map[string]any{}, nil
		}
		return nil, errors.New("lost")
	}); err == nil {
		t.Fatal("a dead server is not reported")
	}
}
