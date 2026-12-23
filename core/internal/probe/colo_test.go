package probe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRayColo(t *testing.T) {
	for ray, want := range map[string]string{
		"8a1b2c3d4e5f6789-FRA": "FRA", "": "", "8a1b2c3d4e5f6789": "", "x-fra": "", "x-FRAN": "",
	} {
		if got := rayColo(ray); got != want {
			t.Errorf("%q: %q, want %q", ray, got, want)
		}
	}
}

func TestColoFromAnswerAndTrace(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ray":
			w.Header().Set("CF-RAY", "8a1b2c3d4e5f6789-AMS")
		case "/trace":
			_, _ = io.WriteString(w, "fl=1\ncolo=WAW\nhttp=http/2\n")
		case "/bad":
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	if _, colo, err := coloTest(ctx, server.Client(), server.URL+"/ray", time.Second); err != nil || colo != "AMS" {
		t.Fatalf("colo %q, err %v", colo, err)
	}
	if _, colo, err := coloTest(ctx, server.Client(), server.URL+"/plain", time.Second); err != nil || colo != "" {
		t.Fatalf("colo %q, err %v", colo, err)
	}
	if _, _, err := coloTest(ctx, server.Client(), server.URL+"/bad", time.Second); err == nil {
		t.Fatal("an HTTP error passed")
	}
	if colo := traceColo(ctx, server.Client(), server.URL+"/trace", time.Second); colo != "WAW" {
		t.Fatalf("trace colo %q", colo)
	}
	if colo := traceColo(ctx, server.Client(), server.URL+"/plain", time.Second); colo != "" {
		t.Fatalf("trace colo %q", colo)
	}
}
