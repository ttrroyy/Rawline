// Package clashwebsites checks that a Clash API without a secret answers the programs of this computer and no website,
// see script/reality_overlay.py.
package clashwebsites

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	_ "RawlineCore/internal/distro/all"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func start(t *testing.T, secret string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	ctx := include.Context(context.Background())
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(fmt.Sprintf(
		`{"log":{"disabled":true},"outbounds":[{"type":"direct"}],"experimental":{"clash_api":{"external_controller":%q,"secret":%q}}}`, address, secret)))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	return address
}

func status(t *testing.T, address, path string, headers map[string]string) int {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, "http://"+address+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		if name == "Host" {
			request.Host = value
		} else {
			request.Header.Set(name, value)
		}
	}
	response, err := (&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode
}

func TestWebsitesAreRefusedWithoutASecret(t *testing.T) {
	address := start(t, "")
	_, port, _ := net.SplitHostPort(address)
	for name, test := range map[string]struct {
		headers map[string]string
		want    int
	}{
		"a program":                {nil, http.StatusOK},
		"a program by name":        {map[string]string{"Host": "localhost:" + port}, http.StatusOK},
		"the bundled dashboard":    {map[string]string{"Origin": "http://" + address}, http.StatusOK},
		"a dashboard on localhost": {map[string]string{"Origin": "http://localhost:3000"}, http.StatusOK},
		"a website":                {map[string]string{"Origin": "https://site.example"}, http.StatusForbidden},
		"a lookalike of localhost": {map[string]string{"Origin": "http://localhost.site.example"}, http.StatusForbidden},
		"a sandboxed page":         {map[string]string{"Origin": "null"}, http.StatusForbidden},
		"a name pointed at 127...": {map[string]string{"Host": "site.example:" + port}, http.StatusForbidden},
		"the same with its origin": {map[string]string{"Host": "site.example:" + port, "Origin": "http://site.example:" + port}, http.StatusForbidden},
	} {
		if got := status(t, address, "/version", test.headers); got != test.want {
			t.Errorf("%s: %d, want %d", name, got, test.want)
		}
	}
	socket := map[string]string{"Origin": "https://site.example", "Connection": "Upgrade", "Upgrade": "websocket",
		"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
	if got := status(t, address, "/connections", socket); got != http.StatusForbidden {
		t.Errorf("a website's WebSocket: %d", got)
	}
}

func TestASecretStillOpensTheAPIToOnlineDashboards(t *testing.T) {
	address := start(t, "secret")
	headers := map[string]string{"Origin": "https://site.example"}
	if got := status(t, address, "/version", headers); got != http.StatusUnauthorized {
		t.Errorf("without the secret: %d", got)
	}
	headers["Authorization"] = "Bearer secret"
	if got := status(t, address, "/version", headers); got != http.StatusOK {
		t.Errorf("with the secret: %d", got)
	}
}
