package missinglists

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// A list that keeps traffic on the server must not let it past while it is missing.
func TestMissingListMatchesUntilLoaded(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	defer gone.Close()
	t.Setenv("RAWLINE_START_WITHOUT_RULE_SETS", "1")
	for _, guarded := range []bool{false, true} {
		type object = map[string]any
		content, _ := json.Marshal(object{
			"log":       object{"disabled": true},
			"dns":       object{"servers": []any{object{"type": "local", "tag": "local"}}},
			"outbounds": []any{object{"type": "direct", "tag": "direct"}},
			"route": object{
				"default_domain_resolver": "local",
				"rule_set":                []any{object{"type": "remote", "tag": "list", "format": "binary", "url": gone.URL + "/list.srs", "rawline_match_until_loaded": guarded}},
				"rules":                   []any{object{"rule_set": "list", "outbound": "direct"}},
			},
		})
		ctx := include.Context(context.Background())
		options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, content)
		if err != nil {
			t.Fatal(err)
		}
		instance, err := box.New(box.Options{Context: ctx, Options: options})
		if err != nil {
			t.Fatal(err)
		}
		if err = instance.Start(); err != nil {
			t.Fatal(err)
		}
		list, found := service.FromContext[adapter.Router](ctx).RuleSet("list")
		if !found {
			t.Fatal("no rule-set")
		}
		for _, destination := range []M.Socksaddr{M.ParseSocksaddrHostPort("example.com", 443), M.ParseSocksaddrHostPort("192.0.2.1", 443)} {
			if list.Match(&adapter.InboundContext{Destination: destination, Domain: destination.Fqdn}) != guarded {
				t.Errorf("guarded=%v: wrong match for %s", guarded, destination)
			}
		}
		_ = instance.Close()
	}
}

// A deleted list or no network used to fail the whole start (script/reality_overlay.py).
func TestStartWithoutAMissingList(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	defer gone.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	unreachable := closed.URL
	closed.Close()
	start := func(url string) error {
		type object = map[string]any
		content, _ := json.Marshal(object{
			"log":       object{"disabled": true},
			"dns":       object{"servers": []any{object{"type": "local", "tag": "local"}}, "rules": []any{object{"rule_set": "list", "server": "local"}}},
			"outbounds": []any{object{"type": "direct", "tag": "direct"}},
			"route": object{
				"default_domain_resolver": "local",
				"rule_set":                []any{object{"type": "remote", "tag": "list", "format": "binary", "url": url + "/list.srs"}},
				"rules":                   []any{object{"rule_set": "list", "outbound": "direct"}},
			},
		})
		ctx := include.Context(context.Background())
		options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, content)
		if err != nil {
			t.Fatal(err)
		}
		instance, err := box.New(box.Options{Context: ctx, Options: options})
		if err != nil {
			t.Fatal(err)
		}
		defer instance.Close()
		return instance.Start()
	}
	for name, url := range map[string]string{"404": gone.URL, "unreachable": unreachable} {
		t.Setenv("RAWLINE_START_WITHOUT_RULE_SETS", "")
		if start(url) == nil {
			t.Errorf("%s: Android must hear about the list and ask", name)
		}
		t.Setenv("RAWLINE_START_WITHOUT_RULE_SETS", "1")
		if err := start(url); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
