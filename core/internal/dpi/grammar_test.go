package dpi

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// Everything the guide offers has to be taken by the reader, and everything the reader takes has to be in the guide.
func TestGuideAndReaderAgree(t *testing.T) {
	source := openBundled()
	inGuide := map[string]bool{}
	for _, trick := range tricks {
		inGuide[trick.id] = true
		if err := checkDesync(trick.example); err != nil {
			t.Errorf("example of %s: %v", trick.id, err)
		}
		own, more := trick.parameters()
		for _, p := range append(own, more...) {
			value := p.example
			if value == "" && len(p.values) > 0 {
				value = p.values[0]
			}
			if p.kind == kindFlag {
				value = ""
			}
			text := trick.id + ":" + p.id
			if value != "" {
				text += "=" + value
			}
			if err := checkDesync(text); err != nil {
				t.Errorf("%s: %v", text, err)
			}
		}
		if trick.title.ru == "" || trick.title.en == "" || !trick.tcp && !trick.udp {
			t.Errorf("%s is not described", trick.id)
		}
	}
	for name := range zapretFunctions {
		if !inGuide[name] {
			t.Errorf("%s is missing in the guide", name)
		}
	}
	for _, part := range readyParts {
		engine, _, text, err := ReadShared(part.text)
		if err != nil || engine != EngineZapret || text != part.text {
			t.Errorf("%s: %s %v", part.title.en, text, err)
		}
	}
	for _, entry := range offeredByeGuide() {
		text := "-" + string(entry.letter) + entry.param.sample()
		if entry.letter == 'A' {
			text = "-s1 -At,r,s -d1"
		}
		if entry.letter == 'B' {
			text = "-s1 -A n -B1"
		}
		if engine, _, _, err := ReadShared(text); err != nil || engine != EngineByeDPI {
			t.Errorf("%s: %s %v", text, engine, err)
		}
		if byeTitle(entry.letter, "ru") == "" && entry.letter != 'A' {
			t.Errorf("-%c has no title", entry.letter)
		}
	}
	for _, engine := range []string{EngineZapret, EngineByeDPI} {
		for _, russian := range []language{"ru", "en"} {
			found, err := guide(source, engine, russian)
			if err != nil || len(found.Tricks) < 20 || len(found.Parts) == 0 {
				t.Fatal(engine, err)
			}
		}
	}
}

func TestCompletion(t *testing.T) {
	source := openBundled()
	ask := func(engine, text string) []string {
		found := complete(source, engine, text, len(utf16.Encode([]rune(text))), "ru")
		var out []string
		for _, item := range found.Items {
			out = append(out, string(utf16.Decode(utf16.Encode([]rune(text))[:found.From]))+item.ID)
		}
		return out
	}
	for text, want := range map[string]string{
		"":                               "--filter-tcp=",
		"--fil":                          "--filter-udp=",
		"--filter-tcp=443 --pay":         "--filter-tcp=443 --payload=",
		"--payload=tls":                  "--payload=tls_client_hello",
		"--payload=http_req,quic":        "--payload=http_req,quic_initial",
		"--lua":                          "--lua-desync=multisplit:pos=1,midsld",
		"--lua-desync=udp":               "--lua-desync=udplen:increment=2",
		"--lua-desync=fake:":             "--lua-desync=fake:blob=",
		"--lua-desync=fake:blob=quic_g":  "--lua-desync=fake:blob=quic_google",
		"--lua-desync=fake:blob=x:tcp_":  "--lua-desync=fake:blob=x:tcp_ts=",
		"--lua-desync=multisplit:pos=1,": "--lua-desync=multisplit:pos=1,midsld",
		"--lua-desync=fake:ip_id=":       "--lua-desync=fake:ip_id=rnd",
		"--blob=моё:0x00 --filter-l7=qu": "--blob=моё:0x00 --filter-l7=quic",
		"--hostlist=":                    "--hostlist=list-general.txt",
		"--ipset=ip":                     "--ipset=ipset-all.txt",
	} {
		if got := ask(EngineZapret, text); !slices.Contains(got, want) {
			t.Errorf("%q: %q is not among %q", text, want, got)
		}
	}
	for text, want := range map[string]string{"": "-s1+s", "-s1": "-s1+s", "-s1 -Kt": "-s1 -Ktls", "-At": "-Atorst"} {
		if got := ask(EngineByeDPI, text); !slices.Contains(got, want) {
			t.Errorf("%q: %q is not among %q", text, want, got)
		}
	}
	if got := ask(EngineZapret, "--lua-desync=fake:repeats=2:rep"); len(got) != 0 {
		t.Errorf("a parameter is offered twice: %q", got)
	}
	// A cursor anywhere, also out of the text, does no harm.
	for at := -3; at < 60; at++ {
		complete(source, EngineZapret, "--filter-tcp=443 --lua-desync=fake:blob=ж", at, "en")
	}
}

func TestChangingParts(t *testing.T) {
	text := "--wf-tcp-out=443 --blob=a:0x00 --name=Web --filter-tcp=443 --payload=tls_client_hello --lua-desync=fake:blob=a --lua-desync=multisplit:pos=1 --new=Q --filter-udp=443 --lua-desync=fake:blob=a:repeats=2"
	for _, c := range []struct {
		name   string
		change apiChange
		want   string
	}{
		{"add a trick", apiChange{Action: "add", ID: "Web", Text: "--lua-desync=drop"}, strings.Replace(text, "pos=1 ", "pos=1 --lua-desync=drop ", 1)},
		{"add a part", apiChange{Action: "add", Text: "--filter-tcp=80 --lua-desync=multisplit"}, text + " --new --filter-tcp=80 --lua-desync=multisplit"},
		{"replace", apiChange{Action: "replace", ID: "Web/multisplit:pos=1", Text: "--lua-desync=multidisorder:pos=2"}, strings.Replace(text, "multisplit:pos=1", "multidisorder:pos=2", 1)},
		{"remove a trick", apiChange{Action: "remove", ID: "Web/fake:blob=a"}, strings.Replace(text, "--lua-desync=fake:blob=a --lua", "--lua", 1)},
		{"remove the first part", apiChange{Action: "remove", ID: "Web"}, "--wf-tcp-out=443 --blob=a:0x00 --name=Q --filter-udp=443 --lua-desync=fake:blob=a:repeats=2"},
		{"remove the last part", apiChange{Action: "remove", ID: "Q"}, text[:strings.Index(text, " --new")]},
		{"fields", apiChange{Action: "part", ID: "Web", Fields: map[string]string{"filter-tcp": "80,443", "payload": "", "hostlist-domains": "example.com"}},
			strings.Replace(text, "--filter-tcp=443 --payload=tls_client_hello", "--filter-tcp=80,443 --hostlist-domains=example.com", 1)},
		{"name of a named part", apiChange{Action: "part", ID: "Q", Fields: map[string]string{"name": "Quic"}}, strings.Replace(text, "--new=Q --filter-udp=443", "--new --filter-udp=443 --name=Quic", 1)},
	} {
		got, err := change(EngineZapret, text, c.change)
		if got = strings.ReplaceAll(got, "\n", " "); err != nil || got != c.want {
			t.Errorf("%s: %v\n got %s\nwant %s", c.name, err, got, c.want)
		}
	}
	if _, err := change(EngineZapret, text, apiChange{Action: "add", ID: "Web", Text: "--lua-desync=luaexec:code=x"}); err == nil {
		t.Error("a forbidden trick was added")
	}
	if got, err := change(EngineZapret, "", apiChange{Action: "add", Text: readyParts[1].text}); err != nil || got != readyParts[1].text {
		t.Error(got, err)
	}
	for trick, want := range map[string]string{"multisplit:pos=1": "--filter-tcp=80,443 --payload=tls_client_hello,http_req", "udplen": "--filter-udp=443 --payload=quic_initial"} {
		if got, err := change(EngineZapret, "", apiChange{Action: "add", Text: "--lua-desync=" + trick}); err != nil || got != want+" --lua-desync="+trick {
			t.Error(got, err)
		}
	}
	bye := "-s1+s -d3 -At,r -f-1 -t5"
	for _, c := range []struct {
		change apiChange
		want   string
	}{
		{apiChange{Action: "add", ID: "1", Text: "-o1"}, "-s1+s -d3 -o1 -At,r -f-1 -t5"},
		{apiChange{Action: "remove", ID: "2"}, "-s1+s -d3"},
		{apiChange{Action: "remove", ID: "1"}, "-f-1 -t5"},
		{apiChange{Action: "replace", ID: "2/-t5", Text: "-t7"}, "-s1+s -d3 -At,r -f-1 -t7"},
		{apiChange{Action: "remove", ID: "1/-d3"}, "-s1+s -At,r -f-1 -t5"},
		{apiChange{Action: "add", Text: "-At -d1+s"}, bye + " -At -d1+s"},
	} {
		if got, err := change(EngineByeDPI, bye, c.change); !errors.Is(err, errNoFakes) && (err != nil || got != c.want) {
			t.Errorf("%+v: %v\n got %s\nwant %s", c.change, err, got, c.want)
		}
	}
	// Every part and trick of every ready strategy can be taken out and put back by its name.
	source := openBundled()
	for _, preset := range source.working() {
		answer := apiAnswer{}
		if err := answer.describe(source, apiRequest{Engine: preset.Engine, Preset: preset.ID}); err != nil {
			t.Fatal(preset.ID, err)
		}
		for _, block := range answer.Blocks {
			for _, item := range block.Items {
				detail := item.Detail
				if preset.Engine == EngineZapret {
					detail = "--lua-desync=" + detail
				}
				if got, err := change(preset.Engine, answer.Strategy, apiChange{Action: "replace", ID: item.ID, Text: detail}); err != nil || got != answer.Strategy {
					t.Errorf("%s %s: %v", preset.ID, item.ID, err)
				}
			}
		}
	}
}
