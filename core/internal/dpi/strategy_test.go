package dpi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestEveryBundledStrategyIsRead(t *testing.T) {
	source := openBundled()
	flowseal, bye := 0, 0
	for _, preset := range source.presets() {
		if preset.Error != "" {
			t.Errorf("%s: %s", preset.ID, preset.Error)
			continue
		}
		options := OutboundOptions{Engine: preset.Engine, Preset: preset.ID, IPSet: "loaded", YouTube: "ws-disorder", GameFilter: true}
		p, strategy, err := options.compile(source)
		if errors.Is(err, errNoFakes) || errors.Is(err, errOnlyLinux) {
			bye++
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", preset.ID, err)
			continue
		}
		if strategy != nil {
			for _, windows := range []bool{false, true} {
				native, err := strategy.native(source, options.settings(), windows)
				if err != nil {
					t.Errorf("%s: %v", preset.ID, err)
					continue
				}
				line := strings.Join(native.args, " ")
				if strings.Contains(line, "%") || strings.Contains(line, "blobs.lua") || !strings.Contains(line, "GooglevideoWS") {
					t.Errorf("%s: %s", preset.ID, line)
				}
				if windows != strings.Contains(line, "--wf-tcp-out=80,443") {
					t.Errorf("%s: capture options on the wrong system", preset.ID)
				}
			}
		} else if len(p.groups) == 0 {
			t.Errorf("%s: no groups", preset.ID)
		}
		engine, _, text, err := ReadShared(preset.Strategy)
		if err != nil || engine != preset.Engine {
			t.Errorf("%s is not read back from its text: %v %v", preset.ID, engine, err)
		}
		if _, _, again, err := ReadShared(text); err != nil || again != text {
			t.Errorf("%s changes when shared twice: %v", preset.ID, err)
		}
		if preset.Engine == EngineZapret {
			flowseal++
		} else {
			bye++
		}
	}
	if flowseal < 20 || bye < 50 {
		t.Fatalf("only %d and %d strategies", flowseal, bye)
	}
}

func TestStrategyCannotRunCodeOrNameFiles(t *testing.T) {
	for _, text := range []string{
		`--filter-tcp=443 --lua-desync=luaexec:code=os.execute("x")`,
		`--filter-tcp=443 --lua-init=os.execute("x") --lua-desync=fake`,
		`--filter-tcp=443 --lua-init=@C:\evil.lua --lua-desync=fake`,
		`--filter-tcp=443 --lua-desync=pass:cond=cond_lua:cond_code=x`,
		`--filter-tcp=443 --lua-desync=fake:blob=x:fool=dofile`,
		`--filter-tcp=443 --lua-desync=circular:hostkey=loadfile`,
		`--filter-tcp=443 --hostlist-auto=C:\Windows\x --lua-desync=fake`,
		`--filter-tcp=443 --hostlist=C:\Windows\win.ini --lua-desync=fake`,
		`--writable=x --filter-tcp=443 --lua-desync=fake`,
		`--wf-raw=true --filter-tcp=443 --lua-desync=fake`,
		`--wf-raw-filter=true --filter-tcp=443 --lua-desync=fake`,
		`@config.txt`,
		`--filter-tcp=443 --blob=a:+2@/etc/shadow --lua-desync=fake:blob=a`,
	} {
		if engine, _, got, err := ReadShared(text); err == nil {
			t.Errorf("%s was taken as %s: %s", text, engine, got)
		}
	}
	// A path only ever names a file of our own set.
	args, _ := splitArgs(`--filter-tcp=443 --blob=a:@/etc/shadow --lua-desync=fake:blob=a`)
	strategy, err := readZapret(args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = strategy.native(openBundled(), settings{}, false); err == nil {
		t.Error("a file from outside was read")
	}
	if _, err := openBundled().list(`..\..\..\secret.txt`); err == nil {
		t.Error("a list from outside was read")
	}
}

func TestSharedForms(t *testing.T) {
	bat := "@echo off\r\ncd /d %~dp0\r\nstart \"zapret\" /min \"%BIN%winws2.exe\" --wf-tcp-out=80,443 ^\r\n\r\n--filter-tcp=443 ^\r\n--payload=tls_client_hello --lua-desync=multisplit:pos=1:seqovl=5 ^\r\n--new ^\r\n--filter-udp=443 --lua-desync=fake:blob=quic_google\r\necho done\r\n"
	engine, _, text, err := ReadShared(bat)
	if err != nil || engine != EngineZapret || strings.Contains(text, "echo") || strings.Count(text, "\n") != 1 {
		t.Fatalf("%v %q %v", engine, text, err)
	}
	engine, _, text, err = ReadShared("ciadpi -i 127.0.0.1 -p 1080 --disorder 1 --auto=torst --tlsrec 1+s -n example.org")
	if err != nil || engine != EngineByeDPI || text != "-d1 -Atorst -r1+s -n example.org" {
		t.Fatalf("%v %q %v", engine, text, err)
	}
	for _, bad := range []string{"", "hello", "vless://x@y:1", "--dpi-desync=fake --filter-tcp=443", "-s", "--unknown=1", "-s1+x"} {
		if _, _, got, err := ReadShared(bad); err == nil {
			t.Errorf("%q was taken: %q", bad, got)
		}
	}
}

func TestSwitchingPartsOff(t *testing.T) {
	source := openBundled()
	options := OutboundOptions{Engine: EngineZapret, Preset: "flowseal:general", Disabled: []string{"Youtube", "Domain Quic/fake:blob=quic_google:repeats=6"}}
	_, strategy, err := options.compile(source)
	if err != nil {
		t.Fatal(err)
	}
	native, err := strategy.native(source, options.settings(), false)
	if err != nil {
		t.Fatal(err)
	}
	if line := strings.Join(native.args, " "); strings.Contains(line, "--name=Youtube") || strings.Count(line, "fake:blob=quic_google:repeats=6") != 1 {
		t.Error("a switched off part is still there: ", line)
	}
	p, _, err := options.compile(source)
	options = OutboundOptions{Engine: EngineByeDPI, Strategy: "-s1+s -d3 -At -o1", Disabled: []string{"1/-d3", "2"}}
	if p, _, err = options.compile(source); err != nil || len(p.groups) != 1 || len(p.groups[0].actions.steps) != 1 {
		t.Fatalf("%v %+v", err, p)
	}
	var answer apiAnswer
	if err = json.Unmarshal([]byte(Call(t.Context(), t.TempDir(), `{"op":"describe","engine":"byedpi","strategy":"-s1+s -d3 -At -o1"}`)), &answer); err != nil {
		t.Fatal(err)
	}
	if len(answer.Blocks) != 2 || answer.Blocks[0].Items[1].ID != "1/-d3" || answer.Blocks[1].ID != "2" {
		t.Fatalf("%+v", answer)
	}
}

func TestFilters(t *testing.T) {
	source := openBundled()
	options := OutboundOptions{Engine: EngineByeDPI, Strategy: "-Kt -H:youtube.com -s1 -An -Ku -V443 -a1 -An -j:192.0.2.0/24 -s2"}
	p, _, err := options.compile(source)
	if err != nil {
		t.Fatal(err)
	}
	e := newEngine(p)
	check := func(host, addr string, udp bool, kind, want string) {
		t.Helper()
		title := ""
		if g := e.first(flow{addr: netip.MustParseAddrPort(addr), udp: udp, host: host, kind: kind}); g != nil {
			title = g.title
		}
		if title != want {
			t.Errorf("%s %s: %q, want %q", host, addr, title, want)
		}
	}
	check("www.youtube.com", "142.250.1.1:443", false, payloadTLS, "1")
	check("notyoutube.com", "142.250.1.1:443", false, payloadTLS, "")
	check("discord.com", "162.159.1.1:443", true, payloadQUIC, "2")
	check("discord.com", "162.159.1.1:444", true, payloadQUIC, "")
	check("", "192.0.2.1:80", false, payloadHTTP, "3")
}

func TestHelloSurgery(t *testing.T) {
	hello, err := buildHello("blocked.example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	if hostOf(hello) != "blocked.example.com" || len(defaultFakeTLS) != 517 || hostOf(defaultFakeTLS) != "www.wikipedia.org" {
		t.Fatal("our own hello is wrong")
	}
	renamed := renameHello(hello, "a.io", 300)
	if hostOf(renamed) != "a.io" || len(renamed) != 300 {
		t.Fatalf("%q, %d bytes", hostOf(renamed), len(renamed))
	}
	a := actions{tlsMinor: -1, records: []offset{{pos: 1, base: 's'}, {pos: 5, base: 's'}}}
	cut := a.prepare(hello)
	if len(cut) != len(hello)+10 || !bytes.Equal(plainHello(cut, 2), hello) {
		t.Fatalf("records: %d bytes from %d", len(cut), len(hello))
	}
	pos, _ := tlsHost(hello)
	if first := 5 + int(cut[3])<<8 + int(cut[4]); first != pos+1 {
		t.Errorf("the first record ends at %d, the name starts at %d", first, pos)
	}
	request := []byte("GET / HTTP/1.1\r\nHost: blocked.example.com\r\nA: b\r\n\r\n")
	changed := changeHTTP(request, httpChanges{true, true, true})
	if len(changed) != len(request) || !bytes.Contains(changed, []byte("\r\nhOsT:BlOcKeD.ExAmPlE.CoM\t\r\nA: b")) {
		t.Errorf("%q", changed)
	}
	if !isForeignRedirect(request, []byte("HTTP/1.1 302 Found\r\nLocation: http://warning.provider.net/\r\n\r\n")) ||
		isForeignRedirect(request, []byte("HTTP/1.1 301 Moved\r\nLocation: https://www.example.com/x\r\n\r\n")) {
		t.Error("redirects are told apart wrongly")
	}
}

func TestPlacesOfByeDPI(t *testing.T) {
	hello, _ := buildHello("blocked.example.com", 0)
	pos, length := tlsHost(hello)
	for text, want := range map[string]int{
		"1": 1, "-5": len(hello) - 5, "1+s": pos + 1, "0+se": pos + length, "-1+he": pos + length - 1, "2+sm": pos + length/2 + 2, "1+nm": len(hello)/2 + 1,
	} {
		at, err := parseOffset(text)
		if err != nil || place(at, hello, 0) != want {
			t.Errorf("%s: %d, want %d (%v)", text, place(at, hello, 0), want, err)
		}
	}
}

// What the system has no means for is refused with the reason, and not offered.
func TestStrategiesThatCannotRun(t *testing.T) {
	for strategy, can := range map[string]bool{"-f1": decoysSupported, "-s1 -S": linuxTricks, "-s1 -Y": linuxTricks, "-s1+s -d3 -o1 -r1+s -a2": true} {
		if _, _, err := (&OutboundOptions{Engine: EngineByeDPI, Strategy: strategy}).compile(openBundled()); (err == nil) != can {
			t.Errorf("%s: %v", strategy, err)
		}
	}
	_, unsupported := engineFiles()
	ready := map[string]int{}
	for _, preset := range openBundled().working() {
		ready[preset.Engine]++
	}
	if ready[EngineByeDPI] < 25 || (ready[EngineZapret] > 0) != (unsupported == nil) {
		t.Error(ready)
	}
}
