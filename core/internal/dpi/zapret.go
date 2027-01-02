package dpi

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// The functions of the engine's Lua a strategy may call. A strategy comes from other people and the engine runs with the
// rights of the system, so everything that runs code, writes files or answers for other traffic stays out.
var zapretFunctions = map[string]bool{
	"pass": true, "drop": true, "send": true, "fake": true, "multisplit": true, "multidisorder": true, "multidisorder_legacy": true,
	"hostfakesplit": true, "fakedsplit": true, "fakeddisorder": true, "tcpseg": true, "oob": true, "udplen": true, "dht_dn": true,
	"syndata": true, "rst": true, "wsize": true, "wssize": true, "wssize_fixer": true, "tls_client_hello_clone": true,
	"http_domcase": true, "http_hostcase": true, "http_methodeol": true, "http_unixeol": true, "synack_split": true, "synack": true,
	"quic_upgrade": true, "wssize_first_retry": true, "pktmod": true, "circular": true,
}

// Arguments of those functions that name other functions or hold code.
var zapretForbiddenArguments = map[string]bool{"code": true, "cond_code": true, "cond": true, "iff": true, "fool": true, "hostkey": true, "failure_detector": true, "success_detector": true, "file": true, "fwmark": true, "ifout": true}

var (
	zapretName     = regexp.MustCompile(`^[A-Za-z0-9_ .,()+-]{1,64}$`)
	zapretBlob     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	zapretArgument = regexp.MustCompile(`^[A-Za-z0-9_.,+\-*/~<>|%#@ ]*$`)
	zapretPlain    = regexp.MustCompile(`^[A-Za-z0-9_.,:+\-*~<>/]*$`)
	zapretRepeat   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]{0,63})=string\.rep\(string\.char\((\d{1,3})\), ?(\d{1,4})\)$`)
	gameFilter     = regexp.MustCompile(`%GameFilter(TCP|UDP)?%`)
)

// Options before the first profile that are passed on as they are.
var zapretGlobal = map[string]bool{
	"wf-l3": true, "wf-tcp-in": true, "wf-tcp-out": true, "wf-udp-in": true, "wf-udp-out": true, "wf-tcp-empty": true,
	"ctrack-timeouts": true, "ctrack-disable": true, "payload-disable": true, "reasm-disable": true, "ipcache-lifetime": true, "ipcache-hostname": true,
}

var zapretProfileOptions = map[string]bool{
	"filter-l3": true, "filter-tcp": true, "filter-udp": true, "filter-l7": true, "ipset-ip": true, "ipset-exclude-ip": true,
	"hostlist-domains": true, "hostlist-exclude-domains": true, "payload": true, "out-range": true, "in-range": true, "skip": true,
}

// Silently left out: they belong to the program's start, and we start it ourselves.
var zapretStart = map[string]bool{
	"comment": true, "daemon": true, "pidfile": true, "user": true, "uid": true, "gid": true, "qnum": true, "fwmark": true, "debug": true,
	"chdir": true, "wf-dup-check": true, "bind-fix4": true, "bind-fix6": true, "lua-gc": true,
}

type zapretOption struct {
	name, value string
	given       bool // with "="
}

func (o zapretOption) text() string {
	if !o.given {
		return "--" + o.name
	}
	return "--" + o.name + "=" + o.value
}

type zapretProfile struct {
	name     string
	template bool
	skip     bool
	imports  []string
	options  []zapretOption
}

type zapretStrategy struct {
	global   []zapretOption
	blobs    map[string][]byte // written in the strategy itself
	files    map[string]string // blob name to a file of the sources
	profiles []zapretProfile
	youtube  bool // has the place for the YouTube WebSocket profile
}

// readZapret checks a strategy of zapret2 and takes it apart. Everything it does not know is an error: the user has to
// see that a strategy is not run whole.
func readZapret(args []string) (*zapretStrategy, error) {
	s := &zapretStrategy{blobs: map[string][]byte{}, files: map[string]string{}}
	current := zapretProfile{}
	finish := func() {
		if len(current.options) > 0 || len(current.imports) > 0 {
			if current.name == "" {
				current.name = fmt.Sprintf("%d", len(s.profiles)+1)
			}
			s.profiles = append(s.profiles, current)
		}
		current = zapretProfile{}
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "%YoutubeWSOptions%" || arg == "%YoutubeWSProfile%" {
			s.youtube = true
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			return nil, errors.New("unexpected word: " + arg)
		}
		name, value, given := strings.Cut(arg[2:], "=")
		option := zapretOption{name, value, given}
		if !given && i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") && !strings.HasPrefix(args[i+1], "%") {
			i++
			option.value, option.given = args[i], true
			value = option.value
		}
		refuse := func(why string) error { return errors.New(why + ": " + option.text()) }
		if strings.HasPrefix(name, "dpi-desync") || name == "wf-tcp" || name == "wf-udp" {
			return nil, errors.New("this is a strategy for the first zapret; zapret2 needs its own")
		}
		if zapretStart[name] {
			continue
		}
		switch name {
		case "new":
			finish()
			current.name = value
			continue
		case "name":
			if !zapretName.MatchString(value) {
				return nil, refuse("bad name")
			}
			current.name = value
			continue
		case "template":
			if given && !zapretName.MatchString(value) {
				return nil, refuse("bad name")
			}
			current.template = true
			if value != "" {
				current.name = value
			}
			continue
		case "import":
			if !zapretName.MatchString(value) {
				return nil, refuse("bad name")
			}
			current.imports = append(current.imports, value)
		case "skip":
			current.skip = true
			continue
		case "blob":
			blob, source, ok := strings.Cut(value, ":")
			if !ok || !zapretBlob.MatchString(blob) {
				return nil, refuse("bad blob")
			}
			if number, isHex := strings.CutPrefix(source, "0x"); isHex {
				content, err := hex.DecodeString(number)
				if err != nil || len(content) > 4096 {
					return nil, refuse("bad blob")
				}
				s.blobs[blob] = content
			} else if at := strings.IndexByte(source, '@'); at == 0 {
				s.files[blob] = baseName(source[1:])
			} else {
				return nil, refuse("bad blob")
			}
			continue
		case "lua-init":
			// One harmless form of a script is common: a fake of one repeated byte.
			if match := zapretRepeat.FindStringSubmatch(value); match != nil {
				char, _ := strconv.Atoi(match[2])
				length, _ := strconv.Atoi(match[3])
				if char > 255 || length > 4096 {
					return nil, refuse("bad blob")
				}
				s.blobs[match[1]] = bytes.Repeat([]byte{byte(char)}, length)
				continue
			}
			// The scripts are ours; the strategy only names the ones it expects.
			switch baseName(strings.TrimPrefix(value, "@")) {
			case "blobs.lua", "zapret-lib.lua", "zapret-antidpi.lua", "quic-upgrade.lua", "wssize-retry.lua", "zapret-auto.lua", "zapret-obfs.lua", "init_vars.lua":
				continue
			}
			return nil, refuse("scripts of a strategy are not run")
		case "hostlist", "hostlist-exclude", "ipset", "ipset-exclude":
			if base := baseName(value); !strings.HasSuffix(base, ".txt") && !strings.HasSuffix(base, ".gz") || !zapretPlain.MatchString(base) {
				return nil, refuse("bad list")
			}
		case "lua-desync":
			if err := checkDesync(value); err != nil {
				return nil, err
			}
		default:
			if zapretGlobal[name] {
				if !zapretPlain.MatchString(gameFilter.ReplaceAllString(value, "")) {
					return nil, refuse("bad value")
				}
				s.global = append(s.global, option)
				continue
			}
			if !zapretProfileOptions[name] {
				return nil, refuse("this option is not supported")
			}
			if !zapretPlain.MatchString(gameFilter.ReplaceAllString(value, "")) {
				return nil, refuse("bad value")
			}
		}
		current.options = append(current.options, option)
	}
	finish()
	if len(s.profiles) == 0 {
		return nil, errors.New("the strategy has no profiles")
	}
	templates := map[string]bool{}
	working := 0
	for _, profile := range s.profiles {
		for _, name := range profile.imports {
			if !templates[name] {
				return nil, errors.New("no such template: " + name)
			}
		}
		if profile.template {
			templates[profile.name] = true
		} else {
			working++
		}
	}
	if working == 0 {
		return nil, errors.New("the strategy has no profiles")
	}
	return s, nil
}

func checkDesync(value string) error {
	parts := strings.Split(value, ":")
	if !zapretFunctions[parts[0]] {
		return errors.New("this function is not supported: " + parts[0])
	}
	for _, argument := range parts[1:] {
		name, content, _ := strings.Cut(argument, "=")
		if name == "ipfrag" && content != "" && content != "ipfrag2" || zapretForbiddenArguments[name] || !zapretBlob.MatchString(name) || !zapretArgument.MatchString(strings.ReplaceAll(content, "=", "")) {
			return fmt.Errorf("this argument is not allowed: %s:%s", parts[0], argument)
		}
	}
	return nil
}

// youtubeProfiles are Flowseal's ways to get YouTube's videos through its WebSocket servers.
var youtubeProfiles = map[string]string{
	"ws-fake":      "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
	"ws-disorder":  "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero",
	"ws-disorder2": "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
}

func (s *zapretStrategy) addYouTube(mode string) error {
	if !s.youtube || mode == "" {
		return nil
	}
	tricks, known := youtubeProfiles[mode]
	if !known {
		return errors.New("unknown YouTube mode: " + mode)
	}
	args, err := splitArgs("--blob=gz:0x00000000 --name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all " +
		"--lua-desync=wssize_first_retry --lua-desync=wssize_fixer:wsize=1:scale=1 --payload=tls_client_hello " + tricks)
	if err != nil {
		return err
	}
	extra, err := readZapret(args)
	if err != nil {
		return err
	}
	s.blobs["gz"] = extra.blobs["gz"]
	s.global = append(s.global, zapretOption{"wf-tcp-empty", "1", true}, zapretOption{"ipcache-hostname", "1", true})
	at := 0
	for at < len(s.profiles) && s.profiles[at].template {
		at++
	}
	s.profiles = append(s.profiles[:at:at], append(extra.profiles, s.profiles[at:]...)...)
	return nil
}

// settings are the switches of a profile that are not part of the strategy's text.
type settings struct {
	gameFilter       bool
	ipset            string // "", "none", "loaded", "any"
	hosts, skipHosts []string
	fakeName         string
	youtube          string
	disabled         map[string]bool
}

func (s settings) gamePorts() string {
	if s.gameFilter {
		return "1024-65535"
	}
	return "12"
}

func (s settings) expand(value string) string {
	return gameFilter.ReplaceAllString(value, s.gamePorts())
}

// listContent is a list as the profile sees it: the ones of the user and the switch of the big list of addresses included.
func (s settings) listContent(source files, name string) (string, error) {
	switch base := baseName(name); base {
	case "list-general-user.txt":
		return strings.Join(s.hosts, "\n"), nil
	case "list-exclude-user.txt":
		return strings.Join(s.skipHosts, "\n"), nil
	case "ipset-exclude-user.txt":
		return "", nil
	case "ipset-all.txt":
		switch s.ipset {
		case "", "none":
			return "203.0.113.113/32", nil
		case "any":
			return "", nil
		}
		if content, err := source.list("ipset-all.txt.backup"); err == nil {
			return content, nil
		}
		return source.list(base)
	default:
		return source.list(base)
	}
}

// Empty lists of the user would otherwise stand for "nothing" in one place and for "anything" in another.
func placeholderFor(option string) string {
	if strings.HasPrefix(option, "ipset") {
		return "203.0.113.113/32"
	}
	return "rawline.invalid"
}

// keep drops the profiles and tricks the user has switched off.
func (s *zapretStrategy) keep(off map[string]bool) {
	if len(off) == 0 {
		return
	}
	for i := range s.profiles {
		profile := &s.profiles[i]
		if profile.template {
			continue
		}
		if off[profile.name] {
			profile.skip = true
			continue
		}
		ids := newCounter()
		kept := profile.options[:0:0]
		for _, option := range profile.options {
			if option.name == "lua-desync" && off[profile.name+"/"+ids.next(option.value)] {
				continue
			}
			kept = append(kept, option)
		}
		profile.options = kept
	}
}

// counter tells equal tricks of one profile apart.
type counter map[string]int

func newCounter() counter { return counter{} }

func (c counter) next(text string) string {
	c[text]++
	if c[text] == 1 {
		return text
	}
	return fmt.Sprintf("%s#%d", text, c[text])
}

// nativeStrategy is a strategy written out for the engine: its arguments and the files they name, in one folder.
type nativeStrategy struct {
	args  []string
	files map[string][]byte
	// What the strategy wants to see, for systems where the capture is not the engine's own.
	tcp, udp bool
}

func (s *zapretStrategy) native(source files, with settings, windows bool) (*nativeStrategy, error) {
	out := &nativeStrategy{files: map[string][]byte{}}
	var captured []string
	for _, option := range s.global {
		if strings.HasPrefix(option.name, "wf-") {
			if windows {
				option.value = with.expand(option.value)
				captured = append(captured, option.name)
				out.args = append(out.args, option.text())
			}
			continue
		}
		out.args = append(out.args, option.text())
	}
	known := source.blobs()
	names := map[string]string{}
	for name, file := range known {
		names[name] = file
	}
	for name, file := range s.files {
		names[name] = file
	}
	for name, content := range s.blobs {
		delete(names, name)
		out.args = append(out.args, "--blob="+name+":0x"+hex.EncodeToString(content))
	}
	text := ""
	for _, profile := range s.profiles {
		for _, option := range profile.options {
			text += " " + option.value
		}
	}
	for name, file := range names {
		if !strings.Contains(text, name) {
			continue
		}
		content, err := source.blobFile(file)
		if err != nil {
			return nil, err
		}
		out.files["bin/"+file] = content
		out.args = append(out.args, "--blob="+name+":@bin/"+file)
	}
	for _, script := range []string{"zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "quic-upgrade.lua", "wssize-retry.lua"} {
		out.args = append(out.args, "--lua-init=@"+script)
	}
	tcpPorts, udpPorts := []string{}, []string{}
	first := true
	for _, profile := range s.profiles {
		if profile.skip {
			continue
		}
		if !first {
			out.args = append(out.args, "--new")
		}
		first = false
		if profile.template {
			out.args = append(out.args, "--template="+profile.name)
		} else {
			out.args = append(out.args, "--name="+profile.name)
		}
		for _, option := range profile.options {
			switch option.name {
			case "hostlist", "hostlist-exclude", "ipset", "ipset-exclude":
				content, err := with.listContent(source, option.value)
				if err != nil {
					return nil, err
				}
				base := strings.TrimSuffix(baseName(option.value), ".gz")
				if strings.TrimSpace(content) == "" {
					if base == "ipset-all.txt" && option.name == "ipset" {
						// Any address: the profile goes without the filter.
						continue
					}
					content = placeholderFor(option.name)
				}
				out.files["lists/"+base] = []byte(content)
				option.value = "lists/" + base
			case "filter-tcp":
				option.value = with.expand(option.value)
				out.tcp = true
				tcpPorts = append(tcpPorts, option.value)
			case "filter-udp":
				option.value = with.expand(option.value)
				out.udp = true
				udpPorts = append(udpPorts, option.value)
			}
			out.args = append(out.args, option.text())
		}
	}
	if windows && len(captured) == 0 {
		if len(tcpPorts) > 0 {
			out.args = append([]string{"--wf-tcp-out=" + strings.Join(tcpPorts, ",")}, out.args...)
		}
		if len(udpPorts) > 0 {
			out.args = append([]string{"--wf-udp-out=" + strings.Join(udpPorts, ",")}, out.args...)
		}
	}
	return out, nil
}

func (n *nativeStrategy) write(dir string) error {
	for name, content := range n.files {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, content, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// flatten gives a profile the options of its templates.
func (s *zapretStrategy) flatten(profile zapretProfile, depth int) []zapretOption {
	var out []zapretOption
	for _, option := range profile.options {
		if option.name != "import" {
			out = append(out, option)
			continue
		}
		for _, template := range s.profiles {
			if template.template && template.name == option.value && depth < 8 {
				out = append(out, s.flatten(template, depth+1)...)
				break
			}
		}
	}
	return out
}
