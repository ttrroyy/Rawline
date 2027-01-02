package dpi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Call is the one door for the apps' screens: a request and an answer in JSON, the same on every system.
//
//	catalog  the ready strategies, where they come from, and whether the packet engine is here
//	update   fetches the sources anew, then answers like catalog
//	install  downloads the packet engine, then answers like catalog
//	prepare  sees to it that the packet engine can run, or says why not
//	parse    reads a strategy in any of the forms people share it in
//	describe the parts of a strategy, which can be switched off and changed
//	guide    every trick with its parameters, and ready parts
//	complete what may be typed at the cursor
//	change   the strategy after a change of one part; the answer is then like describe
func Call(ctx context.Context, folder string, request string) string {
	var in apiRequest
	answer := apiAnswer{}
	if err := json.Unmarshal([]byte(request), &in); err != nil {
		answer.Error = err.Error()
	} else if err = answer.fill(ctx, folder, in); err != nil {
		answer.Error = languageOf(in.Lang).problem(err.Error())
	}
	for i := range answer.Presets {
		answer.Presets[i].Error = languageOf(in.Lang).problem(answer.Presets[i].Error)
	}
	if answer.Tool != nil {
		answer.Tool.Reason = languageOf(in.Lang).problem(answer.Tool.Reason)
	}
	out, _ := json.Marshal(answer)
	return string(out)
}

type apiRequest struct {
	Op       string    `json:"op"`
	Engine   string    `json:"engine"`
	Preset   string    `json:"preset"`
	Strategy string    `json:"strategy"`
	Lang     string    `json:"lang"`
	Disabled []string  `json:"disabled"`
	Cursor   int       `json:"cursor"`
	Change   apiChange `json:"change"`
	// Proxy is the running connection's own inbound; downloads go through it and, where it fails, straight.
	Proxy string `json:"proxy"`
}

type apiAnswer struct {
	Error    string         `json:"error,omitempty"`
	Source   *apiSource     `json:"source,omitempty"`
	Tool     *apiTool       `json:"tool,omitempty"`
	Presets  []Preset       `json:"presets,omitempty"`
	Guide    *apiGuide      `json:"guide,omitempty"`
	Complete *apiCompletion `json:"complete,omitempty"`
	Engine   string         `json:"engine,omitempty"`
	Name     string         `json:"name,omitempty"`
	Strategy string         `json:"strategy,omitempty"`
	Blocks   []apiBlock     `json:"blocks,omitempty"`
}

type apiSource struct {
	Version string `json:"version"`
	Updated int64  `json:"updated"` // 0 for the strategies that came with the app
}

type apiTool struct {
	Version   string `json:"version"`
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	// Rights tells whether the core may run it: administrator, or root on Android.
	Rights bool   `json:"rights"`
	Reason string `json:"reason,omitempty"`
}

type apiItem struct {
	Engine string `json:"engine,omitempty"`
	ID     string `json:"id"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

type apiBlock struct {
	ID     string            `json:"id"`
	Title  string            `json:"title"`
	Detail string            `json:"detail,omitempty"`
	Items  []apiItem         `json:"items,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
}

func (r apiRequest) online(do func(*http.Client) error) error {
	if through, err := url.Parse(r.Proxy); err == nil && r.Proxy != "" {
		transport := &http.Transport{Proxy: http.ProxyURL(through), TLSHandshakeTimeout: 15 * time.Second}
		defer transport.CloseIdleConnections()
		if do(&http.Client{Timeout: 5 * time.Minute, Transport: transport}) == nil {
			return nil
		}
	}
	return do(&http.Client{Timeout: 5 * time.Minute})
}

func (a *apiAnswer) fill(ctx context.Context, folder string, in apiRequest) error {
	switch in.Op {
	case "catalog":
	case "update":
		err := in.online(func(client *http.Client) error {
			content, err := fetchSources(ctx, client, openFiles(folder))
			if err != nil {
				return err
			}
			return replaceFile(filepath.Join(folder, sourcesName), content)
		})
		if err != nil {
			return err
		}
	case "install":
		if err := in.online(func(client *http.Client) error { return installEngine(ctx, client, folder) }); err != nil {
			return err
		}
	case "prepare":
		// Before a connection with zapret2: everything its engine needs, or the reason it cannot run.
		if _, err := engineFiles(); err != nil {
			return err
		}
		if engineInstalled(folder) != nil {
			if err := in.online(func(client *http.Client) error { return installEngine(ctx, client, folder) }); err != nil {
				return fmt.Errorf("the zapret2 engine was not downloaded: %w", err)
			}
		}
		if err := checkPrivilege(); err != nil {
			return err
		}
	case "parse":
		engine, name, text, err := ReadShared(in.Strategy)
		if err != nil {
			return err
		}
		a.Engine, a.Name, a.Strategy = engine, name, text
		if engine == EngineByeDPI {
			// Better now than when the profile connects.
			_, _, err = (&OutboundOptions{Engine: engine, Strategy: text}).compile(openFiles(folder))
			return err
		}
		if _, err = engineFiles(); err != nil {
			return err
		}
		return nil
	case "guide":
		found, err := guide(openFiles(folder), in.Engine, languageOf(in.Lang))
		a.Guide = found
		return err
	case "complete":
		found := complete(openFiles(folder), in.Engine, in.Strategy, in.Cursor, languageOf(in.Lang))
		a.Complete = &found
		return nil
	case "change":
		source := openFiles(folder)
		text, err := (&OutboundOptions{Engine: in.Engine, Preset: in.Preset, Strategy: in.Strategy}).text(source)
		if err != nil && in.Preset != "" {
			return err
		}
		if text, err = change(in.Engine, text, in.Change); err != nil {
			return err
		}
		in.Preset, in.Strategy = "", text
		if strings.TrimSpace(text) == "" {
			return nil
		}
		return a.describe(source, in)
	case "describe":
		return a.describe(openFiles(folder), in)
	default:
		return errors.New("unknown request: " + in.Op)
	}
	source := openFiles(folder)
	a.Source = &apiSource{Version: source.version()}
	if !source.updated.IsZero() {
		a.Source.Updated = source.updated.Unix()
	}
	a.Presets = source.working()
	a.Tool = &apiTool{Version: EngineVersion}
	if _, err := engineFiles(); err == nil {
		a.Tool.Supported = true
		a.Tool.Rights = checkPrivilege() == nil
	}
	if err := engineInstalled(folder); err == nil {
		a.Tool.Installed = true
	} else {
		a.Tool.Reason = err.Error()
	}
	return nil
}

// ReadShared recognises a strategy by itself: a command line of ByeDPI, the options of zapret2, a whole .bat.
func ReadShared(text string) (engine, name, strategy string, err error) {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return "", "", "", errors.New("the strategy is empty")
	}
	line := batCommand(text)
	for _, program := range []string{"ciadpi.exe", "./ciadpi", "ciadpi", "byedpi", "winws2.exe", "winws2", "nfqws2"} {
		if rest, ok := strings.CutPrefix(line, program); ok && (rest == "" || strings.ContainsAny(rest[:1], " \t\n")) {
			line = strings.TrimSpace(rest)
			break
		}
	}
	args, err := splitArgs(line)
	if err != nil {
		return "", "", "", err
	}
	if len(args) == 0 || !strings.HasPrefix(args[0], "-") && !strings.HasPrefix(args[0], "%") {
		return "", "", "", errors.New("this is not a strategy of ByeDPI or zapret2")
	}
	zapret := false
	for _, arg := range args {
		for _, sign := range []string{"--lua-desync", "--filter-", "--new", "--wf-", "--lua-init", "--payload", "--blob", "--dpi-desync", "--hostlist"} {
			zapret = zapret || strings.HasPrefix(arg, sign)
		}
	}
	if zapret {
		if _, err = readZapret(args); err != nil {
			return "", "", "", err
		}
		return EngineZapret, "zapret2", joinArgs(args), nil
	}
	options, err := readByeOptions(args)
	if err != nil {
		return "", "", "", err
	}
	var kept []string
	for _, option := range options {
		// The listener of the other program is not part of the strategy.
		if strings.IndexByte(byeIgnored, option.letter) < 0 {
			kept = append(kept, option.args()...)
		}
	}
	if len(kept) == 0 {
		return "", "", "", errors.New("the strategy is empty")
	}
	strategy = joinArgs(kept)
	again, err := splitArgs(strategy)
	if err != nil {
		return "", "", "", err
	}
	if options, err = readByeOptions(again); err == nil {
		_, err = compileByeDPI(options, openBundled(), "www.google.com")
	}
	if err != nil {
		return "", "", "", err
	}
	return EngineByeDPI, "ByeDPI", strategy, nil
}

func (a *apiAnswer) describe(source files, in apiRequest) error {
	options := OutboundOptions{Engine: in.Engine, Preset: in.Preset, Strategy: in.Strategy}
	if in.Engine == EngineTelegram {
		return nil
	}
	text, err := options.text(source)
	if err != nil {
		return err
	}
	args, err := splitArgs(batCommand(text))
	if err != nil {
		return err
	}
	russian := languageOf(in.Lang)
	a.Strategy = joinArgs(args)
	switch in.Engine {
	case EngineByeDPI:
		parsed, err := readByeOptions(args)
		if err != nil {
			return err
		}
		if _, err = compileByeDPI(parsed, source, "www.google.com"); err != nil {
			return err
		}
		for i, section := range byeSections(parsed) {
			block := apiBlock{ID: counterID(i), Title: pick(russian, "Группа ", "Group ") + counterID(i)}
			ids := newCounter()
			for _, option := range section {
				id := ids.next(option.text())
				if option.letter == 'A' {
					block.Detail = pick(russian, "если предыдущие не помогли: ", "when the ones before did not help: ") + option.value
					continue
				}
				if title := byeTitle(option.letter, russian); title != "" {
					block.Items = append(block.Items, apiItem{ID: block.ID + "/" + id, Title: title, Detail: option.text()})
				}
			}
			if len(block.Items) > 0 {
				a.Blocks = append(a.Blocks, block)
			}
		}
	case EngineZapret:
		strategy, err := readZapret(args)
		if err != nil {
			return err
		}
		args = joinValues(args)
		fields := map[string]map[string]string{}
		for _, part := range zapretParts(args) {
			fields[part.name] = partValues(args, part)
		}
		for _, profile := range strategy.profiles {
			if profile.template {
				continue
			}
			block := apiBlock{ID: profile.name, Title: profile.name, Fields: fields[profile.name]}
			var about []string
			ids := newCounter()
			for _, option := range strategy.flatten(profile, 0) {
				switch option.name {
				case "filter-tcp":
					about = append(about, "TCP "+option.value)
				case "filter-udp":
					about = append(about, "UDP "+option.value)
				case "hostlist", "ipset":
					about = append(about, baseName(option.value))
				case "hostlist-domains":
					about = append(about, option.value)
				case "lua-desync":
					name, _, _ := strings.Cut(option.value, ":")
					block.Items = append(block.Items, apiItem{ID: profile.name + "/" + ids.next(option.value), Title: zapretTitle(name, russian), Detail: option.value})
				}
			}
			block.Detail = strings.Join(about, ", ")
			a.Blocks = append(a.Blocks, block)
		}
	default:
		return errors.New("unknown engine: " + in.Engine)
	}
	return nil
}

func counterID(i int) string { return strconv.Itoa(i + 1) }

var byeTitles = map[byte][2]string{
	's': {"Разрезать данные", "Split the data"},
	'd': {"Разрезать и поменять порядок", "Split out of order"},
	'o': {"Вставить срочный байт", "Insert an urgent byte"},
	'q': {"Срочный байт не по порядку", "Urgent byte out of order"},
	'f': {"Ложный пакет", "Fake packet"},
	't': {"Сколько узлов проходит ложный пакет (TTL)", "How many hops a fake lives (TTL)"},
	'S': {"Подпись MD5 на ложном пакете", "MD5 signature on the fake"},
	'O': {"Сдвиг ложных данных", "Shift of the fake data"},
	'Q': {"Изменить ложное приветствие TLS", "Change the fake TLS hello"},
	'n': {"Имя сайта в ложном пакете", "Site name in the fake"},
	'l': {"Свои данные ложного пакета", "Own data of the fake"},
	'e': {"Какой срочный байт", "Which urgent byte"},
	'M': {"Изменить заголовок HTTP", "Change the HTTP header"},
	'r': {"Разделить запись TLS", "Split the TLS record"},
	'm': {"Версия TLS в записи", "TLS version in the record"},
	'a': {"Ложные пакеты UDP", "Fake UDP packets"},
	'Y': {"Отправлять потерянное целиком", "Send the lost again whole"},
	'K': {"Только для протоколов", "Only for protocols"},
	'H': {"Только для сайтов", "Only for sites"},
	'j': {"Только для адресов", "Only for addresses"},
	'V': {"Только для портов", "Only for ports"},
	'R': {"Только для запросов по счёту", "Only for requests by number"},
	'T': {"Сколько ждать ответа", "How long to wait for an answer"},
	'X': {"Только IPv4", "IPv4 only"},
	'U': {"Без UDP", "No UDP"},
	'0': {"Не пропускать соединение", "Refuse the connection"},
	'B': {"Взять приёмы другой группы", "Take the tricks of another group"},
	'L': {"Поведение при сбое", "What to do on a failure"},
	'u': {"Сколько помнить удачную группу", "How long to remember the group that worked"},
	'W': {"Сколько ждать записи TLS", "How long to wait for a TLS record"},
}

func byeTitle(letter byte, russian language) string {
	title := byeTitles[letter]
	return pick(russian, title[0], title[1])
}

func zapretTitle(name string, russian language) string {
	for _, t := range tricks {
		if t.id == name {
			return t.title.in(russian)
		}
	}
	return name
}
