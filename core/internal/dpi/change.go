package dpi

import (
	"errors"
	"slices"
	"strings"
)

// Editing by parts: the apps name a part or a trick of the strategy as describe does, and get the whole text back.
//
//	add      Text goes to the end of the part ID, or becomes a part of its own when ID is empty; a trick alone gets the
//	         filters it makes sense with
//	replace  the trick ID becomes Text
//	remove   the part or the trick ID goes
//	part     the fields of the part ID are set to Fields; an empty one goes
type apiChange struct {
	Action string            `json:"action"`
	ID     string            `json:"id"`
	Text   string            `json:"text"`
	Fields map[string]string `json:"fields"`
}

var errNoPart = errors.New("the strategy has no such part")

func change(engine, strategy string, c apiChange) (string, error) {
	args, err := splitArgs(batCommand(strategy))
	if err != nil {
		return "", err
	}
	if engine == EngineByeDPI {
		return changeByeDPI(args, c)
	}
	if engine != EngineZapret {
		return "", errors.New("unknown engine: " + engine)
	}
	added, err := splitArgs(c.Text)
	if err != nil {
		return "", err
	}
	if len(added) > 0 && c.ID == "" {
		if value, alone := strings.CutPrefix(added[0], "--lua-desync="); alone {
			name, _, _ := strings.Cut(value, ":")
			filters := []string{"--filter-tcp=80,443", "--payload=tls_client_hello,http_req"}
			switch i := slices.IndexFunc(tricks, func(t trick) bool { return t.id == name }); {
			case name == "dht_dn":
				filters = []string{"--filter-udp=*", "--filter-l7=dht", "--payload=dht"}
			case i >= 0 && !tricks[i].tcp:
				filters = []string{"--filter-udp=443", "--payload=quic_initial"}
			case name == "oob":
				filters = []string{"--filter-tcp=80,443", "--payload=all"}
			}
			added = append(filters, added...)
		}
	}
	if len(args) == 0 {
		if c.Action != "add" {
			return "", errNoPart
		}
		return checkedZapret(added)
	}
	args = joinValues(args)
	parts := zapretParts(args)
	if c.Action == "add" && c.ID == "" {
		return checkedZapret(append(append(args, "--new"), added...))
	}
	i := slices.IndexFunc(parts, func(p zapretPart) bool { return p.name == c.ID })
	if i >= 0 {
		part := parts[i]
		switch c.Action {
		case "add":
			return checkedZapret(slices.Insert(args, part.to, added...))
		case "remove":
			from, to := part.from, part.to
			// What the first part declares for all the others stays.
			var shared []string
			for _, arg := range args[from:to] {
				if name, _, _ := strings.Cut(strings.TrimPrefix(arg, "--"), "="); name == "blob" || name == "lua-init" || zapretGlobal[name] || zapretStart[name] {
					shared = append(shared, arg)
				}
			}
			rest := slices.Clone(args[to:])
			if from > 0 {
				from-- // its --new
			} else if len(rest) > 0 {
				if _, name, named := strings.Cut(rest[0], "="); named {
					rest[0] = "--name=" + name
				} else {
					rest = rest[1:]
				}
			}
			return checkedZapret(slices.Concat(args[:from], shared, rest))
		case "part":
			return checkedZapret(setFields(args, part, c.Fields))
		}
		return "", errors.New("unknown change: " + c.Action)
	}
	name, trick, ok := strings.Cut(c.ID, "/")
	i = slices.IndexFunc(parts, func(p zapretPart) bool { return p.name == name })
	if !ok || i < 0 {
		return "", errNoPart
	}
	// A trick taken from a template is changed in the template.
	look := []zapretPart{parts[i]}
	for at := 0; at < len(look); at++ {
		for _, arg := range args[look[at].from:look[at].to] {
			if imported, is := strings.CutPrefix(arg, "--import="); is && len(look) < 64 {
				if j := slices.IndexFunc(parts, func(p zapretPart) bool { return p.name == imported }); j >= 0 {
					look = append(look, parts[j])
				}
			}
		}
	}
	for _, part := range look {
		ids := newCounter()
		for at := part.from; at < part.to; at++ {
			value, is := strings.CutPrefix(args[at], "--lua-desync=")
			if !is || ids.next(value) != trick {
				continue
			}
			switch c.Action {
			case "replace":
				return checkedZapret(slices.Replace(args, at, at+1, added...))
			case "remove":
				return checkedZapret(slices.Delete(args, at, at+1))
			}
			return "", errors.New("unknown change: " + c.Action)
		}
	}
	return "", errNoPart
}

func checkedZapret(args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	if _, err := readZapret(args); err != nil {
		return "", err
	}
	return joinArgs(args), nil
}

// joinValues writes "--name value" as "--name=value", so that one argument is one option.
func joinValues(args []string) []string {
	var out []string
	for _, arg := range args {
		if len(out) > 0 && !strings.HasPrefix(arg, "--") && !strings.HasPrefix(arg, "%") && !strings.Contains(out[len(out)-1], "=") && strings.HasPrefix(out[len(out)-1], "--") {
			out[len(out)-1] += "=" + arg
			continue
		}
		out = append(out, arg)
	}
	return out
}

type zapretPart struct {
	name     string
	from, to int // without the --new in front
}

// zapretParts names the parts exactly as readZapret does.
func zapretParts(args []string) []zapretPart {
	var out []zapretPart
	current, real, name := 0, false, ""
	finish := func(to int) {
		if real {
			if name == "" {
				name = counterID(len(out))
			}
			out = append(out, zapretPart{name, current, to})
		}
	}
	for i, arg := range args {
		option, value, _ := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		switch {
		case option == "new":
			finish(i)
			current, real, name = i+1, false, value
		case option == "name", option == "template" && value != "":
			name = value
		case option == "blob", option == "lua-init", option == "skip", option == "template", strings.HasPrefix(arg, "%"), zapretGlobal[option], zapretStart[option]:
		default:
			real = true
		}
	}
	finish(len(args))
	return out
}

func partValues(args []string, part zapretPart) map[string]string {
	out := map[string]string{"name": part.name}
	for _, arg := range args[part.from:part.to] {
		name, value, _ := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if _, had := out[name]; !had && slices.Contains(partFields, name) {
			out[name] = value
		}
	}
	return out
}

func setFields(args []string, part zapretPart, fields map[string]string) []string {
	out := slices.Clone(args[:part.from])
	if part.from > 0 && fields["name"] != "" {
		out[len(out)-1] = "--new"
	}
	left := map[string]string{}
	for name, value := range fields {
		left[name] = strings.TrimSpace(value)
	}
	var body []string
	seen := map[string]bool{}
	for _, arg := range args[part.from:part.to] {
		name, _, _ := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		value, wanted := left[name]
		if !wanted || seen[name] {
			body = append(body, arg)
			continue
		}
		seen[name] = true
		if value != "" {
			body = append(body, "--"+name+"="+value)
		}
	}
	// What the part did not have yet goes in front of its tricks, in the order of the window.
	at := slices.IndexFunc(body, func(arg string) bool {
		return strings.HasPrefix(arg, "--lua-desync") || strings.HasPrefix(arg, "--payload") || strings.HasPrefix(arg, "--out-range")
	})
	if at < 0 {
		at = len(body)
	}
	var added []string
	for _, name := range partFields {
		if value := left[name]; value != "" && !seen[name] {
			added = append(added, "--"+name+"="+value)
		}
	}
	return slices.Concat(out, body[:at], added, body[at:], args[part.to:])
}

func changeByeDPI(args []string, c apiChange) (string, error) {
	options, err := readByeOptions(args)
	if err != nil {
		return "", err
	}
	words, err := splitArgs(c.Text)
	if err != nil {
		return "", err
	}
	added, err := readByeOptions(words)
	if err != nil {
		return "", err
	}
	sections := byeSections(options)
	if len(options) == 0 {
		sections = nil
	}
	name, trick, one := strings.Cut(c.ID, "/")
	i := slices.IndexFunc(sections, func([]byeOption) bool { return false })
	for at := range sections {
		if counterID(at) == name {
			i = at
		}
	}
	switch {
	case c.Action == "add" && (c.ID == "" || len(sections) == 0):
		sections = append(sections, added)
	case i < 0:
		return "", errNoPart
	case c.Action == "add":
		sections[i] = append(slices.Clone(sections[i]), added...)
	case !one && c.Action == "remove":
		sections = slices.Delete(slices.Clone(sections), i, i+1)
		if i == 0 && len(sections) > 0 && len(sections[0]) > 0 && sections[0][0].letter == 'A' {
			sections[0] = sections[0][1:]
		}
	case one:
		ids := newCounter()
		found := false
		for at, option := range sections[i] {
			if ids.next(option.text()) != trick {
				continue
			}
			found = true
			switch c.Action {
			case "replace":
				sections[i] = slices.Replace(slices.Clone(sections[i]), at, at+1, added...)
			case "remove":
				sections[i] = slices.Delete(slices.Clone(sections[i]), at, at+1)
			default:
				return "", errors.New("unknown change: " + c.Action)
			}
			break
		}
		if !found {
			return "", errNoPart
		}
	default:
		return "", errors.New("unknown change: " + c.Action)
	}
	var out []string
	for _, section := range sections {
		for _, option := range section {
			out = append(out, option.args()...)
		}
	}
	if options, err = readByeOptions(out); err != nil {
		return "", err
	}
	if len(options) > 0 {
		if _, err = compileByeDPI(options, openBundled(), "www.google.com"); err != nil {
			return "", err
		}
	}
	return joinArgs(out), nil
}
