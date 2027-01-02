package dpi

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// A packet engine sees and makes packets; an ordinary socket can only cut, reorder and, on some systems, fake. This turns
// a strategy of zapret2 into the nearest thing a socket can do: the same filters, the same places to cut, fakes where the
// system sends them, and for UDP, where a fake is just one more datagram, the very same bytes.

var zapretKinds = map[string]string{
	payloadTLS: payloadTLS, payloadHTTP: payloadHTTP, payloadQUIC: payloadQUIC, payloadSTUN: payloadSTUN,
	payloadDiscord: payloadDiscord, payloadUnknown: payloadUnknown,
}

var zapretL7 = map[string]string{
	"tls": payloadTLS, "http": payloadHTTP, "quic": payloadQUIC, "stun": payloadSTUN, "discord": payloadDiscord, "unknown": payloadUnknown,
}

func kindSet(text string, table map[string]string) map[string]bool {
	set := map[string]bool{}
	for _, name := range strings.Split(text, ",") {
		if name == "all" {
			return nil
		}
		if kind, known := table[name]; known {
			set[kind] = true
		}
	}
	return set
}

// marker reads a place in zapret2's words: a number, or a name with an optional shift.
func marker(text string) (offset, bool) {
	name, shift := text, 0
	if at := strings.IndexAny(text[min(1, len(text)):], "+-"); at >= 0 {
		name = text[:at+1]
		n, err := strconv.Atoi(text[at+1:])
		if err != nil {
			return offset{}, false
		}
		shift = n
	}
	switch name {
	case "host":
		return offset{pos: shift, base: 'h'}, true
	case "endhost":
		return offset{pos: shift, base: 'h', part: 'e'}, true
	// A socket strategy counts from the name; its middle is inside the second level of most names.
	case "midsld", "sld":
		return offset{pos: shift, base: 'h', part: 'm'}, true
	case "endsld":
		return offset{pos: shift, base: 'h', part: 'e'}, true
	case "sniext", "extlen":
		return offset{pos: shift - 9, base: 's'}, true
	case "method":
		return offset{pos: shift}, true
	}
	n, err := strconv.Atoi(text)
	return offset{pos: n}, err == nil
}

func markers(text string) []offset {
	var out []offset
	for _, item := range strings.Split(text, ",") {
		if at, ok := marker(item); ok {
			out = append(out, at)
		}
	}
	return out
}

func (s *zapretStrategy) blob(source files, names map[string]string, name string) []byte {
	if number, isHex := strings.CutPrefix(name, "0x"); isHex {
		content, _ := hex.DecodeString(number)
		return content
	}
	if content, ok := s.blobs[name]; ok {
		return content
	}
	switch name {
	case "fake_default_tls":
		return defaultFakeTLS
	case "fake_default_http":
		return defaultFakeHTTP
	case "fake_default_quic":
		return append([]byte{0x40}, make([]byte, 619)...)
	}
	file := s.files[name]
	if file == "" {
		file = names[name]
	}
	content, _ := source.blobFile(file)
	return content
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

func (s *zapretStrategy) translate(source files, with settings) (*plan, error) {
	p := &plan{}
	names := source.blobs()
	lists := map[string]*hostSet{}
	sets := map[string]*ipSetBuilder{}
	missed := map[string]bool{}
	for _, profile := range s.profiles {
		if profile.template || profile.skip {
			continue
		}
		g := &group{id: len(p.groups), title: profile.name, ports: map[bool]portSet{}}
		var include, exclude hostSet
		var ips, notIPs ipSetBuilder
		ipsGiven, notIPsGiven := false, false
		kinds := map[string]bool(nil)
		byKinds := map[string]int{}
		for _, option := range s.flatten(profile, 0) {
			switch option.name {
			case "filter-tcp", "filter-udp":
				ports, err := parsePorts(with.expand(option.value))
				if err != nil {
					return nil, err
				}
				udp := option.name == "filter-udp"
				was := g.ports[udp]
				g.ports[udp] = portSet{in: append(was.in, ports.in...), out: append(was.out, ports.out...)}
			case "filter-l3":
				g.onlyV4 = option.value == "ipv4"
				g.onlyV6 = option.value == "ipv6"
			case "filter-l7":
				g.kinds = kindSet(option.value, zapretL7)
			case "hostlist", "hostlist-exclude":
				base := baseName(option.value)
				set := lists[base]
				if set == nil {
					content, err := with.listContent(source, base)
					if err != nil {
						return nil, err
					}
					set = &hostSet{}
					set.add(content)
					lists[base] = set
				}
				target := &include
				if option.name == "hostlist-exclude" {
					target = &exclude
				}
				if target.names == nil {
					target.names = map[string]bool{}
				}
				for name := range set.names {
					target.names[name] = true
				}
			case "hostlist-domains":
				include.add(option.value)
			case "hostlist-exclude-domains":
				exclude.add(option.value)
			case "ipset", "ipset-exclude":
				base := baseName(option.value)
				content, err := with.listContent(source, base)
				if err != nil {
					return nil, err
				}
				if strings.TrimSpace(content) == "" {
					continue
				}
				builder := sets[base]
				if builder == nil {
					builder = &ipSetBuilder{}
					if err = builder.add(content); err != nil {
						return nil, err
					}
					sets[base] = builder
				}
				set, err := builder.IPSet()
				if err != nil {
					return nil, err
				}
				if option.name == "ipset" {
					ips.AddSet(set)
					ipsGiven = true
				} else {
					notIPs.AddSet(set)
					notIPsGiven = true
				}
			case "ipset-ip":
				if err := ips.add(option.value); err != nil {
					return nil, err
				}
				ipsGiven = true
			case "ipset-exclude-ip":
				if err := notIPs.add(option.value); err != nil {
					return nil, err
				}
				notIPsGiven = true
			case "payload":
				kinds = kindSet(option.value, zapretKinds)
			case "lua-desync":
				key := fmt.Sprint(kinds)
				at, known := byKinds[key]
				if !known {
					at = len(g.variants)
					byKinds[key] = at
					g.variants = append(g.variants, variant{kinds: kinds, actions: actions{tlsMinor: -1}})
				}
				if why := s.apply(&g.variants[at].actions, option.value, source, names, g.onlyUDP()); why != "" && !missed[why] {
					missed[why] = true
					p.warnings = append(p.warnings, why)
				} else if why == "" {
					p.noteRough(option.value)
				}
			}
		}
		if len(g.ports) == 0 {
			g.anyPort = true
		}
		if include.names != nil {
			g.hosts = &include
		}
		if exclude.names != nil {
			g.notHosts = &exclude
		}
		var err error
		if ipsGiven {
			if g.ips, err = ips.IPSet(); err != nil {
				return nil, err
			}
		}
		if notIPsGiven {
			if g.notIPs, err = notIPs.IPSet(); err != nil {
				return nil, err
			}
		}
		for i := range g.variants {
			g.shapesUDP = g.shapesUDP || g.variants[i].udpShape != nil
			g.variants[i].arrange()
		}
		p.groups = append(p.groups, g)
	}
	if len(p.groups) == 0 {
		return nil, errors.New("every part of the strategy is switched off")
	}
	p.approximated = true
	return p, nil
}

type roughTrick struct {
	name string
	lost []string
}

// keptParameters are what the tricks of ordinary sockets follow; the rest of a trick's own ones needs forged packets.
var keptParameters = map[string]bool{"pos": true, "blob": true, "repeats": true, "tls_mod": true, "host": true, "increment": true, "min": true,
	"max": true, "pattern": true, "pattern_offset": true, "tcp_md5": true, "optional": true, "dir": true, "payload": true, "strategy": true}

func (p *plan) noteRough(text string) {
	parts := strings.Split(text, ":")
	at := slices.IndexFunc(p.rough, func(one roughTrick) bool { return one.name == parts[0] })
	for _, part := range parts[1:] {
		name, _, _ := strings.Cut(part, "=")
		if keptParameters[name] || at >= 0 && slices.Contains(p.rough[at].lost, name) {
			continue
		}
		if at < 0 {
			p.rough = append(p.rough, roughTrick{name: parts[0]})
			at = len(p.rough) - 1
		}
		p.rough[at].lost = append(p.rough[at].lost, name)
	}
}

func count(arguments map[string]string, name string) int {
	n, err := strconv.Atoi(arguments[name])
	if err != nil || n < 1 {
		return 1
	}
	return min(n, 30)
}

func (a *actions) shape() *datagramShape {
	if a.udpShape == nil {
		a.udpShape = &datagramShape{}
	}
	return a.udpShape
}

// apply adds one trick; it returns what had to be left out.
func (s *zapretStrategy) apply(a *actions, text string, source files, names map[string]string, udpOnly bool) string {
	parts := strings.Split(text, ":")
	arguments := map[string]string{}
	for _, part := range parts[1:] {
		name, value, _ := strings.Cut(part, "=")
		arguments[name] = value
	}
	cut := func(kind stepKind, fallback string) {
		position := arguments["pos"]
		if position == "" {
			position = fallback
		}
		for _, at := range markers(position) {
			a.steps = append(a.steps, step{kind, at})
		}
	}
	fake := func() {
		content := s.blob(source, names, arguments["blob"])
		if isTLSHello(content) && !isForeignKind(content) {
			a.fakeData = content
		}
		for _, mod := range strings.Split(arguments["tls_mod"], ",") {
			if name, ok := strings.CutPrefix(mod, "sni="); ok && validHost(name) {
				a.fakeNames = []string{name}
			}
			a.fakeRandom = a.fakeRandom || mod == "rnd"
		}
		a.steps = append(a.steps, step{stepFake, offset{pos: 1}})
	}
	switch parts[0] {
	case "fake":
		content := s.blob(source, names, arguments["blob"])
		if content == nil {
			return "no such fake: " + arguments["blob"]
		}
		// Which of the two is used is known once the flow is: UDP flows send these, TCP ones the steps.
		for range count(arguments, "repeats") {
			a.udpFakes = append(a.udpFakes, content)
		}
		fake()
	case "multisplit", "tcpseg":
		cut(stepSplit, "2")
	case "multidisorder", "multidisorder_legacy":
		cut(stepDisorder, "2")
	case "fakedsplit":
		cut(stepFake, "2")
	case "fakeddisorder":
		cut(stepDisorder, "2")
	case "hostfakesplit":
		a.fakeNames = nil
		a.steps = append(a.steps, step{stepSplit, offset{base: 'h'}}, step{stepFake, offset{base: 'h', part: 'e'}})
		if name := arguments["host"]; validHost(name) {
			a.fakeNames = []string{name}
		}
	case "oob":
		a.steps = append(a.steps, step{stepOOB, offset{pos: 1}})
	case "http_hostcase":
		a.http.hostCase = true
	case "http_domcase":
		a.http.domainCase = true
	case "udplen":
		shape := a.shape()
		shape.grow = 2
		for name, to := range map[string]*int{"increment": &shape.grow, "min": &shape.shortest, "max": &shape.longest} {
			if value, err := strconv.Atoi(arguments[name]); err == nil {
				*to = value
			}
		}
		shape.fill = s.blob(source, names, arguments["pattern"])
		if from, err := strconv.Atoi(arguments["pattern_offset"]); err == nil && from > 0 && from < len(shape.fill) {
			shape.fill = append(shape.fill[from:len(shape.fill):len(shape.fill)], shape.fill[:from]...)
		}
	case "drop":
		if !udpOnly {
			return "needs the packet engine: " + parts[0]
		}
		a.shape().drop = true
	case "send":
		if !udpOnly {
			return "needs the packet engine: " + parts[0]
		}
		a.shape().copies = count(arguments, "repeats")
	case "pass":
	default:
		return "needs the packet engine: " + parts[0]
	}
	return ""
}

func isForeignKind(content []byte) bool { return len(content) < 100 }

// arrange puts the steps in the order of the data, and leaves one of those that fall in the same place, the stronger one.
func (v *variant) arrange() {
	a := &v.actions
	a.md5 = true
	if len(a.steps) == 0 {
		return
	}
	rank := func(at offset) int {
		switch {
		case at.base == 0 && at.pos >= 0:
			return at.pos
		case at.base == 0:
			return 1_000_000 + at.pos
		case at.part == 0:
			return 10_000 + at.pos
		case at.part == 'm':
			return 20_000 + at.pos
		default:
			return 30_000 + at.pos
		}
	}
	best := map[int]step{}
	var order []int
	for _, one := range a.steps {
		key := rank(one.at)
		was, taken := best[key]
		if !taken {
			order = append(order, key)
		}
		if !taken || one.kind > was.kind {
			best[key] = one
		}
	}
	for i := 1; i < len(order); i++ {
		for j := i; j > 0 && order[j] < order[j-1]; j-- {
			order[j], order[j-1] = order[j-1], order[j]
		}
	}
	a.steps = a.steps[:0]
	for _, key := range order {
		a.steps = append(a.steps, best[key])
	}
	// One fake at the front and nothing after it would leave the name whole in the next packet.
	if len(a.steps) == 1 && a.steps[0].at.base == 0 {
		a.steps = append(a.steps, step{stepDisorder, offset{base: 'h', part: 'm'}})
	}
}
