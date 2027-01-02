package dpi

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Options of ciadpi that take a value, by their letter.
const byeWithValue = "ipIbcxAuTWByKHVRsdoqfntlOQeMrmagzPjC#L/w"

var byeLong = map[string]byte{
	"daemon": 'D', "pidfile": 'w', "no-domain": 'N', "no-ipv6": 'X', "no-udp": 'U', "ip": 'i', "port": 'p', "transparent": 'E',
	"conn-ip": 'I', "buf-size": 'b', "max-conn": 'c', "debug": 'x', "tfo": 'F', "auto": 'A', "auto-mode": 'L', "cache-ttl": 'u',
	"timeout": 'T', "tcp-timeout": 'T', "tls-timeout": 'W', "copy": 'B', "cache-file": 'y', "proto": 'K', "hosts": 'H', "pf": 'V',
	"round": 'R', "split": 's', "disorder": 'd', "oob": 'o', "disoob": 'q', "fake": 'f', "md5sig": 'S', "fake-sni": 'n', "tls-sni": 'n',
	"ttl": 't', "fake-data": 'l', "fake-offset": 'O', "fake-tls-mod": 'Q', "oob-data": 'e', "mod-http": 'M', "tlsrec": 'r',
	"tlsminor": 'm', "udp-fake": 'a', "def-ttl": 'g', "wait-send": 'Z', "await-int": 'z', "drop-sack": 'Y', "protect-path": 'P',
	"ipset": 'j', "connect-to": 'C', "rst": '0', "comment": '#', "cache-merge": '/',
}

// About the program's own listener or the system it runs on: another client's command line brings them, here they mean nothing.
const byeIgnored = "ipIbcxyDwNEFZzPg#/"

type byeOption struct {
	letter byte
	value  string
}

func (o byeOption) text() string {
	if strings.IndexByte(byeWithValue, o.letter) < 0 {
		return "-" + string(o.letter)
	}
	if o.letter == 'n' || o.letter == 'H' || o.letter == 'j' || o.letter == 'l' || strings.HasPrefix(o.value, "-") && o.letter == '#' {
		return "-" + string(o.letter) + " " + o.value
	}
	return "-" + string(o.letter) + o.value
}

// args keeps a value apart only where the option is written that way.
func (o byeOption) args() []string {
	if letter, value, split := strings.Cut(o.text(), " "); split {
		return []string{letter, value}
	}
	return []string{o.text()}
}

func readByeOptions(args []string) ([]byeOption, error) {
	var out []byeOption
	next := func(i *int, name string) (string, error) {
		if *i++; *i >= len(args) {
			return "", errors.New("no value for " + name)
		}
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case strings.HasPrefix(arg, "--"):
			name, value, given := strings.Cut(arg[2:], "=")
			letter, known := byeLong[name]
			if !known {
				return nil, errors.New("unknown option: " + arg)
			}
			if strings.IndexByte(byeWithValue, letter) >= 0 && !given {
				var err error
				if value, err = next(&i, arg); err != nil {
					return nil, err
				}
			}
			out = append(out, byeOption{letter, value})
		case len(arg) > 1 && arg[0] == '-':
			for j := 1; j < len(arg); j++ {
				letter := arg[j]
				if strings.IndexByte(byeWithValue, letter) >= 0 {
					value := arg[j+1:]
					if value == "" {
						var err error
						if value, err = next(&i, "-"+string(letter)); err != nil {
							return nil, err
						}
					}
					out = append(out, byeOption{letter, value})
					break
				}
				if strings.IndexByte("DNXUEFSYZ0hv", letter) < 0 {
					return nil, errors.New("unknown option: -" + string(letter))
				}
				out = append(out, byeOption{letter: letter})
			}
		default:
			return nil, errors.New("unexpected word: " + arg)
		}
	}
	return out, nil
}

func parseOffset(text string) (offset, error) {
	bad := errors.New("bad position: " + text)
	var o offset
	number, flag, flagged := strings.Cut(text, "+")
	parts := strings.Split(number, ":")
	if len(parts) > 3 {
		return o, bad
	}
	var err error
	if o.pos, err = strconv.Atoi(parts[0]); err != nil {
		return o, bad
	}
	if len(parts) > 1 {
		if o.repeat, err = strconv.Atoi(parts[1]); err != nil || o.repeat < 1 || o.repeat > 1000 {
			return o, bad
		}
	}
	if len(parts) > 2 {
		if o.skip, err = strconv.Atoi(parts[2]); err != nil || o.skip < 0 {
			return o, bad
		}
	}
	if !flagged {
		return o, nil
	}
	if flag == "" || len(flag) > 2 {
		return o, bad
	}
	switch flag[0] {
	case 's', 'h':
		o.base = flag[0]
	case 'n':
	default:
		return o, bad
	}
	if len(flag) == 2 {
		switch flag[1] {
		case 'e', 'm', 'r':
			o.part = flag[1]
		case 's':
		default:
			return o, bad
		}
	}
	return o, nil
}

// unescape reads the C escapes of ByeDPI's inline data.
func unescape(text string) []byte {
	var out []byte
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			out = append(out, text[i])
			continue
		}
		i++
		switch text[i] {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'x':
			if i+2 < len(text) {
				if v, err := strconv.ParseUint(text[i+1:i+3], 16, 8); err == nil {
					out = append(out, byte(v))
					i += 2
					continue
				}
			}
			out = append(out, 'x')
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i
			for end < len(text) && end < i+3 && text[end] >= '0' && text[end] <= '7' {
				end++
			}
			v, _ := strconv.ParseUint(text[i:end], 8, 16)
			out = append(out, byte(v))
			i = end - 1
		default:
			out = append(out, text[i])
		}
	}
	return out
}

// plan is a strategy ready for the socket engine.
type plan struct {
	groups    []*group
	timeout   time.Duration
	cacheTTL  time.Duration
	refuseUDP bool
}

// As in the original, a strategy whose tricks the system has no means for is refused, not changed.
var (
	errNoFakes   = errors.New("this system cannot send fake packets (-f)")
	errOnlyLinux = errors.New("this trick works only on Android and Linux")
)

type byeCompiler struct {
	files    files
	fakeName string
	plan     *plan
}

func compileByeDPI(options []byeOption, source files, fakeName string) (*plan, error) {
	c := &byeCompiler{files: source, fakeName: fakeName, plan: &plan{cacheTTL: 100800 * time.Second}}
	sections := byeSections(options)
	limited := true
	for i, section := range sections {
		g := &group{id: i, title: strconv.Itoa(i + 1), anyPort: true, actions: &actions{tlsMinor: -1}}
		if err := c.fill(g, section, sections, 0); err != nil {
			return nil, err
		}
		if g.detect == 0 && g.kinds == nil && g.hosts == nil && g.ips == nil && !g.onlyV4 && g.anyPort {
			limited = false
		}
		c.plan.groups = append(c.plan.groups, g)
	}
	if len(c.plan.groups) > 63 {
		return nil, errors.New("too many groups")
	}
	if limited {
		c.plan.groups = append(c.plan.groups, &group{id: len(c.plan.groups), anyPort: true})
	}
	return c.plan, nil
}

// byeSections cuts the command line where --auto starts the next group.
func byeSections(options []byeOption) [][]byeOption {
	sections := [][]byeOption{nil}
	for _, option := range options {
		if option.letter == 'A' {
			sections = append(sections, nil)
		}
		last := len(sections) - 1
		sections[last] = append(sections[last], option)
	}
	return sections
}

func list(text string) []string { return strings.Split(text, ",") }

func (c *byeCompiler) fill(g *group, options []byeOption, sections [][]byeOption, depth int) error {
	a := g.actions
	for _, option := range options {
		bad := fmt.Errorf("bad value: %s", option.text())
		number := func(low, high int) (int, error) {
			v, err := strconv.ParseInt(option.value, 0, 64)
			if err != nil || v < int64(low) || v > int64(high) {
				return 0, bad
			}
			return int(v), nil
		}
		var err error
		switch option.letter {
		case 'h', 'v':
			return errors.New("unexpected option: " + option.text())
		case 'X':
			g.onlyV4 = true
		case 'U':
			c.plan.refuseUDP = true
		case 'A':
			for _, item := range list(option.value) {
				switch {
				case strings.HasPrefix(item, "t"):
					g.detect |= detectReset
				case strings.HasPrefix(item, "r"):
					g.detect |= detectRedirect
				case strings.HasPrefix(item, "s"):
					g.detect |= detectTLS
				case strings.HasPrefix(item, "c"):
					g.detect |= detectConnect
				case strings.HasPrefix(item, "n"), strings.HasPrefix(item, "p"):
				default:
					return bad
				}
			}
		case 'L':
			for _, item := range list(option.value) {
				g.noRetry = g.noRetry || strings.HasPrefix(item, "n")
			}
		case 'B':
			if strings.HasPrefix(option.value, "i") {
				continue
			}
			n, err := number(1, len(sections))
			if err != nil || depth > 4 {
				return bad
			}
			if err = c.fill(g, sections[n-1], sections, depth+1); err != nil {
				return err
			}
		case 'u':
			n, err := number(1, math.MaxInt32)
			if err != nil {
				return err
			}
			c.plan.cacheTTL = time.Duration(n) * time.Second
		case 'T', 'W':
			value, _, _ := strings.Cut(option.value, ":")
			seconds, err := strconv.ParseFloat(value, 64)
			if err != nil || seconds < 0 || seconds > 600 {
				return bad
			}
			if option.letter == 'T' {
				c.plan.timeout = time.Duration(seconds * float64(time.Second))
			}
		case 'K':
			for _, item := range list(option.value) {
				if g.ports == nil && g.anyPort {
					g.anyPort, g.ports = false, map[bool]portSet{}
				}
				every := portSet{in: []portRange{{0, 65535}}}
				if g.kinds == nil {
					g.kinds = map[string]bool{}
				}
				switch {
				case strings.HasPrefix(item, "t"):
					g.ports[false], g.kinds[payloadTLS] = every, true
				case strings.HasPrefix(item, "h"):
					g.ports[false], g.kinds[payloadHTTP] = every, true
				case strings.HasPrefix(item, "u"):
					g.ports[true] = every
					for _, kind := range []string{payloadQUIC, payloadSTUN, payloadDiscord, payloadUnknown} {
						g.kinds[kind] = true
					}
				case strings.HasPrefix(item, "i"):
					g.onlyV4 = true
				default:
					return bad
				}
			}
			if len(g.ports) == 0 {
				g.anyPort, g.ports, g.kinds = true, nil, nil
			}
		case 'H':
			text, err := c.text(option.value)
			if err != nil {
				return err
			}
			if g.hosts == nil {
				g.hosts = &hostSet{}
			}
			g.hosts.add(text)
		case 'j':
			text, err := c.text(option.value)
			if err != nil {
				return err
			}
			var builder ipSetBuilder
			if g.ips != nil {
				builder.AddSet(g.ips)
			}
			if err = builder.add(text); err != nil {
				return err
			}
			if g.ips, err = builder.IPSet(); err != nil {
				return err
			}
		case 's', 'd', 'o', 'q', 'f':
			if option.letter == 'f' && !decoysSupported {
				return errNoFakes
			}
			at, err := parseOffset(option.value)
			if err != nil {
				return err
			}
			kind := map[byte]stepKind{'s': stepSplit, 'd': stepDisorder, 'o': stepOOB, 'q': stepDisorderOOB, 'f': stepFake}[option.letter]
			a.steps = append(a.steps, step{kind, at})
		case 't':
			if a.ttl, err = number(1, 255); err != nil {
				return err
			}
		case 'S':
			if !linuxTricks {
				return fmt.Errorf("%w: -S", errOnlyLinux)
			}
			a.md5 = true
		case 'Y':
			if !linuxTricks {
				return fmt.Errorf("%w: -Y", errOnlyLinux)
			}
			a.dropSACK = true
		case '0':
			g.refuse = true
		case 'O':
			at, err := parseOffset(option.value)
			if err != nil {
				return err
			}
			a.fakeOffset = &at
		case 'Q':
			for _, item := range list(option.value) {
				switch {
				case strings.HasPrefix(item, "r"):
					a.fakeRandom = true
				case strings.HasPrefix(item, "o"):
					a.fakeOwn = true
				case strings.HasPrefix(item, "m"):
					_, size, _ := strings.Cut(item, "=")
					if a.fakeSize, err = strconv.Atoi(size); err != nil {
						return bad
					}
				default:
					return bad
				}
			}
		case 'n':
			name := strings.ReplaceAll(option.value, "{sni}", c.fakeName)
			if !validHost(name) {
				return bad
			}
			a.fakeNames = append(a.fakeNames, name)
		case 'l':
			if a.fakeData == nil {
				if a.fakeData, err = c.bytes(option.value); err != nil {
					return err
				}
			}
		case 'e':
			value := unescape(option.value)
			if len(value) != 1 {
				return bad
			}
			a.urgent = value[0]
		case 'M':
			for _, item := range list(option.value) {
				switch {
				case strings.HasPrefix(item, "h"):
					a.http.hostCase = true
				case strings.HasPrefix(item, "d"):
					a.http.domainCase = true
				case strings.HasPrefix(item, "r"):
					a.http.removeSpace = true
				default:
					return bad
				}
			}
		case 'r':
			at, err := parseOffset(option.value)
			if err != nil {
				return err
			}
			a.records = append(a.records, at)
		case 'm':
			if a.tlsMinor, err = number(1, 255); err != nil {
				return err
			}
		case 'a':
			count, err := number(0, 100)
			if err != nil {
				return err
			}
			data := a.fakeData
			if data == nil {
				data = make([]byte, 64)
			}
			a.udpFakes, a.udpFakeTTL = nil, true
			for range count {
				a.udpFakes = append(a.udpFakes, data)
			}
		case 'V':
			ports, err := parsePorts(option.value)
			if err != nil {
				return err
			}
			if g.ports == nil {
				g.ports = map[bool]portSet{false: ports, true: ports}
			}
			for udp := range g.ports {
				g.ports[udp] = ports
			}
			g.anyPort = false
		case 'R':
			from, to, ranged := strings.Cut(option.value, "-")
			if g.rounds[0], err = strconv.Atoi(from); err != nil || g.rounds[0] < 1 {
				return bad
			}
			g.rounds[1] = g.rounds[0]
			if ranged {
				if g.rounds[1], err = strconv.Atoi(to); err != nil || g.rounds[1] < g.rounds[0] {
					return bad
				}
			}
		case 'C':
			return errors.New("connect-to is not supported: build a chain of profiles instead")
		default:
			if strings.IndexByte(byeIgnored, option.letter) < 0 {
				return errors.New("unknown option: " + option.text())
			}
		}
	}
	return nil
}

// A value of ByeDPI is ":text" in place or the name of a file; only the files of our own set can be named.
func (c *byeCompiler) text(value string) (string, error) {
	if text, inline := strings.CutPrefix(value, ":"); inline {
		return string(unescape(text)), nil
	}
	return c.files.list(value)
}

func (c *byeCompiler) bytes(value string) ([]byte, error) {
	if text, inline := strings.CutPrefix(value, ":"); inline {
		return unescape(text), nil
	}
	return c.files.blobFile(value)
}

func validHost(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return true
}
