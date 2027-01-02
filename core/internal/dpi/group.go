package dpi

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"go4.org/netipx"
)

// offset is a place in the first payload, in ByeDPI's words: number[:repeats:skip][+flag].
type offset struct {
	pos, repeat, skip int
	// 's' counts from the server name of TLS, 'h' from the name in TLS or HTTP, 0 from the start of the data.
	base byte
	// 'e' the end, 'm' the middle, 'r' a random place of it, 0 its start.
	part byte
}

type stepKind byte

const (
	stepSplit stepKind = iota
	stepDisorder
	stepOOB
	stepDisorderOOB
	stepFake
)

type step struct {
	kind stepKind
	at   offset
}

// actions are what is done to the first payload of one kind.
type actions struct {
	steps    []step
	records  []offset
	http     httpChanges
	tlsMinor int // -1 leaves it
	ttl      int
	md5      bool
	// What a fake carries: bytes of its own, the client's hello, or a hello of ours with one of the names.
	fakeData   []byte
	fakeNames  []string
	fakeRandom bool
	fakeOwn    bool
	fakeSize   int
	fakeOffset *offset
	urgent     byte
	dropSACK   bool
	// Sent ahead of the first datagram of a flow.
	udpFakes   [][]byte
	udpFakeTTL bool
}

const (
	detectReset = 1 << iota
	detectRedirect
	detectTLS
	detectConnect
)

// group is a set of tricks with the connections it is for.
type group struct {
	id      int
	title   string
	detect  int
	noRetry bool
	ports   map[bool]portSet // by "is UDP"; a missing entry means the network is not served
	anyPort bool
	kinds   map[string]bool // nil for any
	onlyV4  bool
	hosts   *hostSet
	ips     *netipx.IPSet
	rounds  [2]int
	refuse  bool
	actions *actions // nil for none
}

type flow struct {
	addr netip.AddrPort
	udp  bool
	host string
	kind string
}

func (g *group) matches(f flow) bool {
	if !g.anyPort {
		ports, served := g.ports[f.udp]
		if !served || !ports.has(f.addr.Port()) {
			return false
		}
	}
	addr := f.addr.Addr().Unmap()
	if g.onlyV4 && !addr.Is4() {
		return false
	}
	if g.kinds != nil && !g.kinds[f.kind] {
		return false
	}
	if g.hosts != nil && !g.hosts.has(f.host) {
		return false
	}
	return g.ips == nil || g.ips.Contains(addr)
}

type portRange struct{ from, to uint16 }

// portSet follows zapret2: numbers and ranges by commas, "~" in front turns one around, "*" is any.
type portSet struct {
	in, out []portRange
}

func (p portSet) has(port uint16) bool {
	within := func(list []portRange) bool {
		for _, r := range list {
			if port >= r.from && port <= r.to {
				return true
			}
		}
		return false
	}
	if within(p.in) {
		return true
	}
	return len(p.out) > 0 && !within(p.out)
}

func parsePorts(text string) (portSet, error) {
	var set portSet
	for _, item := range strings.Split(text, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		negated := strings.HasPrefix(item, "~")
		item = strings.TrimPrefix(item, "~")
		r := portRange{0, 65535}
		if item != "*" {
			from, to, ranged := strings.Cut(item, "-")
			if !ranged {
				to = from
			}
			a, err := strconv.ParseUint(from, 10, 16)
			if err != nil {
				return set, errors.New("bad port: " + item)
			}
			b, err := strconv.ParseUint(to, 10, 16)
			if err != nil || b < a {
				return set, errors.New("bad port: " + item)
			}
			r = portRange{uint16(a), uint16(b)}
		}
		if negated {
			set.out = append(set.out, r)
		} else {
			set.in = append(set.in, r)
		}
	}
	if len(set.in)+len(set.out) == 0 {
		return set, errors.New("no ports")
	}
	return set, nil
}

// hostSet holds names with everything below them; "^name" is the name alone.
type hostSet struct{ names map[string]bool }

func (h *hostSet) add(text string) {
	if h.names == nil {
		h.names = make(map[string]bool)
	}
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		line, _, _ = strings.Cut(line, "#")
		for _, name := range strings.Fields(line) {
			name = strings.ToLower(strings.Trim(name, "."))
			if name != "" && !strings.HasPrefix(name, "//") {
				h.names[name] = true
			}
		}
	}
}

func (h *hostSet) has(host string) bool {
	if host == "" {
		return false
	}
	if h.names["^"+host] {
		return true
	}
	for {
		if h.names[host] {
			return true
		}
		_, rest, more := strings.Cut(host, ".")
		if !more {
			return false
		}
		host = rest
	}
}

type ipSetBuilder struct{ netipx.IPSetBuilder }

func (b *ipSetBuilder) add(text string) error {
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		line, _, _ = strings.Cut(line, "#")
		for _, item := range strings.Fields(line) {
			if prefix, err := netip.ParsePrefix(item); err == nil {
				b.AddPrefix(prefix.Masked())
			} else if addr, err := netip.ParseAddr(item); err == nil {
				b.Add(addr)
			} else if r, err := netipx.ParseIPRange(item); err == nil {
				b.AddRange(r)
			} else {
				return errors.New("bad address: " + item)
			}
		}
	}
	return nil
}
