package ppp

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/bclswl0827/govpn"
)

// Link carries whole PPP frames. Receive ends with an error once the link is gone or closed.
type Link interface {
	Send(frame []byte) error
	Receive() ([]byte, error)
	Close() error
}

type Options struct {
	Username, Password string
	// Encryption demands MPPE; without it the link is encrypted only when the server asks for that.
	Encryption bool
}

// The reasons the apps turn into words of their own.
var (
	ErrAuth       = errors.New("the server refused the username or password")
	ErrEncryption = errors.New("the server does not offer 128-bit MPPE encryption")
	ErrMethod     = errors.New("the server wants a sign-in method other than MS-CHAPv2 or CHAP")
)

const (
	protoIP   = 0x0021
	protoMPPE = 0x00fd
	protoIPCP = 0x8021
	protoCCP  = 0x80fd
	protoLCP  = 0xc021
	protoPAP  = 0xc023
	protoCHAP = 0xc223

	confRequest = 1
	confAck     = 2
	confNak     = 3
	confReject  = 4
	termRequest = 5
	termAck     = 6
	protoReject = 8
	echoRequest = 9
	echoReply   = 10

	optMRU       = 1
	optAuth      = 3
	optMagic     = 5
	optPFC       = 7
	optACFC      = 8
	optMPPE      = 18
	optIPAddress = 3
	optDNS1      = 129
	optDNS2      = 131

	mppeBits = 0x01000040 // stateless, 128 bits

	linkMTU    = 1400
	resendWait = 2 * time.Second
	echoWait   = 20 * time.Second
	silence    = 75 * time.Second
)

type option struct {
	kind  byte
	value []byte
}

func readOptions(body []byte) ([]option, bool) {
	var out []option
	for len(body) > 0 {
		if len(body) < 2 || body[1] < 2 || int(body[1]) > len(body) {
			return nil, false
		}
		out = append(out, option{body[0], body[2:body[1]]})
		body = body[body[1]:]
	}
	return out, true
}

func writeOptions(options []option) []byte {
	var out []byte
	for _, o := range options {
		out = append(append(out, o.kind, byte(len(o.value)+2)), o.value...)
	}
	return out
}

func message(code, id byte, body []byte) []byte {
	out := make([]byte, 4, 4+len(body))
	out[0], out[1] = code, id
	binary.BigEndian.PutUint16(out[2:], uint16(4+len(body)))
	return append(out, body...)
}

func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// control is one of the option negotiations: LCP, CCP or IPCP.
type control struct {
	protocol    uint16
	id          byte
	options     []option
	asked       bool
	mine, peers bool
}

func (c *control) open() bool { return c.mine && c.peers }

// conn is the client's end of a PPP link and the packet device its IP stack reads and writes.
type conn struct {
	link    Link
	options Options

	access         sync.Mutex
	lcp, ccp, ipcp control
	auth           []byte // what the server asked for, nil for nothing
	authRefused    int
	authenticated  bool
	peerMRU        int
	authenticator  []byte
	peerChallenge  []byte
	response       []byte
	up, down       *mppe
	encrypted      bool
	heard          time.Time
	ready          bool

	established chan struct{}
	failed      chan struct{}
	failure     error
	failOnce    sync.Once
	packets     chan []byte
}

// Dial negotiates PPP over the link and returns a network session inside it. The link is closed with the session.
func Dial(ctx context.Context, link Link, options Options) (*govpn.Session, error) {
	magic := make([]byte, 4)
	_, _ = rand.Read(magic)
	c := &conn{
		link: link, options: options, peerMRU: linkMTU,
		lcp:         control{protocol: protoLCP, options: []option{{optMRU, u16(linkMTU)}, {optMagic, magic}}},
		ccp:         control{protocol: protoCCP, options: []option{{optMPPE, u32(mppeBits)}}},
		ipcp:        control{protocol: protoIPCP, options: []option{{optIPAddress, make([]byte, 4)}, {optDNS1, make([]byte, 4)}, {optDNS2, make([]byte, 4)}}},
		established: make(chan struct{}), failed: make(chan struct{}), packets: make(chan []byte, 1024),
	}
	go c.receive()
	go c.keep()
	select {
	case <-c.established:
	case <-c.failed:
		return nil, c.failure
	case <-ctx.Done():
		err := ctx.Err()
		c.access.Lock()
		if c.heard.IsZero() {
			err = errors.New("the server does not answer")
		}
		c.access.Unlock()
		c.fail(err)
		return nil, err
	}
	c.access.Lock()
	address, _ := netip.AddrFromSlice(c.ipcp.options[0].value)
	mtu := min(linkMTU, c.peerMRU)
	c.access.Unlock()
	done := make(chan error, 1)
	go func() {
		<-c.failed
		done <- c.failure
	}()
	return govpn.NewSession([]netip.Prefix{netip.PrefixFrom(address, 32)}, uint32(mtu), c, c.Close, done)
}

func (c *conn) fail(err error) {
	c.failOnce.Do(func() {
		c.failure = err
		close(c.failed)
		_ = c.link.Close()
	})
}

func (c *conn) Close() error {
	c.access.Lock()
	c.send(protoLCP, message(termRequest, 255, nil))
	c.access.Unlock()
	c.fail(net.ErrClosed)
	return nil
}

func (c *conn) Receive(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-c.packets:
		return packet, nil
	case <-c.failed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *conn) Inject(_ context.Context, packet []byte) error {
	select {
	case <-c.failed:
		return net.ErrClosed
	default:
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.encrypted {
		c.send(protoMPPE, c.up.seal(protoIP, packet))
	} else {
		c.send(protoIP, packet)
	}
	return nil
}

func (c *conn) send(protocol uint16, body []byte) {
	frame := make([]byte, 4, 4+len(body))
	frame[0], frame[1] = 0xff, 0x03
	binary.BigEndian.PutUint16(frame[2:], protocol)
	// A frame that could not go out is lost like any other; a dead link shows itself in Receive.
	_ = c.link.Send(append(frame, body...))
}

func (c *conn) ask(layer *control) {
	layer.asked = true
	layer.id++
	c.send(layer.protocol, message(confRequest, layer.id, writeOptions(layer.options)))
}

// keep repeats unanswered requests while the link comes up and then watches that the server is still there.
func (c *conn) keep() {
	c.access.Lock()
	c.ask(&c.lcp)
	c.access.Unlock()
	ticker := time.NewTicker(resendWait)
	defer ticker.Stop()
	var echoed time.Time
	for {
		select {
		case <-c.failed:
			return
		case <-ticker.C:
		}
		c.access.Lock()
		if c.ready {
			quiet := time.Since(c.heard)
			if quiet > silence {
				c.access.Unlock()
				c.fail(errors.New("the server went silent"))
				return
			}
			if quiet > echoWait && time.Since(echoed) > echoWait {
				echoed = time.Now()
				c.send(protoLCP, message(echoRequest, 1, c.magic()))
			}
		} else {
			for _, layer := range []*control{&c.lcp, &c.ccp, &c.ipcp} {
				if layer.asked && !layer.mine {
					c.ask(layer)
				}
			}
		}
		c.access.Unlock()
	}
}

func (c *conn) magic() []byte {
	for _, o := range c.lcp.options {
		if o.kind == optMagic {
			return o.value
		}
	}
	return make([]byte, 4)
}

func (c *conn) receive() {
	for {
		frame, err := c.link.Receive()
		if err != nil {
			c.fail(err)
			return
		}
		if len(frame) > 1 && frame[0] == 0xff && frame[1] == 0x03 {
			frame = frame[2:]
		}
		c.access.Lock()
		c.heard = time.Now()
		packet, err := c.handle(frame)
		c.access.Unlock()
		if err != nil {
			c.fail(err)
			return
		}
		if packet == nil {
			continue
		}
		select {
		case c.packets <- packet:
		default: // the stack is behind: dropped as a router would
		}
	}
}

// cutProtocol splits the protocol number, one byte long where its first byte is odd, from the rest.
func cutProtocol(frame []byte) (uint16, []byte, bool) {
	if len(frame) > 0 && frame[0]&1 == 1 {
		return uint16(frame[0]), frame[1:], true
	}
	if len(frame) < 2 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint16(frame), frame[2:], true
}

func (c *conn) handle(frame []byte) (packet []byte, err error) {
	protocol, body, ok := cutProtocol(frame)
	if !ok {
		return nil, nil
	}
	if protocol == protoMPPE {
		if c.down == nil {
			return nil, nil
		}
		plain, err := c.down.open(body)
		if err != nil {
			return nil, nil
		}
		if protocol, body, ok = cutProtocol(plain); !ok {
			return nil, nil
		}
	} else if protocol == protoIP && c.encrypted {
		// Anyone on the way could have put it there.
		return nil, nil
	}
	if protocol == protoIP {
		if !c.ready || len(body) < 20 || body[0]>>4 != 4 {
			return nil, nil
		}
		// The server may pad a short packet.
		if length := int(binary.BigEndian.Uint16(body[2:])); length >= 20 && length < len(body) {
			body = body[:length]
		}
		return body, nil
	}
	if len(body) < 4 {
		return nil, nil
	}
	code, id, length := body[0], body[1], int(binary.BigEndian.Uint16(body[2:]))
	if length < 4 || length > len(body) {
		return nil, nil
	}
	value := body[4:length]
	switch protocol {
	case protoLCP:
		return nil, c.handleLCP(code, id, value)
	case protoCHAP:
		return nil, c.handleCHAP(code, id, value)
	case protoCCP:
		if c.authenticated {
			return nil, c.handleCCP(code, id, value)
		}
	case protoIPCP:
		if c.authenticated {
			return nil, c.handleIPCP(code, id, value)
		}
	default:
		// IPv6 and the like: say so, otherwise the server keeps asking.
		if c.lcp.open() {
			c.lcp.id++
			c.send(protoLCP, message(protoReject, c.lcp.id, append(u16(protocol), body[:length]...)))
		}
	}
	return nil, nil
}

// settle handles the answers to our own request and reports that the negotiation moved on.
func (c *conn) settle(layer *control, code, id byte, value []byte, fallback func(option) []byte) bool {
	if id != layer.id || layer.mine {
		return false
	}
	options, ok := readOptions(value)
	if !ok {
		return false
	}
	switch code {
	case confAck:
		layer.mine = true
		return true
	case confNak:
		for _, suggested := range options {
			for i := range layer.options {
				if layer.options[i].kind == suggested.kind && len(suggested.value) == len(layer.options[i].value) {
					layer.options[i].value = append([]byte(nil), fallback(suggested)...)
				}
			}
		}
	case confReject:
		kept := layer.options[:0]
		for _, mine := range layer.options {
			refused := false
			for _, o := range options {
				refused = refused || o.kind == mine.kind
			}
			if !refused {
				kept = append(kept, mine)
			}
		}
		layer.options = kept
	default:
		return false
	}
	c.ask(layer)
	return true
}

func asSuggested(o option) []byte { return o.value }

func (c *conn) handleLCP(code, id byte, value []byte) error {
	switch code {
	case confRequest:
		options, ok := readOptions(value)
		if !ok {
			return nil
		}
		var refused, wrong []option
		var auth []byte
		mru := linkMTU
		for _, o := range options {
			switch o.kind {
			case optMRU:
				if len(o.value) == 2 {
					mru = int(binary.BigEndian.Uint16(o.value))
				}
			case optAuth:
				auth = o.value
				if string(auth) == "\xc2\x23\x81" || (string(auth) == "\xc2\x23\x05" && !c.options.Encryption) {
					break
				}
				wrong = append(wrong, option{optAuth, []byte{0xc2, 0x23, 0x81}})
			case 2, optMagic, optPFC, optACFC:
				// Frames go out whole in any case.
			default:
				refused = append(refused, o)
			}
		}
		if len(refused) > 0 {
			c.send(protoLCP, message(confReject, id, writeOptions(refused)))
			return nil
		}
		if len(wrong) > 0 {
			if c.authRefused++; c.authRefused > 4 {
				return ErrMethod
			}
			c.send(protoLCP, message(confNak, id, writeOptions(wrong)))
			return nil
		}
		if mru < 576 {
			mru = 576
		}
		c.auth, c.peerMRU, c.lcp.peers = append([]byte(nil), auth...), mru, true
		c.send(protoLCP, message(confAck, id, value))
		if c.lcp.open() && len(auth) == 0 {
			return c.signedIn()
		}
	case confAck, confNak, confReject:
		if c.settle(&c.lcp, code, id, value, asSuggested) && c.lcp.open() && len(c.auth) == 0 {
			return c.signedIn()
		}
	case termRequest:
		c.send(protoLCP, message(termAck, id, nil))
		return errors.New("the server closed the connection")
	case protoReject:
		if len(value) >= 2 && binary.BigEndian.Uint16(value) == protoCCP && !c.encrypted {
			if c.options.Encryption {
				return ErrEncryption
			}
			c.ccp.asked = false
			return c.advance()
		}
	case echoRequest:
		if len(value) >= 4 {
			value = append(append([]byte(nil), c.magic()...), value[4:]...)
		}
		c.send(protoLCP, message(echoReply, id, value))
	}
	return nil
}

func (c *conn) handleCHAP(code, id byte, value []byte) error {
	microsoft := string(c.auth) == "\xc2\x23\x81"
	switch code {
	case 1: // Challenge
		if len(c.auth) == 0 || len(value) < 1 || len(value) < 1+int(value[0]) {
			return nil
		}
		challenge := append([]byte(nil), value[1:1+int(value[0])]...)
		if c.authenticated && microsoft {
			return nil // only plain CHAP asks again while the link is up
		}
		var answer []byte
		if microsoft {
			if len(challenge) != 16 {
				return ErrMethod
			}
			// A repeated challenge gets the same answer: the server may be checking the first one already.
			if string(challenge) != string(c.authenticator) {
				c.authenticator, c.peerChallenge = challenge, make([]byte, 16)
				_, _ = rand.Read(c.peerChallenge)
				c.response = ntResponse(challenge, c.peerChallenge, c.options.Username, c.options.Password)
			}
			answer = append(append(append(append(answer, c.peerChallenge...), make([]byte, 8)...), c.response...), 0)
		} else {
			digest := md5.Sum(append(append([]byte{id}, c.options.Password...), challenge...))
			answer = digest[:]
		}
		body := append([]byte{byte(len(answer))}, answer...)
		c.send(protoCHAP, message(2, id, append(body, c.options.Username...)))
	case 3: // Success
		if c.authenticated || len(c.auth) == 0 {
			return nil
		}
		if microsoft {
			if c.response == nil {
				return nil
			}
			want := authenticatorResponse(c.authenticator, c.peerChallenge, c.response, c.options.Username, c.options.Password)
			if !checkAuthenticator(string(value), want) {
				return errors.New("the server does not know the password: it may be somebody else's")
			}
			up, down := mppeKeys(c.options.Password, c.response)
			c.up, c.down = newMPPE(up), newMPPE(down)
		}
		return c.signedIn()
	case 4: // Failure
		return ErrAuth
	}
	return nil
}

// signedIn starts the negotiations that follow authentication.
func (c *conn) signedIn() error {
	if c.authenticated {
		return nil
	}
	c.authenticated = true
	if c.options.Encryption {
		if c.up == nil {
			return ErrEncryption
		}
		// The address is asked for once the link is encrypted: servers drop the question before that.
		c.ask(&c.ccp)
		return nil
	}
	c.ask(&c.ipcp)
	return nil
}

func (c *conn) handleCCP(code, id byte, value []byte) error {
	switch code {
	case confRequest:
		options, ok := readOptions(value)
		if !ok {
			return nil
		}
		var refused []option
		offered := uint32(0)
		for _, o := range options {
			if o.kind == optMPPE && len(o.value) == 4 && c.up != nil {
				offered = binary.BigEndian.Uint32(o.value)
			} else {
				refused = append(refused, o)
			}
		}
		switch {
		case len(refused) > 0:
			c.send(protoCCP, message(confReject, id, writeOptions(refused)))
			return nil
		case offered == 0:
			// Nothing of it left: agreeing to an empty list would only be agreeing to no compression.
			if c.options.Encryption {
				c.send(protoCCP, message(confNak, id, writeOptions([]option{{optMPPE, u32(mppeBits)}})))
				return nil
			}
			c.send(protoCCP, message(confReject, id, value))
			return nil
		case offered != mppeBits:
			c.send(protoCCP, message(confNak, id, writeOptions([]option{{optMPPE, u32(mppeBits)}})))
			if !c.ccp.asked {
				c.ask(&c.ccp)
			}
			return nil
		}
		c.ccp.peers = true
		c.send(protoCCP, message(confAck, id, value))
		if !c.ccp.asked {
			c.ask(&c.ccp)
		}
	case confNak, confReject:
		if id != c.ccp.id || c.ccp.mine {
			return nil
		}
		if options, ok := readOptions(value); ok && code == confNak {
			for _, o := range options {
				if o.kind == optMPPE && len(o.value) == 4 && binary.BigEndian.Uint32(o.value)&mppeBits == mppeBits {
					c.ask(&c.ccp)
					return nil
				}
			}
		}
		if c.options.Encryption {
			return ErrEncryption
		}
		c.ccp.asked = false
	case confAck:
		if id == c.ccp.id {
			c.ccp.mine = true
		}
	case termRequest:
		c.send(protoCCP, message(termAck, id, nil))
		if c.encrypted || c.options.Encryption {
			return ErrEncryption
		}
	}
	return c.advance()
}

func (c *conn) handleIPCP(code, id byte, value []byte) error {
	switch code {
	case confRequest:
		options, ok := readOptions(value)
		if !ok {
			return nil
		}
		var refused []option
		for _, o := range options {
			if o.kind != optIPAddress {
				refused = append(refused, o)
			}
		}
		if len(refused) > 0 {
			c.send(protoIPCP, message(confReject, id, writeOptions(refused)))
			return nil
		}
		c.ipcp.peers = true
		c.send(protoIPCP, message(confAck, id, value))
	case confAck, confNak, confReject:
		c.settle(&c.ipcp, code, id, value, asSuggested)
		if len(c.ipcp.options) == 0 || c.ipcp.options[0].kind != optIPAddress {
			return errors.New("the server gives no IPv4 address")
		}
	}
	return c.advance()
}

// advance opens the link to traffic once everything asked for is agreed on.
func (c *conn) advance() error {
	if c.ccp.open() {
		c.encrypted = true
		if !c.ipcp.asked {
			c.ask(&c.ipcp)
		}
	}
	if c.ready || !c.ipcp.open() || ((c.options.Encryption || c.ccp.asked) && !c.encrypted) {
		return nil
	}
	if address, _ := netip.AddrFromSlice(c.ipcp.options[0].value); address.IsUnspecified() {
		return fmt.Errorf("the server gives no IPv4 address")
	}
	c.ready = true
	close(c.established)
	return nil
}
