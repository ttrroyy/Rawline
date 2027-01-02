package obfs

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"RawlineCore/internal/ppp"

	"github.com/bclswl0827/govpn"
	"github.com/bclswl0827/govpn/protocols/ikev2"
	"github.com/bclswl0827/govpn/protocols/l2tp"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type ipsecOptions struct {
	option.DialerOptions
	option.ServerOptions
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	PSK      string `json:"psk,omitempty"`
	LocalID  string `json:"local_id,omitempty"`
	RemoteID string `json:"remote_id,omitempty"`
	CA       string `json:"ca,omitempty"`
	// PPTP without MPPE: some providers' servers have none.
	NoEncryption bool `json:"no_encryption,omitempty"`
}

func registerIPsec(registry *outbound.Registry) {
	for _, protocol := range []string{"l2tp", "ikev2", "pptp"} {
		outbound.Register[ipsecOptions](registry, protocol, func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options ipsecOptions) (adapter.Outbound, error) {
			return newIPsec(ctx, protocol, tag, options)
		})
	}
}

type ipsecOutbound struct {
	outbound.Adapter
	ctx     context.Context
	cancel  context.CancelFunc
	start   func(context.Context) (*govpn.Session, error)
	mu      sync.Mutex
	session *govpn.Session
}

func newIPsec(ctx context.Context, protocol, tag string, options ipsecOptions) (*ipsecOutbound, error) {
	if options.Server == "" || strings.ContainsAny(options.Server, " /\t\r\n") {
		return nil, errors.New("IPsec server address is required")
	}
	// Without a key L2TP is plain UDP and goes through any other hop.
	plain := protocol == "l2tp" && options.PSK == ""
	if options.Detour.Tag != "" && !plain {
		return nil, errors.New("IPsec and PPTP must be the first hop: their packets are neither TCP nor UDP")
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	router := service.FromContext[adapter.DNSRouter](ctx)
	boxContext := ctx
	socketControl := func() control.Func {
		protect := networkManager.ProtectFunc()
		if protect == nil && networkManager.AutoDetectInterface() {
			protect = networkManager.AutoDetectInterfaceFunc(nil)
		}
		return protect
	}
	openUnderlay := func(ctx context.Context, remote *net.UDPAddr) (*net.UDPConn, net.IP, error) {
		control := socketControl()
		probe, err := (&net.Dialer{Control: control}).DialContext(ctx, "udp4", remote.String())
		if err != nil {
			return nil, nil, err
		}
		local := probe.LocalAddr().(*net.UDPAddr).IP
		_ = probe.Close()
		listener := net.ListenConfig{}
		if control != nil {
			listener.Control = func(network, _ string, conn syscall.RawConn) error {
				return control(network, remote.String(), conn)
			}
		}
		conn, err := listener.ListenPacket(ctx, "udp4", net.JoinHostPort(local.String(), "0"))
		if err != nil {
			return nil, nil, err
		}
		return conn.(*net.UDPConn), local, nil
	}
	var start func(context.Context, string) (*govpn.Session, error)
	if (protocol == "l2tp" || protocol == "pptp") && (options.Username == "" || options.Password == "") {
		return nil, errors.New("the server's username and password are required")
	}
	signIn := ppp.Options{Username: options.Username, Password: options.Password}
	if plain {
		underlay, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
		if err != nil {
			return nil, err
		}
		port := options.ServerPort
		if port == 0 || port == 500 { // IPsec's port, the default of older profiles
			port = 1701
		}
		start = func(ctx context.Context, _ string) (*govpn.Session, error) {
			socket, err := underlay.DialContext(ctx, N.NetworkUDP, M.ParseSocksaddrHostPort(options.Server, port))
			if err != nil {
				return nil, err
			}
			link, err := ppp.DialL2TP(ctx, socket)
			if err != nil {
				return nil, err
			}
			return ppp.Dial(ctx, link, signIn)
		}
	} else if protocol == "pptp" {
		signIn.Encryption = !options.NoEncryption
		port := options.ServerPort
		if port == 0 {
			port = 1723
		}
		start = func(ctx context.Context, server string) (*govpn.Session, error) {
			protect := socketControl()
			call, err := (&net.Dialer{Control: protect}).DialContext(ctx, "tcp4", net.JoinHostPort(server, strconv.Itoa(int(port))))
			if err != nil {
				return nil, err
			}
			listener := net.ListenConfig{}
			if protect != nil {
				listener.Control = func(network, _ string, conn syscall.RawConn) error { return protect(network, server, conn) }
			}
			gre, err := listener.ListenPacket(ctx, "ip4:47", call.LocalAddr().(*net.TCPAddr).IP.String())
			if err != nil {
				_ = call.Close()
				return nil, ppp.RawSocketError(err)
			}
			link, err := ppp.DialPPTP(ctx, call, gre, &net.IPAddr{IP: net.ParseIP(server)})
			if err != nil {
				return nil, err
			}
			return ppp.Dial(ctx, link, signIn)
		}
	} else if protocol == "l2tp" {
		if options.ServerPort == 1701 { // L2TP's own port, inside IPsec; the key exchange is on 500
			options.ServerPort = 500
		}
		start = func(ctx context.Context, server string) (*govpn.Session, error) {
			session, err := l2tp.NewClient(l2tp.Config{Server: server, IKEPort: int(options.ServerPort),
				PSK: options.PSK, Username: options.Username, Password: options.Password, OpenUnderlay: openUnderlay}).Start(ctx)
			// With another key the two sides read noise in each other's messages.
			if err != nil && strings.Contains(err.Error(), "ikev1: decrypt") {
				return nil, errors.New("the server did not accept the IPsec pre-shared key")
			}
			return session, err
		}
	} else {
		if (options.PSK == "" && (options.Username == "" || options.Password == "")) ||
			(options.PSK != "" && (options.Username != "" || options.Password != "")) {
			return nil, errors.New("IKEv2 requires either a pre-shared key or EAP username and password")
		}
		if options.RemoteID == "" {
			options.RemoteID = options.Server
		}
		if options.LocalID == "" {
			options.LocalID = options.Username
		}
		if options.LocalID == "" {
			return nil, errors.New("IKEv2 with a pre-shared key requires a local identity")
		}
		start = func(ctx context.Context, server string) (*govpn.Session, error) {
			return ikev2.NewClient(ikev2.Config{Server: server, IKEPort: int(options.ServerPort),
				PSK: options.PSK, Username: options.Username, Password: options.Password,
				LocalID: options.LocalID, RemoteID: options.RemoteID, CA: []byte(options.CA), OpenUnderlay: openUnderlay}).Start(ctx)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	return &ipsecOutbound{Adapter: outbound.NewAdapter(protocol, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx: ctx, cancel: cancel, start: func(ctx context.Context) (*govpn.Session, error) {
			server := options.Server
			if net.ParseIP(server) == nil && !plain {
				query, err := dialer.NewDNSQueryOptions(boxContext, options.DomainResolver, true)
				if err != nil {
					return nil, err
				}
				query.Strategy = C.DomainStrategyIPv4Only
				addrs, err := router.Lookup(ctx, server, query)
				if err != nil {
					return nil, err
				}
				if len(addrs) == 0 {
					return nil, errors.New("IPsec server has no IPv4 address")
				}
				server = addrs[0].String()
			}
			return start(ctx, server)
		}}, nil
}

func (o *ipsecOutbound) getSession(ctx context.Context) (*govpn.Session, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.ctx.Err(); err != nil {
		return nil, err
	}
	if o.session != nil {
		probe, cancel := context.WithCancel(ctx)
		cancel()
		if errors.Is(o.session.Wait(probe), context.Canceled) {
			return o.session, nil
		}
		_ = o.session.Close()
		o.session = nil
	}
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(o.ctx, cancel)
	defer stop()
	session, err := o.start(dialCtx)
	if err != nil {
		return nil, err
	}
	o.session = session
	return session, nil
}

func (o *ipsecOutbound) Close() error {
	o.cancel()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.session == nil {
		return nil
	}
	return o.session.Close()
}

func (o *ipsecOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	session, err := o.getSession(ctx)
	if err != nil {
		return nil, err
	}
	if destination.IsFqdn() {
		router := service.FromContext[adapter.DNSRouter](o.ctx)
		addrs, err := router.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
		if err != nil || len(addrs) == 0 {
			if err == nil {
				err = errors.New("IPsec destination has no IPv4 address")
			}
			return nil, err
		}
		destination = M.SocksaddrFrom(addrs[0], destination.Port)
	}
	return session.DialContext(ctx, network, destination.String())
}

func (o *ipsecOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := o.DialContext(ctx, N.NetworkUDP, destination)
	if err != nil {
		return nil, err
	}
	return bufio.NewUnbindPacketConn(conn), nil
}
