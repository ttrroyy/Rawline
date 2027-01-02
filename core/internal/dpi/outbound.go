package dpi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

// Type is the outbound that goes straight to the site and hides from the filter on the way.
const Type = "dpi"

const (
	EngineByeDPI   = "byedpi"
	EngineZapret   = "zapret2"
	EngineTelegram = "tgws"
)

// Folder holds the updated strategies and the downloaded engine, in the core's working directory.
const Folder = "dpi"

type OutboundOptions struct {
	option.DialerOptions
	Engine string `json:"engine"`
	// Preset names a ready strategy and follows its updates; Strategy is the text of the user, or the preset as it was when the
	// profile was made, for a client that does not have the preset.
	Preset   string                     `json:"preset,omitempty"`
	Strategy string                     `json:"strategy,omitempty"`
	Disabled badoption.Listable[string] `json:"disabled,omitempty"`
	FakeSNI  string                     `json:"fake_sni,omitempty"`

	// zapret2: Driver is the packet engine itself, for which the core needs the rights of an administrator.
	Driver       bool                       `json:"driver,omitempty"`
	GameFilter   bool                       `json:"game_filter,omitempty"`
	IPSet        string                     `json:"ipset,omitempty"`
	YouTube      string                     `json:"youtube,omitempty"`
	Hosts        badoption.Listable[string] `json:"hosts,omitempty"`
	ExcludeHosts badoption.Listable[string] `json:"exclude_hosts,omitempty"`

	// Telegram: the way through Cloudflare when Telegram's own WebSocket does not answer.
	Cloudflare        bool                       `json:"cloudflare,omitempty"`
	CloudflareDomains badoption.Listable[string] `json:"cloudflare_domains,omitempty"`

	Folder string `json:"folder,omitempty"`
}

func Register(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, Type, newOutbound)
}

type bypassOutbound struct {
	outbound.Adapter
	logger   logger.ContextLogger
	dialer   N.Dialer
	telegram *telegram

	// One of the two carries the connections; spare takes the engine's place when the engine cannot run.
	access sync.Mutex
	native *nativeEngine
	path   N.Dialer // to the engine, past the resolver
	spare  *engine
	engine *engine
	noUDP  bool
}

func (o *OutboundOptions) settings() settings {
	with := settings{gameFilter: o.GameFilter, ipset: o.IPSet, hosts: o.Hosts, skipHosts: o.ExcludeHosts, fakeName: o.FakeSNI, youtube: o.YouTube, disabled: map[string]bool{}}
	if with.fakeName == "" {
		with.fakeName = "www.google.com"
	}
	for _, id := range o.Disabled {
		with.disabled[id] = true
	}
	return with
}

// text is the strategy to run: the preset as the sources have it now, or the one saved in the profile.
func (o *OutboundOptions) text(source files) (string, error) {
	if o.Preset != "" {
		if preset, known := source.preset(o.Preset); known && preset.Engine == o.Engine {
			return preset.Strategy, nil
		}
	}
	if strings.TrimSpace(o.Strategy) == "" {
		if o.Preset != "" {
			return "", errors.New("there is no such ready strategy: " + o.Preset)
		}
		return "", errors.New("the strategy is empty")
	}
	return o.Strategy, nil
}

// compile turns the options into a plan for sockets, or into a strategy for the packet engine.
func (o *OutboundOptions) compile(source files) (*plan, *zapretStrategy, error) {
	text, err := o.text(source)
	if err != nil {
		return nil, nil, err
	}
	args, err := splitArgs(batCommand(text))
	if err != nil {
		return nil, nil, err
	}
	with := o.settings()
	switch o.Engine {
	case EngineByeDPI:
		options, err := readByeOptions(args)
		if err != nil {
			return nil, nil, err
		}
		p, err := compileByeDPI(keepByeDPI(options, with.disabled), source, with.fakeName)
		return p, nil, err
	case EngineZapret:
		strategy, err := readZapret(args)
		if err != nil {
			return nil, nil, err
		}
		if err = strategy.addYouTube(with.youtube); err != nil {
			return nil, nil, err
		}
		strategy.keep(with.disabled)
		if o.Driver {
			return nil, strategy, nil
		}
		p, err := strategy.translate(source, with)
		return p, nil, err
	default:
		return nil, nil, errors.New("unknown engine: " + o.Engine)
	}
}

func newOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	if options.Detour.Tag != "" {
		return nil, errors.New("a DPI bypass works on the way out of this device: put it first in a chain")
	}
	folder := options.Folder
	if folder == "" {
		folder = filemanager.BasePath(ctx, Folder)
	}
	source := openFiles(folder)
	h := &bypassOutbound{
		Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:  logger,
	}
	options.DialerOptions.UDPFragmentDefault = true
	// One write has to be one packet: nothing may cut or join the data on the way to the socket.
	options.DialerOptions.TCPFastOpen = false
	options.DialerOptions.TCPMultiPath = false
	var err error
	if options.Engine == EngineTelegram {
		h.telegram = newTelegram(logger, source, options.Cloudflare, options.CloudflareDomains)
	} else {
		compiled, strategy, err := options.compile(source)
		if err != nil {
			return nil, err
		}
		if strategy != nil {
			spare, err := strategy.translate(source, options.settings())
			if err != nil {
				return nil, err
			}
			h.spare = newEngine(spare)
			if h.dialer, err = dialer.New(ctx, options.DialerOptions, true); err != nil {
				return nil, err
			}
			if h.native, err = newNativeEngine(ctx, logger, folder, strategy, source, options.settings(), options.DialerOptions); err != nil {
				h.fallBack(err)
				return h, nil
			}
			queryOptions, err := dialer.NewDNSQueryOptions(ctx, options.DomainResolver, false)
			if err != nil {
				return nil, err
			}
			server := ""
			if options.DomainResolver != nil {
				server = options.DomainResolver.Server
			}
			h.path = dialer.NewResolveDialer(ctx, h.native, false, server, queryOptions, 0)
			return h, nil
		}
		for _, warning := range compiled.warnings {
			logger.Warn("left out of the strategy: ", warning)
		}
		h.engine, h.noUDP = newEngine(compiled), compiled.refuseUDP
	}
	h.dialer, err = dialer.New(ctx, options.DialerOptions, true)
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (h *bypassOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if h.native == nil || stage != adapter.StartStateStart {
		return nil
	}
	if err := h.native.start(); err != nil {
		h.fallBack(err)
		if errors.Is(err, errNotDownloaded) {
			// The next connection will have it.
			fetchEngine(h.native.folder, h.dialer, h.logger)
		}
		return nil
	}
	scope.Add(h.native.Close)
	return nil
}

// fallBack carries on with ordinary sockets: most tricks work there too, and a connection that is less well hidden is better
// than none.
func (h *bypassOutbound) fallBack(why error) {
	h.access.Lock()
	defer h.access.Unlock()
	if h.engine == nil {
		h.logger.Warn(why, "; the built-in mode is used instead")
		h.engine = h.spare
	}
}

// way tells how this connection goes: through the packet engine, or changed on its own socket.
func (h *bypassOutbound) way() (N.Dialer, *engine) {
	h.access.Lock()
	onSockets := h.engine
	h.access.Unlock()
	if h.native == nil || onSockets != nil {
		return h.dialer, onSockets
	}
	if err := h.native.alive(); err != nil {
		h.fallBack(err)
		return h.dialer, h.spare
	}
	return h.path, nil
}

var engineComing atomic.Bool

func fetchEngine(folder string, dialer N.Dialer, logger logger.ContextLogger) {
	if !engineComing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer engineComing.Store(false)
		client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, M.ParseSocksaddr(address))
		}}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := installEngine(ctx, client, folder); err != nil {
			logger.Warn("the zapret2 engine was not downloaded: ", err)
			return
		}
		logger.Warn("the zapret2 engine is downloaded and will be used from the next connection on")
	}()
}

// siteOf is the name the flow is for, when the router has already seen it.
func siteOf(ctx context.Context, destination M.Socksaddr) string {
	if destination.IsDomain() {
		return strings.ToLower(destination.Fqdn)
	}
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		return strings.ToLower(metadata.Domain)
	}
	return ""
}

func (h *bypassOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if h.telegram != nil && destination.Fqdn == telegramCheckHost {
		return h.telegram.check(ctx, h.dialer)
	}
	host := siteOf(ctx, destination)
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	udp := N.NetworkName(network) == N.NetworkUDP
	h.logger.InfoContext(ctx, "outbound ", N.NetworkName(network), " connection to ", destination)
	if udp && h.noUDP {
		return nil, errors.New("the strategy has UDP switched off")
	}
	way, tricks := h.way()
	conn, err := way.DialContext(ctx, network, destination)
	if tricks == nil && h.telegram == nil {
		return conn, err
	}
	if h.telegram != nil {
		if udp {
			return conn, err
		}
		if err != nil {
			// The address itself may be closed: the WebSocket does not need it.
			if conn = h.telegram.without(ctx, h.dialer, destination); conn == nil {
				return nil, err
			}
			return conn, nil
		}
		return h.telegram.wrap(ctx, h.dialer, conn, destination), nil
	}
	peer := destination.AddrPort()
	if err == nil {
		peer = M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap().AddrPort()
	}
	f := flow{addr: peer, udp: udp, host: host}
	if udp {
		if err != nil {
			return nil, err
		}
		return &bypassDatagrams{Conn: conn, packets: &bypassPackets{engine: tricks, host: host}, to: peer}, nil
	}
	if err != nil {
		return nil, err
	}
	again := M.SocksaddrFromNetIP(peer)
	return tricks.wrap(conn, f, func(ctx context.Context) (net.Conn, error) {
		return h.dialer.DialContext(ctx, N.NetworkTCP, again)
	}), nil
}

func (h *bypassOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	host := siteOf(ctx, destination)
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection")
	if h.noUDP {
		return nil, errors.New("the strategy has UDP switched off")
	}
	way, tricks := h.way()
	conn, err := way.ListenPacket(ctx, destination)
	if err != nil || tricks == nil {
		return conn, err
	}
	return &bypassPackets{PacketConn: conn, engine: tricks, host: host}, nil
}

func rawConn(socket any) (syscall.RawConn, bool) {
	native, ok := common.Cast[syscall.Conn](socket)
	if !ok {
		return nil, false
	}
	raw, err := native.SyscallConn()
	return raw, err == nil
}

// quicHost reads the server name out of a QUIC Initial when it fits into one datagram.
func quicHost(packet []byte) string {
	var metadata adapter.InboundContext
	if sniff.QUICClientHello(context.Background(), &metadata, packet) != nil {
		return ""
	}
	return strings.ToLower(metadata.Domain)
}

func connectionManager(ctx context.Context) adapter.ConnectionManager {
	return service.FromContext[adapter.ConnectionManager](ctx)
}

// keepByeDPI drops the groups and tricks the user has switched off.
func keepByeDPI(options []byeOption, off map[string]bool) []byeOption {
	if len(off) == 0 {
		return options
	}
	var out []byeOption
	for i, section := range byeSections(options) {
		group := fmt.Sprint(i + 1)
		if off[group] {
			continue
		}
		ids := newCounter()
		for _, option := range section {
			if !off[group+"/"+ids.next(option.text())] || option.letter == 'A' {
				out = append(out, option)
			}
		}
	}
	return out
}
