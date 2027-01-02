package dpi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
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

	// zapret2. Its engine needs the rights of an administrator, or root; without them the outbound does not start.
	GameFilter   bool                       `json:"game_filter,omitempty"`
	IPSet        string                     `json:"ipset,omitempty"`
	YouTube      string                     `json:"youtube,omitempty"`
	Hosts        badoption.Listable[string] `json:"hosts,omitempty"`
	ExcludeHosts badoption.Listable[string] `json:"exclude_hosts,omitempty"`

	// Telegram: the way through Cloudflare when Telegram's own WebSocket does not answer.
	Cloudflare        bool                       `json:"cloudflare,omitempty"`
	CloudflareDomains badoption.Listable[string] `json:"cloudflare_domains,omitempty"`

	Folder string `json:"folder,omitempty"`
	// Probe is set when many profiles are tested at once: a strategy that cannot run then fails its own connections only.
	Probe bool `json:"probe,omitempty"`
}

func Register(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, Type, newOutbound)
}

type bypassOutbound struct {
	outbound.Adapter
	logger   logger.ContextLogger
	dialer   N.Dialer
	telegram *telegram

	// zapret2
	native *nativeEngine
	path   N.Dialer // to the engine, past the resolver
	probe  bool
	failed error

	// ByeDPI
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

// compile turns the options of ByeDPI into a plan for sockets, and those of zapret2 into a strategy for its engine.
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
		return nil, strategy, nil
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
		probe:   options.Probe,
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
			return h, h.fail(err)
		}
		if strategy != nil {
			if h.native, err = newNativeEngine(ctx, logger, folder, strategy, source, options.settings(), options.DialerOptions); err != nil {
				return h, h.fail(err)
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
	err := h.native.start()
	if errors.Is(err, errNotDownloaded) {
		if err = fetchEngine(h.native.folder, h.logger); err == nil {
			err = h.native.start()
		}
	}
	if err != nil {
		return h.fail(err)
	}
	scope.Add(h.native.Close)
	return nil
}

// fail stops the whole start: a connection that looks protected and is not would mislead. A test keeps the error to itself.
func (h *bypassOutbound) fail(err error) error {
	if !h.probe {
		return err
	}
	h.failed = err
	return nil
}

var (
	fetching    sync.Mutex
	fetchFailed error
	fetchTried  time.Time
)

// fetchEngine waits for the download. It goes past the core's own resolver, which has not started yet.
func fetchEngine(folder string, logger logger.ContextLogger) error {
	fetching.Lock()
	defer fetching.Unlock()
	if engineInstalled(folder) == nil {
		return nil
	}
	// Tests of many profiles ask one after another.
	if fetchFailed != nil && time.Since(fetchTried) < 20*time.Second {
		return fetchFailed
	}
	logger.Info("downloading the zapret2 engine")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := installEngine(ctx, http.DefaultClient, folder); err != nil {
		fetchFailed, fetchTried = fmt.Errorf("the zapret2 engine was not downloaded: %w", err), time.Now()
		return fetchFailed
	}
	fetchFailed = nil
	return nil
}

// way is where the connection goes: to the engine of zapret2, or to a socket of its own.
func (h *bypassOutbound) way() (N.Dialer, error) {
	switch {
	case h.failed != nil:
		return nil, h.failed
	case h.native != nil:
		return h.path, h.native.alive()
	}
	return h.dialer, nil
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
	way, err := h.way()
	if err != nil {
		return nil, err
	}
	conn, err := way.DialContext(ctx, network, destination)
	if h.engine == nil && h.telegram == nil {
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
		return &bypassDatagrams{Conn: conn, packets: &bypassPackets{engine: h.engine, host: host}, to: peer}, nil
	}
	if err != nil {
		return nil, err
	}
	again := M.SocksaddrFromNetIP(peer)
	return h.engine.wrap(conn, f, func(ctx context.Context) (net.Conn, error) {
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
	way, err := h.way()
	if err != nil {
		return nil, err
	}
	conn, err := way.ListenPacket(ctx, destination)
	if err != nil || h.engine == nil {
		return conn, err
	}
	return &bypassPackets{PacketConn: conn, engine: h.engine, host: host}, nil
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
