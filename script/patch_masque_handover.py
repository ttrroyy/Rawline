"""WARP MASQUE opened through a server or Psiphon and carried on directly (`detour_handshake_only` / `handshake_region`).

Cloudflare picks the exit region when the tunnel is opened. throneproj/sing-box does the move as `handshake_detour`: the
handshake goes through the detour's UDP or, where only TCP passes, inside a temporary HTTP/2 tunnel, and the connection
then moves to the direct line.

Rawline adds:
1. `detour_handshake_only` with `detour`, its older spelling of `handshake_detour`.
2. `handshake_region` ("DE", "NL", "US"): Psiphon, started by `warpmasque.PsiphonHandshakeDialer`, is the carrier of that
   HTTP/2 tunnel. With `detour_handshake_only` it stops once the connection has moved; without it, it carries everything.
"""


def replace_once(path, pairs):
    text = path.read_text(encoding='utf-8')
    for old, new in pairs:
        assert text.count(old) == 1, f'{path.name} changed; review script/patch_masque_handover.py: {old[:70]!r}'
        text = text.replace(old, new)
    path.write_text(text, encoding='utf-8', newline='\n')


PSIPHON_GO = r'''package warpmasque

import (
	"context"
	"sync"

	N "github.com/sagernet/sing/common/network"
)

// PsiphonHandshakeDialer is registered by RawlineCore/internal/psiphon to start a temporary Psiphon
// tunnel for the requested 2-letter egress region (e.g. "DE") and return a TCP dialer + stop function.
var PsiphonHandshakeDialer func(ctx context.Context, region string, carrier N.Dialer) (N.Dialer, func(), error)

type ownedConn struct {
	Conn
	onClose   func()
	closeOnce sync.Once
}

// WrapConnWithCleanup keeps a helper (e.g. Psiphon) alive for the lifetime of conn and stops it on Close.
func WrapConnWithCleanup(conn Conn, onClose func()) Conn {
	if onClose == nil {
		return conn
	}
	return &ownedConn{Conn: conn, onClose: onClose}
}

func (c *ownedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.Close()
		c.onClose()
	})
	return err
}
'''

REGION_GO = r'''package warpmasque

import (
	"context"
	stdTLS "crypto/tls"
	"sync"

	"github.com/sagernet/sing-box/option"
	masquetransport "github.com/sagernet/sing-box/transport/warpmasque"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// tunnelPort is the only one Cloudflare's edge answers on over TCP; the HTTP/3 inside the tunnel keeps the profile's own.
const tunnelPort = 443

// tunnelServer prefers IPv4: Psiphon and many servers carry nothing else.
func (e *Endpoint) tunnelServer(ctx context.Context) (M.Socksaddr, error) {
	if !e.serverAddr.IsDomain() {
		return e.serverAddr, nil
	}
	addresses, err := e.lookupServer(ctx)
	if err != nil {
		return M.Socksaddr{}, err
	}
	if len(addresses) == 0 {
		return M.Socksaddr{}, E.New("no IP address for MASQUE server")
	}
	for _, address := range addresses {
		if address.Unmap().Is4() {
			return M.SocksaddrFrom(address.Unmap(), e.serverAddr.Port), nil
		}
	}
	return M.SocksaddrFrom(addresses[0], e.serverAddr.Port), nil
}

// handshakeThroughRegion opens the tunnel through Psiphon, which itself goes through the server of the chain, if there is one.
func (e *Endpoint) handshakeThroughRegion(ctx context.Context, tlsOptions option.OutboundTLSOptions, stdConfig *stdTLS.Config) (carrierHandshake, error) {
	if masquetransport.PsiphonHandshakeDialer == nil {
		return nil, E.New("Psiphon handshake provider is not available in this build")
	}
	var carrier N.Dialer
	if e.handshakeDialer != nil {
		carrier = e.handshakeDialer
	} else if e.hasDetour {
		carrier = e.outboundDialer
	}
	e.logger.Info("starting Psiphon (", e.handshakeRegion, ") carrier=", carrier != nil, " handover=", e.handshakeOnly)
	psiphonDialer, stopPsiphon, err := masquetransport.PsiphonHandshakeDialer(ctx, e.handshakeRegion, carrier)
	if err != nil {
		return nil, E.Cause(err, "psiphon handshake (", e.handshakeRegion, ")")
	}
	stop := sync.OnceFunc(stopPsiphon)
	if e.handshakeOnly {
		e.logger.Info("Psiphon (", e.handshakeRegion, ") ready, bootstrapping HTTP/3 handover")
		handshake, err := e.handshakeDetourTunnel(ctx, psiphonDialer, stop, tlsOptions, stdConfig)
		if err != nil {
			stop()
			return nil, E.Cause(err, "HTTP/3 handshake over Psiphon")
		}
		return handshake, nil
	}
	e.logger.Info("Psiphon (", e.handshakeRegion, ") ready, opening MASQUE HTTP/2 tunnel")
	serverAddr, err := e.tunnelServer(ctx)
	if err != nil {
		stop()
		return nil, err
	}
	handshake, err := e.handshakeTunnel(ctx, psiphonDialer, serverAddr, tlsOptions)
	if err != nil {
		stop()
		return nil, E.Cause(err, "MASQUE HTTP/2 handshake over Psiphon")
	}
	return &ownedHTTP2Handshake{
		http2Handshake: http2Handshake{HTTP2Handshake: handshake, lifetime: e.loopContext, h2Transport: e.h2Transport},
		onClose:        stop,
	}, nil
}

// ownedHTTP2Handshake stops Psiphon with the tunnel it carries.
type ownedHTTP2Handshake struct {
	http2Handshake
	onClose func()
}

func (h *ownedHTTP2Handshake) Open(ctx context.Context) (masquetransport.Conn, error) {
	conn, err := h.http2Handshake.Open(ctx)
	if err != nil {
		h.onClose()
		return nil, err
	}
	return masquetransport.WrapConnWithCleanup(conn, h.onClose), nil
}

func (h *ownedHTTP2Handshake) Close() error {
	err := h.http2Handshake.Close()
	h.onClose()
	return err
}
'''


def patch_masque_handover(copy):
    (copy / 'transport/warpmasque/psiphon.go').write_text(PSIPHON_GO, encoding='utf-8', newline='\n')
    (copy / 'protocol/warpmasque/handshake_region.go').write_text(REGION_GO, encoding='utf-8', newline='\n')

    replace_once(copy / 'option/warp_masque.go', [
        ('\tHandshakeDetour        OutboundReference                `json:"handshake_detour,omitzero"`\n',
         '\tHandshakeDetour        OutboundReference                `json:"handshake_detour,omitzero"`\n'
         '\t// Rawline legacy alias: when set alongside detour, forwards to HandshakeDetour.\n'
         '\tDetourHandshakeOnly    bool                             `json:"detour_handshake_only,omitempty"`\n'
         '\t// Rawline Psiphon region handover: 2-letter ISO country code (e.g. "DE").\n'
         '\tHandshakeRegion        string                           `json:"handshake_region,omitempty"`\n'),
    ])

    replace_once(copy / 'protocol/warpmasque/endpoint.go', [
        ('\thandshakeDialer N.Dialer\n',
         '\thandshakeDialer N.Dialer\n'
         '\thandshakeRegion string\n'
         '\thandshakeOnly   bool\n'
         '\thasDetour       bool\n'),
        ('\tif options.HandshakeDetour.Tag != "" {\n\t\tif options.Detour.Tag != "" {\n',
         '\tif options.DetourHandshakeOnly && options.Detour.Tag != "" && options.HandshakeDetour.Tag == "" {\n'
         '\t\toptions.HandshakeDetour = options.Detour\n'
         '\t\toptions.Detour = option.OutboundReference{}\n'
         '\t}\n'
         '\tif options.HandshakeRegion != "" && options.HTTPVersion == 2 && (options.DetourHandshakeOnly || options.HandshakeDetour.Tag != "") {\n'
         '\t\treturn nil, E.New("`handshake_region` with `detour_handshake_only` requires HTTP/3")\n'
         '\t}\n'
         '\tif options.HandshakeDetour.Tag != "" {\n\t\tif options.Detour.Tag != "" {\n'),
        ('\tuseHTTP2 := options.HTTPVersion == 2 || !options.DisableVersionFallback && options.HandshakeDetour.Tag == ""\n',
         '\tuseHTTP2 := options.HTTPVersion == 2 || !options.DisableVersionFallback && options.HandshakeDetour.Tag == "" && options.HandshakeRegion == ""\n'),
        ('\tif useHTTP2 || options.HandshakeDetour.Tag != "" {\n',
         '\tif useHTTP2 || options.HandshakeDetour.Tag != "" || options.HandshakeRegion != "" {\n'),
        ('\tif options.HandshakeDetour.Tag != "" {\n\t\t// After a move Cloudflare',
         '\tif options.HandshakeDetour.Tag != "" || options.HandshakeRegion != "" && options.DetourHandshakeOnly {\n\t\t// After a move Cloudflare'),
        ('\t\thandshakeDialer: handshakeDialer,\n',
         '\t\thandshakeDialer: handshakeDialer,\n'
         '\t\thandshakeRegion: options.HandshakeRegion,\n'
         '\t\thandshakeOnly:   options.DetourHandshakeOnly || options.HandshakeDetour.Tag != "",\n'
         '\t\thasDetour:       options.Detour.Tag != "" || options.HandshakeDetour.Tag != "",\n'),
    ])

    replace_once(copy / 'protocol/warpmasque/connection.go', [
        ('\tctx, cancel := context.WithTimeout(ctx, C.TCPTimeout)\n\tdefer cancel()\n\thandshake, err := e.handshake(ctx, e.http2Only)\n',
         '\ttimeout := C.TCPTimeout\n'
         '\tif e.handshakeRegion != "" {\n'
         '\t\ttimeout = 45 * time.Second\n'
         '\t}\n'
         '\tctx, cancel := context.WithTimeout(ctx, timeout)\n'
         '\tdefer cancel()\n'
         '\thandshake, err := e.handshake(ctx, e.http2Only)\n'),
        ('\ttimer := time.NewTimer(C.TCPConnectTimeout)\n\tdefer timer.Stop()\n',
         '\twaitTimeout := C.TCPConnectTimeout\n'
         '\tif e.handshakeRegion != "" || e.handshakeDialer != nil {\n'
         '\t\twaitTimeout = 30 * time.Second\n'
         '\t}\n'
         '\ttimer := time.NewTimer(waitTimeout)\n'
         '\tdefer timer.Stop()\n'),
        ('\tif e.handshakeDialer != nil {\n\t\treturn e.handshakeDetour(ctx, tlsOptions, stdConfig)\n\t}\n',
         '\tif e.handshakeRegion != "" {\n\t\treturn e.handshakeThroughRegion(ctx, tlsOptions, stdConfig)\n\t}\n'
         '\tif e.handshakeDialer != nil {\n\t\treturn e.handshakeDetour(ctx, tlsOptions, stdConfig)\n\t}\n'),
    ])

    replace_once(copy / 'protocol/warpmasque/handshake_detour.go', [
        ('\tM "github.com/sagernet/sing/common/metadata"\n',
         '\tM "github.com/sagernet/sing/common/metadata"\n\tN "github.com/sagernet/sing/common/network"\n'),
        ('e.handshakeDetourTunnel(ctx, tlsOptions, stdConfig)\n',
         'e.handshakeDetourTunnel(ctx, e.handshakeDialer, nil, tlsOptions, stdConfig)\n'),
        ('handshakeDetourTunnel(ctx context.Context, tlsOptions',
         'handshakeDetourTunnel(ctx context.Context, carrier N.Dialer, onClose func(), tlsOptions'),
        ('\tserverAddr := e.serverAddr\n'
         '\tif serverAddr.IsDomain() {\n'
         '\t\taddresses, err := e.lookupServer(ctx)\n'
         '\t\tif err != nil {\n'
         '\t\t\treturn nil, err\n'
         '\t\t}\n'
         '\t\tserverAddr = M.SocksaddrFrom(addresses[0], serverAddr.Port)\n'
         '\t}\n',
         '\tserverAddr, err := e.tunnelServer(ctx)\n'
         '\tif err != nil {\n'
         '\t\treturn nil, err\n'
         '\t}\n'),
        ('e.handshakeTunnel(ctx, serverAddr, tlsOptions)\n',
         'e.handshakeTunnel(ctx, carrier, serverAddr, tlsOptions)\n'),
        ('\t// The ports stay clear of those that verify the move.\n',
         '\ttunnel = masquetransport.WrapConnWithCleanup(tunnel, onClose)\n'
         '\t// The ports stay clear of those that verify the move.\n'),
        ('handshakeTunnel(ctx context.Context, serverAddr M.Socksaddr,',
         'handshakeTunnel(ctx context.Context, carrier N.Dialer, serverAddr M.Socksaddr,'),
        ('masquetransport.HandshakeHTTP2(ctx, e.handshakeDialer, serverAddr, tlsConfig)',
         'masquetransport.HandshakeHTTP2(ctx, carrier, M.SocksaddrFrom(serverAddr.Addr, tunnelPort), tlsConfig)'),
    ])

    replace_once(copy / 'transport/warpmasque/handover.go', [
        ('func (c *handoverConn) ReadFrom(p []byte) (int, net.Addr, error) {\n'
         '\tfor {\n'
         '\t\tc.access.Lock()\n'
         '\t\tsocket, packet, received := c.sockets[0], c.packet, c.received\n'
         '\t\tc.packet = nil\n'
         '\t\tc.access.Unlock()\n'
         '\t\tif packet != nil {\n'
         '\t\t\treturn copy(p, packet), c.remote, nil\n'
         '\t\t}\n'
         '\t\tn, _, err := socket.ReadFrom(p)\n',
         'var handoverReadPool = sync.Pool{New: func() any { b := make([]byte, 4096); return &b }}\n\n'
         'func (c *handoverConn) ReadFrom(p []byte) (int, net.Addr, error) {\n'
         '\tdst := p\n'
         '\tvar pooled *[]byte\n'
         '\tif len(p) < 4096 {\n'
         '\t\tpooled = handoverReadPool.Get().(*[]byte)\n'
         '\t\tdst = *pooled\n'
         '\t\tdefer handoverReadPool.Put(pooled)\n'
         '\t}\n'
         '\tfor {\n'
         '\t\tc.access.Lock()\n'
         '\t\tsocket, packet, received := c.sockets[0], c.packet, c.received\n'
         '\t\tc.packet = nil\n'
         '\t\tc.access.Unlock()\n'
         '\t\tif packet != nil {\n'
         '\t\t\treturn copy(p, packet), c.remote, nil\n'
         '\t\t}\n'
         '\t\tn, _, err := socket.ReadFrom(dst)\n'
         '\t\tif err == nil && pooled != nil && n > 0 {\n'
         '\t\t\tn = copy(p, dst[:n])\n'
         '\t\t}\n'),
    ])
