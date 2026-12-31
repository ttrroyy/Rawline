"""WARP MASQUE opened through a server or Psiphon and carried on directly (`detour_handshake_only` / `handshake_region`).

Cloudflare picks the exit region when the tunnel is opened. Upstream throneproj/sing-box implements
this via `handshake_detour` using socket swap (NAT rebinding) + DNS probe, because Cloudflare rejects
active QUIC connection migration.

Rawline extends this in three ways:
1. Keeps Rawline's `detour_handshake_only` + `detour` chains working by forwarding them to `handshake_detour`.
2. Adds HTTP/2 (TCP) bootstrap handover (`NewH2BootstrapPacketConn`, inspired by Aether's `BootstrapH2`):
   when the handshake detour blocks UDP:443 or only carries TCP (including Psiphon and TCP-only VLESS servers),
   the initial HTTP/3 QUIC handshake is carried inside a temporary MASQUE HTTP/2 TCP tunnel through the detour,
   then migrated to the direct UDP line and the temporary HTTP/2 tunnel (+ Psiphon) is closed immediately.
3. Adds `handshake_region` (e.g. "DE", "NL", "US") which invokes `warpmasque.PsiphonHandshakeDialer` to
   automatically obtain a region exit via Psiphon without needing a user-supplied UDP-capable proxy server.
"""


def replace_once(path, pairs):
    text = path.read_text(encoding='utf-8')
    for old, new in pairs:
        assert text.count(old) == 1, f'{path.name} changed; review script/patch_masque_handover.py: {old[:70]!r}'
        text = text.replace(old, new)
    path.write_text(text, encoding='utf-8', newline='\n')


BOOTSTRAP_H2_GO = r'''package warpmasque

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// PsiphonHandshakeDialer is registered by RawlineCore/internal/psiphon to start a temporary Psiphon
// tunnel for the requested 2-letter egress region (e.g. "DE") and return a TCP dialer + stop function.
var PsiphonHandshakeDialer func(ctx context.Context, region string, carrier N.Dialer) (N.Dialer, func(), error)

const bootstrapLocalPort uint16 = 52100

type h2BootstrapPacketConn struct {
	h2Conn    Conn
	localIP   [4]byte
	remoteIP  [4]byte
	remote    *net.UDPAddr
	local     *net.UDPAddr
	onClose   func()
	closeOnce sync.Once
	writeMu   sync.Mutex
}

// NewH2BootstrapPacketConn wraps a temporary MASQUE HTTP/2 (TCP) tunnel as a net.PacketConn carrying
// IPv4+UDP datagrams to remote. Used to perform an HTTP/3 QUIC handshake through TCP-only proxies or Psiphon
// before migrating the QUIC connection onto the direct UDP line.
func NewH2BootstrapPacketConn(h2Conn Conn, localAddr netip.Addr, remote M.Socksaddr, onClose func()) (net.PacketConn, error) {
	localV4 := localAddr.Unmap()
	if !localV4.Is4() {
		localV4 = netip.MustParseAddr("172.16.0.2")
	}
	remoteV4 := remote.Addr.Unmap()
	if !remoteV4.Is4() {
		return nil, E.New("HTTP/2 bootstrap handover requires an IPv4 MASQUE endpoint")
	}
	return &h2BootstrapPacketConn{
		h2Conn:   h2Conn,
		localIP:  localV4.As4(),
		remoteIP: remoteV4.As4(),
		remote:   &net.UDPAddr{IP: net.IP(remoteV4.AsSlice()), Port: int(remote.Port)},
		local:    &net.UDPAddr{IP: net.IP(localV4.AsSlice()), Port: int(bootstrapLocalPort)},
		onClose:  onClose,
	}, nil
}

func (c *h2BootstrapPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	readBuf := buf.NewSize(2048)
	defer readBuf.Release()
	for {
		readBuf.Reset()
		if err := c.h2Conn.ReadPacket(readBuf); err != nil {
			return 0, nil, err
		}
		pkt := readBuf.Bytes()
		if len(pkt) < 28 || (pkt[0]>>4) != 4 || pkt[9] != 17 {
			continue
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+8 {
			continue
		}
		dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		if dstPort != bootstrapLocalPort {
			continue
		}
		udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
		if udpLen < 8 || len(pkt) < ihl+udpLen {
			continue
		}
		n := copy(p, pkt[ihl+8:ihl+udpLen])
		return n, c.remote, nil
	}
}

func (c *h2BootstrapPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	udpLen := 8 + len(p)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(rand.Uint32()))
	pkt[6] = 0x40
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], c.localIP[:])
	copy(pkt[16:20], c.remoteIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], bootstrapLocalPort)
	binary.BigEndian.PutUint16(pkt[22:24], uint16(c.remote.Port))
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], p)
	binary.BigEndian.PutUint16(pkt[26:28], udpChecksum(c.localIP, c.remoteIP, pkt[20:]))

	c.writeMu.Lock()
	err := c.h2Conn.WritePacket(pkt)
	c.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *h2BootstrapPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.h2Conn.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (c *h2BootstrapPacketConn) LocalAddr() net.Addr                { return c.local }
func (c *h2BootstrapPacketConn) SetDeadline(_ time.Time) error      { return nil }
func (c *h2BootstrapPacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *h2BootstrapPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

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

func ipChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(src, dst [4]byte, udp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += 17
	sum += uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		return 0xffff
	}
	return cs
}
'''


def patch_masque_handover(copy):
    (copy / 'transport/warpmasque/bootstrap_h2.go').write_text(BOOTSTRAP_H2_GO, encoding='utf-8', newline='\n')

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
        ('\t\thandshakeDialer: handshakeDialer,\n',
         '\t\thandshakeDialer: handshakeDialer,\n'
         '\t\thandshakeRegion: options.HandshakeRegion,\n'
         '\t\thandshakeOnly:   options.DetourHandshakeOnly || options.HandshakeDetour.Tag != "",\n'
         '\t\thasDetour:       options.Detour.Tag != "" || options.HandshakeDetour.Tag != "",\n'),
    ])

    replace_once(copy / 'protocol/warpmasque/connection.go', [
        ('\t"strings"\n\t"time"\n',
         '\t"strings"\n\t"sync"\n\t"time"\n'),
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
        ('\tif e.handshakeDialer != nil {\n'
         '\t\tpacketConn, serverAddr, err := e.listenPacket(ctx, e.handshakeDialer)\n'
         '\t\tif err != nil {\n'
         '\t\t\treturn nil, E.Cause(err, "handshake detour")\n'
         '\t\t}\n'
         '\t\tlistenDirect := func(ctx context.Context) (net.PacketConn, error) {\n'
         '\t\t\treturn e.outboundDialer.ListenPacket(ctx, serverAddr)\n'
         '\t\t}\n'
         '\t\thandshake, err := masquetransport.HandshakeHTTP3Detour(ctx, packetConn, listenDirect, e.localAddresses[0].Addr(), serverAddr, stdConfig, e.quicConfig)\n'
         '\t\tif err != nil {\n'
         '\t\t\treturn nil, err\n'
         '\t\t}\n'
         '\t\treturn handshake, nil\n'
         '\t}\n',
         '\tif e.handshakeRegion != "" {\n'
         '\t\tif masquetransport.PsiphonHandshakeDialer == nil {\n'
         '\t\t\treturn nil, E.New("Psiphon handshake provider is not available in this build")\n'
         '\t\t}\n'
         '\t\tvar psiphonCarrier N.Dialer\n'
         '\t\tif e.handshakeDialer != nil {\n'
         '\t\t\tpsiphonCarrier = e.handshakeDialer\n'
         '\t\t} else if e.hasDetour {\n'
         '\t\t\tpsiphonCarrier = e.outboundDialer\n'
         '\t\t}\n'
         '\t\te.logger.Info("starting Psiphon (", e.handshakeRegion, ") carrier=", psiphonCarrier != nil, " handover=", e.handshakeOnly)\n'
         '\t\tpsiphonDialer, stopPsiphon, err := masquetransport.PsiphonHandshakeDialer(ctx, e.handshakeRegion, psiphonCarrier)\n'
         '\t\tif err != nil {\n'
         '\t\t\treturn nil, E.Cause(err, "psiphon handshake (", e.handshakeRegion, ")")\n'
         '\t\t}\n'
         '\t\tif !e.handshakeOnly {\n'
         '\t\t\te.logger.Info("Psiphon (", e.handshakeRegion, ") ready, opening MASQUE HTTP/2 tunnel")\n'
         '\t\t\treturn e.handshakeViaH2Tunnel(ctx, psiphonDialer, tlsOptions, stopPsiphon)\n'
         '\t\t}\n'
         '\t\te.logger.Info("Psiphon (", e.handshakeRegion, ") ready, bootstrapping HTTP/3 handover")\n'
         '\t\treturn e.handshakeViaH2Bootstrap(ctx, psiphonDialer, tlsOptions, tlsConfig, stopPsiphon)\n'
         '\t}\n'
         '\tif e.handshakeDialer != nil {\n'
         '\t\tudpCtx, udpCancel := context.WithTimeout(ctx, 2500*time.Millisecond)\n'
         '\t\tpacketConn, serverAddr, err := e.listenPacket(udpCtx, e.handshakeDialer)\n'
         '\t\tif err == nil {\n'
         '\t\t\tlistenDirect := func(ctx context.Context) (net.PacketConn, error) {\n'
         '\t\t\t\treturn e.outboundDialer.ListenPacket(ctx, serverAddr)\n'
         '\t\t\t}\n'
         '\t\t\thandshake, hsErr := masquetransport.HandshakeHTTP3Detour(udpCtx, packetConn, listenDirect, e.localAddresses[0].Addr(), serverAddr, stdConfig, e.quicConfig)\n'
         '\t\t\tudpCancel()\n'
         '\t\t\tif hsErr == nil {\n'
         '\t\t\t\treturn handshake, nil\n'
         '\t\t\t}\n'
         '\t\t\terr = hsErr\n'
         '\t\t} else {\n'
         '\t\t\tudpCancel()\n'
         '\t\t}\n'
         '\t\tif ctx.Err() != nil {\n'
         '\t\t\treturn nil, ctx.Err()\n'
         '\t\t}\n'
         '\t\te.logger.Debug("handshake detour UDP failed (", err, "), trying HTTP/2 TCP bootstrap")\n'
         '\t\treturn e.handshakeViaH2Bootstrap(ctx, e.handshakeDialer, tlsOptions, tlsConfig, nil)\n'
         '\t}\n'),
        ('// listenPacket resolves the server itself: the resolve dialer would hide the socket behind a NAT wrapper.\n',
         'func (e *Endpoint) resolveIPv4Server(ctx context.Context) (M.Socksaddr, error) {\n'
         '\tif !e.serverAddr.IsDomain() {\n'
         '\t\treturn e.serverAddr, nil\n'
         '\t}\n'
         '\tvar queryOptions adapter.DNSQueryOptions\n'
         '\tif resolveDialer, isResolveDialer := e.outboundDialer.(dialer.ResolveDialer); isResolveDialer {\n'
         '\t\tqueryOptions = resolveDialer.QueryOptions()\n'
         '\t}\n'
         '\taddresses, err := e.dnsRouter.Lookup(log.ContextWithOverrideLevel(ctx, log.LevelDebug), e.serverAddr.Fqdn, queryOptions)\n'
         '\tif err != nil {\n'
         '\t\treturn M.Socksaddr{}, err\n'
         '\t}\n'
         '\tfor _, addr := range addresses {\n'
         '\t\tif addr.Unmap().Is4() {\n'
         '\t\t\treturn M.SocksaddrFrom(addr.Unmap(), e.serverAddr.Port), nil\n'
         '\t\t}\n'
         '\t}\n'
         '\tif len(addresses) == 0 {\n'
         '\t\treturn M.Socksaddr{}, E.New("no IP address for MASQUE server")\n'
         '\t}\n'
         '\treturn M.SocksaddrFrom(addresses[0], e.serverAddr.Port), nil\n'
         '}\n\n'
         'func (e *Endpoint) handshakeViaH2Bootstrap(ctx context.Context, detourDialer N.Dialer, tlsOptions option.OutboundTLSOptions, stdTLS tls.Config, onClose func()) (carrierHandshake, error) {\n'
         '\tcleanup := func() {\n'
         '\t\tif onClose != nil {\n'
         '\t\t\tonClose()\n'
         '\t\t}\n'
         '\t}\n'
         '\tstdConfig, err := stdTLS.STDConfig()\n'
         '\tif err != nil {\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, err\n'
         '\t}\n'
         '\tserverAddr, err := e.resolveIPv4Server(ctx)\n'
         '\tif err != nil {\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, err\n'
         '\t}\n'
         '\th2TLSConfig, err := tls.NewClient(e.ctx, e.logger, e.serverName, tlsOptions)\n'
         '\tif err != nil {\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, err\n'
         '\t}\n'
         '\th2Addr := M.SocksaddrFrom(serverAddr.Addr, 443)\n'
         '\th2HS, err := masquetransport.HandshakeHTTP2(ctx, detourDialer, h2Addr, h2TLSConfig)\n'
         '\tif err != nil {\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, E.Cause(err, "HTTP/2 bootstrap handshake")\n'
         '\t}\n'
         '\th2Conn, err := h2HS.Open(ctx, e.loopContext, e.h2Transport)\n'
         '\tif err != nil {\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, E.Cause(err, "HTTP/2 bootstrap tunnel")\n'
         '\t}\n'
         '\tlocalAddr := e.localAddresses[0].Addr()\n'
         '\tfor _, p := range e.localAddresses {\n'
         '\t\tif p.Addr().Unmap().Is4() {\n'
         '\t\t\tlocalAddr = p.Addr().Unmap()\n'
         '\t\t\tbreak\n'
         '\t\t}\n'
         '\t}\n'
         '\th2Pkt, err := masquetransport.NewH2BootstrapPacketConn(h2Conn, localAddr, serverAddr, onClose)\n'
         '\tif err != nil {\n'
         '\t\th2Conn.Close()\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, err\n'
         '\t}\n'
         '\tlistenDirect := func(ctx context.Context) (net.PacketConn, error) {\n'
         '\t\treturn e.outboundDialer.ListenPacket(ctx, serverAddr)\n'
         '\t}\n'
         '\thandshake, err := masquetransport.HandshakeHTTP3Detour(ctx, h2Pkt, listenDirect, localAddr, serverAddr, stdConfig, e.quicConfig)\n'
         '\tif err != nil {\n'
         '\t\th2Pkt.Close()\n'
         '\t\treturn nil, err\n'
         '\t}\n'
         '\treturn handshake, nil\n'
         '}\n\n'
         'type ownedHTTP2Handshake struct {\n'
         '\thttp2Handshake\n'
         '\tonClose func()\n'
         '\tonce    sync.Once\n'
         '}\n\n'
         'func (h *ownedHTTP2Handshake) Open(ctx context.Context) (masquetransport.Conn, error) {\n'
         '\tconn, err := h.http2Handshake.Open(ctx)\n'
         '\tif err != nil {\n'
         '\t\th.once.Do(func() {\n'
         '\t\t\tif h.onClose != nil {\n'
         '\t\t\t\th.onClose()\n'
         '\t\t\t}\n'
         '\t\t})\n'
         '\t\treturn nil, err\n'
         '\t}\n'
         '\treturn masquetransport.WrapConnWithCleanup(conn, h.onClose), nil\n'
         '}\n\n'
         'func (h *ownedHTTP2Handshake) Close() error {\n'
         '\terr := h.http2Handshake.Close()\n'
         '\th.once.Do(func() {\n'
         '\t\tif h.onClose != nil {\n'
         '\t\t\th.onClose()\n'
         '\t\t}\n'
         '\t})\n'
         '\treturn err\n'
         '}\n\n'
         'func (e *Endpoint) handshakeViaH2Tunnel(ctx context.Context, detourDialer N.Dialer, tlsOptions option.OutboundTLSOptions, onClose func()) (carrierHandshake, error) {\n'
         '\tcleanup := func() {\n'
         '\t\tif onClose != nil {\n'
         '\t\t\tonClose()\n'
         '\t\t}\n'
         '\t}\n'
         '\tserverAddr, err := e.resolveIPv4Server(ctx)\n'
         '\tif err != nil {\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, err\n'
         '\t}\n'
         '\th2TLSConfig, err := tls.NewClient(e.ctx, e.logger, e.serverName, tlsOptions)\n'
         '\tif err != nil {\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, err\n'
         '\t}\n'
         '\th2Addr := M.SocksaddrFrom(serverAddr.Addr, 443)\n'
         '\th2HS, err := masquetransport.HandshakeHTTP2(ctx, detourDialer, h2Addr, h2TLSConfig)\n'
         '\tif err != nil {\n'
         '\t\tcleanup()\n'
         '\t\treturn nil, E.Cause(err, "MASQUE HTTP/2 handshake over Psiphon")\n'
         '\t}\n'
         '\treturn &ownedHTTP2Handshake{\n'
         '\t\thttp2Handshake: http2Handshake{HTTP2Handshake: h2HS, lifetime: e.loopContext, h2Transport: e.h2Transport},\n'
         '\t\tonClose:        onClose,\n'
         '\t}, nil\n'
         '}\n\n'
         '// listenPacket resolves the server itself: the resolve dialer would hide the socket behind a NAT wrapper.\n'),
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
