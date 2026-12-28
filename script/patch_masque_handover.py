"""WARP MASQUE opened through a server and carried on directly (`detour_handshake_only`).

Cloudflare picks the exit region when the tunnel is opened. With the option on, the endpoint opens it through its detour,
then moves the same QUIC connection to a socket of this line (RFC 9000, connection migration): the region stays, the
traffic no longer passes the server.
"""
from pathlib import Path
import shutil


def replace_once(path, pairs):
    text = path.read_text(encoding='utf-8')
    for old, new in pairs:
        assert text.count(old) == 1, f'{path.name} changed; review script/patch_masque_handover.py: {old[:70]!r}'
        text = text.replace(old, new)
    path.write_text(text, encoding='utf-8', newline='\n')


def patch_masque_handover(copy):
    here = Path(__file__).resolve().parent / 'masque_handover'
    for name in ('handover.go', 'handover_test.go'):
        shutil.copyfile(here / name, copy / 'transport/warpmasque' / name)
    replace_once(copy / 'option/warp_masque.go', [
        ('\tServerOptions\n', '\t// The detour only opens the tunnel; its traffic then goes directly.\n'
                             '\tDetourHandshakeOnly bool `json:"detour_handshake_only,omitempty"`\n\tServerOptions\n'),
    ])
    replace_once(copy / 'transport/warpmasque/http3.go', [
        ('type HTTP3Handshake struct {\n', 'type HTTP3Handshake struct {\n\topening   *openingConn\n'),
        ('\ttransport := &quic.Transport{\n\t\tConn: packetConn,\n',
         '\topening, _ := packetConn.(*openingConn)\n\ttransport := &quic.Transport{\n\t\tConn: packetConn,\n'),
        ('return &HTTP3Handshake{transport: transport,', 'return &HTTP3Handshake{opening: opening, transport: transport,'),
        ('type http3Conn struct {\n', 'type http3Conn struct {\n\topening   *openingConn\n'),
        ('\tconn := &http3Conn{\n', '\tconn := &http3Conn{\n\t\topening:           h.opening,\n'),
    ])
    endpoint = copy / 'protocol/warpmasque/endpoint.go'
    replace_once(endpoint, [
        ('\toutboundDialer  N.Dialer\n', '\toutboundDialer  N.Dialer\n\tdirectDialer    N.Dialer\n'),
        ('\tuseHTTP2 := options.HTTPVersion == 2 || !options.DisableVersionFallback\n',
         '\tuseHTTP2 := options.HTTPVersion == 2 || !options.DisableVersionFallback\n'
         '\thandsOver := options.DetourHandshakeOnly && options.Detour.Tag != ""\n'
         '\tif handsOver {\n\t\tif !useHTTP3 {\n'
         '\t\t\treturn nil, E.New("`detour_handshake_only` needs HTTP/3: a TCP connection cannot move to another line")\n'
         '\t\t}\n\t\tuseHTTP2 = false\n\t}\n'),
        ('\tserverAddr := options.ServerOptions.Build()\n',
         '\tvar directDialer N.Dialer\n\tif handsOver {\n\t\tdirectOptions := options.DialerOptions\n'
         '\t\tdirectOptions.Detour = option.OutboundReference{}\n'
         '\t\tdirectDialer, err = dialer.NewDefault(ctx, directOptions)\n'
         '\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t}\n'
         '\tserverAddr := options.ServerOptions.Build()\n'),
        ('\t\toutboundDialer:  outboundDialer,\n', '\t\toutboundDialer:  outboundDialer,\n\t\tdirectDialer:    directDialer,\n'),
    ])
    replace_once(copy / 'protocol/warpmasque/connection.go', [
        ('\te.logger.Info("connected via ", carrierName(useHTTP2), " to ", e.serverAddr)\n',
         '\tif e.directDialer != nil {\n\t\terr = masquetransport.HandOver(ctx, conn, e.directDialer.ListenPacket)\n'
         '\t\tif err != nil {\n\t\t\tconn.Close()\n'
         '\t\t\treturn nil, E.Cause(err, "the tunnel opened through the server did not move to this line: '
         'UDP is blocked here or the server reaches another Cloudflare node")\n\t\t}\n'
         '\t\te.logger.Info("moved to the direct line")\n\t}\n'
         '\te.logger.Info("connected via ", carrierName(useHTTP2), " to ", e.serverAddr)\n'),
        ('\thandshake, err := masquetransport.HandshakeHTTP3(',
         '\tif e.directDialer != nil {\n\t\tpacketConn = masquetransport.OpeningConn(packetConn)\n\t}\n'
         '\thandshake, err := masquetransport.HandshakeHTTP3('),
    ])
