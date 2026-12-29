"""WARP MASQUE opened through a server and carried on directly (`detour_handshake_only`).

Cloudflare picks the exit region when the tunnel is opened. Upstream throneproj/sing-box implements
this via `handshake_detour` using socket swap (NAT rebinding) + DNS probe, because Cloudflare rejects
active QUIC connection migration. This shim keeps Rawline's `detour_handshake_only` + `detour` chains
working by forwarding them to upstream `handshake_detour`.
"""


def replace_once(path, pairs):
    text = path.read_text(encoding='utf-8')
    for old, new in pairs:
        assert text.count(old) == 1, f'{path.name} changed; review script/patch_masque_handover.py: {old[:70]!r}'
        text = text.replace(old, new)
    path.write_text(text, encoding='utf-8', newline='\n')


def patch_masque_handover(copy):
    replace_once(copy / 'option/warp_masque.go', [
        ('\tHandshakeDetour        OutboundReference                `json:"handshake_detour,omitzero"`\n',
         '\tHandshakeDetour        OutboundReference                `json:"handshake_detour,omitzero"`\n'
         '\t// Rawline legacy alias: when set alongside detour, forwards to HandshakeDetour.\n'
         '\tDetourHandshakeOnly    bool                             `json:"detour_handshake_only,omitempty"`\n'),
    ])
    replace_once(copy / 'protocol/warpmasque/endpoint.go', [
        ('\tif options.HandshakeDetour.Tag != "" {\n\t\tif options.Detour.Tag != "" {\n',
         '\tif options.DetourHandshakeOnly && options.Detour.Tag != "" && options.HandshakeDetour.Tag == "" {\n'
         '\t\toptions.HandshakeDetour = options.Detour\n'
         '\t\toptions.Detour = option.OutboundReference{}\n'
         '\t}\n'
         '\tif options.HandshakeDetour.Tag != "" {\n\t\tif options.Detour.Tag != "" {\n'),
    ])
    replace_once(copy / 'transport/warpmasque/handover.go', [
        ('func (c *handoverConn) ReadFrom(p []byte) (int, net.Addr, error) {\n'
         '\tfor {\n'
         '\t\tconn := c.current()\n'
         '\t\tn, _, err := conn.ReadFrom(p)\n'
         '\t\tif err != nil && conn != c.current() {\n'
         '\t\t\tcontinue\n'
         '\t\t}\n'
         '\t\treturn n, c.remote, err\n'
         '\t}\n'
         '}\n',
         'var handoverReadPool = sync.Pool{New: func() any { b := make([]byte, 4096); return &b }}\n\n'
         'func (c *handoverConn) ReadFrom(p []byte) (int, net.Addr, error) {\n'
         '\t// Proxy PacketConns (e.g. Shadowsocks AEAD) read ciphertext+overhead into the caller slice;\n'
         '\t// quic-go passes a ~1452-byte buffer, which would truncate the AEAD tag on large QUIC packets.\n'
         '\tdst := p\n'
         '\tvar pooled *[]byte\n'
         '\tif len(p) < 4096 {\n'
         '\t\tpooled = handoverReadPool.Get().(*[]byte)\n'
         '\t\tdst = *pooled\n'
         '\t\tdefer handoverReadPool.Put(pooled)\n'
         '\t}\n'
         '\tfor {\n'
         '\t\tconn := c.current()\n'
         '\t\tn, _, err := conn.ReadFrom(dst)\n'
         '\t\tif err != nil && conn != c.current() {\n'
         '\t\t\tcontinue\n'
         '\t\t}\n'
         '\t\tif pooled != nil && n > 0 {\n'
         '\t\t\tn = copy(p, dst[:n])\n'
         '\t\t}\n'
         '\t\treturn n, c.remote, err\n'
         '\t}\n'
         '}\n'),
    ])
