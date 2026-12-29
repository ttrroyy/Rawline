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
