"""Prints a -modfile flag whose sing-box keeps X25519MLKEM768 in the REALITY ClientHello.

REALITY servers since Xray 26.7 refuse a ClientHello without an X25519MLKEM768 key share before the
X25519 one; sing-box's client removed it. With both shares, as the uTLS fingerprints send them, old
servers take the X25519 share and new ones accept the hello. The module cache and core/go.mod stay
untouched: a patched copy of the module goes to core/.rawline and a copy of go.mod points at it.
Run from core/:  GOFLAGS="$(python3 ../script/reality_overlay.py)" go build ...
"""
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

MODULE = 'github.com/sagernet/sing-box'
# The uTLS of Xray 26.11 needs Go 1.27; the patched Go 1.26 of the Windows 7 / macOS 10.15 builds keeps the previous one.
LEGACY_UTLS = 'github.com/refraction-networking/utls@v1.8.3-0.20260301010127-aa6edf4b11af'


def replace_once(path, replacements):
    text = path.read_text(encoding='utf-8')
    for old, new in replacements:
        assert text.count(old) == 1, f'{path.name} changed: {old!r}'
        text = text.replace(old, new)
    path.write_text(text, encoding='utf-8', newline='\n')


def patch_auto_selection(module):
    replace_once(module / 'protocol/group/urltest.go', [
        ('\tgroup                        *URLTestGroup\n',
         '\tgroup                        *URLTestGroup\n\timmediateSelection           bool\n'),
        ('\t\ts.group = group\n',
         '\t\tif s.immediateSelection {\n\t\t\tgroup.tolerance = 0\n\t\t}\n\t\ts.group = group\n'),
        ('func (s *URLTest) Selected(network string) adapter.Outbound {\n',
         '''// EnableImmediateSelection makes each new flow use the best available sample.
// Call before the URL test starts; normal URL-test groups retain the upstream tolerance.
func (s *URLTest) EnableImmediateSelection() { s.immediateSelection = true }

func (s *URLTest) Selected(network string) adapter.Outbound {
	if s.group == nil {
		return nil
	}
	if s.immediateSelection {
		s.group.updateAccess.Lock()
		defer s.group.updateAccess.Unlock()
		member, _ := s.group.Select(network)
		return member
	}
'''),
        ('''	var outbound adapter.Outbound
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		outbound = s.group.selectedOutboundTCP.Load()
	case N.NetworkUDP:
		outbound = s.group.selectedOutboundUDP.Load()
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	if outbound == nil {
		outbound, _ = s.group.Select(network)
	}
''', '''	name := N.NetworkName(network)
	if name != N.NetworkTCP && name != N.NetworkUDP {
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	outbound := s.Selected(name)
'''),
        ('''	outbound := s.group.selectedOutboundUDP.Load()
	if outbound == nil {
		outbound, _ = s.group.Select(N.NetworkUDP)
	}
''', '\toutbound := s.Selected(N.NetworkUDP)\n'),
        ('\t\tif minDelay == 0 || minDelay > history.Delay+g.tolerance {\n',
         '\t\tif minOutbound == nil || uint32(minDelay) > uint32(history.Delay)+uint32(g.tolerance) {\n'),
    ])
    replace_once(module / 'protocol/group/autoselector.go', [
        ('\t} else {\n\t\ts.tolerance = defaultAutoTolerance * time.Millisecond\n',
         '\t} else if s.strategy == StrategyPriority || s.balance {\n\t\ts.tolerance = defaultAutoTolerance * time.Millisecond\n'),
        ('\tstartedAt time.Time\n}\n\n// runRound reports false only when it probed members and none answered.\nfunc (s *AutoSelector) runRound',
         '\tstartedAt time.Time\n\trecorded bool\n}\n\n// runRound reports false only when it probed members and none answered.\nfunc (s *AutoSelector) runRound'),
        ('''\t\t\tvalue, err := s.probe(detour)
			s.access.Lock()
			s.probesInFlight--
			s.access.Unlock()

			mu.Lock()
			results = append(results, probeResult{tag: tag, value: value, err: err, at: time.Now(), startedAt: startedAt})''',
         '''			value, err := s.probe(detour)
			result := probeResult{tag: tag, value: value, err: err, at: time.Now(), startedAt: startedAt}
			s.access.Lock()
			s.probesInFlight--
			if health := s.members[tag]; health != nil && !startedAt.Before(health.networkAt) && err == nil && value != rttFailed &&
				s.strategy != StrategyPriority && !s.balance && s.tolerance == 0 {
				// Successful probes don't need the failure/outage decision at the end of the round.
				health.put(value, result.at)
				health.lastDialErr = ""
				health.clearCooldown()
				s.evaluateLocked(result.at)
				result.recorded = true
			}
			s.access.Unlock()

			mu.Lock()
			results = append(results, result)'''),
        ('''\tfor _, result := range results {
		health, loaded := s.members[result.tag]''',
         '''	for _, result := range results {
		if result.recorded {
			continue
		}
		health, loaded := s.members[result.tag]'''),
        ('''\t\tstats := health.stats(now)
		node := &rankedNode{tag: tag, stats: stats, latency: stats.Average}''',
         '''		stats := health.stats(now)
		if !byPriority && !s.balance && s.tolerance == 0 && stats.Alive() {
			// Rank by the latest live RTT, with the full history still deciding health.
			for _, sample := range health.samples {
				if sample.value > 0 && sample.at.Equal(health.lastOK) {
					stats.Average = sample.value
					break
				}
			}
		}
		node := &rankedNode{tag: tag, stats: stats, latency: stats.Average}'''),
        ('''\tif len(candidates) == 0 {
		// Nothing qualified for this network.''',
         '''	if len(candidates) == 0 && s.strategy != StrategyPriority && !s.balance {
		// A recently successful path still beats an untested fallback, even
		// if the stricter passive/qualification gates would keep it out.
		for _, node := range s.ranked {
			if node.tier != tierHealthy {
				continue
			}
			if detour, loaded := s.outbounds[node.tag]; loaded && common.Contains(detour.Network(), network) {
				candidates = append(candidates, node)
			}
		}
	}
	if len(candidates) == 0 {
		// Nothing qualified for this network.'''),
    ])


def legacy_go(go):
    version = re.match(r'go(\d+)\.(\d+)', subprocess.check_output([go, 'env', 'GOVERSION'], text=True).strip())
    assert version, 'unknown Go version'
    return (int(version[1]), int(version[2])) < (1, 27)


from patch_govpn import patch_govpn
from patch_masque_handover import patch_masque_handover
from patch_legacy_xray import patch_legacy_xray
from patch_openconnect import patch_openconnect
from patch_windows import patch_windows
from patch_xray import patch_xray, prepared


def main():
    go = os.environ.get('GOCMD', 'go')
    work = Path('.rawline').resolve()
    work.mkdir(exist_ok=True)
    modfile = work / 'go.mod'
    shutil.copyfile('go.mod', modfile)
    shutil.copyfile('go.sum', work / 'go.sum')
    legacy = legacy_go(go)
    flags = [f'-modfile={modfile.as_posix()}']
    if legacy:
        subprocess.check_call([go, 'mod', 'edit', '-go=1.26.0', f'-replace={LEGACY_UTLS.split("@")[0]}={LEGACY_UTLS}', str(modfile)])
        flags.append('-mod=mod')
    # .Dir is empty until the module is in the cache.
    subprocess.check_call([go, 'mod', 'download', flags[0], MODULE])
    source = subprocess.check_output([go, 'list', *flags, '-m', '-f', '{{.Dir}}', MODULE], text=True).strip()
    assert source, 'sing-box module not found'
    source = Path(source)
    copy = work / 'sing-box'
    if copy.exists():
        shutil.rmtree(copy, onerror=lambda f, p, _: (os.chmod(p, stat.S_IWRITE), f(p)))
    shutil.copytree(source, copy)
    for root, dirs, files in os.walk(copy):
        for name in dirs + files:
            os.chmod(os.path.join(root, name), stat.S_IREAD | stat.S_IWRITE | (stat.S_IEXEC if name in dirs else 0))
    client = copy / 'common/tls/reality_client.go'
    text = client.read_text(encoding='utf-8')
    # Upstream now retains both key shares. Reject a return of the old filter.
    assert "!= utls.X25519MLKEM768" not in text and "KeyShareKeys" in text
    # A WireGuard endpoint behind a detour (a chain hop, WARP over a proxy) does not use the default network: rebinding
    # it there dropped the flow to the next hop, and the tunnel stalled until the 15 s handshake retry.
    endpoint = copy / 'protocol/wireguard/endpoint.go'
    text = endpoint.read_text(encoding='utf-8')
    for old, new in [
        ('\tonDemand       bool\n', '\tonDemand       bool\n\tdetoured       bool\n'),
        ('\t\tonDemand:       options.OnDemand,\n', '\t\tonDemand:       options.OnDemand,\n\t\tdetoured:       options.Detour.Tag != "",\n'),
        ('func (w *Endpoint) InterfaceUpdated(ctx context.Context) {\n\tif w.watchBind || !w.started.Load() {',
         'func (w *Endpoint) InterfaceUpdated(ctx context.Context) {\n\tif w.watchBind || !w.started.Load() || w.detoured {'),
    ]:
        assert text.count(old) == 1, 'sing-box WireGuard endpoint changed; review script/reality_overlay.py'
        text = text.replace(old, new)
    endpoint.write_text(text, encoding='utf-8', newline='\n')
    patch = Path("sing-box-urltest.patch").resolve()
    subprocess.run(
        ["git", "apply", "--whitespace=error", str(patch)],
        cwd=copy,
        env={**os.environ, "GIT_CEILING_DIRECTORIES": str(work)},
        check=True,
    )
    # An auto selector starts on a member nobody measured yet, and leaving it for the first measured one cut the
    # downloads of the first second. Only a member known to fail loses its connections.
    replace_once(copy / 'protocol/group/autoselector.go', [
        ('\tnode, loaded := byTag[detour.Tag()]\n\treturn !loaded || node.tier != tierHealthy',
         '\tnode, loaded := byTag[detour.Tag()]\n\tif loaded && node.tier == tierUntested && !node.suspect {\n'
         '\t\tif health := s.members[node.tag]; health.probes == 0 && health.lastFailure.IsZero() {\n\t\t\treturn false\n\t\t}\n\t}\n'
         '\treturn !loaded || node.tier != tierHealthy'),
    ])
    # The count fades from the first moment, so three failures never added up to three: it took a fourth. Rounded as shown.
    replace_once(copy / 'protocol/group/autoselector_passive.go', [
        ('if failures < passiveSuspectFailures || failures < p.recentOK.valueAt(now) {',
         'if math.Round(failures) < passiveSuspectFailures || failures < p.recentOK.valueAt(now) {'),
    ])
    shutil.copyfile(Path('testdata/autoselector/autoselector_first_choice_test.go'), copy / 'protocol/group/autoselector_first_choice_test.go')
    # TrustTunnel moved into sing-box. Keep the QUIC/HTTP2 fallback in the transport used by both clients.
    tt = copy / 'transport/trusttunnel'
    replace_once(tt / 'client.go', [
        ('ctx, cancel := context.WithCancel(options.Context)', """h2 := options.TLSConfig
	if options.QUIC {
		h2 = h2.Clone()
		h2.SetNextProtos([]string{http2.NextProtoTLS})
	}
	ctx, cancel := context.WithCancel(options.Context)"""),
        ('tls.NewDialer(options.Dialer, options.TLSConfig)', 'tls.NewDialer(options.Dialer, h2)'),
        ('c.dialHTTP3(adapter.ContextForMultiplexSession(ctx))',
         'raceDial(adapter.ContextForMultiplexSession(ctx), time.Second, c.dialHTTP3, c.dialHTTP2)'),
    ])
    for src in Path('testdata/trusttunnel').glob('race_dial*.go'):
        shutil.copyfile(src, tt / src.name)
    # Without a secret the Clash API answered every website open in the user's browser.
    shutil.copyfile(Path('testdata/clashapi/websites.go'), copy / 'experimental/clashapi/websites.go')
    replace_once(copy / 'experimental/clashapi/server.go', [
        ('\t\tr.Use(authentication(options.Secret))\n',
         '\t\tif options.Secret == "" {\n\t\t\tr.Use(refuseWebsites(options.AccessControlAllowOrigin))\n\t\t}\n'
         '\t\tr.Use(authentication(options.Secret))\n'),
    ])
    replace_once(copy / 'option/rule_set.go', [
        ('type RemoteRuleSet struct {', 'type RemoteRuleSet struct {\n\tRawlineDirectFirst bool `json:"rawline_direct_first,omitempty"`\n\tRawlineMatchUntilLoaded bool `json:"rawline_match_until_loaded,omitempty"`'),
    ])
    # A list that is gone (404) or out of reach must not cost the desktop its connection: it begins empty, and the
    # updater asks for it again as soon as the tunnel is up. Android asks its user first, so the core opts in (main.go).
    replace_once(copy / 'route/rule/rule_set_remote.go', [
        ('import (\n', 'import (\n\t"os"\n'),
        ('\t\tif err != nil {\n\t\t\treturn E.Cause(err, "initial rule-set: ", s.tag)\n\t\t}\n',
         '\t\tif err != nil {\n'
         '\t\t\tif s.ctx.Err() != nil || os.Getenv("RAWLINE_START_WITHOUT_RULE_SETS") != "1" {\n'
         '\t\t\t\treturn E.Cause(err, "initial rule-set: ", s.tag)\n\t\t\t}\n'
         '\t\t\ts.logger.Error("rule-set ", s.tag, " is not available, its rules do nothing until it is downloaded: ", err)\n'
         # Marked by generate.cpp where an empty list would let traffic past the server.
         '\t\t\tif s.options.RemoteOptions.RawlineMatchUntilLoaded {\n'
         '\t\t\t\tall, ruleErr := NewHeadlessRule(s.ctx, option.HeadlessRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{Domain: []string{"rawline.invalid"}, Invert: true}})\n'
         '\t\t\t\tif ruleErr != nil {\n\t\t\t\t\treturn ruleErr\n\t\t\t\t}\n'
         '\t\t\t\ts.content.Store(&ruleSetContent{rules: []adapter.HeadlessRule{all}})\n\t\t\t}\n\t\t}\n'),
        ('func (s *RemoteRuleSet) fetch(ctx context.Context, isStart bool) error {', """func (s *RemoteRuleSet) fetch(ctx context.Context, isStart bool) error {
	if s.options.RemoteOptions.RawlineDirectFirst {
		manager := service.FromContext[adapter.HTTPClientManager](s.ctx)
		direct, err := manager.ResolveTransport(s.ctx, s.logger, option.HTTPClientOptions{
			DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "direct"}},
			DisableEmptyDirectCheck: true,
		})
		if err == nil {
			client := &http.Client{Transport: direct, Timeout: 5*time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			err = s.fetchUsing(ctx, client)
			client.CloseIdleConnections()
			if err == nil { return nil }
			if ctx.Err() != nil { return ctx.Err() }
		}
	}
	if !isStart { defer s.httpClient.CloseIdleConnections() }
	return s.fetchUsing(ctx, s.httpClient)
}

func (s *RemoteRuleSet) fetchUsing(ctx context.Context, client *http.Client) error {"""),
        ('\tif !isStart {\n\t\tdefer s.httpClient.CloseIdleConnections()\n\t}\n\tresponse, err := s.httpClient.Do(request.WithContext(ctx))',
         '\tresponse, err := client.Do(request.WithContext(ctx))'),
    ])
    patch_auto_selection(copy)
    patch_masque_handover(copy)
    # Sharing with the local network can stop on its own while the tunnel goes on (mobile/lan.go).
    replace_once(copy / 'protocol/mixed/inbound.go', [
        ('\t"net"\n', '\t"net"\n\t"sync/atomic"\n'),
        ('\tudpTimeout    time.Duration\n}\n', '\tudpTimeout    time.Duration\n\tclosed        atomic.Bool\n}\n\n'
         'func (h *Inbound) Close() error {\n\tif h.closed.Swap(true) {\n\t\treturn nil\n\t}\n\treturn h.listener.Close()\n}\n'),
        ('\tscope.Add(h.listener.Close)\n', '\tscope.Add(h.Close)\n'),
    ])
    replace_once(copy / 'protocol/tun/inbound.go', [
        ('ForwarderBindInterface: C.IsDarwin,',
         'ForwarderBindInterface: C.IsDarwin || (C.IsAndroid && t.platformInterface != nil),'),
    ])
    # gomobile builds outside the module and refuses -modfile: the Android build (a CI checkout) edits go.mod itself.
    if sys.argv[1:] == ['--in-place']:
        assert not legacy, 'the Android build needs Go 1.27'
        # The mobile builds patch their copy further before this script runs.
        if not prepared(work):
            patch_xray(work)
        subprocess.check_call([go, 'mod', 'edit', f'-replace={MODULE}=./.rawline/sing-box'])
        patch_govpn(work)
        patch_openconnect(work)
        patch_windows(work, copy)
        return
    subprocess.check_call([go, 'mod', 'edit', f'-replace={MODULE}={copy.as_posix()}', str(modfile)])
    patch_govpn(work, modfile)
    patch_openconnect(work, modfile)
    patch_windows(work, copy, modfile)
    patch_xray(work, modfile)
    if legacy:
        patch_legacy_xray(work, modfile)
    print(' '.join(flags))


if __name__ == '__main__':
    main()
