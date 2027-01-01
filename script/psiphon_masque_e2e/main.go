package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"RawlineCore/internal/boxmain"
	_ "RawlineCore/internal/psiphon"
	"RawlineCore/internal/warp"
)

type testCase struct {
	name          string
	required      bool
	serverOb      map[string]any
	detourTag     string
	handshakeOnly bool
	useHandDetour bool
	region        string
	baselineOnly  bool
}

type testResult struct {
	name     string
	required bool
	ok       bool
	elapsed  time.Duration
	warp     string
	loc      string
	colo     string
	http204  int
	errMsg   string
}

type nodeCandidate struct {
	label string
	ob    map[string]any
}

func main() {
	ctx := context.Background()

	psiphonBin := strings.TrimSpace(os.Getenv("RAWLINE_PSIPHON_BIN"))
	if psiphonBin == "" {
		fmt.Fprintln(os.Stderr, "RAWLINE_PSIPHON_BIN is not set")
		os.Exit(1)
	}
	if info, err := os.Stat(psiphonBin); err != nil || info.IsDir() {
		fmt.Fprintf(os.Stderr, "RAWLINE_PSIPHON_BIN invalid: %s (%v)\n", psiphonBin, err)
		os.Exit(1)
	}

	regionsRaw := strings.TrimSpace(os.Getenv("E2E_REGIONS"))
	if regionsRaw == "" {
		regionsRaw = "CH,DE"
	}
	var regions []string
	for _, r := range strings.Split(regionsRaw, ",") {
		r = strings.ToUpper(strings.TrimSpace(r))
		if len(r) == 2 {
			regions = append(regions, r)
		}
	}
	if len(regions) == 0 {
		regions = []string{"CH", "DE"}
	}

	fmt.Printf("==> Registering temporary Cloudflare WARP MASQUE identity...\n")
	regCtx, regCancel := context.WithTimeout(ctx, 30*time.Second)
	id, err := warp.Register(regCtx, warp.TunnelMASQUE, "", nil, warp.TLSFragmentOptions{})
	regCancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: warp.Register failed: %v\n", err)
		os.Exit(1)
	}
	host, portStr, err := net.SplitHostPort(id.Endpoint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: invalid endpoint %q: %v\n", id.Endpoint, err)
		os.Exit(1)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: invalid port %q: %v\n", portStr, err)
		os.Exit(1)
	}
	var addrs []string
	if id.IPv4 != "" {
		addrs = append(addrs, ensureCIDR(id.IPv4, "/32"))
	}
	if id.IPv6 != "" {
		addrs = append(addrs, ensureCIDR(id.IPv6, "/128"))
	}
	fmt.Printf("==> Registered MASQUE endpoint %s:%d (addresses=%d)\n", host, port, len(addrs))
	maskSecret(id.PrivateKey)

	// Start a local TCP-only SOCKS5 bridge (mirrors Rawline's Xray sidecar outbound/socks[config-1]).
	bridgePort, closeBridge, err := startLocalTCPSocksBridge()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: local SOCKS5 bridge: %v\n", err)
		os.Exit(1)
	}
	defer closeBridge()
	bridgeOb := map[string]any{
		"type":        "socks",
		"tag":         "config-1",
		"server":      "127.0.0.1",
		"server_port": bridgePort,
	}

	var workingNode *nodeCandidate
	subURL := strings.TrimSpace(os.Getenv("E2E_SUB_URL"))
	if subURL != "" {
		fmt.Printf("==> Fetching subscription and probing VLESS TCP Reality nodes...\n")
		cands, err := fetchRealityCandidates(ctx, subURL)
		if err != nil {
			fmt.Printf("==> WARN: subscription fetch failed: %v\n", err)
		} else {
			for _, c := range cands {
				maskNodeSecrets(c.ob)
				bRes := runCase(testCase{
					name:         "Probe " + c.label,
					serverOb:     c.ob,
					detourTag:    c.ob["tag"].(string),
					baselineOnly: true,
				}, host, port, addrs, id.PrivateKey, id.PeerPublicKey)
				fmt.Printf("==> Probe %s: ok=%v elapsed=%s 204=%d err=%s\n", c.label, bRes.ok, bRes.elapsed.Round(time.Millisecond), bRes.http204, bRes.errMsg)
				if bRes.ok && workingNode == nil {
					candCopy := c
					workingNode = &candCopy
					break
				}
			}
		}
	}

	cases := []testCase{
		{name: "User -> WARP (direct MASQUE)", required: true},
	}
	for _, r := range regions {
		cases = append(cases, testCase{
			name:     fmt.Sprintf("User -> Psiphon (%s) -> WARP (H2 tunnel)", r),
			required: true,
			region:   r,
		})
	}
	// Exact topology used by Rawline chain profiles (detour -> local SOCKS5 config-1 bridge, TCP-only).
	for _, r := range regions {
		cases = append(cases, testCase{
			name:      fmt.Sprintf("User -> SOCKS5(TCP-only) -> Psiphon (%s) -> WARP (H2)", r),
			required:  true,
			serverOb:  bridgeOb,
			detourTag: "config-1",
			region:    r,
		})
	}
	// The region through a server without UDP: the core puts the handshake inside TCP, then moves to the direct line.
	cases = append(cases, testCase{
		name:          "SOCKS5(TCP-only) hand-over, then direct",
		required:      true,
		serverOb:      bridgeOb,
		detourTag:     "config-1",
		handshakeOnly: true,
	})
	// Psiphon hand-over: Psiphon only gives WARP its region, the traffic then goes directly.
	for _, r := range regions {
		cases = append(cases, testCase{
			name:          fmt.Sprintf("Psiphon hand-over (%s), then direct", r),
			region:        r,
			handshakeOnly: true,
		}, testCase{
			name:          fmt.Sprintf("SOCKS5 -> Psiphon hand-over (%s), then direct", r),
			serverOb:      bridgeOb,
			detourTag:     "config-1",
			region:        r,
			handshakeOnly: true,
		})
	}
	if workingNode != nil {
		cases = append(cases, testCase{
			name:      fmt.Sprintf("User -> %s -> WARP (direct)", workingNode.label),
			required:  true,
			serverOb:  workingNode.ob,
			detourTag: workingNode.ob["tag"].(string),
		})
		for _, r := range regions {
			cases = append(cases, testCase{
				name:      fmt.Sprintf("User -> %s -> Psiphon (%s) -> WARP (H2)", workingNode.label, r),
				required:  true,
				serverOb:  workingNode.ob,
				detourTag: workingNode.ob["tag"].(string),
				region:    r,
			})
		}
	} else {
		fmt.Println("==> NOTE: No subscription VLESS TCP Reality node succeeded directly from runner sing-box; SOCKS5 TCP-only bridge still verifies full chained Psiphon+MASQUE path.")
	}

	results := make([]testResult, 0, len(cases))
	failedRequired := 0
	for i, tc := range cases {
		fmt.Printf("\n[%d/%d] Running: %s\n", i+1, len(cases), tc.name)
		res := runCase(tc, host, port, addrs, id.PrivateKey, id.PeerPublicKey)
		results = append(results, res)
		status := "PASS"
		if !res.ok {
			if res.required {
				status = "FAIL"
				failedRequired++
			} else {
				status = "INFO-FAIL"
			}
		}
		fmt.Printf("==> %s: %s (elapsed=%s warp=%q loc=%q colo=%q 204=%d err=%s)\n",
			status, res.name, res.elapsed.Round(time.Millisecond), res.warp, res.loc, res.colo, res.http204, res.errMsg)
	}

	fmt.Println("\n==================== E2E SUMMARY ====================")
	fmt.Printf("%-62s | %-9s | %-8s | %-6s | %-5s | %-5s | %s\n", "Scenario", "Result", "Time", "warp", "loc", "colo", "204")
	fmt.Println(strings.Repeat("-", 120))
	for _, r := range results {
		st := "PASS"
		if !r.ok {
			if r.required {
				st = "FAIL"
			} else {
				st = "INFO-FAIL"
			}
		}
		fmt.Printf("%-62s | %-9s | %-8s | %-6s | %-5s | %-5s | %d\n",
			truncate(r.name, 62), st, r.elapsed.Round(time.Millisecond), r.warp, r.loc, r.colo, r.http204)
	}

	if summaryPath := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY")); summaryPath != "" {
		var sb strings.Builder
		sb.WriteString("### Psiphon + MASQUE E2E Results\n\n")
		sb.WriteString("| Scenario | Result | Time | `warp` | `loc` | `colo` | `204` | Error |\n")
		sb.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, r := range results {
			st := "✅ PASS"
			if !r.ok {
				if r.required {
					st = "❌ FAIL"
				} else {
					st = "⚠️ INFO-FAIL"
				}
			}
			errTxt := strings.ReplaceAll(r.errMsg, "|", "/")
			if len(errTxt) > 120 {
				errTxt = errTxt[:120] + "..."
			}
			fmt.Fprintf(&sb, "| %s | %s | %s | `%s` | `%s` | `%s` | %d | %s |\n",
				r.name, st, r.elapsed.Round(time.Millisecond), r.warp, r.loc, r.colo, r.http204, errTxt)
		}
		if f, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.WriteString(sb.String())
			_ = f.Close()
		}
	}

	if failedRequired > 0 {
		fmt.Fprintf(os.Stderr, "\nFAILED: %d required scenario(s) failed\n", failedRequired)
		os.Exit(1)
	}
	fmt.Println("\nALL REQUIRED SCENARIOS PASSED!")
}

// Minimal TCP-only SOCKS5 server (no UDP ASSOCIATE) to mirror Rawline's Xray sidecar config-1 hop.
func startLocalTCPSocksBridge() (int, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSocksTCP(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }, nil
}

func handleSocksTCP(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	// Auth negotiation (NO AUTH only)
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	_, _ = conn.Write([]byte{5, 0})
	// Request header: VER, CMD, RSV, ATYP
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 || req[1] != 1 {
		_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return
		}
		db := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, db); err != nil {
			return
		}
		host = string(db)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		_, _ = conn.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(conn, pb); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(pb)))
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	_ = conn.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go pipe(upstream, conn)
	go pipe(conn, upstream)
	<-done
}

func runCase(tc testCase, host string, port int, addrs []string, privKey, peerPub string) testResult {
	res := testResult{name: tc.name, required: tc.required}
	start := time.Now()

	listenPort, err := freePort()
	if err != nil {
		res.errMsg = err.Error()
		res.elapsed = time.Since(start)
		return res
	}

	outbounds := []map[string]any{}
	if tc.serverOb != nil {
		outbounds = append(outbounds, tc.serverOb)
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	endpoints := []map[string]any{}
	finalTag := "warp"
	if tc.baselineOnly {
		finalTag = tc.detourTag
	} else {
		ep := map[string]any{
			"type":            "masque",
			"tag":             "warp",
			"server":          host,
			"server_port":     port,
			"private_key":     privKey,
			"peer_public_key": peerPub,
			"address":         addrs,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": "masque.cloudflareclient.com",
			},
		}
		if tc.region != "" {
			ep["handshake_region"] = tc.region
		}
		if tc.detourTag != "" {
			if tc.useHandDetour {
				ep["handshake_detour"] = tc.detourTag
			} else {
				ep["detour"] = tc.detourTag
			}
		}
		if tc.handshakeOnly {
			ep["detour_handshake_only"] = true
		}
		endpoints = append(endpoints, ep)
	}

	cfg := map[string]any{
		"log": map[string]any{
			"level": "info",
		},
		"inbounds": []map[string]any{
			{
				"type":        "mixed",
				"tag":         "in",
				"listen":      "127.0.0.1",
				"listen_port": listenPort,
			},
		},
		"outbounds": outbounds,
		"endpoints": endpoints,
		"route": map[string]any{
			"final": finalTag,
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		res.errMsg = err.Error()
		res.elapsed = time.Since(start)
		return res
	}

	instance, cancel, err := boxmain.Create(cfgBytes, nil)
	if err != nil {
		msg := err.Error()
		if idx := strings.Index(msg, "decode config at "); idx >= 0 {
			if colon := strings.LastIndex(msg, "}: "); colon > idx {
				msg = "decode config: " + msg[colon+3:]
			}
		}
		res.errMsg = fmt.Sprintf("box start: %s", msg)
		res.elapsed = time.Since(start)
		return res
	}
	defer func() {
		cancel()
		_ = instance.Close()
		time.Sleep(300 * time.Millisecond)
	}()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", listenPort))
	reqTimeout := 35 * time.Second
	if tc.baselineOnly {
		reqTimeout = 10 * time.Second
	} else if tc.region != "" {
		reqTimeout = 55 * time.Second
	}
	client := &http.Client{
		Timeout: reqTimeout,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
	}

	var traceBody string
	var lastErr error
	maxAttempts := 2
	if tc.baselineOnly {
		maxAttempts = 1
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
		if err != nil {
			lastErr = err
			if attempt < maxAttempts {
				time.Sleep(1 * time.Second)
				continue
			}
			break
		}
		b, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("trace status %d", resp.StatusCode)
			continue
		}
		traceBody = string(b)
		lastErr = nil
		break
	}
	if lastErr != nil {
		res.errMsg = fmt.Sprintf("trace: %v", lastErr)
		res.elapsed = time.Since(start)
		return res
	}

	for _, line := range strings.Split(traceBody, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "warp":
			res.warp = v
		case "loc":
			res.loc = v
		case "colo":
			res.colo = v
		}
	}

	resp204, err := client.Get("https://www.gstatic.com/generate_204")
	if err == nil {
		res.http204 = resp204.StatusCode
		_ = resp204.Body.Close()
	} else {
		res.errMsg = fmt.Sprintf("204: %v", err)
	}

	res.elapsed = time.Since(start)
	if tc.baselineOnly {
		res.ok = res.http204 == 204 || res.http204 == 200
	} else {
		res.ok = (res.warp == "on" || res.warp == "plus") && (res.http204 == 204 || res.http204 == 200)
	}
	if res.ok && tc.handshakeOnly && tc.region != "" {
		res.ok, res.errMsg = checkHandOver(client, tc.region, res.loc)
	}
	if !res.ok && res.errMsg == "" {
		res.errMsg = fmt.Sprintf("unexpected warp=%q 204=%d", res.warp, res.http204)
	}
	return res
}

// checkHandOver proves that the helper is gone while WARP still works and keeps the region.
func checkHandOver(client *http.Client, region, firstLoc string) (bool, string) {
	time.Sleep(15 * time.Second)
	bin := filepath.Base(strings.TrimSpace(os.Getenv("RAWLINE_PSIPHON_BIN")))
	if out, err := exec.Command("pgrep", "-f", bin).Output(); err == nil && len(out) > 0 {
		return false, "Psiphon still runs: the traffic did not move to the direct line"
	}
	resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		return false, fmt.Sprintf("trace after the hand-over: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Sprintf("trace after the hand-over: %v", err)
	}
	warpOn, loc := false, ""
	for _, line := range strings.Split(string(body), "\n") {
		switch k, v, _ := strings.Cut(strings.TrimSpace(line), "="); k {
		case "warp":
			warpOn = v == "on" || v == "plus"
		case "loc":
			loc = v
		}
	}
	if !warpOn || firstLoc != region || loc != region {
		return false, fmt.Sprintf("want region %s: loc=%q at once, %q after 15s, warp=%v", region, firstLoc, loc, warpOn)
	}
	return true, ""
}

func fetchRealityCandidates(ctx context.Context, subURL string) ([]nodeCandidate, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Rawline/1.3.2")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("subscription HTTP %d", resp.StatusCode)
	}
	text := strings.TrimSpace(string(body))
	if !strings.Contains(text, "://") {
		decoded, err := decodeBase64Loose(text)
		if err != nil {
			return nil, fmt.Errorf("decode base64 subscription: %w", err)
		}
		text = string(decoded)
	}

	var out []nodeCandidate
	idx := 0
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "vless://") {
			continue
		}
		u, err := url.Parse(line)
		if err != nil {
			continue
		}
		q := u.Query()
		if !strings.EqualFold(q.Get("security"), "reality") {
			continue
		}
		netType := strings.ToLower(q.Get("type"))
		if netType != "" && netType != "tcp" && netType != "raw" {
			continue
		}
		port, err := strconv.Atoi(u.Port())
		if err != nil || port <= 0 {
			continue
		}
		origFP := q.Get("fp")
		if origFP == "" {
			origFP = "chrome"
		}
		tag := fmt.Sprintf("sub-%d", idx)
		idx++
		makeOb := func(fp string) map[string]any {
			ob := map[string]any{
				"type":        "vless",
				"tag":         tag,
				"server":      u.Hostname(),
				"server_port": port,
				"uuid":        u.User.Username(),
				"tls": map[string]any{
					"enabled":     true,
					"server_name": q.Get("sni"),
					"utls": map[string]any{
						"enabled":     true,
						"fingerprint": fp,
					},
					"reality": map[string]any{
						"enabled":    true,
						"public_key": q.Get("pbk"),
						"short_id":   q.Get("sid"),
					},
				},
			}
			if flow := q.Get("flow"); flow != "" {
				ob["flow"] = flow
			}
			return ob
		}
		out = append(out, nodeCandidate{
			label: fmt.Sprintf("sub-reality-%d(fp=%s):%d", idx, origFP, port),
			ob:    makeOb(origFP),
		})
		if origFP != "chrome" {
			out = append(out, nodeCandidate{
				label: fmt.Sprintf("sub-reality-%d(fp=chrome):%d", idx, port),
				ob:    makeOb("chrome"),
			})
		}
		if len(out) >= 4 {
			break
		}
	}
	return out, nil
}

func maskNodeSecrets(ob map[string]any) {
	maskSecret(ob["server"])
	maskSecret(ob["uuid"])
	if tlsObj, ok := ob["tls"].(map[string]any); ok {
		maskSecret(tlsObj["server_name"])
		if rObj, ok := tlsObj["reality"].(map[string]any); ok {
			maskSecret(rObj["public_key"])
			maskSecret(rObj["short_id"])
		}
	}
}

func decodeBase64Loose(s string) ([]byte, error) {
	cleaned := strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(s)
	if m := len(cleaned) % 4; m != 0 {
		cleaned += strings.Repeat("=", 4-m)
	}
	if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(cleaned)
}

func ensureCIDR(addr, suffix string) string {
	if strings.Contains(addr, "/") {
		return addr
	}
	return addr + suffix
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func maskSecret(v any) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return
	}
	s, ok := v.(string)
	if !ok {
		return
	}
	s = strings.TrimSpace(s)
	if len(s) >= 4 {
		fmt.Printf("::add-mask::%s\n", s)
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
