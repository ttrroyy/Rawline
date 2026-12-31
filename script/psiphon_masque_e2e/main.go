package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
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
	detourServer  bool
	handshakeOnly bool
	useHandDetour bool
	region        string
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

	var serverOutbound map[string]any
	var serverLabel string
	subURL := strings.TrimSpace(os.Getenv("E2E_SUB_URL"))
	if subURL != "" {
		fmt.Printf("==> Fetching subscription and selecting a TCP Reality VLESS node...\n")
		ob, label, err := fetchRealityNode(ctx, subURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: subscription parse failed: %v\n", err)
			os.Exit(1)
		}
		maskSecret(ob["server"])
		maskSecret(ob["uuid"])
		if tlsObj, ok := ob["tls"].(map[string]any); ok {
			maskSecret(tlsObj["server_name"])
			if rObj, ok := tlsObj["reality"].(map[string]any); ok {
				maskSecret(rObj["public_key"])
				maskSecret(rObj["short_id"])
			}
		}
		serverOutbound = ob
		serverLabel = label
		fmt.Printf("==> Selected server node: %s\n", serverLabel)
	} else {
		fmt.Printf("==> E2E_SUB_URL not provided; running standalone WARP/Psiphon modes only.\n")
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
	if serverOutbound != nil {
		cases = append(cases, testCase{
			name:         fmt.Sprintf("User -> Server (%s) -> WARP (direct through server)", serverLabel),
			required:     true,
			detourServer: true,
		})
		for _, r := range regions {
			cases = append(cases, testCase{
				name:         fmt.Sprintf("User -> Server (%s) -> Psiphon (%s) -> WARP (H2 tunnel)", serverLabel, r),
				required:     true,
				detourServer: true,
				region:       r,
			})
		}
		cases = append(cases, testCase{
			name:          fmt.Sprintf("User -> Server (%s) -> Psiphon (%s) -> WARP (H3 handover)", serverLabel, regions[0]),
			required:      false,
			useHandDetour: true,
			handshakeOnly: true,
			region:        regions[0],
		})
	}

	results := make([]testResult, 0, len(cases))
	failedRequired := 0
	for i, tc := range cases {
		fmt.Printf("\n[%d/%d] Running: %s\n", i+1, len(cases), tc.name)
		res := runCase(tc, host, port, addrs, id.PrivateKey, id.PeerPublicKey, serverOutbound)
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

func runCase(tc testCase, host string, port int, addrs []string, privKey, peerPub string, serverOutbound map[string]any) testResult {
	res := testResult{name: tc.name, required: tc.required}
	start := time.Now()

	listenPort, err := freePort()
	if err != nil {
		res.errMsg = err.Error()
		res.elapsed = time.Since(start)
		return res
	}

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
	if tc.detourServer {
		ep["detour"] = "fi-server"
	}
	if tc.useHandDetour {
		ep["handshake_detour"] = "fi-server"
	}
	if tc.handshakeOnly {
		ep["detour_handshake_only"] = true
	}

	outbounds := []map[string]any{}
	if tc.detourServer || tc.useHandDetour {
		outbounds = append(outbounds, serverOutbound)
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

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
		"endpoints": []map[string]any{ep},
		"route": map[string]any{
			"final": "warp",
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
	if tc.region != "" {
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
	for attempt := 1; attempt <= 2; attempt++ {
		resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
		if err != nil {
			lastErr = err
			if attempt == 1 {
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

	// Verify generate_204 (same URL used by Rawline ping tests)
	resp204, err := client.Get("https://www.gstatic.com/generate_204")
	if err == nil {
		res.http204 = resp204.StatusCode
		_ = resp204.Body.Close()
	} else {
		res.errMsg = fmt.Sprintf("204: %v", err)
	}

	res.elapsed = time.Since(start)
	res.ok = (res.warp == "on" || res.warp == "plus") && (res.http204 == 204 || res.http204 == 200)
	if !res.ok && res.errMsg == "" {
		res.errMsg = fmt.Sprintf("unexpected warp=%q 204=%d", res.warp, res.http204)
	}
	return res
}

func fetchRealityNode(ctx context.Context, subURL string) (map[string]any, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "Rawline/1.3.2")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != 200 {
		return nil, "", fmt.Errorf("subscription HTTP %d", resp.StatusCode)
	}
	text := strings.TrimSpace(string(body))
	if !strings.Contains(text, "://") {
		decoded, err := decodeBase64Loose(text)
		if err != nil {
			return nil, "", fmt.Errorf("decode base64 subscription: %w", err)
		}
		text = string(decoded)
	}

	var fallback map[string]any
	var fallbackLabel string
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
		fp := q.Get("fp")
		if fp == "" {
			fp = "chrome"
		}
		ob := map[string]any{
			"type":        "vless",
			"tag":         "fi-server",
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
		name := u.Fragment
		label := "vless-tcp-reality"
		lowerName := strings.ToLower(name)
		if strings.Contains(lowerName, "fi") || strings.Contains(lowerName, "fin") || strings.Contains(lowerName, "фин") {
			return ob, fmt.Sprintf("FI-TCP-Reality:%d", port), nil
		}
		if fallback == nil {
			fallback = ob
			fallbackLabel = fmt.Sprintf("%s:%d", label, port)
		}
	}
	if fallback != nil {
		return fallback, fallbackLabel, nil
	}
	return nil, "", fmt.Errorf("no VLESS TCP Reality node found in subscription")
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
