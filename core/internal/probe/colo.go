package probe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

const (
	cloudflareTraceURL   = "https://www.cloudflare.com/cdn-cgi/trace"
	cloudflareTraceLimit = 4 * 1024
)

// BatchColoTestTo is one cold request per tag that also learns the Cloudflare data center behind it. When the answer has
// no CF-RAY, Cloudflare's trace is asked; that second request never fails the test.
func BatchColoTestTo(ctx context.Context, i Box, outboundTags []string, url string, maxConcurrency int, timeout time.Duration, publish func(*URLTestResult)) []*URLTestResult {
	if timeout <= 0 {
		timeout = URLTestTimeout
	}
	return runBatch(ctx, i, outboundTags, maxConcurrency, batchProbe[URLTestResult]{
		run: func(ctx context.Context, tag string, outbound adapter.Outbound) *URLTestResult {
			if err := awaitTunnels(ctx, i, tag); err != nil {
				return &URLTestResult{Tag: tag, Error: err}
			}
			client, closeClient := outboundHTTPClient(ctx, i, tag, outbound)
			defer closeClient()
			first, regular := requestTimeouts(i, tag, true, timeout)
			duration, colo, err := coloTest(ctx, client, url, first)
			if err == nil && colo == "" {
				colo = traceColo(ctx, client, cloudflareTraceURL, regular)
			}
			return &URLTestResult{Duration: duration, Tag: tag, Error: err, Colo: colo}
		},
		fail: func(tag string, err error) *URLTestResult {
			return &URLTestResult{Tag: tag, Error: err}
		},
		publish: publish,
	})
}

func coloTest(ctx context.Context, client *http.Client, url string, timeout time.Duration) (time.Duration, string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	begin := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	duration := time.Since(begin)
	_, _ = io.CopyN(io.Discard, resp.Body, urlTestDrainLimit)
	if resp.StatusCode >= http.StatusBadRequest {
		return 0, "", fmt.Errorf("unexpected status %s", resp.Status)
	}
	return duration, rayColo(resp.Header.Get("CF-RAY")), nil
}

// "8a1b2c3d4e5f6789-FRA" -> "FRA".
func rayColo(ray string) string {
	dash := strings.LastIndexByte(ray, '-')
	if dash < 0 {
		return ""
	}
	return validColo(ray[dash+1:])
}

func traceColo(ctx context.Context, client *http.Client, url string, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, cloudflareTraceLimit))
	for _, line := range strings.Split(string(body), "\n") {
		if value, found := strings.CutPrefix(strings.TrimSpace(line), "colo="); found {
			return validColo(value)
		}
	}
	return ""
}

func validColo(colo string) string {
	if len(colo) != 3 {
		return ""
	}
	for _, c := range colo {
		if c < 'A' || c > 'Z' {
			return ""
		}
	}
	return colo
}
