package probe

import (
	"context"
	"errors"
	"io"
	"net/http"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

var URLReporter resultBuffer[URLTestResult]

const URLTestTimeout = 5 * time.Second
const urlTestDrainLimit = 64 * 1024

type URLTestResult struct {
	Duration time.Duration
	Tag      string
	Error    error
	// BatchColoTestTo only: the Cloudflare data center that served the request, e.g. "FRA"; "" when unknown.
	Colo string
	// Passed, but freezes under load. Set by CheckStalls, after publish.
	Stalled bool
	// What the first request, over a new connection, took.
	cold time.Duration
}

func BatchURLTest(ctx context.Context, i Box, outboundTags []string, url string, maxConcurrency int, twice bool, timeout time.Duration) []*URLTestResult {
	results := BatchURLTestTo(ctx, i, outboundTags, url, maxConcurrency, twice, timeout, URLReporter.AddResult)
	URLReporter.Reclaim(results)
	return results
}

// BatchURLTestTo hands every finished result to publish; aborted tags are returned but never published.
func BatchURLTestTo(ctx context.Context, i Box, outboundTags []string, url string, maxConcurrency int, twice bool, timeout time.Duration, publish func(*URLTestResult), coldAllowance ...time.Duration) []*URLTestResult {
	return batchURLTest(ctx, i, outboundTags, url, maxConcurrency, twice, timeout, publish, false, coldAllowance...)
}

// Retry only independent desktop latency checks. The mobile UI owns its own retry.
func DesktopURLTest(ctx context.Context, i Box, outboundTags []string, url string, maxConcurrency int, twice bool, timeout time.Duration, publish func(*URLTestResult), retry bool) []*URLTestResult {
	return batchURLTest(ctx, i, outboundTags, url, maxConcurrency, twice, timeout, publish, retry)
}

func batchURLTest(ctx context.Context, i Box, outboundTags []string, url string, maxConcurrency int, twice bool, timeout time.Duration, publish func(*URLTestResult), retry bool, coldAllowance ...time.Duration) []*URLTestResult {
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
			firstTimeout, timeout := requestTimeouts(i, tag, twice, timeout)
			if twice && len(coldAllowance) > 0 && coldAllowance[0] > 0 {
				firstTimeout += coldAllowance[0]
			}
			duration, cold, err := urlTestRequests(ctx, client, url, timeout, firstTimeout, twice)
			if retry && retryLatency(ctx, err) {
				duration, err = urlTest(ctx, client, url, timeout)
				cold = max(cold, duration)
			}
			return &URLTestResult{Duration: duration, Tag: tag, Error: err, cold: cold}
		},
		fail: func(tag string, err error) *URLTestResult {
			return &URLTestResult{Tag: tag, Error: err}
		},
		publish: publish,
	})
}

func urlTestRequests(ctx context.Context, client *http.Client, url string, timeout, firstTimeout time.Duration, twice bool) (duration, cold time.Duration, err error) {
	cold, err = urlTest(ctx, client, url, firstTimeout)
	if err == nil && twice {
		duration, err = urlTest(ctx, client, url, timeout)
		return duration, cold, err
	}
	return cold, cold, err
}

// BatchDownloadTestTo is one cold GET per tag that must deliver bodyBytes: a tunnel MTU too large for the path
// passes a small request and stalls bulk data.
func BatchDownloadTestTo(ctx context.Context, i Box, outboundTags []string, url string, bodyBytes int64, maxConcurrency int, timeout time.Duration, publish func(*URLTestResult)) []*URLTestResult {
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
			first, _ := requestTimeouts(i, tag, true, timeout)
			duration, err := downloadTest(ctx, client, url, bodyBytes, first)
			return &URLTestResult{Duration: duration, Tag: tag, Error: err}
		},
		fail: func(tag string, err error) *URLTestResult {
			return &URLTestResult{Tag: tag, Error: err}
		},
		publish: publish,
	})
}

func downloadTest(ctx context.Context, client *http.Client, url string, bodyBytes int64, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	begin := time.Now()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, E.New("download: HTTP ", resp.StatusCode)
	}
	read, err := io.CopyN(io.Discard, resp.Body, bodyBytes)
	if read < bodyBytes {
		if err == nil || errors.Is(err, io.EOF) {
			return 0, E.New("download: the body ended after ", read, " of ", bodyBytes, " bytes")
		}
		return 0, E.Cause(err, "download stalled after ", read, " of ", bodyBytes, " bytes")
	}
	return time.Since(begin), nil
}

func urlTest(ctx context.Context, client *http.Client, url string, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	begin := time.Now()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	duration := time.Since(begin)
	defer resp.Body.Close()
	// Finish small responses so the next measurement can reuse the connection.
	_, _ = io.CopyN(io.Discard, resp.Body, urlTestDrainLimit)
	return duration, nil
}

func retryLatency(ctx context.Context, err error) bool {
	return ctx.Err() == nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET))
}
