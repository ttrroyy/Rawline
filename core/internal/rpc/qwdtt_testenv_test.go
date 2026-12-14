package rpc

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"RawlineCore/gen"
)

func TestQWDTTStartupFailureIsNotServerUnavailable(t *testing.T) {
	s := &server{}
	result, err := s.Test(context.Background(), &gen.TestReq{QwdttConfig: To(`{"backend":"csqtt","socks":"0.0.0.0:9000"}`)})
	if err != nil || len(result.Results) != 1 || !strings.HasPrefix(result.Results[0].GetError(), "qWDTT test not started:") {
		t.Fatalf("URL startup failure classification: %v %v", result, err)
	}
	speed, err := s.SpeedTest(context.Background(), &gen.SpeedTestRequest{
		TestDownload: To(true), TestUpload: To(false), SimpleDownload: To(false), OnlyCountry: To(false),
		QwdttConfig: To(`{"socks":"0.0.0.0:9000"}`),
	})
	if err != nil || len(speed.Results) != 1 || !strings.HasPrefix(speed.Results[0].GetError(), "qWDTT test not started:") {
		t.Fatalf("speed startup failure classification: %v %v", speed, err)
	}
}

// A profile waiting for its device's turn (a sibling of the same account is being measured) is not failed by
// the relay timeout, which bounds only its own measurement: it waits, and ends with its RPC.
func TestMRTTWaitsForItsDeviceBeyondTheRelayTimeoutAndEndsWithTheRPC(t *testing.T) {
	config := `{"backend":"mrtt","peer":"example.invalid:46000","password":"fixture-password","device_id":"mrtt-deadline-fixture","socks":"127.0.0.1:9000"}`
	key, valid := qwdttSessionKey(config)
	if !valid {
		t.Fatal("invalid fixture")
	}
	release, err := acquireQWDTTProbe(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		result *gen.TestResp
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := (&server{}).Test(ctx, &gen.TestReq{QwdttConfig: To(config), TestTimeoutMs: To(int32(100))})
		done <- outcome{result, err}
	}()
	select {
	case got := <-done:
		t.Fatalf("MRTT probe failed while waiting for its device: %v, %v", got.result, got.err)
	case <-time.After(600 * time.Millisecond):
	}
	cancel()
	select {
	case got := <-done:
		if got.err != nil || len(got.result.Results) != 1 || got.result.Results[0].GetError() == "" ||
			got.result.Results[0].GetError() == "Relay test timed out" {
			t.Fatalf("cancelled MRTT probe: %v, %v", got.result, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("MRTT probe kept waiting after its RPC ended")
	}
}

func TestQWDTTProbeDisablesInteractiveCaptcha(t *testing.T) {
	input := `{"peer":"test.invalid:56000","device_id":"fake-device","hashes":["fake-hash"],"probe_only":false}`
	output, err := noninteractiveQWDTTConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]json.RawMessage
	if json.Unmarshal([]byte(output), &c) != nil || string(c["probe_only"]) != "true" || string(c["hashes"]) != `["fake-hash"]` {
		t.Fatal("probe changed credentials or allowed an interactive browser")
	}
	if _, err := noninteractiveQWDTTConfig("null"); err == nil {
		t.Fatal("null config accepted")
	}
}

func TestQWDTTManualProbeAllowsCaptcha(t *testing.T) {
	output, err := noninteractiveQWDTTConfig(`{"interactive_captcha":true,"captcha_mode":"auto","hashes":["fake-hash"]}`)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]json.RawMessage
	if json.Unmarshal([]byte(output), &c) != nil || string(c["probe_only"]) != "true" || string(c["interactive_captcha"]) != "true" || string(c["captcha_mode"]) != `"auto"` || string(c["hashes"]) != `["fake-hash"]` {
		t.Fatalf("manual captcha policy: %s", output)
	}
}

func TestQWDTTProbeRejectsNonLoopbackListeners(t *testing.T) {
	for _, config := range []string{`{}`, `not-json`, `{"socks":"0.0.0.0:9000"}`, `{"socks":"example.invalid:9000"}`, `{"socks":"127.0.0.1:0"}`} {
		cleanup, err := prepareQWDTTProbe(context.Background(), config)
		if cleanup != nil {
			cleanup()
		}
		if err == nil {
			t.Fatal("invalid test bridge listener was accepted")
		}
	}
}

func TestQWDTTProbeWaitingCanBeCancelled(t *testing.T) {
	key := sha256.Sum256([]byte("same-device"))
	release, err := acquireQWDTTProbe(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cleanup, err := acquireQWDTTProbe(ctx, key)
	if cleanup != nil {
		cleanup()
	}
	if err != context.Canceled {
		t.Fatalf("queued test did not observe cancellation: %v", err)
	}
}

func TestQWDTTProbeDevicesRunIndependently(t *testing.T) {
	key := sha256.Sum256([]byte("server-a/device-a"))
	release, err := acquireQWDTTProbe(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	other, err := acquireQWDTTProbe(ctx, sha256.Sum256([]byte("server-b/device-b")))
	if err != nil {
		t.Fatalf("independent probe was blocked: %v", err)
	}
	other()
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if duplicate, err := acquireQWDTTProbe(ctx, key); err != context.DeadlineExceeded {
		if duplicate != nil {
			duplicate()
		}
		t.Fatalf("duplicate device was not serialized: %v", err)
	}
	release()
	release() // cleanup is safe if called again during cancellation.
	qwdttProbeMu.Lock()
	defer qwdttProbeMu.Unlock()
	if len(qwdttProbeGates) != 0 {
		t.Fatal("finished probes left gates behind")
	}
}

func TestProbeCancellationDoesNotWaitForNativeCleanup(t *testing.T) {
	stopping, finished, released := make(chan struct{}), make(chan struct{}), make(chan struct{})
	cleanup := deferredProbeCleanup(func() { close(stopping); <-finished }, func() { close(released) })
	returned := make(chan struct{})
	go func() { cleanup(); cleanup(); close(returned) }()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("cancel blocked on native cleanup")
	}
	<-stopping
	select {
	case <-released:
		t.Fatal("device became available before native exit")
	default:
	}
	close(finished)
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("device gate was not released")
	}
}

func TestQWDTTSessionIdentity(t *testing.T) {
	first, ok := qwdttSessionKey(`{"peer":"server-a:56003","device_id":"device-a","socks":"127.0.0.1:19000"}`)
	if !ok {
		t.Fatal("valid session was rejected")
	}
	same, ok := qwdttSessionKey(`{"peer":"server-a:56003","device_id":"device-a","socks":"127.0.0.1:19001"}`)
	if !ok || same != first {
		t.Fatal("local probe port changed the server session identity")
	}
	for _, config := range []string{
		`{"peer":"server-b:56003","device_id":"device-a"}`,
		`{"peer":"server-a:56003","device_id":"device-b"}`,
	} {
		other, ok := qwdttSessionKey(config)
		if !ok || other == first {
			t.Fatal("independent session shares a probe gate")
		}
	}
	for _, config := range []string{`{}`, `{"peer":"server-a:56003"}`, `invalid`} {
		if _, ok := qwdttSessionKey(config); ok {
			t.Fatal("missing session identity was accepted")
		}
	}
}

func TestTransportProbeConcurrencyIsBoundedAndCancellable(t *testing.T) {
	var releases []func()
	defer func() {
		for _, release := range releases {
			release()
		}
	}()
	for i := 0; i < 3; i++ {
		release, err := acquireTransportProbeSlot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if release, err := acquireTransportProbeSlot(ctx); err != context.DeadlineExceeded {
		if release != nil {
			release()
		}
		t.Fatal("more than three fresh transport probes allowed")
	}
	releases[0]()
	release, err := acquireTransportProbeSlot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release()
	release()
}
