package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"RawlineCore/gen"
	"RawlineCore/internal/boxmain"
	"RawlineCore/internal/process"
)

func TestRoutedTunnelDuplicateDeviceRejectedBeforeStart(t *testing.T) {
	conf := `{"backend":"csqtt","peer":"example.invalid:46000","device_id":"test-device"}`
	in := &gen.LoadConfigReq{RoutedExtraProcesses: []*gen.RoutedExtraProcess{
		{Path: To("qwdtt.exe"), Config: To(conf), OutboundTag: To("route-0")},
		{Path: To("qwdtt.exe"), Config: To(conf), OutboundTag: To("route-1")},
	}}
	if err := startExtraSessions(context.Background(), in); err == nil {
		t.Fatal("duplicate device accepted")
	}
	if len(extraSessions) != 0 {
		t.Fatal("validation started a process")
	}
}

func TestRoutedTunnelLookupAndTeardown(t *testing.T) {
	conf := `{"backend":"csqtt","peer":"example.invalid:46000","device_id":"test-device"}`
	key, _ := qwdttSessionKey(conf)
	released := false
	extraSessions = []*extraSession{{child: process.NewProcess("qwdtt.exe", nil, true), transport: true,
		key: key, tag: "route-2", release: func() { released = true }},
		{child: process.NewProcess("other.exe", nil, true)}}
	defer stopExtraSessions(false)
	if tag, ok := activeTransportTag(conf); !ok || tag != "route-2" {
		t.Fatal("routed transport not found")
	}
	if _, ok := activeTransportTag(`{"peer":"other.invalid:46000","device_id":"test-device"}`); ok {
		t.Fatal("unrelated session reused")
	}
	stopExtraSessions(true)
	if !released || len(extraSessions) != 1 {
		t.Fatal("tunnel stop leaked gate or stopped generic extra process")
	}
	if _, ok := activeTransportTag(conf); ok {
		t.Fatal("stopped transport remains active")
	}
}

func TestExtraStartFailureRollsBackAndReleasesDevice(t *testing.T) {
	// First entry cannot run: its private configuration and device reservation
	// must still be removed when the OS rejects the executable.
	dir := t.TempDir()
	path := filepath.Join(dir, "qwdtt.exe")
	conf := `{"peer":"example.invalid:56000","device_id":"rollback-device"}`
	in := &gen.LoadConfigReq{RoutedExtraProcesses: []*gen.RoutedExtraProcess{
		{Path: To(path), Args: To("-config %s"), Config: To(conf), OutboundTag: To("route-0")},
	}}
	if err := startExtraSessions(context.Background(), in); err == nil {
		t.Fatal("missing process started")
	}
	in.RoutedExtraProcesses[0].OutboundTag = To("pool-0-0")
	if err := startExtraSessions(context.Background(), in); err != nil {
		t.Fatalf("a missing selector candidate prevented the box from starting: %v", err)
	}
	if len(extraSessions) != 0 {
		t.Fatal("failed startup leaked session")
	}
	key, _ := qwdttSessionKey(conf)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	release, err := acquireQWDTTProbe(ctx, key)
	if err != nil {
		t.Fatal("failed startup leaked device reservation")
	}
	release()
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("unexpected test artifacts")
	}
}

func TestRoutedProbeReportsStandaloneTag(t *testing.T) {
	env := &testEnv{reportTag: "proxy", live: true}
	if env.resultTag("route-4") != "proxy" {
		t.Fatal("UI cannot match the profile result")
	}
	if (&testEnv{}).resultTag("ordinary") != "ordinary" {
		t.Fatal("ordinary result changed")
	}
}

func TestMRTTNativeProbeAndLiveRouting(t *testing.T) {
	kind := transportKinds["mrtt"]
	if kind.executable != "mrtt-transport" || kind.flag != "-config" || !isTunnelHelper(kind.executable) || !isTunnelHelper(kind.executable+".exe") {
		t.Fatal("MRTT probe and routing must use the standalone MRTT client")
	}
	for _, source := range []string{
		`"turn_account":{"provider":"vk"}`, `"turn_account":{"provider":"max"}`,
		`"binding":{"provider":"vk"}`, `"binding":{"provider":"max"}`, `"teams":true`,
	} {
		testLiveTransportHTTP(t, `{"backend":"mrtt","peer":"example.invalid:46000","password":"fixture","device_id":"test",`+source+`}`)
	}
}

func TestRoutedURLProbeUsesLiveOutboundWithoutRestart(t *testing.T) {
	// qWDTT is measured by its own handshake probe; the other transports by HTTP through the live tunnel.
	for _, backend := range []string{"csqtt", "openflux", "olcrtc"} {
		t.Run(backend, func(t *testing.T) {
			testLiveTransportHTTP(t, `{"backend":"`+backend+`","mode":"raw","peer":"example.invalid:56000","device_id":"live-device"}`)
		})
	}
}

func testLiveTransportHTTP(t *testing.T, conf string) {
	var calls atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer endpoint.Close()
	// The default proxy cannot pass traffic: success proves we selected the
	// specific routed transport, not the main profile or the default route.
	box, cancel, err := boxmain.Create([]byte(`{"log":{"disabled":true},"outbounds":[{"type":"block","tag":"proxy"},{"type":"direct","tag":"route-transport"}],"route":{"final":"proxy"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	setBoxInstance(box, cancel, nil)
	defer func() {
		setBoxInstance(nil, nil, nil)
		box.CloseWithTimeout(cancel, time.Second, func(...any) {}, false)
		extraSessions = nil
	}()
	key, _ := qwdttSessionKey(conf)
	session := &extraSession{transport: true, key: key, settings: transportSettingsKey(conf), tag: "route-transport"}
	extraSessions = []*extraSession{session}
	for round := 0; round < 50; round++ {
		result, err := (&server{}).Test(context.Background(), &gen.TestReq{
			QwdttConfig: To(conf), OutboundTags: []string{"proxy"}, Url: To(endpoint.URL), TestTimeoutMs: To(int32(1000)),
		})
		if err != nil || len(result.GetResults()) != 1 || result.Results[0].GetError() != "" {
			t.Fatalf("live routed probe round %d failed: %v %v", round, result, err)
		}
		if result.Results[0].GetOutboundTag() != "proxy" || calls.Load() != int32((round+1)*2) {
			t.Fatal("live routed test was not warmed and reported against its profile")
		}
		if currentBox() != box || len(extraSessions) != 1 || extraSessions[0] != session {
			t.Fatal("repeated testing replaced or stopped the active connection")
		}
	}
}

func TestTransportSessionReuseRejectsConflictingSettings(t *testing.T) {
	conf := `{"peer":"server.invalid:56000","device_id":"device","mode":"raw","password":"first","socks":"127.0.0.1:10001"}`
	key, _ := qwdttSessionKey(conf)
	extraSessions = []*extraSession{{transport: true, key: key, settings: transportSettingsKey(conf), tag: "proxy"}}
	defer func() { extraSessions = nil }()
	same := `{"password":"first","mode":"raw","device_id":"device","peer":"server.invalid:56000","socks":"127.0.0.1:10002","probe_only":true}`
	if _, exists, compatible := activeTransport(same); !exists || !compatible {
		t.Fatal("probe-local settings prevented reuse")
	}
	changed := `{"peer":"server.invalid:56000","device_id":"device","mode":"raw","password":"different"}`
	if _, exists, compatible := activeTransport(changed); !exists || compatible {
		t.Fatal("conflicting settings reused active session")
	}
	env, err := prepareTestEnv(false, false, "", nil, "", nil, false, "", changed)
	if env != nil || err == nil {
		t.Fatal("conflicting test was not skipped")
	}
}

func TestUserConnectionWaitsForProbeCleanup(t *testing.T) {
	conf := `{"peer":"example.invalid:56000","device_id":"connect-after-probe"}`
	key, _ := qwdttSessionKey(conf)
	release, err := acquireQWDTTProbe(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	cleanupDone := make(chan struct{})
	go func() {
		time.Sleep(150 * time.Millisecond)
		// Record completion before waking the connection waiting for the released slot.
		close(cleanupDone)
		release()
	}()
	dir := t.TempDir()
	// Missing executable is intentional: reaching process creation proves we waited
	// past the old 100ms gate instead of rejecting the user's connection as busy.
	in := &gen.LoadConfigReq{RoutedExtraProcesses: []*gen.RoutedExtraProcess{{Path: To(filepath.Join(dir, "qwdtt.exe")), Args: To("-config %s"), Config: To(conf), OutboundTag: To("route-0")}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = startExtraSessions(ctx, in)
	select {
	case <-cleanupDone:
	default:
		t.Fatal("user connection rejected before probe cleanup")
	}
	if !errors.Is(err, os.ErrNotExist) || len(extraSessions) != 0 {
		t.Fatalf("missing child did not roll back after acquiring the freed device: %v", err)
	}
}

func TestAnotherProfileOfTheConnectedServerIsMeasured(t *testing.T) {
	active := `{"backend":"mrtt","peer":"server.invalid:46000","device_id":"device","password":"p","workers":36,"teams":true}`
	key, _ := qwdttSessionKey(active)
	extraSessions = []*extraSession{{transport: true, backend: "mrtt", key: key, settings: transportSettingsKey(active), config: active, tag: "proxy"}}
	defer func() { extraSessions = nil }()
	if _, ping := activeMRTTPing(active); ping {
		t.Fatal("the connected profile itself is measured through its tunnel")
	}
	other := `{"backend":"mrtt","peer":"server.invalid:46001","device_id":"device","password":"p","workers":100}`
	config, ping := activeMRTTPing(other)
	var c map[string]any
	if !ping || json.Unmarshal([]byte(config), &c) != nil || c["workers"] != float64(36) || c["peer"] != "server.invalid:46001" {
		t.Fatalf("no handshake for another profile: %s", config)
	}
	if _, same := activeAccess(other); !same {
		t.Fatal("the speed test of another profile does not use the running tunnel")
	}
	// The same server named by its address in one profile and by its domain in the other.
	lookup := lookupTestHost
	lookupTestHost = func(_ context.Context, name string) ([]string, error) {
		if name == "server.invalid" {
			return []string{"192.0.2.7"}, nil
		}
		return []string{"192.0.2.8"}, nil
	}
	defer func() { lookupTestHost = lookup }()
	byAddress := `{"backend":"mrtt","peer":"192.0.2.7:46001","device_id":"device","password":"p","workers":100}`
	if _, same := activeAccess(namedAsActive(context.Background(), byAddress)); !same {
		t.Fatal("the server's address is taken for another server")
	}
	for _, foreign := range []string{
		`{"backend":"mrtt","peer":"192.0.2.8:46001","device_id":"device","password":"p"}`,
		`{"backend":"mrtt","peer":"192.0.2.7:46001","device_id":"device","password":"q"}`,
	} {
		if namedAsActive(context.Background(), foreign) != foreign {
			t.Fatal("another access was renamed: " + foreign)
		}
	}
	for _, foreign := range []string{
		`{"backend":"mrtt","peer":"other.invalid:46000","device_id":"device","password":"p"}`,
		`{"backend":"wdttplus","peer":"server.invalid:46000","device_id":"device","password":"p"}`,
	} {
		if _, ping := activeMRTTPing(foreign); ping {
			t.Fatal("a profile of another server needs a tunnel of its own")
		}
		if _, same := activeAccess(foreign); same {
			t.Fatal("another server measured through the running tunnel")
		}
	}
}
