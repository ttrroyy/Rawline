package rpc

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"RawlineCore/gen"
	"RawlineCore/internal/process"
	"github.com/google/shlex"
)

// All entries are owned by the running configuration, under lifecycleMu.
// A transport's child is replaced by its watchdog, under the session's own lock.
type extraSession struct {
	mu        sync.Mutex
	child     *process.Process
	health    *transportHealth
	failure   *transportFailure
	key       [32]byte
	settings  [32]byte
	transport bool
	backend   string
	tag       string
	release   func()
	launch    func() (*process.Process, *transportHealth, *transportFailure, error)
	config    string
	stopping  chan struct{}
	stopOnce  sync.Once
	watchDone chan struct{}
}

var extraSessions []*extraSession

func isTunnelHelper(path string) bool {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".exe")
	return tunnelHelpers[name]
}

func transportBackend(config string) string {
	var c struct {
		Backend string `json:"backend"`
	}
	_ = json.Unmarshal([]byte(config), &c)
	return c.Backend
}

// stop ends the watchdog first, so it cannot start a replacement for the child being stopped.
func (s *extraSession) stop() {
	if s.stopping != nil {
		s.stopOnce.Do(func() { close(s.stopping) })
	}
	s.mu.Lock()
	child := s.child
	s.mu.Unlock()
	if child != nil {
		child.Stop()
	}
	if s.watchDone != nil {
		<-s.watchDone
	}
	// The watchdog may have been between Stop and Start of a replacement.
	s.mu.Lock()
	if s.child != nil && s.child != child {
		s.child.Stop()
	}
	s.mu.Unlock()
	if s.release != nil {
		s.release()
	}
}

func stopExtraSessions(tunnelsOnly bool) {
	for i := len(extraSessions) - 1; i >= 0; i-- {
		session := extraSessions[i]
		if tunnelsOnly && !session.transport {
			continue
		}
		session.stop()
		extraSessions = append(extraSessions[:i], extraSessions[i+1:]...)
	}
}

func transportSettingsKey(config string) [32]byte {
	var c map[string]json.RawMessage
	if json.Unmarshal([]byte(config), &c) != nil || c == nil {
		return [32]byte{}
	}
	// These belong to the local probe process, not the remote authenticated session.
	for _, key := range []string{"socks", "socks_user", "socks_pass", "listen", "probe_only", "interactive_captcha", "ping_timeout_ms", "latency_probe"} {
		delete(c, key)
	}
	encoded, _ := json.Marshal(c)
	return sha256.Sum256(encoded)
}

func activeTransportTag(config string) (string, bool) {
	tag, exists, _ := activeTransport(config)
	return tag, exists
}

func activeTransport(config string) (string, bool, bool) {
	key, valid := qwdttSessionKey(config)
	if !valid {
		return "", false, false
	}
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	for _, session := range extraSessions {
		if session.transport && session.key == key {
			return session.tag, true, session.settings == transportSettingsKey(config)
		}
	}
	return "", false, false
}

// activeAccess is the running session of the same server, device and password, whatever else the profile sets: a
// second one would take the tunnel over, and through this one the same server is measured just as well.
func activeAccess(config string) (string, bool) {
	key, valid := qwdttSessionKey(config)
	password := transportPassword(config)
	if !valid || password == "" {
		return "", false
	}
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	for _, session := range extraSessions {
		if session.transport && session.key == key && transportPassword(session.config) == password {
			return session.config, true
		}
	}
	return "", false
}

// lookupTestHost is replaced in tests.
var lookupTestHost = net.DefaultResolver.LookupHost

// namedAsActive gives a test's config the running session's host when both name one server, one by its domain and the
// other by its address: compared as text they were two servers, and the test signed in as the same device again.
func namedAsActive(ctx context.Context, config string) string {
	var c map[string]any
	if json.Unmarshal([]byte(config), &c) != nil {
		return config
	}
	text := func(m map[string]any, key string) string { value, _ := m[key].(string); return value }
	host, port, err := net.SplitHostPort(text(c, "peer"))
	if err != nil || host == "" || text(c, "password") == "" {
		return config
	}
	var others []string
	lifecycleMu.Lock()
	for _, session := range extraSessions {
		var a map[string]any
		if !session.transport || json.Unmarshal([]byte(session.config), &a) != nil || text(a, "backend") != text(c, "backend") ||
			text(a, "password") != text(c, "password") || (text(a, "device_id") != text(c, "device_id") && text(c, "backend") != "csqtt") {
			continue
		}
		if other, _, err := net.SplitHostPort(text(a, "peer")); err == nil && other != "" {
			others = append(others, other)
		}
	}
	lifecycleMu.Unlock()
	// Asked only for a second name of what looks like one access, and never for long.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addresses := func(name string) []string {
		if net.ParseIP(name) != nil {
			return []string{net.ParseIP(name).String()}
		}
		found, _ := lookupTestHost(ctx, name)
		return found
	}
	for _, other := range others {
		if strings.EqualFold(other, host) {
			return config
		}
	}
	for _, other := range others {
		known := addresses(other)
		for _, address := range addresses(host) {
			if slices.Contains(known, address) {
				c["peer"] = net.JoinHostPort(other, port)
				if encoded, err := json.Marshal(c); err == nil {
					return string(encoded)
				}
			}
		}
	}
	return config
}

func transportPassword(config string) string {
	var c struct {
		Password string `json:"password"`
	}
	_ = json.Unmarshal([]byte(config), &c)
	return c.Password
}

// An OpenFlux exit serves one client at a time and hands the session to the newest
// one, so a probe of another profile on any carrier the connection rides would drop it.
func activeOpenFluxCarrier(config string) bool {
	carriers := openFluxCarriers(config)
	if len(carriers) == 0 {
		return false
	}
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	for _, session := range extraSessions {
		if !session.transport || session.backend != "openflux" {
			continue
		}
		for carrier := range openFluxCarriers(session.config) {
			if carriers[carrier] {
				return true
			}
		}
	}
	return false
}

func openFluxCarriers(config string) map[string]bool {
	var c struct {
		Backend    string `json:"backend"`
		Transports []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
			Dial string `json:"dial"`
		} `json:"transports"`
	}
	if json.Unmarshal([]byte(config), &c) != nil || c.Backend != "openflux" {
		return nil
	}
	carriers := make(map[string]bool, len(c.Transports))
	for _, t := range c.Transports {
		address := t.URL
		if t.Type == "direct" {
			address = t.Dial
		}
		carriers[t.Type+" "+strings.TrimSpace(address)] = true
	}
	return carriers
}

func startExtraSessions(ctx context.Context, in *gen.LoadConfigReq) (err error) {
	specs := append([]*gen.RoutedExtraProcess(nil), in.GetRoutedExtraProcesses()...)
	if in.GetNeedExtraProcess() {
		specs = append([]*gen.RoutedExtraProcess{{Path: in.ExtraProcessPath, Args: in.ExtraProcessArgs,
			Config: in.ExtraProcessConf, NoOut: in.ExtraNoOut, OutboundTag: To("proxy")}}, specs...)
	}
	keys := make(map[[32]byte]bool)
	tags := make(map[string]bool)
	// Validate the complete list before starting any process.
	for i, spec := range specs {
		if spec == nil || spec.GetPath() == "" {
			return errors.New("missing extra process path")
		}
		if i >= 1 || !in.GetNeedExtraProcess() {
			if !isTunnelHelper(spec.GetPath()) {
				return errors.New("routing extra process must be a bundled tunnel helper")
			}
		}
		if isTunnelHelper(spec.GetPath()) {
			key, valid := qwdttSessionKey(spec.GetConfig())
			if !valid || spec.GetOutboundTag() == "" {
				return errors.New("invalid routed transport identity")
			}
			if keys[key] {
				return errors.New("the same tunnel device cannot run in two routing profiles")
			}
			if tags[spec.GetOutboundTag()] {
				return errors.New("duplicate routed transport tag")
			}
			keys[key] = true
			tags[spec.GetOutboundTag()] = true
		}
	}
	defer func() {
		if err != nil {
			stopExtraSessions(false)
		}
	}()
	for _, spec := range specs {
		args, e := shlex.Split(spec.GetArgs())
		if e != nil {
			return errors.New("failed to parse extra process arguments")
		}
		session := &extraSession{transport: isTunnelHelper(spec.GetPath()), tag: spec.GetOutboundTag(), config: spec.GetConfig()}
		optional := session.transport && strings.HasPrefix(session.tag, "pool-")
		if session.transport {
			session.backend = transportBackend(spec.GetConfig())
			session.key, _ = qwdttSessionKey(spec.GetConfig())
			session.settings = transportSettingsKey(spec.GetConfig())
			// A latency-only test cannot become the user's full-worker connection.
			// Wait for its HTTP request and native leave cleanup, then launch normally.
			gateBudget := 330 * time.Second
			if optional {
				gateBudget = time.Second
			}
			gateCtx, cancel := context.WithTimeout(ctx, gateBudget)
			session.release, e = acquireQWDTTProbe(gateCtx, session.key)
			cancel()
			if e != nil {
				if optional && ctx.Err() == nil {
					continue
				}
				return errors.New("timed out waiting for the previous tunnel test to finish cleanup")
			}
		}
		path, noOut := spec.GetPath(), spec.GetNoOut()
		session.launch = func() (*process.Process, *transportHealth, *transportFailure, error) {
			return launchExtraProcess(session, path, args, noOut)
		}
		child, health, failure, e := session.launch()
		if e != nil {
			session.stop()
			if optional && ctx.Err() == nil {
				fmt.Printf("[Rawline] Auto selector transport %s failed to start\n", session.tag)
				continue
			}
			return e
		}
		session.child, session.health, session.failure = child, health, failure
		if session.transport && !optional {
			if e := awaitTransport(ctx, spec.GetConfig(), child, health, failure); e != nil {
				session.stop()
				return fmt.Errorf("transport startup failed: %w", e)
			}
		}
		extraSessions = append(extraSessions, session)
	}
	// Every transport is up: from now on its watchdog reconnects it like the original apps do.
	for _, session := range extraSessions {
		if session.transport && session.child != nil {
			session.stopping = make(chan struct{})
			session.watchDone = make(chan struct{})
			go session.watch()
		}
	}
	return nil
}

func launchExtraProcess(session *extraSession, path string, template []string, noOut bool) (*process.Process, *transportHealth, *transportFailure, error) {
	config := session.config
	if session.backend == "csqtt" || session.backend == "mrtt" {
		// Stream counts and panel restarts for the watchdog; no addresses or hashes. MRTT's bridge reports the same
		// events (ACTIVE_ZERO, SERVER_RESTART) as on Android, where MRTT_DIAGNOSTICS turns them on.
		var c map[string]json.RawMessage
		if json.Unmarshal([]byte(config), &c) == nil && c != nil {
			c["diagnostics"] = json.RawMessage("true")
			if encoded, err := json.Marshal(c); err == nil {
				config = string(encoded)
			}
		}
	}
	confPath, folder, err := process.CreateExtraConfig(config)
	if err != nil {
		return nil, nil, nil, errors.New("failed to create private extra process configuration")
	}
	args := append([]string(nil), template...)
	for idx, arg := range args {
		if strings.Contains(arg, "%s") {
			args[idx] = fmt.Sprintf(arg, confPath)
			break
		}
	}
	child := process.NewProcess(path, args, noOut)
	var health *transportHealth
	var failure *transportFailure
	if session.transport {
		failure = newTransportFailure()
		if session.tag != "proxy" {
			child.SetRoutedTransport()
		}
		child.EnableStdinShutdown("STOP")
		child.SetSupervised()
		// FreeTurn keeps its own session watchdog and reports changes, not heartbeats.
		if session.backend != "freeturn" {
			health = newTransportHealth(session.backend == "", nil)
		}
		child.SetOutputObserver(func(b []byte) {
			line := string(b)
			failure.accept(line)
			if health != nil {
				health.accept(line)
			}
			if session.backend == "freeturn" {
				switch strings.TrimSpace(line) {
				case "FATAL_FREETURN: Cannot read FreeTurn launch configuration",
					"FATAL_FREETURN: Invalid FreeTurn relay configuration",
					"FATAL_FREETURN: Cannot load FreeTurn client ID",
					"FATAL_FREETURN: Cannot initialize FreeTurn WireGuard tunnel",
					"FATAL_FREETURN: Cannot open FreeTurn local SOCKS listener",
					"FATAL_FREETURN: Cannot initialize FreeTurn relay session",
					"FATAL_FREETURN: FreeTurn relay session ended with an error":
					fmt.Println(strings.TrimSpace(line))
				}
			}
		})
	}
	child.SetCleanupPath(folder)
	if err := child.Start(); err != nil {
		return nil, nil, nil, err
	}
	return child, health, failure, nil
}

var errWrongTransportPassword = errors.New(wrongTransportPassword)

// awaitTransport waits for the helper's listener. It stops early on the original apps'
// wrong-password verdict and on a refusal the helper reports, instead of sitting out the
// whole authorization budget, and names the helper's own reason instead of a timeout or exit.
func awaitTransport(ctx context.Context, config string, child *process.Process, health *transportHealth, failure *transportFailure) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- waitTransportReady(ctx, config, child.Done()) }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var refused <-chan struct{}
	if failure != nil {
		refused = failure.refused()
	}
	for {
		select {
		case err := <-result:
			return startupError(ctx, err, failure)
		case <-refused:
			return failure.refusal()
		case <-ticker.C:
			if health != nil && health.wrongPassword() {
				return errWrongTransportPassword
			}
		}
	}
}

// startupError keeps a cancellation and a wrong local SOCKS answer as they are; any other
// failure is explained by the helper's own reason when it gave one.
func startupError(ctx context.Context, err error, failure *transportFailure) error {
	if err == nil || failure == nil || ctx.Err() == context.Canceled ||
		errors.Is(err, errSOCKSUnauthenticated) || errors.Is(err, errSOCKSRejected) {
		return err
	}
	if refusal := failure.refusal(); refusal != nil {
		return refusal
	}
	if reason := failure.reason(); reason != "" {
		return errors.New(reason)
	}
	return err
}

const (
	wrongTransportPassword = "Неверный пароль подключения или несовместимый WRAP: сервер не отвечает на рукопожатие"
	maxTransportRestarts   = 6
	transportRestartWindow = 10 * time.Minute
)

// watch keeps a transport connected: an exited or stalled helper is started again with the
// same private configuration (CSQTT gets a new epoch on every launch). Only a wrong password
// or a helper that keeps failing ends the profile, as an unexpected exit did before.
func (s *extraSession) watch() {
	defer close(s.watchDone)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var restarts []time.Time
	for {
		s.mu.Lock()
		child, health, failure := s.child, s.health, s.failure
		s.mu.Unlock()
		// A refusal the helper reports while it keeps running, after its SOCKS bridge was ready.
		var refused <-chan struct{}
		if failure != nil {
			refused = failure.refused()
		}
		reason := ""
		select {
		case <-s.stopping:
			return
		case <-refused:
			refusal := failure.refusal()
			if refusal.permanent {
				// The account itself was refused: a connection that looks alive would carry nothing.
				fmt.Println("[Rawline] " + refusal.reason)
				s.giveUp(child)
				return
			}
			// A refusal the next launch may pass (the server could not store the binding): start again.
			reason = refusal.reason
		case <-child.Done():
			// The server refused the account while it ran (expired, deactivated, bound elsewhere):
			// starting the helper again cannot get past that.
			if refusal := failure.refusal(); refusal != nil && refusal.permanent {
				fmt.Println("[Rawline] " + refusal.reason)
				s.giveUp(child)
				return
			}
			reason = "transport exited"
		case <-ticker.C:
			if health != nil && health.wrongPassword() {
				fmt.Println("[Rawline] " + wrongTransportPassword)
				s.giveUp(child)
				return
			}
			if health == nil || !health.needsRestart() {
				continue
			}
			reason = "transport lost its connection"
		}
		now := time.Now()
		for len(restarts) > 0 && now.Sub(restarts[0]) > transportRestartWindow {
			restarts = restarts[1:]
		}
		if len(restarts) >= maxTransportRestarts {
			fmt.Println("[Rawline] Transport keeps failing; giving up after", len(restarts), "reconnects")
			s.giveUp(child)
			return
		}
		restarts = append(restarts, now)
		fmt.Printf("[Rawline] %s; reconnecting %s\n", reason, s.tag)
		child.Stop()
		select {
		case <-s.stopping:
			return
		case <-time.After(time.Duration(len(restarts)) * 2 * time.Second):
		}
		s.mu.Lock()
		select {
		case <-s.stopping:
			s.mu.Unlock()
			return
		default:
		}
		next, nextHealth, nextFailure, err := s.launch()
		if err == nil {
			s.child, s.health, s.failure = next, nextHealth, nextFailure
		}
		s.mu.Unlock()
		if err != nil {
			fmt.Println("[Rawline] Transport restart failed:", err)
			s.giveUp(child)
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			select {
			case <-s.stopping:
				cancel()
			case <-ctx.Done():
			}
		}()
		err = awaitTransport(ctx, s.config, next, nextHealth, nextFailure)
		cancel()
		if errors.Is(err, errWrongTransportPassword) {
			fmt.Println("[Rawline] " + wrongTransportPassword)
			s.giveUp(next)
			return
		}
		// A refusal of the account itself ends reconnecting with its reason; a network failure retries.
		var refusal *transportRefusal
		if errors.As(err, &refusal) && refusal.permanent {
			fmt.Println("[Rawline] " + refusal.reason)
			s.giveUp(next)
			return
		}
		if err == nil {
			fmt.Println("[Rawline] Transport reconnected:", s.tag)
		} else {
			// A helper that never became ready is replaced on the next round.
			next.Stop()
		}
	}
}

// giveUp leaves the dead transport to the GUI, which stops a main profile as before.
func (s *extraSession) giveUp(child *process.Process) {
	child.Stop()
	if strings.HasPrefix(s.tag, "pool-") {
		return // The selector can route around this member; leave the active tunnel up.
	}
	select {
	case <-s.stopping:
	default:
		child.ReportUnexpectedExit()
	}
}
