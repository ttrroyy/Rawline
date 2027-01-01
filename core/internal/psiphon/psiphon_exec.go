//go:build !ios

package psiphon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	masquetransport "github.com/sagernet/sing-box/transport/warpmasque"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

var (
	binPathMu   sync.RWMutex
	binPathHint string
)

// SetBinaryPath overrides or hints where psiphon-tunnel-core / libpsiphon.so lives (e.g. Android nativeLibraryDir).
func SetBinaryPath(path string) {
	binPathMu.Lock()
	binPathHint = strings.TrimSpace(path)
	binPathMu.Unlock()
}

func init() {
	masquetransport.PsiphonHandshakeDialer = startExecHandshake
}

func findBinary() (string, error) {
	binPathMu.RLock()
	hint := binPathHint
	binPathMu.RUnlock()

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	candidates := make([]string, 0, 12)
	if env := strings.TrimSpace(os.Getenv("RAWLINE_PSIPHON_BIN")); env != "" {
		candidates = append(candidates, env)
	}
	if hint != "" {
		if info, err := os.Stat(hint); err == nil && info.IsDir() {
			candidates = append(candidates,
				filepath.Join(hint, "libpsiphon.so"),
				filepath.Join(hint, "libpsiphon-tunnel-core.so"),
				filepath.Join(hint, "psiphon-tunnel-core"+ext),
			)
		} else {
			candidates = append(candidates, hint)
		}
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "psiphon-tunnel-core"+ext),
			filepath.Join(dir, "pt", "psiphon-tunnel-core"+ext),
			filepath.Join(dir, "libpsiphon.so"),
		)
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	if found, err := exec.LookPath("psiphon-tunnel-core" + ext); err == nil {
		return found, nil
	}
	return "", E.New("psiphon-tunnel-core binary not found")
}

const statePrefix = "rawline-psiphon-"

// removeStaleState drops the folders a killed core left behind. A running Psiphon keeps writing to its own.
func removeStaleState(root string) {
	folders, _ := filepath.Glob(filepath.Join(root, statePrefix+"*"))
	for _, folder := range folders {
		newest := time.Time{}
		_ = filepath.WalkDir(folder, func(_ string, entry os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if info, err := entry.Info(); err == nil && info.ModTime().After(newest) {
				newest = info.ModTime()
			}
			return nil
		})
		if !newest.IsZero() && time.Since(newest) > 7*24*time.Hour {
			_ = os.RemoveAll(folder)
		}
	}
}

type noticeEnvelope struct {
	NoticeType string          `json:"noticeType"`
	Data       json.RawMessage `json:"data"`
}

func startExecHandshake(ctx context.Context, region string, carrier N.Dialer) (N.Dialer, func(), error) {
	bin, err := findBinary()
	if err != nil {
		return nil, nil, err
	}
	removeStaleState(os.TempDir())
	stateDir, err := os.MkdirTemp("", statePrefix+"*")
	if err != nil {
		return nil, nil, err
	}
	procCtx, procCancel := context.WithCancel(context.Background())
	upstreamURL, closeUpstream, err := startUpstreamProxy(procCtx, carrier)
	if err != nil {
		procCancel()
		_ = os.RemoveAll(stateDir)
		return nil, nil, err
	}
	cfgBytes, err := BuildConfigJSON(region, stateDir, 0, upstreamURL)
	if err != nil {
		closeUpstream()
		procCancel()
		_ = os.RemoveAll(stateDir)
		return nil, nil, err
	}
	cfgPath := filepath.Join(stateDir, "psiphon.json")
	if err = os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		closeUpstream()
		procCancel()
		_ = os.RemoveAll(stateDir)
		return nil, nil, err
	}

	cmd := exec.CommandContext(procCtx, bin, "-config", cfgPath)
	cmd.Dir = stateDir
	stderr, err := cmd.StderrPipe()
	if err != nil {
		closeUpstream()
		procCancel()
		_ = os.RemoveAll(stateDir)
		return nil, nil, err
	}
	stopped := make(chan struct{})
	if err = startGuarded(cmd, stopped); err != nil {
		closeUpstream()
		procCancel()
		_ = os.RemoveAll(stateDir)
		return nil, nil, E.Cause(err, "start psiphon-tunnel-core")
	}

	var stopOnce sync.Once
	stopFn := func() {
		stopOnce.Do(func() {
			closeUpstream()
			procCancel()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
			close(stopped)
			_ = os.RemoveAll(stateDir)
		})
	}
	startedAt := time.Now()
	fmt.Fprintf(os.Stderr, "[psiphon] starting region=%s upstream=%v bin=%s\n", strings.ToUpper(region), upstreamURL != "", bin)

	readyCh := make(chan int, 1)
	errCh := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(stderr)
		scanner.Buffer(make([]byte, 64*1024), 512*1024)
		var (
			socksPort int
			tunnelsUp bool
			signaled  bool
			tail      []string
		)
		for scanner.Scan() {
			line := scanner.Text()
			if !signaled && line != "" {
				tail = append(tail, line)
				if len(tail) > 8 {
					tail = tail[len(tail)-8:]
				}
			}
			if signaled {
				// Keep draining stderr until process exit so the pipe never fills and deadlocks Psiphon.
				continue
			}
			var env noticeEnvelope
			if json.Unmarshal(scanner.Bytes(), &env) != nil {
				continue
			}
			switch env.NoticeType {
			case "ListeningSocksProxyPort":
				var d struct {
					Port int `json:"port"`
				}
				if json.Unmarshal(env.Data, &d) == nil && d.Port > 0 {
					socksPort = d.Port
				}
			case "Tunnels":
				var d struct {
					Count int `json:"count"`
				}
				if json.Unmarshal(env.Data, &d) == nil && d.Count > 0 {
					tunnelsUp = true
				}
			case "Alert", "Exiting":
				fmt.Fprintf(os.Stderr, "[psiphon] %s after %s: %s\n", env.NoticeType, time.Since(startedAt).Round(time.Millisecond), string(env.Data))
			}
			if tunnelsUp && socksPort > 0 {
				signaled = true
				fmt.Fprintf(os.Stderr, "[psiphon] ready region=%s port=%d elapsed=%s\n", strings.ToUpper(region), socksPort, time.Since(startedAt).Round(time.Millisecond))
				select {
				case readyCh <- socksPort:
				default:
				}
			}
		}
		if signaled {
			return
		}
		msg := "psiphon exited before establishing a tunnel"
		if err := scanner.Err(); err != nil {
			msg += ": " + err.Error()
		} else if len(tail) > 0 {
			msg += ": " + strings.Join(tail, " | ")
		}
		select {
		case errCh <- E.New(msg):
		default:
		}
	}()

	waitCtx, waitCancel := context.WithTimeout(ctx, 50*time.Second)
	defer waitCancel()

	select {
	case port := <-readyCh:
		addr := M.ParseSocksaddrHostPort("127.0.0.1", uint16(port))
		socksClient := socks.NewClient(&localTCPDialer{}, addr, socks.Version5, "", "")
		return socksClient, stopFn, nil
	case err := <-errCh:
		stopFn()
		return nil, nil, err
	case <-waitCtx.Done():
		fmt.Fprintf(os.Stderr, "[psiphon] timeout region=%s elapsed=%s err=%v\n", strings.ToUpper(region), time.Since(startedAt).Round(time.Millisecond), waitCtx.Err())
		stopFn()
		return nil, nil, E.Cause(waitCtx.Err(), "psiphon tunnel timed out ("+strings.ToUpper(region)+")")
	}
}

type localTCPDialer struct{}

func (*localTCPDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", net.JoinHostPort(destination.AddrString(), strconv.Itoa(int(destination.Port))))
}

func (*localTCPDialer) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("localTCPDialer does not support UDP")
}
