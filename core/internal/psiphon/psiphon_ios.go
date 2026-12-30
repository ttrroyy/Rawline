//go:build ios

package psiphon

import (
	"context"
	"net"
	"os"
	"strconv"
	"sync"

	masquetransport "github.com/sagernet/sing-box/transport/warpmasque"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

// IOSBridge is implemented by Swift (bridging PsiphonTunnel.xcframework) so iOS can run Psiphon
// handshakes without pulling psiphon-tunnel-core into RawlineCore's go.mod.
type IOSBridge interface {
	Start(configJSON string, timeoutSeconds int) (int, error)
	Stop()
}

var (
	bridgeMu sync.RWMutex
	bridge   IOSBridge
)

func RegisterIOSBridge(b IOSBridge) {
	bridgeMu.Lock()
	bridge = b
	bridgeMu.Unlock()
}

// SetBinaryPath is a no-op on iOS (which uses IOSBridge instead of executing a child binary).
func SetBinaryPath(_ string) {}

func init() {
	masquetransport.PsiphonHandshakeDialer = startIOSHandshake
}

func startIOSHandshake(ctx context.Context, region string, carrier N.Dialer) (N.Dialer, func(), error) {
	bridgeMu.RLock()
	b := bridge
	bridgeMu.RUnlock()
	if b == nil {
		return nil, nil, E.New("Psiphon bridge is not initialized on iOS")
	}
	stateDir, err := os.MkdirTemp("", "rawline-psiphon-*")
	if err != nil {
		return nil, nil, err
	}
	upstreamURL, closeUpstream, err := startUpstreamProxy(ctx, carrier)
	if err != nil {
		_ = os.RemoveAll(stateDir)
		return nil, nil, err
	}
	cfgBytes, err := BuildConfigJSON(region, stateDir, 0, upstreamURL)
	if err != nil {
		closeUpstream()
		_ = os.RemoveAll(stateDir)
		return nil, nil, err
	}
	type result struct {
		port int
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		port, err := b.Start(string(cfgBytes), 45)
		ch <- result{port: port, err: err}
	}()
	select {
	case <-ctx.Done():
		b.Stop()
		closeUpstream()
		_ = os.RemoveAll(stateDir)
		return nil, nil, ctx.Err()
	case res := <-ch:
		if res.err != nil || res.port <= 0 {
			b.Stop()
			closeUpstream()
			_ = os.RemoveAll(stateDir)
			if res.err != nil {
				return nil, nil, res.err
			}
			return nil, nil, E.New("psiphon returned invalid SOCKS port")
		}
		var once sync.Once
		stopFn := func() {
			once.Do(func() {
				b.Stop()
				closeUpstream()
				_ = os.RemoveAll(stateDir)
			})
		}
		addr := M.ParseSocksaddrHostPort("127.0.0.1", uint16(res.port))
		return socks.NewClient(&localTCPDialer{}, addr, socks.Version5, "", ""), stopFn, nil
	}
}

type localTCPDialer struct{}

func (*localTCPDialer) DialContext(ctx context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", net.JoinHostPort(destination.AddrString(), strconv.Itoa(int(destination.Port))))
}

func (*localTCPDialer) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("localTCPDialer does not support UDP")
}
