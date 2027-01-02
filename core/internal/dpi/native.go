package dpi

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// The packet engine is a program of its own, downloaded from its author's release for the first profile that wants it. It is
// not part of our packages: antivirus programs take its driver for a threat. Where they remove it, or the core has not the
// rights for it, the profile does not start and says why.
const (
	runPrefix     = "rawline-dpi-"
	EngineVersion = "1.0.9"
	engineURL     = "https://github.com/bol-van/zapret2/releases/download/v" + EngineVersion + "/zapret2-v" + EngineVersion + ".zip"
	engineSum     = "e0c9bcc6044e285717bab15a2d32f9cb2ea1c266f51bcea03277d6509e47789f"
	engineRoot    = "zapret2-v" + EngineVersion + "/"
)

// Two small scripts of Flowseal's strategies, read through before they were taken; the engine's own ones come with it.
//
//go:embed assets/quic-upgrade.lua
var quicUpgradeScript []byte

//go:embed assets/wssize-retry.lua
var youtubeScript []byte

type engineFile struct{ source, sum string }

var engineScripts = map[string]engineFile{
	"zapret-lib.lua":     {"lua/zapret-lib.lua", "e5a0e83ca363f8df8ff8e7460fa1dc5e3b4a930932be1048593a9465fffbd944"},
	"zapret-auto.lua":    {"lua/zapret-auto.lua", "a098ed59ca27285f2e2676d78af8b9348e61a118e4629978f006d0cd1aff9e61"},
	"zapret-antidpi.lua": {"lua/zapret-antidpi.lua", "89f7185d50f9313fd0678ee71edfee96b1d5a88925226067824ee0396f2d9bee"},
}

var engineBinaries = map[string]map[string]engineFile{
	"linux/amd64":   {"nfqws2": {"binaries/linux-x86_64/nfqws2", "4b2e7811b1f69968792702dc69a9b899055d42ac3195738fe2476cade6811936"}},
	"linux/arm64":   {"nfqws2": {"binaries/linux-arm64/nfqws2", "adfab62bed1d16c8994968413efbfabef399eca09f6f542466d44857eb2f0484"}},
	"linux/386":     {"nfqws2": {"binaries/linux-x86/nfqws2", "69d15a4547f85b36557a552a1128bd89d16c20ba3f8701e21285359ae7906f26"}},
	"linux/arm":     {"nfqws2": {"binaries/linux-arm/nfqws2", "49d66699d61683b96de13aa48c0bf78291c4cb9e7455d758c58cb82aa309774f"}},
	"android/amd64": {"nfqws2": {"binaries/android-x86_64/nfqws2", "a5b66c2628a1af361ee0065edf4fcb9560861fb51c212ae46594cc4e63adb0e7"}},
	"android/arm64": {"nfqws2": {"binaries/android-arm64/nfqws2", "d64a6df602f3b155435df9bf12d5270de8c42b2733d4fed639829aa916baa654"}},
	"android/386":   {"nfqws2": {"binaries/android-x86/nfqws2", "f3ecfa69f27d28fafea363394613a4fc05ae5b051f01de411a35f3734370cd78"}},
	"android/arm":   {"nfqws2": {"binaries/android-arm/nfqws2", "56194e618ddbb9b83dd5faf63b9f1645d39a4799f0ec922d0d48a5c5b825038e"}},
	"windows/amd64": {
		"winws2.exe":      {"binaries/windows-x86_64/winws2.exe", "9f03a077ddf22cc5704176bd5c2bcbf54246f83bf3f04d001301f91e2408ed2d"},
		"cygwin1.dll":     {"binaries/windows-x86_64/cygwin1.dll", "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b"},
		"WinDivert.dll":   {"binaries/windows-x86_64/WinDivert.dll", "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0"},
		"WinDivert64.sys": {"binaries/windows-x86_64/WinDivert64.sys", "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"},
	},
}

var errNotDownloaded = errors.New("the zapret2 engine is not downloaded yet")

var errAntivirus = errors.New("the files of zapret2 are gone or changed; antivirus programs often remove them")

func engineFiles() (map[string]engineFile, error) {
	binaries := engineBinaries[runtime.GOOS+"/"+runtime.GOARCH]
	if binaries == nil {
		return nil, errors.New("zapret2 does not work on this system; choose ByeDPI")
	}
	all := map[string]engineFile{}
	for name, file := range binaries {
		all[name] = file
	}
	for name, file := range engineScripts {
		all[name] = file
	}
	return all, nil
}

func engineFolder(folder string) string { return filepath.Join(folder, "zapret2-"+EngineVersion) }

func sum(content []byte) string {
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:])
}

// readEngine gives every file as the author published it, or says what is wrong with them.
func readEngine(folder string) (map[string][]byte, error) {
	wanted, err := engineFiles()
	if err != nil {
		return nil, err
	}
	content, changed := map[string][]byte{}, false
	for name, file := range wanted {
		got, err := os.ReadFile(filepath.Join(engineFolder(folder), name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || sum(got) != file.sum {
			changed = true
			continue
		}
		content[name] = got
	}
	switch {
	case len(content) == len(wanted):
		return content, nil
	case len(content) == 0 && !changed:
		return nil, errNotDownloaded
	}
	return nil, errAntivirus
}

func engineInstalled(folder string) error {
	_, err := readEngine(folder)
	return err
}

func installEngine(ctx context.Context, client *http.Client, folder string) error {
	wanted, err := engineFiles()
	if err != nil {
		return err
	}
	content, err := download(ctx, client, engineURL, 64<<20)
	if err != nil {
		return err
	}
	if sum(content) != engineSum {
		return errors.New("the downloaded archive is not the one the author published")
	}
	archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return err
	}
	for name, file := range wanted {
		entry, err := archive.Open(engineRoot + file.source)
		if err != nil {
			return err
		}
		unpacked, err := io.ReadAll(entry)
		_ = entry.Close()
		if err != nil {
			return err
		}
		if sum(unpacked) != file.sum {
			return errors.New("the archive holds other files than expected: " + name)
		}
		target := filepath.Join(engineFolder(folder), name)
		if err = replaceFile(target, unpacked); err != nil {
			return err
		}
		if err = os.Chmod(target, 0o755); err != nil {
			return errAntivirus
		}
	}
	return engineInstalled(folder)
}

// Every profile has a range of local ports of its own, and its engine looks at nothing else: the rest of the system's
// traffic is never touched, and several profiles run side by side. The ranges lie below the ports systems hand out.
const (
	firstPort  = 12000
	portsEach  = 512
	portRanges = 39
)

var portRangeUsed [portRanges]atomic.Bool

func takePorts() (uint16, func(), error) {
	from := randomInt(portRanges)
	for i := range portRanges {
		at := (from + i) % portRanges
		if portRangeUsed[at].CompareAndSwap(false, true) {
			return uint16(firstPort + at*portsEach), func() { portRangeUsed[at].Store(false) }, nil
		}
	}
	return 0, nil, errors.New("too many zapret2 profiles at once")
}

type nativeEngine struct {
	logger   logger.ContextLogger
	folder   string
	strategy *nativeStrategy
	manager  adapter.ConnectionManager
	network  adapter.NetworkManager
	bind     string

	first   uint16
	release func()
	ports   atomic.Uint32
	runtime string
	command *exec.Cmd
	capture io.Closer
	done    chan struct{}
	output  tail
	once    sync.Once
}

func newNativeEngine(ctx context.Context, logger logger.ContextLogger, folder string, strategy *zapretStrategy, source files, with settings, options option.DialerOptions) (*nativeEngine, error) {
	if _, err := engineFiles(); err != nil {
		return nil, err
	}
	written, err := strategy.native(source, with, runtime.GOOS == "windows")
	if err != nil {
		return nil, err
	}
	return &nativeEngine{
		logger: logger, folder: folder, strategy: written, bind: options.BindInterface,
		manager: connectionManager(ctx), network: service.FromContext[adapter.NetworkManager](ctx),
	}, nil
}

// tail keeps the end of what the engine said, for the error message.
type tail struct {
	access sync.Mutex
	lines  []string
}

func (t *tail) add(line string) {
	t.access.Lock()
	defer t.access.Unlock()
	if line = strings.TrimSpace(line); line != "" {
		if t.lines = append(t.lines, line); len(t.lines) > 12 {
			t.lines = t.lines[1:]
		}
	}
}

func (t *tail) text() string {
	t.access.Lock()
	defer t.access.Unlock()
	return strings.Join(t.lines, "; ")
}

func (n *nativeEngine) start() (err error) {
	if err = checkPrivilege(); err != nil {
		return err
	}
	program, err := readEngine(n.folder)
	if err != nil {
		return err
	}
	if n.first, n.release, err = takePorts(); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = n.Close()
		}
	}()
	// The engine runs with more rights than the user's own programs, so it is started from a folder that they cannot write to.
	if n.runtime, err = protectedFolder(n.folder); err != nil {
		return err
	}
	if err = n.strategy.write(n.runtime); err != nil {
		return err
	}
	program["quic-upgrade.lua"], program["wssize-retry.lua"] = quicUpgradeScript, youtubeScript
	for name, content := range program {
		if err = os.WriteFile(filepath.Join(n.runtime, name), content, 0o700); err != nil {
			return err
		}
	}
	prefix, capture, err := n.openCapture()
	n.capture = capture
	if err != nil {
		return err
	}
	// Right after another copy has gone the system sometimes ends a new one before it says a word. The next start works.
	for try := 1; ; try++ {
		if err = n.launch(append(prefix, n.strategy.args...)); err == nil {
			break
		}
		if !errors.Is(err, errSilent) || try == 3 {
			return err
		}
		n.logger.Warn(err, ", starting it again")
		time.Sleep(300 * time.Millisecond)
	}
	go func() {
		<-n.done
		if n.runtime != "" {
			n.logger.Error("zapret2 has stopped: ", n.output.text())
		}
	}()
	n.logger.Info("zapret2 ", EngineVersion, " is running for ports ", n.first, "-", n.first+portsEach-1)
	return nil
}

var errSilent = errors.New("zapret2 stopped at once without a message")

func (n *nativeEngine) launch(args []string) error {
	n.command = engineCommand(n.runtime, args)
	if runtime.GOOS == "android" {
		// The shell lives as long as its input is open.
		input, err := n.command.StdinPipe()
		if err != nil {
			return err
		}
		n.capture = input
		go func() {
			_, _ = io.WriteString(input, rootScript(n.runtime, n.first, args))
		}()
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	n.command.Stdout, n.command.Stderr = writer, writer
	ready := make(chan struct{})
	n.done = make(chan struct{})
	if err = n.command.Start(); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		n.command = nil
		if errors.Is(err, os.ErrNotExist) {
			return errAntivirus
		}
		return fmt.Errorf("zapret2 did not start: %w", err)
	}
	_ = writer.Close()
	attachChild(n.command)
	said := make(chan struct{})
	go func() {
		defer close(said)
		defer reader.Close()
		started := false
		for lines := bufio.NewScanner(reader); lines.Scan(); {
			n.output.add(lines.Text())
			if !started && strings.Contains(lines.Text(), engineReady) {
				started = true
				close(ready)
			}
		}
	}()
	command, done := n.command, n.done
	go func() {
		_ = command.Wait()
		close(done)
	}()
	select {
	case <-ready:
		return nil
	case <-done:
		select {
		case <-said:
		case <-time.After(time.Second):
		}
		if text := n.output.text(); text != "" {
			return errors.New("zapret2 stopped at once: " + text)
		}
		return fmt.Errorf("%w (code %d)", errSilent, command.ProcessState.ExitCode())
	case <-time.After(15 * time.Second):
		return errors.New("zapret2 does not answer: " + n.output.text())
	}
}

func (n *nativeEngine) Close() error {
	n.once.Do(func() {
		folder := n.runtime
		n.runtime = ""
		if n.capture != nil {
			_ = n.capture.Close()
		}
		if n.command != nil && n.command.Process != nil {
			stopEngine(n.command, n.done)
			select {
			case <-n.done:
			case <-time.After(3 * time.Second):
			}
		}
		if n.release != nil {
			n.release()
		}
		if folder != "" {
			_ = os.RemoveAll(folder)
		}
	})
	return nil
}

func (n *nativeEngine) alive() error {
	select {
	case <-n.done:
		return errors.New("zapret2 has stopped: " + n.output.text())
	default:
		return nil
	}
}

func (n *nativeEngine) control() control.Func {
	var do control.Func
	if n.bind != "" {
		do = control.Append(do, control.BindToInterface(n.network.InterfaceFinder(), n.bind, -1))
	} else if n.network != nil {
		if n.network.AutoDetectInterface() {
			do = control.Append(do, n.network.AutoDetectInterfaceFunc(nil))
		} else if name := n.network.DefaultOptions().BindInterface; name != "" {
			do = control.Append(do, control.BindToInterface(n.network.InterfaceFinder(), name, -1))
		}
	}
	if n.network != nil {
		do = control.Append(do, n.network.AutoRedirectOutputMarkFunc())
	}
	return control.Append(do, reusePort)
}

// open tries ports of the range one after another: some may be busy or kept by the system.
func (n *nativeEngine) open(try func(port int) error) error {
	var err error
	for range portsEach {
		port := int(n.first) + int(n.ports.Add(1)%portsEach)
		if err = try(port); err == nil || !portTaken(err) {
			return err
		}
	}
	return err
}

func (n *nativeEngine) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := n.alive(); err != nil {
		return nil, err
	}
	name := N.NetworkName(network)
	family := name + "4"
	if destination.IsIPv6() {
		family = name + "6"
	}
	var conn net.Conn
	err := n.open(func(port int) (err error) {
		dial := net.Dialer{Timeout: 15 * time.Second, Control: n.control()}
		if name == N.NetworkTCP {
			dial.LocalAddr = &net.TCPAddr{Port: port}
		} else {
			dial.LocalAddr = &net.UDPAddr{Port: port}
		}
		conn, err = dial.DialContext(ctx, family, destination.Unwrap().String())
		return err
	})
	if err == nil && n.manager != nil {
		conn = n.manager.TrackConn(conn)
	}
	return conn, err
}

func (n *nativeEngine) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := n.alive(); err != nil {
		return nil, err
	}
	family := "udp4"
	if destination.IsIPv6() {
		family = "udp6"
	}
	var conn net.PacketConn
	err := n.open(func(port int) (err error) {
		listen := net.ListenConfig{Control: func(network, address string, raw syscall.RawConn) error {
			if destination.Addr.IsValid() {
				address = destination.Unwrap().String()
			}
			return n.control()(network, address, raw)
		}}
		conn, err = listen.ListenPacket(ctx, family, fmt.Sprintf(":%d", port))
		return err
	})
	if err == nil && n.manager != nil {
		conn = n.manager.TrackPacketConn(conn)
	}
	return conn, err
}
