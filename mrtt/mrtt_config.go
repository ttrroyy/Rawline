package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// mrttConfig is Rawline's private launch file: the flags and environment the MRTT app's
// TunnelManager gives this client. Packets go to an in-process IPv4 stack behind a loopback SOCKS5.
type mrttConfig struct {
	Teams         bool         `json:"teams"`
	Peer          string       `json:"peer"`
	Password      string       `json:"password"`
	DeviceID      string       `json:"device_id"`
	Workers       int          `json:"workers"`
	TurnAccount   *turnAccount `json:"turn_account"`
	Binding       *mrttBinding `json:"binding"`
	Obfs          string       `json:"obfs"`
	NoDTLS        bool         `json:"no_dtls"`
	TurnTransport string       `json:"turn_transport"`
	NativeSRTP    string       `json:"native_srtp"`
	DNS           string       `json:"go_dns"`
	NetworkDNS    []string     `json:"network_dns"`
	CustomTurnIPs string       `json:"custom_turn_ips"`
	DiagKey       string       `json:"diag_key"`
	DiagPorts     string       `json:"diag_ports"`
	Listen        string       `json:"listen"`
	SOCKS         string       `json:"socks"`
	SOCKSUser     string       `json:"socks_user"`
	SOCKSPass     string       `json:"socks_pass"`
}

// mrttBinding is the server binding of a config (TurnBindingConfig of the app): the server's account gives TURN.
type mrttBinding struct {
	Provider string `json:"provider"`
	URL      string `json:"url"`
	Grant    string `json:"grant"`
	Pin      string `json:"pin"`
	DNS      string `json:"dns"`
	DNSKey   string `json:"dk"`
}

var rawlineSOCKS struct{ address, user, pass string }

func readMRTTConfig(path string) (*mrttConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read private MRTT configuration")
	}
	var c mrttConfig
	if json.Unmarshal(data, &c) != nil {
		return nil, errors.New("invalid MRTT configuration")
	}
	host, port, err := net.SplitHostPort(c.Peer)
	p, _ := strconv.Atoi(port)
	if err != nil || host == "" || p < 1 || p > 65535 {
		return nil, errors.New("invalid MRTT peer")
	}
	if c.Password == "" || len(c.Password) > 256 || strings.ContainsAny(c.Password, "|\r\n") ||
		c.DeviceID == "" || strings.ContainsAny(c.DeviceID, "|\r\n ") {
		return nil, errors.New("invalid MRTT credentials")
	}
	if c.Teams && (c.TurnAccount != nil || c.Binding != nil) || !c.Teams && (c.TurnAccount == nil) == (c.Binding == nil) {
		return nil, errors.New("MRTT requires exactly one TURN source")
	}
	if c.TurnAccount != nil && !c.TurnAccount.valid() {
		return nil, errors.New("invalid bound account")
	}
	if b := c.Binding; b != nil {
		endpoint, err := url.Parse(b.URL)
		if (b.Provider != "vk" && b.Provider != "max") || err != nil || endpoint.Scheme != "https" ||
			endpoint.Path != "/api/turn-binding" || len(b.Grant) != 43 || (b.DNS == "") != (b.DNSKey == "") {
			return nil, errors.New("invalid MRTT server binding")
		}
	}
	if b := c.Binding; b != nil && b.DNS == "" {
		digest, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(b.Pin, "sha256/"))
		if !strings.HasPrefix(b.Pin, "sha256/") || err != nil || len(digest) != sha256.Size {
			return nil, errors.New("MRTT HTTPS binding requires a server certificate pin")
		}
	}
	if c.Workers < 1 || c.Workers > 162 {
		return nil, errors.New("invalid MRTT worker count")
	}
	if c.Obfs == "" {
		c.Obfs = "audio"
	}
	if c.Obfs != "audio" && c.Obfs != "video" {
		return nil, errors.New("invalid MRTT obfuscation")
	}
	if c.TurnTransport != "" && c.TurnTransport != "udp" && c.TurnTransport != "tcp" {
		return nil, errors.New("invalid MRTT TURN transport")
	}
	if c.NativeSRTP != "" && c.NativeSRTP != "auto" && c.NativeSRTP != "dtls" && c.NativeSRTP != "wrap" {
		return nil, errors.New("invalid MRTT SRTP mode")
	}
	if c.DNS == "" {
		c.DNS = "yandex"
	}
	for _, address := range []string{c.Listen, c.SOCKS} {
		h, port, err := net.SplitHostPort(address)
		n, _ := strconv.Atoi(port)
		if err != nil || h != "127.0.0.1" || n < 1 || n > 65535 {
			return nil, errors.New("MRTT must listen on IPv4 loopback")
		}
	}
	if c.SOCKSUser == "" || c.SOCKSPass == "" || len(c.SOCKSUser) > 255 || len(c.SOCKSPass) > 255 {
		return nil, errors.New("MRTT SOCKS credentials required")
	}
	return &c, nil
}

// applyMRTTConfig sets what TunnelManager.startTunnel passes: flags, the binding environment, the account's TURN.
func applyMRTTConfig(path string) error {
	c, err := readMRTTConfig(path)
	if err != nil {
		return err
	}
	values := map[string]string{
		"peer": c.Peer, "password": c.Password, "device-id": c.DeviceID, "n": strconv.Itoa(c.Workers),
		"listen": c.Listen, "vk-auth": "account", "captcha-mode": "auto", "go-dns": c.DNS,
		"dns-fallback": strings.Join(c.NetworkDNS, ","), "obfs": c.Obfs, "notls": strconv.FormatBool(c.NoDTLS),
		"mode": "rawtun", "turn": c.CustomTurnIPs, "diag-key": c.DiagKey, "diag-ports": c.DiagPorts,
	}
	if c.TurnTransport != "" {
		values["turn-transport"] = c.TurnTransport
	}
	if c.NativeSRTP != "" {
		values["native-srtp"] = c.NativeSRTP
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if c.Teams {
		values["vk-auth"] = "teams"
	} else if b := c.Binding; b != nil {
		mdtt := "mdtt-client"
		if runtime.GOOS == "android" {
			mdtt = "libmdtt.so"
		} else if runtime.GOOS == "windows" {
			mdtt += ".exe"
		}
		env := map[string]string{
			"MRTT_BINDING_PROVIDER": b.Provider, "MRTT_BINDING_URL": b.URL, "MRTT_BINDING_GRANT": b.Grant,
			"MRTT_BINDING_PIN": b.Pin, "MRTT_BINDING_DNS_DOMAIN": b.DNS, "MRTT_BINDING_DNS_KEY": b.DNSKey,
			"MRTT_DNS_TUNNEL_BIN": filepath.Join(filepath.Dir(exe), mdtt),
		}
		for key, value := range env {
			if value != "" {
				os.Setenv(key, value)
			}
		}
	} else {
		activeTurnAccount = newAccountLeaser(*c.TurnAccount)
		if c.TurnAccount.Provider == "max" {
			// MAX runs on one call, as the app's -personal-max: its TURN must be there at start.
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			user, pass, urls, err := activeTurnAccount.lease(ctx, "personal-max")
			cancel()
			if err != nil {
				return fmt.Errorf("MAX: %w", err)
			}
			file, err := writeCredsFile("personal-max", user, pass, urls)
			if err != nil {
				return err
			}
			values["personal-max"], values["vk"], values["vk-creds-file"] = "true", "personal-max", file
		} else {
			values["vk"] = strings.Join(accountGroups(c.Workers), ",")
		}
	}
	for key, value := range values {
		if err := flag.Set(key, value); err != nil {
			return err
		}
	}
	rawlineSOCKS.address, rawlineSOCKS.user, rawlineSOCKS.pass = c.SOCKS, c.SOCKSUser, c.SOCKSPass
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	key := sha256.Sum256([]byte(c.Peer + "\x00" + c.Password + "\x00" + c.DeviceID))
	state := filepath.Join(cache, "Rawline", "mrtt", fmt.Sprintf("%x", key[:16]))
	if err := os.MkdirAll(state, 0700); err != nil {
		return err
	}
	return os.Chdir(state)
}

// writeCredsFile is the app's -vk-creds-file; the client reads it once at start, then it is removed.
func writeCredsFile(link, user, pass string, urls []string) (string, error) {
	file, err := os.CreateTemp("", "rawline-mrtt-*.json")
	if err != nil {
		return "", err
	}
	defer file.Close()
	body, _ := json.Marshal(map[string]any{"hashes": map[string]turnCredsPayload{link: {User: user, Pass: pass, URLs: urls}}})
	if _, err := file.Write(body); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	go func(name string) { time.Sleep(time.Minute); os.Remove(name) }(file.Name())
	return file.Name(), nil
}

// accountGroups names one worker group per nine workers, as MRTT 1.3 starts one VK call per group.
func accountGroups(workers int) []string {
	count := min(6, max(1, (workers+workersPerGroup-1)/workersPerGroup))
	groups := make([]string, count)
	for i := range groups {
		groups[i] = fmt.Sprintf("rawline-account-%d", i+1)
	}
	return groups
}

// rawlineServeRaw is the VpnService of this client: the server's address in an IPv4 stack, served as SOCKS5.
func rawlineServeRaw(ctx context.Context, disp *Dispatcher, rawConf string) error {
	parts := strings.Split(strings.TrimPrefix(rawConf, "RAWCONF:"), "|")
	if len(parts) < 3 {
		return errors.New("invalid RAWCONF")
	}
	device, network, err := startRawNetstack("RAWCONF:" + strings.Join(parts[:3], "|"))
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = device.Close() })
	defer stop()
	defer device.Close()
	disp.AttachTUN(device)
	log.Println("[RAW] TUN подключён, трафик пошёл")
	return runBridgeSOCKS(ctx, rawlineSOCKS.address, rawlineDialIPv4(network), rawlineSOCKS.user, rawlineSOCKS.pass)
}

// As qWDTT's dialIPv4Only: the RAW server speaks IPv4, so UDP must not pick an AAAA answer first.
func rawlineDialIPv4(network *netstack.Net) func(ctx context.Context, kind, address string) (net.Conn, error) {
	return func(ctx context.Context, kind, address string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(address); err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				return nil, errors.New("IPv6 skipped")
			}
		}
		return network.DialContext(ctx, kind+"4", address)
	}
}
