package relay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/pkg/sftp"
	"github.com/zalando/go-keyring"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMRTT13DeployPieces(t *testing.T) {
	s := map[string]string{"host": "203.0.113.10", "user": "root", "auth": "password", "sshPassword": "x", "sshPort": "22", "peerPort": "56000",
		"adminPort": "56010", "adminToken": strings.Repeat("a", 64), "mdttDomain": "t.example.org", "name": "Мой сервер"}
	if e := validateMRTT(s, true); e != nil {
		t.Fatal(e)
	}
	for k, v := range map[string]string{"adminPort": "56000", "mdttDomain": "Bad_Domain", "adminToken": ""} {
		bad := map[string]string{}
		for key, value := range s {
			bad[key] = value
		}
		bad[k] = v
		if validateMRTT(bad, true) == nil {
			t.Fatalf("%s=%q accepted", k, v)
		}
	}
	s["manualPorts"] = "true"
	s["mrttRawPort"] = "56000"
	if validateMRTT(s, true) == nil {
		t.Fatal("duplicate UDP port accepted")
	}
	s["mrttRawPort"] = "46003"
	if validateMRTT(s, true) != nil || !strings.Contains(mrttEnvironment(s, "/tmp"), " MRTT_RAW_PORT=46003 ") {
		t.Fatal("missing raw port")
	}
	s["manualPorts"] = "false"
	env := mrttEnvironment(s, "/tmp/mrtt-deploy.abcdefgh")
	if strings.Contains(env, "MRTT_RAW_PORT") {
		t.Fatal("unexpected automatic RAW port")
	}
	s["linkProvider"] = "max"
	for _, want := range []string{"MRTT_UPLOAD_DIR='/tmp/mrtt-deploy.abcdefgh'", "MRTT_DTLS_PORT=56000", "MRTT_ADMIN_PORT=56010", "MRTT_DOCKER=0", "MRTT_DNS_TUNNEL_DOMAIN='t.example.org'", "MRTT_DNS_SERVERS='1.1.1.1,1.0.0.1'"} {
		if !strings.Contains(env, want) {
			t.Fatalf("env %q lacks %q", env, want)
		}
	}
	pin := "sha256/" + strings.Repeat("A", 43) + "="
	link, e := mrttLink(s, "owner", s["name"], pin, strings.Repeat("0", 32), "diag-1")
	if e != nil || !strings.HasPrefix(link, "mrtt://") {
		t.Fatal(link, e)
	}
	plain := mrttDecryptForTest(t, link)
	values, e := url.ParseQuery(strings.TrimPrefix(plain, "connect?"))
	if e != nil {
		t.Fatal(e)
	}
	var access map[string]any
	if json.Unmarshal([]byte(values.Get("sa")), &access) != nil || access["prov"] != "max" || access["pin"] != pin || access["bp"] != float64(56010) || access["dns"] != "t.example.org" || access["dk"] != strings.Repeat("0", 32) {
		t.Fatalf("server access = %v", values.Get("sa"))
	}
	if values.Get("v") != "2" || values.Get("name") != "Мой сервер" || values.Get("peer") != "56000" || values.Get("password") != "owner" || values.Get("workers") != "9" || values.Get("dk") != "diag-1" {
		t.Fatalf("link fields = %v", values)
	}
	// Without MDTT the link carries the pin only: the client uses its own account.
	s["mdttDomain"], s["adminPort"] = "", "56002"
	link, _ = mrttLink(s, "p", "", pin, "", "")
	values, _ = url.ParseQuery(strings.TrimPrefix(mrttDecryptForTest(t, link), "connect?"))
	if values.Get("sa") != `{"pin":"`+pin+`"}` || values.Get("name") != "MRTT 203.0.113.10" {
		t.Fatalf("plain link = %v", values)
	}
	output := "MRTT_PROGRESS|0.6|x\nMRTT_ADMIN_PIN|" + pin + "\nMRTT_DNS_ERROR|Порт 53/udp занят\nMRTT_DEPLOY_OK\n"
	if !mrttDeployed(output) || mrttPinLine.FindStringSubmatch(output)[1] != pin || mrttKeyLine.MatchString(output) {
		t.Fatal("deploy markers")
	}
	if got := mrttDeployFailure("[►] step\n[✗] Порт MRTT совпадает с портом SSH (22)\n"); got != "Порт MRTT совпадает с портом SSH (22)" {
		t.Fatalf("failure = %q", got)
	}
	// MRTT 2.6: the die line wins over a later cleanup "[✗]", and a failed cleanup is named.
	failed := "[✗] Docker не запустился\nMRTT_DEPLOY_ERROR|Docker не запустился\n[!] убираю\n[✗] Частичную установку убрать не удалось\nMRTT_DEPLOY_CLEANUP_FAILED\n"
	if got := mrttDeployFailure(failed); !strings.HasPrefix(got, "Docker не запустился. ") || !strings.Contains(got, "mrtt и mdtt") {
		t.Fatalf("2.6 failure = %q", got)
	}
	if mrttServerID("account-3") != "vk-3" || mrttServerID("account") != "vk" || mrttServerID("max-2") != "max-2" {
		t.Fatal("server ids")
	}
	record := mrttServerAccount(map[string]any{"provider": "max", "token": "t", "device_id": "d", "group_id": "-1"})
	if record["transport"] != "web" || len(record["user_agent"].(map[string]string)) == 0 || record["group_id"] != "-1" {
		t.Fatal("MAX record", record)
	}
	if record = mrttServerAccount(map[string]any{"provider": "vk", "token": "t", "device_id": "d"}); record["transport"] != "vk" || record["user_agent"] != nil {
		t.Fatal("VK record", record)
	}
}

func TestMRTT13BundleLayout(t *testing.T) {
	var packed bytes.Buffer
	zipped := gzip.NewWriter(&packed)
	archive := tar.NewWriter(zipped)
	for _, name := range []string{"mrtt-server-v2.6/", "mrtt-server-v2.6/deploy.sh", "mrtt-server-v2.6/mrtt-server-linux-amd64"} {
		header := &tar.Header{Name: name, Mode: 0755, Size: int64(len(name)), Typeflag: tar.TypeReg}
		if strings.HasSuffix(name, "/") {
			header.Typeflag, header.Size = tar.TypeDir, 0
		}
		_ = archive.WriteHeader(header)
		if header.Size > 0 {
			_, _ = archive.Write([]byte(name))
		}
	}
	_ = archive.Close()
	_ = zipped.Close()
	files, e := mrttUnpack(packed.Bytes())
	if e != nil || string(files["deploy.sh"]) != "mrtt-server-v2.6/deploy.sh" || len(files["mrtt-server-linux-amd64"]) == 0 || len(files) != 2 {
		t.Fatal(files, e)
	}
	if arch, _ := mrttServerArch("aarch64\n"); arch != "arm64" {
		t.Fatal(arch)
	}
}

func mrttDecryptForTest(t *testing.T, link string) string {
	key := sha256.Sum256([]byte("mrtt-chiper-key"))
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	data, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "mrtt://"))
	if e != nil {
		t.Fatal(e)
	}
	plain, e := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], nil)
	if e != nil {
		t.Fatal(e)
	}
	return string(plain)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func TestFingerprintEventsPreserveShortSecretCharacters(t *testing.T) {
	var output bytes.Buffer
	p := &protocol{output: json.NewEncoder(&output), secrets: []string{"1"}}
	fingerprint := "SHA256:a1b1c1d1e1f1"
	for _, kind := range []string{"trust", "host-key", "admin-pin"} {
		p.emit(kind, fingerprint, nil)
	}
	p.emit("log", "password=1", nil)
	decoder := json.NewDecoder(&output)
	for i := 0; i < 4; i++ {
		var event Event
		if e := decoder.Decode(&event); e != nil {
			t.Fatal(e)
		}
		if i < 3 && event.Text != fingerprint {
			t.Fatal("Fingerprint was corrupted by log redaction")
		}
		if i == 3 && event.Text != "password=[скрыто]" {
			t.Fatal("Console secret was not redacted")
		}
	}
}

func TestUploadReplacesLongerSecret(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	_ = local.SetDeadline(time.Now().Add(10 * time.Second))
	_ = remote.SetDeadline(time.Now().Add(10 * time.Second))
	server, e := sftp.NewServer(remote, sftp.WithServerWorkingDirectory(t.TempDir()))
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	go func() { _ = server.Serve() }()
	client, e := sftp.NewClientPipe(local, local)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	for _, value := range []string{"previous-long-password-that-must-not-remain", "new"} {
		if e = uploadFile(client, "secret.txt", []byte(value)); e != nil {
			t.Fatal(e)
		}
	}
	file, e := client.Open("secret.txt")
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	data, e := io.ReadAll(file)
	if e != nil || string(data) != "new" {
		t.Fatalf("Secret was not replaced completely: %q, %v", data, e)
	}
}

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestVKHashesCacheAndRateLimit(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	calls := 0
	authorizations := 0
	limited := false
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Host, "login.vk.") {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"type":"error"}`)), Header: make(http.Header)}, nil
		}
		if r.URL.Host == "oauth.vk.ru" {
			authorizations++
			if r.Method != "GET" || r.URL.Query().Get("client_id") != "6287487" || r.URL.Query().Get("scope") != "messages" || r.Header.Get("User-Agent") != "browser-UA" || r.Header.Get("Accept") != "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" || !strings.Contains(r.Header.Get("Cookie"), "remixsid=session") || !strings.Contains(r.Header.Get("Cookie"), "id_session=id-cookie") {
				t.Fatal("OAuth differs from original qWDTT cookie flow")
			}
			redirect := "https://oauth.vk.ru/blank.html#" + url.Values{"access_token": {"test-token"}, "user_id": {"42"}, "state": {r.URL.Query().Get("state")}}.Encode()
			return &http.Response{StatusCode: 302, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{"Location": {redirect}}}, nil
		}
		if r.URL.Host != "api.vk.ru" || r.Method != "GET" || r.URL.Path != "/method/calls.start" || r.URL.Query().Get("access_token") != "test-token" || r.URL.Query().Get("v") != "5.199" || r.Header.Get("User-Agent") != "okhttp/4.12.0" {
			t.Fatal("Incorrect VK API request")
		}
		calls++
		body := `{"response":{"join_link":"https://vk.ru/call/join/abcdefghijklmnop"}}`
		if limited {
			body = `{"error":{"error_code":14}}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	session := account{User: "42", UserAgent: "browser-UA", Cookies: []browserCookie{{Name: "remixsid", Value: "session", Domain: ".vk.ru", Path: "/"}, {Name: "id_session", Value: "id-cookie", Domain: "id.vk.com", Path: "/"}}}
	if e := saveAccount(session); e != nil {
		t.Fatal(e)
	}
	request, _ := json.Marshal(Request{Operation: "vk-hashes", Count: 1})
	for i := 0; i < 2; i++ {
		var output bytes.Buffer
		if e := Run(bytes.NewReader(append(request, '\n')), &output); e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(output.String(), "abcdefghijklmnop") || strings.Contains(output.String(), "test-token") {
			t.Fatal(output.String())
		}
		if i == 0 {
			a, e := readAccount()
			if e != nil {
				t.Fatal(e)
			}
			a.Expires = 0
			if e = saveAccount(a); e != nil {
				t.Fatal(e)
			}
		}
	}
	if calls != 1 || authorizations != 1 {
		t.Fatalf("Cached hashes generated again: %d", calls)
	}
	limited = true
	if e := saveAccount(session); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		var output bytes.Buffer
		if e := Run(bytes.NewReader(append(request, '\n')), &output); e == nil {
			t.Fatal("VK limit ignored")
		}
	}
	if calls != 2 || authorizations != 2 {
		t.Fatal("Repeated request during VK cooldown")
	}
	unlink, _ := json.Marshal(Request{Operation: "secret-delete", ID: "account"})
	if e := Run(bytes.NewReader(append(unlink, '\n')), io.Discard); e != nil {
		t.Fatal(e)
	}
	info, e := accountInfo()
	if e != nil || info["linked"] != false {
		t.Fatal("Account remains linked")
	}
}
func TestVaultLockCancellation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	unlock, e := vaultLock(context.Background(), "account")
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = vaultLock(ctx, "account"); e == nil {
		t.Fatal("Cancelled waiter acquired lock")
	}
}

func TestVaultEncryption(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	secret := strings.Repeat("secret-key-material\n", 400)
	if e := secureSet("servers", secret); e != nil {
		t.Fatal(e)
	}
	read, e := secureGet("servers")
	if e != nil || read != secret {
		t.Fatalf("Vault read: %v", e)
	}
	path, e := vaultPath("servers")
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(data, []byte("secret-key-material")) {
		t.Fatal("Plaintext stored")
	}
	data[len(data)-1] ^= 1
	if e = os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = secureGet("servers"); e == nil {
		t.Fatal("Tampered vault accepted")
	}
	if e = secureDelete("servers"); e != nil {
		t.Fatal(e)
	}
	if _, e = secureGet("servers"); e != keyring.ErrNotFound {
		t.Fatal(e)
	}
}

func TestOAuthRedirect(t *testing.T) {
	valid := "https://oauth.vk.com/blank.html#" + url.Values{"access_token": {"test-token"}, "user_id": {"42"}, "state": {"state-123"}, "expires_in": {"3600"}}.Encode()
	a, ok := oauthToken(valid, "state-123")
	if !ok || a.User != "42" || a.Token != "test-token" || a.Expires <= time.Now().Unix() {
		t.Fatal("Valid VK redirect rejected")
	}
	for _, raw := range []string{strings.Replace(valid, "https:", "http:", 1), strings.Replace(valid, "oauth.vk.com", "oauth.vk.com.evil.example", 1), strings.Replace(valid, "/blank.html", "/other", 1), strings.Replace(valid, "state-123", "wrong", 1), strings.Replace(valid, "oauth.vk.com", "user@oauth.vk.com", 1)} {
		if _, ok := oauthToken(raw, "state-123"); ok {
			t.Fatalf("Untrusted redirect accepted: %s", raw)
		}
	}
	for _, raw := range []string{"https://vk.com/", "https://m.vk.ru/", "https://login.vk.com/?act=grant_access"} {
		if !trustedVK(raw) {
			t.Fatal(raw)
		}
	}
	for _, raw := range []string{"http://vk.com/", "https://vk.com.evil/", "https://vk.com:444/", "https://evil@vk.com/"} {
		if trustedVK(raw) {
			t.Fatal(raw)
		}
	}
}

func TestVKTokenFallbackRequiresConfirmation(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	requests := 0
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Host, "login.vk.") {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"type":"error"}`)), Header: make(http.Header)}, nil
		}
		requests++
		if r.URL.Host != "oauth.vk.com" && r.URL.Host != "oauth.vk.ru" {
			t.Fatal("API called without an access token")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("login required")), Header: make(http.Header)}, nil
	})
	if err := saveAccount(account{Cookies: []browserCookie{{Name: "remixsid", Value: "valid-session", Domain: ".vk.ru"}}}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := Run(strings.NewReader("{\"operation\":\"vk-hashes\",\"count\":1}\nreject\n"), &output)
	if err == nil || !strings.Contains(err.Error(), "отменено") || !strings.Contains(output.String(), "vk-confirm") || requests != len(oauthHosts) {
		t.Fatalf("Browser fallback ignored confirmation: %v, requests=%d, output=%s", err, requests, output.String())
	}
	// A headless caller with no UI response must fail instead of launching a browser.
	output.Reset()
	if err = Run(strings.NewReader("{\"operation\":\"vk-hashes\",\"count\":1}\n"), &output); err == nil || !strings.Contains(err.Error(), "отменено") {
		t.Fatalf("Unattended fallback: %v", err)
	}
	commands := make(chan string, 1)
	commands <- "approve"
	p := protocol{ctx: context.Background(), commands: commands, output: json.NewEncoder(io.Discard)}
	if err = p.confirmVKBrowser(); err != nil {
		t.Fatal(err)
	}
}

func TestVKLoginMatchesOriginalCompletion(t *testing.T) {
	cookies := []browserCookie{{Name: "remixsid", Value: "valid-session-cookie", Domain: ".vk.ru"}}
	if !vkLoginComplete("https://m.vk.ru/feed", cookies) {
		t.Fatal("completed session rejected")
	}
	for _, location := range []string{"https://m.vk.ru/login", "https://vk.com/login.php", "https://vk.ru/?act=login", "https://id.vk.ru/auth", "https://id.vk.com/authorize", "about:blank", "https://vk.ru.evil.example/feed"} {
		if vkLoginComplete(location, cookies) {
			t.Fatalf("login ended too early on %s", location)
		}
	}
	cookies[0].Value = "short"
	if vkLoginComplete("https://vk.ru/feed", cookies) {
		t.Fatal("short session accepted")
	}
}

func TestVKHTTPRateLimit(t *testing.T) {
	previous := http.DefaultTransport
	defer func() { http.DefaultTransport = previous }()
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})
	_, err := vkAPI(context.Background(), "test-token", "calls.start")
	limit, ok := err.(vkError)
	if !ok || limit.Code != 6 {
		t.Fatal("HTTP rate limit did not engage VK cooldown")
	}
}
func validServer() map[string]string {
	return map[string]string{"kind": "qwdtt", "host": "127.0.0.1", "user": "root", "auth": "password", "sshPassword": "secret", "sshPort": "22", "peerPort": "56000", "wgPort": "56001", "directPort": "56002", "rawPort": "56003", "adminPort": "56002", "password": "tunnel", "adminToken": "admin", "dns1": "1.1.1.1", "dns2": "1.0.0.1"}
}
func TestDeployInput(t *testing.T) {
	if e := validateServer(validServer(), true); e != nil {
		t.Fatal(e)
	}
	for key, value := range map[string]string{"kind": "other", "host": "127.0.0.1;id", "user": "root;id", "peerPort": "65536", "sshPort": "22;id", "dns1": "1.1.1.999", "password": "bad\nvalue", "adminToken": "bad\x00value"} {
		s := validServer()
		s[key] = value
		if validateServer(s, true) == nil {
			t.Fatalf("Accepted invalid %s", key)
		}
	}
	if quote("a'b") != "'a'\"'\"'b'" {
		t.Fatal("Shell quote")
	}
}
func TestSplitSecretsAreRedacted(t *testing.T) {
	var output, raw bytes.Buffer
	p := &protocol{output: json.NewEncoder(&output), secrets: []string{"private-secret"}}
	w := deployWriter{p: p, buffer: &raw}
	w.Write([]byte("value=private-"))
	w.Write([]byte("secret\n"))
	w.flush()
	if strings.Contains(output.String(), "private-") || !strings.Contains(output.String(), "[скрыто]") {
		t.Fatal(output.String())
	}
}

func TestHostVerificationBeforePassword(t *testing.T) {
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(private)
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	var authenticated atomic.Int32
	serverConfig := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		authenticated.Add(1)
		if string(p) != "secret" {
			return nil, fmt.Errorf("invalid password")
		}
		return nil, nil
	}}
	serverConfig.AddHostKey(signer)
	go func() {
		for {
			connection, e := listener.Accept()
			if e != nil {
				return
			}
			go func(connection net.Conn) {
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
				server, channels, requests, e := ssh.NewServerConn(connection, serverConfig)
				if e != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					if channel.ChannelType() != "session" {
						channel.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					stream, requests, e := channel.Accept()
					if e != nil {
						return
					}
					for request := range requests {
						if request.Type == "exec" {
							request.Reply(true, nil)
							_, _ = io.WriteString(stream, "aarch64\n")
							_, _ = stream.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							stream.Close()
							break
						}
						request.Reply(false, nil)
					}
				}
			}(connection)
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	for _, test := range []struct {
		name, key, reply string
		wantAuth         bool
	}{{"rejected", "", "reject", false}, {"changed", "SHA256:wrong", "", false}, {"approved", "", "approve", true}, {"pinned", ssh.FingerprintSHA256(signer.PublicKey()), "", true}} {
		t.Run(test.name, func(t *testing.T) {
			authenticated.Store(0)
			s := validServer()
			s["host"] = host
			s["sshPort"] = port
			s["hostKey"] = test.key
			request, _ := json.Marshal(Request{Operation: "deploy", Server: s})
			var output bytes.Buffer
			e := Run(strings.NewReader(string(request)+"\n"+test.reply+"\n"), &output)
			if e == nil {
				t.Fatal("Unsupported VPS architecture accepted")
			}
			if (authenticated.Load() > 0) != test.wantAuth {
				t.Fatalf("Password authentication before trust: %d", authenticated.Load())
			}
			if strings.Contains(output.String(), "secret") || strings.Contains(output.String(), "tunnel") {
				t.Fatal("Secret leaked to output")
			}
			if test.wantAuth && !strings.Contains(output.String(), "x86_64") {
				t.Fatalf("Unexpected result: %s", output.String())
			}
		})
	}
}

func TestDeploymentLinksMatchTheOriginalApps(t *testing.T) {
	qwdtt := deploymentLink(map[string]string{"kind": "qwdtt", "name": "My VPS", "host": "203.0.113.5", "peerPort": "56000", "password": "p@ss word", "deviceId": "device"})
	if qwdtt != "qwdtt://config?name=My+VPS&peer=203.0.113.5%3A56000&hashes=&workers=18&port=9000&pass=p%40ss+word" {
		t.Fatalf("qWDTT link %s", qwdtt)
	}
	csqtt := deploymentLink(map[string]string{"kind": "csqtt", "name": "My VPS", "host": "203.0.113.5", "peerPort": "46000", "password": "p@ss word", "deviceId": "device"})
	if csqtt != "csqtt://connect?v=2&host=203.0.113.5&peer=46000&password=p%40ss%20word&csqtt_version=2.5.0" {
		t.Fatalf("CSQTT link %s", csqtt)
	}
}

func TestShellQuote(t *testing.T) {
	if quote("a'b") != "'a'\"'\"'b'" {
		t.Fatal("Shell quote")
	}
}

// VK ID fails with «Unknown method passed» when sign-in starts in client 6287487's OAuth window:
// the window signs in on m.vk.ru first and opens the OAuth window only after that.
func TestVKLoginStartsOutsideOAuthWindow(t *testing.T) {
	if vkLoginRoutes[0] != "https://m.vk.ru/login" {
		t.Fatalf("first route %q", vkLoginRoutes[0])
	}
	session := []browserCookie{{Name: "remixsid", Value: "1_abcdefghijklmnop"}}
	for _, route := range vkLoginRoutes {
		if strings.Contains(route, "oauth.") || strings.Contains(route, "authorize") {
			t.Fatalf("route %q opens the OAuth window", route)
		}
		if u, _ := url.Parse(route); u.Path == "/login" && vkLoginComplete(route, session) {
			t.Fatalf("login page %q counted as signed in", route)
		}
	}
}

func TestVKCarryLoginEscapesTheNumber(t *testing.T) {
	if got := vkCarryLoginScript("+7 000 111 22 33"); !strings.HasSuffix(got, "('+7 000 111 22 33')") {
		t.Fatal(got)
	}
	if got := vkCarryLoginScript("+7');alert(1);('"); !strings.HasSuffix(got, "('+71')") {
		t.Fatal(got)
	}
}

func TestDeployValidationRefusesWhatTheInstallersRefuse(t *testing.T) {
	base := func(kind string, extra map[string]string) map[string]string {
		s := map[string]string{"kind": kind, "host": "203.0.113.5", "user": "root", "sshPort": "22", "sshPassword": "x",
			"peerPort": "46000", "webPort": "46002", "wgPort": "56001", "localPort": "9000", "password": "Abcdef1234567890",
			"webUser": "admin", "webPassword": "Secret1"}
		for k, v := range extra {
			s[k] = v
		}
		return s
	}
	refused := []map[string]string{
		base("csqtt", map[string]string{"password": "p@ss word"}),
		base("csqtt", map[string]string{"peerPort": "46002"}),
		base("csqtt", map[string]string{"peerPort": "22"}),
		base("csqtt", map[string]string{"peerPort": "80"}),
		base("csqtt", map[string]string{"webPort": "22"}),
		base("freeturn", map[string]string{"peerPort": "56000", "wgPort": "56000"}),
		base("freeturn", map[string]string{"ftBackend": "external", "ftConnect": "10.0.0.1:65536"}),
		base("freeturn", map[string]string{"ftBackend": "external", "ftConnect": "fd00::1:51820"}),
		base("wdttplus", map[string]string{"dns": "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9"}),
		base("wdttplus", map[string]string{"dns": "1.1.1.1,"}),
		base("wdttplus", map[string]string{"dns": ",1.1.1.1"}),
		base("wdttplus", map[string]string{"dns": "1.1.1.1,,8.8.8.8"}),
	}
	for _, s := range refused {
		if validateServer(s, true) == nil {
			t.Fatalf("accepted %v", s)
		}
	}
	accepted := []map[string]string{
		base("csqtt", nil),
		base("freeturn", map[string]string{"peerPort": "56000", "wgPort": "56001"}),
		// An external VPN may share nothing with the relay but the host: its WG port is not used.
		base("freeturn", map[string]string{"peerPort": "56000", "wgPort": "56000", "ftBackend": "external", "ftConnect": "[fd00::1]:51820"}),
		base("freeturn", map[string]string{"ftBackend": "external", "ftConnect": "vpn.example.com:65535"}),
		base("wdttplus", map[string]string{"dns": "1.1.1.1,1.0.0.1,8.8.8.8,2001:4860:4860::8888"}),
		base("wdttplus", map[string]string{"dns": ""}),
	}
	for _, s := range accepted {
		if e := validateServer(s, true); e != nil {
			t.Fatalf("refused %v: %v", s, e)
		}
	}
}
