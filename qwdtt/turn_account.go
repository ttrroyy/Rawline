package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/vmihailenco/msgpack/v5"
)

// turnAccount is a bound VK or MAX account, in the form MRTT 1.3 imports it on a server
// (provider_accounts.go): TURN comes from the account's own call, never from an anonymous join.
type turnAccount struct {
	Provider       string            `json:"provider"`
	Token          string            `json:"token"`
	DeviceID       string            `json:"device_id"`
	UserAgent      map[string]string `json:"user_agent,omitempty"`
	GroupID        string            `json:"group_id,omitempty"`
	ConversationID string            `json:"conversation_id,omitempty"`
}

var acctConversationID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var acctGroupID = regexp.MustCompile(`^-?[0-9]{1,64}$`)

func (a *turnAccount) valid() bool {
	if a != nil && a.Provider == "teams" {
		// VK Teams needs no account: each group gets a guest call (creds_teams.go).
		return a.Token == "" && a.DeviceID == "" && a.GroupID == "" && a.ConversationID == ""
	}
	if a == nil || len(a.Token) == 0 || len(a.Token) > 8192 || len(a.DeviceID) == 0 || len(a.DeviceID) > 128 ||
		strings.ContainsAny(a.Token+a.DeviceID, " \t\r\n|") ||
		(a.ConversationID != "" && !acctConversationID.MatchString(a.ConversationID)) {
		return false
	}
	switch a.Provider {
	case "vk":
		return a.GroupID == ""
	case "max":
		return acctGroupID.MatchString(a.GroupID) || a.ConversationID != ""
	}
	return false
}

const (
	acctMAXOrigin    = "https://web.max.ru"
	acctMAXSocket    = "wss://api.oneme.ru/websocket"
	acctMAXAgent     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"
	acctFrameLimit   = 4 << 20
	acctDecodedLimit = 8 << 20
	acctLeaseLife    = 9 * time.Minute
)

// The web client profile web.max.ru sends in INIT; the session is bound to deviceId only.
var acctMAXWebAgent = map[string]any{
	"deviceType": "WEB", "pushDeviceType": "WEBPUSH", "locale": "ru", "deviceLocale": "ru",
	"osVersion": "Windows", "deviceName": "Chrome", "headerUserAgent": acctMAXAgent, "isPwa": false,
	"appVersion": "26.12.1", "screen": "1080x1920 1.0x", "timezone": "Europe/Moscow",
}

var errAcctCallGone = errors.New("provider call no longer exists")

type turnLease struct {
	User, Pass string
	URLs       []string
	expires    time.Time
}

type accountCall struct {
	conversation string
	cached       turnLease
	// The group's place among the leaser's groups: VK Teams keeps one stored guest call per place.
	index int
	// When the group's TURN was last fetched: a refresh asked sooner gets that same fresh lease.
	fetched time.Time
}

// accountLeaser gives each worker group its own call of the account, as MRTT 1.3 makes one VK call per nine workers.
type accountLeaser struct {
	mu      sync.Mutex
	account turnAccount
	groups  map[string]*accountCall
	http    *http.Client
	vkAPI   string
	calls   string
	socket  string
	// The last MAX call token, shared by every group: see maxLease.
	maxToken      string
	maxTokenUntil time.Time
}

// maxTokenReuse is how long one MAX call token serves the account's groups.
const maxTokenReuse = 10 * time.Minute

var activeTurnAccount *accountLeaser

func newAccountLeaser(account turnAccount) *accountLeaser {
	return &accountLeaser{
		account: account,
		groups:  map[string]*accountCall{},
		http: &http.Client{Timeout: 10 * time.Second,
			Transport: accountTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		vkAPI:  "https://api.vk.ru/method/messages.getCallToken?v=5.285&client_id=6287487",
		calls:  "https://calls.okcdn.ru/fb.do",
		socket: acctMAXSocket,
	}
}

func (l *accountLeaser) lease(ctx context.Context, group string) (string, string, []string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	call := l.groups[group]
	if call == nil {
		call = &accountCall{index: len(l.groups)}
		// The bound call serves the first group; the others start their own.
		if len(l.groups) == 0 {
			call.conversation = l.account.ConversationID
		}
		l.groups[group] = call
	}
	if time.Now().Before(call.cached.expires) {
		return call.cached.User, call.cached.Pass, cloneStringSlice(call.cached.URLs), nil
	}
	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	if l.account.Provider == "max" {
		// MAX may renew the session in its LOGIN reply: a client that gave up meanwhile must not cancel the
		// exchange, or the renewed token would be lost.
		ctx = context.WithoutCancel(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	lease, err := l.fetch(ctx, call)
	if errors.Is(err, errAcctCallGone) && call.conversation != "" {
		// The call ended: start a new one, as the server's repair does.
		call.conversation = ""
		lease, err = l.fetch(ctx, call)
	}
	if err != nil {
		return "", "", nil, err
	}
	if lease.User == "" || lease.Pass == "" || len(lease.URLs) == 0 {
		return "", "", nil, fmt.Errorf("%s: no TURN in the call parameters", strings.ToUpper(l.account.Provider))
	}
	if lease.expires.IsZero() || lease.expires.After(time.Now().Add(acctLeaseLife)) {
		lease.expires = time.Now().Add(acctLeaseLife)
	}
	call.cached = lease
	call.fetched = time.Now()
	return lease.User, lease.Pass, cloneStringSlice(lease.URLs), nil
}

// serveAccountTURN gives a child client the account's TURN on loopback; the key keeps other local processes out.
func serveAccountTURN(ctx context.Context, leaser *accountLeaser) (string, string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", err
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	key := base64.RawURLEncoding.EncodeToString(secret)
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		group := r.URL.Query().Get("group")
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 || group == "" || len(group) > 512 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("refresh") == "1" {
			leaser.forget(group)
		}
		user, pass, urls, err := leaser.lease(r.Context(), group)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(turnCredsPayload{User: user, Pass: pass, URLs: urls})
	})}
	go server.Serve(listener)
	context.AfterFunc(ctx, func() { server.Close() })
	return "http://" + listener.Addr().String() + "/turn", key, nil
}

// acctRefreshAfter: CSQTT asks a group's TURN again when the relay refused it (invalid or quota, worker.rs), its
// generations keep the workers of a group from asking at once. A lease younger than this is handed out again all
// the same, so a relay that keeps refusing makes at most one new call (a VK Teams guest) per group in this time.
const acctRefreshAfter = 30 * time.Second

// forget drops a group's TURN after the relay refused it; its call stays.
func (l *accountLeaser) forget(group string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if call := l.groups[group]; call != nil && time.Since(call.fetched) >= acctRefreshAfter {
		call.cached = turnLease{}
		if l.account.Provider == "teams" {
			// The stored guest call was refused too: the next lease makes a new one.
			dropTeamsStored(getCacheID(call.index * streamsPerCache))
		}
	}
}

func (l *accountLeaser) fetch(ctx context.Context, call *accountCall) (turnLease, error) {
	if l.account.Provider == "teams" {
		creds, err := fetchTeamsCredentials(ctx, "", call.index*streamsPerCache)
		if err != nil {
			return turnLease{}, err
		}
		lease := turnLease{User: creds.Username, Pass: creds.Password, expires: creds.ExpiresAt.Add(-time.Minute)}
		for _, address := range creds.ServerAddrs {
			// No transport here: VK Teams relays take UDP and TCP on one port, and the client's own setting picks one.
			// A "?transport=udp" makes CSQTT refuse every relay in its TCP/TLS mode (RawlineMobile#46).
			lease.URLs = append(lease.URLs, "turn:"+address)
		}
		return lease, nil
	}
	if l.account.Provider == "vk" {
		return l.vkLease(ctx, call)
	}
	return l.maxLease(ctx, call)
}

// maxLease signs in to MAX once for all groups: each used to log in anew, a burst of logins into one session.
func (l *accountLeaser) maxLease(ctx context.Context, call *accountCall) (turnLease, error) {
	exchange := func(token string) (turnLease, error) {
		return l.callLease(ctx, call, l.calls, acctMAXOrigin, "CNHIJPLGDIHBABABA", token, nil)
	}
	if l.maxToken != "" && time.Now().Before(l.maxTokenUntil) {
		lease, err := exchange(l.maxToken)
		if err == nil || errors.Is(err, errAcctCallGone) || ctx.Err() != nil {
			return lease, err
		}
		// The token may have expired: sign in and take a new one.
	}
	l.maxToken = ""
	token, err := l.maxCallToken(ctx)
	if err != nil {
		return turnLease{}, err
	}
	l.maxToken, l.maxTokenUntil = token, time.Now().Add(maxTokenReuse)
	return exchange(token)
}

func (l *accountLeaser) vkLease(ctx context.Context, call *accountCall) (turnLease, error) {
	const origin = "https://vk.ru"
	reply, err := l.postForm(ctx, l.vkAPI, origin, "messages.getCallToken", url.Values{
		"env": {"production"}, "access_token": {l.account.Token},
	})
	if err != nil {
		return turnLease{}, err
	}
	var authorization struct {
		Token string `json:"token"`
		API   string `json:"api_base_url"`
	}
	if json.Unmarshal(reply["response"], &authorization) != nil ||
		authorization.Token == "" || authorization.Token == l.account.Token || len(authorization.Token) > 8192 {
		return turnLease{}, errors.New("VK: the account gave no call authorization; bind it again")
	}
	endpoint := l.calls
	if authorization.API != "" {
		if endpoint, err = acctVKCallsEndpoint(authorization.API); err != nil {
			return turnLease{}, err
		}
	}
	payload := `{"is_video":false,"with_join_link":false,"join_by_link":false,"community_user_id":0,"caller_app_id":6287487}`
	return l.callLease(ctx, call, endpoint, origin, "CGMMEJLGDIHBABABA", authorization.Token, url.Values{
		"createJoinLink": {"false"}, "payload": {payload},
	})
}

// callLease is the Calls exchange of both providers: an authenticated session, the account's own call, its TURN.
func (l *accountLeaser) callLease(ctx context.Context, call *accountCall, endpoint, origin, application, token string, start url.Values) (turnLease, error) {
	post := func(method string, values url.Values) (map[string]json.RawMessage, error) {
		values.Set("method", method)
		values.Set("format", "JSON")
		values.Set("application_key", application)
		return l.postForm(ctx, endpoint, origin, method, values)
	}
	data, _ := json.Marshal(map[string]any{
		"auth_token": token, "device_id": l.account.DeviceID,
		"client_type": "SDK_JS", "client_version": "1.1", "version": 3,
	})
	login, err := post("auth.anonymLogin", url.Values{"session_data": {string(data)}, "device_id": {l.account.DeviceID}})
	if err != nil {
		return turnLease{}, err
	}
	var session string
	if json.Unmarshal(login["session_key"], &session) != nil || session == "" {
		return turnLease{}, errors.New("Calls: no authenticated session")
	}
	if call.conversation == "" {
		id := acctCallID()
		values := url.Values{"session_key": {session}, "conversationId": {id}, "protocolVersion": {"5"}, "isVideo": {"false"}}
		if start == nil {
			payload, _ := json.Marshal(map[string]any{"chat_id": l.account.GroupID, "is_video": false})
			values.Set("payload", string(payload))
		}
		for key, value := range start {
			values[key] = value
		}
		started, err := post("vchat.startConversation", values)
		// MAX often refuses startConversation (1114) yet serves TURN for the local id.
		if err != nil && l.account.Provider == "vk" {
			return turnLease{}, err
		}
		for _, field := range []string{"id", "conversationId"} {
			var returned string
			if json.Unmarshal(started[field], &returned) == nil && acctConversationID.MatchString(returned) {
				id = returned
				break
			}
		}
		call.conversation = id
	}
	params, err := post("vchat.getConversationParams", url.Values{"session_key": {session}, "conversationId": {call.conversation}})
	if err != nil {
		return turnLease{}, err
	}
	return acctTURN(params), nil
}

func (l *accountLeaser) postForm(ctx context.Context, endpoint, origin, method string, values url.Values) (map[string]json.RawMessage, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", origin)
	request.Header.Set("Referer", origin+"/")
	response, err := l.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Calls %s: request failed", method)
	}
	defer response.Body.Close()
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	var out map[string]json.RawMessage
	if err != nil || len(raw) > limit || response.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil || len(out) == 0 {
		return nil, fmt.Errorf("Calls %s: invalid response", method)
	}
	// Errors come flat or nested: {"error":{"error_code":951,"error_msg":"Call not found"}}.
	var refusal struct {
		Code    json.RawMessage `json:"error_code"`
		Message string          `json:"error_msg"`
	}
	_ = json.Unmarshal(out["error"], &refusal)
	if len(refusal.Code) == 0 {
		_ = json.Unmarshal(out["error_code"], &refusal.Code)
		_ = json.Unmarshal(out["error_msg"], &refusal.Message)
	}
	code := strings.Trim(string(refusal.Code), `"`)
	// VK answers 951, MAX 300 "not.found.conversation" once the call has ended.
	if method == "vchat.getConversationParams" && (code == "951" || code == "300" && strings.Contains(refusal.Message, "not.found")) {
		return nil, errAcctCallGone
	}
	for _, field := range []string{"error", "error_code", "error_msg"} {
		switch string(out[field]) {
		case "", "null", "false", "0", `"0"`, `""`:
		default:
			if len(refusal.Message) > 120 {
				refusal.Message = refusal.Message[:120]
			}
			return nil, fmt.Errorf("Calls %s: provider refused (%s %s)", method, code, refusal.Message)
		}
	}
	return out, nil
}

func acctVKCallsEndpoint(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" ||
		u.Fragment != "" || u.RawQuery != "" || u.Path != "" && u.Path != "/" && u.Path != "/fb.do" {
		return "", errors.New("VK: invalid Calls endpoint")
	}
	host := u.Hostname()
	if host != "ok.ru" && host != "okcdn.ru" && !strings.HasSuffix(host, ".ok.ru") && !strings.HasSuffix(host, ".okcdn.ru") {
		return "", errors.New("VK: invalid Calls host")
	}
	return "https://" + host + "/fb.do", nil
}

func acctTURN(response map[string]json.RawMessage) turnLease {
	type server struct {
		User       string          `json:"username"`
		Password   string          `json:"password"`
		Credential string          `json:"credential"`
		URLs       json.RawMessage `json:"urls"`
		URL        string          `json:"url"`
	}
	read := func(turn server) turnLease {
		lease := turnLease{User: turn.User, Pass: turn.Password}
		if turn.Credential != "" {
			lease.Pass = turn.Credential
		}
		var addresses []string
		if json.Unmarshal(turn.URLs, &addresses) != nil {
			var single string
			if json.Unmarshal(turn.URLs, &single) == nil {
				addresses = []string{single}
			}
		}
		if turn.URL != "" {
			addresses = append(addresses, turn.URL)
		}
		for _, address := range addresses {
			if address = strings.TrimSpace(address); strings.HasPrefix(address, "turn:") && len(lease.URLs) < 8 {
				lease.URLs = append(lease.URLs, address)
			}
		}
		return lease
	}
	var one server
	if json.Unmarshal(response["turn_server"], &one) == nil {
		if lease := read(one); lease.User != "" && lease.Pass != "" && len(lease.URLs) > 0 {
			return lease
		}
	}
	for _, field := range []string{"turn_servers", "iceServers"} {
		var servers []server
		if json.Unmarshal(response[field], &servers) == nil {
			for _, turn := range servers {
				if lease := read(turn); lease.User != "" && lease.Pass != "" && len(lease.URLs) > 0 {
					return lease
				}
			}
		}
	}
	return turnLease{}
}

func acctCallID() string {
	var id [16]byte
	_, _ = rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:])
}

// maxCallToken signs in as web.max.ru does: INIT (6) with the web profile, LOGIN (19), then the call token (158).
func (l *accountLeaser) maxCallToken(ctx context.Context) (string, error) {
	options := &websocket.DialOptions{HTTPClient: l.http, HTTPHeader: http.Header{}}
	options.HTTPHeader.Set("Origin", acctMAXOrigin)
	options.HTTPHeader.Set("User-Agent", acctMAXAgent)
	conn, _, err := websocket.Dial(ctx, l.socket, options)
	if err != nil {
		return "", fmt.Errorf("MAX is unreachable: %w", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(acctDecodedLimit)
	session := &acctMAXSession{conn: websocket.NetConn(ctx, conn, websocket.MessageBinary)}
	if _, err := session.exchange(6, map[string]any{"deviceId": l.account.DeviceID, "userAgent": acctMAXWebAgent,
		"clientSessionId": time.Now().UnixMilli()}); err != nil {
		return "", fmt.Errorf("MAX INIT: %w", err)
	}
	response, err := session.exchange(19, map[string]any{"token": l.account.Token, "interactive": true, "chatsCount": 0,
		"chatsSync": 0, "contactsSync": 0, "presenceSync": 0, "draftsSync": 0})
	if err != nil {
		return "", err
	}
	attrs, _ := response["tokenAttrs"].(map[string]any)
	loginAttrs, _ := attrs["LOGIN"].(map[string]any)
	next, _ := loginAttrs["token"].(string)
	if next == "" {
		next, _ = response["token"].(string)
	}
	if next != "" {
		// shortcut: the rotated session lives for this bridge only, the bound one stays valid; persist it if MAX starts revoking.
		l.account.Token = next
	}
	response, err = session.exchange(158, map[string]any{})
	if err != nil {
		return "", fmt.Errorf("MAX call token: %w", err)
	}
	token, _ := response["token"].(string)
	if len(token) == 0 || len(token) > 8192 || token == l.account.Token {
		return "", errors.New("MAX gave no call token")
	}
	return token, nil
}

type acctMAXSession struct {
	conn io.ReadWriter
	seq  uint16
}

func (s *acctMAXSession) exchange(op uint16, request map[string]any) (map[string]any, error) {
	body, err := msgpack.Marshal(request)
	if err != nil {
		return nil, err
	}
	s.seq++
	frame := make([]byte, 10, 10+len(body))
	frame[0] = 10
	binary.BigEndian.PutUint16(frame[2:4], s.seq)
	binary.BigEndian.PutUint16(frame[4:6], op)
	binary.BigEndian.PutUint32(frame[6:10], uint32(len(body)))
	if _, err := s.conn.Write(append(frame, body...)); err != nil {
		return nil, err
	}
	for i := 0; i < 32; i++ {
		var header [10]byte
		if _, err := io.ReadFull(s.conn, header[:]); err != nil {
			return nil, err
		}
		length := binary.BigEndian.Uint32(header[6:10]) & 0xFFFFFF
		if header[0] != 10 || length > acctFrameLimit {
			return nil, errors.New("MAX: invalid frame")
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(s.conn, body); err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint16(header[4:6]) != op || binary.BigEndian.Uint16(header[2:4]) != s.seq {
			continue
		}
		switch header[1] {
		case 1:
			return acctDecodeMAX(header[6], body)
		case 3:
			refusal, _ := acctDecodeMAX(header[6], body)
			if name, _ := refusal["error"].(string); name != "" && !strings.HasPrefix(name, "login.") {
				return nil, fmt.Errorf("MAX refused opcode %d: %s", op, name)
			}
			return nil, errors.New("MAX refused the session; bind the account again")
		}
	}
	return nil, errors.New("MAX did not answer")
}

func acctDecodeMAX(flag byte, data []byte) (map[string]any, error) {
	if len(data) == 0 {
		return map[string]any{}, nil
	}
	switch flag {
	case 0:
	case 0xff:
		decoder, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(acctDecodedLimit))
		if err != nil {
			return nil, err
		}
		defer decoder.Close()
		if data, err = decoder.DecodeAll(data, nil); err != nil {
			return nil, err
		}
	default:
		// The flag is the compression ratio; the body is a raw LZ4 block.
		output := make([]byte, acctDecodedLimit)
		n, err := lz4.UncompressBlock(data, output)
		if err != nil || n == 0 {
			return nil, errors.New("MAX: cannot decode LZ4 response")
		}
		data = output[:n]
	}
	decoder := msgpack.NewDecoder(bytes.NewReader(data))
	// MAX maps can have integer keys (chat IDs).
	decoder.SetMapDecoder(func(d *msgpack.Decoder) (any, error) { return d.DecodeUntypedMap() })
	decoded, err := decoder.DecodeInterface()
	if err != nil {
		return nil, errors.New("MAX: invalid response body")
	}
	if decoded == nil {
		return map[string]any{}, nil
	}
	payload, ok := acctNormalizeMAX(decoded).(map[string]any)
	if !ok {
		return nil, errors.New("MAX: response body is not an object")
	}
	return payload, nil
}

// acctBigInt carries msgpack extension 1, which MAX uses for 64-bit numbers.
type acctBigInt string

func init() {
	msgpack.RegisterExtDecoder(1, acctBigInt(""), func(d *msgpack.Decoder, v reflect.Value, n int) error {
		raw := make([]byte, n)
		if err := d.ReadFull(raw); err != nil {
			return err
		}
		var inner any
		if err := msgpack.Unmarshal(raw, &inner); err != nil {
			return err
		}
		v.SetString(fmt.Sprint(inner))
		return nil
	})
}

func acctNormalizeMAX(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			v[key] = acctNormalizeMAX(item)
		}
		return v
	case map[any]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[fmt.Sprint(key)] = acctNormalizeMAX(item)
		}
		return out
	case []any:
		for i, item := range v {
			v[i] = acctNormalizeMAX(item)
		}
		return v
	case acctBigInt:
		return string(v)
	}
	return value
}
