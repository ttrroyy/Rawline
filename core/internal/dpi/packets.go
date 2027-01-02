package dpi

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
)

// Kinds of a first payload, in zapret2's words.
const (
	payloadUnknown = "unknown"
	payloadTLS     = "tls_client_hello"
	payloadHTTP    = "http_req"
	payloadQUIC    = "quic_initial"
	payloadSTUN    = "stun"
	payloadDiscord = "discord_ip_discovery"
)

// The opener of ByeDPI: a ClientHello for www.wikipedia.org padded to a browser's 517 bytes.
var defaultFakeTLS = func() []byte {
	hello, err := buildHello("www.wikipedia.org", 517)
	if err != nil {
		panic(err)
	}
	return hello
}()

var defaultFakeHTTP = []byte("GET / HTTP/1.1\r\nHost: www.wikipedia.org\r\n\r\n")

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func randomInt(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func isTLSHello(b []byte) bool {
	return len(b) > 5 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01
}

func isTLSServerHello(b []byte) bool {
	return len(b) > 5 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x02
}

// helloIncomplete says that more of the same ClientHello record has to arrive before it can be cut.
func helloIncomplete(b []byte) bool {
	if len(b) == 0 || b[0] != 0x16 {
		return false
	}
	if len(b) < 6 {
		return true
	}
	return isTLSHello(b) && len(b) < 5+int(binary.BigEndian.Uint16(b[3:]))
}

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("OPTIONS "), []byte("DELETE "), []byte("PATCH "), []byte("CONNECT ")}

func isHTTP(b []byte) bool {
	for _, method := range httpMethods {
		if bytes.HasPrefix(b, method) {
			return true
		}
	}
	return false
}

func payloadKind(b []byte, udp bool) string {
	if udp {
		switch {
		case len(b) >= 1200 && b[0]&0xC0 == 0xC0 && binary.BigEndian.Uint32(b[1:]) != 0:
			return payloadQUIC
		case len(b) >= 20 && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:]) == 0x2112A442:
			return payloadSTUN
		case len(b) == 74 && b[0] == 0 && b[1] == 1 && b[2] == 0 && b[3] == 70:
			return payloadDiscord
		}
		return payloadUnknown
	}
	if isTLSHello(b) {
		return payloadTLS
	}
	if isHTTP(b) {
		return payloadHTTP
	}
	return payloadUnknown
}

// helloExtensions returns where the list of extensions of a ClientHello starts (its length field) and ends.
func helloExtensions(b []byte) (int, int, bool) {
	if !isTLSHello(b) {
		return 0, 0, false
	}
	p := 5 + 4 + 2 + 32
	if p >= len(b) {
		return 0, 0, false
	}
	p += 1 + int(b[p])
	if p+2 > len(b) {
		return 0, 0, false
	}
	p += 2 + int(binary.BigEndian.Uint16(b[p:]))
	if p >= len(b) {
		return 0, 0, false
	}
	p += 1 + int(b[p])
	if p+2 > len(b) {
		return 0, 0, false
	}
	return p, min(p+2+int(binary.BigEndian.Uint16(b[p:])), len(b)), true
}

// tlsHost finds the server name inside a ClientHello.
func tlsHost(b []byte) (int, int) {
	start, end, ok := helloExtensions(b)
	if !ok {
		return 0, 0
	}
	for p := start + 2; p+4 <= end; {
		size := int(binary.BigEndian.Uint16(b[p+2:]))
		if binary.BigEndian.Uint16(b[p:]) == 0 {
			if p+9 > end {
				return 0, 0
			}
			length := int(binary.BigEndian.Uint16(b[p+7:]))
			if p+9+length > end {
				return 0, 0
			}
			return p + 9, length
		}
		p += 4 + size
	}
	return 0, 0
}

func httpHost(b []byte) (int, int) {
	if !isHTTP(b) {
		return 0, 0
	}
	at := bytes.Index(bytes.ToLower(b), []byte("\nhost:"))
	if at < 0 {
		return 0, 0
	}
	p := at + 6
	for p < len(b) && (b[p] == ' ' || b[p] == '\t') {
		p++
	}
	end := p
	for end < len(b) && b[end] != '\r' && b[end] != '\n' {
		end++
	}
	name := b[p:end]
	if colon := bytes.LastIndexByte(name, ':'); colon >= 0 && !bytes.HasSuffix(name, []byte("]")) {
		end = p + colon
	}
	return p, end - p
}

// hostRange is the name of the site in the first payload: its place, its length and whether it came from TLS.
func hostRange(b []byte) (pos, length int, tls bool) {
	if pos, length = tlsHost(b); length > 0 {
		return pos, length, true
	}
	pos, length = httpHost(b)
	return pos, length, false
}

func hostOf(b []byte) string {
	pos, length, _ := hostRange(b)
	return strings.ToLower(strings.TrimSuffix(string(b[pos:pos+length]), "."))
}

// splitRecord cuts the TLS record at the start of b into two, the first with size bytes.
func splitRecord(b []byte, size int) ([]byte, bool) {
	if len(b) < 5 || size <= 0 {
		return b, false
	}
	total := int(binary.BigEndian.Uint16(b[3:]))
	if size >= total || 5+size > len(b) {
		return b, false
	}
	out := make([]byte, 0, len(b)+5)
	out = append(out, b[:3]...)
	out = binary.BigEndian.AppendUint16(out, uint16(size))
	out = append(out, b[5:5+size]...)
	out = append(out, b[:3]...)
	out = binary.BigEndian.AppendUint16(out, uint16(total-size))
	return append(out, b[5+size:]...), true
}

type httpChanges struct{ removeSpace, hostCase, domainCase bool }

// changeHTTP rewrites the Host line the way servers still accept and filters often miss.
func changeHTTP(b []byte, changes httpChanges) []byte {
	pos, length := httpHost(b)
	if length == 0 {
		return b
	}
	out := bytes.Clone(b)
	name := bytes.LastIndexByte(out[:pos], ':')
	line := bytes.IndexByte(out[pos:], '\r')
	if line < 0 {
		if line = bytes.IndexByte(out[pos:], '\n'); line < 0 {
			line = len(out) - pos
		}
	}
	if changes.hostCase {
		copy(out[name-4:], "hOsT")
	}
	if changes.domainCase {
		for i := pos; i < pos+length; i += 2 {
			if out[i] >= 'a' && out[i] <= 'z' {
				out[i] -= 'a' - 'A'
			}
		}
	}
	if changes.removeSpace {
		spaces := pos - name - 1
		copy(out[name+1:], out[pos:pos+line])
		for i := name + 1 + line; i < name+1+line+spaces; i++ {
			out[i] = '\t'
		}
	}
	return out
}

type tlsExtension struct {
	id   uint16
	data []byte
}

func sniExtension(name string) tlsExtension {
	data := binary.BigEndian.AppendUint16(nil, uint16(len(name)+3))
	data = append(data, 0)
	data = binary.BigEndian.AppendUint16(data, uint16(len(name)))
	return tlsExtension{0, append(data, name...)}
}

func extensionsSize(list []tlsExtension) int {
	size := 0
	for _, extension := range list {
		size += 4 + len(extension.data)
	}
	return size
}

// Dropped one by one when a fake has to be shorter: nothing a filter looks at.
var spareExtensions = []uint16{0x0031, 0x0010, 0x001c, 0x0023, 0x0005, 0x0022, 0x0012, 0x001b, 0xfe0d, 0x0017, 0xff01, 0x000b, 0x002d}

func assembleHello(head []byte, list []tlsExtension, size int) []byte {
	const padding = 0x0015
	length := len(head) + 2 + extensionsSize(list)
	for _, spare := range spareExtensions {
		if size == 0 || length <= size {
			break
		}
		for i, extension := range list {
			if extension.id == spare {
				length -= 4 + len(extension.data)
				list = append(list[:i:i], list[i+1:]...)
				break
			}
		}
	}
	if size >= length+4 {
		list = append(list, tlsExtension{padding, make([]byte, size-length-4)})
	}
	out := bytes.Clone(head)
	out = binary.BigEndian.AppendUint16(out, uint16(extensionsSize(list)))
	for _, extension := range list {
		out = binary.BigEndian.AppendUint16(out, extension.id)
		out = binary.BigEndian.AppendUint16(out, uint16(len(extension.data)))
		out = append(out, extension.data...)
	}
	binary.BigEndian.PutUint16(out[3:], uint16(len(out)-5))
	body := len(out) - 9
	out[6], out[7], out[8] = byte(body>>16), byte(body>>8), byte(body)
	return out
}

// buildHello makes a ClientHello of our own for a name, as long as asked when that is possible.
func buildHello(name string, size int) ([]byte, error) {
	head := []byte{0x16, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3}
	head = append(head, randomBytes(32)...)
	head = append(head, 32)
	head = append(head, randomBytes(32)...)
	ciphers, err := hex.DecodeString("130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035")
	if err != nil {
		return nil, err
	}
	head = binary.BigEndian.AppendUint16(head, uint16(len(ciphers)))
	head = append(head, ciphers...)
	head = append(head, 1, 0)
	share := append([]byte{0, 36, 0, 0x1d, 0, 32}, randomBytes(32)...)
	return assembleHello(head, []tlsExtension{
		sniExtension(name),
		{0x0017, nil},
		{0xff01, []byte{0}},
		{0x000a, []byte{0, 6, 0, 0x1d, 0, 0x17, 0, 0x18}},
		{0x000b, []byte{1, 0}},
		{0x0023, nil},
		{0x0010, []byte("\x00\x0c\x02h2\x08http/1.1")},
		{0x0005, []byte{1, 0, 0, 0, 0}},
		{0x000d, []byte{0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1}},
		{0x0033, share},
		{0x002d, []byte{1, 1}},
		{0x002b, []byte{4, 3, 4, 3, 3}},
	}, size), nil
}

// renameHello puts another server name into a ClientHello and keeps the size asked for, 0 for any.
func renameHello(hello []byte, name string, size int) []byte {
	start, end, ok := helloExtensions(hello)
	if !ok {
		return hello
	}
	var list []tlsExtension
	named := false
	for p := start + 2; p+4 <= end; {
		id, length := binary.BigEndian.Uint16(hello[p:]), int(binary.BigEndian.Uint16(hello[p+2:]))
		if p+4+length > end {
			break
		}
		switch id {
		case 0:
			list, named = append(list, sniExtension(name)), true
		case 0x0015:
		default:
			list = append(list, tlsExtension{id, hello[p+4 : p+4+length]})
		}
		p += 4 + length
	}
	if !named {
		list = append([]tlsExtension{sniExtension(name)}, list...)
	}
	return assembleHello(bytes.Clone(hello[:start]), list, size)
}

// randomizeHello gives the random, the session id and the key shares new values.
func randomizeHello(hello []byte) {
	start, end, ok := helloExtensions(hello)
	if !ok {
		return
	}
	copy(hello[11:43], randomBytes(32))
	copy(hello[44:], randomBytes(int(hello[43])))
	for p := start + 2; p+4 <= end; {
		id, length := binary.BigEndian.Uint16(hello[p:]), int(binary.BigEndian.Uint16(hello[p+2:]))
		if p+4+length > end {
			return
		}
		if id == 0x0033 {
			for g := p + 6; g+4 <= p+4+length; {
				size := int(binary.BigEndian.Uint16(hello[g+2:]))
				if g+4+size > p+4+length {
					return
				}
				copy(hello[g+4:g+4+size], randomBytes(size))
				g += 4 + size
			}
			return
		}
		p += 4 + length
	}
}

// A redirect to another site in answer to a plain request is how providers show their stub page.
func isForeignRedirect(request, response []byte) bool {
	pos, length := httpHost(request)
	if length == 0 || len(response) < 29 || !bytes.HasPrefix(response, []byte("HTTP/1.")) {
		return false
	}
	code := string(response[9:12])
	if code < "300" || code > "308" {
		return false
	}
	at := bytes.Index(bytes.ToLower(response), []byte("\nlocation:"))
	if at < 0 {
		return false
	}
	target := response[at+10:]
	if line := bytes.IndexByte(target, '\n'); line >= 0 {
		target = target[:line]
	}
	location := strings.ToLower(strings.TrimSpace(string(target)))
	_, rest, absolute := strings.Cut(location, "://")
	if !absolute {
		return false
	}
	host, _, _ := strings.Cut(rest, "/")
	host, _, _ = strings.Cut(host, ":")
	labels := strings.Split(strings.ToLower(string(request[pos:pos+length])), ".")
	site := strings.Join(labels[max(0, len(labels)-2):], ".")
	return host != site && !strings.HasSuffix(host, "."+site)
}

// A ServerHello with another session id, or something that is no ServerHello at all, was not sent by the server.
func isForeignHello(request, response []byte) bool {
	if !isTLSHello(request) {
		return false
	}
	if !isTLSServerHello(response) {
		return true
	}
	if len(request) < 76 || len(response) < 76 {
		return false
	}
	size := int(request[43])
	if 44+size > len(request) || 44+size > len(response) || !bytes.Contains(response, []byte{0, 0x2b, 0, 2, 3, 4}) {
		return false
	}
	return response[43] != request[43] || !bytes.Equal(request[44:44+size], response[44:44+size])
}
