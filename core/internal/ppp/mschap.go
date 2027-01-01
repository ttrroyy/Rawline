// Package ppp runs the VPN protocols that carry PPP themselves: PPTP and L2TP without IPsec.
package ppp

import (
	"crypto/des"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

func ntHash(password string) []byte {
	digest := md4.New()
	for _, unit := range utf16.Encode([]rune(password)) {
		digest.Write([]byte{byte(unit), byte(unit >> 8)})
	}
	return digest.Sum(nil)
}

func sum(parts ...[]byte) []byte {
	digest := sha1.New()
	for _, part := range parts {
		digest.Write(part)
	}
	return digest.Sum(nil)
}

// challengeHash is RFC 2759 8.2: the name goes in without its Windows domain.
func challengeHash(peer, authenticator []byte, username string) []byte {
	return sum(peer, authenticator, []byte(username[strings.LastIndexByte(username, '\\')+1:]))[:8]
}

func ntResponse(authenticator, peer []byte, username, password string) []byte {
	key := append(ntHash(password), 0, 0, 0, 0, 0)
	challenge := challengeHash(peer, authenticator, username)
	response := make([]byte, 24)
	for i := 0; i < 3; i++ {
		// Seven bytes of key spread over eight, the low bit of each being parity that DES ignores.
		bits := uint64(0)
		for _, b := range key[i*7 : i*7+7] {
			bits = bits<<8 | uint64(b)
		}
		var spread [8]byte
		for j := range spread {
			spread[j] = byte(bits>>(49-7*j)) << 1
		}
		block, _ := des.NewCipher(spread[:])
		block.Encrypt(response[i*8:], challenge)
	}
	return response
}

// authenticatorResponse is what a server that knows the password answers, RFC 2759 8.7.
func authenticatorResponse(authenticator, peer, response []byte, username, password string) string {
	hashHash := md4.New()
	hashHash.Write(ntHash(password))
	digest := sum(hashHash.Sum(nil), response, []byte("Magic server to client signing constant"))
	digest = sum(digest, challengeHash(peer, authenticator, username), []byte("Pad to make it do more than one iteration"))
	return "S=" + strings.ToUpper(hex.EncodeToString(digest))
}

func checkAuthenticator(message, want string) bool {
	got, _, _ := strings.Cut(message, " ")
	return subtle.ConstantTimeCompare([]byte(strings.ToUpper(got)), []byte(want)) == 1
}

var (
	pad1 = make([]byte, 40)
	pad2 = []byte(strings.Repeat("\xf2", 40))
)

// mppeKeys are the 128-bit start keys of both directions of RFC 3079: client to server, server to client.
func mppeKeys(password string, response []byte) (up, down []byte) {
	hashHash := md4.New()
	hashHash.Write(ntHash(password))
	master := sum(hashHash.Sum(nil), response, []byte("This is the MPPE Master Key"))[:16]
	start := func(text string) []byte { return sum(master, pad1, []byte(text), pad2)[:16] }
	return start("On the client side, this is the send key; on the server side, it is the receive key."),
		start("On the client side, this is the receive key; on the server side, it is the send key.")
}

const (
	mppeCounts    = 4096
	mppeEncrypted = 0x1000
	mppeFlushed   = 0x8000
	// How far behind a packet may come and still be read.
	mppeLate = 256
)

// mppe is one direction of stateless 128-bit MPPE, RFC 3078: every packet has a key of its own.
type mppe struct {
	start, session []byte
	count          uint16
	late           map[uint16][]byte
}

func newMPPE(start []byte) *mppe {
	return &mppe{start: start, session: sum(start, pad1, start, pad2)[:16], count: mppeCounts - 1, late: make(map[uint16][]byte)}
}

func (m *mppe) next() {
	digest := sum(m.start, pad1, m.session, pad2)[:16]
	stream, _ := rc4.NewCipher(digest)
	m.session = make([]byte, 16)
	stream.XORKeyStream(m.session, digest)
	m.count = (m.count + 1) % mppeCounts
}

// seal encrypts a protocol number and its data into the body of an MPPE frame.
func (m *mppe) seal(protocol uint16, data []byte) []byte {
	m.next()
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(out, mppeFlushed|mppeEncrypted|m.count)
	binary.BigEndian.PutUint16(out[2:], protocol)
	copy(out[4:], data)
	stream, _ := rc4.NewCipher(m.session)
	stream.XORKeyStream(out[2:], out[2:])
	return out
}

var errMPPE = errors.New("ppp: unreadable MPPE packet")

func (m *mppe) open(body []byte) ([]byte, error) {
	if len(body) < 4 {
		return nil, errMPPE
	}
	header := binary.BigEndian.Uint16(body)
	count := header % mppeCounts
	if header&mppeEncrypted == 0 {
		return nil, errMPPE
	}
	key := m.session
	if ahead := (count - m.count) % mppeCounts; ahead == 0 || ahead > mppeCounts/2 {
		late, found := m.late[count]
		if !found {
			return nil, errMPPE
		}
		delete(m.late, count)
		key = late
	} else {
		for m.count != count {
			m.next()
			if m.count != count {
				m.late[m.count] = m.session
			}
			delete(m.late, (m.count-mppeLate)%mppeCounts)
		}
		key = m.session
	}
	stream, _ := rc4.NewCipher(key)
	out := make([]byte, len(body)-2)
	stream.XORKeyStream(out, body[2:])
	return out, nil
}
