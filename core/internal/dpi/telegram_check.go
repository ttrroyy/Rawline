package dpi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The apps test a profile by opening a page through it, but sites go past the way for Telegram. This name, which exists
// nowhere, answers only when Telegram itself does.
const telegramCheckHost = "check.telegram.invalid"

// check asks for the first step of a key exchange, which needs no account.
func (t *telegram) check(ctx context.Context, dialer N.Dialer) (net.Conn, error) {
	const dc = 2
	deadline, limited := ctx.Deadline()
	if !limited || time.Until(deadline) > 20*time.Second {
		deadline = time.Now().Add(20 * time.Second)
	}
	conn := t.conn(dialer, nil, M.ParseSocksaddrHostPort(telegramAddress[dc], 443))
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(deadline)
	if err := telegramAnswers(conn, dc); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		for {
			request, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, request.Body)
			if _, err = io.WriteString(server, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"); err != nil {
				return
			}
		}
	}()
	return client, nil
}

func telegramAnswers(conn net.Conn, dc int16) error {
	var init []byte
	// The first bytes must not look like another protocol.
	for {
		init = randomBytes(telegramInit)
		if init[0] != 0xef && !isHTTP(init) && !isTLSHello(init) && binary.LittleEndian.Uint32(init[4:]) != 0 && binary.LittleEndian.Uint32(init) != 0xeeeeeeee && binary.LittleEndian.Uint32(init) != 0xdddddddd {
			break
		}
	}
	keys := slices.Clone(init[8:56])
	block, err := aes.NewCipher(keys[:32])
	if err != nil {
		return err
	}
	out := cipher.NewCTR(block, keys[32:])
	binary.LittleEndian.PutUint32(init[56:], 0xefefefef)
	binary.LittleEndian.PutUint16(init[60:], uint16(dc))
	hidden := make([]byte, telegramInit)
	out.XORKeyStream(hidden, init)
	copy(init[56:], hidden[56:])
	slices.Reverse(keys)
	if block, err = aes.NewCipher(keys[:32]); err != nil {
		return err
	}
	in := cipher.NewCTR(block, keys[32:])

	nonce := randomBytes(16)
	query := make([]byte, 8)
	query = binary.LittleEndian.AppendUint64(query, uint64(time.Now().Unix())<<32)
	query = binary.LittleEndian.AppendUint32(query, 20)
	query = binary.LittleEndian.AppendUint32(query, 0xbe7e8ef1) // req_pq_multi
	query = append(query, nonce...)
	packet := append([]byte{byte(len(query) / 4)}, query...)
	out.XORKeyStream(packet, packet)
	if _, err = conn.Write(append(init, packet...)); err != nil {
		return err
	}
	answer := make([]byte, 45)
	if _, err = io.ReadFull(conn, answer); err != nil {
		return err
	}
	in.XORKeyStream(answer, answer)
	if !bytes.Contains(answer, nonce) {
		return errors.New("Telegram gave a wrong answer")
	}
	return nil
}
