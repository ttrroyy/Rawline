package psiphon

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// startUpstreamProxy exposes carrier as a loopback-only authenticated SOCKS5 proxy
// so Psiphon can route its own bootstrap and tunnel connections through a user's VPN server.
func startUpstreamProxy(ctx context.Context, carrier N.Dialer) (string, func(), error) {
	if carrier == nil {
		return "", func() {}, nil
	}
	userBytes := make([]byte, 8)
	passBytes := make([]byte, 12)
	if _, err := rand.Read(userBytes); err != nil {
		return "", nil, err
	}
	if _, err := rand.Read(passBytes); err != nil {
		return "", nil, err
	}
	user := hex.EncodeToString(userBytes)
	pass := hex.EncodeToString(passBytes)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, E.Cause(err, "listen psiphon upstream socks5")
	}
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return "", nil, err
	}

	proxyCtx, cancel := context.WithCancel(ctx)
	var once sync.Once
	closeFn := func() {
		once.Do(func() {
			cancel()
			_ = ln.Close()
		})
	}

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go serveUpstreamConn(proxyCtx, conn, carrier, user, pass)
		}
	}()

	return "socks5://" + user + ":" + pass + "@127.0.0.1:" + portStr, closeFn, nil
}

func serveUpstreamConn(ctx context.Context, conn net.Conn, carrier N.Dialer, user, pass string) {
	defer conn.Close()

	// SOCKS5 greeting: require username/password (0x02).
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	supportsAuth := false
	for _, m := range methods {
		if m == 0x02 {
			supportsAuth = true
			break
		}
	}
	if !supportsAuth {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
		return
	}

	// RFC 1929 username/password auth.
	var authVer [2]byte
	if _, err := io.ReadFull(conn, authVer[:]); err != nil || authVer[0] != 0x01 {
		return
	}
	uBuf := make([]byte, int(authVer[1]))
	if _, err := io.ReadFull(conn, uBuf); err != nil {
		return
	}
	var pLen [1]byte
	if _, err := io.ReadFull(conn, pLen[:]); err != nil {
		return
	}
	pBuf := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(conn, pBuf); err != nil {
		return
	}
	userOK := subtle.ConstantTimeCompare(uBuf, []byte(user)) == 1
	passOK := subtle.ConstantTimeCompare(pBuf, []byte(pass)) == 1
	if !userOK || !passOK {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return
	}

	// SOCKS5 CONNECT request.
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil {
			return
		}
		domain := make([]byte, int(dLen[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	dest := M.ParseSocksaddrHostPort(host, port)
	if !dest.IsValid() {
		dest = M.ParseSocksaddr(net.JoinHostPort(host, strconv.Itoa(int(port))))
	}

	remote, err := carrier.DialContext(ctx, "tcp", dest)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, remote)
		done <- struct{}{}
	}()
	<-done
}
