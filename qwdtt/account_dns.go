package main

// DNS помощника TURN (VK Teams, аккаунты VK и MAX) для CSQTT, WDTT Plus и FreeTurn.
//
// Эти режимы запускаются мимо setupGlobalResolver и спрашивали системный DNS. В TUN он
// перехвачен: запрос приходит в ядро не от помощника, а от системной службы (mDNSResponder,
// служба «DNS-клиент»), правило «помощник напрямую» его не узнаёт, и имя ищется через сам
// туннель. Пока туннель жив, это незаметно; после сна или обрыва он ждёт TURN, а TURN ждёт
// DNS. Свой запрос помощник отправляет сам, поэтому ядро выпускает его напрямую.
// Системный DNS остаётся запасным: в сети, где Яндекс закрыт, работает как раньше.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// accountResolver — nil, пока режим не включил свой DNS: тогда действует net.DefaultResolver.
var accountResolver *net.Resolver

func useAccountDNS() {
	chain := newDNSChain("Яндекс", append(buildDNSUpstreams("yandex", nil),
		dnsUpstream{kind: "system", addr: "системный DNS", backup: true}))
	accountResolver = &net.Resolver{
		PreferGo: true, // файл hosts Go читает и так
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return &chainConn{chain: chain, ctx: ctx}, nil
		},
	}
}

func accountDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Resolver: accountResolver}
}

func accountTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = accountDialer(10 * time.Second).DialContext
	return transport
}

// systemDNSExchange отвечает на DNS-запрос тем, что вернул системный резолвер.
func systemDNSExchange(ctx context.Context, query []byte) ([]byte, error) {
	var request dnsmessage.Message
	if err := request.Unpack(query); err != nil {
		return nil, err
	}
	if len(request.Questions) != 1 {
		return nil, errors.New("dns: ожидался один вопрос")
	}
	question := request.Questions[0]
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: request.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: request.Questions,
	}
	network := map[dnsmessage.Type]string{dnsmessage.TypeA: "ip4", dnsmessage.TypeAAAA: "ip6"}[question.Type]
	if network == "" {
		return reply.Pack()
	}
	addresses, err := new(net.Resolver).LookupNetIP(ctx, network, question.Name.String())
	var missing *net.DNSError
	if err != nil && !(errors.As(err, &missing) && missing.IsNotFound) {
		return nil, err
	}
	for _, address := range addresses {
		header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60}
		address = address.Unmap()
		if question.Type == dnsmessage.TypeA && address.Is4() {
			reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: address.As4()}})
		} else if question.Type == dnsmessage.TypeAAAA && address.Is6() {
			reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: address.WithZone("").As16()}})
		}
	}
	return reply.Pack()
}
