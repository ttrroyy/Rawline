package juicity

import (
	"context"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"testing"
)

func TestLaunchJuicity(t *testing.T) {
	registry := include.OutboundRegistry()
	RegisterOutbound(registry)
	ctx := box.Context(context.Background(), include.InboundRegistry(), registry, include.EndpointRegistry(),
		include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	text := `{"outbounds":[{"type":"juicity","tag":"juice","server":"127.0.0.1","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","password":"test","tls":{"enabled":true,"server_name":"example.org"}}],"route":{"final":"juice"}}`
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	if _, ok := instance.Outbound().Outbound("juice"); !ok {
		t.Fatal("missing Juicity outbound")
	}
}
