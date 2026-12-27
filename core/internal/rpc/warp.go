package rpc

import (
	"context"
	"net"
	"time"

	"RawlineCore/gen"
	"RawlineCore/internal/amnezia"
	"RawlineCore/internal/warp"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	warpRegisterTimeout     = 10 * time.Second
	warpRegisterHostTimeout = 10 * time.Second
)

func (s *server) WarpRegister(ctx context.Context, in *gen.WarpRegisterRequest) (*gen.WarpRegisterResponse, error) {
	var dial func(context.Context, string, string) (net.Conn, error)
	if via := in.GetVia(); via.GetConfig() != "" {
		env, err := prepareTestEnv(false, via.GetNeedXray(), via.GetXrayConfig(), via.XrayFullConfigs, via.GetConfig(),
			via.OutboundTags, via.GetUseDefaultOutbound(), via.GetXrayOutboundDnsStrategy())
		if err != nil {
			return &gen.WarpRegisterResponse{Error: To(E.Cause(err, "start the server").Error())}, nil
		}
		defer env.close()
		if len(env.tags) == 0 {
			return &gen.WarpRegisterResponse{Error: To("the server has no outbound")}, nil
		}
		outbound, loaded := env.box.Outbound().Outbound(env.tags[0])
		if !loaded {
			return &gen.WarpRegisterResponse{Error: To("outbound not found: " + env.tags[0])}, nil
		}
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return outbound.DialContext(ctx, network, M.ParseSocksaddr(address))
		}
	}
	hosts := warp.HostCount(in.GetApiHosts())
	ctx, cancel := context.WithTimeout(ctx, warpRegisterTimeout+time.Duration(hosts)*warpRegisterHostTimeout)
	defer cancel()
	identity, err := warp.RegisterWithDialer(ctx, in.GetTunnelType(), in.GetProxy(), in.GetApiHosts(), dial, warp.TLSFragmentOptions{
		Fragment:       in.GetTlsFragment(),
		RecordFragment: in.GetTlsRecordFragment(),
		FallbackDelay:  in.GetTlsFragmentFallbackDelay(),
	})
	if err != nil {
		return &gen.WarpRegisterResponse{Error: To(err.Error())}, nil
	}
	reserved := make([]int32, 0, len(identity.Reserved))
	for _, b := range identity.Reserved {
		reserved = append(reserved, int32(b))
	}
	return &gen.WarpRegisterResponse{
		DeviceId:      To(identity.DeviceID),
		Token:         To(identity.Token),
		License:       To(identity.License),
		Ipv4:          To(identity.IPv4),
		Ipv6:          To(identity.IPv6),
		PrivateKey:    To(identity.PrivateKey),
		PeerPublicKey: To(identity.PeerPublicKey),
		Endpoint:      To(identity.Endpoint),
		Reserved:      reserved,
	}, nil
}

func (s *server) GenQuicSignature(ctx context.Context, in *gen.GenQuicSignatureRequest) (*gen.GenQuicSignatureResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, amnezia.QUICSignatureTimeout)
	defer cancel()
	packets, err := amnezia.QUICSignature(ctx, in.GetDomain())
	if err != nil {
		return &gen.GenQuicSignatureResponse{Error: To(err.Error())}, nil
	}
	return &gen.GenQuicSignatureResponse{Packets: packets}, nil
}

func (s *server) GenWgKeyPair(ctx context.Context, _ *gen.EmptyReq) (out *gen.GenWgKeyPairResponse, _ error) {
	var res gen.GenWgKeyPairResponse
	privateKey, err := warp.GeneratePrivateKey()
	if err != nil {
		res.Error = To(err.Error())
		return &res, nil
	}
	res.PrivateKey = To(privateKey.String())
	res.PublicKey = To(privateKey.PublicKey().String())
	return &res, nil
}
