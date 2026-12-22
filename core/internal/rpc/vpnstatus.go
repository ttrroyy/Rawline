package rpc

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"RawlineCore/gen"
	"RawlineCore/internal/boxbox"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

const vpnStateError = adapter.VPNStateError

// sing-openvpn and sing-openconnect ErrAuthenticationFailed, sing-ikev2 ErrClientAuthenticationFailed, sing-sstp
// ErrAuthenticationFailed.
var vpnAuthFailureTexts = []string{"authentication failed", "IKEv2 client authentication failed", "PPP authentication failed"}

// OpenVPN's kinds are rebuilt from its form, which the GUI prompts for in its own way; the rest are openconnect's shapes.
const (
	vpnChallengeKindCredentials = "credentials"
	vpnChallengeKindSecret      = "secret"
	vpnChallengeKindMessage     = "message"
	vpnChallengeKindOpenURL     = "open-url"
	vpnChallengeKindForm        = "form"
	vpnChallengeKindBrowser     = "browser"
)

type vpnEndpoint struct {
	updated  func() <-chan struct{}
	snapshot func() *gen.VPNEndpointStatus
}

func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, prefix.String())
	}
	return out
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.String())
	}
	return out
}

func unixSecondsOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// Whole-segment match: keeps "tls-crypt-v2 client key authentication failed" out.
func vpnErrorIsAuthFailure(text string) bool {
	for _, joined := range strings.Split(text, " | ") {
		for _, segment := range strings.Split(joined, ": ") {
			if slices.Contains(vpnAuthFailureTexts, strings.TrimLeft(segment, "(")) {
				return true
			}
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func vpnChallengeToProto(tag string, protocol string, challenge *adapter.VPNAuthChallenge) *gen.VPNChallenge {
	out := &gen.VPNChallenge{
		EndpointTag: To(tag),
		Id:          To(challenge.ID),
		Kind:        To(""),
		Username:    To(challenge.Username),
		Banner:      To(challenge.Banner),
		Message:     To(challenge.Message),
		Error:       To(challenge.Error),
		Deadline:    To(unixSecondsOrZero(challenge.Deadline)),
	}
	switch {
	case challenge.Browser != nil:
		url := challenge.Browser.URL
		if url == "" && challenge.Browser.Cookies != nil {
			url = challenge.Browser.Cookies.FinalURL
		}
		out.Kind = To(vpnChallengeKindBrowser)
		out.Url = To(url)
	case challenge.OpenURL != "":
		out.Kind = To(vpnChallengeKindOpenURL)
		out.Url = To(challenge.OpenURL)
	case protocol == C.VPNOpenVPN && challenge.Form == nil:
		out.Kind = To(vpnChallengeKindMessage)
	case protocol == C.VPNOpenVPN:
		out.Kind = To(vpnChallengeKindSecret)
		for _, field := range challenge.Form.Fields {
			switch field.SubmissionKey {
			case C.VPNFieldUsername:
				out.Kind = To(vpnChallengeKindCredentials)
				out.Username = To(field.Value)
			case C.VPNFieldSecret:
				out.Echo = To(field.Kind == C.VPNFieldKindText)
				// Never both: a static challenge's prompt comes with credentials, a dynamic one's as the message.
				out.Message = To(firstNonEmpty(out.GetMessage(), field.Label))
			}
		}
	case challenge.Form != nil:
		out.Kind = To(vpnChallengeKindForm)
		out.Fields = make([]*gen.VPNChallengeField, 0, len(challenge.Form.Fields))
		for _, field := range challenge.Form.Fields {
			mapped := &gen.VPNChallengeField{
				SubmissionKey: To(field.SubmissionKey),
				Name:          To(field.Name),
				Label:         To(field.Label),
				Kind:          To(field.Kind),
				Value:         To(field.Value),
			}
			for _, choice := range field.Options {
				mapped.Options = append(mapped.Options, &gen.VPNChallengeChoice{
					Value: To(choice.Value),
					Label: To(choice.Label),
				})
			}
			out.Fields = append(out.Fields, mapped)
		}
	}
	return out
}

func vpnStatusToProto(tag string, status adapter.VPNStatus) *gen.VPNEndpointStatus {
	state := status.State()
	out := &gen.VPNEndpointStatus{
		Tag:   To(tag),
		State: To(state),
		// While connecting, LastError carries the last failed attempt of a protocol that keeps retrying.
		Error:      To(firstNonEmpty(status.Error, status.LastError)),
		Connected:  To(state == adapter.VPNStateConnected),
		AuthFailed: To(state == vpnStateError && vpnErrorIsAuthFailure(status.Error)),
	}
	if info := status.TunnelInfo; info != nil {
		out.Ipv4 = prefixStrings(info.IPv4)
		out.Ipv6 = prefixStrings(info.IPv6)
		out.Dns = addrStrings(info.DNS)
		out.Mtu = To(int32(info.MTU))
		out.ConnectedSince = To(unixSecondsOrZero(info.ConnectedSince))
		out.Server = To(info.Server)
		out.Network = To(firstNonEmpty(info.Network, info.Transport))
		out.Cipher = To(info.Cipher)
		out.Routes = prefixStrings(info.Routes)
		out.ExcludedRoutes = prefixStrings(info.ExcludedRoutes)
		out.SearchDomains = slices.Clone(info.SearchDomains)
	}
	if status.AuthChallenge != nil {
		out.Challenge = vpnChallengeToProto(tag, status.ProtocolName, status.AuthChallenge)
	}
	return out
}

func lookupEndpoint(box *boxbox.Box, tag string) (adapter.Endpoint, error) {
	if box == nil {
		return nil, errInstanceNotRunning
	}
	endpoints := service.FromContext[adapter.EndpointManager](box.Context())
	if endpoints == nil {
		return nil, E.New("nil endpoint manager")
	}
	found, loaded := endpoints.Get(tag)
	if !loaded {
		return nil, E.New("endpoint not found: " + tag)
	}
	return found, nil
}

func resolveVPNEndpoint(box *boxbox.Box, tag string) (*vpnEndpoint, error) {
	found, err := lookupEndpoint(box, tag)
	if err != nil {
		return nil, err
	}
	typed, isVPN := found.(adapter.VPNEndpoint)
	if !isVPN {
		return nil, E.New("endpoint is not a VPN client: " + tag)
	}
	return &vpnEndpoint{
		updated:  typed.StatusUpdated,
		snapshot: func() *gen.VPNEndpointStatus { return vpnStatusToProto(tag, typed.VPNStatus()) },
	}, nil
}

// A challenge parks the endpoint on a human, so it is as terminal for the wait as connected/error.
func vpnStatusSettled(status *gen.VPNEndpointStatus) bool {
	return status.GetConnected() || status.GetState() == vpnStateError || status.GetChallenge() != nil
}

func awaitVPNStatus(ctx context.Context, endpoint *vpnEndpoint, timeout time.Duration) *gen.VPNEndpointStatus {
	if timeout <= 0 {
		return endpoint.snapshot()
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		// Subscribed before the snapshot, so a change in between still wakes us.
		updated := endpoint.updated()
		status := endpoint.snapshot()
		if vpnStatusSettled(status) {
			return status
		}
		select {
		case <-updated:
		case <-deadline.C:
			return status
		case <-ctx.Done():
			return status
		}
	}
}

func vpnEndpointTags(box *boxbox.Box) []string {
	if box == nil {
		return nil
	}
	endpoints := service.FromContext[adapter.EndpointManager](box.Context())
	if endpoints == nil {
		return nil
	}
	var tags []string
	for _, found := range endpoints.Endpoints() {
		if _, isVPN := found.(adapter.VPNEndpoint); isVPN {
			tags = append(tags, found.Tag())
		}
	}
	slices.Sort(tags)
	return tags
}

func collectVPNStatus(ctx context.Context, box *boxbox.Box, tags []string, timeout time.Duration) []*gen.VPNEndpointStatus {
	out := make([]*gen.VPNEndpointStatus, len(tags))
	var wg sync.WaitGroup
	for idx, tag := range tags {
		endpoint, err := resolveVPNEndpoint(box, tag)
		if err != nil {
			out[idx] = &gen.VPNEndpointStatus{Tag: To(tag), Error: To(err.Error()), Connected: To(false)}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[idx] = awaitVPNStatus(ctx, endpoint, timeout)
		}()
	}
	wg.Wait()
	return out
}

func (s *server) QueryVPNStatus(ctx context.Context, in *gen.VPNStatusRequest) (*gen.VPNStatusResponse, error) {
	timeout := time.Duration(in.GetTimeoutMs()) * time.Millisecond
	box := currentBox()
	tags := in.EndpointTags
	if len(tags) == 0 {
		tags = vpnEndpointTags(box)
	}
	return &gen.VPNStatusResponse{
		Results: collectVPNStatus(ctx, box, tags, timeout),
	}, nil
}

func vpnChallengeResult(action string, in *gen.SubmitVPNChallengeRequest, err error) *gen.ErrorResp {
	if err == nil {
		return &gen.ErrorResp{Error: To("")}
	}
	return &gen.ErrorResp{
		Error: To(E.Cause(err, action, " challenge ", in.GetChallengeId(), " on ", in.GetEndpointTag()).Error()),
	}
}

func (s *server) SubmitVPNChallenge(ctx context.Context, in *gen.SubmitVPNChallengeRequest) (*gen.ErrorResp, error) {
	found, err := lookupEndpoint(currentBox(), in.GetEndpointTag())
	if err != nil {
		return &gen.ErrorResp{Error: To(err.Error())}, nil
	}
	endpoint, answers := found.(adapter.VPNAuthEndpoint)
	if !answers {
		return &gen.ErrorResp{Error: To("endpoint raises no sign-in challenges: " + in.GetEndpointTag())}, nil
	}
	challenge := endpoint.VPNStatus().AuthChallenge
	// A browser challenge only accepts a BrowserResult; a form response would answer it with nothing.
	if challenge != nil && challenge.ID == in.GetChallengeId() && challenge.Browser != nil {
		return &gen.ErrorResp{Error: To("browser (SSO) authentication is not supported")}, nil
	}
	values := make(map[string]string, len(in.GetFormValues())+3)
	for key, value := range in.GetFormValues() {
		values[key] = value
	}
	for key, value := range map[string]string{C.VPNFieldUsername: in.GetUsername(), C.VPNFieldPassword: in.GetPassword(), C.VPNFieldSecret: in.GetSecret()} {
		if value != "" {
			values[key] = value
		}
	}
	err = endpoint.CompleteAuthChallenge(in.GetChallengeId(), adapter.VPNAuthResponse{Form: &adapter.VPNAuthFormResponse{Values: values}})
	return vpnChallengeResult("submit", in, err), nil
}

func (s *server) CancelVPNChallenge(ctx context.Context, in *gen.SubmitVPNChallengeRequest) (*gen.ErrorResp, error) {
	found, err := lookupEndpoint(currentBox(), in.GetEndpointTag())
	if err != nil {
		return &gen.ErrorResp{Error: To(err.Error())}, nil
	}
	endpoint, answers := found.(adapter.VPNAuthEndpoint)
	if !answers {
		return &gen.ErrorResp{Error: To("endpoint raises no sign-in challenges: " + in.GetEndpointTag())}, nil
	}
	err = endpoint.CancelAuthChallenge(in.GetChallengeId())
	return vpnChallengeResult("cancel", in, err), nil
}
