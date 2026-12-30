package psiphon

import (
	"encoding/base64"
	"encoding/json"
	"runtime"
	"strings"
)

const (
	propagationChannelID = "FFFFFFFFFFFFFFFF"
	sponsorID            = "FFFFFFFFFFFFFFFF"
	serverListURL        = "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"
	serverListSigKey     = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH" +
		"5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5" +
		"OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot" +
		"LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6" +
		"/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G" +
		"stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O" +
		"geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8" +
		"u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz" +
		"31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal" +
		"KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
)

var nonInproxyProtocols = []string{
	"SSH",
	"OSSH",
	"TLS-OSSH",
	"UNFRONTED-MEEK-OSSH",
	"UNFRONTED-MEEK-HTTPS-OSSH",
	"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
	"QUIC-OSSH",
	"SHADOWSOCKS-OSSH",
	"FRONTED-MEEK-OSSH",
	"FRONTED-MEEK-CDN-OSSH",
	"FRONTED-MEEK-HTTP-OSSH",
	"FRONTED-MEEK-CDN-HTTP-OSSH",
	"FRONTED-MEEK-QUIC-OSSH",
	"FRONTED-MEEK-CDN-QUIC-OSSH",
}

func clientPlatform() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	case "ios":
		return "iOS"
	case "android":
		return "Android"
	default:
		return "Linux"
	}
}

// BuildConfigJSON constructs the Psiphon JSON config (matching Aether) for a temporary region handover.
// When upstreamProxyURL is supplied, Psiphon routes all of its own traffic through that proxy (e.g. the user's VPN server).
func BuildConfigJSON(region, dataDir string, socksPort int, upstreamProxyURL ...string) ([]byte, error) {
	code := strings.ToUpper(strings.TrimSpace(region))
	cfg := map[string]any{
		"PropagationChannelId":               propagationChannelID,
		"SponsorId":                          sponsorID,
		"ClientPlatform":                     clientPlatform(),
		"ClientVersion":                      "1",
		"RemoteServerListURLs":               []map[string]string{{"URL": base64.StdEncoding.EncodeToString([]byte(serverListURL))}},
		"RemoteServerListSignaturePublicKey": serverListSigKey,
		"DataRootDirectory":                  dataDir,
		"LocalSocksProxyPort":                socksPort,
		"DisableLocalHTTPProxy":              true,
		"DisableTactics":                     false,
		"TunnelPoolSize":                     1,
		"EstablishTunnelTimeoutSeconds":      45,
		"LimitTunnelProtocols":               nonInproxyProtocols,
		"EmitDiagnosticNotices":              false,
	}
	if len(code) == 2 {
		cfg["EgressRegion"] = code
	}
	if len(upstreamProxyURL) > 0 && strings.TrimSpace(upstreamProxyURL[0]) != "" {
		cfg["UpstreamProxyURL"] = strings.TrimSpace(upstreamProxyURL[0])
	}
	return json.Marshal(cfg)
}
