package clashapi

import (
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-chi/render"
)

// refuseWebsites guards the API while it has no secret: any page open in the user's browser reaches loopback too, and
// could switch servers or read the connections. CORS is not enough, as it covers neither WebSocket nor a site whose
// name is pointed at 127.0.0.1. Programs, and pages served by this computer, are let in as before.
func refuseWebsites(allowedOrigins []string) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := (&url.URL{Host: r.Host}).Hostname()
			local := isLocalhost(host) || net.ParseIP(host) != nil
			if origin := r.Header.Get("Origin"); origin != "" && local && !slices.Contains(allowedOrigins, origin) {
				page, err := url.Parse(origin)
				local = err == nil && page.Host != "" && (page.Host == r.Host || isLocalhost(page.Hostname()))
			}
			if !local {
				render.Status(r, http.StatusForbidden)
				render.JSON(w, r, newError("Set a Clash API secret to use it from websites"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isLocalhost(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}
