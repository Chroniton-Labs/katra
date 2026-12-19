// Package web holds HTTP plumbing shared by Katra's handlers: the client's
// real address behind trusted proxies, security headers and the per-response
// Content-Security-Policy nonce, and cross-origin request protection
// (DESIGN.md section 15).
package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Proxies are the reverse proxies whose forwarding headers are believed.
type Proxies struct{ prefixes []netip.Prefix }

// ParseProxies reads addresses and CIDRs.
func ParseProxies(list []string) (Proxies, error) {
	var p Proxies
	for _, s := range list {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			p.prefixes = append(p.prefixes, pfx.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return Proxies{}, fmt.Errorf("trusted proxy %q is not an address or CIDR", s)
		}
		p.prefixes = append(p.prefixes, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return p, nil
}

func (p Proxies) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, pfx := range p.prefixes {
		if pfx.Contains(a) {
			return true
		}
	}
	return false
}

func remoteAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	return a.Unmap(), err == nil
}

// ClientAddr is the address of the client that made r. When the connection
// comes from a trusted proxy, it is the rightmost X-Forwarded-For entry that
// is not itself a trusted proxy: entries further left were written by the
// client and prove nothing.
func (p Proxies) ClientAddr(r *http.Request) netip.Addr {
	peer, ok := remoteAddr(r)
	if !ok || !p.trusted(peer) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer // a malformed chain: fall back to what is known
		}
		if a = a.Unmap(); !p.trusted(a) {
			return a
		}
	}
	return peer
}

// IsHTTPS reports whether the client reached Katra over HTTPS: directly, or
// through a trusted proxy that says so.
func (p Proxies) IsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peer, ok := remoteAddr(r)
	return ok && p.trusted(peer) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// Client is what Katra knows about the caller of a request.
type Client struct {
	Addr      netip.Addr
	UserAgent string
	HTTPS     bool
	Nonce     string // the Content-Security-Policy nonce for this response
}

type clientKey struct{}

// ClientFrom returns the Client the Middleware stored.
func ClientFrom(ctx context.Context) Client {
	c, _ := ctx.Value(clientKey{}).(Client)
	return c
}

// WithClient stores c in ctx, for tests.
func WithClient(ctx context.Context, c Client) context.Context {
	return context.WithValue(ctx, clientKey{}, c)
}

// NewNonce returns a fresh Content-Security-Policy nonce.
func NewNonce() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawStdEncoding.EncodeToString(b)
}

// HTMLPolicy is the Content-Security-Policy for Katra's own pages: scripts
// and styles only from Katra itself or carrying this response's nonce,
// nothing from anywhere else, never framed.
func HTMLPolicy(nonce string) string {
	return strings.Join([]string{
		"default-src 'none'",
		"script-src 'self' 'nonce-" + nonce + "'",
		"style-src 'self' 'nonce-" + nonce + "'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"manifest-src 'self'",
		"form-action 'self'",
		"base-uri 'none'",
		"frame-ancestors 'none'",
	}, "; ")
}

// apiPolicy is the Content-Security-Policy for everything that is not a page.
const apiPolicy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"

// Middleware sets security headers on every response, records the Client in
// the request context, and rejects cross-origin state-changing requests.
// Handlers that serve HTML replace the Content-Security-Policy with
// HTMLPolicy(ClientFrom(ctx).Nonce).
func Middleware(p Proxies, next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	// An application sends people to the authorization endpoint with a
	// top-level form POST from its own origin (DESIGN.md section 7). It acts
	// on no cookie: it stores the request and redirects to a GET.
	cop.AddInsecureBypassPattern("POST /oauth2/authorize")
	// RP-initiated logout, the same way: the POST reads no cookie, it checks
	// the request and continues as a GET.
	cop.AddInsecureBypassPattern("POST /oauth2/logout")
	// Browser-based applications on any origin call the token and UserInfo
	// endpoints. Neither reads a cookie: the client authenticates itself or
	// presents a bearer token.
	cop.AddInsecureBypassPattern("POST /oauth2/token")
	cop.AddInsecureBypassPattern("POST /oauth2/userinfo")
	// Revocation, likewise: the client authenticates itself.
	cop.AddInsecureBypassPattern("POST /oauth2/revoke")
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		Error(w, http.StatusForbidden, "cross_origin", "Cross-origin requests are not allowed.")
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := Client{Addr: p.ClientAddr(r), UserAgent: r.UserAgent(), HTTPS: p.IsHTTPS(r), Nonce: NewNonce()}
		h := w.Header()
		h.Set("Content-Security-Policy", apiPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "+
			"publickey-credentials-create=(self), publickey-credentials-get=(self)")
		if c.HTTPS {
			// No includeSubDomains: Katra must not decide for its parent domain.
			h.Set("Strict-Transport-Security", "max-age=63072000")
		}
		cop.Handler(next).ServeHTTP(w, r.WithContext(WithClient(r.Context(), c)))
	})
}

// RequireJSON rejects state-changing requests whose body is not JSON. Browsers
// cannot send a cross-origin JSON body without a CORS preflight, which Katra
// never grants, so this backs up the cross-origin check for browsers that
// send neither Sec-Fetch-Site nor Origin.
func RequireJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mt != "application/json" {
				Error(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Requests must be JSON.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
