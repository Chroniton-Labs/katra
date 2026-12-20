package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientAddr(t *testing.T) {
	t.Parallel()
	p, err := ParseProxies([]string{"10.0.0.0/8", "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, remote, xff, want string
	}{
		{"direct client ignores the header", "198.51.100.9:1234", "1.2.3.4", "198.51.100.9"},
		{"through a trusted proxy", "10.1.2.3:443", "198.51.100.9", "198.51.100.9"},
		{"client-written entries on the left are ignored", "10.1.2.3:443", "6.6.6.6, 198.51.100.9", "198.51.100.9"},
		{"chain of trusted proxies", "10.1.2.3:443", "198.51.100.9, 192.0.2.7, 10.9.9.9", "198.51.100.9"},
		{"malformed chain falls back to the peer", "10.1.2.3:443", "nonsense", "10.1.2.3"},
		{"no header from a proxy", "10.1.2.3:443", "", "10.1.2.3"},
		{"IPv4-mapped IPv6 peer", "[::ffff:10.1.2.3]:443", "198.51.100.9", "198.51.100.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(context.Background(), "GET", "/", nil)
			r.RemoteAddr = tc.remote
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := p.ClientAddr(r).String(); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
	if _, err := ParseProxies([]string{"not-an-ip"}); err == nil {
		t.Fatal("bad proxy accepted")
	}

}

func TestIsHTTPS(t *testing.T) {
	t.Parallel()
	p, _ := ParseProxies([]string{"10.0.0.0/8"})
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/", nil)
	r.RemoteAddr = "198.51.100.9:1"
	r.Header.Set("X-Forwarded-Proto", "https")
	if p.IsHTTPS(r) {
		t.Fatal("believed X-Forwarded-Proto from an untrusted client")
	}
	r.RemoteAddr = "10.0.0.1:1"
	if !p.IsHTTPS(r) {
		t.Fatal("ignored X-Forwarded-Proto from a trusted proxy")
	}

}

func handler() http.Handler {
	var p Proxies
	return Middleware(p, RequireJSON(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ClientFrom(r.Context()).Nonce == "" {
			http.Error(w, "no client", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
}

func TestMiddlewareHeaders(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "GET", "/", nil))
	h := rec.Header()
	for _, k := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Cross-Origin-Opener-Policy", "X-Frame-Options", "Permissions-Policy"} {
		if h.Get(k) == "" {
			t.Errorf("%s not set", k)
		}
	}
	if h.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS sent over plain HTTP")
	}
	if !strings.Contains(HTMLPolicy("abc"), "'nonce-abc'") || strings.Contains(HTMLPolicy("abc"), "unsafe-inline") {
		t.Error("HTML policy wrong")
	}

}

func TestCrossOriginAndJSON(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"same-origin JSON", map[string]string{"Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}, 204},
		{"cross-site JSON", map[string]string{"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"}, 403},
		{"cross-origin by Origin", map[string]string{"Origin": "https://evil.example", "Content-Type": "application/json"}, 403},
		{"form post with no fetch metadata", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 415},
		{"JSON with charset", map[string]string{"Content-Type": "application/json; charset=utf-8"}, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(context.Background(), "POST", "http://katra.test/x", strings.NewReader("{}"))
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			handler().ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
		})
	}

}

func TestDecodeJSON(t *testing.T) {
	t.Parallel()
	var v struct{ A int }
	for body, ok := range map[string]bool{
		`{"A":1}`:                             true,
		`{"A":1,"B":2}`:                       false, // unknown field
		`{"A":1}{"A":2}`:                      false, // two values
		strings.Repeat(" ", MaxBody+1) + "{}": false,
	} {
		rec := httptest.NewRecorder()
		got := DecodeJSON(rec, httptest.NewRequestWithContext(context.Background(), "POST", "/", strings.NewReader(body)), &v)
		if got != ok {
			t.Errorf("body %.20q: ok=%v, want %v (%s)", body, got, ok, rec.Body)
		}
	}

}
