package console_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/chroniton-labs/katra/internal/console"
	"github.com/chroniton-labs/katra/internal/login"
	"github.com/chroniton-labs/katra/internal/web"
)

var dist = fstest.MapFS{
	"index.html":        {Data: []byte(`<script type="module" nonce="KATRA_CSP_NONCE" src="/console/assets/main-1.js"></script>`)},
	"assets/main-1.js":  {Data: []byte(`console.log(1)`)},
	"assets/main-1.css": {Data: []byte(`body{}`)},
	"assets/sub/x-2.js": {Data: []byte(`1`)},
	"not-an-asset.txt":  {Data: []byte(`no`)},
}

type response struct {
	code   int
	header http.Header
	body   string
}

// server serves the console as katra does: next to the login app, behind
// the middleware that sets the security headers and the nonce.
func server(t *testing.T, enabled bool) func(path string) response {
	t.Helper()
	mux := http.NewServeMux()
	login.NewPages(fstest.MapFS{"index.html": {Data: []byte(`login`)}}).Register(mux)
	console.NewPages(dist, enabled).Register(mux)
	h := web.Middleware(web.Proxies{}, mux)
	return func(path string) response {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return response{rec.Code, rec.Header(), rec.Body.String()}
	}
}

func TestPages(t *testing.T) {
	t.Parallel()
	get := server(t, true)

	// Every console route gets the app's page, with this response's nonce in
	// both the page and a CSP that allows nothing else.
	for _, path := range []string{"/console/", "/console/apps", "/console/admin/users", "/console/callback?code=c&state=s&iss=x"} {
		res := get(path)
		m := regexp.MustCompile(`nonce="([^"]+)"`).FindStringSubmatch(res.body)
		if res.code != http.StatusOK || m == nil || m[1] == "KATRA_CSP_NONCE" {
			t.Fatalf("%s: %d %s", path, res.code, res.body)
		}
		if got, want := res.header.Get("Content-Security-Policy"), web.HTMLPolicy(m[1]); got != want {
			t.Fatalf("%s: CSP %q, want %q", path, got, want)
		}
		for _, directive := range []string{"connect-src 'self'", "frame-ancestors 'none'", "script-src 'self' 'nonce-" + m[1] + "'"} {
			if !strings.Contains(res.header.Get("Content-Security-Policy"), directive) {
				t.Fatalf("%s: CSP lacks %s", path, directive)
			}
		}
		for k, v := range map[string]string{
			"Cache-Control": "no-store", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
			"Referrer-Policy": "no-referrer", "Content-Type": "text/html; charset=utf-8",
		} {
			if got := res.header.Get(k); got != v {
				t.Fatalf("%s: %s %q, want %q", path, k, got, v)
			}
		}
	}
	if first, second := get("/console/"), get("/console/"); first.body == second.body {
		t.Fatal("nonce reused")
	}
	// The path without its slash is sent to the app.
	if res := get("/console"); res.code != http.StatusTemporaryRedirect || res.header.Get("Location") != "/console/" {
		t.Fatalf("/console: %d %s", res.code, res.header.Get("Location"))
	}

	for _, path := range []string{"/console/assets/main-1.js", "/console/assets/sub/x-2.js"} {
		res := get(path)
		if res.code != http.StatusOK || !strings.Contains(res.header.Get("Cache-Control"), "immutable") ||
			!strings.HasPrefix(res.header.Get("Content-Type"), "text/javascript") ||
			!strings.HasPrefix(res.header.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Fatalf("%s: %d %v", path, res.code, res.header)
		}
	}
	// Missing assets are not found rather than the page, and nothing outside
	// assets/ is served as one.
	for _, path := range []string{"/console/assets/missing.js", "/console/assets/"} {
		if res := get(path); res.code != http.StatusNotFound {
			t.Fatalf("%s: %d", path, res.code)
		}
	}
	for _, path := range []string{"/console/assets/../not-an-asset.txt", "/console/not-an-asset.txt"} {
		if res := get(path); res.body == "no" {
			t.Fatalf("%s served", path)
		}
	}

	// The login app is served as before.
	if res := get("/login/account"); res.code != http.StatusOK || res.body != "login" {
		t.Fatalf("login app: %d %s", res.code, res.body)
	}

}

func TestPagesDisabled(t *testing.T) {
	t.Parallel()
	get := server(t, false)
	for _, path := range []string{"/console/", "/console/apps", "/console/callback?code=c", "/console/assets/main-1.js"} {
		if res := get(path); res.code != http.StatusNotFound || strings.Contains(res.body, "nonce") {
			t.Fatalf("%s with the console off: %d %s", path, res.code, res.body)
		}
	}
	if res := get("/login/"); res.code != http.StatusOK {
		t.Fatalf("login app with the console off: %d", res.code)
	}

}

func TestPagesNotBuilt(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	console.NewPages(fstest.MapFS{}, true).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/console/apps", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "console was not built") {
		t.Fatal(rec.Body.String())
	}

}
