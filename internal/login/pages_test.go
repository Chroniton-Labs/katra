package login_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/chroniton-labs/katra/internal/login"
	"github.com/chroniton-labs/katra/internal/web"
)

func TestPages(t *testing.T) {
	t.Parallel()
	dist := fstest.MapFS{
		"index.html":       {Data: []byte(`<script nonce="KATRA_CSP_NONCE" src="/login/assets/app-1.js"></script>`)},
		"assets/app-1.js":  {Data: []byte(`console.log(1)`)},
		"assets/app-1.css": {Data: []byte(`body{}`)},
	}
	mux := http.NewServeMux()
	login.NewPages(dist).Register(mux)
	h := web.Middleware(web.Proxies{}, mux)

	type response struct {
		code   int
		header http.Header
		body   string
	}
	get := func(path string) response {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return response{rec.Code, rec.Header(), rec.Body.String()}
	}

	for _, path := range []string{"/login/", "/login/invite", "/login/account", "/login/anything/else"} {
		res := get(path)
		csp := res.header.Get("Content-Security-Policy")
		m := regexp.MustCompile(`nonce="([^"]+)"`).FindStringSubmatch(res.body)
		if res.code != http.StatusOK || m == nil || m[1] == "KATRA_CSP_NONCE" {
			t.Fatalf("%s: %d %s", path, res.code, res.body)
		}
		if !strings.Contains(csp, "'nonce-"+m[1]+"'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("%s: nonce %s not in CSP %q", path, m[1], csp)
		}
		if res.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: index cacheable", path)
		}
	}
	// A fresh nonce each time.
	first, second := get("/login/"), get("/login/")
	if first.body == second.body {
		t.Fatal("nonce reused")
	}

	res := get("/login/assets/app-1.js")
	if res.code != http.StatusOK || !strings.Contains(res.header.Get("Cache-Control"), "immutable") || !strings.HasPrefix(res.header.Get("Content-Type"), "text/javascript") {
		t.Fatalf("asset: %d %v", res.code, res.header)
	}
	for _, path := range []string{"/login/assets/missing.js", "/login/assets/", "/login/assets/../index.html"} {
		if res := get(path); res.code == http.StatusOK {
			t.Fatalf("%s served", path)
		}
	}
	if res := get("/login/api/nope"); res.code != http.StatusNotFound || !strings.HasPrefix(res.header.Get("Content-Type"), "application/json") {
		t.Fatalf("unknown API path: %d %s", res.code, res.header.Get("Content-Type"))
	}
	if res := get("/"); res.code != http.StatusFound || res.header.Get("Location") != "/login/" {
		t.Fatalf("root: %d %s", res.code, res.header.Get("Location"))
	}

}

func TestPagesNotBuilt(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	login.NewPages(fstest.MapFS{}).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/login/", nil))
	if !strings.Contains(rec.Body.String(), "not built") {
		t.Fatal(rec.Body.String())
	}

}
