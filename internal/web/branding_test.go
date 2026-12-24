package web_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/chroniton-labs/katra/internal/web"
)

func TestAppBranding(t *testing.T) {
	t.Parallel()
	page := func(b web.Branding, err error) (string, string) {
		t.Helper()
		app := web.NewApp("/login/", fstest.MapFS{"index.html": {Data: []byte(`<head><!--KATRA_BRANDING--></head>`)}}, "")
		app.Brand(func(context.Context) (web.Branding, error) { return b, err })
		mux := http.NewServeMux()
		app.Register(mux)
		rec := httptest.NewRecorder()
		web.Middleware(web.Proxies{}, mux).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/login/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%d", rec.Code)
		}
		return rec.Body.String(), rec.Header().Get("Content-Security-Policy")
	}
	body, csp := page(web.Branding{Name: `Ada's "><script>alert(1)</script>`, Logo: "/icons/ab.png", Accent: "#3b4fd8", AccentDark: "#7d8cff"}, nil)
	if strings.Contains(body, "<script") || strings.Count(body, `">`) != strings.Count(body, "<style")+strings.Count(body, "<link")+strings.Count(body, "<meta") {
		t.Errorf("the name escapes its attribute: %s", body)
	}
	m := regexp.MustCompile(`<style nonce="([^"]+)">`).FindStringSubmatch(body)
	if m == nil || !strings.Contains(csp, "'nonce-"+m[1]+"'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("style not under the policy's nonce: %s, %s", body, csp)
	}
	if !strings.Contains(body, "--accent:#3b4fd8;--accent-hover:#3243b7;") || !strings.Contains(body, `<link rel="icon" href="/icons/ab.png">`) {
		t.Errorf("page: %s", body)
	}
	// Signing in goes on when the look can't be read.
	if body, _ := page(web.Branding{}, errors.New("no database")); body != `<head><!--KATRA_BRANDING--></head>` {
		t.Errorf("without branding: %s", body)
	}
}

// A database that doesn't answer must not keep the sign-in page from anyone,
// and the page keeps the look it last had.
func TestAppBrandingStalls(t *testing.T) {
	t.Parallel()
	app := web.NewApp("/login/", fstest.MapFS{"index.html": {Data: []byte(`<head><!--KATRA_BRANDING--></head>`)}}, "")
	stalled := false
	app.Brand(func(ctx context.Context) (web.Branding, error) {
		if stalled {
			<-ctx.Done()
			return web.Branding{}, ctx.Err()
		}
		return web.Branding{Name: "Our home"}, nil
	})
	mux := http.NewServeMux()
	app.Register(mux)
	h := web.Middleware(web.Proxies{}, mux)
	for range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/login/", nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Our home") {
			t.Errorf("stalled %t: %d %s", stalled, rec.Code, rec.Body)
		}
		stalled = true
	}
}
