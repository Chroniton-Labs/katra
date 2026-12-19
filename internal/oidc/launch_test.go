package oidc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
)

func (e *env) launch(name string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, oidc.LaunchPath+name, nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	e.h.ServeHTTP(rec, req)
	return rec
}

func TestIntegrationLaunch(t *testing.T) {
	e := newEnv(t)
	launchable := func(uri, launchURL string) func(*directory.ApplicationSpec) {
		return func(s *directory.ApplicationSpec) { s.InitiateLoginURI, s.LaunchURL = uri, launchURL }
	}
	e.app("wiki", launchable("https://wiki.example/login?next=%2Fhome&iss=stale", "https://wiki.example/home"))
	e.app("chat", launchable("https://chat.example/oidc/start", ""))
	e.app("plain", nil)
	e.app("off", func(s *directory.ApplicationSpec) {
		launchable("https://off.example/start", "")(s)
		s.Disabled = true
	})
	e.app("tv", func(s *directory.ApplicationSpec) {
		launchable("https://tv.example/start", "")(s)
		s.Type, s.RedirectURIs, s.GrantTypes = directory.AppDevice, nil, []string{directory.GrantDeviceCode}
	})

	for _, tc := range []struct {
		name string
		want string
	}{
		// Merged into the URI's own query; a stale iss is replaced.
		{"wiki", "https://wiki.example/login?" + url.Values{
			"next": {"/home"}, "iss": {issuer}, "target_link_uri": {"https://wiki.example/home"},
		}.Encode()},
		{"chat", "https://chat.example/oidc/start?" + url.Values{"iss": {issuer}}.Encode()},
	} {
		rec := e.launch(tc.name)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != tc.want {
			t.Fatalf("launch %s: %d %q, want %q", tc.name, rec.Code, rec.Header().Get("Location"), tc.want)
		}
	}

	// No initiate_login_uri, disabled, not signing in through the
	// authorization endpoint, or no such application: a 404 that shows the
	// login app's error page.
	for _, name := range []string{"plain", "off", "tv", "nobody"} {
		rec := e.launch(name)
		body := rec.Body.String()
		if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" ||
			!strings.Contains(body, `url=/login/error?reason=unknown_application"`) ||
			!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("launch %s: %d %q %s", name, rec.Code, rec.Header().Get("Location"), body)
		}
	}
}
