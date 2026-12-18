package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/web"
)

type fakeKeys struct{}

func (fakeKeys) JWKS(context.Context) []byte { return []byte(`{"keys":[]}`) }

func serve(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	oidc.New("https://id.example/", fakeKeys{}).Register(mux)
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	req.Header.Set("Origin", "https://app.example")
	web.Middleware(web.Proxies{}, mux).ServeHTTP(rec, req)
	return rec
}

func TestDiscovery(t *testing.T) {
	rec := serve(t, oidc.DiscoveryPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var d oidc.Discovery
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Issuer != "https://id.example" || d.JWKSURI != "https://id.example/oauth2/jwks" {
		t.Fatalf("issuer %q, jwks_uri %q", d.Issuer, d.JWKSURI)
	}
	if len(d.IDTokenSigningAlgValuesSupported) == 0 || d.IDTokenSigningAlgValuesSupported[0] != "ML-DSA-65" {
		t.Fatalf("signing algorithms %v, want ML-DSA-65 first", d.IDTokenSigningAlgValuesSupported)
	}
	publicHeaders(t, rec, "application/json")
}

func TestJWKS(t *testing.T) {
	rec := serve(t, oidc.JWKSPath)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"keys":[]}` {
		t.Fatalf("status %d, body %q", rec.Code, rec.Body)
	}
	publicHeaders(t, rec, "application/jwk-set+json")
}

// Browser-based applications on other origins must be able to read both.
func publicHeaders(t *testing.T, rec *httptest.ResponseRecorder, contentType string) {
	t.Helper()
	for k, want := range map[string]string{
		"Content-Type":                 contentType,
		"Access-Control-Allow-Origin":  "*",
		"Cross-Origin-Resource-Policy": "cross-origin",
		"Cache-Control":                "public, max-age=3600",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
}
