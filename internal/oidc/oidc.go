// Package oidc is Katra's own OpenID Connect and OAuth 2 protocol layer
// (DESIGN.md section 7), on go-jose v4. Endpoints live under /.well-known/ and
// /oauth2/.
package oidc

import (
	"context"
	"net/http"
	"strings"

	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/web"
)

// Paths.
const (
	DiscoveryPath = "/.well-known/openid-configuration"
	JWKSPath      = "/oauth2/jwks"
)

// Keys is what the provider needs from the signing keys.
type Keys interface {
	JWKS(ctx context.Context) []byte
}

// Provider serves the protocol endpoints.
type Provider struct {
	issuer string
	keys   Keys
}

// New returns a Provider for issuer, the public URL with no trailing slash.
func New(issuer string, keys Keys) *Provider {
	return &Provider{issuer: strings.TrimSuffix(issuer, "/"), keys: keys}
}

// Register adds the endpoints to mux.
func (p *Provider) Register(mux interface{ Handle(string, http.Handler) }) {
	mux.Handle("GET "+DiscoveryPath, http.HandlerFunc(p.discovery))
	mux.Handle("GET "+JWKSPath, http.HandlerFunc(p.jwks))
}

// Discovery is the OpenID Provider Metadata document. Fields are added as the
// endpoints they describe exist.
type Discovery struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	algs := make([]string, len(signing.Algorithms))
	for i, a := range signing.Algorithms {
		algs[i] = string(a)
	}
	public(w, "application/json")
	web.WriteJSONBody(w, http.StatusOK, Discovery{
		Issuer:                           p.issuer,
		JWKSURI:                          p.issuer + JWKSPath,
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: algs,
	})
}

func (p *Provider) jwks(w http.ResponseWriter, r *http.Request) {
	public(w, "application/jwk-set+json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(p.keys.JWKS(r.Context()))
}

// public marks a response as a public, cacheable document that any origin may
// read: browser-based applications fetch discovery and the JWKS directly. An
// hour of caching is safe because a next key is published days before it
// signs.
func public(w http.ResponseWriter, contentType string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "public, max-age=3600")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
}
