// Package oidc is Katra's own OpenID Connect and OAuth 2 protocol layer
// (DESIGN.md section 7), on go-jose v4. Endpoints live under /.well-known/ and
// /oauth2/.
package oidc

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/web"
)

// Paths.
const (
	DiscoveryPath = "/.well-known/openid-configuration"
	JWKSPath      = "/oauth2/jwks"
	TokenPath     = "/oauth2/token" //nolint:gosec // a path, not a credential
)

// Keys is what the provider needs from the signing keys.
type Keys interface {
	JWKS(ctx context.Context) []byte
	Sign(ctx context.Context, alg signing.Algorithm, typ string, payload []byte) (string, error)
	VerifyHeader(ctx context.Context, compact string, algs ...signing.Algorithm) ([]byte, jose.Header, error)
}

// Deps are the provider's collaborators.
type Deps struct {
	Issuer    string // the public URL, no trailing slash
	Keys      Keys
	Directory *directory.Directory
	Store     *store.Store
	Audit     *audit.Recorder
	Log       *slog.Logger
	Now       func() time.Time // nil: time.Now
}

// Provider serves the protocol endpoints.
type Provider struct {
	issuer string
	keys   Keys
	dir    *directory.Directory
	st     *store.Store
	rec    *audit.Recorder
	log    *slog.Logger
	now    func() time.Time
}

// New returns a Provider.
func New(d Deps) *Provider {
	now := d.Now
	if now == nil {
		now = time.Now
	}
	return &Provider{
		issuer: strings.TrimSuffix(d.Issuer, "/"), keys: d.Keys, dir: d.Directory,
		st: d.Store, rec: d.Audit, log: d.Log, now: now,
	}
}

// Register adds the endpoints to mux.
func (p *Provider) Register(mux interface{ Handle(string, http.Handler) }) {
	mux.Handle("GET "+DiscoveryPath, http.HandlerFunc(p.discovery))
	mux.Handle("GET "+JWKSPath, http.HandlerFunc(p.jwks))
	mux.Handle("POST "+TokenPath, http.HandlerFunc(p.token))
}

// Discovery is the OpenID Provider Metadata document. Fields are added as the
// endpoints they describe exist.
type Discovery struct {
	Issuer                                     string   `json:"issuer"`
	JWKSURI                                    string   `json:"jwks_uri"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	SubjectTypesSupported                      []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported           []string `json:"id_token_signing_alg_values_supported"`
}

func algorithmNames() []string {
	algs := make([]string, len(signing.Algorithms))
	for i, a := range signing.Algorithms {
		algs[i] = string(a)
	}
	return algs
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	public(w, "application/json")
	web.WriteJSONBody(w, http.StatusOK, Discovery{
		Issuer:                            p.issuer,
		JWKSURI:                           p.issuer + JWKSPath,
		TokenEndpoint:                     p.issuer + TokenPath,
		GrantTypesSupported:               []string{GrantClientCredentials},
		TokenEndpointAuthMethodsSupported: []string{directory.AuthSecretBasic, directory.AuthPrivateKeyJWT},
		TokenEndpointAuthSigningAlgValuesSupported: algorithmNames(),
		SubjectTypesSupported:                      []string{"public"},
		IDTokenSigningAlgValuesSupported:           algorithmNames(),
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
