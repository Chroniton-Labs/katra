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
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

// Paths.
const (
	DiscoveryPath = "/.well-known/openid-configuration"
	JWKSPath      = "/oauth2/jwks"
	TokenPath     = "/oauth2/token" //nolint:gosec // a path, not a credential
	UserInfoPath  = "/oauth2/userinfo"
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
	// Sessions finds the browser's sign-in at the authorization endpoint.
	Sessions *session.Manager
	Audit    *audit.Recorder
	Log      *slog.Logger
	Now      func() time.Time // nil: time.Now
	// RequirePostQuantum gives tokens only to applications that sign with
	// ML-DSA-65 (oidc.require_post_quantum).
	RequirePostQuantum bool
	// Throttle limits anonymous authorization requests per address.
	Throttle *throttle.Throttle
	// Ring MACs pending logout requests, which travel in URLs.
	Ring *kek.Ring
	// DisableConsole turns the built-in console client off (console.enabled
	// false): it is then refused like a disabled application.
	DisableConsole bool
}

// Provider serves the protocol endpoints.
type Provider struct {
	issuer   string
	keys     Keys
	dir      *directory.Directory
	st       *store.Store
	sessions *session.Manager
	rec      *audit.Recorder
	log      *slog.Logger
	now      func() time.Time
	pq       bool
	throttle *throttle.Throttle
	ring     *kek.Ring
	console  bool
}

// New returns a Provider.
func New(d Deps) *Provider {
	now := d.Now
	if now == nil {
		now = time.Now
	}
	return &Provider{
		issuer: strings.TrimSuffix(d.Issuer, "/"), keys: d.Keys, dir: d.Directory,
		st: d.Store, sessions: d.Sessions, rec: d.Audit, log: d.Log, now: now, pq: d.RequirePostQuantum,
		throttle: d.Throttle, ring: d.Ring, console: !d.DisableConsole,
	}
}

// application reads an application as the protocol sees it. The built-in
// console gets its redirect URIs, which follow the issuer and are not stored,
// and is disabled when the configuration turns the console off.
func (p *Provider) application(ctx context.Context, id uuid.UUID) (directory.Application, error) {
	app, err := p.dir.GetApplication(ctx, id)
	if err == nil && app.ID == directory.ConsoleID {
		app.RedirectURIs = []string{directory.ConsoleRedirectURI(p.issuer)}
		app.PostLogoutRedirectURIs = []string{directory.ConsolePostLogoutURI(p.issuer)}
		app.Disabled = app.Disabled || !p.console
	}
	return app, err
}

// displayName is what people see app called: the console goes by the
// installation's name.
func (p *Provider) displayName(ctx context.Context, app directory.Application) string {
	if app.ID == directory.ConsoleID {
		if s, err := p.dir.GetSettings(ctx); err == nil {
			return s.InstallationName + " console"
		}
	}
	return app.DisplayName
}

// accessAudience is the audience of the access tokens app gets: the console's
// are for Katra's own API, every other application's for itself.
func accessAudience(appID uuid.UUID) string {
	if appID == directory.ConsoleID {
		return APIAudience
	}
	return appID.String()
}

// Register adds the endpoints to mux.
func (p *Provider) Register(mux interface{ Handle(string, http.Handler) }) {
	mux.Handle("GET "+DiscoveryPath, http.HandlerFunc(p.discovery))
	mux.Handle("GET "+JWKSPath, http.HandlerFunc(p.jwks))
	mux.Handle("POST "+TokenPath, http.HandlerFunc(p.token))
	mux.Handle("OPTIONS "+TokenPath, preflight("POST"))
	mux.Handle("GET "+UserInfoPath, http.HandlerFunc(p.userInfo))
	mux.Handle("POST "+UserInfoPath, http.HandlerFunc(p.userInfo))
	mux.Handle("OPTIONS "+UserInfoPath, preflight("GET, POST"))
	mux.Handle("GET "+AuthorizePath, http.HandlerFunc(p.authorize))
	mux.Handle("POST "+AuthorizePath, http.HandlerFunc(p.authorize))
	mux.Handle("GET "+ResumePath, http.HandlerFunc(p.resume))
	mux.Handle("GET "+LogoutPath, http.HandlerFunc(p.logout))
	mux.Handle("POST "+LogoutPath, http.HandlerFunc(p.logout))
	mux.Handle("GET "+LogoutResumePath, http.HandlerFunc(p.resumeLogout))
	mux.Handle("GET "+LaunchPath+"{name}", http.HandlerFunc(p.launch))
	mux.Handle("POST "+RevocationPath, http.HandlerFunc(p.revoke))
	mux.Handle("OPTIONS "+RevocationPath, preflight("POST"))
	mux.Handle("POST "+IntrospectionPath, http.HandlerFunc(p.introspect))
	mux.Handle("POST "+DeviceAuthorizationPath, http.HandlerFunc(p.deviceAuthorization))
}

// Discovery is the OpenID Provider Metadata document. Fields are added as the
// endpoints they describe exist.
type Discovery struct {
	Issuer                                             string   `json:"issuer"`
	AuthorizationEndpoint                              string   `json:"authorization_endpoint"`
	JWKSURI                                            string   `json:"jwks_uri"`
	TokenEndpoint                                      string   `json:"token_endpoint"`
	UserInfoEndpoint                                   string   `json:"userinfo_endpoint"`
	RevocationEndpoint                                 string   `json:"revocation_endpoint"`
	IntrospectionEndpoint                              string   `json:"introspection_endpoint"`
	DeviceAuthorizationEndpoint                        string   `json:"device_authorization_endpoint"`
	EndSessionEndpoint                                 string   `json:"end_session_endpoint"`
	ScopesSupported                                    []string `json:"scopes_supported"`
	ResponseTypesSupported                             []string `json:"response_types_supported"`
	ResponseModesSupported                             []string `json:"response_modes_supported"`
	GrantTypesSupported                                []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported                      []string `json:"code_challenge_methods_supported"`
	AuthorizationResponseISSParameterSupported         bool     `json:"authorization_response_iss_parameter_supported"`
	RequestParameterSupported                          bool     `json:"request_parameter_supported"`
	RequestURIParameterSupported                       bool     `json:"request_uri_parameter_supported"`
	ClaimsParameterSupported                           bool     `json:"claims_parameter_supported"`
	TokenEndpointAuthMethodsSupported                  []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgValuesSupported         []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	RevocationEndpointAuthMethodsSupported             []string `json:"revocation_endpoint_auth_methods_supported"`
	RevocationEndpointAuthSigningAlgValuesSupported    []string `json:"revocation_endpoint_auth_signing_alg_values_supported"`
	IntrospectionEndpointAuthMethodsSupported          []string `json:"introspection_endpoint_auth_methods_supported"`
	IntrospectionEndpointAuthSigningAlgValuesSupported []string `json:"introspection_endpoint_auth_signing_alg_values_supported"`
	SubjectTypesSupported                              []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported                   []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported                                    []string `json:"claims_supported"`
	ACRValuesSupported                                 []string `json:"acr_values_supported"`
}

// claimsSupported are the claims ID tokens and UserInfo carry.
var claimsSupported = []string{
	"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr",
	"name", "preferred_username", "email", "email_verified", "groups",
}

func acrValues() []string {
	return []string{access.MFA.ACR(), access.Passkey.ACR(), access.Hardware.ACR()}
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
		Issuer:                      p.issuer,
		AuthorizationEndpoint:       p.issuer + AuthorizePath,
		JWKSURI:                     p.issuer + JWKSPath,
		TokenEndpoint:               p.issuer + TokenPath,
		UserInfoEndpoint:            p.issuer + UserInfoPath,
		RevocationEndpoint:          p.issuer + RevocationPath,
		IntrospectionEndpoint:       p.issuer + IntrospectionPath,
		DeviceAuthorizationEndpoint: p.issuer + DeviceAuthorizationPath,
		EndSessionEndpoint:          p.issuer + LogoutPath,
		ScopesSupported:             directory.Scopes,
		ResponseTypesSupported:      []string{"code"},
		ResponseModesSupported:      []string{"query"},
		GrantTypesSupported: []string{directory.GrantAuthorizationCode, directory.GrantRefreshToken, GrantClientCredentials,
			directory.GrantDeviceCode},
		CodeChallengeMethodsSupported:              []string{"S256"},
		AuthorizationResponseISSParameterSupported: true,
		TokenEndpointAuthMethodsSupported:          []string{directory.AuthSecretBasic, directory.AuthPrivateKeyJWT, directory.AuthNone},
		TokenEndpointAuthSigningAlgValuesSupported: algorithmNames(),
		// Revocation authenticates like the token endpoint; introspection
		// is for confidential clients and service accounts only.
		RevocationEndpointAuthMethodsSupported:             []string{directory.AuthSecretBasic, directory.AuthPrivateKeyJWT, directory.AuthNone},
		RevocationEndpointAuthSigningAlgValuesSupported:    algorithmNames(),
		IntrospectionEndpointAuthMethodsSupported:          []string{directory.AuthSecretBasic, directory.AuthPrivateKeyJWT},
		IntrospectionEndpointAuthSigningAlgValuesSupported: algorithmNames(),
		SubjectTypesSupported:                              []string{"public"},
		IDTokenSigningAlgValuesSupported:                   algorithmNames(),
		ClaimsSupported:                                    claimsSupported,
		ACRValuesSupported:                                 acrValues(),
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

// anyOrigin lets browser-based applications on any origin read a response.
// No credentials: these endpoints use no cookies (DESIGN.md section 7).
func anyOrigin(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Expose-Headers", "WWW-Authenticate")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
}

// preflight answers a CORS preflight for an endpoint any origin may call.
func preflight(methods string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		anyOrigin(w)
		h := w.Header()
		h.Set("Access-Control-Allow-Methods", methods)
		h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
	})
}
