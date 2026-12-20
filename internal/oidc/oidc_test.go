package oidc_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/signing/signingtest"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

const issuer = "https://id.example"

var system = audit.Actor{Type: audit.ActorSystem}

type env struct {
	t     *testing.T
	st    *store.Store
	dir   *directory.Directory
	keys  *signing.Keys
	ring  *kek.Ring
	p     *oidc.Provider
	h     http.Handler
	clock time.Time
	// browser is the authorization binding cookie the test browser holds.
	browser string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st := storetest.Open(t)
	ring := storetest.Ring(t)
	keys := signingtest.New(st, ring)
	if err := keys.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, keys: keys, ring: ring, dir: directory.New(st, audit.New(storetest.Quiet)), clock: time.Now()}
	e.p = oidc.New(oidc.Deps{
		Issuer: issuer + "/", Keys: keys, Directory: e.dir, Store: st,
		Sessions: session.NewManager(st, 7*24*time.Hour, 30*24*time.Hour),
		Audit:    audit.New(storetest.Quiet), Log: storetest.Quiet, Now: func() time.Time { return e.clock },
		Throttle: throttle.New(st), Ring: ring,
	})
	mux := http.NewServeMux()
	e.p.Register(mux)
	e.h = web.Middleware(web.Proxies{}, mux)
	return e
}

func (e *env) get(path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	req.Header.Set("Origin", "https://app.example")
	e.h.ServeHTTP(rec, req)
	return rec
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
}

func (e *env) token(form url.Values, basicUser, basicPass string) (int, tokenResponse, http.Header) {
	e.t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, oidc.TokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		req.SetBasicAuth(url.QueryEscape(basicUser), url.QueryEscape(basicPass))
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var body tokenResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body, rec.Header()
}

// serviceAccount makes a service account holding role ("" for none).
func (e *env) serviceAccount(name, role string) directory.ServiceAccount {
	e.t.Helper()
	ctx := context.Background()
	sa, err := e.dir.CreateServiceAccount(ctx, system, directory.ServiceAccountSpec{Name: name})
	if err != nil {
		e.t.Fatal(err)
	}
	if role != "" {
		if _, err := e.dir.Grant(ctx, system, directory.Member{Kind: directory.MemberServiceAccount, ID: sa.ID}, role); err != nil {
			e.t.Fatal(err)
		}
	}
	return sa
}

func (e *env) secret(sa directory.ServiceAccount) string {
	e.t.Helper()
	_, s, err := e.dir.AddSecret(context.Background(), system, directory.ClientOwner{ServiceAccount: &sa.ID}, "", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

var clientCredentials = url.Values{"grant_type": {"client_credentials"}}

func TestIntegrationDiscoveryAndJWKS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := e.get(oidc.DiscoveryPath)
	var d oidc.Discovery
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Issuer != issuer || d.JWKSURI != issuer+"/oauth2/jwks" || d.TokenEndpoint != issuer+"/oauth2/token" ||
		d.AuthorizationEndpoint != issuer+"/oauth2/authorize" {
		t.Fatalf("discovery %+v", d)
	}
	if !slices.Equal(d.ResponseTypesSupported, []string{"code"}) || !slices.Equal(d.ResponseModesSupported, []string{"query"}) ||
		!slices.Equal(d.CodeChallengeMethodsSupported, []string{"S256"}) || !d.AuthorizationResponseISSParameterSupported ||
		d.RequestParameterSupported || d.RequestURIParameterSupported || d.ClaimsParameterSupported ||
		!slices.Contains(d.ScopesSupported, "openid") {
		t.Fatalf("authorization metadata %+v", d)
	}
	if d.IDTokenSigningAlgValuesSupported[0] != "ML-DSA-65" || d.TokenEndpointAuthSigningAlgValuesSupported[0] != "ML-DSA-65" {
		t.Fatalf("algorithms %v", d.IDTokenSigningAlgValuesSupported)
	}
	publicHeaders(t, rec, "application/json")

	rec = e.get(oidc.JWKSPath)
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil || len(set.Keys) != 2*len(signing.Algorithms) {
		t.Fatalf("jwks: %d keys, %v", len(set.Keys), err)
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

func TestIntegrationClientSecret(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	sa := e.serviceAccount("terraform", directory.RoleAppManager)
	secret := e.secret(sa)

	code, body, h := e.token(clientCredentials, sa.ID.String(), secret)
	if code != http.StatusOK || body.TokenType != "Bearer" || body.ExpiresIn != 600 || body.Scope != oidc.APIAudience {
		t.Fatalf("status %d, %+v", code, body)
	}
	if h.Get("Cache-Control") != "no-store" {
		t.Fatal("token response is cacheable")
	}
	claims, err := e.p.VerifyAccessToken(ctx, body.AccessToken, oidc.APIAudience)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != sa.ID.String() || claims.ClientID != sa.ID.String() || claims.Issuer != issuer {
		t.Fatalf("claims %+v", claims)
	}
	jws, _ := jose.ParseSignedCompact(body.AccessToken, []jose.SignatureAlgorithm{jose.MLDSA65})
	if jws == nil || jws.Signatures[0].Header.Algorithm != "ML-DSA-65" {
		t.Fatal("the API token is not ML-DSA-65 signed")
	}

	// Not for another audience, and not once expired.
	if _, err := e.p.VerifyAccessToken(ctx, body.AccessToken, "something-else"); err == nil {
		t.Fatal("verified for the wrong audience")
	}
	e.clock = e.clock.Add(oidc.ServiceTokenLifetime + 2*time.Minute)
	if _, err := e.p.VerifyAccessToken(ctx, body.AccessToken, oidc.APIAudience); err == nil {
		t.Fatal("verified after expiry")
	}
	e.clock = time.Now()

	// Wrong secret, unknown client, malformed ID: the same answer.
	for name, try := range map[string][2]string{
		"wrong secret":   {sa.ID.String(), directory.SecretPrefix + "nope"},
		"unknown client": {uuid.NewString(), secret},
		"not a uuid":     {"terraform", secret},
	} {
		code, body, h := e.token(clientCredentials, try[0], try[1])
		if code != http.StatusUnauthorized || body.Error != "invalid_client" || h.Get("WWW-Authenticate") == "" {
			t.Fatalf("%s: %d %+v", name, code, body)
		}
	}
	var failures int
	if err := e.st.Pool().QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action = 'client.authenticate' AND result = 'failure'").Scan(&failures); err != nil || failures != 3 {
		t.Fatalf("%d failures audited (%v), want 3", failures, err)
	}

	if _, err := e.dir.UpdateServiceAccount(ctx, system, sa.ID, sa.Version, directory.ServiceAccountSpec{Name: sa.Name, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := e.token(clientCredentials, sa.ID.String(), secret); code != http.StatusUnauthorized {
		t.Fatalf("disabled account: %d", code)
	}

}

func TestIntegrationClientCredentialsRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	noRole := e.serviceAccount("idle", "")
	noRoleSecret := e.secret(noRole)
	sa := e.serviceAccount("ci", directory.RoleAuditor)
	secret := e.secret(sa)

	if code, body, _ := e.token(clientCredentials, noRole.ID.String(), noRoleSecret); code != http.StatusBadRequest || body.Error != "invalid_scope" {
		t.Fatalf("no role: %d %+v", code, body)
	}
	if code, body, _ := e.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}, sa.ID.String(), secret); body.Error != "invalid_scope" {
		t.Fatalf("other scope: %d %+v", code, body)
	}
	if code, body, _ := e.token(url.Values{"grant_type": {"password"}}, sa.ID.String(), secret); body.Error != "unsupported_grant_type" {
		t.Fatalf("other grant: %d %+v", code, body)
	}
	dup := url.Values{"grant_type": {"client_credentials", "client_credentials"}}
	if code, body, _ := e.token(dup, sa.ID.String(), secret); code != http.StatusBadRequest || body.Error != "invalid_request" {
		t.Fatalf("repeated parameter: %d %+v", code, body)
	}

	// Applications do not use client_credentials.
	app, err := e.dir.CreateApplication(ctx, system, directory.ApplicationSpec{
		Name: "wiki", Type: directory.AppWeb, RedirectURIs: []string{"https://wiki.example/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, appSecret, err := e.dir.AddSecret(ctx, system, directory.ClientOwner{Application: &app.ID}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, body, _ := e.token(clientCredentials, app.ID.String(), appSecret); body.Error != "unauthorized_client" {
		t.Fatalf("application: %d %+v", code, body)
	}
	// Nor does one client's secret work for another.
	if code, _, _ := e.token(clientCredentials, sa.ID.String(), appSecret); code != http.StatusUnauthorized {
		t.Fatalf("another client's secret: %d", code)
	}

}

func assertion(t *testing.T, key crypto.Signer, alg jose.SignatureAlgorithm, kid string, claims jwt.Claims) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIntegrationPrivateKeyJWT(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	sa := e.serviceAccount("terraform", directory.RoleAppManager)
	owner := directory.ClientOwner{ServiceAccount: &sa.ID}

	mlKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for alg, pub := range map[string]crypto.PublicKey{"ML-DSA-65": mlKey.Public(), "ES256": ecKey.Public()} {
		raw, _ := json.Marshal(jose.JSONWebKey{Key: pub, Algorithm: alg, KeyID: alg + "-key"})
		if _, err := e.dir.AddPublicKey(ctx, system, owner, raw, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	id := sa.ID.String()
	claims := func(mod func(*jwt.Claims)) jwt.Claims {
		c := jwt.Claims{
			Issuer: id, Subject: id, Audience: jwt.Audience{issuer + oidc.TokenPath},
			Expiry: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)), IssuedAt: jwt.NewNumericDate(time.Now()),
			ID: uuid.NewString(),
		}
		if mod != nil {
			mod(&c)
		}
		return c
	}
	form := func(a string) url.Values {
		return url.Values{
			"grant_type": {"client_credentials"}, "client_assertion": {a},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		}
	}

	// ML-DSA-65 and ES256 both work; the issuer alone is also an accepted audience.
	pq := assertion(t, mlKey, jose.MLDSA65, "ML-DSA-65-key", claims(nil))
	if code, body, _ := e.token(form(pq), "", ""); code != http.StatusOK {
		t.Fatalf("ML-DSA-65 assertion: %d %+v", code, body)
	}
	ec := assertion(t, ecKey, jose.ES256, "", claims(func(c *jwt.Claims) { c.Audience = jwt.Audience{issuer} }))
	if code, body, _ := e.token(form(ec), "", ""); code != http.StatusOK {
		t.Fatalf("ES256 assertion without kid: %d %+v", code, body)
	}

	// Single use.
	if code, _, _ := e.token(form(pq), "", ""); code != http.StatusUnauthorized {
		t.Fatalf("replayed assertion: %d", code)
	}

	stranger, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	for name, a := range map[string]string{
		"unregistered key": assertion(t, stranger, jose.MLDSA65, "ML-DSA-65-key", claims(nil)),
		"wrong audience":   assertion(t, mlKey, jose.MLDSA65, "", claims(func(c *jwt.Claims) { c.Audience = jwt.Audience{"https://other.example"} })),
		"expired":          assertion(t, mlKey, jose.MLDSA65, "", claims(func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(-5 * time.Minute)) })),
		"too long-lived":   assertion(t, mlKey, jose.MLDSA65, "", claims(func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(time.Hour)) })),
		"no jti":           assertion(t, mlKey, jose.MLDSA65, "", claims(func(c *jwt.Claims) { c.ID = "" })),
		"iss is not sub":   assertion(t, mlKey, jose.MLDSA65, "", claims(func(c *jwt.Claims) { c.Issuer = uuid.NewString() })),
		"no exp":           assertion(t, mlKey, jose.MLDSA65, "", claims(func(c *jwt.Claims) { c.Expiry = nil })),
	} {
		if code, body, _ := e.token(form(a), "", ""); code != http.StatusUnauthorized || body.Error != "invalid_client" {
			t.Errorf("%s: %d %+v", name, code, body)
		}
	}

	// Two methods at once is a malformed request.
	both := assertion(t, mlKey, jose.MLDSA65, "", claims(nil))
	if code, body, _ := e.token(form(both), id, "katra_cs_x"); code != http.StatusBadRequest || body.Error != "invalid_request" {
		t.Fatalf("two methods: %d %+v", code, body)
	}

}

func TestIntegrationTokenRequestShape(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, oidc.TokenPath, strings.NewReader(`{"grant_type":"client_credentials"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_request") {
		t.Fatalf("JSON body: %d %s", rec.Code, rec.Body)
	}
	if code, body, _ := e.token(clientCredentials, "", ""); code != http.StatusUnauthorized || body.Error != "invalid_client" {
		t.Fatalf("no authentication: %d %+v", code, body)
	}

}

// A token signed with a classical key is refused for Katra's own API, even
// though the key is Katra's.
func TestIntegrationAPITokensArePostQuantum(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	payload, _ := json.Marshal(oidc.AccessClaims{
		Issuer: issuer, Subject: "x", Audience: jwt.Audience{oidc.APIAudience},
		Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	})
	classical, err := e.keys.Sign(ctx, signing.RS256, "at+jwt", payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.p.VerifyAccessToken(ctx, classical, oidc.APIAudience); err == nil {
		t.Fatal("accepted an RS256 token for the API")
	}
	idToken, _ := e.keys.Sign(ctx, signing.MLDSA65, "JWT", payload)
	if _, err := e.p.VerifyAccessToken(ctx, idToken, oidc.APIAudience); err == nil {
		t.Fatal("accepted a token that is not typed as an access token")
	}

}
