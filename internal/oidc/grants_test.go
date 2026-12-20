package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

// requirePQ switches on oidc.require_post_quantum, over the same database.
func (e *env) requirePQ() {
	e.p = oidc.New(oidc.Deps{
		Issuer: issuer, Keys: e.keys, Directory: e.dir, Store: e.st,
		Sessions: session.NewManager(e.st, 7*24*time.Hour, 30*24*time.Hour),
		Audit:    audit.New(storetest.Quiet), Log: storetest.Quiet, Now: func() time.Time { return e.clock },
		RequirePostQuantum: true, Throttle: throttle.New(e.st), Ring: e.ring,
	})
	mux := http.NewServeMux()
	e.p.Register(mux)
	e.h = web.Middleware(web.Proxies{}, mux)
}

// rp is an application with its secret ("" for a public client).
type rp struct {
	app    directory.Application
	secret string
}

// rp makes an application with both grants; web ones get a secret.
func (e *env) rp(name string, mod func(*directory.ApplicationSpec)) rp {
	e.t.Helper()
	app := e.app(name, func(s *directory.ApplicationSpec) {
		s.GrantTypes = []string{directory.GrantAuthorizationCode, directory.GrantRefreshToken}
		s.Scopes = []string{"openid", "profile", "email", "groups", "offline_access"}
		if mod != nil {
			mod(s)
		}
	})
	if app.TokenEndpointAuthMethod != directory.AuthSecretBasic {
		return rp{app: app}
	}
	_, secret, err := e.dir.AddSecret(context.Background(), system, directory.ClientOwner{Application: &app.ID}, "", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return rp{app: app, secret: secret}
}

func (e *env) tokenAs(c rp, form url.Values) (int, tokenResponse, http.Header) {
	e.t.Helper()
	if c.secret == "" {
		form.Set("client_id", c.app.ID.String())
		return e.token(form, "", "")
	}
	return e.token(form, c.app.ID.String(), c.secret)
}

// redeem exchanges a code; kv adds or (with "") removes form fields.
func (e *env) redeem(c rp, code string, kv ...string) (int, tokenResponse) {
	e.t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			form.Del(kv[i])
		} else {
			form.Set(kv[i], kv[i+1])
		}
	}
	status, body, h := e.tokenAs(c, form)
	if status == http.StatusOK && (h.Get("Cache-Control") != "no-store" || h.Get("Pragma") != "no-cache") {
		e.t.Errorf("token response headers %v", h)
	}
	return status, body
}

func (e *env) refresh(c rp, token string, kv ...string) (int, tokenResponse) {
	e.t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	status, body, _ := e.tokenAs(c, form)
	return status, body
}

// login signs a person in with MFA a minute ago, and returns the cookie.
func (e *env) login(u db.User) string {
	return e.signIn(u, session.AssuranceMFA, e.clock.Add(-time.Minute), nil)
}

// flow runs authorization and the code exchange.
func (e *env) flow(c rp, cookie string, extra ...string) tokenResponse {
	e.t.Helper()
	code := wantCode(e.t, e.authorize(authParams(c.app, extra...), cookie))
	status, body := e.redeem(c, code)
	if status != http.StatusOK {
		e.t.Fatalf("redeem: %d %+v", status, body)
	}
	return body
}

func invalidGrant(t *testing.T) func(int, tokenResponse) {
	t.Helper()
	return func(status int, body tokenResponse) {
		t.Helper()
		if status != http.StatusBadRequest || body.Error != "invalid_grant" {
			t.Fatalf("got %d %+v, want invalid_grant", status, body)
		}
	}
}

// verified checks token against the published JWKS and returns its header
// typ and claims.
func (e *env) verified(token string, alg signing.Algorithm) (string, map[string]any) {
	e.t.Helper()
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(e.get(oidc.JWKSPath).Body.Bytes(), &set); err != nil {
		e.t.Fatal(err)
	}
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
	if err != nil {
		e.t.Fatalf("%s token: %v", alg, err)
	}
	h := jws.Signatures[0].Header
	keys := set.Key(h.KeyID)
	if len(keys) != 1 {
		e.t.Fatalf("kid %q not in the JWKS", h.KeyID)
	}
	payload, err := jws.Verify(keys[0])
	if err != nil {
		e.t.Fatalf("signature: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		e.t.Fatal(err)
	}
	typ, _ := h.ExtraHeaders[jose.HeaderType].(string)
	return typ, claims
}

func (e *env) userinfo(method, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, oidc.UserInfoPath, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("Origin", "https://spa.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func wantBearerError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	ch := rec.Header().Get("WWW-Authenticate")
	if rec.Code != status || !strings.HasPrefix(ch, `Bearer realm="katra"`) || (code != "" && !strings.Contains(ch, `error="`+code+`"`)) {
		t.Fatalf("userinfo: %d %q %s, want %d %s", rec.Code, ch, rec.Body, status, code)
	}
}

func TestIntegrationCodeFlowPerAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET email = 'ada@example.com', email_verified = true WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	cookie := e.login(u)
	for _, alg := range signing.Algorithms {
		c := e.rp("app-"+strings.ToLower(string(alg)), func(s *directory.ApplicationSpec) { s.SigningAlgorithm = string(alg) })
		body := e.flow(c, cookie, "scope", "openid profile email")
		if body.TokenType != "Bearer" || body.ExpiresIn != 600 || body.Scope != "openid profile email" ||
			!strings.HasPrefix(body.RefreshToken, oidc.RefreshTokenPrefix) {
			t.Fatalf("%s: response %+v", alg, body)
		}
		cid := c.app.ID.String()
		typ, id := e.verified(body.IDToken, alg)
		if typ != "JWT" || id["iss"] != issuer || id["sub"] != u.ID.String() || id["aud"] != cid || id["nonce"] != "n-1" ||
			id["acr"] != "urn:katra:acr:mfa" || id["name"] != "ada" || id["preferred_username"] != "ada" ||
			id["email"] != "ada@example.com" || id["email_verified"] != true || id["auth_time"] == nil || id["exp"] == nil ||
			id["at_hash"] != nil {
			t.Errorf("%s: id token %s %v", alg, typ, id)
		}
		if amr, _ := id["amr"].([]any); len(amr) != 3 {
			t.Errorf("%s: amr %v", alg, id["amr"])
		}
		typ, at := e.verified(body.AccessToken, alg)
		if typ != "at+jwt" || at["aud"] != cid || at["client_id"] != cid || at["sub"] != u.ID.String() || at["scope"] != body.Scope ||
			at["jti"] == "" || at["acr"] != "urn:katra:acr:mfa" || at["auth_time"] == nil || at["grant_id"] == nil {
			t.Errorf("%s: access token %s %v", alg, typ, at)
		}
		if rec := e.userinfo(http.MethodGet, "Bearer "+body.AccessToken); rec.Code != http.StatusOK {
			t.Errorf("%s: userinfo %d %s", alg, rec.Code, rec.Body)
		}
		// Katra's API takes none of these, whatever the algorithm.
		if _, err := e.p.VerifyAccessToken(ctx, body.AccessToken, oidc.APIAudience); err == nil {
			t.Errorf("%s: the management API accepted an application's token", alg)
		}
	}

	// Without openid there is no ID token; without the refresh_token grant
	// no refresh token.
	plain := e.rp("plain", func(s *directory.ApplicationSpec) {
		s.GrantTypes = []string{directory.GrantAuthorizationCode}
		s.Scopes = []string{"openid", "profile"}
	})
	body := e.flow(plain, cookie, "scope", "profile")
	if body.IDToken != "" || body.RefreshToken != "" || body.AccessToken == "" || body.Scope != "profile" {
		t.Errorf("plain OAuth: %+v", body)
	}

}

func TestIntegrationCodePKCE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	c := e.rp("app", nil)
	code := wantCode(t, e.authorize(authParams(c.app), cookie))
	for name, kv := range map[string][]string{
		"mismatch":  {"code_verifier", strings.Repeat("a", 43)},
		"missing":   {"code_verifier", ""},
		"malformed": {"code_verifier", verifier + "!"},
		"too short": {"code_verifier", verifier[:42]},
	} {
		status, body := e.redeem(c, code, kv...)
		if status != http.StatusBadRequest || body.Error != "invalid_grant" {
			t.Errorf("%s: %d %+v", name, status, body)
		}
	}
	if status, _ := e.redeem(c, code); status != http.StatusOK {
		t.Fatalf("matching verifier: %d", status)
	}

	// A challenge that was sent is held to, even where PKCE is optional.
	lax := e.rp("lax", func(s *directory.ApplicationSpec) { s.RequirePKCE = new(bool) })
	code = wantCode(t, e.authorize(authParams(lax.app), cookie))
	invalidGrant(t)(e.redeem(lax, code, "code_verifier", ""))
	// A verifier for a code without a challenge is refused.
	code = wantCode(t, e.authorize(authParams(lax.app, "code_challenge", "", "code_challenge_method", ""), cookie))
	invalidGrant(t)(e.redeem(lax, code))
	if status, body := e.redeem(lax, code, "code_verifier", ""); status != http.StatusOK {
		t.Fatalf("no PKCE: %d %+v", status, body)
	}

}

func TestIntegrationCodeReuseRevokes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	c := e.rp("app", nil)
	code := wantCode(t, e.authorize(authParams(c.app), cookie))
	status, first := e.redeem(c, code)
	if status != http.StatusOK {
		t.Fatal(status)
	}
	invalidGrant(t)(e.redeem(c, code))
	invalidGrant(t)(e.refresh(c, first.RefreshToken))
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+first.AccessToken), http.StatusUnauthorized, "invalid_token")
	if n := e.count(`SELECT count(*) FROM grants WHERE revoked_time IS NOT NULL`); n != 1 {
		t.Errorf("%d grants revoked", n)
	}

}

func TestIntegrationCodeBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	c, other := e.rp("app", nil), e.rp("other", nil)
	code := wantCode(t, e.authorize(authParams(c.app), cookie))
	// Another client, or another redirect URI, gets nothing, and does not
	// use the code up.
	invalidGrant(t)(e.redeem(other, code))
	invalidGrant(t)(e.redeem(c, code, "redirect_uri", "https://app.example/other"))
	invalidGrant(t)(e.redeem(c, "nonsense"))
	if status, _, _ := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"code_verifier": {verifier}}, c.app.ID.String(), "wrong"); status != http.StatusUnauthorized {
		t.Errorf("wrong secret: %d", status)
	}
	// A confidential client cannot leave its secret out.
	if status, body, _ := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"code_verifier": {verifier}, "client_id": {c.app.ID.String()}}, "", ""); status != http.StatusUnauthorized || body.Error != "invalid_client" {
		t.Errorf("no secret: %d %+v", status, body)
	}
	if status, _ := e.redeem(c, code); status != http.StatusOK {
		t.Fatalf("right client: %d", status)
	}

	// Expiry, on Katra's clock.
	code = wantCode(t, e.authorize(authParams(c.app), cookie))
	e.clock = e.clock.Add(oidc.CodeLifetime)
	invalidGrant(t)(e.redeem(c, code))

}

func TestIntegrationPublicClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	c := e.rp("spa", func(s *directory.ApplicationSpec) { s.Type = directory.AppSPA })
	if c.app.TokenEndpointAuthMethod != directory.AuthNone {
		t.Fatalf("method %s", c.app.TokenEndpointAuthMethod)
	}
	body := e.flow(c, cookie)
	if body.RefreshToken == "" {
		t.Fatal("no refresh token")
	}
	if status, _ := e.refresh(c, body.RefreshToken); status != http.StatusOK {
		t.Errorf("refresh: %d", status)
	}
	code := wantCode(t, e.authorize(authParams(c.app), cookie))
	if status, body, _ := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"code_verifier": {verifier}}, "", ""); status != http.StatusUnauthorized || body.Error != "invalid_client" {
		t.Errorf("no client_id: %d %+v", status, body)
	}

}

func TestIntegrationRefreshRotation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	cookie := e.login(u)
	c := e.rp("app", func(s *directory.ApplicationSpec) { s.RefreshTokenLifetime = time.Hour })
	first := e.flow(c, cookie, "scope", "openid profile offline_access")

	// The lifetime slides with each use.
	e.clock = e.clock.Add(50 * time.Minute)
	status, second := e.refresh(c, first.RefreshToken)
	if status != http.StatusOK || second.RefreshToken == first.RefreshToken || second.IDToken == "" ||
		second.Scope != "openid profile offline_access" {
		t.Fatalf("refresh: %d %+v", status, second)
	}
	e.clock = e.clock.Add(50 * time.Minute)
	status, third := e.refresh(c, second.RefreshToken, "scope", "profile")
	if status != http.StatusOK || third.Scope != "profile" || third.IDToken != "" {
		t.Fatalf("narrowed refresh: %d %+v", status, third)
	}
	if status, body := e.refresh(c, third.RefreshToken, "scope", "openid email"); status != http.StatusBadRequest || body.Error != "invalid_scope" {
		t.Errorf("widening: %d %+v", status, body)
	}
	// Narrowing applied to those tokens only.
	status, fourth := e.refresh(c, third.RefreshToken)
	if status != http.StatusOK || fourth.Scope != "openid profile offline_access" {
		t.Fatalf("refresh after narrowing: %d %+v", status, fourth)
	}
	e.clock = e.clock.Add(time.Hour)
	invalidGrant(t)(e.refresh(c, fourth.RefreshToken))

	// Reusing a rotated token revokes the grant, and with it the newest one.
	// The first sign-in has ended by now on Katra's clock.
	cookie = e.login(u)
	fresh := e.flow(c, cookie, "scope", "openid offline_access")
	_, next := e.refresh(c, fresh.RefreshToken)
	invalidGrant(t)(e.refresh(c, fresh.RefreshToken))
	invalidGrant(t)(e.refresh(c, next.RefreshToken))
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+next.AccessToken), http.StatusUnauthorized, "invalid_token")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke'`); n != 1 {
		t.Errorf("%d revocations audited", n)
	}

	// Another client cannot use it.
	other := e.rp("other", nil)
	live := e.flow(c, cookie)
	invalidGrant(t)(e.refresh(other, live.RefreshToken))

}

func TestIntegrationSessionBoundGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	cookie := e.login(e.person("ada"))
	c := e.rp("app", nil)
	bound := e.flow(c, cookie)
	offline := e.flow(c, cookie, "scope", "openid offline_access")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE sessions SET revoked_time = now()`); err != nil {
		t.Fatal(err)
	}
	invalidGrant(t)(e.refresh(c, bound.RefreshToken))
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+bound.AccessToken), http.StatusUnauthorized, "invalid_token")
	if status, _ := e.refresh(c, offline.RefreshToken); status != http.StatusOK {
		t.Errorf("offline grant: %d", status)
	}

}

func TestIntegrationRefreshRechecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	cookie := e.login(u)
	c := e.rp("app", nil)
	body := e.flow(c, cookie, "scope", "openid offline_access")
	pol, err := e.dir.GetAccessPolicy(ctx, *c.app.AccessPolicyID)
	if err != nil {
		t.Fatal(err)
	}

	// A policy that now needs a passkey: a refresh cannot step up.
	spec := pol.AccessPolicySpec
	spec.Rules = []access.Rule{{Effect: access.Allow, Everyone: true, Assurance: access.Passkey}}
	if pol, err = e.dir.UpdateAccessPolicy(ctx, system, pol.ID, pol.Version, spec); err != nil {
		t.Fatal(err)
	}
	invalidGrant(t)(e.refresh(c, body.RefreshToken))
	spec.Rules = []access.Rule{everyone}
	if pol, err = e.dir.UpdateAccessPolicy(ctx, system, pol.ID, pol.Version, spec); err != nil {
		t.Fatal(err)
	}
	status, body := e.refresh(c, body.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("allowed again: %d", status)
	}

	// The person disabled.
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET status = 'disabled' WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	invalidGrant(t)(e.refresh(c, body.RefreshToken))
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+body.AccessToken), http.StatusUnauthorized, "invalid_token")

}

func TestIntegrationRequirePostQuantum(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	cookie := e.login(e.person("ada"))

	// The policy's flag.
	pq := e.policy("pq", nil, everyone)
	pol, err := e.dir.GetAccessPolicy(ctx, *pq)
	if err != nil {
		t.Fatal(err)
	}
	spec := pol.AccessPolicySpec
	spec.RequirePostQuantum = true
	if _, err := e.dir.UpdateAccessPolicy(ctx, system, pol.ID, pol.Version, spec); err != nil {
		t.Fatal(err)
	}
	classical := e.rp("classical", func(s *directory.ApplicationSpec) { s.AccessPolicyID = pq })
	wantError(t, e.authorize(authParams(classical.app), cookie), "access_denied")
	quantum := e.rp("quantum", func(s *directory.ApplicationSpec) {
		s.AccessPolicyID = pq
		s.SigningAlgorithm = string(signing.MLDSA65)
	})
	e.flow(quantum, cookie)

	// Switched on after a grant: its refresh fails.
	rs := e.rp("rs", nil)
	early := e.flow(rs, cookie)
	rsPolicy, err := e.dir.GetAccessPolicy(ctx, *rs.app.AccessPolicyID)
	if err != nil {
		t.Fatal(err)
	}
	spec = rsPolicy.AccessPolicySpec
	spec.RequirePostQuantum = true
	if _, err := e.dir.UpdateAccessPolicy(ctx, system, rsPolicy.ID, rsPolicy.Version, spec); err != nil {
		t.Fatal(err)
	}
	invalidGrant(t)(e.refresh(rs, early.RefreshToken))

	// The installation's setting.
	es := e.rp("es", func(s *directory.ApplicationSpec) { s.SigningAlgorithm = string(signing.ES256) })
	esTokens := e.flow(es, cookie)
	e.requirePQ()
	wantError(t, e.authorize(authParams(es.app), cookie), "access_denied")
	invalidGrant(t)(e.refresh(es, esTokens.RefreshToken))
	e.flow(quantum, cookie)

	if n := e.count(`SELECT count(*) FROM audit_events WHERE result = 'denied' AND details->>'reason' LIKE '%post-quantum%'
		OR details->>'reason' LIKE 'oidc.require_post_quantum%'`); n != 4 {
		t.Errorf("%d post-quantum refusals audited, want 4", n)
	}

}

func TestIntegrationACRValues(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	cookie := e.login(u)
	c := e.rp("app", nil)

	// Unknown values are ignored.
	body := e.flow(c, cookie, "acr_values", "urn:other:gold urn:katra:acr:platinum")
	if _, id := e.verified(body.IDToken, signing.RS256); id["acr"] != "urn:katra:acr:mfa" {
		t.Errorf("acr %v", id["acr"])
	}
	// Any listed level satisfies the request, so the weakest known one is
	// required: listing every supported level (as the conformance suite does,
	// unreachable hardware included) is no error, and needs no step-up.
	all := authParams(c.app, "acr_values", "urn:katra:acr:hardware urn:katra:acr:passkey urn:katra:acr:mfa")
	code := wantCode(t, e.authorize(all, cookie))
	status, body := e.redeem(c, code)
	if status != http.StatusOK {
		t.Fatal(status)
	}
	if _, id := e.verified(body.IDToken, signing.RS256); id["acr"] != "urn:katra:acr:mfa" {
		t.Errorf("acr %v", id["acr"])
	}

	// A single level is required, and steps up like the policy.
	params := authParams(c.app, "acr_values", "urn:katra:acr:passkey urn:other:gold")
	handle := wantSignIn(t, e.authorize(params, cookie), "login", "passkey")
	e.clock = e.clock.Add(time.Second)
	weak := e.signIn(u, session.AssuranceMFA, e.clock, nil)
	wantError(t, e.visit(http.MethodGet, resumePath(handle), nil, weak), "access_denied")

	handle = wantSignIn(t, e.authorize(params, cookie), "login", "passkey")
	e.clock = e.clock.Add(time.Second)
	strong := e.signIn(u, session.AssurancePasskey, e.clock, nil)
	code = wantCode(t, e.visit(http.MethodGet, resumePath(handle), nil, strong))
	status, body = e.redeem(c, code)
	if status != http.StatusOK {
		t.Fatal(status)
	}
	if _, id := e.verified(body.IDToken, signing.RS256); id["acr"] != "urn:katra:acr:passkey" {
		t.Errorf("acr %v", id["acr"])
	}
	wantError(t, e.authorize(authParams(c.app, "acr_values", "urn:katra:acr:hardware", "prompt", "none"), strong), "interaction_required")

}

func TestIntegrationGroupsClaim(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	group := func(name string) directory.Group {
		g, err := e.dir.CreateGroup(ctx, system, directory.GroupSpec{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	add := func(g directory.Group, m directory.Member) {
		if err := e.dir.AddMember(ctx, system, g.ID, m); err != nil {
			t.Fatal(err)
		}
	}
	staff, eng, secret, unrelated := group("staff"), group("eng"), group("secret"), group("unrelated")
	add(eng, directory.Member{Kind: directory.MemberUser, ID: u.ID})
	add(staff, directory.Member{Kind: directory.MemberGroup, ID: eng.ID})
	add(secret, directory.Member{Kind: directory.MemberUser, ID: u.ID})
	c := e.rp("app", func(s *directory.ApplicationSpec) { s.VisibleGroups = []uuid.UUID{staff.ID, unrelated.ID} })
	body := e.flow(c, e.login(u), "scope", "openid groups")
	_, id := e.verified(body.IDToken, signing.RS256)
	if groups, _ := id["groups"].([]any); len(groups) != 1 || groups[0] != "staff" {
		t.Errorf("groups %v", id["groups"])
	}
	rec := e.userinfo(http.MethodGet, "Bearer "+body.AccessToken)
	var info map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &info)
	if groups, _ := info["groups"].([]any); len(groups) != 1 || groups[0] != "staff" || info["name"] != nil {
		t.Errorf("userinfo %v", info)
	}

}

func TestIntegrationUserInfo(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	cookie := e.login(u)
	c := e.rp("app", nil)
	body := e.flow(c, cookie, "scope", "openid profile email")
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec := e.userinfo(method, "bearer "+body.AccessToken)
		var info map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", method, rec.Code, rec.Body)
		}
		// No email on file: no email claims.
		if info["sub"] != u.ID.String() || info["name"] != "ada" || info["preferred_username"] != "ada" || info["email"] != nil ||
			info["email_verified"] != nil {
			t.Errorf("%s: %v", method, info)
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", method, rec.Header())
		}
	}

	wantBearerError(t, e.userinfo(http.MethodGet, ""), http.StatusUnauthorized, "")
	wantBearerError(t, e.userinfo(http.MethodGet, "Basic "+body.AccessToken), http.StatusBadRequest, "invalid_request")
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer nonsense"), http.StatusUnauthorized, "invalid_token")
	// The query string is not a place for tokens.
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, oidc.UserInfoPath+"?access_token="+body.AccessToken, nil)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	wantBearerError(t, rec, http.StatusUnauthorized, "")

	// A service account's API token is not an application's.
	sa := e.serviceAccount("robot", directory.RoleAuditor)
	_, api, _ := e.token(clientCredentials, sa.ID.String(), e.secret(sa))
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+api.AccessToken), http.StatusUnauthorized, "invalid_token")

	// Without openid.
	plain := e.flow(c, cookie, "scope", "profile")
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+plain.AccessToken), http.StatusForbidden, "insufficient_scope")

	// The application disabled.
	spec := c.app.ApplicationSpec
	spec.Disabled = true
	if _, err := e.dir.UpdateApplication(ctx, system, c.app.ID, c.app.Version, spec); err != nil {
		t.Fatal(err)
	}
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+body.AccessToken), http.StatusUnauthorized, "invalid_token")

	// Expired, on Katra's clock.
	d := e.rp("other", nil)
	other := e.flow(d, cookie)
	e.clock = e.clock.Add(directory.DefaultAccessTokenLifetime + 2*time.Minute)
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+other.AccessToken), http.StatusUnauthorized, "invalid_token")

}

func TestIntegrationTokenCORS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for path, methods := range map[string]string{oidc.TokenPath: "POST", oidc.UserInfoPath: "GET, POST"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodOptions, path, nil)
		req.Header.Set("Origin", "https://spa.example")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		h := rec.Header()
		if rec.Code != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != "*" ||
			h.Get("Access-Control-Allow-Methods") != methods || h.Get("Access-Control-Allow-Headers") != "Authorization, Content-Type" ||
			h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("preflight %s: %d %v", path, rec.Code, h)
		}
	}

	// A cross-origin POST is let through to the token endpoint.
	cookie := e.login(e.person("ada"))
	c := e.rp("spa", func(s *directory.ApplicationSpec) { s.Type = directory.AppSPA })
	code := wantCode(t, e.authorize(authParams(c.app), cookie))
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"code_verifier": {verifier}, "client_id": {c.app.ID.String()}}
	post := func(path string, body string, contentType string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Origin", "https://spa.example")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec
	}
	rec := post(oidc.TokenPath, form.Encode(), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "*" ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("cross-origin token: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	// Errors carry the header too, so the application can read them.
	if rec := post(oidc.TokenPath, "grant_type=nope", "application/x-www-form-urlencoded"); rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("token error: %v", rec.Header())
	}
	if rec := post(oidc.UserInfoPath, "", "application/x-www-form-urlencoded"); rec.Code != http.StatusUnauthorized {
		t.Errorf("cross-origin userinfo POST: %d", rec.Code)
	}
	// Nothing else is exempt.
	if rec := post(oidc.ResumePath, "", "application/x-www-form-urlencoded"); rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin POST elsewhere: %d", rec.Code)
	}

}

func TestIntegrationDiscoveryForCodeFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var d oidc.Discovery
	if err := json.Unmarshal(e.get(oidc.DiscoveryPath).Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.UserInfoEndpoint != issuer+"/oauth2/userinfo" ||
		!slices.Equal(d.GrantTypesSupported, []string{"authorization_code", "refresh_token", "client_credentials",
			"urn:ietf:params:oauth:grant-type:device_code"}) ||
		!slices.Contains(d.TokenEndpointAuthMethodsSupported, "none") || !slices.Contains(d.ClaimsSupported, "groups") ||
		!slices.Equal(d.ACRValuesSupported, []string{"urn:katra:acr:mfa", "urn:katra:acr:passkey", "urn:katra:acr:hardware"}) ||
		len(d.IDTokenSigningAlgValuesSupported) != 4 {
		t.Errorf("discovery %+v", d)
	}

}
