package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
)

// postAs sends form to path as client c (Basic for a secret, client_id for a
// public client), from a server: no Origin.
func (e *env) postAs(path string, c rp, form url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	if c.secret == "" {
		form.Set("client_id", c.app.ID.String())
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.secret != "" {
		req.SetBasicAuth(url.QueryEscape(c.app.ID.String()), url.QueryEscape(c.secret))
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *env) revoke(c rp, token string) {
	e.t.Helper()
	rec := e.postAs(oidc.RevocationPath, c, url.Values{"token": {token}})
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
		e.t.Fatalf("revoke: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
}

type introspected struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope"`
	ClientID  string `json:"client_id"`
	Subject   string `json:"sub"`
	Expiry    int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	TokenType string `json:"token_type"`
	Audience  string `json:"aud"`
}

func (e *env) introspect(c rp, token string) introspected {
	e.t.Helper()
	rec := e.postAs(oidc.IntrospectionPath, c, url.Values{"token": {token}, "token_type_hint": {"access_token"}})
	var out introspected
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		e.t.Fatalf("introspect: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Cache-Control") != "no-store" {
		e.t.Errorf("introspect headers %v", rec.Header())
	}
	if !out.Active && rec.Body.String() != "{\"active\":false}\n" {
		e.t.Errorf("an inactive token tells more: %s", rec.Body)
	}
	return out
}

func TestIntegrationDiscoveryRevocationIntrospectionDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var d map[string]any
	if err := json.Unmarshal(e.get(oidc.DiscoveryPath).Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"revocation_endpoint": issuer + "/oauth2/revoke", "introspection_endpoint": issuer + "/oauth2/introspect",
		"device_authorization_endpoint":                            issuer + "/oauth2/device_authorization",
		"revocation_endpoint_auth_methods_supported":               "client_secret_basic private_key_jwt none",
		"introspection_endpoint_auth_methods_supported":            "client_secret_basic private_key_jwt",
		"revocation_endpoint_auth_signing_alg_values_supported":    "ML-DSA-65 RS256 ES256 EdDSA",
		"introspection_endpoint_auth_signing_alg_values_supported": "ML-DSA-65 RS256 ES256 EdDSA",
	} {
		got := d[k]
		if list, ok := got.([]any); ok {
			var s []string
			for _, v := range list {
				s = append(s, v.(string))
			}
			got = strings.Join(s, " ")
		}
		if got != want {
			t.Errorf("%s: %v, want %s", k, got, want)
		}
	}

}

func TestIntegrationRevokeByRefreshToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	c := e.rp("app", nil)
	other := e.rp("other", nil)
	mine, theirs := e.flow(c, cookie), e.flow(other, cookie)

	// Another client's token: 200, and nothing happens to it.
	e.revoke(c, theirs.RefreshToken)
	e.revoke(c, theirs.AccessToken)
	if status, body := e.refresh(other, theirs.RefreshToken); status != http.StatusOK {
		t.Fatalf("other client's refresh after a foreign revocation: %d %+v", status, body)
	}
	// Unknown and garbled tokens: 200.
	e.revoke(c, oidc.RefreshTokenPrefix+"nonsense")
	e.revoke(c, "nonsense")
	e.revoke(c, "a.b.c")

	before := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke'`)
	e.revoke(c, mine.RefreshToken)
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke'`); n != before+1 {
		t.Errorf("grant.revoke events %d, want %d", n, before+1)
	}
	invalidGrant(t)(e.refresh(c, mine.RefreshToken))
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+mine.AccessToken), http.StatusUnauthorized, "invalid_token")
	if got := e.introspect(c, mine.AccessToken); got.Active {
		t.Errorf("revoked access token introspects as %+v", got)
	}
	// Again: still 200, and no second event.
	e.revoke(c, mine.RefreshToken)
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke'`); n != before+1 {
		t.Errorf("revoking twice: %d events", n)
	}

	// The request is checked like a token request.
	if rec := e.postAs(oidc.RevocationPath, c, url.Values{}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_request") {
		t.Errorf("no token: %d %s", rec.Code, rec.Body)
	}
	if rec := e.postAs(oidc.RevocationPath, rp{app: c.app, secret: "wrong"}, url.Values{"token": {theirs.RefreshToken}}); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong secret: %d %s", rec.Code, rec.Body)
	}

}

func TestIntegrationRevokeByAccessToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	// A public client authenticates with its client_id.
	spa := e.rp("spa", func(s *directory.ApplicationSpec) { s.Type = directory.AppSPA })
	tok := e.flow(spa, cookie)
	e.revoke(spa, tok.AccessToken)
	invalidGrant(t)(e.refresh(spa, tok.RefreshToken))
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+tok.AccessToken), http.StatusUnauthorized, "invalid_token")

	// Browser applications on any origin may revoke.
	tok = e.flow(spa, cookie)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, oidc.RevocationPath,
		strings.NewReader(url.Values{"token": {tok.RefreshToken}, "client_id": {spa.app.ID.String()}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://spa.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("cross-origin revoke: %d %v", rec.Code, rec.Header())
	}
	invalidGrant(t)(e.refresh(spa, tok.RefreshToken))

	req = httptest.NewRequestWithContext(context.Background(), http.MethodOptions, oidc.RevocationPath, nil)
	req.Header.Set("Origin", "https://spa.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Methods") != "POST" {
		t.Errorf("revocation preflight: %d %v", rec.Code, rec.Header())
	}

}

func TestIntegrationIntrospection(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	cookie := e.login(u)
	c := e.rp("app", nil)
	other := e.rp("other", nil)
	tok := e.flow(c, cookie, "scope", "openid profile offline_access")
	theirs := e.flow(other, cookie)

	got := e.introspect(c, tok.AccessToken)
	now := e.clock.Unix()
	if !got.Active || got.Scope != "openid profile offline_access" || got.ClientID != c.app.ID.String() || got.Subject != u.ID.String() ||
		got.TokenType != "Bearer" || got.Audience != c.app.ID.String() || got.IssuedAt != now ||
		got.Expiry != now+int64(directory.DefaultAccessTokenLifetime/time.Second) {
		t.Errorf("access token: %+v", got)
	}
	got = e.introspect(c, tok.RefreshToken)
	if !got.Active || got.TokenType != "refresh_token" || got.Subject != u.ID.String() || got.ClientID != c.app.ID.String() ||
		got.Expiry != now+int64(directory.DefaultRefreshTokenLifetime/time.Second) {
		t.Errorf("refresh token: %+v", got)
	}

	// Only about the caller's own tokens.
	for name, token := range map[string]string{
		"other client's access token": theirs.AccessToken, "other client's refresh token": theirs.RefreshToken,
		"garbage": "nonsense", "unknown refresh token": oidc.RefreshTokenPrefix + "nonsense", "ID token": tok.IDToken,
	} {
		if got := e.introspect(c, token); got.Active {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A rotated refresh token is spent.
	if status, _ := e.refresh(c, tok.RefreshToken); status != http.StatusOK {
		t.Fatal("refresh")
	}
	if got := e.introspect(c, tok.RefreshToken); got.Active {
		t.Errorf("used refresh token: %+v", got)
	}
	// Expired, on Katra's clock.
	e.clock = e.clock.Add(directory.DefaultAccessTokenLifetime + 2*time.Minute)
	if got := e.introspect(c, tok.AccessToken); got.Active {
		t.Errorf("expired access token: %+v", got)
	}

	// Public clients cannot introspect.
	spa := e.rp("spa", func(s *directory.ApplicationSpec) { s.Type = directory.AppSPA })
	spaTok := e.flow(spa, e.login(u))
	if rec := e.postAs(oidc.IntrospectionPath, spa, url.Values{"token": {spaTok.AccessToken}}); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "invalid_client") {
		t.Errorf("public client: %d %s", rec.Code, rec.Body)
	}
	// Nor can a browser on another origin.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, oidc.IntrospectionPath,
		strings.NewReader(url.Values{"token": {spaTok.AccessToken}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(c.app.ID.String(), c.secret)
	req.Header.Set("Origin", "https://spa.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin introspection: %d", rec.Code)
	}

	// A service account introspects its own API tokens and nothing else.
	sa := e.serviceAccount("robot", directory.RoleAuditor)
	saClient := rp{app: directory.Application{ID: sa.ID}, secret: e.secret(sa)}
	_, api, _ := e.token(clientCredentials, sa.ID.String(), saClient.secret)
	got = e.introspect(saClient, api.AccessToken)
	if !got.Active || got.Audience != oidc.APIAudience || got.Subject != sa.ID.String() || got.ClientID != sa.ID.String() ||
		got.Scope != oidc.APIAudience {
		t.Errorf("service account token: %+v", got)
	}
	robot2 := e.serviceAccount("robot2", directory.RoleAuditor)
	_, api2, _ := e.token(clientCredentials, robot2.ID.String(), e.secret(robot2))
	for name, token := range map[string]string{"another service account's": api2.AccessToken, "an application's": spaTok.AccessToken} {
		if got := e.introspect(saClient, token); got.Active {
			t.Errorf("%s token: %+v", name, got)
		}
	}
	if got := e.introspect(c, api.AccessToken); got.Active {
		t.Errorf("application introspecting a service account token: %+v", got)
	}

}
