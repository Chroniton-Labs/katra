package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
)

// An administrator's narrowing of an application's scopes applies to grants
// made before it, at refresh, UserInfo and introspection.
func TestIntegrationCurrentScopesApply(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET email = 'ada@example.com' WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	c := e.rp("app", nil)
	body := e.flow(c, e.login(u), "scope", "openid profile email")

	spec := c.app.ApplicationSpec
	spec.Scopes = []string{"openid", "profile"}
	if _, err := e.dir.UpdateApplication(ctx, system, c.app.ID, c.app.Version, spec); err != nil {
		t.Fatal(err)
	}
	rec := e.userinfo(http.MethodGet, "Bearer "+body.AccessToken)
	var info map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil || rec.Code != http.StatusOK || info["email"] != nil || info["name"] != "ada" {
		t.Errorf("userinfo: %d %s", rec.Code, rec.Body)
	}
	if got := e.introspect(c, body.AccessToken); !got.Active || got.Scope != "openid profile" {
		t.Errorf("introspected access token %+v", got)
	}
	if got := e.introspect(c, body.RefreshToken); !got.Active || got.Scope != "openid profile" {
		t.Errorf("introspected refresh token %+v", got)
	}
	status, refreshed := e.refresh(c, body.RefreshToken)
	if status != http.StatusOK || refreshed.Scope != "openid profile" {
		t.Fatalf("refresh: %d %+v", status, refreshed)
	}
	if _, id := e.verified(refreshed.IDToken, "RS256"); id["email"] != nil {
		t.Errorf("ID token still has email: %v", id)
	}
	// Asking for the removed scope is asking for more than the grant has.
	if status, body := e.refresh(c, refreshed.RefreshToken, "scope", "openid email"); status != http.StatusBadRequest || body.Error != "invalid_scope" {
		t.Errorf("removed scope: %d %+v", status, body)
	}

}

// A code is void once the sign-in it came from has ended, offline or not.
func TestIntegrationCodeNeedsLiveSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	cookie := e.login(e.person("ada"))
	c := e.rp("app", nil)
	bound := wantCode(t, e.authorize(authParams(c.app), cookie))
	offline := wantCode(t, e.authorize(authParams(c.app, "scope", "openid offline_access"), cookie))
	if _, err := e.st.Pool().Exec(ctx, `UPDATE sessions SET revoked_time = now()`); err != nil {
		t.Fatal(err)
	}
	invalidGrant(t)(e.redeem(c, bound))
	invalidGrant(t)(e.redeem(c, offline))
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'token.issue' AND details->>'reason' = 'session ended'`); n != 2 {
		t.Errorf("%d refusals audited", n)
	}
	if n := e.count(`SELECT count(*) FROM grants`); n != 0 {
		t.Errorf("%d grants made", n)
	}

}

// Refusals for public clients, which anyone can name, are limited per
// address; confidential clients are not held back by them.
func TestIntegrationPublicClientRefusalThrottle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	spa := e.rp("spa", func(s *directory.ApplicationSpec) { s.Type = directory.AppSPA })
	web := e.rp("web", nil)
	code := wantCode(t, e.authorize(authParams(spa.app), cookie))

	for range oidc.PublicClientRefusals.Max {
		invalidGrant(t)(e.refresh(spa, oidc.RefreshTokenPrefix+"guess"))
	}
	// Locked out now, even with a good code.
	status, body := e.redeem(spa, code)
	if status != http.StatusTooManyRequests || body.Error != "temporarily_unavailable" {
		t.Fatalf("after %d refusals: %d %+v", oidc.PublicClientRefusals.Max, status, body)
	}
	// A confidential client from the same address still works.
	e.flow(web, cookie)
	// Its own refusals do not count against the address.
	status, _, _ = e.tokenAs(web, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"nonsense"}})
	if status != http.StatusBadRequest {
		t.Errorf("confidential refusal: %d", status)
	}

}
