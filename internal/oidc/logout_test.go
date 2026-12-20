package oidc_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/session"
)

const postLogoutURI = "https://app.example/bye?from=katra"

// logoutApp is an application with both grants and a post-logout redirect URI.
func (e *env) logoutApp(name string) rp {
	return e.rp(name, func(s *directory.ApplicationSpec) { s.PostLogoutRedirectURIs = []string{postLogoutURI} })
}

func (e *env) logout(params url.Values, cookie string) *url.URL {
	e.t.Helper()
	return e.visit(http.MethodGet, oidc.LogoutPath, params, cookie)
}

// wantPostLogout checks u is the registered post-logout URI, its own query
// kept, with state when one is given and nothing else added.
func wantPostLogout(t *testing.T, u *url.URL, state string) {
	t.Helper()
	q := u.Query()
	want := url.Values{"from": {"katra"}}
	if state != "" {
		want.Set("state", state)
	}
	if u.Scheme+"://"+u.Host+u.Path != "https://app.example/bye" || q.Encode() != want.Encode() {
		t.Fatalf("redirect %s: want %s with state %q", u, postLogoutURI, state)
	}
}

// wantConfirm checks u is the login app's confirmation page, and returns the
// request it carries.
func wantConfirm(t *testing.T, u *url.URL) string {
	t.Helper()
	req := u.Query().Get("request")
	if u.Host != "" || u.Path != "/login/logout" || req == "" || u.Query().Has("error") {
		t.Fatalf("redirect %s: want the logout confirmation page", u)
	}
	return req
}

func wantLogoutError(t *testing.T, u *url.URL, reason string) {
	t.Helper()
	if u.Host != "" || u.Path != "/login/logout" || u.Query().Get("error") != reason || u.Query().Has("request") {
		t.Fatalf("redirect %s: want the logout page with error %s", u, reason)
	}
}

func wantSignedOut(t *testing.T, u *url.URL) {
	t.Helper()
	if u.Host != "" || u.Path != "/login/signed-out" || u.RawQuery != "" {
		t.Fatalf("redirect %s: want the signed-out page", u)
	}
}

func (e *env) sessionLive(cookie string) bool {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM sessions WHERE token_hash = $1 AND revoked_time IS NULL`, session.HashToken(cookie)) == 1
}

func TestIntegrationLogoutWithHint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var d oidc.Discovery
	if err := json.Unmarshal(e.get(oidc.DiscoveryPath).Body.Bytes(), &d); err != nil || d.EndSessionEndpoint != issuer+"/oauth2/logout" {
		t.Fatalf("discovery end_session_endpoint %q, %v", d.EndSessionEndpoint, err)
	}
	u := e.person("ada")
	c := e.logoutApp("notes")
	other := e.logoutApp("other")
	cookie := e.login(u)
	online := e.flow(c, cookie)
	offline := e.flow(c, cookie, "scope", "openid offline_access")
	elsewhere := e.flow(other, cookie)
	hint := online.IDToken

	// Errors before anything is decided stay on Katra and end nothing.
	cid := c.app.ID.String()
	for _, tc := range []struct {
		params url.Values
		reason string
	}{
		{url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"https://app.example/other"}}, oidc.ReasonPostLogoutRedirectURI},
		{url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {postLogoutURI + "&foo=bar"}}, oidc.ReasonPostLogoutRedirectURI},
		{url.Values{"post_logout_redirect_uri": {postLogoutURI}, "state": {"s"}}, oidc.ReasonPostLogoutRedirectURI},
		{url.Values{"id_token_hint": {hint}, "client_id": {other.app.ID.String()}}, oidc.ReasonInvalidRequest},
		{url.Values{"client_id": {uuid.NewString()}}, oidc.ReasonUnknownApplication},
		{url.Values{"client_id": {"not-a-client"}}, oidc.ReasonUnknownApplication},
		{url.Values{"state": {strings.Repeat("s", 4097)}}, oidc.ReasonInvalidRequest},
	} {
		wantLogoutError(t, e.logout(tc.params, cookie), tc.reason)
	}
	if !e.sessionLive(cookie) {
		t.Fatal("a refused logout ended the session")
	}

	// A hint whose person is signed in here logs out at once, even long
	// after it expired, and the state comes back.
	e.clock = e.clock.Add(48 * time.Hour)
	wantPostLogout(t, e.logout(url.Values{
		"id_token_hint": {hint}, "client_id": {cid}, "post_logout_redirect_uri": {postLogoutURI}, "state": {"st-9"},
		"ui_locales": {"fr"},
	}, cookie), "st-9")
	if e.sessionLive(cookie) {
		t.Fatal("the session survived the logout")
	}
	// Every grant this sign-in made is revoked, offline ones excepted.
	if n := e.count(`SELECT count(*) FROM grants WHERE revoked_time IS NOT NULL`); n != 2 {
		t.Fatalf("%d grants revoked, want 2", n)
	}
	invalidGrant(t)(e.refresh(c, online.RefreshToken))
	invalidGrant(t)(e.refresh(other, elsewhere.RefreshToken))
	if status, body := e.refresh(c, offline.RefreshToken); status != http.StatusOK {
		t.Fatalf("offline grant after logout: %d %+v", status, body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'session.end' AND actor_id = $1
		AND details->>'application_id' = $2 AND (details->>'grants_revoked')::int = 2`, u.ID, cid); n != 1 {
		t.Fatalf("%d session.end events", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND details->>'reason' = 'signed out'`); n != 2 {
		t.Fatalf("%d grant.revoke events", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE details::text LIKE '%' || $1 || '%'`, hint[len(hint)-40:]); n != 0 {
		t.Fatal("the id_token_hint reached the audit log")
	}

	// Signed out already: nothing to end, straight back, without state when
	// none was sent.
	wantPostLogout(t, e.logout(url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {postLogoutURI}}, cookie), "")
	wantSignedOut(t, e.logout(nil, ""))

}

func TestIntegrationLogoutAsks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	c := e.logoutApp("notes")
	cookie := e.login(u)
	tokens := e.flow(c, cookie)
	cid := c.app.ID.String()

	// Hints that prove nothing about this browser's person: tampered with,
	// alg none, an access token, someone else's.
	parts := strings.Split(tokens.IDToken, ".")
	tampered := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "."
	bob := e.person("bob")
	bobs := e.flow(c, e.login(bob))
	for _, hint := range []string{"", tampered, none, tokens.AccessToken, bobs.IDToken} {
		params := url.Values{"client_id": {cid}, "post_logout_redirect_uri": {postLogoutURI}, "state": {"st-2"}}
		if hint != "" {
			params.Set("id_token_hint", hint)
		}
		wantConfirm(t, e.logout(params, cookie))
	}
	// Without a client to check it against, a post-logout URI is refused.
	wantLogoutError(t, e.logout(url.Values{"id_token_hint": {tampered}, "post_logout_redirect_uri": {postLogoutURI}}, cookie),
		oidc.ReasonPostLogoutRedirectURI)
	if !e.sessionLive(cookie) {
		t.Fatal("logging out without asking")
	}

	// The confirmation page names the application; confirming ends the
	// session, and resuming then returns to the application with state.
	request := wantConfirm(t, e.logout(url.Values{
		"client_id": {cid}, "post_logout_redirect_uri": {postLogoutURI}, "state": {"st-2"},
	}, cookie))
	lr, err := e.p.LogoutRequest(ctx, request)
	if err != nil || lr.Application != "The notes" || lr.ApplicationID == nil || *lr.ApplicationID != c.app.ID {
		t.Fatalf("logout request %+v, %v", lr, err)
	}
	s, err := e.st.Queries().GetLiveSession(ctx, session.HashToken(cookie))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.p.EndSession(ctx, s.Session, audit.Actor{Type: audit.ActorUser, ID: &u.ID}, oidc.Logout(lr.ApplicationID)); err != nil {
		t.Fatal(err)
	}
	wantPostLogout(t, e.visit(http.MethodGet, oidc.LogoutResumePath, url.Values{"request": {request}}, cookie), "st-2")
	invalidGrant(t)(e.refresh(c, tokens.RefreshToken))

	// No parameters: asked, then the signed-out page.
	cookie = e.login(u)
	request = wantConfirm(t, e.logout(nil, cookie))
	if lr, err := e.p.LogoutRequest(ctx, request); err != nil || lr.Application != "" || lr.ApplicationID != nil {
		t.Fatalf("logout request %+v, %v", lr, err)
	}
	wantSignedOut(t, e.visit(http.MethodGet, oidc.LogoutResumePath, url.Values{"request": {request}}, ""))

	// Requests expire, and only Katra's own count.
	e.clock = e.clock.Add(oidc.RequestLifetime + time.Second)
	for _, r := range []string{request, "", "garbage", tokens.IDToken} {
		wantLogoutError(t, e.visit(http.MethodGet, oidc.LogoutResumePath, url.Values{"request": {r}}, cookie), oidc.ReasonRequestExpired)
		if _, err := e.p.LogoutRequest(ctx, r); err != oidc.ErrNoRequest { //nolint:errorlint // returned as is
			t.Fatalf("LogoutRequest(%.10q): %v", r, err)
		}
	}
	if !e.sessionLive(cookie) {
		t.Fatal("an expired request ended the session")
	}

}

// Pending logout requests travel in URLs, so they stay small; only Katra's
// key ring makes them, and only for a while.
func TestIntegrationLogoutRequestToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	c := e.logoutApp("notes")
	cookie := e.login(u)
	tokens := e.flow(c, cookie)

	next := e.visit(http.MethodPost, oidc.LogoutPath, url.Values{
		"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {postLogoutURI}, "state": {"st-4"},
	}, "")
	if n := len(next.String()); n >= 1024 {
		t.Fatalf("the resume URL is %d bytes", n)
	}
	request := next.Query().Get("request")
	parts := strings.SplitN(request, ".", 3)
	if len(parts) != 3 || parts[2] != e.ring.ActiveID() {
		t.Fatalf("request %q: want payload.mac.key-id", request)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	claims["state"] = "evil"
	changed, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	mac[0] ^= 1
	otherPurpose, keyID, err := e.ring.MAC("recovery-code", []byte(parts[0]))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		base64.RawURLEncoding.EncodeToString(changed) + "." + parts[1] + "." + parts[2],
		parts[0] + "." + base64.RawURLEncoding.EncodeToString(mac) + "." + parts[2],
		parts[0] + "." + base64.RawURLEncoding.EncodeToString(otherPurpose) + "." + keyID,
		parts[0] + "." + parts[1] + ".another-key",
		parts[0] + "." + parts[1],
		parts[0],
	} {
		wantLogoutError(t, e.visit(http.MethodGet, oidc.LogoutResumePath, url.Values{"request": {bad}}, cookie), oidc.ReasonRequestExpired)
	}

	// Good for RequestLifetime on Katra's clock, and not a moment longer.
	e.clock = e.clock.Add(oidc.RequestLifetime)
	wantLogoutError(t, e.visit(http.MethodGet, next.String(), nil, cookie), oidc.ReasonRequestExpired)
	if !e.sessionLive(cookie) {
		t.Fatal("a refused request ended the session")
	}
	e.clock = e.clock.Add(-time.Second)
	wantPostLogout(t, e.visit(http.MethodGet, next.String(), nil, cookie), "st-4")

}

// An application POSTs from its own origin: the session cookie does not come
// along (SameSite=Lax), so the request goes on to a GET that brings it.
func TestIntegrationLogoutPost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	c := e.logoutApp("notes")
	cookie := e.login(u)
	tokens := e.flow(c, cookie)

	next := e.visit(http.MethodPost, oidc.LogoutPath, url.Values{
		"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {postLogoutURI}, "state": {"st-3"},
	}, "")
	if next.Host != "" || next.Path != oidc.LogoutResumePath || next.Query().Get("request") == "" {
		t.Fatalf("POST redirected to %s, want the resume path", next)
	}
	if strings.Contains(next.String(), tokens.IDToken) {
		t.Fatal("the id_token_hint is in the address bar")
	}
	if !e.sessionLive(cookie) {
		t.Fatal("the POST acted on its own")
	}
	wantPostLogout(t, e.visit(http.MethodGet, next.String(), nil, cookie), "st-3")
	if e.sessionLive(cookie) {
		t.Fatal("the session survived")
	}

	// Refusals on a POST are the same error pages.
	wantLogoutError(t, e.visit(http.MethodPost, oidc.LogoutPath, url.Values{
		"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {"https://evil.example/"},
	}, ""), oidc.ReasonPostLogoutRedirectURI)
	wantLogoutError(t, e.visit(http.MethodPost, oidc.LogoutPath, url.Values{"state": {"a"}, "client_id": {"x"}}, ""),
		oidc.ReasonUnknownApplication)

	// The application stops using the URI while the person is asked.
	cookie = e.login(u)
	next = e.visit(http.MethodPost, oidc.LogoutPath, url.Values{
		"client_id": {c.app.ID.String()}, "post_logout_redirect_uri": {postLogoutURI},
	}, "")
	request := wantConfirm(t, e.visit(http.MethodGet, next.String(), nil, cookie))
	if _, err := e.dir.UpdateApplication(context.Background(), system, c.app.ID, c.app.Version, func() directory.ApplicationSpec {
		s := c.app.ApplicationSpec
		s.PostLogoutRedirectURIs = nil
		return s
	}()); err != nil {
		t.Fatal(err)
	}
	wantLogoutError(t, e.visit(http.MethodGet, oidc.LogoutResumePath, url.Values{"request": {request}}, cookie),
		oidc.ReasonPostLogoutRedirectURI)

}
