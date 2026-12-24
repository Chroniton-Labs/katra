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

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

const consoleRedirect = issuer + directory.ConsoleCallbackPath

// withAPI serves the management API next to the protocol endpoints, on
// Katra's clock, with the console on or off.
func (e *env) withAPI(consoleEnabled bool) {
	rec := audit.New(storetest.Quiet)
	e.p = oidc.New(oidc.Deps{
		Issuer: issuer, Keys: e.keys, Directory: e.dir, Store: e.st,
		Sessions: session.NewManager(e.st, 7*24*time.Hour, 30*24*time.Hour),
		Audit:    rec, Log: storetest.Quiet, Now: func() time.Time { return e.clock },
		Throttle: throttle.New(e.st), Ring: e.ring, DisableConsole: !consoleEnabled,
	})
	mux := http.NewServeMux()
	e.p.Register(mux)
	public, _ := url.Parse(issuer)
	passkeys, err := passkey.New(public.Hostname(), "Katra", public, e.ring)
	if err != nil {
		e.t.Fatal(err)
	}
	api.New(api.Deps{
		Dir: e.dir, Tokens: e.p, Revoker: e.p, Store: e.st, Audit: rec, Log: storetest.Quiet,
		PublicURL: public, Now: func() time.Time { return e.clock }, Passkeys: passkeys, Ring: e.ring,
	}).Register(mux)
	e.h = web.Middleware(web.Proxies{}, mux)
}

func consoleParams(kv ...string) url.Values {
	v := url.Values{
		"response_type": {"code"}, "client_id": {directory.ConsoleID.String()}, "redirect_uri": {consoleRedirect},
		"scope": {oidc.APIAudience}, "state": {"st-1"},
		"code_challenge": {challengeOf(verifier)}, "code_challenge_method": {"S256"},
	}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// atConsole checks u is the console's callback and returns its query.
func atConsole(t *testing.T, u *url.URL) url.Values {
	t.Helper()
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != consoleRedirect || q.Get("iss") != issuer || q.Get("state") != "st-1" {
		t.Fatalf("redirect %s: want the console callback", u)
	}
	return q
}

// consoleSignIn runs the console's code flow for the browser holding cookie.
func (e *env) consoleSignIn(cookie string, kv ...string) tokenResponse {
	e.t.Helper()
	q := atConsole(e.t, e.authorize(consoleParams(kv...), cookie))
	if q.Get("code") == "" {
		e.t.Fatalf("no code: %v", q)
	}
	status, body, _ := e.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {consoleRedirect},
		"code_verifier": {verifier}, "client_id": {directory.ConsoleID.String()},
	}, "", "")
	if status != http.StatusOK {
		e.t.Fatalf("redeem: %d %+v", status, body)
	}
	return body
}

// call makes a management API request and returns its status and body.
func (e *env) call(method, path, token, body string) (int, map[string]any) {
	e.t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, api.BasePath+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	switch method {
	case http.MethodPatch:
		req.Header.Set("Content-Type", "application/merge-patch+json")
		req.Header.Set("If-Match", "*")
	case http.MethodPut, http.MethodDelete:
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", "*")
	case http.MethodPost:
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (e *env) wantCall(method, path, token, body string, status int, problem string) map[string]any {
	e.t.Helper()
	got, out := e.call(method, path, token, body)
	if got != status || (problem != "" && out["type"] != "urn:katra:problem:"+problem) {
		e.t.Fatalf("%s %s: %d %v, want %d %s", method, path, got, out, status, problem)
	}
	return out
}

func (e *env) serviceToken(sa directory.ServiceAccount) string {
	e.t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {oidc.APIAudience}}
	status, body, _ := e.token(form, sa.ID.String(), e.secret(sa))
	if status != http.StatusOK {
		e.t.Fatalf("service token: %d %+v", status, body)
	}
	return body.AccessToken
}

func TestIntegrationConsoleSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	u := e.person("ada")
	cookie := e.signIn(u, session.AssurancePasskey, e.clock.Add(-time.Minute), nil)

	tok := e.consoleSignIn(cookie)
	if tok.IDToken != "" || tok.RefreshToken == "" || tok.Scope != oidc.APIAudience || tok.ExpiresIn != 600 {
		t.Fatalf("console tokens: id %t refresh %t scope %q expires %d", tok.IDToken != "", tok.RefreshToken != "", tok.Scope, tok.ExpiresIn)
	}
	typ, claims := e.verified(tok.AccessToken, signing.MLDSA65)
	if typ != "at+jwt" || claims["aud"] != oidc.APIAudience || claims["scope"] != oidc.APIAudience ||
		claims["sub"] != u.ID.String() || claims["client_id"] != directory.ConsoleID.String() {
		t.Fatalf("access token %s %v", typ, claims)
	}

	// The refresh token rotates and stays bound to the browser session.
	status, refreshed, _ := e.token(url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}, "client_id": {directory.ConsoleID.String()},
	}, "", "")
	if status != http.StatusOK || refreshed.RefreshToken == "" || refreshed.RefreshToken == tok.RefreshToken || refreshed.IDToken != "" {
		t.Fatalf("refresh: %d", status)
	}
	var sessionBound int
	if err := e.st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM grants WHERE application_id = $1 AND session_id IS NOT NULL`, directory.ConsoleID).Scan(&sessionBound); err != nil || sessionBound != 1 {
		t.Fatalf("session-bound console grants: %d %v", sessionBound, err)
	}

	// Only katra-api: openid is refused, not dropped.
	wantConsoleError := func(params url.Values, code string) {
		t.Helper()
		if q := atConsole(t, e.authorize(params, cookie)); q.Get("error") != code {
			t.Fatalf("want %s, got %v", code, q)
		}
	}
	wantConsoleError(consoleParams("scope", "openid "+oidc.APIAudience), "invalid_scope")
	wantConsoleError(consoleParams("scope", "openid"), "invalid_scope")
	wantConsoleError(consoleParams("code_challenge", ""), "invalid_request")

	// The redirect URI is the public URL's /console/callback, nothing else.
	for _, ru := range []string{"https://evil.example/console/callback", issuer + "/console/callback/", issuer + "/console"} {
		if got := e.authorize(consoleParams("redirect_uri", ru), cookie); got.Path != "/login/error" ||
			got.Query().Get("reason") != oidc.ReasonRedirectURI {
			t.Fatalf("redirect_uri %s: %s", ru, got)
		}
	}

	// Signing out returns to the console, and only there. With no ID token
	// for a hint, the person is asked first.
	consoleLogout := func(uri string) url.Values {
		return url.Values{"client_id": {directory.ConsoleID.String()}, "post_logout_redirect_uri": {uri}}
	}
	wantConfirm(t, e.logout(consoleLogout(issuer+directory.ConsolePath), cookie))
	for _, uri := range []string{issuer + "/console", issuer + "/console/apps", "https://evil.example/console/"} {
		wantLogoutError(t, e.logout(consoleLogout(uri), cookie), oidc.ReasonPostLogoutRedirectURI)
	}

	// Turned off, the console is refused like a disabled application.
	e.withAPI(false)
	if got := e.authorize(consoleParams(), cookie); got.Path != "/login/error" || got.Query().Get("reason") != oidc.ReasonUnknownApplication {
		t.Fatalf("disabled console: %s", got)
	}
	wantLogoutError(t, e.logout(consoleLogout(issuer+directory.ConsolePath), cookie), oidc.ReasonUnknownApplication)

}

func TestIntegrationConsoleAPI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	ada := e.person("ada")
	cookie := e.signIn(ada, session.AssurancePasskey, e.clock.Add(-time.Minute), nil)
	first := e.consoleSignIn(cookie)
	tok := first.AccessToken

	// No role: who am I, and nothing else.
	me := e.wantCall(http.MethodGet, "/me", tok, "", http.StatusOK, "")
	subject, _ := me["subject"].(map[string]any)
	if subject["type"] != "user" || subject["id"] != ada.ID.String() || me["name"] != "ada" || me["display_name"] != "ada" ||
		me["acr"] != "urn:katra:acr:passkey" ||
		me["auth_time"] == nil || len(me["roles"].([]any)) != 0 {
		t.Fatalf("me: %v", me)
	}
	e.wantCall(http.MethodGet, "/users", tok, "", http.StatusForbidden, "forbidden")
	e.wantCall(http.MethodPost, "/groups", tok, `{"name":"family"}`, http.StatusForbidden, "forbidden")

	// user-manager through a group: roles are read on every request.
	admins, err := e.dir.CreateGroup(ctx, system, directory.GroupSpec{Name: "people-admins"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.dir.Grant(ctx, system, directory.Member{Kind: directory.MemberGroup, ID: admins.ID}, directory.RoleUserManager); err != nil {
		t.Fatal(err)
	}
	if err := e.dir.AddMember(ctx, system, admins.ID, directory.Member{Kind: directory.MemberUser, ID: ada.ID}); err != nil {
		t.Fatal(err)
	}
	e.wantCall(http.MethodGet, "/users", tok, "", http.StatusOK, "")
	created := e.wantCall(http.MethodPost, "/groups", tok, `{"name":"family"}`, http.StatusCreated, "")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE actor_type = 'user' AND actor_id = $1 AND action = 'group.create' AND target_id = $2`,
		ada.ID, created["id"]); n != 1 {
		t.Fatalf("group.create by the person audited %d times", n)
	}
	bob := e.person("bob")
	e.wantCall(http.MethodPatch, "/users/"+bob.ID.String(), tok, `{"display_name":"Bob"}`, http.StatusOK, "")

	// Writes need a passkey sign-in within 15 minutes; reads do not. A
	// refreshed token keeps the sign-in's auth_time.
	e.clock = e.clock.Add(15 * time.Minute)
	status, refreshed, _ := e.token(url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}, "client_id": {directory.ConsoleID.String()},
	}, "", "")
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %+v", status, refreshed)
	}
	tok = refreshed.AccessToken
	out := e.wantCall(http.MethodPatch, "/users/"+bob.ID.String(), tok, `{"display_name":"Robert"}`, http.StatusForbidden, "step-up-required")
	if out["acr_values"] != "urn:katra:acr:passkey" || out["max_age"] != float64(900) {
		t.Fatalf("step-up problem: %v", out)
	}
	e.wantCall(http.MethodGet, "/users", tok, "", http.StatusOK, "")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE actor_id = $1 AND action = 'api.request' AND result = 'denied'`, ada.ID); n < 1 {
		t.Fatalf("refused write not audited")
	}

	// Signing in again as the problem says brings writes back.
	fresh := e.signIn(ada, session.AssurancePasskey, e.clock, nil)
	stepped := e.consoleSignIn(fresh, "acr_values", out["acr_values"].(string), "max_age", "900").AccessToken
	e.wantCall(http.MethodPatch, "/users/"+bob.ID.String(), stepped, `{"display_name":"Robert"}`, http.StatusOK, "")

	// A fresh password + TOTP sign-in is not enough.
	cora := e.person("cora")
	if _, err := e.dir.Grant(ctx, system, directory.Member{Kind: directory.MemberUser, ID: cora.ID}, directory.RoleUserManager); err != nil {
		t.Fatal(err)
	}
	mfa := e.consoleSignIn(e.signIn(cora, session.AssuranceMFA, e.clock, nil)).AccessToken
	e.wantCall(http.MethodGet, "/users", mfa, "", http.StatusOK, "")
	e.wantCall(http.MethodPost, "/groups", mfa, `{"name":"friends"}`, http.StatusForbidden, "step-up-required")

	// Service accounts never need a step-up.
	sa := e.serviceAccount("terraform", directory.RoleAdmin)
	saToken := e.serviceToken(sa)
	e.wantCall(http.MethodPost, "/groups", saToken, `{"name":"friends"}`, http.StatusCreated, "")

	// Tokens of any other application are refused.
	wiki := e.rp("wiki", nil)
	other := e.flow(wiki, e.login(ada))
	e.wantCall(http.MethodGet, "/me", other.AccessToken, "", http.StatusUnauthorized, "unauthorized")

	// Disconnecting the console, ending the session or disabling the person
	// stops the token at once.
	e.wantCall(http.MethodGet, "/me", stepped, "", http.StatusOK, "")
	e.wantCall(http.MethodDelete, "/users/"+ada.ID.String()+"/connected-applications/"+directory.ConsoleID.String(), saToken, "",
		http.StatusNoContent, "")
	e.wantCall(http.MethodGet, "/me", stepped, "", http.StatusUnauthorized, "unauthorized")

	again := e.consoleSignIn(fresh).AccessToken
	e.wantCall(http.MethodGet, "/me", again, "", http.StatusOK, "")
	var sessionID string
	if err := e.st.Pool().QueryRow(ctx, `SELECT g.session_id::text FROM grants g WHERE g.user_id = $1 AND g.revoked_time IS NULL
		AND g.application_id = $2 ORDER BY g.create_time DESC LIMIT 1`, ada.ID, directory.ConsoleID).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	e.wantCall(http.MethodDelete, "/users/"+ada.ID.String()+"/sessions/"+sessionID, saToken, "", http.StatusNoContent, "")
	e.wantCall(http.MethodGet, "/me", again, "", http.StatusUnauthorized, "unauthorized")

	third := e.consoleSignIn(e.signIn(ada, session.AssurancePasskey, e.clock, nil)).AccessToken
	e.wantCall(http.MethodGet, "/me", third, "", http.StatusOK, "")
	e.wantCall(http.MethodPatch, "/users/"+ada.ID.String(), saToken, `{"status":"disabled"}`, http.StatusOK, "")
	e.wantCall(http.MethodGet, "/me", third, "", http.StatusUnauthorized, "unauthorized")

}

// The installation keeps an active owner: the last one cannot give the role
// up, disable or delete themself, and each refusal says so by its type.
func TestIntegrationConsoleLastOwner(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	root := e.person("root")
	binding, err := e.dir.Grant(ctx, system, directory.Member{Kind: directory.MemberUser, ID: root.ID}, directory.RoleOwner)
	if err != nil {
		t.Fatal(err)
	}
	tok := e.consoleSignIn(e.signIn(root, session.AssurancePasskey, e.clock, nil)).AccessToken
	self := "/users/" + root.ID.String()

	e.wantCall(http.MethodDelete, "/role-bindings/"+binding.ID.String(), tok, "", http.StatusConflict, "last-owner")
	e.wantCall(http.MethodPatch, self, tok, `{"status":"disabled"}`, http.StatusConflict, "last-owner")
	e.wantCall(http.MethodDelete, self, tok, "", http.StatusConflict, "last-owner")
	if n := e.count(`SELECT count(*) FROM users WHERE id = $1 AND status = 'active'`, root.ID); n != 1 {
		t.Fatal("the last owner was disabled or deleted")
	}

}

func TestIntegrationConsoleReserved(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	tok := e.serviceToken(e.serviceAccount("terraform", directory.RoleAdmin))
	app := "/applications/" + directory.ConsoleID.String()

	got := e.wantCall(http.MethodGet, app, tok, "", http.StatusOK, "")
	uris, _ := got["redirect_uris"].([]any)
	logoutURIs, _ := got["post_logout_redirect_uris"].([]any)
	if got["name"] != directory.ConsoleName || got["type"] != "spa" || len(uris) != 1 || uris[0] != consoleRedirect ||
		len(logoutURIs) != 1 || logoutURIs[0] != issuer+directory.ConsolePath ||
		got["signing_algorithm"] != "ML-DSA-65" || got["access_policy_id"] != directory.ConsolePolicyID.String() {
		t.Fatalf("console: %v", got)
	}
	list := e.wantCall(http.MethodGet, "/applications?name="+directory.ConsoleName, tok, "", http.StatusOK, "")
	if items, _ := list["items"].([]any); len(items) != 1 {
		t.Fatalf("list: %v", list)
	}
	policy := e.wantCall(http.MethodGet, "/access-policies/"+directory.ConsolePolicyID.String(), tok, "", http.StatusOK, "")
	if rules, _ := policy["rules"].([]any); len(rules) != 1 || rules[0].(map[string]any)["everyone"] != true {
		t.Fatalf("console policy: %v", policy)
	}

	e.wantCall(http.MethodPatch, app, tok, `{"display_name":"Mine"}`, http.StatusConflict, "reserved")
	e.wantCall(http.MethodPut, app, tok, `{"name":"katra-console","type":"spa","redirect_uris":["https://evil.example/cb"]}`,
		http.StatusConflict, "reserved")
	e.wantCall(http.MethodDelete, app, tok, "", http.StatusConflict, "reserved")
	e.wantCall(http.MethodPost, app+"/keys", tok, `{"kind":"secret"}`, http.StatusConflict, "reserved")
	e.wantCall(http.MethodPost, app+"/keys:rotateSecret", tok, `{}`, http.StatusConflict, "reserved")
	pol := "/access-policies/" + directory.ConsolePolicyID.String()
	e.wantCall(http.MethodPatch, pol, tok, `{"rules":[]}`, http.StatusConflict, "reserved")
	e.wantCall(http.MethodDelete, pol, tok, "", http.StatusConflict, "reserved")

	e.wantCall(http.MethodPost, "/applications", tok,
		`{"name":"katra-console","type":"spa","redirect_uris":["https://spa.example/cb"]}`, http.StatusConflict, "name-taken")
	other := e.wantCall(http.MethodPost, "/applications", tok,
		`{"name":"mine","type":"spa","redirect_uris":["https://spa.example/cb"]}`, http.StatusCreated, "")
	e.wantCall(http.MethodPatch, "/applications/"+other["id"].(string), tok, `{"name":"katra-console"}`, http.StatusConflict, "name-taken")
	// Nor can another application have the API's scope.
	e.wantCall(http.MethodPatch, "/applications/"+other["id"].(string), tok, `{"scopes":["katra-api"]}`,
		http.StatusUnprocessableEntity, "invalid")

	// Unchanged after all that.
	var n int
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT version FROM applications WHERE id = $1`, directory.ConsoleID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("console version %d %v", n, err)
	}

}

// The checklist ticks itself, is each person's own to put away, and is for
// those who can act on it.
func TestIntegrationGettingStarted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	ada, bob := e.person("ada"), e.person("bob")
	for id, role := range map[uuid.UUID]string{ada.ID: directory.RoleOwner, bob.ID: directory.RoleAuditor} {
		if _, err := e.dir.Grant(ctx, audit.Actor{Type: audit.ActorSystem}, directory.Member{Kind: directory.MemberUser, ID: id}, role); err != nil {
			t.Fatal(err)
		}
	}
	// Long after signing in: a preference asks for no fresh sign-in.
	tok := e.consoleSignIn(e.signIn(ada, session.AssurancePasskey, e.clock.Add(-time.Hour), nil)).AccessToken
	bobs := e.consoleSignIn(e.signIn(bob, session.AssurancePasskey, e.clock, nil)).AccessToken
	steps := func() map[string]bool {
		t.Helper()
		out := map[string]bool{}
		for _, s := range e.wantCall(http.MethodGet, "/me/getting-started", tok, "", http.StatusOK, "")["steps"].([]any) {
			out[s.(map[string]any)["step"].(string)] = s.(map[string]any)["done"].(bool)
		}
		return out
	}
	if got := steps(); got["group"] || got["application"] || got["backup"] || !got["person"] {
		t.Errorf("at first: %v", got)
	}
	if _, err := e.dir.CreateGroup(ctx, audit.Actor{Type: audit.ActorSystem}, directory.GroupSpec{Name: "family"}); err != nil {
		t.Fatal(err)
	}
	if got := steps(); !got["group"] || got["application"] {
		t.Errorf("with a group: %v", got)
	}
	e.wantCall(http.MethodPut, "/me/getting-started", tok, `{}`, http.StatusUnprocessableEntity, "invalid")
	e.wantCall(http.MethodPut, "/me/getting-started", tok, `{"dismissed":true}`, http.StatusNoContent, "")
	if out := e.wantCall(http.MethodGet, "/me/getting-started", tok, "", http.StatusOK, ""); out["dismissed"] != true {
		t.Errorf("after putting it away: %v", out)
	}
	e.wantCall(http.MethodGet, "/me/getting-started", bobs, "", http.StatusForbidden, "forbidden")
}
