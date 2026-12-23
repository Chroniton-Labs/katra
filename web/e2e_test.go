package webui_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/chroniton-labs/katra/internal/directory/icontest"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

// TestE2E runs the Playwright tests in web/e2e against the real katra binary
// with the built web apps, on a fresh database. It runs when KATRATEST_E2E is set
// (and KATRATEST_DATABASE_URL, for the database): `task e2e`.
//
// The tests get KATRATEST_E2E_URL (the server), KATRATEST_E2E_BIN (the binary,
// with the server's configuration in the environment, for `katra bootstrap
// --recover-owner`), KATRATEST_E2E_OWNER_LINK (the owner's enrollment link
// from `katra bootstrap`, which runs only on an installation without people,
// so here, before any test makes some), KATRATEST_E2E_CLIENT_ID and
// KATRATEST_E2E_CLIENT_SECRET (an admin service account, with which each
// test makes the people and data it needs through the management API) and
// KATRATEST_E2E_RP (a relying party, see testRP, registered through the
// management API). The relying party's applications and a link to it, with
// an icon uploaded on the link, are in the Apps launcher, under the category
// "Test"; the tests only read them.
//
// The tests run in parallel (web/playwright.config.ts), so none relies on
// another having run: each makes its own people, with unique usernames.
func TestE2E(t *testing.T) {
	if os.Getenv("KATRATEST_E2E") == "" {
		t.Skip("KATRATEST_E2E is not set; skipping the browser tests")
	}
	for _, app := range []string{"login", "console"} {
		if _, err := os.Stat("dist/" + app + "/index.html"); err != nil {
			t.Fatalf("the %s app is not built: run `task web` first", app)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	dir := t.TempDir()
	bin := buildKatra(ctx, t, dir)
	ringFile := writeKEK(t, dir, "e2e")
	port := freePort(t)
	katraURL := fmt.Sprintf("http://localhost:%d", port)
	env := append(os.Environ(),
		"KATRA_DATABASE_URL="+storetest.URL(t),
		"KATRA_DATABASE_REQUIRE_POST_QUANTUM=true",
		"KATRA_CRYPTO_KEK_FILE="+ringFile,
		"KATRA_SERVER_LISTEN="+fmt.Sprintf("127.0.0.1:%d", port),
		"KATRA_SERVER_PUBLIC_URL="+katraURL,
	)

	runKatra(ctx, t, bin, env, "migrate")
	ownerLink := bootstrapOwner(ctx, t, bin, env)
	startKatra(ctx, t, bin, env, dir)
	waitReady(t, http.DefaultClient, katraURL+"/readyz", 10*time.Second)

	rp := startRP(ctx, t, katraURL)
	clientID, clientSecret := serviceAccount(ctx, t, bin, env, "e2e", "admin")
	api, token := managementAPI(ctx, t, http.DefaultClient, katraURL, clientID, clientSecret)
	var policy struct {
		ID string `json:"id"`
	}
	api(http.MethodPost, "/access-policies", map[string]any{
		"name":  "e2e-rp-everyone",
		"rules": []map[string]any{{"effect": "allow", "everyone": true}},
	}, &policy)
	rp.register(api, policy.ID)
	var link struct {
		ID   string `json:"id"`
		ETag string `json:"etag"`
	}
	api(http.MethodPost, "/links", map[string]any{
		"name": "e2e-rp-docs", "display_name": "Test RP docs", "description": "How the test relying party works",
		"url": rp.url(rp.apps[0], ""), "category": "Test", "audience": map[string]any{"everyone": true},
	}, &link)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, katraURL+"/api/v1/links/"+link.ID+"/icon", bytes.NewReader(icontest.PNG(64, 64))) //nolint:gosec // the Katra this test started
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "image/png")
	req.Header.Set("If-Match", link.ETag)
	req.Header.Set("Authorization", "Bearer "+token)
	doJSON(t, http.DefaultClient, req, http.StatusOK, &struct{}{})

	pw := exec.CommandContext(ctx, "pnpm", "exec", "playwright", "test")
	pw.Env = append(env, "KATRATEST_E2E_URL="+katraURL, "KATRATEST_E2E_BIN="+bin, "KATRATEST_E2E_RP="+rp.base,
		"KATRATEST_E2E_CLIENT_ID="+clientID, "KATRATEST_E2E_CLIENT_SECRET="+clientSecret, "KATRATEST_E2E_OWNER_LINK="+ownerLink)
	pw.Stdout, pw.Stderr = os.Stdout, os.Stderr
	if err := pw.Run(); err != nil {
		logFailureContexts(t)
		t.Fatalf("playwright: %v", err)
	}
}

// bootstrapOwner makes Ada the owner with `katra bootstrap`, as an operator
// does on a new installation, and returns her enrollment link, which stays
// out of the log.
func bootstrapOwner(ctx context.Context, t *testing.T, bin string, env []string) string {
	t.Helper()
	var out bytes.Buffer
	c := exec.CommandContext(ctx, bin, "bootstrap", "--username", "ada", "--display-name", "Ada Lovelace") //nolint:gosec // the binary this test built
	c.Env, c.Stdout, c.Stderr = env, &out, os.Stderr
	if err := c.Run(); err != nil {
		t.Fatalf("katra bootstrap: %v", err)
	}
	link := regexp.MustCompile(`https?://\S+/login/invite#[A-Za-z0-9_-]+`).FindString(out.String())
	if link == "" {
		t.Fatal("no link in katra bootstrap's output")
	}
	return link
}

// logFailureContexts prints the page snapshot Playwright writes for each
// failed test (test-results/*/error-context.md): CI keeps nothing from the
// workspace, and an intermittent failure is diagnosable only from its log.
// The page holds only this run's throwaway data.
func logFailureContexts(t *testing.T) {
	t.Helper()
	paths, _ := filepath.Glob(filepath.Join("test-results", "*", "error-context.md"))
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // a path Playwright wrote under test-results
		if err != nil {
			t.Logf("%s: %v", p, err)
			continue
		}
		t.Logf("%s:\n%s", p, b)
	}
}

// testRP is a relying party for the browser tests, on its own (loopback)
// origin: one confidential web application per signing algorithm, each under
// /<path>/. It signs people in the careful way: the authorization code flow
// with PKCE, a nonce and a state bound to the browser by a cookie, and the
// RFC 9207 iss checked. It redeems the code with client_secret_basic,
// verifies the ID token's signature against Katra's published JWKS (go-jose,
// an AKP key for ML-DSA), its issuer, audience, times and nonce, asks
// UserInfo for the same subject, and refreshes once (rotated refresh token,
// a new ID token for the same subject). Its page shows who signed in and
// offers RP-initiated logout, which must come back with its state, after
// which the refresh token must be refused. A test can add an application it
// made itself (addClient).
type testRP struct {
	t      *testing.T
	ctx    context.Context
	base   string
	issuer string
	client *http.Client
	meta   struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		UserInfoEndpoint      string `json:"userinfo_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
		EndSessionEndpoint    string `json:"end_session_endpoint"`
	}

	mu       sync.Mutex
	apps     []*rpApp              // each unchanged once the tests can reach it
	logins   map[string]rpLogin    // by state
	sessions map[string]*rpSession // by session cookie
}

// rpApp is one of the relying party's applications.
type rpApp struct {
	path, title, alg string
	// logoutMethod is how this one sends people to the end_session_endpoint:
	// a link (GET) or a form POST.
	logoutMethod string
	// refresh is whether it is registered for refresh tokens, and so expects one.
	refresh          bool
	clientID, secret string
}

type rpLogin struct {
	app             *rpApp
	nonce, verifier string
}

type rpSession struct {
	app                   *rpApp
	idToken, refreshToken string
	logoutState           string
	// Shown on the page.
	Name, Username string
	Checks         []string
}

func startRP(ctx context.Context, t *testing.T, issuer string) *testRP {
	t.Helper()
	rp := &testRP{
		t: t, ctx: ctx, issuer: issuer, client: &http.Client{Timeout: 30 * time.Second},
		apps: []*rpApp{
			{path: "rs256", title: "Test RP (RS256)", alg: "RS256", logoutMethod: http.MethodGet, refresh: true},
			{path: "mldsa", title: "Test RP (ML-DSA-65)", alg: "ML-DSA-65", logoutMethod: http.MethodPost, refresh: true},
		},
		logins: map[string]rpLogin{}, sessions: map[string]*rpSession{},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		t.Fatal(err)
	}
	doJSON(t, rp.client, req, http.StatusOK, &rp.meta)
	if rp.meta.Issuer != issuer || rp.meta.EndSessionEndpoint == "" {
		t.Fatalf("discovery: issuer %q, end_session_endpoint %q", rp.meta.Issuer, rp.meta.EndSessionEndpoint)
	}

	mux := http.NewServeMux()
	for page, handle := range map[string]func(http.ResponseWriter, *http.Request, *rpApp){
		"{$}": rp.home, "login": rp.login, "callback": rp.callback, "check": rp.check, "logged-out": rp.loggedOut,
	} {
		mux.HandleFunc("GET /{app}/"+page, func(w http.ResponseWriter, r *http.Request) {
			app := rp.app(r.PathValue("app"))
			if app == nil {
				http.NotFound(w, r)
				return
			}
			handle(w, r, app)
		})
	}
	mux.HandleFunc("POST /{app}/client", rp.addClient)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	rp.base = srv.URL
	return rp
}

// app is the application at path, or nil.
func (rp *testRP) app(path string) *rpApp {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	for _, app := range rp.apps {
		if app.path == path {
			return app
		}
	}
	return nil
}

// addClient adds an application a test made in the console, under a path of
// its own, from the client_id and client_secret the console showed. It
// expects a new web application's defaults: ML-DSA-65, no refresh tokens.
func (rp *testRP) addClient(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	path := r.PathValue("app")
	app := &rpApp{
		path: path, title: "Test RP (" + path + ")", alg: "ML-DSA-65", logoutMethod: http.MethodGet,
		clientID: r.PostFormValue("client_id"), secret: r.PostFormValue("client_secret"),
	}
	if app.clientID == "" || app.secret == "" || rp.app(path) != nil {
		http.Error(w, "want a new path, a client_id and a client_secret", http.StatusBadRequest)
		return
	}
	rp.mu.Lock()
	rp.apps = append(rp.apps, app)
	rp.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// register creates the applications through the management API.
func (rp *testRP) register(api func(method, path string, body, into any), policyID string) {
	for _, app := range rp.apps {
		var created struct {
			ID       string `json:"id"`
			ClientID string `json:"client_id"`
		}
		api(http.MethodPost, "/applications", map[string]any{
			"name":                       "e2e-rp-" + app.path,
			"display_name":               app.title,
			"type":                       "web",
			"redirect_uris":              []string{rp.url(app, "callback")},
			"post_logout_redirect_uris":  []string{rp.url(app, "logged-out")},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"scopes":                     []string{"openid", "profile", "email"},
			"token_endpoint_auth_method": "client_secret_basic",
			"signing_algorithm":          app.alg,
			"access_policy_id":           policyID,
			"launch_url":                 rp.url(app, ""),
			"category":                   "Test",
		}, &created)
		var key struct {
			Secret string `json:"secret"`
		}
		api(http.MethodPost, "/applications/"+created.ID+"/keys", map[string]any{"kind": "secret"}, &key)
		if created.ClientID == "" || key.Secret == "" {
			rp.t.Fatalf("registering %s: no client ID or secret", app.title)
		}
		app.clientID, app.secret = created.ClientID, key.Secret
	}
}

func (rp *testRP) url(app *rpApp, page string) string {
	return rp.base + "/" + app.path + "/" + page
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

var rpPage = template.Must(template.New("rp").Parse(`<!doctype html>
<meta charset="utf-8"><title>{{.Title}}</title>
<h1>{{.Title}}</h1>
{{with .Session}}
<p>Signed in as {{.Name}} ({{.Username}})</p>
<ul aria-label="Checks">{{range .Checks}}<li>{{.}}</li>{{end}}</ul>
<form method="{{$.Method}}" action="{{$.EndSession}}">
{{range $k, $v := $.Logout}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<button>Log out</button>
</form>
{{else}}
{{range .Lines}}<p>{{.}}</p>{{end}}
<p><a href="login">Sign in with Katra</a></p>
{{end}}
`))

type rpView struct {
	Title      string
	Session    *rpSession
	Lines      []string
	Method     string
	EndSession string
	Logout     map[string]string
}

func (rp *testRP) render(w http.ResponseWriter, status int, v rpView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := rpPage.Execute(w, v); err != nil {
		rp.t.Errorf("relying party page: %v", err)
	}
}

// fail shows what went wrong on the page, and fails the test.
func (rp *testRP) fail(w http.ResponseWriter, app *rpApp, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	rp.t.Errorf("relying party %s: %s", app.title, msg)
	rp.render(w, http.StatusInternalServerError, rpView{Title: app.title, Lines: []string{"Relying party error: " + msg}})
}

func (rp *testRP) sessionOf(r *http.Request, app *rpApp) (string, *rpSession) {
	c, err := r.Cookie("rp_session_" + app.path)
	if err != nil {
		return "", nil
	}
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return c.Value, rp.sessions[c.Value]
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	//nolint:gosec // the test relying party serves plain http on a loopback address, so no Secure
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (rp *testRP) home(w http.ResponseWriter, r *http.Request, app *rpApp) {
	_, s := rp.sessionOf(r, app)
	if s == nil {
		rp.render(w, http.StatusOK, rpView{Title: app.title, Lines: []string{"Not signed in."}})
		return
	}
	rp.mu.Lock()
	s.logoutState = random()
	logout := map[string]string{
		"id_token_hint": s.idToken, "post_logout_redirect_uri": rp.url(app, "logged-out"), "state": s.logoutState,
	}
	rp.mu.Unlock()
	if app.logoutMethod == http.MethodGet {
		logout["client_id"] = app.clientID
	}
	rp.render(w, http.StatusOK, rpView{
		Title: app.title, Session: s, Method: strings.ToLower(app.logoutMethod), EndSession: rp.meta.EndSessionEndpoint,
		Logout: logout,
	})
}

func (rp *testRP) login(w http.ResponseWriter, r *http.Request, app *rpApp) {
	state, l := random(), rpLogin{app: app, nonce: random(), verifier: random()}
	rp.mu.Lock()
	rp.logins[state] = l
	rp.mu.Unlock()
	setCookie(w, "rp_state_"+app.path, state, 600)
	challenge := sha256.Sum256([]byte(l.verifier))
	http.Redirect(w, r, rp.meta.AuthorizationEndpoint+"?"+url.Values{
		"response_type": {"code"}, "client_id": {app.clientID}, "redirect_uri": {rp.url(app, "callback")},
		"scope": {"openid profile email"}, "state": {state}, "nonce": {l.nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}.Encode(), http.StatusFound)
}

type rpTokens struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
}

func (rp *testRP) callback(w http.ResponseWriter, r *http.Request, app *rpApp) {
	q := r.URL.Query()
	state := q.Get("state")
	c, err := r.Cookie("rp_state_" + app.path)
	if err != nil || state == "" || c.Value != state {
		rp.fail(w, app, "the state is not this browser's sign-in")
		return
	}
	rp.mu.Lock()
	l, ok := rp.logins[state]
	delete(rp.logins, state)
	rp.mu.Unlock()
	setCookie(w, "rp_state_"+app.path, "", -1)
	switch {
	case !ok || l.app != app:
		rp.fail(w, app, "unknown state")
		return
	case q.Get("iss") != rp.issuer:
		rp.fail(w, app, "iss %q is not the issuer", q.Get("iss"))
		return
	case q.Get("error") != "":
		rp.fail(w, app, "authorization error %s: %s", q.Get("error"), q.Get("error_description"))
		return
	}
	tok, err := rp.token(app, url.Values{
		"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {rp.url(app, "callback")},
		"code_verifier": {l.verifier},
	})
	if err != nil {
		rp.fail(w, app, "redeeming the code: %v", err)
		return
	}
	id, kid, err := rp.verifyIDToken(app, tok.IDToken, l.nonce)
	if err != nil {
		rp.fail(w, app, "ID token: %v", err)
		return
	}
	info, err := rp.userInfo(tok.AccessToken)
	if err != nil || info["sub"] != id.Subject {
		rp.fail(w, app, "UserInfo: %v, sub %v", err, info["sub"])
		return
	}
	checks := []string{
		fmt.Sprintf("ID token signed with %s, verified with key %s", app.alg, kid),
		"Nonce matched",
		"UserInfo names the same person",
	}
	if app.refresh {
		refreshed, err := rp.token(app, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}})
		if err != nil || refreshed.RefreshToken == tok.RefreshToken {
			rp.fail(w, app, "refreshing: %v (refresh token rotated: %v)", err, refreshed.RefreshToken != tok.RefreshToken)
			return
		}
		again, _, err := rp.verifyIDToken(app, refreshed.IDToken, "")
		if err != nil || again.Subject != id.Subject {
			rp.fail(w, app, "the refreshed ID token: %v", err)
			return
		}
		tok = refreshed
		checks = append(checks, "Refreshed once: new ID token verified")
	}
	s := &rpSession{
		app: app, idToken: tok.IDToken, refreshToken: tok.RefreshToken,
		Name: id.Name, Username: id.PreferredUsername, Checks: checks,
	}
	cookie := random()
	rp.mu.Lock()
	rp.sessions[cookie] = s
	rp.mu.Unlock()
	setCookie(w, "rp_session_"+app.path, cookie, 0)
	http.Redirect(w, r, "/"+app.path+"/", http.StatusSeeOther)
}

// check tries the session's refresh token, to see whether Katra still honours
// the sign-in; when it does not, the application's own session ends too.
func (rp *testRP) check(w http.ResponseWriter, r *http.Request, app *rpApp) {
	cookie, s := rp.sessionOf(r, app)
	if s == nil {
		rp.render(w, http.StatusOK, rpView{Title: app.title, Lines: []string{"Not signed in."}})
		return
	}
	refresh := rp.tryRefresh(s)
	if refresh != "accepted" {
		rp.mu.Lock()
		delete(rp.sessions, cookie)
		rp.mu.Unlock()
		setCookie(w, "rp_session_"+app.path, "", -1)
	}
	rp.render(w, http.StatusOK, rpView{Title: app.title, Lines: []string{"Refresh: " + refresh}})
}

func (rp *testRP) tryRefresh(s *rpSession) string {
	tok, err := rp.token(s.app, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.refreshToken}})
	var refused *tokenError
	switch {
	case errors.As(err, &refused):
		return "refused (" + refused.code + ")"
	case err != nil:
		rp.t.Errorf("relying party %s: refreshing: %v", s.app.title, err)
		return "failed"
	}
	rp.mu.Lock()
	s.refreshToken = tok.RefreshToken
	rp.mu.Unlock()
	return "accepted"
}

// loggedOut is the post-logout redirect URI.
func (rp *testRP) loggedOut(w http.ResponseWriter, r *http.Request, app *rpApp) {
	cookie, s := rp.sessionOf(r, app)
	if s == nil {
		rp.fail(w, app, "back from logout with no session here")
		return
	}
	if r.URL.Query().Get("state") != s.logoutState || len(r.URL.Query()) != 1 {
		rp.fail(w, app, "back from logout with %q, want only state %q", r.URL.RawQuery, s.logoutState)
		return
	}
	refresh := rp.tryRefresh(s)
	rp.mu.Lock()
	delete(rp.sessions, cookie)
	rp.mu.Unlock()
	setCookie(w, "rp_session_"+app.path, "", -1)
	rp.render(w, http.StatusOK, rpView{Title: app.title, Lines: []string{
		"Signed out of Katra: state matched", "Refresh after sign-out: " + refresh,
	}})
}

type tokenError struct{ code string }

func (e *tokenError) Error() string { return "token endpoint: " + e.code }

func (rp *testRP) token(app *rpApp, form url.Values) (rpTokens, error) {
	req, err := http.NewRequestWithContext(rp.ctx, http.MethodPost, rp.meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return rpTokens{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(app.clientID), url.QueryEscape(app.secret))
	var tok rpTokens
	status, err := rp.getJSON(req, &tok)
	if err != nil {
		return rpTokens{}, err
	}
	if status != http.StatusOK {
		return rpTokens{}, &tokenError{code: tok.Error}
	}
	if tok.AccessToken == "" || tok.IDToken == "" || (tok.RefreshToken != "") != app.refresh {
		return rpTokens{}, errors.New("a token is missing from the response, or a refresh token came unasked")
	}
	return tok, nil
}

func (rp *testRP) userInfo(accessToken string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(rp.ctx, http.MethodGet, rp.meta.UserInfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	var info map[string]any
	status, err := rp.getJSON(req, &info)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("status %d", status)
	}
	return info, err
}

func (rp *testRP) getJSON(req *http.Request, into any) (int, error) {
	res, err := rp.client.Do(req) //nolint:gosec // the Katra this test started
	if err != nil {
		return 0, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	return res.StatusCode, json.Unmarshal(body, into)
}

type idClaims struct {
	jwt.Claims
	Nonce             string `json:"nonce"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
}

// verifyIDToken checks an ID token the way an application should: signed
// with the application's algorithm by a key Katra publishes, for this issuer
// and client, current, and carrying nonce ("" for a refreshed one, which
// carries none).
func (rp *testRP) verifyIDToken(app *rpApp, raw, nonce string) (idClaims, string, error) {
	req, err := http.NewRequestWithContext(rp.ctx, http.MethodGet, rp.meta.JWKSURI, nil)
	if err != nil {
		return idClaims{}, "", err
	}
	var set jose.JSONWebKeySet
	if _, err := rp.getJSON(req, &set); err != nil {
		return idClaims{}, "", fmt.Errorf("JWKS: %w", err)
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(app.alg)})
	if err != nil {
		return idClaims{}, "", err
	}
	if len(jws.Signatures) != 1 {
		return idClaims{}, "", errors.New("want exactly one signature")
	}
	h := jws.Signatures[0].Header
	keys := set.Key(h.KeyID)
	if len(keys) != 1 || keys[0].Algorithm != app.alg {
		return idClaims{}, "", fmt.Errorf("key %q is not a published %s key", h.KeyID, app.alg)
	}
	payload, err := jws.Verify(keys[0])
	if err != nil {
		return idClaims{}, "", fmt.Errorf("signature: %w", err)
	}
	var c idClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return idClaims{}, "", err
	}
	if err := c.ValidateWithLeeway(jwt.Expected{
		Issuer: rp.issuer, AnyAudience: jwt.Audience{app.clientID}, Time: time.Now(),
	}, time.Minute); err != nil {
		return idClaims{}, "", err
	}
	switch {
	case c.Subject == "" || c.Expiry == nil || c.IssuedAt == nil:
		return idClaims{}, "", errors.New("sub, exp or iat missing")
	case c.Nonce != nonce:
		return idClaims{}, "", fmt.Errorf("nonce %q, want %q", c.Nonce, nonce)
	}
	return c, h.KeyID, nil
}
