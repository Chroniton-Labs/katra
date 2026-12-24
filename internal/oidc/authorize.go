package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

// Authorization endpoint paths.
const (
	AuthorizePath = "/oauth2/authorize"
	// ResumePath runs a stored request's checks again, after the person
	// signed in, stepped up or answered the consent page.
	ResumePath = "/oauth2/authorize/resume"
)

// Login app pages the authorization endpoint sends the browser to.
const (
	loginPath      = "/login/"
	consentPath    = "/login/consent"
	loginErrorPath = "/login/error"
)

// Timing.
const (
	// RequestLifetime is how long a request waits for the person.
	RequestLifetime = 15 * time.Minute
	// CodeLifetime is how long an authorization code can be redeemed.
	CodeLifetime = 60 * time.Second
)

// Limits on parameters, so a request row stays small.
const (
	maxAuthorizeRequest = 64 << 10
	maxState            = 4096
	maxNonce            = 512
)

// Reasons for the login app's error page (/login/error?reason=...): problems
// found before the redirect URI is known to be the application's, so they are
// shown to the person instead of sent to the application.
const (
	ReasonInvalidRequest     = "invalid_request"
	ReasonUnknownApplication = "unknown_application"
	ReasonRedirectURI        = "invalid_redirect_uri"
	ReasonRequestExpired     = "request_expired"
	ReasonUnavailable        = "unavailable"
)

// Prompt values (OIDC Core section 3.1.2.1). select_account is accepted and
// does nothing: a browser holds one session.
const (
	promptNone          = "none"
	promptLogin         = "login"
	promptConsent       = "consent"
	promptSelectAccount = "select_account"
)

// Consent answers on a stored request.
const (
	consentGranted = "granted"
	consentDenied  = "denied"
)

// ErrNoRequest means an authorization request handle is unknown or expired,
// or was started in another browser.
var ErrNoRequest = errors.New("no such authorization request")

// BrowserCookieName holds a random value binding pending requests to the
// browser that started them; only its SHA-256 is stored on each request.
const BrowserCookieName = "__Host-katra_authz"

// AnonymousAuthorize limits authorization requests from callers without a
// session, per source address: each one stores a row before anyone signs in.
// 60 in 15 minutes is far beyond a person signing in to their applications;
// past it the address is refused for 5 minutes, doubling up to an hour.
var AnonymousAuthorize = throttle.Limit{Max: 60, Window: 15 * time.Minute, BaseLock: 5 * time.Minute, MaxLock: time.Hour}

// BrowserBinding is the request's browser-binding cookie value, or "".
func BrowserBinding(r *http.Request) string {
	c, err := r.Cookie(BrowserCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// bindBrowser returns the binding hash for a new request, reusing the
// browser's value so requests in several tabs all stay valid, and (re)sets
// the cookie for the request's lifetime. A cross-site POST arrives without
// the cookie (SameSite=Lax) and gets a new value.
func bindBrowser(w http.ResponseWriter, r *http.Request) []byte {
	v := BrowserBinding(r)
	if len(v) != 43 {
		v, _ = session.NewToken()
	}
	session.SetCookie(w, BrowserCookieName, v, RequestLifetime)
	return session.HashToken(v)
}

// authzError is an error sent to the application's redirect URI (RFC 6749
// section 4.1.2.1).
type authzError struct {
	code, desc string
	// reason is for the audit log.
	reason string
	// unaudited: a parameter error from a caller without a session, which
	// is not written to the audit log (anyone could fill it).
	unaudited bool
}

func invalidAuthz(desc string) *authzError {
	return &authzError{code: "invalid_request", desc: desc, reason: "invalid request: " + desc}
}

// authorize is GET and POST /oauth2/authorize.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, err := p.sessions.Lookup(ctx, r)
	anonymous := errors.Is(err, session.ErrNoSession)
	if err != nil && !anonymous {
		p.pageInternal(w, r, err)
		return
	}
	if anonymous {
		key := "authorize:" + throttle.AddressKey(web.ClientFrom(ctx).Addr)
		until, err := p.throttle.LockedUntil(ctx, key)
		if err != nil {
			p.pageInternal(w, r, err)
			return
		}
		if !until.IsZero() {
			p.errorPage(w, r, ReasonUnavailable)
			return
		}
		// Every anonymous request counts, not just failures: each stores a row.
		if err := p.throttle.Fail(ctx, key, AnonymousAuthorize); err != nil {
			p.pageInternal(w, r, err)
			return
		}
	}
	params, ok := readAuthorizeParams(w, r)
	if !ok {
		p.errorPage(w, r, ReasonInvalidRequest)
		return
	}
	app, reason := p.authorizeClient(r.Context(), params)
	if reason != "" {
		if app != nil {
			p.record(r.Context(), withResult(p.authzActor(r, nil).Event("authorization.grant", "application", app.ID.String(),
				map[string]any{"reason": "before redirect: " + reason}), audit.Failure))
		}
		p.errorPage(w, r, reason)
		return
	}
	req, ae := p.validateAuthorization(params, *app)
	if ae != nil {
		ae.unaudited = anonymous
		p.redirectError(w, r, *app, req, nil, ae)
		return
	}
	handle, hash := session.NewToken()
	req.HandleHash = hash
	req.BrowserHash = bindBrowser(w, r)
	if err := p.st.Queries().CreateAuthorizationRequest(r.Context(), db.CreateAuthorizationRequestParams{
		ID: req.ID, HandleHash: req.HandleHash, ApplicationID: req.ApplicationID, RedirectUri: req.RedirectUri,
		Scopes: req.Scopes, State: req.State, Nonce: req.Nonce, CodeChallenge: req.CodeChallenge, Prompt: req.Prompt,
		MaxAgeSeconds: req.MaxAgeSeconds, AcrLevel: req.AcrLevel, BrowserHash: req.BrowserHash,
		CreateTime: req.CreateTime, Expiry: req.Expiry,
	}); err != nil {
		p.serverError(w, r, *app, req, err)
		return
	}
	if r.Method == http.MethodPost {
		// The session cookie is SameSite=Lax, so a cross-site POST arrives
		// without it. Continue as a top-level GET, which carries it.
		p.redirect(w, r, resumeURL(handle))
		return
	}
	p.decide(w, r, *app, req, handle)
}

// resume is GET /oauth2/authorize/resume?request=<handle>.
func (p *Provider) resume(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	handle := r.URL.Query().Get("request")
	req, err := p.loadRequest(ctx, handle, BrowserBinding(r))
	if errors.Is(err, ErrNoRequest) {
		p.errorPage(w, r, ReasonRequestExpired)
		return
	}
	if err != nil {
		p.pageInternal(w, r, err)
		return
	}
	// The application may have changed while the person was signing in.
	app, err := p.application(ctx, req.ApplicationID)
	if errors.Is(err, directory.ErrNotFound) {
		p.abandon(w, r, req, ReasonRequestExpired, "application deleted")
		return
	}
	if err != nil {
		p.pageInternal(w, r, err)
		return
	}
	if reason := usable(app, req.RedirectUri); reason != "" {
		p.abandon(w, r, req, reason, "before redirect: "+reason)
		return
	}
	// Every check runs again, including the application's current scopes
	// and PKCE setting.
	req.Scopes = slices.DeleteFunc(slices.Clone(req.Scopes), func(s string) bool { return !slices.Contains(app.Scopes, s) })
	if app.PKCERequired() && req.CodeChallenge == nil {
		p.redirectError(w, r, app, req, nil, invalidAuthz("PKCE is required: send a code_challenge with code_challenge_method=S256."))
		return
	}
	p.decide(w, r, app, req, handle)
}

// abandon ends a stored request that can no longer reach its application:
// audited, deleted, and shown on Katra's error page.
func (p *Provider) abandon(w http.ResponseWriter, r *http.Request, req db.AuthorizationRequest, page, reason string) {
	ctx := r.Context()
	ev := withResult(p.authzActor(r, nil).Event("authorization.grant", "application", req.ApplicationID.String(),
		map[string]any{"request_id": req.ID.String(), "reason": reason}), audit.Failure)
	if err := p.st.InTx(ctx, func(q *db.Queries) error {
		if _, err := q.DeleteAuthorizationRequest(ctx, req.ID); err != nil {
			return err
		}
		return p.rec.Record(ctx, q, ev)
	}); err != nil {
		p.log.ErrorContext(ctx, "authorization endpoint", "error", err)
	}
	p.errorPage(w, r, page)
}

// readAuthorizeParams reads the query (GET) or form body (POST). client_id
// and redirect_uri must appear at most once; other repeats are refused later,
// at the redirect URI.
func readAuthorizeParams(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	var params url.Values
	if r.Method == http.MethodPost {
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/x-www-form-urlencoded" {
			return nil, false
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxAuthorizeRequest)
		if err := r.ParseForm(); err != nil {
			return nil, false
		}
		params = r.PostForm
	} else {
		if len(r.URL.RawQuery) > maxAuthorizeRequest {
			return nil, false
		}
		var err error
		if params, err = url.ParseQuery(r.URL.RawQuery); err != nil {
			return nil, false
		}
	}
	if len(params["client_id"]) > 1 || len(params["redirect_uri"]) > 1 {
		return nil, false
	}
	return params, true
}

// authorizeClient finds the application and checks the redirect URI. Until
// both pass, nothing is redirected. A non-empty reason is for the error page;
// the application is returned when it was found, for the audit log.
func (p *Provider) authorizeClient(ctx context.Context, params url.Values) (*directory.Application, string) {
	id, err := uuid.Parse(params.Get("client_id"))
	if err != nil {
		return nil, ReasonUnknownApplication
	}
	app, err := p.application(ctx, id)
	if err != nil {
		return nil, ReasonUnknownApplication
	}
	return &app, usable(app, params.Get("redirect_uri"))
}

// usable checks that app may use the authorization endpoint with redirectURI.
func usable(app directory.Application, redirectURI string) string {
	if app.Disabled || !slices.Contains(app.GrantTypes, directory.GrantAuthorizationCode) {
		return ReasonUnknownApplication
	}
	if redirectURI == "" || !slices.Contains(app.RedirectURIs, redirectURI) {
		return ReasonRedirectURI
	}
	return ""
}

// validateAuthorization checks the parameters of a request whose client and
// redirect URI are good. The request is returned even with an error, so the
// error can carry its state.
func (p *Provider) validateAuthorization(params url.Values, app directory.Application) (db.AuthorizationRequest, *authzError) {
	now := p.now().Truncate(time.Microsecond)
	req := db.AuthorizationRequest{
		ID: uuid.Must(uuid.NewV7()), ApplicationID: app.ID, RedirectUri: params.Get("redirect_uri"),
		Prompt: []string{}, CreateTime: now, Expiry: now.Add(RequestLifetime),
	}
	if s := params.Get("state"); s != "" {
		req.State = &s
	}
	for _, v := range params {
		if len(v) > 1 {
			return req, invalidAuthz("A parameter was sent more than once.")
		}
	}
	if len(params.Get("state")) > maxState {
		return req, invalidAuthz(fmt.Sprintf("state is longer than %d characters.", maxState))
	}
	if params.Has("request") {
		return req, &authzError{code: "request_not_supported", desc: "Request objects are not supported.", reason: "request object sent"}
	}
	if params.Has("request_uri") {
		return req, &authzError{code: "request_uri_not_supported", desc: "request_uri is not supported.", reason: "request_uri sent"}
	}
	switch rt := params.Get("response_type"); rt {
	case "code":
	case "":
		return req, invalidAuthz("response_type is required.")
	default:
		return req, &authzError{code: "unsupported_response_type", desc: "Only response_type=code is supported.",
			reason: "response_type " + truncate(rt)}
	}
	if rm := params.Get("response_mode"); rm != "" && rm != "query" {
		return req, invalidAuthz("Only response_mode=query is supported.")
	}

	// The console asks for exactly the API's scope: it never gets an ID
	// token, so a request for openid is a mistake, not something to drop.
	if app.ID == directory.ConsoleID && params.Get("scope") != APIAudience {
		return req, &authzError{code: "invalid_scope", desc: "The console's only scope is " + APIAudience + ".",
			reason: "console scope " + truncate(params.Get("scope"))}
	}
	// Scopes the application is not configured for are dropped, not refused.
	req.Scopes = []string{}
	for _, s := range strings.Fields(params.Get("scope")) {
		if slices.Contains(app.Scopes, s) && !slices.Contains(req.Scopes, s) {
			req.Scopes = append(req.Scopes, s)
		}
	}

	prompts := strings.Fields(params.Get("prompt"))
	for _, pr := range prompts {
		switch pr {
		case promptNone, promptLogin, promptConsent:
			if !slices.Contains(req.Prompt, pr) {
				req.Prompt = append(req.Prompt, pr)
			}
		case promptSelectAccount:
		default:
			return req, invalidAuthz("prompt must be none, login, consent or select_account.")
		}
	}
	if slices.Contains(prompts, promptNone) && len(prompts) > 1 {
		return req, invalidAuthz("prompt=none cannot be combined with other values.")
	}

	if ma := params.Get("max_age"); ma != "" {
		n, err := strconv.ParseInt(ma, 10, 32)
		if err != nil || n < 0 {
			return req, invalidAuthz("max_age must be a number of seconds.")
		}
		n32 := int32(n)
		req.MaxAgeSeconds = &n32
	}

	challenge, method := params.Get("code_challenge"), params.Get("code_challenge_method")
	switch {
	case challenge == "" && method != "":
		return req, invalidAuthz("code_challenge_method was sent without a code_challenge.")
	case challenge == "" && app.PKCERequired():
		return req, invalidAuthz("PKCE is required: send a code_challenge with code_challenge_method=S256.")
	case challenge == "":
	case method != "S256":
		// RFC 7636: a missing method means plain, which is refused too.
		return req, invalidAuthz("Only code_challenge_method=S256 is supported.")
	default:
		if b, err := base64.RawURLEncoding.DecodeString(challenge); err != nil || len(b) != 32 {
			return req, invalidAuthz("code_challenge must be the base64url SHA-256 of the code verifier.")
		}
		req.CodeChallenge = &challenge
	}

	if n := params.Get("nonce"); n != "" {
		if len(n) > maxNonce {
			return req, invalidAuthz(fmt.Sprintf("nonce is longer than %d characters.", maxNonce))
		}
		req.Nonce = &n
	}

	// acr_values lists the levels the application would accept (section 6;
	// OIDC Core 3.1.2.1): any one satisfies it, so the weakest Katra knows
	// becomes a requirement alongside the policy. Unknown values are ignored.
	var level access.Assurance
	for _, v := range strings.Fields(params.Get("acr_values")) {
		a, ok := strings.CutPrefix(v, acrPrefix)
		if l := access.Assurance(a); ok && l.Valid() && (level == "" || l.Rank() < level.Rank()) {
			level = l
		}
	}
	if level != "" {
		s := string(level)
		req.AcrLevel = &s
	}
	return req, nil
}

// acrPrefix starts every acr value Katra issues and recognises.
const acrPrefix = "urn:katra:acr:"

// loadRequest finds a live request by its handle, on Katra's clock, in the
// browser that started it: browser is that browser's binding cookie value. A
// request opened elsewhere is audited and reported as ErrNoRequest; it is
// left alone, so whoever learned the handle cannot cancel it either.
func (p *Provider) loadRequest(ctx context.Context, handle, browser string) (db.AuthorizationRequest, error) {
	req, err := p.findRequest(ctx, handle, browser)
	if !errors.Is(err, errOtherBrowser) {
		return req, err
	}
	c := web.ClientFrom(ctx)
	p.record(ctx, audit.Event{
		ActorType: audit.ActorAnonymous, Action: "authorization.resume", TargetType: "application",
		TargetID: req.ApplicationID.String(), Result: audit.Denied, SourceAddr: c.Addr.String(), UserAgent: c.UserAgent,
		Details: map[string]any{"request_id": req.ID.String(), "reason": "request opened in another browser"},
	})
	return db.AuthorizationRequest{}, ErrNoRequest
}

// errOtherBrowser is ErrNoRequest for a request another browser started,
// which findRequest returns with it.
var errOtherBrowser = fmt.Errorf("%w in this browser", ErrNoRequest)

// findRequest is loadRequest without the audit event, for callers that only
// look: anyone may ask, any number of times.
func (p *Provider) findRequest(ctx context.Context, handle, browser string) (db.AuthorizationRequest, error) {
	if handle == "" {
		return db.AuthorizationRequest{}, ErrNoRequest
	}
	req, err := p.st.Queries().GetAuthorizationRequest(ctx, session.HashToken(handle))
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !p.now().Before(req.Expiry)) {
		return db.AuthorizationRequest{}, ErrNoRequest
	}
	if err != nil {
		return db.AuthorizationRequest{}, err
	}
	if subtle.ConstantTimeCompare(session.HashToken(browser), req.BrowserHash) != 1 {
		return req, errOtherBrowser
	}
	return req, nil
}

// decide runs every check on a stored request, in the order DESIGN.md
// section 7 sets, and ends in a code, an error at the redirect URI, or a
// visit to the login app that comes back to resume.
func (p *Provider) decide(w http.ResponseWriter, r *http.Request, app directory.Application, req db.AuthorizationRequest, handle string) {
	ctx := r.Context()
	now := p.now()
	none := slices.Contains(req.Prompt, promptNone)
	fail := func(user *uuid.UUID, ae *authzError) { p.redirectError(w, r, app, req, user, ae) }

	s, err := p.sessions.Lookup(ctx, r)
	if errors.Is(err, session.ErrNoSession) {
		if none {
			fail(nil, &authzError{code: "login_required", desc: "The person is not signed in.", reason: "no session"})
			return
		}
		p.redirect(w, r, signInURL(handle, slices.Contains(req.Prompt, promptLogin), ""))
		return
	}
	if err != nil {
		p.serverError(w, r, app, req, err)
		return
	}
	u, err := p.st.Queries().GetUser(ctx, s.UserID)
	if err != nil {
		p.serverError(w, r, app, req, err)
		return
	}
	if u.Status != identity.StatusActive {
		fail(&u.ID, &authzError{code: "access_denied", desc: "This account cannot sign in.", reason: "account " + u.Status})
		return
	}

	// A sign-in made after the request satisfies prompt=login and max_age,
	// so a slow sign-in cannot send the person round again.
	signedInSince := !s.AuthTime.Before(req.CreateTime)
	stale := slices.Contains(req.Prompt, promptLogin) && !signedInSince
	if ma := req.MaxAgeSeconds; ma != nil && !signedInSince && (*ma == 0 || now.Sub(s.AuthTime) > time.Duration(*ma)*time.Second) {
		stale = true
	}
	if stale {
		if none {
			fail(&u.ID, &authzError{code: "login_required", desc: "The sign-in is older than max_age allows.", reason: "max_age exceeded"})
			return
		}
		p.redirect(w, r, signInURL(handle, true, ""))
		return
	}

	// The access policy. No policy denies.
	if app.AccessPolicyID == nil {
		fail(&u.ID, &authzError{code: "access_denied", desc: "This account may not use this application.", reason: "application has no access policy"})
		return
	}
	pol, err := p.dir.GetAccessPolicy(ctx, *app.AccessPolicyID)
	if err != nil {
		p.serverError(w, r, app, req, err)
		return
	}
	groups, err := p.dir.UserGroups(ctx, u.ID)
	if err != nil {
		p.serverError(w, r, app, req, err)
		return
	}
	policy := pol.Policy()
	// No AAGUID: Katra does not verify attestation, so the model a passkey
	// claims proves nothing and `hardware` stays out of reach (DESIGN.md
	// section 6). The session still records it for later.
	sess := &access.Session{Assurance: access.Assurance(s.Assurance), AuthTime: s.AuthTime}
	d := access.Decide(policy, access.Subject{Groups: groups}, sess, now)
	step := d.StepUp
	// A level asked for with acr_values is one more requirement, met the
	// same way as the policy's.
	if lvl := requestedLevel(req); lvl != "" && (d.Allowed || step != nil) && access.Effective(policy, sess).Rank() < lvl.Rank() {
		if step == nil {
			step = &access.Requirement{Assurance: lvl}
		} else if step.Assurance.Rank() < lvl.Rank() {
			raised := *step
			raised.Assurance = lvl
			step = &raised
		}
	}
	switch {
	case step != nil && none:
		fail(&u.ID, &authzError{code: "interaction_required", desc: "The access policy needs a stronger or more recent sign-in.",
			reason: "step-up needed under prompt=none"})
		return
	case step != nil && req.StepUpTime != nil && !s.AuthTime.Before(*req.StepUpTime):
		// The person signed in again for this step-up and still falls short.
		fail(&u.ID, &authzError{code: "access_denied", desc: "The sign-in does not meet the access policy.",
			reason: fmt.Sprintf("step-up not met (rule %d, acr_values %s)", d.Rule, requestedLevel(req))})
		return
	case step != nil:
		if err := p.st.Queries().SetAuthorizationStepUp(ctx, db.SetAuthorizationStepUpParams{ID: req.ID, StepUpTime: &now}); err != nil {
			p.serverError(w, r, app, req, err)
			return
		}
		p.redirect(w, r, signInURL(handle, true, step.Assurance))
		return
	case !d.Allowed:
		fail(&u.ID, &authzError{code: "access_denied", desc: "This account may not use this application.",
			reason: fmt.Sprintf("access policy denies (rule %d)", d.Rule)})
		return
	}

	if reason := p.postQuantumRefusal(app, policy); reason != "" {
		fail(&u.ID, &authzError{code: "access_denied", desc: "This application must sign its tokens with a post-quantum algorithm.",
			reason: reason})
		return
	}

	// Consent.
	if req.ConsentUserID != nil && *req.ConsentUserID == u.ID && req.Consent != nil && *req.Consent == consentDenied {
		fail(&u.ID, &authzError{code: "access_denied", desc: "The person declined.", reason: "consent declined"})
		return
	}
	needed, err := p.consentNeeded(ctx, app, req, u.ID)
	if err != nil {
		p.serverError(w, r, app, req, err)
		return
	}
	if needed {
		if none {
			fail(&u.ID, &authzError{code: "consent_required", desc: "The person has not consented.", reason: "consent needed under prompt=none"})
			return
		}
		p.redirect(w, r, consentPath+"?"+url.Values{"request": {handle}}.Encode())
		return
	}

	p.issueCode(w, r, app, req, s, access.Effective(policy, sess).ACR())
}

// requestedLevel is the level the request asked for with acr_values, or "".
func requestedLevel(req db.AuthorizationRequest) access.Assurance {
	if req.AcrLevel == nil {
		return ""
	}
	return access.Assurance(*req.AcrLevel)
}

// consentNeeded reports whether the person must still answer the consent
// page: always under prompt=consent, otherwise for explicit applications
// unless an earlier consent covers these scopes.
func (p *Provider) consentNeeded(ctx context.Context, app directory.Application, req db.AuthorizationRequest, userID uuid.UUID) (bool, error) {
	forced := slices.Contains(req.Prompt, promptConsent)
	if !forced && app.Consent != "explicit" {
		return false, nil
	}
	if req.ConsentUserID != nil && *req.ConsentUserID == userID {
		return false, nil // answered for this request
	}
	if forced {
		return true, nil
	}
	remembered, err := p.st.Queries().GetConsentScopes(ctx, db.GetConsentScopesParams{UserID: userID, ApplicationID: app.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	for _, s := range req.Scopes {
		if !slices.Contains(remembered, s) {
			return true, nil
		}
	}
	return false, nil
}

// issueCode ends the request with a code, in one transaction with the audit
// event. Deleting the request first means two tabs racing on it get one code.
func (p *Provider) issueCode(w http.ResponseWriter, r *http.Request, app directory.Application, req db.AuthorizationRequest, s db.Session, acr string) {
	ctx := r.Context()
	now := p.now()
	code, hash := session.NewToken()
	id := uuid.Must(uuid.NewV7())
	errFinished := errors.New("request already finished")
	err := p.st.InTx(ctx, func(q *db.Queries) error {
		if n, err := q.DeleteAuthorizationRequest(ctx, req.ID); err != nil {
			return err
		} else if n != 1 {
			return errFinished
		}
		if err := q.CreateAuthorizationCode(ctx, db.CreateAuthorizationCodeParams{
			ID: id, CodeHash: hash, ApplicationID: app.ID, RedirectUri: req.RedirectUri, CodeChallenge: req.CodeChallenge,
			Scopes: req.Scopes, Nonce: req.Nonce, SessionID: s.ID, UserID: s.UserID, AuthTime: s.AuthTime,
			Acr: acr, Amr: s.Amr, Aaguid: s.Aaguid, CreateTime: now, Expiry: now.Add(CodeLifetime),
		}); err != nil {
			return err
		}
		return p.rec.Record(ctx, q, p.authzActor(r, &s.UserID).Event("authorization.grant", "application", app.ID.String(),
			map[string]any{
				"request_id": req.ID.String(), "code_id": id.String(), "session_id": s.ID.String(), "scopes": req.Scopes,
				"acr": acr, "pkce": req.CodeChallenge != nil,
			}))
	})
	if errors.Is(err, errFinished) {
		p.errorPage(w, r, ReasonRequestExpired)
		return
	}
	if err != nil {
		p.serverError(w, r, app, req, err)
		return
	}
	out := url.Values{"code": {code}}
	if req.State != nil {
		out.Set("state", *req.State)
	}
	p.redirectToClient(w, r, req.RedirectUri, out)
}

// redirectError ends a request with an error at the application's redirect
// URI, and audits it. The request, if stored, is deleted.
func (p *Provider) redirectError(w http.ResponseWriter, r *http.Request, app directory.Application, req db.AuthorizationRequest, user *uuid.UUID, ae *authzError) {
	ctx := r.Context()
	result := audit.Failure
	if ae.code == "access_denied" {
		result = audit.Denied
	}
	ev := withResult(p.authzActor(r, user).Event("authorization.grant", "application", app.ID.String(),
		map[string]any{"request_id": req.ID.String(), "error": ae.code, "reason": ae.reason}), result)
	if err := p.st.InTx(ctx, func(q *db.Queries) error {
		if _, err := q.DeleteAuthorizationRequest(ctx, req.ID); err != nil {
			return err
		}
		if ae.unaudited {
			return nil
		}
		return p.rec.Record(ctx, q, ev)
	}); err != nil {
		p.log.Error("authorization endpoint", "error", err)
	}
	out := url.Values{"error": {ae.code}, "error_description": {ae.desc}}
	if req.State != nil {
		out.Set("state", *req.State)
	}
	p.redirectToClient(w, r, req.RedirectUri, out)
}

// redirectToClient sends the browser to a registered redirect URI with params
// added to its query, and always iss (RFC 9207).
func (p *Provider) redirectToClient(w http.ResponseWriter, r *http.Request, redirectURI string, params url.Values) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		// Registered URIs were parsed when they were registered.
		p.pageInternal(w, r, err)
		return
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	q.Set("iss", p.issuer)
	u.RawQuery = q.Encode()
	p.redirect(w, r, u.String())
}

func (p *Provider) redirect(w http.ResponseWriter, r *http.Request, to string) {
	noStore(w)
	status := http.StatusFound
	if r.Method == http.MethodPost {
		status = http.StatusSeeOther
	}
	http.Redirect(w, r, to, status)
}

// errorPage shows a problem on the login app's error page, never at the
// application.
func (p *Provider) errorPage(w http.ResponseWriter, r *http.Request, reason string) {
	p.redirect(w, r, loginErrorPath+"?"+url.Values{"reason": {reason}}.Encode())
}

// serverError ends a request whose redirect URI is confirmed with
// server_error at the application, which can retry.
func (p *Provider) serverError(w http.ResponseWriter, r *http.Request, app directory.Application, req db.AuthorizationRequest, err error) {
	p.log.ErrorContext(r.Context(), "authorization endpoint", "error", err)
	p.redirectError(w, r, app, req, nil, &authzError{code: "server_error", desc: "Katra could not complete the request.", reason: "internal error"})
}

func (p *Provider) pageInternal(w http.ResponseWriter, r *http.Request, err error) {
	p.log.ErrorContext(r.Context(), "authorization endpoint", "error", err)
	p.errorPage(w, r, ReasonUnavailable)
}

func (p *Provider) authzActor(r *http.Request, user *uuid.UUID) audit.Actor {
	c := web.ClientFrom(r.Context())
	a := audit.Actor{Type: audit.ActorAnonymous, SourceAddr: c.Addr.String(), UserAgent: c.UserAgent}
	if user != nil {
		a.Type, a.ID = audit.ActorUser, user
	}
	return a
}

func resumeURL(handle string) string {
	return ResumePath + "?" + url.Values{"request": {handle}}.Encode()
}

// signInURL is the login app's sign-in page, returning to resume. fresh asks
// for a new sign-in even with a session; acr names a level it must reach.
func signInURL(handle string, fresh bool, acr access.Assurance) string {
	v := url.Values{"return_to": {resumeURL(handle)}}
	if fresh {
		v.Set("prompt", promptLogin)
	}
	if acr != "" {
		v.Set("acr", string(acr))
	}
	return loginPath + "?" + v.Encode()
}

// ConsentRequest is what the login app's consent page shows.
type ConsentRequest struct {
	// Application is the application's display name.
	Application string
	// IconURL is its icon's path on the issuer, or "".
	IconURL string
	// Scopes are the scopes the application would get.
	Scopes []string
	// Needed is false when the request needs no answer from this person.
	Needed bool
}

// ConsentRequest describes a pending request to the consent page of userID.
// It returns ErrNoRequest for an unknown or expired handle.
// browser is the caller's BrowserBinding.
func (p *Provider) ConsentRequest(ctx context.Context, handle, browser string, userID uuid.UUID) (ConsentRequest, error) {
	req, err := p.loadRequest(ctx, handle, browser)
	if err != nil {
		return ConsentRequest{}, err
	}
	app, err := p.application(ctx, req.ApplicationID)
	if errors.Is(err, directory.ErrNotFound) {
		return ConsentRequest{}, ErrNoRequest
	}
	if err != nil {
		return ConsentRequest{}, err
	}
	needed, err := p.consentNeeded(ctx, app, req, userID)
	if err != nil {
		return ConsentRequest{}, err
	}
	return ConsentRequest{Application: p.displayName(ctx, app), IconURL: iconURL(app), Scopes: req.Scopes, Needed: needed}, nil
}

// RequestApplication is the name and icon of the application behind a pending
// request, for the sign-in page: only the browser that brought the request
// learns them. It returns ErrNoRequest for an unknown or expired handle.
// browser is the caller's BrowserBinding.
func (p *Provider) RequestApplication(ctx context.Context, handle, browser string) (name, icon string, err error) {
	req, err := p.findRequest(ctx, handle, browser)
	if err != nil {
		return "", "", err
	}
	app, err := p.application(ctx, req.ApplicationID)
	if errors.Is(err, directory.ErrNotFound) {
		return "", "", ErrNoRequest
	}
	if err != nil {
		return "", "", err
	}
	return p.displayName(ctx, app), iconURL(app), nil
}

func iconURL(app directory.Application) string {
	if app.Icon == nil {
		return ""
	}
	return app.Icon.Path()
}

// RecordConsent stores userID's answer on a pending request. Approving
// remembers the consent for later requests; declining ends the request with
// access_denied when it resumes. It returns ErrNoRequest for an unknown or
// expired handle.
// browser is the caller's BrowserBinding.
func (p *Provider) RecordConsent(ctx context.Context, handle, browser string, userID uuid.UUID, approve bool, actor audit.Actor) error {
	req, err := p.loadRequest(ctx, handle, browser)
	if err != nil {
		return err
	}
	answer, result := consentDenied, audit.Denied
	if approve {
		answer, result = consentGranted, audit.Success
	}
	return p.st.InTx(ctx, func(q *db.Queries) error {
		n, err := q.SetAuthorizationConsent(ctx, db.SetAuthorizationConsentParams{ID: req.ID, Consent: &answer, ConsentUserID: &userID})
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNoRequest
		}
		if approve {
			if err := q.SaveConsent(ctx, db.SaveConsentParams{
				UserID: userID, ApplicationID: req.ApplicationID, Scopes: req.Scopes, Time: p.now(),
			}); err != nil {
				return err
			}
		}
		return p.rec.Record(ctx, q, withResult(actor.Event("authorization.consent", "application", req.ApplicationID.String(),
			map[string]any{"request_id": req.ID.String(), "scopes": req.Scopes}), result))
	})
}

func withResult(ev audit.Event, result string) audit.Event {
	ev.Result = result
	return ev
}
