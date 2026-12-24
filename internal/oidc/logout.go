package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0, DESIGN.md
// section 7).
const (
	// LogoutPath is the end_session_endpoint.
	LogoutPath = "/oauth2/logout"
	// LogoutResumePath carries a checked logout request on as a GET, which
	// brings the session cookie: a POST from the application's origin
	// arrives without it (SameSite=Lax), and the login app's confirmation
	// page comes back here once the person has signed out.
	LogoutResumePath = "/oauth2/logout/resume"
)

// Login app pages the logout endpoint sends the browser to.
const (
	// loginLogoutPath asks the person to confirm (?request=), or shows why a
	// logout request was refused (?error=).
	loginLogoutPath = "/login/logout"
	// signedOutPath says the browser is signed out, when no application
	// asked to have the person back.
	signedOutPath = "/login/signed-out"
)

// ReasonPostLogoutRedirectURI is the logout page's reason for a
// post_logout_redirect_uri that is not one the identified application
// registered, or that came with no application to check it against.
const ReasonPostLogoutRedirectURI = "invalid_post_logout_redirect_uri"

// logoutMACPurpose keys the MAC on pending logout requests apart from every
// other use of the key ring (kek.Ring.MAC).
const logoutMACPurpose = "logout-request"

// logoutClaims is a checked logout request. It travels in the URL with a MAC
// under the key ring, never stored: from a POST to the GET that carries the
// session cookie, and through the login app's confirmation page. Only Katra
// reads it back, so a MAC does what a signature would, in a few bytes.
type logoutClaims struct {
	Issuer   string           `json:"iss"`
	Expiry   *jwt.NumericDate `json:"exp"`
	ClientID string           `json:"client_id,omitempty"`
	// RedirectURI was checked against the application's registered
	// post-logout redirect URIs.
	RedirectURI string `json:"post_logout_redirect_uri,omitempty"`
	State       string `json:"state,omitempty"`
	// Subject is the person a valid id_token_hint named: their browser is
	// signed out without asking. Empty: the person is asked.
	Subject string `json:"sub,omitempty"`
}

// hintClaims are what an id_token_hint must carry.
type hintClaims struct {
	Issuer   string       `json:"iss"`
	Subject  string       `json:"sub"`
	Audience jwt.Audience `json:"aud"`
}

// logout is GET and POST /oauth2/logout. A POST reads no cookie: it checks
// the request and carries it on to a GET.
func (p *Provider) logout(w http.ResponseWriter, r *http.Request) {
	params, ok := readAuthorizeParams(w, r)
	for _, v := range params {
		if len(v) > 1 {
			ok = false
		}
	}
	if !ok {
		p.logoutError(w, r, ReasonInvalidRequest)
		return
	}
	req, reason, err := p.checkLogout(r.Context(), params)
	if err != nil {
		p.logoutInternal(w, r, err)
		return
	}
	if reason != "" {
		p.logoutError(w, r, reason)
		return
	}
	if r.Method == http.MethodPost {
		token, err := p.sealLogout(req)
		if err != nil {
			p.logoutInternal(w, r, err)
			return
		}
		p.redirect(w, r, LogoutResumePath+"?"+url.Values{"request": {token}}.Encode())
		return
	}
	p.endSessionFor(w, r, req)
}

// resumeLogout is GET /oauth2/logout/resume?request=<sealed request>.
func (p *Provider) resumeLogout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	req, err := p.openLogout(r.URL.Query().Get("request"))
	if err != nil {
		p.logoutError(w, r, ReasonRequestExpired)
		return
	}
	// The application may have changed since the request was checked.
	if req.RedirectURI != "" {
		app, err := p.application(ctx, uuid.MustParse(req.ClientID))
		if err != nil && !errors.Is(err, directory.ErrNotFound) {
			p.logoutInternal(w, r, err)
			return
		}
		if reason := logoutRedirectRefusal(&app, err == nil, req.RedirectURI); reason != "" {
			p.logoutError(w, r, reason)
			return
		}
	}
	p.endSessionFor(w, r, req)
}

// checkLogout reads a logout request's parameters. A non-empty reason is for
// the logout page: nothing is redirected until the post-logout redirect URI
// is known to be the application's. An id_token_hint that does not verify is
// ignored, so the person is asked.
func (p *Provider) checkLogout(ctx context.Context, params url.Values) (logoutClaims, string, error) {
	req := logoutClaims{
		Issuer: p.issuer, ClientID: params.Get("client_id"), RedirectURI: params.Get("post_logout_redirect_uri"),
		State: params.Get("state"),
	}
	if len(req.State) > maxState {
		return req, ReasonInvalidRequest, nil
	}
	var app *directory.Application
	if hint := params.Get("id_token_hint"); hint != "" {
		sub, a, err := p.verifyHint(ctx, hint)
		if err != nil {
			return req, "", err
		}
		if a != nil {
			if req.ClientID != "" && req.ClientID != a.ClientID() {
				return req, ReasonInvalidRequest, nil
			}
			req.ClientID, req.Subject, app = a.ClientID(), sub, a
		}
	}
	if app == nil && req.ClientID != "" {
		id, err := uuid.Parse(req.ClientID)
		if err != nil {
			return req, ReasonUnknownApplication, nil //nolint:nilerr // a client_id that is no ID names no application
		}
		a, err := p.application(ctx, id)
		if errors.Is(err, directory.ErrNotFound) {
			return req, ReasonUnknownApplication, nil
		}
		if err != nil {
			return req, "", err
		}
		req.ClientID, app = a.ClientID(), &a
	}
	if req.RedirectURI != "" {
		return req, logoutRedirectRefusal(app, app != nil, req.RedirectURI), nil
	}
	return req, "", nil
}

// logoutRedirectRefusal checks a post-logout redirect URI against the
// application the request identified (found false: none), and says why it
// cannot be used, or "".
func logoutRedirectRefusal(app *directory.Application, found bool, uri string) string {
	switch {
	case !found:
		return ReasonPostLogoutRedirectURI
	case app.Disabled:
		return ReasonUnknownApplication
	case !slices.Contains(app.PostLogoutRedirectURIs, uri):
		return ReasonPostLogoutRedirectURI
	}
	return ""
}

// verifyHint checks an id_token_hint: an ID token Katra signed with any
// published key, retired ones included, for this issuer and an application
// that exists. Its expiry is not checked: an application often holds only an
// expired one. A hint that does not verify returns a nil application.
func (p *Provider) verifyHint(ctx context.Context, hint string) (string, *directory.Application, error) {
	payload, h, err := p.keys.VerifyHeader(ctx, hint, signing.Algorithms...)
	if err != nil {
		return "", nil, nil //nolint:nilerr // a hint that does not verify is ignored
	}
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, "JWT") {
		return "", nil, nil
	}
	var c hintClaims
	if err := json.Unmarshal(payload, &c); err != nil || c.Issuer != p.issuer || c.Subject == "" || len(c.Audience) != 1 {
		return "", nil, nil //nolint:nilerr // as above
	}
	id, err := uuid.Parse(c.Audience[0])
	if err != nil {
		return "", nil, nil //nolint:nilerr // as above
	}
	app, err := p.application(ctx, id)
	if errors.Is(err, directory.ErrNotFound) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	return c.Subject, &app, nil
}

// endSessionFor answers a checked logout request in the browser: with no
// session there is nothing to end; the person the hint named is signed out
// at once; anyone else is asked first.
func (p *Provider) endSessionFor(w http.ResponseWriter, r *http.Request, req logoutClaims) {
	ctx := r.Context()
	s, err := p.sessions.Lookup(ctx, r)
	if errors.Is(err, session.ErrNoSession) {
		p.finishLogout(w, r, req)
		return
	}
	if err != nil {
		p.logoutInternal(w, r, err)
		return
	}
	if req.Subject == "" || req.Subject != s.UserID.String() {
		req.Subject = ""
		token, err := p.sealLogout(req)
		if err != nil {
			p.logoutInternal(w, r, err)
			return
		}
		p.redirect(w, r, loginLogoutPath+"?"+url.Values{"request": {token}}.Encode())
		return
	}
	var appID *uuid.UUID
	if id, err := uuid.Parse(req.ClientID); err == nil {
		appID = &id
	}
	if err := p.EndSession(ctx, s, p.authzActor(r, &s.UserID), Logout(appID)); err != nil {
		p.logoutInternal(w, r, err)
		return
	}
	session.ClearCookie(w, session.CookieName)
	p.finishLogout(w, r, req)
}

// finishLogout sends the browser to the checked post-logout redirect URI
// with state, or to the login app's signed-out page.
func (p *Provider) finishLogout(w http.ResponseWriter, r *http.Request, req logoutClaims) {
	if req.RedirectURI == "" {
		p.redirect(w, r, signedOutPath)
		return
	}
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		// Registered URIs were parsed when they were registered.
		p.logoutInternal(w, r, err)
		return
	}
	if req.State != "" {
		q := u.Query()
		q.Set("state", req.State)
		u.RawQuery = q.Encode()
	}
	p.redirect(w, r, u.String())
}

// SessionEnd says why a session ends, for the audit log.
type SessionEnd struct {
	// Reason is recorded on each grant.revoke, and on session.end unless
	// the person signed out (Logout).
	Reason string
	Logout bool
	// ApplicationID names the application that asked for a logout, if any.
	ApplicationID *uuid.UUID
}

// Logout is the SessionEnd of a person signing out, at appID's request or
// (nil) none.
func Logout(appID *uuid.UUID) SessionEnd {
	return SessionEnd{Reason: "signed out", Logout: true, ApplicationID: appID}
}

// EndSession ends session s and revokes the grants its sign-in made, in one
// transaction with the audit events, recorded as actor. Offline grants
// belong to no session and stay. Only the call that ends the session
// records anything: one that finds it already ended changes nothing.
func (p *Provider) EndSession(ctx context.Context, s db.Session, actor audit.Actor, end SessionEnd) error {
	now := p.now()
	return p.st.InTx(ctx, func(q *db.Queries) error {
		n, err := q.RevokeSession(ctx, db.RevokeSessionParams{ID: s.ID, UserID: s.UserID})
		if err != nil || n != 1 {
			return err
		}
		grants, err := q.RevokeSessionGrants(ctx, db.RevokeSessionGrantsParams{SessionID: s.ID, RevokedTime: now})
		if err != nil {
			return err
		}
		for _, g := range grants {
			ended := audit.GrantRevoked(g.UserID, g.ApplicationID, end.Reason, "session.end")
			ended["session_id"] = s.ID.String()
			if err := p.rec.Record(ctx, q, actor.Event("grant.revoke", "grant", g.ID.String(), ended)); err != nil {
				return err
			}
		}
		details := map[string]any{"session_id": s.ID.String(), "grants_revoked": len(grants)}
		if end.Logout {
			details["logout"] = true
		} else {
			details["reason"] = end.Reason
		}
		if end.ApplicationID != nil {
			details["application_id"] = end.ApplicationID.String()
		}
		return p.rec.Record(ctx, q, actor.Event("session.end", "user", s.UserID.String(), details))
	})
}

// LogoutRequest is what the login app's logout confirmation page shows.
type LogoutRequest struct {
	// Application is the display name of the application that asked, or ""
	// when none was named (or it no longer exists).
	Application   string
	ApplicationID *uuid.UUID
}

// LogoutRequest reads a pending logout request for the confirmation page. It
// returns ErrNoRequest for one that is invalid or expired.
func (p *Provider) LogoutRequest(ctx context.Context, token string) (LogoutRequest, error) {
	req, err := p.openLogout(token)
	if err != nil {
		return LogoutRequest{}, err
	}
	id, err := uuid.Parse(req.ClientID)
	if err != nil {
		return LogoutRequest{}, nil //nolint:nilerr // no application was named
	}
	app, err := p.application(ctx, id)
	if errors.Is(err, directory.ErrNotFound) {
		return LogoutRequest{}, nil
	}
	if err != nil {
		return LogoutRequest{}, err
	}
	return LogoutRequest{Application: p.displayName(ctx, app), ApplicationID: &app.ID}, nil
}

// sealLogout makes a checked request good for RequestLifetime:
// base64url(JSON) "." base64url(MAC) "." the key ID, which comes last
// because key IDs may contain dots.
func (p *Provider) sealLogout(req logoutClaims) (string, error) {
	req.Expiry = jwt.NewNumericDate(p.now().Add(RequestLifetime))
	payload, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(payload)
	mac, keyID, err := p.ring.MAC(logoutMACPurpose, []byte(enc))
	if err != nil {
		return "", err
	}
	return enc + "." + base64.RawURLEncoding.EncodeToString(mac) + "." + keyID, nil
}

// openLogout checks a request sealLogout made, on Katra's clock: the MAC in
// constant time before anything else is read. Anything malformed, tampered
// with or expired is ErrNoRequest.
func (p *Provider) openLogout(token string) (logoutClaims, error) {
	enc, rest, ok := strings.Cut(token, ".")
	macEnc, keyID, ok2 := strings.Cut(rest, ".")
	mac, err := base64.RawURLEncoding.DecodeString(macEnc)
	if !ok || !ok2 || err != nil {
		return logoutClaims{}, ErrNoRequest
	}
	if valid, err := p.ring.Verify(keyID, logoutMACPurpose, []byte(enc), mac); err != nil || !valid {
		return logoutClaims{}, ErrNoRequest
	}
	payload, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return logoutClaims{}, ErrNoRequest
	}
	var req logoutClaims
	if err := json.Unmarshal(payload, &req); err != nil {
		return logoutClaims{}, ErrNoRequest
	}
	if req.Issuer != p.issuer || req.Expiry == nil || !p.now().Before(req.Expiry.Time()) {
		return logoutClaims{}, ErrNoRequest
	}
	if req.RedirectURI != "" {
		if _, err := uuid.Parse(req.ClientID); err != nil {
			return logoutClaims{}, ErrNoRequest
		}
	}
	return req, nil
}

// logoutError shows why a logout request was refused on the login app's
// logout page, never at the application.
func (p *Provider) logoutError(w http.ResponseWriter, r *http.Request, reason string) {
	p.redirect(w, r, loginLogoutPath+"?"+url.Values{"error": {reason}}.Encode())
}

func (p *Provider) logoutInternal(w http.ResponseWriter, r *http.Request, err error) {
	p.log.ErrorContext(r.Context(), "logout endpoint", "error", err)
	p.logoutError(w, r, ReasonUnavailable)
}
