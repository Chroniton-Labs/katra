package oidc

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/session"
)

// LaunchPath starts third-party-initiated login (OIDC Core section 4):
// /oauth2/launch/<application name> sends the browser to the application's
// initiate_login_uri, which then starts an authorization request. The Apps
// launcher links here.
const LaunchPath = "/oauth2/launch/"

// ReasonNotLaunchable is the error-page reason for a launch link to an
// application that is unknown, disabled or has no initiate_login_uri.
const ReasonNotLaunchable = "not_launchable"

// launch is GET /oauth2/launch/{name}. It needs a session: a browser without
// one is sent to sign in and back here. An application the person's
// launcher would not show them (disabled, or its policy does not admit
// their groups) is answered as an unknown one, so a launch link reveals no
// more than the launcher does.
func (p *Provider) launch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	s, err := p.sessions.Lookup(ctx, r)
	if errors.Is(err, session.ErrNoSession) {
		p.redirect(w, r, loginPath+"?"+url.Values{"return_to": {LaunchPath + url.PathEscape(name)}}.Encode())
		return
	}
	if err != nil {
		p.pageInternal(w, r, err)
		return
	}
	u, err := p.st.Queries().GetUser(ctx, s.UserID)
	if err != nil {
		p.pageInternal(w, r, err)
		return
	}
	app, err := p.dir.GetApplicationByName(ctx, name)
	if errors.Is(err, directory.ErrNotFound) || (err == nil && (!launchable(app) || u.Status != identity.StatusActive)) {
		launchNotFound(w)
		return
	}
	if err != nil {
		p.pageInternal(w, r, err)
		return
	}
	admitted, err := p.dir.LauncherAdmits(ctx, app, u.ID)
	if err != nil {
		p.pageInternal(w, r, err)
		return
	}
	if !admitted {
		launchNotFound(w)
		return
	}
	to, err := url.Parse(app.InitiateLoginURI)
	if err != nil {
		// Registered URIs were parsed when they were registered.
		p.pageInternal(w, r, err)
		return
	}
	q := to.Query()
	q.Set("iss", p.issuer)
	if app.LaunchURL != "" {
		q.Set("target_link_uri", app.LaunchURL)
	}
	to.RawQuery = q.Encode()
	p.redirect(w, r, to.String())
}

// launchable: an enabled application that signs people in through the
// authorization endpoint and has an initiate_login_uri.
func launchable(app directory.Application) bool {
	return !app.Disabled && app.InitiateLoginURI != "" && slices.Contains(app.GrantTypes, directory.GrantAuthorizationCode)
}

// launchNotFound answers 404 and shows the login app's error page: the
// browser goes there at once (a meta refresh, which needs no script).
func launchNotFound(w http.ResponseWriter) {
	to := html.EscapeString(loginErrorPath + "?" + url.Values{"reason": {ReasonNotLaunchable}}.Encode())
	noStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0; url=%s"><title>Katra</title><a href="%s">Katra</a>`+"\n", to, to)
}
