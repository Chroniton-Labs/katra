package oidc

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"

	"github.com/chroniton-labs/katra/internal/directory"
)

// LaunchPath starts third-party-initiated login (OIDC Core section 4):
// /oauth2/launch/<application name> sends the browser to the application's
// initiate_login_uri, which then starts an authorization request. The Apps
// launcher links here.
const LaunchPath = "/oauth2/launch/"

// ReasonNotLaunchable is the error-page reason for a launch link to an
// application that is unknown, disabled or has no initiate_login_uri.
const ReasonNotLaunchable = "not_launchable"

// launch is GET /oauth2/launch/{name}. It needs no session: the application
// sends the person back through the authorization endpoint, which asks for
// one.
func (p *Provider) launch(w http.ResponseWriter, r *http.Request) {
	app, err := p.dir.GetApplicationByName(r.Context(), r.PathValue("name"))
	if errors.Is(err, directory.ErrNotFound) || (err == nil && !launchable(app)) {
		launchNotFound(w)
		return
	}
	if err != nil {
		p.pageInternal(w, r, err)
		return
	}
	u, err := url.Parse(app.InitiateLoginURI)
	if err != nil {
		// Registered URIs were parsed when they were registered.
		p.pageInternal(w, r, err)
		return
	}
	q := u.Query()
	q.Set("iss", p.issuer)
	if app.LaunchURL != "" {
		q.Set("target_link_uri", app.LaunchURL)
	}
	u.RawQuery = q.Encode()
	p.redirect(w, r, u.String())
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
