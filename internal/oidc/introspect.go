package oidc

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/web"
)

// IntrospectionPath is the RFC 7662 introspection endpoint.
const IntrospectionPath = "/oauth2/introspect"

// tokenTypeRefresh is the token_type introspection reports for a refresh
// token; access tokens are Bearer.
const tokenTypeRefresh = "refresh_token"

// introspection is an RFC 7662 section 2.2 response. Inactive tokens carry
// nothing but active: false.
type introspection struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Subject   string `json:"sub,omitempty"`
	Expiry    int64  `json:"exp,omitempty"`
	IssuedAt  int64  `json:"iat,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Audience  string `json:"aud,omitempty"`
	Issuer    string `json:"iss,omitempty"`
}

// introspect is POST /oauth2/introspect, for confidential applications and
// service accounts, about tokens issued to the caller only. Public clients
// cannot authenticate, so they cannot introspect. Not for browsers: no CORS.
func (p *Provider) introspect(w http.ResponseWriter, r *http.Request) {
	form, oe := readTokenForm(w, r)
	if oe != nil {
		writeOAuthError(w, oe)
		return
	}
	c, oe := p.authenticateClient(r, form)
	if oe != nil {
		writeOAuthError(w, oe)
		return
	}
	if c.application != nil && c.method == directory.AuthNone {
		writeOAuthError(w, errInvalidClient(false))
		return
	}
	token := form.Get("token")
	if token == "" {
		writeOAuthError(w, errInvalidRequest("token is required."))
		return
	}
	out, err := p.introspection(r.Context(), c, token)
	if err != nil {
		p.internal(w, err)
		return
	}
	noStore(w)
	web.WriteJSONBody(w, http.StatusOK, out)
}

// introspection describes token if it is live and was issued to c.
func (p *Provider) introspection(ctx context.Context, c client, token string) (introspection, error) {
	inactive := introspection{}
	if c.serviceAccount != nil {
		// A service account's own token for Katra's API.
		claims, err := p.VerifyAccessToken(ctx, token, APIAudience)
		if err != nil || claims.ClientID != c.id.String() || claims.GrantID != "" {
			return inactive, nil //nolint:nilerr // a token that does not verify is inactive
		}
		return introspection{
			Active: true, Scope: claims.Scope, ClientID: claims.ClientID, Subject: claims.Subject,
			Expiry: claims.Expiry.Time().Unix(), IssuedAt: unixTime(claims.IssuedAt), TokenType: "Bearer",
			Audience: APIAudience, Issuer: p.issuer,
		}, nil
	}

	if strings.HasPrefix(token, RefreshTokenPrefix) {
		row, err := p.st.Queries().GetRefreshToken(ctx, session.HashToken(token))
		if errors.Is(err, pgx.ErrNoRows) {
			return inactive, nil
		}
		if err != nil {
			return inactive, err
		}
		g, rt := row.Grant, row.RefreshToken
		if g.ApplicationID != c.id || rt.UsedTime != nil || !p.now().Before(rt.Expiry) {
			return inactive, nil
		}
		u, reason, err := p.grantLive(ctx, g)
		if err != nil || reason != "" {
			return inactive, err
		}
		return introspection{
			Active: true, Scope: strings.Join(currentScopes(g.Scopes, *c.application), " "), ClientID: c.id.String(), Subject: u.ID.String(),
			Expiry: rt.Expiry.Unix(), IssuedAt: rt.CreateTime.Unix(), TokenType: tokenTypeRefresh,
			Audience: c.id.String(), Issuer: p.issuer,
		}, nil
	}

	claims, g, u, err := p.VerifyGrantAccessToken(ctx, token)
	if errors.Is(err, ErrInvalidToken) || (err == nil && claims.ClientID != c.id.String()) {
		return inactive, nil
	}
	if err != nil {
		return inactive, err
	}
	// Only the scopes the grant still holds.
	var scopes []string
	for _, s := range strings.Fields(claims.Scope) {
		if slices.Contains(g.Scopes, s) {
			scopes = append(scopes, s)
		}
	}
	return introspection{
		Active: true, Scope: strings.Join(scopes, " "), ClientID: claims.ClientID, Subject: u.ID.String(),
		Expiry: claims.Expiry.Time().Unix(), IssuedAt: unixTime(claims.IssuedAt), TokenType: "Bearer",
		Audience: accessAudience(g.ApplicationID), Issuer: p.issuer,
	}, nil
}

// unixTime is an optional claim's time, 0 (omitted) when absent.
func unixTime(d *jwt.NumericDate) int64 {
	if d == nil {
		return 0
	}
	return d.Time().Unix()
}
