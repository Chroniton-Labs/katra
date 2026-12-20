package oidc

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
)

// RevocationPath is the RFC 7009 revocation endpoint.
const RevocationPath = "/oauth2/revoke"

// revoke is POST /oauth2/revoke. Clients authenticate as at the token
// endpoint. A refresh or access token issued to the caller revokes its
// grant, which every authorization of the application in that browser
// session shares; anything else, including another client's token, is
// answered 200 and changes nothing (RFC 7009 section 2.2).
func (p *Provider) revoke(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	anyOrigin(w)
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
	token := form.Get("token")
	if token == "" {
		writeOAuthError(w, errInvalidRequest("token is required."))
		return
	}
	// token_type_hint is only a hint (section 2.1), and refresh tokens carry
	// a prefix, so it is not needed.
	grantID, ok, err := p.clientGrant(ctx, c, token)
	if err == nil && ok {
		err = p.revokeGrant(ctx, grantID, c.actor(r), "revoked by the application")
	}
	if err != nil {
		p.internal(w, err)
		return
	}
	noStore(w)
	w.WriteHeader(http.StatusOK)
}

// clientGrant finds the grant of a refresh or access token issued to
// application c, whatever state the token or grant is in. ok is false when
// token is not one of c's. Access tokens must still verify: an expired one
// names nothing.
func (p *Provider) clientGrant(ctx context.Context, c client, token string) (uuid.UUID, bool, error) {
	if c.application == nil {
		// A service account's tokens belong to no grant.
		return uuid.Nil, false, nil
	}
	if strings.HasPrefix(token, RefreshTokenPrefix) {
		row, err := p.st.Queries().GetRefreshToken(ctx, session.HashToken(token))
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, false, nil
		}
		if err != nil {
			return uuid.Nil, false, err
		}
		return row.Grant.ID, row.Grant.ApplicationID == c.id, nil
	}
	claims, err := p.verifyJWT(ctx, token, signing.Algorithms...)
	if err != nil || claims.ClientID != c.id.String() {
		return uuid.Nil, false, nil //nolint:nilerr // a token that does not verify is nobody's
	}
	grantID, err := uuid.Parse(claims.GrantID)
	if err != nil {
		return uuid.Nil, false, nil //nolint:nilerr // not issued for a grant
	}
	g, err := p.st.Queries().GetGrant(ctx, grantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, err
	}
	return g.ID, g.ApplicationID == c.id, nil
}
