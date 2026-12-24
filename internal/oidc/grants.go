package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

// RefreshTokenPrefix starts every refresh token, so a leaked one is
// recognisable to secret scanners.
const RefreshTokenPrefix = "katra_rt_" //nolint:gosec // a prefix, not a credential

// Scopes with a meaning to the token endpoint.
const (
	scopeOpenID  = "openid"
	scopeOffline = "offline_access"
)

// ErrInvalidToken means an access token is not one Katra would honour now.
var ErrInvalidToken = errors.New("invalid access token")

// errReused means a code or refresh token was redeemed by someone else first.
var errReused = errors.New("already used")

func errInvalidGrant() *oauthError {
	return &oauthError{status: http.StatusBadRequest, Code: "invalid_grant",
		Desc: "The grant is invalid, expired, revoked or was issued to another client."}
}

func newRefreshToken() (string, []byte) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	t := RefreshTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return t, session.HashToken(t)
}

// validVerifier checks RFC 7636 section 4.1 syntax: 43 to 128 unreserved
// characters.
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, c := range []byte(v) {
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// pkceRefusal checks the verifier against the code's challenge. A challenge
// that was sent is always held to (RFC 9700 section 4.8), and a verifier for
// a code without one is refused.
func pkceRefusal(challenge *string, verifier string) string {
	switch {
	case challenge == nil && verifier != "":
		return "code_verifier sent for a code without a challenge"
	case challenge == nil:
		return ""
	case verifier == "":
		return "code_verifier missing"
	case !validVerifier(verifier):
		return "malformed code_verifier"
	}
	sum := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(*challenge)) != 1 {
		return "code_verifier does not match the challenge"
	}
	return ""
}

// PublicClientRefusals limits refused token requests (a bad code, refresh
// token or device code) from public clients, per source address: such a
// client authenticates with its client_id alone, so each refusal is an audit
// row anyone can write. 20 in 15 minutes is far beyond a working client;
// past it the address gets no answer but temporarily_unavailable for 5
// minutes, doubling up to an hour.
var PublicClientRefusals = throttle.Limit{Max: 20, Window: 15 * time.Minute, BaseLock: 5 * time.Minute, MaxLock: time.Hour}

func publicRefusalKey(r *http.Request) string {
	return "token-public:" + throttle.AddressKey(web.ClientFrom(r.Context()).Addr)
}

// refuse answers invalid_grant and audits why. A refusal for a public client
// counts against its address.
func (p *Provider) refuse(w http.ResponseWriter, r *http.Request, c client, grantType, reason string, details map[string]any) {
	ctx := r.Context()
	if c.method == directory.AuthNone {
		if err := p.throttle.Fail(ctx, publicRefusalKey(r), PublicClientRefusals); err != nil {
			p.internal(w, err)
			return
		}
	}
	d := map[string]any{"grant_type": grantType, "reason": reason}
	for k, v := range details {
		d[k] = v
	}
	p.record(ctx, withResult(c.actor(r).Event("token.issue", "application", c.id.String(), d), audit.Denied))
	writeOAuthError(w, errInvalidGrant())
}

// currentScopes keeps the scopes an application is still configured for:
// an administrator's narrowing applies to grants made before it.
func currentScopes(scopes []string, app directory.Application) []string {
	return slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return !slices.Contains(app.Scopes, s) })
}

func unauthorizedClient(grantType string) *oauthError {
	return &oauthError{status: http.StatusBadRequest, Code: "unauthorized_client",
		Desc: "This client may not use the " + grantType + " grant."}
}

// authorizationCode is grant_type=authorization_code.
func (p *Provider) authorizationCode(w http.ResponseWriter, r *http.Request, form url.Values, c client) {
	const gt = directory.GrantAuthorizationCode
	ctx := r.Context()
	app := c.application
	if app == nil || !slices.Contains(app.GrantTypes, gt) {
		writeOAuthError(w, unauthorizedClient(gt))
		return
	}
	code := form.Get("code")
	if code == "" {
		writeOAuthError(w, errInvalidRequest("code is required."))
		return
	}
	q := p.st.Queries()
	row, err := q.GetAuthorizationCode(ctx, session.HashToken(code))
	if errors.Is(err, pgx.ErrNoRows) {
		p.refuse(w, r, c, gt, "unknown code", nil)
		return
	}
	if err != nil {
		p.internal(w, err)
		return
	}
	now := p.now()
	ids := map[string]any{"code_id": row.ID.String()}
	switch {
	case row.ApplicationID != c.id:
		p.refuse(w, r, c, gt, "code issued to another client", ids)
		return
	case row.UsedTime != nil:
		p.codeReused(w, r, c, row.ID)
		return
	case !now.Before(row.Expiry):
		p.refuse(w, r, c, gt, "code expired", ids)
		return
	case form.Get("redirect_uri") != row.RedirectUri:
		p.refuse(w, r, c, gt, "redirect_uri does not match", ids)
		return
	}
	if reason := pkceRefusal(row.CodeChallenge, form.Get("code_verifier")); reason != "" {
		p.refuse(w, r, c, gt, reason, ids)
		return
	}
	u, err := q.GetUser(ctx, row.UserID)
	if err != nil {
		p.internal(w, err)
		return
	}
	if u.Status != identity.StatusActive {
		p.refuse(w, r, c, gt, "account "+u.Status, ids)
		return
	}
	// The sign-in must still stand, offline_access or not: a code from a
	// session that has since ended (logout, recovery, a new sign-in) is void.
	if ended, err := p.sessionEnded(ctx, row.SessionID); err != nil {
		p.internal(w, err)
		return
	} else if ended {
		p.refuse(w, r, c, gt, "session ended", ids)
		return
	}

	// The sign-in this code came from: the tokens of this authorization, and
	// every refresh on its chain, carry it, whichever grant they share.
	a := db.GrantAuthorization{
		ID: uuid.Must(uuid.NewV7()), CodeID: &row.ID, AuthTime: row.AuthTime, Acr: row.Acr, Amr: row.Amr,
		Aaguid: row.Aaguid, CreateTime: now,
	}
	g := db.Grant{UserID: u.ID, ApplicationID: app.ID, Scopes: row.Scopes, CreateTime: now}
	// offline_access lets the grant outlive the browser session. A
	// session-bound grant is shared by the application's authorizations in
	// the session for the same scopes, as a set: they are kept sorted.
	if !slices.Contains(row.Scopes, scopeOffline) {
		g.SessionID = &row.SessionID
		// Never nil: pgx writes a nil slice as NULL, and a code may grant no
		// scopes at all.
		g.Scopes = append([]string{}, row.Scopes...)
		slices.Sort(g.Scopes)
	}
	// The tokens name their grant, so it is looked up before they are signed
	// and the transaction checks it is still the one: an authorization racing
	// in the same session may have made it first, or it may have been revoked
	// since. Then the work is done again with the grant as it is.
	for attempt := 1; ; attempt++ {
		var reused bool
		g.ID, reused, err = p.sessionGrant(ctx, g)
		if err != nil {
			p.internal(w, err)
			return
		}
		t, err := p.mintTokens(ctx, *app, g, a, u, row.Scopes, row.Nonce)
		if err != nil {
			p.internal(w, err)
			return
		}
		err = p.st.InTx(ctx, func(q *db.Queries) error {
			// The row lock makes a racing second redemption wait for this one,
			// then find the grant to revoke.
			if n, err := q.UseAuthorizationCode(ctx, db.UseAuthorizationCodeParams{ID: row.ID, UsedTime: now}); err != nil {
				return err
			} else if n != 1 {
				return errReused
			}
			if err := saveGrant(ctx, q, g, reused, a); err != nil {
				return err
			}
			if err := p.storeRefreshToken(ctx, q, *app, g.ID, a.ID, t.refreshHash); err != nil {
				return err
			}
			return p.rec.Record(ctx, q, c.actor(r).Event("token.issue", "application", app.ID.String(), t.details(gt, g, map[string]any{
				"code_id": row.ID.String(), "authorization_id": a.ID.String(), "grant_reused": reused,
			})))
		})
		if errors.Is(err, errGrantChanged) && attempt < 3 {
			continue
		}
		if errors.Is(err, errReused) {
			p.codeReused(w, r, c, row.ID)
			return
		}
		if err != nil {
			p.internal(w, err)
			return
		}
		t.write(w, *app)
		return
	}
}

// errGrantChanged means the grant a session holds for an application changed
// between looking it up and saving to it.
var errGrantChanged = errors.New("session grant changed")

// sessionGrant is the ID grant g will have: the live grant its session
// already holds for the application and scopes (reused true), or a new one.
// An offline grant is always new.
func (p *Provider) sessionGrant(ctx context.Context, g db.Grant) (uuid.UUID, bool, error) {
	if g.SessionID != nil {
		found, err := p.st.Queries().FindSessionGrant(ctx, db.FindSessionGrantParams{
			SessionID: g.SessionID, ApplicationID: g.ApplicationID, Scopes: g.Scopes,
		})
		if err == nil {
			return found.ID, true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, false, err
		}
	}
	return uuid.Must(uuid.NewV7()), false, nil
}

// saveGrant makes grant g, or for a session-bound one takes the live grant
// its session holds for the application and scopes, and records
// authorization a on it. reused says g.ID is that of a grant sessionGrant
// found. errGrantChanged means the grant saved to is not g.ID: the tokens
// already signed for g would name the wrong one.
func saveGrant(ctx context.Context, q *db.Queries, g db.Grant, reused bool, a db.GrantAuthorization) error {
	id := g.ID
	if reused {
		// The grant found may have been revoked since: a new one must not
		// take its ID.
		id = uuid.Must(uuid.NewV7())
	}
	saved, err := q.CreateOrReuseGrant(ctx, db.CreateOrReuseGrantParams{
		ID: id, UserID: g.UserID, ApplicationID: g.ApplicationID, Scopes: g.Scopes,
		SessionID: g.SessionID, CreateTime: g.CreateTime,
	})
	if err != nil {
		return err
	}
	if saved.ID != g.ID {
		return errGrantChanged
	}
	return q.CreateGrantAuthorization(ctx, db.CreateGrantAuthorizationParams{
		ID: a.ID, GrantID: g.ID, CodeID: a.CodeID, AuthTime: a.AuthTime, Acr: a.Acr, Amr: a.Amr, Aaguid: a.Aaguid,
		CreateTime: a.CreateTime,
	})
}

// codeReused revokes the grant a code redeemed a second time was saved to
// (RFC 6749 section 4.1.2), with every other authorization on it, and
// answers invalid_grant.
func (p *Provider) codeReused(w http.ResponseWriter, r *http.Request, c client, codeID uuid.UUID) {
	ctx := r.Context()
	err := p.st.InTx(ctx, func(q *db.Queries) error {
		grants, err := q.RevokeGrantByCode(ctx, db.RevokeGrantByCodeParams{CodeID: codeID, RevokedTime: p.now()})
		if err != nil {
			return err
		}
		for _, g := range grants {
			if err := p.rec.Record(ctx, q, c.actor(r).Event("grant.revoke", "grant", g.ID.String(),
				audit.GrantRevoked(g.UserID, g.ApplicationID, "authorization code reused", ""))); err != nil {
				return err
			}
		}
		return p.rec.Record(ctx, q, withResult(c.actor(r).Event("token.issue", "application", c.id.String(), map[string]any{
			"grant_type": directory.GrantAuthorizationCode, "reason": "code reused", "code_id": codeID.String(),
			"grants_revoked": len(grants),
		}), audit.Denied))
	})
	if err != nil {
		p.internal(w, err)
		return
	}
	writeOAuthError(w, errInvalidGrant())
}

// refreshToken is grant_type=refresh_token.
func (p *Provider) refreshToken(w http.ResponseWriter, r *http.Request, form url.Values, c client) {
	const gt = directory.GrantRefreshToken
	ctx := r.Context()
	app := c.application
	if app == nil || !slices.Contains(app.GrantTypes, gt) {
		writeOAuthError(w, unauthorizedClient(gt))
		return
	}
	token := form.Get("refresh_token")
	if token == "" {
		writeOAuthError(w, errInvalidRequest("refresh_token is required."))
		return
	}
	row, err := p.st.Queries().GetRefreshToken(ctx, session.HashToken(token))
	if errors.Is(err, pgx.ErrNoRows) {
		p.refuse(w, r, c, gt, "unknown refresh token", nil)
		return
	}
	if err != nil {
		p.internal(w, err)
		return
	}
	// The chain's own authorization decides the sign-in its tokens carry,
	// whatever else the grant has been authorized for since.
	g, rt, a := row.Grant, row.RefreshToken, row.GrantAuthorization
	g.Scopes = currentScopes(g.Scopes, *app)
	ids := map[string]any{"grant_id": g.ID.String(), "refresh_token_id": rt.ID.String(), "authorization_id": a.ID.String()}
	switch {
	case g.ApplicationID != c.id:
		p.refuse(w, r, c, gt, "refresh token issued to another client", ids)
		return
	case rt.UsedTime != nil:
		p.refreshReused(w, r, c, g.ID)
		return
	case !p.now().Before(rt.Expiry):
		p.refuse(w, r, c, gt, "refresh token expired", ids)
		return
	}
	u, reason, err := p.grantLive(ctx, g)
	if err != nil {
		p.internal(w, err)
		return
	}
	if reason == "" {
		reason, err = p.policyRefusal(ctx, *app, g.UserID, a)
		if err != nil {
			p.internal(w, err)
			return
		}
	}
	if reason != "" {
		p.refuse(w, r, c, gt, reason, ids)
		return
	}

	// A refresh may narrow the scopes, for these tokens only; the grant and
	// its refresh tokens keep them all (RFC 6749 section 6).
	scopes := g.Scopes
	if s := form.Get("scope"); s != "" {
		scopes = nil
		for _, sc := range strings.Fields(s) {
			if !slices.Contains(g.Scopes, sc) {
				writeOAuthError(w, &oauthError{status: http.StatusBadRequest, Code: "invalid_scope",
					Desc: "A refresh can only narrow the scopes granted."})
				return
			}
			if !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
	}
	t, err := p.mintTokens(ctx, *app, g, a, u, scopes, nil)
	if err != nil {
		p.internal(w, err)
		return
	}
	err = p.st.InTx(ctx, func(q *db.Queries) error {
		if n, err := q.UseRefreshToken(ctx, db.UseRefreshTokenParams{ID: rt.ID, UsedTime: p.now()}); err != nil {
			return err
		} else if n != 1 {
			return errReused
		}
		if err := p.storeRefreshToken(ctx, q, *app, g.ID, a.ID, t.refreshHash); err != nil {
			return err
		}
		return p.rec.Record(ctx, q, c.actor(r).Event("token.issue", "application", app.ID.String(), t.details(gt, g, map[string]any{
			"refresh_token_id": rt.ID.String(), "authorization_id": a.ID.String(),
		})))
	})
	if errors.Is(err, errReused) {
		p.refreshReused(w, r, c, g.ID)
		return
	}
	if err != nil {
		p.internal(w, err)
		return
	}
	t.write(w, *app)
}

// refreshReused revokes a grant whose rotated-out refresh token came back:
// either the client or an attacker holds a copy. The whole grant goes, every
// chain on it: for a session-bound grant, every tab of the application in
// that browser session is signed out of it.
func (p *Provider) refreshReused(w http.ResponseWriter, r *http.Request, c client, grantID uuid.UUID) {
	if err := p.revokeGrant(r.Context(), grantID, c.actor(r), "refresh token reused"); err != nil {
		p.internal(w, err)
		return
	}
	writeOAuthError(w, errInvalidGrant())
}

// revokeGrant ends a grant: the refresh tokens of every authorization on it
// stop working, and its access tokens fail at UserInfo. Revoking one already
// revoked is not an error.
func (p *Provider) revokeGrant(ctx context.Context, grantID uuid.UUID, actor audit.Actor, reason string) error {
	return p.st.InTx(ctx, func(q *db.Queries) error {
		grants, err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: grantID, RevokedTime: p.now()})
		if err != nil || len(grants) == 0 {
			return err
		}
		g := grants[0]
		return p.rec.Record(ctx, q, actor.Event("grant.revoke", "grant", g.ID.String(), audit.GrantRevoked(g.UserID, g.ApplicationID, reason, "")))
	})
}

// DisconnectApplication revokes every grant a person holds for an
// application, in every session, offline and device grants included, with an
// audit event for each. It returns how many it revoked: none means the
// person was not connected to it.
func (p *Provider) DisconnectApplication(ctx context.Context, userID, appID uuid.UUID, actor audit.Actor, reason string) (int, error) {
	var n int
	err := p.st.InTx(ctx, func(q *db.Queries) error {
		grants, err := q.RevokeUserApplicationGrants(ctx, db.RevokeUserApplicationGrantsParams{
			UserID: userID, ApplicationID: appID, RevokedTime: p.now(),
		})
		if err != nil {
			return err
		}
		for _, g := range grants {
			if err := p.rec.Record(ctx, q, actor.Event("grant.revoke", "grant", g.ID.String(), audit.GrantRevoked(userID, appID, reason, ""))); err != nil {
				return err
			}
		}
		n = len(grants)
		return nil
	})
	return n, err
}

// grantLive checks that a grant still stands: not revoked, its browser
// session (unless offline) alive, its person active. A non-empty reason says
// why it does not.
func (p *Provider) grantLive(ctx context.Context, g db.Grant) (db.User, string, error) {
	if g.RevokedTime != nil {
		return db.User{}, "grant revoked", nil
	}
	q := p.st.Queries()
	if g.SessionID != nil {
		ended, err := p.sessionEnded(ctx, *g.SessionID)
		if err != nil {
			return db.User{}, "", err
		}
		if ended {
			return db.User{}, "session ended", nil
		}
	}
	u, err := q.GetUser(ctx, g.UserID)
	if err != nil {
		return db.User{}, "", err
	}
	if u.Status != identity.StatusActive {
		return db.User{}, "account " + u.Status, nil
	}
	return u, "", nil
}

// sessionEnded reports whether a browser session is gone, revoked or
// expired, on Katra's clock.
func (p *Provider) sessionEnded(ctx context.Context, id uuid.UUID) (bool, error) {
	s, err := p.st.Queries().GetGrantSession(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	now := p.now()
	return s.RevokedTime != nil || !now.Before(s.IdleExpiry) || !now.Before(s.AbsoluteExpiry), nil
}

// grantSession is the sign-in an authorization came from, as the access
// package sees it. Never hardware, and no AAGUID: without verified
// attestation the model a passkey claims proves nothing (DESIGN.md section 6).
func grantSession(a db.GrantAuthorization) *access.Session {
	level := access.Assurance(strings.TrimPrefix(a.Acr, acrPrefix))
	if level == access.Hardware {
		level = access.Passkey
	}
	return &access.Session{Assurance: level, AuthTime: a.AuthTime}
}

// policyRefusal applies the application's access policy as it is now, and
// the post-quantum rule, to the sign-in of a person's authorization a. A
// step-up the policy would need is a refusal: a refresh cannot sign anyone in
// again.
func (p *Provider) policyRefusal(ctx context.Context, app directory.Application, userID uuid.UUID, a db.GrantAuthorization) (string, error) {
	if app.AccessPolicyID == nil {
		return "application has no access policy", nil
	}
	pol, err := p.dir.GetAccessPolicy(ctx, *app.AccessPolicyID)
	if err != nil {
		return "", err
	}
	groups, err := p.dir.UserGroups(ctx, userID)
	if err != nil {
		return "", err
	}
	policy := pol.Policy()
	d := access.Decide(policy, access.Subject{Groups: groups}, grantSession(a), p.now())
	switch {
	case d.StepUp != nil:
		return fmt.Sprintf("access policy needs a step-up (rule %d)", d.Rule), nil
	case !d.Allowed:
		return fmt.Sprintf("access policy denies (rule %d)", d.Rule), nil
	}
	return p.postQuantumRefusal(app, policy), nil
}

// postQuantumRefusal says why an application gets no tokens under
// require_post_quantum (the installation's or the policy's), or "".
func (p *Provider) postQuantumRefusal(app directory.Application, policy *access.Policy) string {
	if signing.Algorithm(app.SigningAlgorithm).PostQuantum() {
		return ""
	}
	switch {
	case p.pq:
		return "oidc.require_post_quantum: application signs with " + app.SigningAlgorithm
	case policy.RequirePostQuantum:
		return "access policy requires post-quantum: application signs with " + app.SigningAlgorithm
	}
	return ""
}

// storeRefreshToken saves a refresh token minted for a grant, on the chain of
// its authorization authzID; hash is nil when none was.
func (p *Provider) storeRefreshToken(ctx context.Context, q *db.Queries, app directory.Application, grantID, authzID uuid.UUID, hash []byte) error {
	if hash == nil {
		return nil
	}
	now := p.now()
	return q.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{
		ID: uuid.Must(uuid.NewV7()), TokenHash: hash, GrantID: grantID, AuthorizationID: authzID, CreateTime: now,
		Expiry: now.Add(app.RefreshTokenLifetime),
	})
}

// tokens are what one token response carries.
type tokens struct {
	access, id, refresh string
	refreshHash         []byte
	scopes              []string
	jti                 string
	alg                 signing.Algorithm
}

func (t tokens) details(grantType string, g db.Grant, extra map[string]any) map[string]any {
	d := map[string]any{
		"grant_type": grantType, "grant_id": g.ID.String(), "user_id": g.UserID.String(), "scopes": t.scopes,
		"algorithm": string(t.alg), "jti": t.jti, "id_token": t.id != "", "refresh_token": t.refresh != "",
	}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func (t tokens) write(w http.ResponseWriter, app directory.Application) {
	out := map[string]any{
		"access_token": t.access, "token_type": "Bearer", "expires_in": int(app.AccessTokenLifetime / time.Second),
		"scope": strings.Join(t.scopes, " "),
	}
	if t.id != "" {
		out["id_token"] = t.id
	}
	if t.refresh != "" {
		out["refresh_token"] = t.refresh
	}
	noStore(w)
	web.WriteJSONBody(w, http.StatusOK, out)
}

// mintTokens signs an access token for scopes of grant g, an ID token when
// openid is among them, and makes a refresh token when the application has
// that grant type. They carry the sign-in of authorization a. The caller
// stores the refresh token's hash.
func (p *Provider) mintTokens(ctx context.Context, app directory.Application, g db.Grant, a db.GrantAuthorization, u db.User, scopes []string, nonce *string) (tokens, error) {
	now := p.now()
	alg := signing.Algorithm(app.SigningAlgorithm)
	t := tokens{scopes: scopes, jti: randomID(), alg: alg}
	payload, err := json.Marshal(AccessClaims{
		Issuer: p.issuer, Subject: u.ID.String(), Audience: jwt.Audience{accessAudience(app.ID)}, ClientID: app.ClientID(),
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(app.AccessTokenLifetime)), ID: t.jti,
		Scope: strings.Join(scopes, " "), AuthTime: jwt.NewNumericDate(a.AuthTime), ACR: a.Acr, GrantID: g.ID.String(),
	})
	if err != nil {
		return tokens{}, err
	}
	if t.access, err = p.keys.Sign(ctx, alg, "at+jwt", payload); err != nil {
		return tokens{}, err
	}
	if slices.Contains(scopes, scopeOpenID) {
		claims, err := p.scopeClaims(ctx, app.ID, u, scopes)
		if err != nil {
			return tokens{}, err
		}
		claims["iss"], claims["sub"], claims["aud"] = p.issuer, u.ID.String(), app.ClientID()
		claims["iat"], claims["exp"] = now.Unix(), now.Add(app.IDTokenLifetime).Unix()
		claims["auth_time"], claims["acr"], claims["amr"] = a.AuthTime.Unix(), a.Acr, a.Amr
		if nonce != nil {
			claims["nonce"] = *nonce
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			return tokens{}, err
		}
		if t.id, err = p.keys.Sign(ctx, alg, "JWT", payload); err != nil {
			return tokens{}, err
		}
	}
	// A grant bound to a browser session renews while the session lives; one
	// without a session (device grants) renews only with offline_access.
	if slices.Contains(app.GrantTypes, directory.GrantRefreshToken) && (g.SessionID != nil || slices.Contains(g.Scopes, scopeOffline)) {
		t.refresh, t.refreshHash = newRefreshToken()
	}
	return t, nil
}

// scopeClaims are the claims the granted scopes release, the same in ID
// tokens and at UserInfo.
func (p *Provider) scopeClaims(ctx context.Context, appID uuid.UUID, u db.User, scopes []string) (map[string]any, error) {
	out := map[string]any{}
	if slices.Contains(scopes, "profile") {
		if u.DisplayName != "" {
			out["name"] = u.DisplayName
		}
		out["preferred_username"] = u.Username
	}
	if slices.Contains(scopes, "email") && u.Email != nil && *u.Email != "" {
		out["email"], out["email_verified"] = *u.Email, u.EmailVerified
	}
	if slices.Contains(scopes, "groups") {
		ids, err := p.dir.UserGroups(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		names, err := p.st.Queries().VisibleGroupNames(ctx, db.VisibleGroupNamesParams{ApplicationID: appID, GroupIds: ids})
		if err != nil {
			return nil, err
		}
		if names == nil {
			names = []string{}
		}
		out["groups"] = names
	}
	return out, nil
}

// VerifyGrantAccessToken checks an access token Katra issued to an
// application: signed by a published key of any algorithm, typ at+jwt, this
// issuer, not expired, and its grant still standing (not revoked, its session
// alive unless offline, its person active, its application enabled). Errors
// wrapping ErrInvalidToken are the token's fault; others are Katra's.
func (p *Provider) VerifyGrantAccessToken(ctx context.Context, token string) (AccessClaims, db.Grant, db.User, error) {
	invalid := func(reason string) (AccessClaims, db.Grant, db.User, error) {
		return AccessClaims{}, db.Grant{}, db.User{}, fmt.Errorf("%w: %s", ErrInvalidToken, reason)
	}
	c, err := p.verifyJWT(ctx, token, signing.Algorithms...)
	if err != nil {
		return invalid(err.Error())
	}
	g, u, err := p.VerifyGrant(ctx, c)
	return c, g, u, err
}

// VerifyGrant checks that the grant an access token's verified claims c
// name still stands: not revoked, its session alive unless offline, its
// person active, its application enabled. It returns the grant with the
// scopes it still holds. Errors wrapping ErrInvalidToken are the token's
// fault; others are Katra's.
func (p *Provider) VerifyGrant(ctx context.Context, c AccessClaims) (db.Grant, db.User, error) {
	invalid := func(reason string) (db.Grant, db.User, error) {
		return db.Grant{}, db.User{}, fmt.Errorf("%w: %s", ErrInvalidToken, reason)
	}
	grantID, err := uuid.Parse(c.GrantID)
	if err != nil {
		return invalid("not issued for a grant")
	}
	g, err := p.st.Queries().GetGrant(ctx, grantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid("grant gone")
	}
	if err != nil {
		return db.Grant{}, db.User{}, err
	}
	if g.ApplicationID.String() != c.ClientID || !c.Audience.Contains(accessAudience(g.ApplicationID)) || g.UserID.String() != c.Subject {
		return invalid("claims do not match the grant")
	}
	u, reason, err := p.grantLive(ctx, g)
	if err != nil {
		return db.Grant{}, db.User{}, err
	}
	if reason != "" {
		return invalid(reason)
	}
	app, err := p.application(ctx, g.ApplicationID)
	if errors.Is(err, directory.ErrNotFound) || (err == nil && app.Disabled) {
		return invalid("application disabled")
	}
	if err != nil {
		return db.Grant{}, db.User{}, err
	}
	g.Scopes = currentScopes(g.Scopes, app)
	return g, u, nil
}

// userInfo is GET and POST /oauth2/userinfo. The access token comes in the
// Authorization header only (RFC 6750 section 2.1).
func (p *Provider) userInfo(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	anyOrigin(w)
	noStore(w)
	auth := r.Header.Get("Authorization")
	if auth == "" {
		bearerError(w, http.StatusUnauthorized, "", "")
		return
	}
	scheme, token, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		bearerError(w, http.StatusBadRequest, "invalid_request", "Send the access token as Authorization: Bearer.")
		return
	}
	c, g, u, err := p.VerifyGrantAccessToken(ctx, token)
	if errors.Is(err, ErrInvalidToken) {
		bearerError(w, http.StatusUnauthorized, "invalid_token", "The access token is invalid, expired or revoked.")
		return
	}
	if err != nil {
		p.log.ErrorContext(ctx, "userinfo endpoint", "error", err)
		bearerError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	var scopes []string
	for _, s := range strings.Fields(c.Scope) {
		if slices.Contains(g.Scopes, s) {
			scopes = append(scopes, s)
		}
	}
	if !slices.Contains(scopes, scopeOpenID) {
		bearerError(w, http.StatusForbidden, "insufficient_scope", "UserInfo needs the openid scope.")
		return
	}
	claims, err := p.scopeClaims(ctx, g.ApplicationID, u, scopes)
	if err != nil {
		p.log.ErrorContext(ctx, "userinfo endpoint", "error", err)
		bearerError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	claims["sub"] = u.ID.String()
	web.WriteJSONBody(w, http.StatusOK, claims)
}

// bearerError answers with an RFC 6750 section 3 challenge. Without a code,
// the request carried no token at all.
func bearerError(w http.ResponseWriter, status int, code, desc string) {
	challenge := `Bearer realm="katra"`
	if code != "" {
		challenge += fmt.Sprintf(`, error=%q`, code)
	}
	if desc != "" {
		challenge += fmt.Sprintf(`, error_description=%q`, desc)
	}
	w.Header().Set("WWW-Authenticate", challenge)
	if code == "" {
		w.WriteHeader(status)
		return
	}
	web.WriteJSONBody(w, status, &oauthError{Code: code, Desc: desc})
}
