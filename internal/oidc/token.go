package oidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/web"
)

// GrantClientCredentials is the client_credentials grant type.
const GrantClientCredentials = "client_credentials"

// APIAudience is the audience, and the scope that requests it, of tokens for
// Katra's own management API (DESIGN.md section 9).
const APIAudience = "katra-api"

// Timing.
const (
	// ServiceTokenLifetime is how long a client_credentials token lasts.
	ServiceTokenLifetime = 10 * time.Minute
	// maxAssertionLifetime bounds how far ahead a client assertion's "exp"
	// may be, which bounds how long its jti must be remembered.
	maxAssertionLifetime = 10 * time.Minute
	clockSkew            = time.Minute
	maxTokenRequest      = 64 << 10
)

const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// oauthError is an RFC 6749 section 5.2 error.
type oauthError struct {
	status int
	Code   string `json:"error"`
	Desc   string `json:"error_description,omitempty"`
	basic  bool   // the client tried HTTP Basic: answer 401 with a challenge
}

func (e *oauthError) Error() string { return e.Code + ": " + e.Desc }

func errInvalidRequest(desc string) *oauthError {
	return &oauthError{status: http.StatusBadRequest, Code: "invalid_request", Desc: desc}
}

func errInvalidClient(basic bool) *oauthError {
	return &oauthError{status: http.StatusUnauthorized, Code: "invalid_client", Desc: "Client authentication failed.", basic: basic}
}

func writeOAuthError(w http.ResponseWriter, e *oauthError) {
	if e.basic {
		w.Header().Set("WWW-Authenticate", `Basic realm="katra"`)
	}
	noStore(w)
	web.WriteJSONBody(w, e.status, e)
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// client is an authenticated client.
type client struct {
	id             uuid.UUID
	serviceAccount *directory.ServiceAccount
	application    *directory.Application
	method         string
	keyID          uuid.UUID
}

func (c client) owner() directory.ClientOwner {
	if c.serviceAccount != nil {
		return directory.ClientOwner{ServiceAccount: &c.id}
	}
	return directory.ClientOwner{Application: &c.id}
}

func (c client) actor(r *http.Request) audit.Actor {
	cl := web.ClientFrom(r.Context())
	a := audit.Actor{Type: audit.ActorAnonymous, SourceAddr: cl.Addr.String(), UserAgent: cl.UserAgent}
	if c.serviceAccount != nil {
		a.Type, a.ID = audit.ActorServiceAccount, &c.id
	}
	return a
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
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
	if c.method == directory.AuthNone {
		// Anyone can name a public client: its refusals are limited per
		// address (see refuse).
		until, err := p.throttle.LockedUntil(r.Context(), publicRefusalKey(r))
		if err != nil {
			p.internal(w, err)
			return
		}
		if !until.IsZero() {
			writeOAuthError(w, &oauthError{status: http.StatusTooManyRequests, Code: "temporarily_unavailable",
				Desc: "Too many refused token requests from this address. Try again later."})
			return
		}
	}
	switch form.Get("grant_type") {
	case GrantClientCredentials:
		p.clientCredentials(w, r, form, c)
	case directory.GrantAuthorizationCode:
		p.authorizationCode(w, r, form, c)
	case directory.GrantRefreshToken:
		p.refreshToken(w, r, form, c)
	case directory.GrantDeviceCode:
		p.deviceCode(w, r, form, c)
	case "":
		writeOAuthError(w, errInvalidRequest("grant_type is required."))
	default:
		writeOAuthError(w, &oauthError{status: http.StatusBadRequest, Code: "unsupported_grant_type"})
	}
}

// readTokenForm reads the form body. Parameters in the URL are ignored, and a
// parameter sent twice is refused (RFC 6749 section 3.2).
func readTokenForm(w http.ResponseWriter, r *http.Request) (url.Values, *oauthError) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, errInvalidRequest("Send the request as application/x-www-form-urlencoded.")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenRequest)
	if err := r.ParseForm(); err != nil {
		return nil, errInvalidRequest("The request body could not be read.")
	}
	for k, v := range r.PostForm {
		if len(v) > 1 {
			return nil, errInvalidRequest(k + " was sent more than once.")
		}
	}
	return r.PostForm, nil
}

// authenticateClient applies whichever single method the request uses: HTTP
// Basic (client_secret_basic), a signed assertion (private_key_jwt), or for
// a public client its client_id alone (none).
// Every failure looks the same to the client and is audited with the reason.
func (p *Provider) authenticateClient(r *http.Request, form url.Values) (client, *oauthError) {
	ctx := r.Context()
	user, pass, basic := r.BasicAuth()
	assertion := form.Get("client_assertion")
	if basic && assertion != "" {
		return client{}, errInvalidRequest("Use one client authentication method.")
	}
	fail := func(clientID, reason string) (client, *oauthError) {
		cl := web.ClientFrom(ctx)
		p.record(ctx, audit.Event{
			ActorType: audit.ActorAnonymous, Action: "client.authenticate", TargetType: "client", TargetID: clientID,
			Result: audit.Failure, SourceAddr: cl.Addr.String(), UserAgent: cl.UserAgent,
			Details: map[string]any{"reason": reason},
		})
		return client{}, errInvalidClient(basic)
	}

	switch {
	case basic:
		// RFC 6749 section 2.3.1: both halves are form-encoded.
		id, err1 := url.QueryUnescape(user)
		secret, err2 := url.QueryUnescape(pass)
		clientID, err3 := uuid.Parse(id)
		if err1 != nil || err2 != nil || err3 != nil {
			return fail(truncate(user), "malformed client_id")
		}
		if cid := form.Get("client_id"); cid != "" && cid != id {
			return client{}, errInvalidRequest("client_id does not match the authenticated client.")
		}
		c, reason := p.lookupClient(ctx, clientID)
		if reason != "" {
			return fail(id, reason)
		}
		if c.application != nil && c.method != directory.AuthSecretBasic {
			return fail(id, "client does not use client_secret_basic")
		}
		k, err := p.dir.SecretOwner(ctx, clientID, secret)
		if err != nil {
			return fail(id, "wrong or expired secret")
		}
		if k.Kind != directory.KeySecret {
			return fail(id, "not a secret")
		}
		c.keyID, c.method = k.ID, directory.AuthSecretBasic
		_ = p.dir.TouchClientKey(ctx, k.ID)
		return c, nil

	case assertion != "":
		if form.Get("client_assertion_type") != assertionType {
			return client{}, errInvalidRequest("client_assertion_type must be " + assertionType + ".")
		}
		return p.authenticateAssertion(r, form, assertion, fail)

	case form.Get("client_id") != "":
		id := form.Get("client_id")
		clientID, err := uuid.Parse(id)
		if err != nil {
			return fail(truncate(id), "malformed client_id")
		}
		c, reason := p.lookupClient(ctx, clientID)
		if reason != "" {
			return fail(id, reason)
		}
		if c.application == nil || c.method != directory.AuthNone {
			return fail(id, "client must authenticate")
		}
		return c, nil
	}
	return client{}, errInvalidClient(false)
}

// lookupClient finds a service account or application by ID. A non-empty
// reason means it cannot authenticate.
func (p *Provider) lookupClient(ctx context.Context, id uuid.UUID) (client, string) {
	if sa, err := p.dir.GetServiceAccount(ctx, id); err == nil {
		if sa.Disabled {
			return client{}, "service account disabled"
		}
		// A service account may hold either kind of key; the method is the
		// one it is using, checked by the caller.
		return client{id: id, serviceAccount: &sa, method: "any"}, ""
	} else if !errors.Is(err, directory.ErrNotFound) {
		return client{}, "lookup failed"
	}
	app, err := p.dir.GetApplication(ctx, id)
	if err != nil {
		return client{}, "unknown client"
	}
	if app.Disabled {
		return client{}, "application disabled"
	}
	return client{id: id, application: &app, method: app.TokenEndpointAuthMethod}, ""
}

type assertionClaims struct {
	jwt.Claims
}

func (p *Provider) authenticateAssertion(r *http.Request, form url.Values, assertion string,
	fail func(string, string) (client, *oauthError),
) (client, *oauthError) {
	ctx := r.Context()
	tok, err := jwt.ParseSigned(assertion, joseAlgorithms())
	if err != nil || len(tok.Headers) != 1 {
		return fail("", "malformed assertion")
	}
	var unverified jwt.Claims
	if err := tok.UnsafeClaimsWithoutVerification(&unverified); err != nil {
		return fail("", "malformed assertion")
	}
	clientID, err := uuid.Parse(unverified.Subject)
	if err != nil || unverified.Issuer != unverified.Subject {
		return fail(truncate(unverified.Subject), "assertion iss and sub must both be the client_id")
	}
	id := clientID.String()
	if cid := form.Get("client_id"); cid != "" && cid != id {
		return client{}, errInvalidRequest("client_id does not match the assertion.")
	}
	c, reason := p.lookupClient(ctx, clientID)
	if reason != "" {
		return fail(id, reason)
	}
	if c.application != nil && c.method != directory.AuthPrivateKeyJWT {
		return fail(id, "client does not use private_key_jwt")
	}
	keys, err := p.dir.ActivePublicKeys(ctx, c.owner())
	if err != nil {
		return fail(id, "lookup failed")
	}
	h := tok.Headers[0]
	var claims assertionClaims
	verified := false
	for _, k := range keys {
		if k.JWK.Algorithm != h.Algorithm || (h.KeyID != "" && h.KeyID != k.JWK.KeyID) {
			continue
		}
		if tok.Claims(k.JWK.Key, &claims) == nil {
			verified, c.keyID = true, k.ID
			break
		}
	}
	if !verified {
		return fail(id, "no registered key verifies the assertion")
	}
	now := p.now()
	if err := claims.ValidateWithLeeway(jwt.Expected{
		Issuer: id, Subject: id, AnyAudience: jwt.Audience{p.issuer, p.issuer + TokenPath}, Time: now,
	}, clockSkew); err != nil {
		return fail(id, "assertion claims: "+err.Error())
	}
	if claims.Expiry == nil || claims.Expiry.Time().After(now.Add(maxAssertionLifetime+clockSkew)) {
		return fail(id, fmt.Sprintf("assertion exp must be set and at most %s ahead", maxAssertionLifetime))
	}
	if claims.ID == "" || len(claims.ID) > 256 {
		return fail(id, "assertion jti must be set")
	}
	n, err := p.st.Queries().UseClientAssertion(ctx, db.UseClientAssertionParams{
		ClientID: id, Jti: claims.ID, Expiry: claims.Expiry.Time().Add(clockSkew),
	})
	if err != nil {
		return fail(id, "replay check failed")
	}
	if n == 0 {
		return fail(id, "assertion replayed")
	}
	c.method = directory.AuthPrivateKeyJWT
	_ = p.dir.TouchClientKey(ctx, c.keyID)
	return c, nil
}

func joseAlgorithms() []jose.SignatureAlgorithm {
	out := make([]jose.SignatureAlgorithm, len(signing.Algorithms))
	for i, a := range signing.Algorithms {
		out[i] = jose.SignatureAlgorithm(a)
	}
	return out
}

// truncate makes caller-chosen text safe for the audit log and error
// descriptions: at most 64 bytes, printable ASCII only (others become '?').
func truncate(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

// AccessClaims are the claims of an RFC 9068 access token. Tokens for
// applications carry the sign-in and the grant; service account tokens do not.
type AccessClaims struct {
	Issuer   string           `json:"iss"`
	Subject  string           `json:"sub"`
	Audience jwt.Audience     `json:"aud"`
	ClientID string           `json:"client_id"`
	IssuedAt *jwt.NumericDate `json:"iat"`
	Expiry   *jwt.NumericDate `json:"exp"`
	ID       string           `json:"jti"`
	Scope    string           `json:"scope,omitempty"`
	AuthTime *jwt.NumericDate `json:"auth_time,omitempty"`
	ACR      string           `json:"acr,omitempty"`
	GrantID  string           `json:"grant_id,omitempty"`
}

func (p *Provider) clientCredentials(w http.ResponseWriter, r *http.Request, form url.Values, c client) {
	ctx := r.Context()
	if c.serviceAccount == nil {
		writeOAuthError(w, &oauthError{status: http.StatusBadRequest, Code: "unauthorized_client",
			Desc: "Only service accounts use client_credentials."})
		return
	}
	scopes := strings.Fields(form.Get("scope"))
	if len(scopes) == 0 {
		scopes = []string{APIAudience}
	}
	for _, s := range scopes {
		if s != APIAudience {
			writeOAuthError(w, &oauthError{status: http.StatusBadRequest, Code: "invalid_scope",
				Desc: "The only scope a service account can request is " + APIAudience + "."})
			return
		}
	}
	roles, err := p.dir.ServiceAccountRoles(ctx, c.id)
	if err != nil {
		p.internal(w, err)
		return
	}
	if len(roles) == 0 {
		// Deny by default: a token for an API it may do nothing in.
		writeOAuthError(w, &oauthError{status: http.StatusBadRequest, Code: "invalid_scope",
			Desc: "This service account holds no role in Katra."})
		return
	}

	now := p.now()
	claims := AccessClaims{
		Issuer: p.issuer, Subject: c.id.String(), Audience: jwt.Audience{APIAudience}, ClientID: c.id.String(),
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(ServiceTokenLifetime)),
		ID: randomID(), Scope: APIAudience,
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		p.internal(w, err)
		return
	}
	// Katra's own API is a first-party verifier: its tokens are ML-DSA only.
	token, err := p.keys.Sign(ctx, signing.MLDSA65, "at+jwt", payload)
	if err != nil {
		p.internal(w, err)
		return
	}
	p.record(ctx, c.actor(r).Event("token.issue", "service_account", c.id.String(), map[string]any{
		"grant_type": GrantClientCredentials, "client_auth": c.method, "audience": APIAudience,
		"algorithm": string(signing.MLDSA65), "jti": claims.ID,
	}))
	noStore(w)
	web.WriteJSONBody(w, http.StatusOK, map[string]any{
		"access_token": token, "token_type": "Bearer", "expires_in": int(ServiceTokenLifetime / time.Second),
		"scope": APIAudience,
	})
}

// VerifyAccessToken checks an access token Katra issued for audience: ML-DSA
// signed by a published key, typ at+jwt, this issuer, not expired.
func (p *Provider) VerifyAccessToken(ctx context.Context, token, audience string) (AccessClaims, error) {
	c, err := p.verifyJWT(ctx, token, signing.MLDSA65)
	if err != nil {
		return AccessClaims{}, err
	}
	if !c.Audience.Contains(audience) {
		return AccessClaims{}, errors.New("wrong audience")
	}
	return c, nil
}

// verifyJWT checks an access token's signature (by a published key of one of
// algs), typ at+jwt, issuer and times.
func (p *Provider) verifyJWT(ctx context.Context, token string, algs ...signing.Algorithm) (AccessClaims, error) {
	payload, h, err := p.keys.VerifyHeader(ctx, token, algs...)
	if err != nil {
		return AccessClaims{}, err
	}
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, "at+jwt") {
		return AccessClaims{}, errors.New("not an access token")
	}
	var c AccessClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return AccessClaims{}, err
	}
	now := p.now()
	switch {
	case c.Issuer != p.issuer:
		return AccessClaims{}, errors.New("wrong issuer")
	case c.Expiry == nil || !now.Before(c.Expiry.Time().Add(clockSkew)):
		return AccessClaims{}, errors.New("expired")
	case c.IssuedAt != nil && c.IssuedAt.Time().After(now.Add(clockSkew)):
		return AccessClaims{}, errors.New("issued in the future")
	}
	return c, nil
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (p *Provider) record(ctx context.Context, ev audit.Event) {
	if err := p.st.InTx(ctx, func(q *db.Queries) error { return p.rec.Record(ctx, q, ev) }); err != nil {
		p.log.Error("recording audit event", "action", ev.Action, "error", err)
	}
}

func (p *Provider) internal(w http.ResponseWriter, err error) {
	p.log.Error("token endpoint", "error", err)
	writeOAuthError(w, &oauthError{status: http.StatusInternalServerError, Code: "server_error"})
}
