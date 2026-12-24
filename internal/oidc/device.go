package oidc

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

// Device flow paths (RFC 8628).
const (
	DeviceAuthorizationPath = "/oauth2/device_authorization"
	// DeviceVerificationPath is the login app's page where a person enters
	// a user code: the verification_uri.
	DeviceVerificationPath = "/login/device"
)

// Device flow timing (DESIGN.md section 7).
const (
	// DeviceCodeLifetime is how long a device code and its user code last.
	DeviceCodeLifetime = 10 * time.Minute
	// DevicePollInterval is how often a device may poll at first.
	DevicePollInterval = 5 * time.Second
	// deviceSlowDown is what each slow_down adds to the interval.
	deviceSlowDown = 5 * time.Second
)

// User codes are 8 letters from 20 consonants (RFC 8628 section 6.1): no
// vowels, so no words, and nothing that looks like a digit. 20^8 is about
// 2^34, against guessing that code entry throttles per address.
const (
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	userCodeLength   = 8
)

// Device authorization states; approving sets "approved" in SQL.
const (
	devicePending = "pending"
	deviceDenied  = "denied"
)

// ErrNoDevice means a user code is not one a person can answer now: unknown,
// expired, already answered, or its application gone or disabled.
var ErrNoDevice = errors.New("no such device authorization")

// newUserCode returns a normalised user code (no hyphen), uniformly random.
func newUserCode() string {
	out := make([]byte, 0, userCodeLength)
	buf := make([]byte, 16)
	for len(out) < userCodeLength {
		_, _ = rand.Read(buf)
		for _, b := range buf {
			// 240 is the largest multiple of 20 a byte holds: no bias.
			if b < 240 && len(out) < userCodeLength {
				out = append(out, userCodeAlphabet[b%20])
			}
		}
	}
	return string(out)
}

// formatUserCode shows a normalised user code as XXXX-XXXX.
func formatUserCode(code string) string { return code[:4] + "-" + code[4:] }

// normaliseUserCode reads a user code as a person typed it: case, hyphens
// and spaces do not matter. ok is false when it cannot be a user code.
func normaliseUserCode(s string) (string, bool) {
	out := make([]byte, 0, userCodeLength)
	for _, c := range []byte(s) {
		switch {
		case c == '-' || c == ' ':
			continue
		case 'a' <= c && c <= 'z':
			c -= 'a' - 'A'
		}
		if strings.IndexByte(userCodeAlphabet, c) < 0 || len(out) == userCodeLength {
			return "", false
		}
		out = append(out, c)
	}
	return string(out), len(out) == userCodeLength
}

func deviceError(code, desc string) *oauthError {
	return &oauthError{status: http.StatusBadRequest, Code: code, Desc: desc}
}

// deviceAuthorization is POST /oauth2/device_authorization (RFC 8628 section
// 3.1). Clients authenticate as at the token endpoint; device applications
// are public, so that is their client_id.
func (p *Provider) deviceAuthorization(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	form, oe := readTokenForm(w, r)
	if oe != nil {
		writeOAuthError(w, oe)
		return
	}
	// Each request stores a row before anyone signs in, so they are limited
	// per address like anonymous authorization requests.
	key := "device-authorization:" + throttle.AddressKey(web.ClientFrom(ctx).Addr)
	until, err := p.throttle.LockedUntil(ctx, key)
	if err != nil {
		p.internal(w, err)
		return
	}
	if !until.IsZero() {
		writeOAuthError(w, &oauthError{status: http.StatusTooManyRequests, Code: "temporarily_unavailable",
			Desc: "Too many device authorization requests from this address. Try again later."})
		return
	}
	c, oe := p.authenticateClient(r, form)
	if oe != nil {
		writeOAuthError(w, oe)
		return
	}
	app := c.application
	if app == nil || !slices.Contains(app.GrantTypes, directory.GrantDeviceCode) {
		writeOAuthError(w, unauthorizedClient(directory.GrantDeviceCode))
		return
	}
	// Scopes the application is not configured for are dropped, not refused.
	scopes := []string{}
	for _, s := range strings.Fields(form.Get("scope")) {
		if slices.Contains(app.Scopes, s) && !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	if err := p.throttle.Fail(ctx, key, AnonymousAuthorize); err != nil {
		p.internal(w, err)
		return
	}

	now := p.now()
	deviceCode, deviceHash := session.NewToken()
	var userCode string
	for attempt := 1; ; attempt++ {
		userCode = newUserCode()
		err = p.st.Queries().CreateDeviceAuthorization(ctx, db.CreateDeviceAuthorizationParams{
			ID: uuid.Must(uuid.NewV7()), DeviceCodeHash: deviceHash, UserCodeHash: session.HashToken(userCode),
			ApplicationID: app.ID, Scopes: scopes, CreateTime: now, Expiry: now.Add(DeviceCodeLifetime),
			IntervalSeconds: int32(DevicePollInterval / time.Second),
		})
		// A user code still on record (live or recently expired) is drawn again.
		if err == nil || !store.IsUniqueViolation(err) || attempt == 3 {
			break
		}
	}
	if err != nil {
		p.internal(w, err)
		return
	}
	shown := formatUserCode(userCode)
	verification := p.issuer + DeviceVerificationPath
	noStore(w)
	web.WriteJSONBody(w, http.StatusOK, map[string]any{
		"device_code": deviceCode, "user_code": shown,
		"verification_uri":          verification,
		"verification_uri_complete": verification + "?" + url.Values{"code": {shown}}.Encode(),
		"expires_in":                int(DeviceCodeLifetime / time.Second),
		"interval":                  int(DevicePollInterval / time.Second),
	})
}

// deviceCode is grant_type=urn:ietf:params:oauth:grant-type:device_code
// (RFC 8628 section 3.4).
//
// A device grant is not bound to a browser session: the device has none, and
// the browser the person approved in is not the device's. So it gets a
// refresh token only when offline_access was granted (DESIGN.md section 7);
// then it lasts until it is revoked, the person is no longer active or the
// access policy refuses at a refresh. Otherwise the device gets an access
// (and ID) token and nothing to renew them with.
func (p *Provider) deviceCode(w http.ResponseWriter, r *http.Request, form url.Values, c client) {
	const gt = directory.GrantDeviceCode
	ctx := r.Context()
	app := c.application
	if app == nil || !slices.Contains(app.GrantTypes, gt) {
		writeOAuthError(w, unauthorizedClient(gt))
		return
	}
	code := form.Get("device_code")
	if code == "" {
		writeOAuthError(w, errInvalidRequest("device_code is required."))
		return
	}
	hash := session.HashToken(code)
	now := p.now()
	var row db.DeviceAuthorization
	var pending *oauthError
	err := p.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		if row, err = q.LockDeviceAuthorization(ctx, hash); err != nil {
			return err
		}
		if row.ApplicationID != c.id || row.UsedTime != nil || row.Status != devicePending || !now.Before(row.Expiry) {
			return nil
		}
		// Still waiting for the person. Polling sooner than the interval
		// raises it for this and every later poll (RFC 8628 section 3.5).
		interval := row.IntervalSeconds
		pending = deviceError("authorization_pending", "The person has not answered yet.")
		if row.LastPollTime != nil && now.Sub(*row.LastPollTime) < time.Duration(interval)*time.Second {
			interval += int32(deviceSlowDown / time.Second)
			pending = deviceError("slow_down", fmt.Sprintf("Poll at most every %d seconds.", interval))
		}
		return q.PollDeviceAuthorization(ctx, db.PollDeviceAuthorizationParams{ID: row.ID, LastPollTime: now, IntervalSeconds: interval})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		p.refuse(w, r, c, gt, "unknown device code", nil)
		return
	}
	if err != nil {
		p.internal(w, err)
		return
	}
	if pending != nil {
		writeOAuthError(w, pending)
		return
	}
	ids := map[string]any{"device_authorization_id": row.ID.String()}
	switch {
	case row.ApplicationID != c.id:
		p.refuse(w, r, c, gt, "device code issued to another client", ids)
		return
	case row.UsedTime != nil:
		p.deviceReused(w, r, c, hash)
		return
	case !now.Before(row.Expiry):
		writeOAuthError(w, deviceError("expired_token", "The device code has expired. Start again on the device."))
		return
	case row.Status == deviceDenied:
		writeOAuthError(w, deviceError("access_denied", "The request was denied."))
		return
	}

	// Approved: the table's checks guarantee who and how.
	// A device grant has no browser session and is never shared: each
	// approval makes its own.
	g := db.Grant{
		ID: uuid.Must(uuid.NewV7()), UserID: *row.UserID, ApplicationID: app.ID, CreateTime: now,
		// The application's scopes may have narrowed since the approval.
		Scopes: currentScopes(row.Scopes, *app),
	}
	a := db.GrantAuthorization{
		ID: uuid.Must(uuid.NewV7()), AuthTime: *row.AuthTime, Acr: *row.Acr, Amr: row.Amr, Aaguid: row.Aaguid, CreateTime: now,
	}
	u, reason, err := p.grantLive(ctx, g)
	if err == nil && reason == "" {
		reason, err = p.policyRefusal(ctx, *app, g.UserID, a)
	}
	if err != nil {
		p.internal(w, err)
		return
	}
	if reason != "" {
		p.refuse(w, r, c, gt, reason, ids)
		return
	}
	t, err := p.mintTokens(ctx, *app, g, a, u, g.Scopes, nil)
	if err != nil {
		p.internal(w, err)
		return
	}
	err = p.st.InTx(ctx, func(q *db.Queries) error {
		if err := saveGrant(ctx, q, g, false, a); err != nil {
			return err
		}
		// The row lock makes a racing second redemption wait for this one,
		// then find the grant to revoke.
		if n, err := q.UseDeviceAuthorization(ctx, db.UseDeviceAuthorizationParams{ID: row.ID, UsedTime: now, GrantID: &g.ID}); err != nil {
			return err
		} else if n != 1 {
			return errReused
		}
		if err := p.storeRefreshToken(ctx, q, *app, g.ID, a.ID, t.refreshHash); err != nil {
			return err
		}
		return p.rec.Record(ctx, q, c.actor(r).Event("token.issue", "application", app.ID.String(), t.details(gt, g, ids)))
	})
	if errors.Is(err, errReused) {
		p.deviceReused(w, r, c, hash)
		return
	}
	if err != nil {
		p.internal(w, err)
		return
	}
	t.write(w, *app)
}

// deviceReused revokes the grant made from a device code redeemed a second
// time, as for authorization codes: whoever redeemed it first may not be the
// device. It answers invalid_grant.
func (p *Provider) deviceReused(w http.ResponseWriter, r *http.Request, c client, hash []byte) {
	ctx := r.Context()
	err := p.st.InTx(ctx, func(q *db.Queries) error {
		row, err := q.LockDeviceAuthorization(ctx, hash)
		if err != nil {
			return err
		}
		n := 0
		if row.GrantID != nil {
			grants, err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: *row.GrantID, RevokedTime: p.now()})
			if err != nil {
				return err
			}
			n = len(grants)
			for _, g := range grants {
				if err := p.rec.Record(ctx, q, c.actor(r).Event("grant.revoke", "grant", g.ID.String(),
					audit.GrantRevoked(g.UserID, g.ApplicationID, "device code reused", ""))); err != nil {
					return err
				}
			}
		}
		return p.rec.Record(ctx, q, withResult(c.actor(r).Event("token.issue", "application", c.id.String(), map[string]any{
			"grant_type": directory.GrantDeviceCode, "reason": "device code reused",
			"device_authorization_id": row.ID.String(), "grants_revoked": n,
		}), audit.Denied))
	})
	if err != nil {
		p.internal(w, err)
		return
	}
	writeOAuthError(w, errInvalidGrant())
}

// DeviceRequest is what the login app's device page shows before the person
// answers.
type DeviceRequest struct {
	// Application is the application's display name.
	Application string
	// Scopes are the scopes the application would get.
	Scopes []string
	// UserCode is the code as the device shows it, XXXX-XXXX, for the
	// person to compare.
	UserCode string
}

// pendingDevice finds the device authorization a person can still answer by
// the user code they typed, with its application, or ErrNoDevice.
func (p *Provider) pendingDevice(ctx context.Context, userCode string) (db.DeviceAuthorization, directory.Application, string, error) {
	code, ok := normaliseUserCode(userCode)
	if !ok {
		return db.DeviceAuthorization{}, directory.Application{}, "", ErrNoDevice
	}
	row, err := p.st.Queries().GetDeviceAuthorizationByUserCode(ctx, session.HashToken(code))
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (row.Status != devicePending || !p.now().Before(row.Expiry))) {
		return db.DeviceAuthorization{}, directory.Application{}, "", ErrNoDevice
	}
	if err != nil {
		return db.DeviceAuthorization{}, directory.Application{}, "", err
	}
	app, err := p.application(ctx, row.ApplicationID)
	if errors.Is(err, directory.ErrNotFound) || (err == nil && (app.Disabled || !slices.Contains(app.GrantTypes, directory.GrantDeviceCode))) {
		return db.DeviceAuthorization{}, directory.Application{}, "", ErrNoDevice
	}
	if err != nil {
		return db.DeviceAuthorization{}, directory.Application{}, "", err
	}
	row.Scopes = slices.DeleteFunc(row.Scopes, func(s string) bool { return !slices.Contains(app.Scopes, s) })
	return row, app, code, nil
}

// DeviceRequest describes the device authorization a user code names, as a
// person typed it (case, hyphens and spaces do not matter). It returns
// ErrNoDevice for a code that cannot be answered now.
func (p *Provider) DeviceRequest(ctx context.Context, userCode string) (DeviceRequest, error) {
	row, app, code, err := p.pendingDevice(ctx, userCode)
	if err != nil {
		return DeviceRequest{}, err
	}
	return DeviceRequest{Application: p.displayName(ctx, app), Scopes: row.Scopes, UserCode: formatUserCode(code)}, nil
}

// DeviceOutcome is what came of a person's answer to a device authorization.
// The zero value means the answer was recorded as given.
type DeviceOutcome struct {
	// StepUp is set when the access policy needs a stronger or more recent
	// sign-in first. Nothing was decided: the person signs in again (at
	// StepUp.Assurance, when set) and answers again.
	StepUp *access.Requirement
	// Refusal says, for the person, why they may not approve. The device is
	// told access_denied.
	Refusal string
}

// AnswerDevice records the answer of the person signed in with s to the
// device authorization userCode names. Approving runs the checks the
// authorization endpoint runs: the person is active, the access policy allows
// (a step-up that a sign-in made for this request still does not meet is a
// refusal, so there is no loop), and the post-quantum rule holds. It returns
// ErrNoDevice for a code that cannot be answered now.
func (p *Provider) AnswerDevice(ctx context.Context, userCode string, s db.Session, approve bool, actor audit.Actor) (DeviceOutcome, error) {
	row, app, _, err := p.pendingDevice(ctx, userCode)
	if err != nil {
		return DeviceOutcome{}, err
	}
	now := p.now()
	details := map[string]any{"device_authorization_id": row.ID.String(), "session_id": s.ID.String(), "scopes": row.Scopes}
	deny := func(reason, refusal string) (DeviceOutcome, error) {
		details["reason"] = reason
		err := p.st.InTx(ctx, func(q *db.Queries) error {
			n, err := q.DenyDeviceAuthorization(ctx, db.DenyDeviceAuthorizationParams{ID: row.ID, UserID: &s.UserID, DecisionTime: now})
			if err != nil {
				return err
			}
			if n != 1 {
				return ErrNoDevice
			}
			return p.rec.Record(ctx, q, withResult(actor.Event("device.authorize", "application", app.ID.String(), details), audit.Denied))
		})
		return DeviceOutcome{Refusal: refusal}, err
	}
	if !approve {
		return deny("declined", "")
	}

	u, err := p.st.Queries().GetUser(ctx, s.UserID)
	if err != nil {
		return DeviceOutcome{}, err
	}
	if u.Status != identity.StatusActive {
		return deny("account "+u.Status, "This account can't approve devices.")
	}
	if app.AccessPolicyID == nil {
		return deny("application has no access policy", "This account may not use this application.")
	}
	pol, err := p.dir.GetAccessPolicy(ctx, *app.AccessPolicyID)
	if err != nil {
		return DeviceOutcome{}, err
	}
	groups, err := p.dir.UserGroups(ctx, u.ID)
	if err != nil {
		return DeviceOutcome{}, err
	}
	policy := pol.Policy()
	// No AAGUID, as at the authorization endpoint: without verified
	// attestation `hardware` stays out of reach (DESIGN.md section 6).
	sess := &access.Session{Assurance: access.Assurance(s.Assurance), AuthTime: s.AuthTime}
	d := access.Decide(policy, access.Subject{Groups: groups}, sess, now)
	switch {
	case d.StepUp != nil && row.StepUpTime != nil && !s.AuthTime.Before(*row.StepUpTime):
		// The person signed in again for this step-up and still falls short.
		return deny(fmt.Sprintf("step-up not met (rule %d)", d.Rule), "Your sign-in doesn't meet what this application requires.")
	case d.StepUp != nil:
		if err := p.st.Queries().SetDeviceStepUp(ctx, db.SetDeviceStepUpParams{ID: row.ID, StepUpTime: now}); err != nil {
			return DeviceOutcome{}, err
		}
		return DeviceOutcome{StepUp: d.StepUp}, nil
	case !d.Allowed:
		return deny(fmt.Sprintf("access policy denies (rule %d)", d.Rule), "This account may not use this application.")
	}
	if reason := p.postQuantumRefusal(app, policy); reason != "" {
		return deny(reason, "This application must sign its tokens with a post-quantum algorithm.")
	}

	acr := access.Effective(policy, sess).ACR()
	details["acr"] = acr
	err = p.st.InTx(ctx, func(q *db.Queries) error {
		n, err := q.ApproveDeviceAuthorization(ctx, db.ApproveDeviceAuthorizationParams{
			ID: row.ID, UserID: &u.ID, DecisionTime: now, AuthTime: s.AuthTime, Acr: acr, Amr: s.Amr, Aaguid: s.Aaguid,
		})
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNoDevice
		}
		return p.rec.Record(ctx, q, actor.Event("device.authorize", "application", app.ID.String(), details))
	})
	return DeviceOutcome{}, err
}
