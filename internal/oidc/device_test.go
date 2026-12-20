package oidc_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
)

type deviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
	Error                   string `json:"error"`
}

var userCodeShape = regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`)

// tv makes a device application anyone may use; mod adjusts it first.
func (e *env) tv(name string, mod func(*directory.ApplicationSpec)) rp {
	e.t.Helper()
	return rp{app: e.app(name, func(s *directory.ApplicationSpec) {
		s.Type, s.RedirectURIs = directory.AppDevice, nil
		s.GrantTypes = []string{directory.GrantDeviceCode, directory.GrantRefreshToken}
		s.Scopes = []string{"openid", "profile", "offline_access"}
		if mod != nil {
			mod(s)
		}
	})}
}

func (e *env) startDevice(c rp, scope string) (int, deviceAuthorization) {
	e.t.Helper()
	rec := e.postAs(oidc.DeviceAuthorizationPath, c, url.Values{"scope": {scope}})
	var out deviceAuthorization
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (e *env) device(c rp) deviceAuthorization {
	e.t.Helper()
	status, d := e.startDevice(c, "openid profile")
	if status != http.StatusOK {
		e.t.Fatalf("device authorization: %d %+v", status, d)
	}
	return d
}

func (e *env) poll(c rp, deviceCode string) (int, tokenResponse) {
	e.t.Helper()
	status, body, _ := e.tokenAs(c, url.Values{"grant_type": {directory.GrantDeviceCode}, "device_code": {deviceCode}})
	return status, body
}

func wantPoll(t *testing.T, code string) func(int, tokenResponse) {
	t.Helper()
	return func(status int, body tokenResponse) {
		t.Helper()
		if status != http.StatusBadRequest || body.Error != code {
			t.Fatalf("poll: %d %+v, want %s", status, body, code)
		}
	}
}

// session gives u a session signed in at authTime.
func (e *env) session(u db.User, assurance string, authTime time.Time) db.Session {
	e.t.Helper()
	row, err := e.st.Queries().GetLiveSession(context.Background(), session.HashToken(e.signIn(u, assurance, authTime, nil)))
	if err != nil {
		e.t.Fatal(err)
	}
	return row.Session
}

func (e *env) answer(code string, s db.Session, approve bool) oidc.DeviceOutcome {
	e.t.Helper()
	out, err := e.p.AnswerDevice(context.Background(), code, s, approve, audit.Actor{Type: audit.ActorUser, ID: &s.UserID})
	if err != nil {
		e.t.Fatalf("answer: %v", err)
	}
	return out
}

func TestIntegrationDeviceAuthorization(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	c := e.tv("tv", nil)

	status, d := e.startDevice(c, "openid email offline_access")
	if status != http.StatusOK || !userCodeShape.MatchString(d.UserCode) || len(d.DeviceCode) != 43 ||
		d.VerificationURI != issuer+"/login/device" ||
		d.VerificationURIComplete != issuer+"/login/device?code="+d.UserCode || d.ExpiresIn != 600 || d.Interval != 5 {
		t.Fatalf("device authorization: %d %+v", status, d)
	}
	// Both codes are stored as SHA-256 only; the user code without its hyphen.
	dh, uh := sha256.Sum256([]byte(d.DeviceCode)), sha256.Sum256([]byte(strings.ReplaceAll(d.UserCode, "-", "")))
	var scopes []string
	if err := e.st.Pool().QueryRow(ctx, `SELECT scopes FROM device_authorizations WHERE device_code_hash = $1 AND user_code_hash = $2`,
		dh[:], uh[:]).Scan(&scopes); err != nil {
		t.Fatalf("stored hashes: %v", err)
	}
	// Scopes the application is not configured for are dropped.
	if strings.Join(scopes, " ") != "openid offline_access" {
		t.Errorf("scopes %v", scopes)
	}

	// Only device applications use it.
	web := e.rp("web", nil)
	if rec := e.postAs(oidc.DeviceAuthorizationPath, web, url.Values{}); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "unauthorized_client") {
		t.Errorf("web application: %d %s", rec.Code, rec.Body)
	}
	if status, _ := e.startDevice(rp{app: directory.Application{ID: uuid.Must(uuid.NewV7())}}, ""); status != http.StatusUnauthorized {
		t.Errorf("unknown client: %d", status)
	}
	// And only they redeem device codes.
	if status, body := e.poll(web, d.DeviceCode); status != http.StatusBadRequest || body.Error != "unauthorized_client" {
		t.Errorf("web application polling: %d %+v", status, body)
	}
	// Another device application's code is not this one's.
	other := e.tv("other", nil)
	invalidGrant(t)(e.poll(other, d.DeviceCode))
	invalidGrant(t)(e.poll(c, "nonsense"))

}

func TestIntegrationDeviceUserCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	c := e.tv("tv", func(s *directory.ApplicationSpec) { s.DisplayName = "Living Room TV" })
	d := e.device(c)
	plain := strings.ReplaceAll(d.UserCode, "-", "")
	for _, typed := range []string{d.UserCode, strings.ToLower(d.UserCode), plain, strings.ToLower(plain[:3]) + " " + plain[3:],
		" " + plain[:4] + " - " + plain[4:] + " "} {
		got, err := e.p.DeviceRequest(ctx, typed)
		if err != nil || got.Application != "Living Room TV" || got.UserCode != d.UserCode || strings.Join(got.Scopes, " ") != "openid profile" {
			t.Errorf("%q: %+v %v", typed, got, err)
		}
	}
	for _, typed := range []string{"", plain[:7], plain + "B", "AEIO-UAEI", plain[:7] + "1", "ＢＣＤＦ-ＧＨＪＫ"} {
		if _, err := e.p.DeviceRequest(ctx, typed); !errors.Is(err, oidc.ErrNoDevice) {
			t.Errorf("%q: %v, want ErrNoDevice", typed, err)
		}
	}

}

func TestIntegrationDeviceFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	c := e.tv("tv", nil)
	status, d := e.startDevice(c, "openid profile offline_access")
	if status != http.StatusOK {
		t.Fatalf("device authorization: %d", status)
	}

	// Pending; polled again at once, slow down; the interval is now 10s.
	wantPoll(t, "authorization_pending")(e.poll(c, d.DeviceCode))
	wantPoll(t, "slow_down")(e.poll(c, d.DeviceCode))
	e.clock = e.clock.Add(5 * time.Second)
	wantPoll(t, "slow_down")(e.poll(c, d.DeviceCode))
	if n := e.count(`SELECT interval_seconds FROM device_authorizations`); n != 15 {
		t.Errorf("interval %d, want 15", n)
	}
	e.clock = e.clock.Add(15 * time.Second)
	wantPoll(t, "authorization_pending")(e.poll(c, d.DeviceCode))

	s := e.session(u, session.AssuranceMFA, e.clock.Add(-time.Minute))
	if out := e.answer(d.UserCode, s, true); out.StepUp != nil || out.Refusal != "" {
		t.Fatalf("approve: %+v", out)
	}
	// Answered: the code cannot be answered again.
	if _, err := e.p.DeviceRequest(context.Background(), d.UserCode); !errors.Is(err, oidc.ErrNoDevice) {
		t.Errorf("answered code: %v", err)
	}

	e.clock = e.clock.Add(15 * time.Second)
	status, tok := e.poll(c, d.DeviceCode)
	if status != http.StatusOK || tok.AccessToken == "" || tok.IDToken == "" || tok.RefreshToken == "" || tok.Scope != "openid profile offline_access" {
		t.Fatalf("tokens: %d %+v", status, tok)
	}
	// The grant is the approver's and bound to no browser session.
	_, claims := e.verified(tok.AccessToken, "RS256")
	if claims["sub"] != u.ID.String() || claims["acr"] != "urn:katra:acr:mfa" {
		t.Errorf("access token %v", claims)
	}
	if n := e.count(`SELECT count(*) FROM grants g JOIN grant_authorizations ga ON ga.grant_id = g.id
		WHERE g.user_id = $1 AND g.session_id IS NULL AND ga.code_id IS NULL`, u.ID); n != 1 {
		t.Errorf("%d session-less grants", n)
	}
	if rec := e.userinfo(http.MethodGet, "Bearer "+tok.AccessToken); rec.Code != http.StatusOK {
		t.Errorf("userinfo: %d", rec.Code)
	}
	// Signing out of the approving browser does not end the device's grant.
	if _, err := e.st.Queries().RevokeSession(context.Background(), db.RevokeSessionParams{ID: s.ID, UserID: u.ID}); err != nil {
		t.Fatal(err)
	}
	status, refreshed := e.refresh(c, tok.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("refresh after the browser signed out: %d %+v", status, refreshed)
	}

	// The device code is single-use; a second redemption revokes the grant.
	invalidGrant(t)(e.poll(c, d.DeviceCode))
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+refreshed.AccessToken), http.StatusUnauthorized, "invalid_token")
	invalidGrant(t)(e.refresh(c, refreshed.RefreshToken))

	// Without offline_access a device grant, having no session to end with,
	// gets nothing to renew its tokens with.
	short := e.device(c)
	e.answer(short.UserCode, e.session(u, session.AssuranceMFA, e.clock.Add(-time.Minute)), true)
	status, tok = e.poll(c, short.DeviceCode)
	if status != http.StatusOK || tok.AccessToken == "" || tok.IDToken == "" || tok.RefreshToken != "" {
		t.Fatalf("tokens without offline_access: %d %+v", status, tok)
	}

}

func TestIntegrationDeviceDenyAndExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	c := e.tv("tv", nil)
	s := e.session(u, session.AssuranceMFA, e.clock.Add(-time.Minute))

	denied := e.device(c)
	if out := e.answer(denied.UserCode, s, false); out.StepUp != nil || out.Refusal != "" {
		t.Fatalf("deny: %+v", out)
	}
	wantPoll(t, "access_denied")(e.poll(c, denied.DeviceCode))
	wantPoll(t, "access_denied")(e.poll(c, denied.DeviceCode))
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'device.authorize' AND result = 'denied' AND actor_id = $1`, u.ID); n != 1 {
		t.Errorf("%d denial events", n)
	}

	late := e.device(c)
	e.clock = e.clock.Add(oidc.DeviceCodeLifetime)
	wantPoll(t, "expired_token")(e.poll(c, late.DeviceCode))
	if _, err := e.p.DeviceRequest(context.Background(), late.UserCode); !errors.Is(err, oidc.ErrNoDevice) {
		t.Errorf("expired code: %v", err)
	}
	if _, err := e.p.AnswerDevice(context.Background(), late.UserCode, s, true, audit.Actor{Type: audit.ActorUser, ID: &u.ID}); !errors.Is(err, oidc.ErrNoDevice) {
		t.Errorf("approving an expired code: %v", err)
	}

}

func TestIntegrationDevicePolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	passkey := access.Rule{Effect: access.Allow, Everyone: true, Assurance: access.Passkey}
	c := e.tv("tv", func(s *directory.ApplicationSpec) { s.AccessPolicyID = e.policy("passkeys", nil, passkey) })
	mfa := e.session(u, session.AssuranceMFA, e.clock.Add(-time.Minute))

	// A step-up, then a passkey sign-in approves.
	d := e.device(c)
	if out := e.answer(d.UserCode, mfa, true); out.StepUp == nil || out.StepUp.Assurance != access.Passkey || out.Refusal != "" {
		t.Fatalf("step-up: %+v", out)
	}
	wantPoll(t, "authorization_pending")(e.poll(c, d.DeviceCode))
	pk := e.session(u, session.AssurancePasskey, e.clock.Add(time.Second))
	if out := e.answer(d.UserCode, pk, true); out.StepUp != nil || out.Refusal != "" {
		t.Fatalf("approve after step-up: %+v", out)
	}
	e.clock = e.clock.Add(10 * time.Second)
	if status, tok := e.poll(c, d.DeviceCode); status != http.StatusOK {
		t.Fatalf("tokens: %d %+v", status, tok)
	}

	// A sign-in made for the step-up that still falls short ends it: no loop.
	d = e.device(c)
	if out := e.answer(d.UserCode, mfa, true); out.StepUp == nil {
		t.Fatalf("step-up: %+v", out)
	}
	again := e.session(u, session.AssuranceMFA, e.clock.Add(time.Second))
	if out := e.answer(d.UserCode, again, true); out.Refusal == "" || out.StepUp != nil {
		t.Fatalf("step-up not met: %+v", out)
	}
	wantPoll(t, "access_denied")(e.poll(c, d.DeviceCode))

	// A policy that denies.
	nobody := e.tv("nobody", func(s *directory.ApplicationSpec) {
		s.AccessPolicyID = e.policy("deny", nil, access.Rule{Effect: access.Deny, Everyone: true})
	})
	d = e.device(nobody)
	if out := e.answer(d.UserCode, mfa, true); out.Refusal == "" {
		t.Fatalf("denying policy: %+v", out)
	}
	wantPoll(t, "access_denied")(e.poll(nobody, d.DeviceCode))

	// The post-quantum rule.
	e.requirePQ()
	classical := e.tv("classical", nil)
	d = e.device(classical)
	if out := e.answer(d.UserCode, mfa, true); out.Refusal == "" {
		t.Fatalf("classical algorithm under require_post_quantum: %+v", out)
	}
	wantPoll(t, "access_denied")(e.poll(classical, d.DeviceCode))
	pq := e.tv("pq", func(s *directory.ApplicationSpec) { s.SigningAlgorithm = "ML-DSA-65" })
	d = e.device(pq)
	if out := e.answer(d.UserCode, mfa, true); out.Refusal != "" || out.StepUp != nil {
		t.Fatalf("ML-DSA application: %+v", out)
	}

}

func TestIntegrationDeviceAuthorizationThrottle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.tv("tv", nil)
	for range oidc.AnonymousAuthorize.Max {
		e.device(c)
	}
	rec := e.postAs(oidc.DeviceAuthorizationPath, c, url.Values{})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("past the limit: %d %s", rec.Code, rec.Body)
	}

}
