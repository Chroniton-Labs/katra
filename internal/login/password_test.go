package login_test

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/totp"
)

// enrollWithPassword redeems inv in b with a password and an authenticator
// app, returning the app's secret.
func enrollWithPassword(t *testing.T, b *browser, token, pw string) []byte {
	t.Helper()
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
		t.Fatalf("invitation: %d %s", code, body)
	}
	code, body := b.call("POST", "/login/api/enroll/totp/begin", map[string]any{})
	var setup struct{ Secret, URI, QR string }
	_ = json.Unmarshal(body, &setup)
	if code != 200 || !strings.HasPrefix(setup.QR, "data:image/png;base64,") || !strings.HasPrefix(setup.URI, "otpauth://totp/Katra:") {
		t.Fatalf("totp setup: %d %s", code, body)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	// Policy first: a short password is refused, with a reason.
	if code, body := b.call("POST", "/login/api/enroll/password", map[string]string{"password": "short", "code": totp.Code(secret, totp.Step(time.Now()))}); code != 400 || errType(body) != "password_policy" {
		t.Fatalf("short password: %d %s", code, body)
	}
	if code, body := b.call("POST", "/login/api/enroll/password", map[string]string{"password": pw, "code": "000000"}); code != 400 || errType(body) != "invalid_code" {
		t.Fatalf("wrong code at enrollment: %d %s", code, body)
	}
	// A code from the step before: the next sign-in can use the current one.
	prev := totp.Code(secret, totp.Step(time.Now())-1)
	if code, body := b.call("POST", "/login/api/enroll/password", map[string]string{"password": pw, "code": prev}); code != 200 {
		t.Fatalf("enroll: %d %s", code, body)
	}
	return secret
}

func TestIntegrationPasswordAndTOTP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	inv := e.bootstrap("ada")
	b := e.browser()
	const pw = "correct horse battery staple"
	secret := enrollWithPassword(t, b, inv.Token, pw)

	code, body := b.call("GET", "/login/api/session", nil)
	if code != 200 || !strings.Contains(string(body), `"assurance":"mfa"`) {
		t.Fatalf("after enrollment: %d %s", code, body)
	}

	// Recovery codes, once signed in recently.
	code, body = b.call("POST", "/login/api/recovery-codes", map[string]any{})
	var rc struct{ Codes []string }
	_ = json.Unmarshal(body, &rc)
	if code != 200 || len(rc.Codes) != 10 {
		t.Fatalf("recovery codes: %d %s", code, body)
	}
	_, _ = b.call("POST", "/login/api/signout", map[string]any{})

	// Password, then the app.
	b2 := e.browser()
	if code, body := b2.call("POST", "/login/api/totp", map[string]string{"code": "123456"}); code != 409 {
		t.Fatalf("TOTP before a password: %d %s", code, body)
	}
	code, body = b2.call("POST", "/login/api/password", map[string]string{"username": "ADA", "password": pw})
	if code != 200 || !strings.Contains(string(body), "totp") {
		t.Fatalf("password: %d %s", code, body)
	}
	now := totp.Code(secret, totp.Step(time.Now()))
	if code, body := b2.call("POST", "/login/api/totp", map[string]string{"code": now}); code != 200 {
		t.Fatalf("totp: %d %s", code, body)
	}
	if code, _ := b2.call("GET", "/login/api/session", nil); code != 200 {
		t.Fatal("not signed in")
	}

	// The same code cannot be used again, even in a new sign-in.
	b3 := e.browser()
	_, _ = b3.call("POST", "/login/api/password", map[string]string{"username": "ada", "password": pw})
	if code, body := b3.call("POST", "/login/api/totp", map[string]string{"code": now}); code != 401 || errType(body) != "invalid_code" {
		t.Fatalf("reused TOTP code: %d %s", code, body)
	}

	// A recovery code instead of the app works, once.
	b4 := e.browser()
	_, _ = b4.call("POST", "/login/api/password", map[string]string{"username": "ada", "password": pw})
	code, body = b4.call("POST", "/login/api/recovery-code", map[string]string{"code": strings.ToLower(rc.Codes[0])})
	if code != 200 || !strings.Contains(string(body), `"recovery_codes_left":9`) {
		t.Fatalf("recovery code: %d %s", code, body)
	}
	b5 := e.browser()
	_, _ = b5.call("POST", "/login/api/password", map[string]string{"username": "ada", "password": pw})
	if code, body := b5.call("POST", "/login/api/recovery-code", map[string]string{"code": rc.Codes[0]}); code != 401 {
		t.Fatalf("used recovery code: %d %s", code, body)
	}

}

func TestIntegrationPasswordRevealsNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	inv := e.bootstrap("ada")
	enrollWithPassword(t, e.browser(), inv.Token, "correct horse battery staple")

	b := e.browser()
	_, wrongPw := b.call("POST", "/login/api/password", map[string]string{"username": "ada", "password": "wrong password!!"})
	_, noUser := b.call("POST", "/login/api/password", map[string]string{"username": "nobody", "password": "wrong password!!"})
	_, badName := b.call("POST", "/login/api/password", map[string]string{"username": "not a username", "password": "x"})
	if errType(wrongPw) != "invalid_credentials" || string(wrongPw) != string(noUser) || string(noUser) != string(badName) {
		t.Fatalf("answers differ:\n%s\n%s\n%s", wrongPw, noUser, badName)
	}
	// Nor does the audit log keep what was typed as a username unless it is
	// one: it may be a password in the wrong field.
	if n := e.scalar(`SELECT count(*) FROM audit_events WHERE action = 'password.verify' AND details ? 'username'`); n != 1 {
		t.Errorf("%d failures name a username, want 1", n)
	}
	if n := e.scalar(`SELECT count(*) FROM audit_events WHERE details::text LIKE '%nobody%' OR details::text LIKE '%not a username%'`); n != 0 {
		t.Errorf("%d events keep a username that is not one", n)
	}

}

func TestIntegrationPasswordLockout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	inv := e.bootstrap("ada")
	const pw = "correct horse battery staple"
	enrollWithPassword(t, e.browser(), inv.Token, pw)

	b := e.browser()
	for range 5 {
		_, _ = b.call("POST", "/login/api/password", map[string]string{"username": "ada", "password": "guess guess guess"})
	}
	code, body := b.call("POST", "/login/api/password", map[string]string{"username": "ada", "password": pw})
	if code != 429 || errType(body) != "too_many_attempts" {
		t.Fatalf("after five wrong passwords, the right one: %d %s", code, body)
	}
	// Another account from elsewhere is unaffected.
	other := e.browser()
	if code, _ := other.call("POST", "/login/api/password", map[string]string{"username": "grace", "password": "whatever whatever"}); code != 401 {
		t.Fatalf("unrelated account: %d", code)
	}
	events, _ := e.st.Queries().ListAuditEvents(context.Background(), 100)
	failures := 0
	for _, ev := range events {
		if ev.Action == "password.verify" && ev.Result == "failure" {
			failures++
		}
	}
	if failures != 6 {
		t.Fatalf("%d failed password checks audited, want 6", failures)
	}

}

func TestIntegrationRecoveryCodesNeedRecentSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	if code, body := b.call("POST", "/login/api/recovery-codes", map[string]any{}); code != 401 {
		t.Fatalf("without a session: %d %s", code, body)
	}
	// A session signed in long ago.
	inv := e.bootstrap("ada")
	enrollWithPassword(t, b, inv.Token, "correct horse battery staple")
	if _, err := e.st.Pool().Exec(context.Background(), `UPDATE sessions SET auth_time = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if code, body := b.call("POST", "/login/api/recovery-codes", map[string]any{}); code != 403 || errType(body) != "reauthenticate" {
		t.Fatalf("stale session: %d %s", code, body)
	}

}

// The settings' password_min_length is what enrollment asks for and holds a
// new password to.
func TestIntegrationPasswordMinimumFromSettings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	dir := directory.New(e.st, e.rec)
	if _, err := dir.UpdateSettings(context.Background(), audit.Actor{Type: audit.ActorSystem}, 1, directory.SettingsSpec{PasswordMinLength: 20}); err != nil {
		t.Fatal(err)
	}
	inv := e.bootstrap("ada")
	b := e.browser()
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": inv.Token}); code != 200 {
		t.Fatalf("invitation: %d %s", code, body)
	}
	code, body := b.call("POST", "/login/api/enroll/totp/begin", map[string]any{})
	var setup struct {
		Secret            string
		PasswordMinLength int `json:"password_min_length"`
	}
	_ = json.Unmarshal(body, &setup)
	if code != 200 || setup.PasswordMinLength != 20 {
		t.Fatalf("totp setup: %d %s", code, body)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(pw string) (int, []byte) {
		return b.call("POST", "/login/api/enroll/password", map[string]string{"password": pw, "code": totp.Code(secret, totp.Step(time.Now()))})
	}
	// Long enough for Katra's own 12, too short for the setting.
	if code, body := enroll("sixteen chars ok"); code != 400 || errType(body) != "password_policy" || !strings.Contains(string(body), "20 characters") {
		t.Fatalf("16 characters: %d %s", code, body)
	}
	if code, body := enroll("correct horse battery staple"); code != 200 {
		t.Fatalf("28 characters: %d %s", code, body)
	}

}
