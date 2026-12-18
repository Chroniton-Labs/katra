package login_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/chroniton-labs/katra/internal/passkey/passkeytest"
)

type accountView struct {
	Fresh    bool `json:"fresh"`
	Passkeys []struct {
		ID          string `json:"id"`
		Nickname    string `json:"nickname"`
		PostQuantum bool   `json:"post_quantum"`
	} `json:"passkeys"`
	Password          bool   `json:"password"`
	AuthenticatorApp  bool   `json:"authenticator_app"`
	RecoveryCodesLeft *int64 `json:"recovery_codes_left"`
	Sessions          []struct {
		ID      string `json:"id"`
		Current bool   `json:"current"`
	} `json:"sessions"`
}

func (b *browser) account(t *testing.T) accountView {
	t.Helper()
	code, body := b.call("GET", "/login/api/account", nil)
	if code != 200 {
		t.Fatalf("account: %d %s", code, body)
	}
	var v accountView
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// enrollPasskey redeems token in b with a new ML-DSA passkey on a.
func enrollPasskey(t *testing.T, b *browser, a *passkeytest.Authenticator, token string) *passkeytest.Key {
	t.Helper()
	b.call("POST", "/login/api/invitation", map[string]string{"token": token})
	_, opts := b.call("POST", "/login/api/passkey/register/begin", map[string]any{})
	cred, key, err := a.Register(opts, passkeytest.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := b.call("POST", "/login/api/passkey/register/finish", map[string]any{"credential": cred, "nickname": "Phone"}); code != 200 {
		t.Fatalf("enroll: %d %s", code, body)
	}
	return key
}

func TestIntegrationAccountPasskeys(t *testing.T) {
	e := newEnv(t)
	phone, laptop := passkeytest.New(origin), passkeytest.New(origin)
	b := e.browser()
	enrollPasskey(t, b, phone, e.bootstrap("ada").Token)

	v := b.account(t)
	if !v.Fresh || len(v.Passkeys) != 1 || !v.Passkeys[0].PostQuantum || v.Password || len(v.Sessions) != 1 || !v.Sessions[0].Current {
		t.Fatalf("account after enrollment: %+v", v)
	}

	// The only passkey cannot be removed.
	if code, body := b.call("POST", "/login/api/account/passkeys/remove", map[string]string{"id": v.Passkeys[0].ID}); code != 409 || errType(body) != "last_sign_in_method" {
		t.Fatalf("removing the last passkey: %d %s", code, body)
	}

	// Add a second, ES256 this time.
	code, opts := b.call("POST", "/login/api/account/passkeys/begin", map[string]any{})
	if code != 200 {
		t.Fatalf("add begin: %d %s", code, opts)
	}
	if !strings.Contains(string(opts), "excludeCredentials") {
		t.Fatalf("existing passkeys not excluded: %s", opts)
	}
	cred, _, err := laptop.Register(opts, passkeytest.ES256)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := b.call("POST", "/login/api/account/passkeys/finish", map[string]any{"credential": cred, "nickname": strings.Repeat("x", 65)}); code != 400 || errType(body) != "invalid_nickname" {
		t.Fatalf("long nickname: %d %s", code, body)
	}
	// A refused registration ends nothing: start again, as the page does.
	_, opts = b.call("POST", "/login/api/account/passkeys/begin", map[string]any{})
	cred, _, _ = laptop.Register(opts, passkeytest.ES256)
	if code, body := b.call("POST", "/login/api/account/passkeys/finish", map[string]any{"credential": cred, "nickname": "Laptop"}); code != 200 {
		t.Fatalf("add finish: %d %s", code, body)
	}
	v = b.account(t)
	if len(v.Passkeys) != 2 || v.Passkeys[1].Nickname != "Laptop" || v.Passkeys[1].PostQuantum {
		t.Fatalf("after adding: %+v", v.Passkeys)
	}

	// Now the first can go; someone else's browser cannot remove the second.
	if code, body := b.call("POST", "/login/api/account/passkeys/remove", map[string]string{"id": v.Passkeys[0].ID}); code != 200 {
		t.Fatalf("remove: %d %s", code, body)
	}
	if code, _ := e.browser().call("POST", "/login/api/account/passkeys/remove", map[string]string{"id": v.Passkeys[1].ID}); code != 401 {
		t.Fatalf("remove without a session: %d", code)
	}
	if code, _ := b.call("POST", "/login/api/account/passkeys/remove", map[string]string{"id": "not-a-uuid"}); code != 404 {
		t.Fatalf("remove nonsense: %d", code)
	}

	// Changes need a recent sign-in.
	if _, err := e.st.Pool().Exec(context.Background(), `UPDATE sessions SET auth_time = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if v := b.account(t); v.Fresh {
		t.Fatal("an hour-old sign-in reported fresh")
	}
	if code, body := b.call("POST", "/login/api/account/passkeys/begin", map[string]any{}); code != 403 || errType(body) != "reauthenticate" {
		t.Fatalf("stale add: %d %s", code, body)
	}

	events, _ := e.st.Queries().ListAuditEvents(context.Background(), 100)
	var actions []string
	for _, ev := range events {
		actions = append(actions, ev.Action)
	}
	all := strings.Join(actions, " ")
	if !strings.Contains(all, "passkey.add") || !strings.Contains(all, "passkey.remove") {
		t.Fatalf("audit: %s", all)
	}
}

func TestIntegrationAccountSessions(t *testing.T) {
	e := newEnv(t)
	phone := passkeytest.New(origin)
	b := e.browser()
	key := enrollPasskey(t, b, phone, e.bootstrap("ada").Token)

	signIn := func() *browser {
		o := e.browser()
		_, opts := o.call("POST", "/login/api/passkey/signin/begin", map[string]any{"conditional": false})
		cred, err := phone.SignIn(opts, key)
		if err != nil {
			t.Fatal(err)
		}
		if code, body := o.call("POST", "/login/api/passkey/signin/finish", map[string]any{"credential": cred}); code != 200 {
			t.Fatalf("sign in: %d %s", code, body)
		}
		return o
	}
	other1, other2 := signIn(), signIn()
	v := b.account(t)
	if len(v.Sessions) != 3 {
		t.Fatalf("%d sessions, want 3", len(v.Sessions))
	}

	// Signing in again in the same browser replaces its session.
	_, opts := other2.call("POST", "/login/api/passkey/signin/begin", map[string]any{"conditional": false})
	cred, _ := phone.SignIn(opts, key)
	other2.call("POST", "/login/api/passkey/signin/finish", map[string]any{"credential": cred})
	if n := len(b.account(t).Sessions); n != 3 {
		t.Fatalf("after signing in again: %d sessions, want 3", n)
	}

	// End one other session by ID.
	var target string
	for _, s := range b.account(t).Sessions {
		if !s.Current {
			target = s.ID
			break
		}
	}
	if code, body := b.call("POST", "/login/api/account/sessions/end", map[string]string{"id": target}); code != 200 || !strings.Contains(string(body), `"ended":1`) {
		t.Fatalf("end one: %d %s", code, body)
	}
	// Another person's browser cannot end this one's sessions.
	if code, _ := e.browser().call("POST", "/login/api/account/sessions/end", map[string]any{"others": true}); code != 401 {
		t.Fatalf("end without a session: %d", code)
	}
	// End all the others.
	if code, body := b.call("POST", "/login/api/account/sessions/end", map[string]any{"others": true}); code != 200 || !strings.Contains(string(body), `"ended":1`) {
		t.Fatalf("end others: %d %s", code, body)
	}
	for _, o := range []*browser{other1, other2} {
		if code, _ := o.call("GET", "/login/api/session", nil); code != 401 {
			t.Fatal("an ended session still works")
		}
	}
	if v := b.account(t); len(v.Sessions) != 1 || !v.Sessions[0].Current {
		t.Fatalf("after ending others: %+v", v.Sessions)
	}
	// Ending its own session signs the browser out.
	if code, _ := b.call("POST", "/login/api/account/sessions/end", map[string]string{"id": b.account(t).Sessions[0].ID}); code != 200 {
		t.Fatal("ending the current session failed")
	}
	if code, _ := b.call("GET", "/login/api/session", nil); code != 401 {
		t.Fatal("still signed in after ending the current session")
	}
}
