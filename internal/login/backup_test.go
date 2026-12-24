package login_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/passkey/passkeytest"
	"github.com/chroniton-labs/katra/internal/session"
)

func TestIntegrationBackupPasskey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	b := e.browser()
	begin := func(b *browser) (int, []byte) {
		t.Helper()
		return b.call("POST", "/login/api/passkey/backup/begin", map[string]any{})
	}

	// Nobody signed in, no passkey.
	if code, body := begin(b); code != 401 || errType(body) != "unauthenticated" {
		t.Fatalf("signed out: %d %s", code, body)
	}

	phone, key := passkeytest.New(origin), passkeytest.New(origin)
	inv := e.bootstrap("ada")
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": inv.Token}); code != 200 {
		t.Fatalf("invitation: %d %s", code, body)
	}
	_, opts := b.call("POST", "/login/api/passkey/register/begin", map[string]any{})
	cred, _, err := phone.Register(opts, passkeytest.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := b.call("POST", "/login/api/passkey/register/finish", map[string]any{"credential": cred}); code != 200 {
		t.Fatalf("enroll: %d %s", code, body)
	}

	// Trying again replaces the ceremony left open: it never runs out.
	var code int
	for range session.MaxCeremonies + 2 {
		if code, opts = begin(b); code != 200 {
			t.Fatalf("begin: %d %s", code, opts)
		}
	}
	// A response that fails uses the ceremony up.
	if code, body := b.call("POST", "/login/api/passkey/backup/finish", map[string]any{"credential": cred}); code != 400 || errType(body) != "passkey_rejected" {
		t.Fatalf("another ceremony's response: %d %s", code, body)
	}
	if code, body := b.call("POST", "/login/api/passkey/backup/finish", map[string]any{"credential": cred}); code != 409 || errType(body) != "flow_expired" {
		t.Fatalf("after a failure: %d %s", code, body)
	}
	if code, opts = begin(b); code != 200 {
		t.Fatalf("begin: %d %s", code, opts)
	}
	backup, _, err := key.Register(opts, passkeytest.ES256)
	if err != nil {
		t.Fatal(err)
	}
	finish := map[string]any{"credential": backup, "nickname": "Key"}
	if code, body := b.call("POST", "/login/api/passkey/backup/finish", finish); code != 200 || !strings.Contains(string(body), `"post_quantum":false`) {
		t.Fatalf("finish: %d %s", code, body)
	}
	// The ceremony is used up.
	if code, body := b.call("POST", "/login/api/passkey/backup/finish", finish); code != 409 || errType(body) != "flow_expired" {
		t.Errorf("finished twice: %d %s", code, body)
	}
	var passkeys, added int
	if err := e.st.Pool().QueryRow(ctx, "SELECT (SELECT count(*) FROM credentials WHERE type = 'passkey'), (SELECT count(*) FROM audit_events WHERE action = 'passkey.add' AND result = 'success')").Scan(&passkeys, &added); err != nil {
		t.Fatal(err)
	}
	if passkeys != 2 || added != 1 {
		t.Errorf("%d passkeys and %d passkey.add events, want 2 and 1", passkeys, added)
	}

	// A session begun with a password and a code may not add one, nor may an
	// old one.
	set := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	set("UPDATE sessions SET assurance = 'mfa'")
	if code, body := begin(b); code != 403 || errType(body) != "passkey_required" {
		t.Errorf("after a password: %d %s", code, body)
	}
	set("UPDATE sessions SET assurance = 'passkey', auth_time = $1", time.Now().Add(-time.Hour))
	if code, body := begin(b); code != 403 || errType(body) != "reauthenticate" {
		t.Errorf("an hour later: %d %s", code, body)
	}
}
