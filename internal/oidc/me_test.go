package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/passkey/passkeytest"
	"github.com/chroniton-labs/katra/internal/recovery"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

// beginPasskey starts adding a passkey and returns the ceremony handle and
// the creation options.
func (e *env) beginPasskey(tok string) (string, []byte) {
	e.t.Helper()
	out := e.wantCall(http.MethodPost, "/me/passkeys:begin", tok, `{}`, http.StatusOK, "")
	opts, err := json.Marshal(out["options"])
	if err != nil {
		e.t.Fatal(err)
	}
	return out["ceremony"].(string), opts
}

func finishBody(t *testing.T, ceremony string, cred json.RawMessage, nickname string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ceremony": ceremony, "credential": cred, "nickname": nickname})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// addPasskey adds an ML-DSA passkey through the API and returns it.
func (e *env) addPasskey(tok string, a *passkeytest.Authenticator, nickname string) map[string]any {
	e.t.Helper()
	ceremony, opts := e.beginPasskey(tok)
	cred, _, err := a.Register(opts, passkeytest.MLDSA65)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, finishBody(e.t, ceremony, cred, nickname), http.StatusCreated, "")
}

func items(out map[string]any) []map[string]any {
	raw, _ := out["items"].([]any)
	res := make([]map[string]any, len(raw))
	for i, x := range raw {
		res[i], _ = x.(map[string]any)
	}
	return res
}

func TestIntegrationMePasskeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ada, bob := e.person("ada"), e.person("bob")
	// A password and authenticator app sign-in may add the first passkey.
	tok := e.consoleSignIn(e.signIn(ada, session.AssuranceMFA, e.clock, nil)).AccessToken
	bobs := e.consoleSignIn(e.signIn(bob, session.AssurancePasskey, e.clock, nil)).AccessToken
	phone, laptop := passkeytest.New(issuer), passkeytest.New(issuer)

	if got := items(e.wantCall(http.MethodGet, "/me/credentials", tok, "", http.StatusOK, "")); len(got) != 0 {
		t.Fatalf("credentials before: %v", got)
	}
	first := e.addPasskey(tok, phone, "Phone")
	if first["type"] != "passkey" || first["nickname"] != "Phone" || first["post_quantum"] != true || first["algorithm"] != "ML-DSA-65" {
		t.Fatalf("new passkey: %v", first)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE actor_type = 'user' AND actor_id = $1 AND action = 'passkey.add'`, ada.ID); n != 1 {
		t.Fatalf("passkey.add audited %d times", n)
	}
	// Holding a passkey now, she changes her account after signing in with it.
	tok = e.consoleSignIn(e.signIn(ada, session.AssurancePasskey, e.clock, nil)).AccessToken

	// A ceremony is the person's own, single-use, and short-lived.
	ceremony, opts := e.beginPasskey(tok)
	if !json.Valid(opts) || len(opts) < 10 {
		t.Fatalf("options %s", opts)
	}
	cred, _, err := laptop.Register(opts, passkeytest.ES256)
	if err != nil {
		t.Fatal(err)
	}
	body := finishBody(t, ceremony, cred, "Laptop")
	e.wantCall(http.MethodPost, "/me/passkeys:finish", bobs, body, http.StatusNotFound, "not-found")
	e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, body, http.StatusCreated, "")
	e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, body, http.StatusNotFound, "not-found")
	e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, finishBody(t, "made-up", cred, ""), http.StatusNotFound, "not-found")

	ceremony, opts = e.beginPasskey(tok)
	key, _, err := passkeytest.New(issuer).Register(opts, passkeytest.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(5*time.Minute + time.Second)
	e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, finishBody(t, ceremony, key, ""), http.StatusNotFound, "not-found")

	// A response that fails verification (here, made for another origin)
	// uses the ceremony up too.
	ceremony, opts = e.beginPasskey(tok)
	elsewhere, _, err := passkeytest.New("https://evil.example").Register(opts, passkeytest.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, finishBody(t, ceremony, elsewhere, ""),
		http.StatusUnprocessableEntity, "passkey-unverified")
	key, _, err = passkeytest.New(issuer).Register(opts, passkeytest.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, finishBody(t, ceremony, key, ""), http.StatusNotFound, "not-found")

	// Removing: only passkeys, only one's own, never the last way in.
	creds := items(e.wantCall(http.MethodGet, "/me/credentials", tok, "", http.StatusOK, ""))
	if len(creds) != 2 {
		t.Fatalf("credentials: %v", creds)
	}
	bobsPasskey := e.addPasskey(bobs, passkeytest.New(issuer), "")
	rename := func(id, body string, code int, typ string) {
		t.Helper()
		e.wantCall(http.MethodPatch, "/me/credentials/"+id, tok, body, code, typ)
	}
	rename(creds[1]["id"].(string), `{"nickname":"`+strings.Repeat("鍵", 64)+`"}`, http.StatusNoContent, "")
	rename(creds[1]["id"].(string), `{"nickname":"`+strings.Repeat("鍵", 65)+`"}`, http.StatusUnprocessableEntity, "invalid")
	rename(creds[1]["id"].(string), `{"nickname":" Desk key "}`, http.StatusNoContent, "")
	rename(bobsPasskey["id"].(string), `{"nickname":"mine"}`, http.StatusNotFound, "not-found")
	rename(creds[1]["id"].(string), `{"nickname":"  "}`, http.StatusUnprocessableEntity, "invalid")
	rename(creds[1]["id"].(string), `{"nickname":"a\nb"}`, http.StatusUnprocessableEntity, "invalid")
	if got := items(e.wantCall(http.MethodGet, "/me/credentials", tok, "", http.StatusOK, ""))[1]["nickname"]; got != "Desk key" {
		t.Errorf("renamed to %q", got)
	}
	e.wantCall(http.MethodDelete, "/me/credentials/"+bobsPasskey["id"].(string), tok, "", http.StatusNotFound, "not-found")
	e.wantCall(http.MethodDelete, "/me/credentials/"+uuid.NewString(), tok, "", http.StatusNotFound, "not-found")
	e.wantCall(http.MethodDelete, "/me/credentials/"+creds[0]["id"].(string), tok, "", http.StatusNoContent, "")
	e.wantCall(http.MethodDelete, "/me/credentials/"+creds[1]["id"].(string), tok, "", http.StatusConflict, "last-sign-in-method")
	codes := e.wantCall(http.MethodPost, "/me/recovery-codes:regenerate", tok, `{}`, http.StatusOK, "")
	if len(codes["codes"].([]any)) != recovery.Count {
		t.Fatalf("codes: %v", codes)
	}
	for _, c := range items(e.wantCall(http.MethodGet, "/me/credentials", tok, "", http.StatusOK, "")) {
		if c["type"] == "recovery_codes" {
			if c["unused_codes"] != float64(recovery.Count) {
				t.Fatalf("recovery codes: %v", c)
			}
			e.wantCall(http.MethodDelete, "/me/credentials/"+c["id"].(string), tok, "", http.StatusUnprocessableEntity, "invalid")
		}
	}
	// Removing a passkey ends no session: both of hers remain.
	if got := items(e.wantCall(http.MethodGet, "/me/sessions", tok, "", http.StatusOK, "")); len(got) != 2 {
		t.Fatalf("sessions after removing a passkey: %v", got)
	}

}

// TestIntegrationMeStepUpWithPasskey: a password and authenticator app
// sign-in may change the account only of a person who holds no passkey;
// once they hold one, their own account needs the passkey step-up too, as
// a phished password and code must not let anyone swap their passkeys.
func TestIntegrationMeStepUpWithPasskey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	dan := e.person("dan")
	mfa := e.consoleSignIn(e.signIn(dan, session.AssuranceMFA, e.clock, nil)).AccessToken
	first := e.addPasskey(mfa, passkeytest.New(issuer), "Phone")

	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/me/passkeys:begin", `{}`},
		{http.MethodDelete, "/me/credentials/" + first["id"].(string), ""},
		{http.MethodPost, "/me/sessions:endOthers", `{}`},
		{http.MethodPost, "/me/recovery-codes:regenerate", `{}`},
	} {
		p := e.wantCall(c.method, c.path, mfa, c.body, http.StatusForbidden, "step-up-required")
		if p["acr_values"] != "urn:katra:acr:passkey" || p["max_age"] != float64(900) {
			t.Fatalf("%s %s: %v", c.method, c.path, p)
		}
	}
	e.wantCall(http.MethodGet, "/me/credentials", mfa, "", http.StatusOK, "")

	pk := e.consoleSignIn(e.signIn(dan, session.AssurancePasskey, e.clock, nil)).AccessToken
	e.addPasskey(pk, passkeytest.New(issuer), "Laptop")
	e.wantCall(http.MethodDelete, "/me/credentials/"+first["id"].(string), pk, "", http.StatusNoContent, "")
	e.wantCall(http.MethodPost, "/me/sessions:endOthers", pk, `{}`, http.StatusOK, "")

}

// TestIntegrationMePasskeyLimits: at most passkey.MaxPasskeys passkeys, and
// at most session.MaxCeremonies ceremonies open at once.
func TestIntegrationMePasskeyLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	eve := e.person("eve")
	tok := e.consoleSignIn(e.signIn(eve, session.AssurancePasskey, e.clock, nil)).AccessToken

	// Ceremonies: the sixth open one is refused until one expires.
	for range session.MaxCeremonies {
		e.beginPasskey(tok)
	}
	e.wantCall(http.MethodPost, "/me/passkeys:begin", tok, `{}`, http.StatusTooManyRequests, "too-many-ceremonies")
	e.clock = e.clock.Add(session.CeremonyTTL + time.Second)
	tok = e.consoleSignIn(e.signIn(eve, session.AssurancePasskey, e.clock, nil)).AccessToken

	register := func(ceremony string, opts []byte) string {
		t.Helper()
		cred, _, err := passkeytest.New(issuer).Register(opts, passkeytest.ES256)
		if err != nil {
			t.Fatal(err)
		}
		return finishBody(t, ceremony, cred, "")
	}
	for range passkey.MaxPasskeys - 1 {
		c, opts := e.beginPasskey(tok)
		e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, register(c, opts), http.StatusCreated, "")
	}
	// Two ceremonies begun at 19: the first to finish makes 20, the second
	// is refused, and so is beginning another.
	c1, o1 := e.beginPasskey(tok)
	c2, o2 := e.beginPasskey(tok)
	e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, register(c1, o1), http.StatusCreated, "")
	e.wantCall(http.MethodPost, "/me/passkeys:finish", tok, register(c2, o2), http.StatusConflict, "passkey-limit")
	e.wantCall(http.MethodPost, "/me/passkeys:begin", tok, `{}`, http.StatusConflict, "passkey-limit")
	if n := e.count(`SELECT count(*) FROM credentials WHERE user_id = $1 AND type = 'passkey'`, eve.ID); n != passkey.MaxPasskeys {
		t.Fatalf("%d passkeys", n)
	}

}

func TestIntegrationMeRecoveryCodes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	ada := e.person("ada")
	tok := e.consoleSignIn(e.signIn(ada, session.AssurancePasskey, e.clock, nil)).AccessToken

	stored := func() []recovery.Code {
		t.Helper()
		rows, err := e.st.Queries().ListUnusedRecoveryCodes(ctx, ada.ID)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]recovery.Code, len(rows))
		for i, c := range rows {
			out[i] = recovery.Code{MAC: c.Mac, KeyID: c.MacKeyID}
		}
		return out
	}
	first := e.wantCall(http.MethodPost, "/me/recovery-codes:regenerate", tok, `{}`, http.StatusOK, "")["codes"].([]any)
	old := first[0].(string)
	if recovery.Match(e.ring, old, stored()) < 0 {
		t.Fatal("the new code does not work")
	}
	second := e.wantCall(http.MethodPost, "/me/recovery-codes:regenerate", tok, `{}`, http.StatusOK, "")["codes"].([]any)
	if recovery.Match(e.ring, old, stored()) >= 0 {
		t.Fatal("an old code still works")
	}
	if recovery.Match(e.ring, second[0].(string), stored()) < 0 || len(stored()) != recovery.Count {
		t.Fatal("the newest codes do not work")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE actor_type = 'user' AND actor_id = $1 AND action = 'recovery_codes.create'`, ada.ID); n != 2 {
		t.Fatalf("recovery_codes.create audited %d times", n)
	}

}

func TestIntegrationMeSessionsAndGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	ada, bob := e.person("ada"), e.person("bob")
	here := e.signIn(ada, session.AssurancePasskey, e.clock, nil)
	tok := e.consoleSignIn(here).AccessToken
	phone := e.login(ada)
	e.login(ada) // a tablet
	wiki, notes := e.rp("wiki", nil), e.rp("notes", nil)
	e.flow(wiki, phone)
	e.flow(wiki, here)
	e.flow(wiki, here) // the same session's grant again
	bobsCookie := e.login(bob)
	e.flow(wiki, bobsCookie)
	e.flow(notes, bobsCookie)
	bobs := e.consoleSignIn(e.signIn(bob, session.AssurancePasskey, e.clock, nil)).AccessToken

	sessions := items(e.wantCall(http.MethodGet, "/me/sessions", tok, "", http.StatusOK, ""))
	if len(sessions) != 3 {
		t.Fatalf("sessions: %v", sessions)
	}
	var current string
	for _, s := range sessions {
		if s["current"] == true {
			if current != "" {
				t.Fatalf("two current sessions: %v", sessions)
			}
			current = s["id"].(string)
		}
	}
	if current == "" {
		t.Fatalf("no current session: %v", sessions)
	}

	// Connected applications: one entry per application, with a grant per
	// session; not the console, nor anyone else's.
	apps := items(e.wantCall(http.MethodGet, "/me/connected-applications", tok, "", http.StatusOK, ""))
	if len(apps) != 1 || apps[0]["application_id"] != wiki.app.ID.String() || apps[0]["name"] != "wiki" || apps[0]["grants"] != float64(2) {
		t.Fatalf("connected applications: %v", apps)
	}
	e.wantCall(http.MethodDelete, "/me/connected-applications/"+directory.ConsoleID.String(), tok, "", http.StatusNotFound, "not-found")
	e.wantCall(http.MethodDelete, "/me/connected-applications/"+notes.app.ID.String(), tok, "", http.StatusNotFound, "not-found")
	e.wantCall(http.MethodDelete, "/me/connected-applications/"+wiki.app.ID.String(), tok, "", http.StatusNoContent, "")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE actor_type = 'user' AND actor_id = $1 AND action = 'grant.revoke'
		AND details->>'application_id' = $2`, ada.ID, wiki.app.ID.String()); n != 2 {
		t.Fatalf("grant.revoke audited %d times, want once per grant", n)
	}
	if got := items(e.wantCall(http.MethodGet, "/me/connected-applications", tok, "", http.StatusOK, "")); len(got) != 0 {
		t.Fatalf("connected applications after disconnecting: %v", got)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE user_id = $1 AND application_id = $2 AND revoked_time IS NULL`, bob.ID, wiki.app.ID); n != 1 {
		t.Fatal("someone else's grant was revoked")
	}
	e.flow(wiki, here) // connected again

	// Ending sessions: never another person's.
	var bobsSession uuid.UUID
	if err := e.st.Pool().QueryRow(ctx, `SELECT id FROM sessions WHERE user_id = $1 LIMIT 1`, bob.ID).Scan(&bobsSession); err != nil {
		t.Fatal(err)
	}
	e.wantCall(http.MethodDelete, "/me/sessions/"+bobsSession.String(), tok, "", http.StatusNotFound, "not-found")
	var tabletID string
	for _, s := range sessions {
		if id := s["id"].(string); id != current {
			tabletID = id
		}
	}
	e.wantCall(http.MethodDelete, "/me/sessions/"+tabletID, tok, "", http.StatusNoContent, "")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE actor_type = 'user' AND actor_id = $1 AND action = 'session.end' AND details->>'session_id' = $2`,
		ada.ID, tabletID); n != 1 {
		t.Fatalf("session.end audited %d times", n)
	}

	// Ending the others keeps this one, with its grants.
	out := e.wantCall(http.MethodPost, "/me/sessions:endOthers", tok, `{}`, http.StatusOK, "")
	if out["ended"] != float64(1) {
		t.Fatalf("ended: %v", out)
	}
	left := items(e.wantCall(http.MethodGet, "/me/sessions", tok, "", http.StatusOK, ""))
	if len(left) != 1 || left[0]["id"] != current || left[0]["current"] != true {
		t.Fatalf("sessions left: %v", left)
	}
	if got := items(e.wantCall(http.MethodGet, "/me/connected-applications", tok, "", http.StatusOK, "")); len(got) != 1 || got[0]["grants"] != float64(1) {
		t.Fatalf("this session's grant should stand: %v", got)
	}
	// Her activity: her own doings with where from, others' without who, and
	// nothing of Bob's.
	admin := uuid.New()
	for _, ev := range []audit.Event{
		{ActorType: audit.ActorUser, ActorID: &admin, Action: "user.update", TargetType: "user", TargetID: ada.ID.String(),
			Result: audit.Success, SourceAddr: "203.0.113.9", UserAgent: "admin's browser", Details: map[string]any{"method": "secret", "username": "ada"}},
		{ActorType: audit.ActorUser, ActorID: &admin, Action: "user.update", TargetType: "user", TargetID: bob.ID.String(), Result: audit.Success},
		// What Ada did to Bob is his, not hers.
		{ActorType: audit.ActorUser, ActorID: &ada.ID, Action: "session.end", TargetType: "user", TargetID: bob.ID.String(), Result: audit.Success},
		{ActorType: audit.ActorUser, ActorID: &admin, Action: "grant.revoke", TargetType: "grant", TargetID: uuid.NewString(), Result: audit.Success,
			Details: audit.GrantRevoked(ada.ID, notes.app.ID, "revoked by an administrator", "")},
	} {
		if err := audit.New(storetest.Quiet).Record(ctx, e.st.Queries(), ev); err != nil {
			t.Fatal(err)
		}
	}
	activity := items(e.wantCall(http.MethodGet, "/me/activity?page_size=200", tok, "", http.StatusOK, ""))
	byOthers, toWiki, signedOut, disconnected := 0, 0, 0, 0
	for _, a := range activity {
		if a["self"] != true {
			byOthers++
			if a["action"] == "grant.revoke" && a["application_name"] != "The notes" || a["source_address"] != nil || a["user_agent"] != nil || a["method"] != nil {
				t.Errorf("someone else's change says too much: %v", a)
			}
		}
		if a["action"] == "authorization.grant" && a["application_name"] == "The wiki" {
			toWiki++
		}
		if a["self"] == true && a["action"] == "session.end" {
			signedOut++
		}
		if a["self"] == true && a["action"] == "grant.revoke" {
			disconnected++
		}
		if a["action"] == "token.issue" {
			t.Errorf("tokens in activity: %v", a)
		}
	}
	// Two browsers signed out, and one application disconnected, which was two
	// grants; the grants that signing out ended are not told again.
	if signedOut != 2 || disconnected != 2 {
		t.Errorf("%d sign-outs and %d disconnections, want 2 and 2: %v", signedOut, disconnected, activity)
	}
	if byOthers != 2 || toWiki == 0 {
		t.Errorf("%d changes by others, want 2; %d sign-ins to the wiki, want some: %v", byOthers, toWiki, activity)
	}
	first := e.wantCall(http.MethodGet, "/me/activity?page_size=1", tok, "", http.StatusOK, "")
	next, _ := first["next_page_token"].(string)
	second := items(e.wantCall(http.MethodGet, "/me/activity?page_size=1&page_token="+next, tok, "", http.StatusOK, ""))
	if len(second) != 1 || second[0]["id"] != activity[1]["id"] {
		t.Errorf("second page: %v, want %v", second, activity[1])
	}

	// Bob is untouched.
	if got := items(e.wantCall(http.MethodGet, "/me/sessions", bobs, "", http.StatusOK, "")); len(got) != 2 {
		t.Fatalf("bob's sessions: %v", got)
	}
	if got := items(e.wantCall(http.MethodGet, "/me/connected-applications", bobs, "", http.StatusOK, "")); len(got) != 2 {
		t.Fatalf("bob's connected applications: %v", got)
	}

}

func TestIntegrationMeAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	cora := e.person("cora")
	if _, err := e.dir.Grant(ctx, system, directory.Member{Kind: directory.MemberUser, ID: cora.ID}, directory.RoleUserManager); err != nil {
		t.Fatal(err)
	}
	first := e.consoleSignIn(e.signIn(cora, session.AssuranceMFA, e.clock, nil))
	mfa := first.AccessToken

	// Service accounts have no account here, whatever their role.
	sa := e.serviceAccount("terraform", directory.RoleAdmin)
	saToken := e.serviceToken(sa)
	for _, p := range []string{"/me/credentials", "/me/sessions", "/me/connected-applications"} {
		e.wantCall(http.MethodGet, p, saToken, "", http.StatusForbidden, "forbidden")
	}
	e.wantCall(http.MethodPost, "/me/recovery-codes:regenerate", saToken, `{}`, http.StatusForbidden, "forbidden")
	e.wantCall(http.MethodGet, "/me", saToken, "", http.StatusOK, "")

	// A recent password and authenticator app sign-in may change their own
	// account, but not anything else.
	e.wantCall(http.MethodPost, "/me/passkeys:begin", mfa, `{}`, http.StatusOK, "")
	admin := e.wantCall(http.MethodPost, "/groups", mfa, `{"name":"friends"}`, http.StatusForbidden, "step-up-required")
	if admin["acr_values"] != "urn:katra:acr:passkey" || admin["max_age"] != float64(900) {
		t.Fatalf("admin step-up: %v", admin)
	}

	// 15 minutes on, even their own account needs a sign-in again, at any
	// level: the problem names only max_age. Reads still work.
	e.clock = e.clock.Add(15*time.Minute + time.Second)
	status, refreshed, _ := e.token(url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}, "client_id": {directory.ConsoleID.String()},
	}, "", "")
	if status != http.StatusOK {
		t.Fatalf("refresh: %d", status)
	}
	stale := refreshed.AccessToken
	self := e.wantCall(http.MethodPost, "/me/sessions:endOthers", stale, `{}`, http.StatusForbidden, "step-up-required")
	if _, ok := self["acr_values"]; ok || self["max_age"] != float64(900) {
		t.Fatalf("self-service step-up: %v", self)
	}
	e.wantCall(http.MethodGet, "/me/sessions", stale, "", http.StatusOK, "")
	e.wantCall(http.MethodPost, "/me/sessions:endOthers", e.consoleSignIn(e.signIn(cora, session.AssuranceMFA, e.clock, nil)).AccessToken,
		`{}`, http.StatusOK, "")

	// Disabled people are cut off here too.
	if _, err := e.st.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: cora.ID, Status: "disabled"}); err != nil {
		t.Fatal(err)
	}
	e.wantCall(http.MethodGet, "/me/sessions", mfa, "", http.StatusUnauthorized, "unauthorized")

}
