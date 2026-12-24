package api_test

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// person makes someone through an enrollment invitation, as the API does,
// and has them enroll (active) or not.
func (e *env) person(name string, active bool) uuid.UUID {
	e.t.Helper()
	ctx := context.Background()
	inv, _, err := e.dir.CreateInvitation(ctx, system, directory.InvitationSpec{
		Purpose: identity.PurposeEnroll, User: &directory.NewPerson{Username: name},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if active {
		if _, err := e.st.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: inv.UserID, Status: identity.StatusActive}); err != nil {
			e.t.Fatal(err)
		}
	}
	return inv.UserID
}

// session signs a person in.
func (e *env) session(user uuid.UUID) uuid.UUID {
	e.t.Helper()
	hash := make([]byte, 32)
	_, _ = rand.Read(hash)
	now := time.Now()
	s, err := e.st.Queries().CreateSession(context.Background(), db.CreateSessionParams{
		ID: uuid.Must(uuid.NewV7()), TokenHash: hash, UserID: user, Assurance: "passkey", Amr: []string{"hwk"},
		AuthTime: now, IdleExpiry: now.Add(time.Hour), AbsoluteExpiry: now.Add(time.Hour),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return s.ID
}

// grant gives an application a grant from a person, with an authorization
// under the grant's ID: of a session (the session's grant for the
// application, if it has one), or offline when session is nil.
func (e *env) grant(user, app uuid.UUID, session *uuid.UUID) uuid.UUID {
	e.t.Helper()
	ctx := context.Background()
	q := e.st.Queries()
	g, err := q.CreateOrReuseGrant(ctx, db.CreateOrReuseGrantParams{
		ID: uuid.Must(uuid.NewV7()), UserID: user, ApplicationID: app, Scopes: []string{"openid"}, SessionID: session,
		CreateTime: time.Now(),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	authz := g.ID
	if e.count(`SELECT count(*) FROM grant_authorizations WHERE id = $1`, authz) != 0 {
		authz = uuid.Must(uuid.NewV7())
	}
	if err := q.CreateGrantAuthorization(ctx, db.CreateGrantAuthorizationParams{
		ID: authz, GrantID: g.ID, AuthTime: time.Now(), Acr: "urn:katra:acr:passkey", Amr: []string{"hwk"}, CreateTime: time.Now(),
	}); err != nil {
		e.t.Fatal(err)
	}
	return g.ID
}

func (e *env) app() uuid.UUID {
	e.t.Helper()
	return e.namedApp("app")
}

func (e *env) namedApp(name string) uuid.UUID {
	e.t.Helper()
	a, err := e.dir.CreateApplication(context.Background(), system, directory.ApplicationSpec{
		Name: name, Type: "spa", RedirectURIs: []string{"https://" + name + ".example/callback"},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return a.ID
}

// credential gives a person a credential; alg is the COSE algorithm of a
// passkey.
func (e *env) credential(user uuid.UUID, typ string, alg int32) uuid.UUID {
	e.t.Helper()
	ctx := context.Background()
	q := e.st.Queries()
	c, err := q.CreateCredential(ctx, db.CreateCredentialParams{ID: uuid.Must(uuid.NewV7()), UserID: user, Type: typ, Nickname: typ})
	if err != nil {
		e.t.Fatal(err)
	}
	if typ == "passkey" {
		if err := q.CreatePasskey(ctx, db.CreatePasskeyParams{
			CredentialID: c.ID, WebauthnID: c.ID[:], PublicKey: []byte{1}, Algorithm: alg, Aaguid: uuid.Nil,
			Transports: []string{}, AttestationFmt: "none",
		}); err != nil {
			e.t.Fatal(err)
		}
	}
	return c.ID
}

func (e *env) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.Pool().QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) bind(kind string, id uuid.UUID, role string) {
	e.t.Helper()
	if _, err := e.dir.Grant(context.Background(), system, directory.Member{Kind: kind, ID: id}, role); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) group(name string) uuid.UUID {
	e.t.Helper()
	g, err := e.dir.CreateGroup(context.Background(), system, directory.GroupSpec{Name: name})
	if err != nil {
		e.t.Fatal(err)
	}
	return g.ID
}

func (e *env) join(group uuid.UUID, m directory.Member) {
	e.t.Helper()
	if err := e.dir.AddMember(context.Background(), system, group, m); err != nil {
		e.t.Fatal(err)
	}
}

func TestIntegrationUsers(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, cID := e.account("people", directory.RoleUserManager)
	boss, _ := e.account("boss", directory.RoleAdmin)
	auditor, _ := e.account("auditor", directory.RoleAuditor)

	// An enrollment invitation for a new person creates them.
	created, err := c.CreateInvitationWithResponse(ctx, client.InvitationFields{
		Purpose: client.Enroll,
		User:    &client.NewPerson{Username: "ada", DisplayName: ptr("Ada Lovelace"), Email: ptr("ada@example.com"), Locale: ptr("en-GB")},
	})
	if err != nil {
		t.Fatal(err)
	}
	status(t, created, created.Body, http.StatusCreated, "")
	id := created.JSON201.UserId
	got, _ := auditor.GetUserWithResponse(ctx, id)
	status(t, got, got.Body, http.StatusOK, "")
	u := got.JSON200
	if u.Username != "ada" || *u.DisplayName != "Ada Lovelace" || *u.Email != "ada@example.com" || *u.EmailVerified ||
		*u.Locale != "en-GB" || u.Status != client.Invited || u.Etag != `"1"` || got.HTTPResponse.Header.Get("ETag") != u.Etag {
		t.Errorf("new person: %s", got.Body)
	}
	dup, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Enroll, User: &client.NewPerson{Username: "ADA"}})
	status(t, dup, dup.Body, http.StatusConflict, "name-taken")
	bad, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Enroll, User: &client.NewPerson{Username: "-ada"}})
	status(t, bad, bad.Body, http.StatusUnprocessableEntity, "invalid")

	// The name filter is the username, ignoring case.
	byName, _ := auditor.ListUsersWithResponse(ctx, &client.ListUsersParams{Name: ptr("Ada")})
	status(t, byName, byName.Body, http.StatusOK, "")
	if len(byName.JSON200.Items) != 1 || byName.JSON200.Items[0].Id != id {
		t.Errorf("by name: %s", byName.Body)
	}
	none, _ := auditor.ListUsersWithResponse(ctx, &client.ListUsersParams{Name: ptr("nobody")})
	if len(none.JSON200.Items) != 0 {
		t.Errorf("by unknown name: %s", none.Body)
	}

	// Invited is not something to set, and only enrolling makes someone active.
	patchAs := func(cl *client.ClientWithResponses, who uuid.UUID, etag string, body map[string]any) *client.PatchUserResponse {
		t.Helper()
		res, err := cl.PatchUserWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, who, &client.PatchUserParams{IfMatch: etag}, body)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	patch := func(etag string, body map[string]any) *client.PatchUserResponse {
		t.Helper()
		return patchAs(c, id, etag, body)
	}
	for _, to := range []string{"active", "disabled"} {
		res := patch("*", map[string]any{"status": to})
		status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")
		if (*res.ApplicationproblemJSONDefault.Errors)[0].Field != "status" {
			t.Errorf("problem %s", res.Body)
		}
	}
	disabled := patch("*", map[string]any{"status": "disabled"})
	if reason := (*disabled.ApplicationproblemJSONDefault.Errors)[0].Reason; !strings.Contains(reason, "revoke their invitation or delete them") {
		t.Errorf("disabling an invited person: %s", disabled.Body)
	}
	if _, err := e.st.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: id, Status: identity.StatusActive}); err != nil {
		t.Fatal(err)
	}
	invited := patch("*", map[string]any{"status": "invited"})
	status(t, invited, invited.Body, http.StatusUnprocessableEntity, "invalid")

	// PUT: If-Match required and current; status required (omitting it must
	// not re-enable anyone); other omitted fields take defaults.
	noMatch, _ := c.ReplaceUserWithBodyWithResponse(ctx, id, &client.ReplaceUserParams{}, "application/json", strings.NewReader(`{"username":"ada"}`))
	status(t, noMatch, noMatch.Body, http.StatusPreconditionRequired, "precondition-required")
	stale, _ := c.ReplaceUserWithResponse(ctx, id, &client.ReplaceUserParams{IfMatch: `"1"`}, client.UserFields{Username: "ada", Status: client.Active})
	status(t, stale, stale.Body, http.StatusPreconditionFailed, "version-mismatch")
	noStatus, _ := c.ReplaceUserWithBodyWithResponse(ctx, id, &client.ReplaceUserParams{IfMatch: `"2"`}, "application/json", strings.NewReader(`{"username":"ada"}`))
	status(t, noStatus, noStatus.Body, http.StatusUnprocessableEntity, "invalid")
	if (*noStatus.ApplicationproblemJSONDefault.Errors)[0].Field != "status" {
		t.Errorf("PUT without status: %s", noStatus.Body)
	}
	put, _ := c.ReplaceUserWithResponse(ctx, id, &client.ReplaceUserParams{IfMatch: `"2"`}, client.UserFields{Username: "Ada.L", Status: client.Active})
	status(t, put, put.Body, http.StatusOK, "")
	if p := put.JSON200; p.Username != "Ada.L" || *p.DisplayName != "" || p.Email != nil || *p.Locale != "" ||
		p.Status != client.Active || p.Etag != `"3"` {
		t.Errorf("PUT replaces every field: %s", put.Body)
	}
	if strings.Contains(string(put.Body), `"email"`) {
		t.Errorf("no email is shown as none: %s", put.Body)
	}

	// PATCH merges; null removes.
	res := patch(put.JSON200.Etag, map[string]any{"email": "ada@example.org", "labels": map[string]any{"team": "math"}})
	status(t, res, res.Body, http.StatusOK, "")
	if p := res.JSON200; *p.Email != "ada@example.org" || *p.EmailVerified || (*p.Labels)["team"] != "math" || p.Username != "Ada.L" {
		t.Errorf("PATCH: %s", res.Body)
	}

	// Vouching for an address takes admin; keeping or dropping the vouch
	// does not; a new address is unverified unless the request says so.
	verified := func(want bool) {
		t.Helper()
		got, _ := auditor.GetUserWithResponse(ctx, id)
		if *got.JSON200.EmailVerified != want {
			t.Errorf("email_verified %v, want %v: %s", !want, want, got.Body)
		}
	}
	res = patch("*", map[string]any{"email_verified": true})
	status(t, res, res.Body, http.StatusForbidden, "forbidden")
	res = patchAs(boss, id, "*", map[string]any{"email_verified": true})
	status(t, res, res.Body, http.StatusOK, "")
	again, _ := c.ReplaceUserWithResponse(ctx, id, &client.ReplaceUserParams{IfMatch: res.JSON200.Etag}, client.UserFields{
		Username: "Ada.L", Email: ptr("ada@example.org"), EmailVerified: ptr(true), Labels: res.JSON200.Labels, Status: client.Active,
	})
	status(t, again, again.Body, http.StatusOK, "")
	res = patch("*", map[string]any{"email": "ADA@example.org"}) // the same address
	status(t, res, res.Body, http.StatusOK, "")
	verified(true)
	res = patch("*", map[string]any{"email": "lovelace@example.org"})
	status(t, res, res.Body, http.StatusOK, "")
	verified(false)
	res = patch("*", map[string]any{"email": "ada@example.org", "email_verified": true})
	status(t, res, res.Body, http.StatusForbidden, "forbidden")
	res = patch("*", map[string]any{"email": nil})
	status(t, res, res.Body, http.StatusOK, "")
	if res.JSON200.Email != nil || *res.JSON200.EmailVerified {
		t.Errorf("no email: %s", res.Body)
	}
	res = patchAs(boss, id, "*", map[string]any{"email_verified": true})
	status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")
	for _, body := range []map[string]any{
		{"email": "Ada <ada@example.org>"}, {"locale": "not a tag"}, {"display_name": strings.Repeat("a", 101)},
		{"status": "gone"}, {"status": nil},
	} {
		res = patch("*", body)
		status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")
	}
	res = patch("*", map[string]any{"id": uuid.NewString()})
	status(t, res, res.Body, http.StatusBadRequest, "bad-request")

	// Usernames and email addresses stay unique, ignoring case.
	grace := e.person("grace", true)
	res = patch("*", map[string]any{"username": "GRACE"})
	status(t, res, res.Body, http.StatusConflict, "name-taken")
	res = patchAs(c, grace, "*", map[string]any{"email": "Grace@Example.org"})
	status(t, res, res.Body, http.StatusOK, "")
	res = patch("*", map[string]any{"email": "grace@EXAMPLE.org"})
	status(t, res, res.Body, http.StatusConflict, "email-taken")
	taken, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{
		Purpose: client.Enroll, User: &client.NewPerson{Username: "impostor", Email: ptr("GRACE@example.org")},
	})
	status(t, taken, taken.Body, http.StatusConflict, "email-taken")
	// Only ASCII letters fold: K (U+212A, Kelvin sign) is not k, so the
	// database agrees with directory.SameEmail.
	for _, p := range []client.NewPerson{
		{Username: "kim", Email: ptr("kim@example.org")},
		{Username: "kelvin", Email: ptr("\u212Aim@example.org")},
	} {
		inv, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Enroll, User: &p})
		status(t, inv, inv.Body, http.StatusCreated, "")
	}

	// Paging.
	page, _ := auditor.ListUsersWithResponse(ctx, &client.ListUsersParams{PageSize: ptr(1)})
	status(t, page, page.Body, http.StatusOK, "")
	if len(page.JSON200.Items) != 1 || page.JSON200.Items[0].Id != id || page.JSON200.NextPageToken == nil {
		t.Fatalf("first page: %s", page.Body)
	}
	page, _ = auditor.ListUsersWithResponse(ctx, &client.ListUsersParams{PageSize: ptr(1), PageToken: page.JSON200.NextPageToken})
	if len(page.JSON200.Items) != 1 || page.JSON200.Items[0].Id != grace {
		t.Errorf("second page: %s", page.Body)
	}

	// Reading takes any role, writing user-manager.
	ro, _ := auditor.PatchUserWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id, &client.PatchUserParams{IfMatch: "*"}, map[string]any{"locale": "fr"})
	status(t, ro, ro.Body, http.StatusForbidden, "forbidden")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'user.update' AND actor_id = $1 AND target_id = $2`, cID, id.String()); n != 6 {
		t.Errorf("%d user.update events, want 6 (the changes that were made)", n)
	}
	missing, _ := auditor.GetUserWithResponse(ctx, uuid.New())
	status(t, missing, missing.Body, http.StatusNotFound, "not-found")

}

// TestIntegrationCreateUser: POST /users adds a person, invited, with no
// invitation. It takes what inviting a new person takes; marking the address
// verified takes admin. An enrollment invitation for them afterwards works.
func TestIntegrationCreateUser(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, cID := e.account("people", directory.RoleUserManager)
	boss, _ := e.account("boss", directory.RoleAdmin)
	auditor, _ := e.account("auditor", directory.RoleAuditor)
	apps, _ := e.account("apps", directory.RoleAppManager)

	created, err := c.CreateUserWithResponse(ctx, client.NewUserFields{
		Username: "ada", DisplayName: ptr("Ada Lovelace"), Email: ptr("ada@example.com"), Locale: ptr("en-GB"),
		Labels: &client.Labels{"team": "engines"},
	})
	if err != nil {
		t.Fatal(err)
	}
	status(t, created, created.Body, http.StatusCreated, "")
	u := created.JSON201
	if u.Username != "ada" || *u.DisplayName != "Ada Lovelace" || *u.Email != "ada@example.com" || *u.EmailVerified ||
		*u.Locale != "en-GB" || (*u.Labels)["team"] != "engines" || u.Status != client.Invited || u.Etag != `"1"` ||
		created.HTTPResponse.Header.Get("ETag") != u.Etag {
		t.Errorf("created: %s", created.Body)
	}
	if loc := created.HTTPResponse.Header.Get("Location"); loc != "/api/v1/users/"+u.Id.String() {
		t.Errorf("Location %q", loc)
	}
	invs, _ := auditor.ListInvitationsWithResponse(ctx, &client.ListInvitationsParams{UserId: &u.Id})
	if len(invs.JSON200.Items) != 0 {
		t.Errorf("created with invitations: %s", invs.Body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'user.create' AND target_id = $1 AND actor_id = $2`,
		u.Id.String(), cID); n != 1 {
		t.Errorf("%d user.create events by the caller, want 1", n)
	}

	// Conflicts and refusals.
	dup, _ := c.CreateUserWithResponse(ctx, client.NewUserFields{Username: "ADA"})
	status(t, dup, dup.Body, http.StatusConflict, "name-taken")
	taken, _ := c.CreateUserWithResponse(ctx, client.NewUserFields{Username: "bob", Email: ptr("Ada@Example.com")})
	status(t, taken, taken.Body, http.StatusConflict, "email-taken")
	bad, _ := c.CreateUserWithResponse(ctx, client.NewUserFields{Username: "-bob"})
	status(t, bad, bad.Body, http.StatusUnprocessableEntity, "invalid")
	withStatus, _ := c.CreateUserWithBodyWithResponse(ctx, "application/json", strings.NewReader(`{"username":"bob","status":"active"}`))
	status(t, withStatus, withStatus.Body, http.StatusBadRequest, "bad-request")

	// Authorization: people writers create; verifying the address takes admin.
	for _, cl := range []*client.ClientWithResponses{auditor, apps} {
		res, _ := cl.CreateUserWithResponse(ctx, client.NewUserFields{Username: "bob"})
		status(t, res, res.Body, http.StatusForbidden, "forbidden")
	}
	verified := client.NewUserFields{Username: "bob", Email: ptr("bob@example.com"), EmailVerified: ptr(true)}
	res, _ := c.CreateUserWithResponse(ctx, verified)
	status(t, res, res.Body, http.StatusForbidden, "forbidden")
	if n := e.count(`SELECT count(*) FROM users WHERE username = 'bob'`); n != 0 {
		t.Fatal("a refused request created a person")
	}
	res, _ = boss.CreateUserWithResponse(ctx, verified)
	status(t, res, res.Body, http.StatusCreated, "")
	if !*res.JSON201.EmailVerified {
		t.Errorf("admin's verified address: %s", res.Body)
	}

	// An enrollment invitation for them works.
	inv, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Enroll, UserId: &u.Id})
	status(t, inv, inv.Body, http.StatusCreated, "")
	if inv.JSON201.UserId != u.Id || inv.JSON201.State != client.Pending {
		t.Fatalf("invitation: %s", inv.Body)
	}
	token := inv.JSON201.Url[strings.Index(inv.JSON201.Url, "#")+1:]
	if err := e.st.InTx(ctx, func(q *db.Queries) error {
		got, err := q.GetUsableInvitation(ctx, session.HashToken(token))
		if err != nil {
			return err
		}
		if reason, err := directory.InvitationRefusal(ctx, q, got); err != nil || reason != "" {
			t.Errorf("refused: %q %v", reason, err)
		}
		if n, err := q.MarkInvitationUsed(ctx, got.ID); err != nil || n != 1 {
			t.Errorf("used: %d %v", n, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

}

func TestIntegrationDisableUser(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("people", directory.RoleUserManager)
	ada := e.person("ada", true)
	app := e.app()
	s1, s2 := e.session(ada), e.session(ada)
	e.grant(ada, app, &s1)
	e.grant(ada, app, nil) // offline
	other := e.person("grace", true)
	e.session(other)
	e.grant(other, app, nil)
	// A recovery link, and a sign-in in progress.
	rec, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Recover, UserId: &ada})
	status(t, rec, rec.Body, http.StatusCreated, "")
	hash := make([]byte, 32)
	_, _ = rand.Read(hash)
	if _, err := e.st.Queries().CreateLoginFlow(ctx, db.CreateLoginFlowParams{
		ID: uuid.Must(uuid.NewV7()), TokenHash: hash, Kind: "signin", UserID: &ada, State: []byte(`{}`), Expiry: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	res, _ := c.PatchUserWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, ada, &client.PatchUserParams{IfMatch: "*"}, map[string]any{"status": "disabled"})
	status(t, res, res.Body, http.StatusOK, "")
	if res.JSON200.Status != client.Disabled {
		t.Errorf("disabled: %s", res.Body)
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE id = ANY($1) AND revoked_time IS NOT NULL`, []uuid.UUID{s1, s2}); n != 2 {
		t.Errorf("%d of 2 sessions ended", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'session.end' AND target_id = $1
		AND details->>'reason' = 'account disabled' AND actor_type = 'service_account'`, ada.String()); n != 2 {
		t.Errorf("%d session ends audited, want 2", n)
	}
	got, _ := c.GetInvitationWithResponse(ctx, rec.JSON201.Id)
	if got.JSON200.State != client.Revoked {
		t.Errorf("recovery link after disabling: %s", got.Body)
	}
	if n := e.count(`SELECT count(*) FROM invitations WHERE user_id = $1 AND used_time IS NULL AND revoked_time IS NULL`, ada); n != 0 {
		t.Errorf("%d invitations still open", n)
	}
	if n := e.count(`SELECT count(*) FROM login_flows WHERE user_id = $1`, ada); n != 0 {
		t.Errorf("%d sign-ins still in progress", n)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE user_id = $1 AND revoked_time IS NULL`, ada); n != 0 {
		t.Errorf("%d grants left, offline ones included", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND details->>'user_id' = $1`, ada.String()); n != 2 {
		t.Errorf("%d grant revocations audited, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_time IS NULL`, other) +
		e.count(`SELECT count(*) FROM grants WHERE user_id = $1 AND revoked_time IS NULL`, other); n != 2 {
		t.Error("someone else's sessions or grants ended")
	}

	// Enabling again does not bring them back.
	res, _ = c.PatchUserWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, ada, &client.PatchUserParams{IfMatch: "*"}, map[string]any{"status": "active"})
	status(t, res, res.Body, http.StatusOK, "")
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_time IS NULL`, ada); n != 0 {
		t.Error("sessions came back")
	}

}

func TestIntegrationDeleteUser(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("people", directory.RoleUserManager)
	ada := e.person("ada", true)
	app := e.app()
	s := e.session(ada)
	e.grant(ada, app, &s)
	e.grant(ada, app, nil)
	e.credential(ada, "passkey", -49)
	staff := e.group("staff")
	e.join(staff, directory.Member{Kind: directory.MemberUser, ID: ada})

	stale, _ := c.DeleteUserWithResponse(ctx, ada, &client.DeleteUserParams{IfMatch: `"1"`})
	status(t, stale, stale.Body, http.StatusPreconditionFailed, "version-mismatch")
	del, _ := c.DeleteUserWithResponse(ctx, ada, &client.DeleteUserParams{IfMatch: `"2"`})
	status(t, del, del.Body, http.StatusNoContent, "")
	gone, _ := c.GetUserWithResponse(ctx, ada)
	status(t, gone, gone.Body, http.StatusNotFound, "not-found")
	for _, table := range []string{"sessions", "grants", "credentials", "invitations", "group_members"} {
		if n := e.count(`SELECT count(*) FROM `+table+` WHERE user_id = $1`, ada); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'user.delete' AND target_id = $1`, ada.String()); n != 1 {
		t.Error("deletion not audited")
	}
	again, _ := c.DeleteUserWithResponse(ctx, ada, &client.DeleteUserParams{IfMatch: "*"})
	status(t, again, again.Body, http.StatusNotFound, "not-found")

}

func TestIntegrationCredentials(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("people", directory.RoleUserManager)
	auditor, _ := e.account("auditor", directory.RoleAuditor)
	ada := e.person("ada", true)
	pq := e.credential(ada, "passkey", -49)
	classical := e.credential(ada, "passkey", -7)
	pw := e.credential(ada, "password", 0)
	e.credential(ada, "totp", 0)
	app := e.app()
	s1, s2 := e.session(ada), e.session(ada)
	online := e.grant(ada, app, &s1)
	offline := e.grant(ada, app, nil)

	list, _ := auditor.ListUserCredentialsWithResponse(ctx, ada)
	status(t, list, list.Body, http.StatusOK, "")
	items := list.JSON200.Items
	if len(items) != 4 || items[0].Id != pq || items[0].Type != client.CredentialPasskey || *items[0].Algorithm != "ML-DSA-65" ||
		!*items[0].PostQuantum || items[1].Id != classical || *items[1].Algorithm != "ES256" || *items[1].PostQuantum ||
		items[2].Id != pw || items[2].Algorithm != nil || items[2].PostQuantum != nil || items[3].Type != client.CredentialTotp {
		t.Errorf("credentials: %s", list.Body)
	}
	missing, _ := auditor.ListUserCredentialsWithResponse(ctx, uuid.New())
	status(t, missing, missing.Body, http.StatusNotFound, "not-found")

	ro, _ := auditor.RevokeUserCredentialWithResponse(ctx, ada, pw)
	status(t, ro, ro.Body, http.StatusForbidden, "forbidden")
	other := e.person("grace", true)
	wrong, _ := c.RevokeUserCredentialWithResponse(ctx, other, pw)
	status(t, wrong, wrong.Body, http.StatusNotFound, "not-found")

	// Revoking a credential ends the sessions and their grants; offline grants stay.
	rev, _ := c.RevokeUserCredentialWithResponse(ctx, ada, pw)
	status(t, rev, rev.Body, http.StatusNoContent, "")
	if n := e.count(`SELECT count(*) FROM sessions WHERE id = ANY($1) AND revoked_time IS NOT NULL`, []uuid.UUID{s1, s2}); n != 2 {
		t.Errorf("%d of 2 sessions ended", n)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND revoked_time IS NOT NULL`, online); n != 1 {
		t.Error("the session's grant stands")
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND revoked_time IS NULL`, offline); n != 1 {
		t.Error("the offline grant was revoked")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'credential.revoke' AND details->>'credential_id' = $1 AND details->>'type' = 'password'`, pw.String()); n != 1 {
		t.Error("revocation not audited")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'session.end' AND target_id = $1
		AND details->>'reason' = 'credential revoked'`, ada.String()); n != 2 {
		t.Errorf("%d session ends audited, want 2", n)
	}
	list, _ = auditor.ListUserCredentialsWithResponse(ctx, ada)
	if len(list.JSON200.Items) != 3 {
		t.Errorf("after revoking: %s", list.Body)
	}
	again, _ := c.RevokeUserCredentialWithResponse(ctx, ada, pw)
	status(t, again, again.Body, http.StatusNotFound, "not-found")

}

func TestIntegrationInvitations(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, cID := e.account("people", directory.RoleUserManager)
	auditor, _ := e.account("auditor", directory.RoleAuditor)
	staff := e.group("staff")

	created, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{
		Purpose: client.Enroll, User: &client.NewPerson{Username: "ada"}, Groups: &[]uuid.UUID{staff, staff}, ExpiresIn: ptr(3600),
	})
	status(t, created, created.Body, http.StatusCreated, "")
	inv := created.JSON201
	if !strings.HasPrefix(inv.Url, "https://identity.example.com/login/invite#") || len(inv.Url) < 60 ||
		inv.State != client.Pending || inv.Purpose != client.Enroll || len(inv.Groups) != 1 || inv.Groups[0] != staff ||
		inv.CreatedBy == nil || inv.CreatedBy.Type != client.SubjectTypeServiceAccount || inv.CreatedBy.Id != cID ||
		inv.ExpireTime.Sub(inv.CreateTime).Round(time.Minute) != time.Hour || inv.UseTime != nil || inv.RevokeTime != nil {
		t.Errorf("created: %s", created.Body)
	}
	if loc := created.HTTPResponse.Header.Get("Location"); loc != "/api/v1/invitations/"+inv.Id.String() {
		t.Errorf("Location %q", loc)
	}
	token := inv.Url[strings.Index(inv.Url, "#")+1:]
	ada := inv.UserId

	// The link is shown once.
	got, _ := auditor.GetInvitationWithResponse(ctx, inv.Id)
	status(t, got, got.Body, http.StatusOK, "")
	if strings.Contains(string(got.Body), token) || strings.Contains(string(got.Body), `"url"`) || got.JSON200.State != client.Pending {
		t.Errorf("read back: %s", got.Body)
	}
	list, _ := auditor.ListInvitationsWithResponse(ctx, &client.ListInvitationsParams{UserId: &ada})
	status(t, list, list.Body, http.StatusOK, "")
	if len(list.JSON200.Items) != 1 || strings.Contains(string(list.Body), token) {
		t.Errorf("list: %s", list.Body)
	}

	// Refusals: what the request asks for must make sense.
	for _, f := range []client.InvitationFields{
		{Purpose: client.Enroll},
		{Purpose: client.Recover},
		{Purpose: client.Recover, User: &client.NewPerson{Username: "bob"}},
		{Purpose: client.Enroll, User: &client.NewPerson{Username: "bob"}, UserId: &ada},
		{Purpose: client.Recover, UserId: &ada}, // still invited
		{Purpose: client.Recover, UserId: ptr(uuid.New())},
		{Purpose: client.Enroll, User: &client.NewPerson{Username: "bob"}, ExpiresIn: ptr(30)},
		{Purpose: client.Enroll, User: &client.NewPerson{Username: "bob"}, ExpiresIn: ptr(31 * 24 * 3600)},
		{Purpose: client.Enroll, User: &client.NewPerson{Username: "bob"}, Groups: &[]uuid.UUID{uuid.New()}},
		{Purpose: client.Enroll, User: &client.NewPerson{Username: "bob", Email: ptr("not an address")}},
		{Purpose: "invite", User: &client.NewPerson{Username: "bob"}},
	} {
		res, _ := c.CreateInvitationWithResponse(ctx, f)
		status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")
	}
	if n := e.count(`SELECT count(*) FROM users WHERE username = 'bob'`); n != 0 {
		t.Error("a refused invitation left a person behind")
	}

	// A new enrollment link for someone still invited replaces the old one.
	again, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Enroll, UserId: &ada})
	status(t, again, again.Body, http.StatusCreated, "")
	got, _ = auditor.GetInvitationWithResponse(ctx, inv.Id)
	if got.JSON200.State != client.Revoked || got.JSON200.RevokeTime == nil {
		t.Errorf("replaced invitation: %s", got.Body)
	}

	// Revoking keeps the invitation; revoking again changes nothing.
	ro, _ := auditor.RevokeInvitationWithResponse(ctx, again.JSON201.Id)
	status(t, ro, ro.Body, http.StatusForbidden, "forbidden")
	rev, _ := c.RevokeInvitationWithResponse(ctx, again.JSON201.Id)
	status(t, rev, rev.Body, http.StatusNoContent, "")
	got, _ = auditor.GetInvitationWithResponse(ctx, again.JSON201.Id)
	if got.JSON200.State != client.Revoked {
		t.Errorf("revoked: %s", got.Body)
	}
	rev, _ = c.RevokeInvitationWithResponse(ctx, again.JSON201.Id)
	status(t, rev, rev.Body, http.StatusNoContent, "")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'invitation.revoke' AND details->>'invitation_id' = $1`, again.JSON201.Id.String()); n != 1 {
		t.Errorf("%d revocations audited, want 1", n)
	}
	gone, _ := c.RevokeInvitationWithResponse(ctx, uuid.New())
	status(t, gone, gone.Body, http.StatusNotFound, "not-found")

	// Recovery is for someone active; an expired link says so.
	if _, err := e.st.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: ada, Status: identity.StatusActive}); err != nil {
		t.Fatal(err)
	}
	rec, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Recover, UserId: &ada})
	status(t, rec, rec.Body, http.StatusCreated, "")
	if rec.JSON201.Purpose != client.Recover || rec.JSON201.ExpireTime.Sub(rec.JSON201.CreateTime).Round(time.Hour) != identity.DefaultInvitationTTL {
		t.Errorf("recovery: %s", rec.Body)
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE invitations SET expiry = now() - interval '1 second' WHERE id = $1`, rec.JSON201.Id); err != nil {
		t.Fatal(err)
	}
	got, _ = auditor.GetInvitationWithResponse(ctx, rec.JSON201.Id)
	if got.JSON200.State != client.Expired {
		t.Errorf("expired: %s", got.Body)
	}
	if n, _ := e.st.Queries().MarkInvitationUsed(ctx, rec.JSON201.Id); n != 0 {
		t.Error("an expired invitation was used")
	}

	// Used.
	rec, _ = c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Recover, UserId: &ada})
	if n, _ := e.st.Queries().MarkInvitationUsed(ctx, rec.JSON201.Id); n != 1 {
		t.Fatal("could not use the invitation")
	}
	got, _ = auditor.GetInvitationWithResponse(ctx, rec.JSON201.Id)
	if got.JSON200.State != client.Used || got.JSON200.UseTime == nil {
		t.Errorf("used: %s", got.Body)
	}

	// Not for someone disabled.
	if _, err := e.st.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: ada, Status: identity.StatusDisabled}); err != nil {
		t.Fatal(err)
	}
	dis, _ := c.CreateInvitationWithResponse(ctx, client.InvitationFields{Purpose: client.Recover, UserId: &ada})
	status(t, dis, dis.Body, http.StatusUnprocessableEntity, "invalid")

	// Paging and the person filter.
	e.person("grace", false)
	all, _ := auditor.ListInvitationsWithResponse(ctx, &client.ListInvitationsParams{PageSize: ptr(2)})
	status(t, all, all.Body, http.StatusOK, "")
	if len(all.JSON200.Items) != 2 || all.JSON200.NextPageToken == nil {
		t.Fatalf("first page: %s", all.Body)
	}
	all, _ = auditor.ListInvitationsWithResponse(ctx, &client.ListInvitationsParams{PageSize: ptr(2), PageToken: all.JSON200.NextPageToken})
	if len(all.JSON200.Items) != 2 {
		t.Errorf("second page: %s", all.Body)
	}
	mine, _ := auditor.ListInvitationsWithResponse(ctx, &client.ListInvitationsParams{UserId: &ada})
	if len(mine.JSON200.Items) != 4 {
		t.Errorf("ada's invitations: %s", mine.Body)
	}

}

func TestIntegrationPeopleEscalation(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	people, peopleID := e.account("people", directory.RoleUserManager)
	boss, bossID := e.account("boss", directory.RoleAdmin)

	staff := e.group("staff")
	admins := e.group("admins")
	e.bind(directory.MemberGroup, admins, directory.RoleAdmin)
	inner := e.group("inner")
	e.join(admins, directory.Member{Kind: directory.MemberGroup, ID: inner})

	plain := e.person("plain", true)
	nested := e.person("nested", true) // admin through inner, inside admins
	e.join(inner, directory.Member{Kind: directory.MemberUser, ID: nested})
	direct := e.person("direct", true)
	e.bind(directory.MemberUser, direct, directory.RoleAuditor)
	root := e.person("root", true)
	e.bind(directory.MemberUser, root, directory.RoleOwner)
	pw := e.credential(nested, "password", 0)
	rootKey := e.credential(root, "passkey", -49)

	type caller = *client.ClientWithResponses
	patch := func(c caller, id uuid.UUID) int {
		res, _ := c.PatchUserWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id, &client.PatchUserParams{IfMatch: "*"}, map[string]any{"locale": "en"})
		return res.StatusCode()
	}
	disable := func(c caller, id uuid.UUID) int {
		res, _ := c.ReplaceUserWithBodyWithResponse(ctx, id, &client.ReplaceUserParams{IfMatch: "*"}, "application/json",
			strings.NewReader(`{"username":"x`+id.String()[:8]+`","status":"disabled"}`))
		return res.StatusCode()
	}
	del := func(c caller, id uuid.UUID) int {
		res, _ := c.DeleteUserWithResponse(ctx, id, &client.DeleteUserParams{IfMatch: "*"})
		return res.StatusCode()
	}
	revoke := func(c caller, user, cred uuid.UUID) int {
		res, _ := c.RevokeUserCredentialWithResponse(ctx, user, cred)
		return res.StatusCode()
	}
	invite := func(c caller, f client.InvitationFields) int {
		res, _ := c.CreateInvitationWithResponse(ctx, f)
		return res.StatusCode()
	}
	check := func(what string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %d, want %d", what, got, want)
		}
	}

	// A user-manager manages people who hold no role.
	check("user-manager changes a plain person", patch(people, plain), http.StatusOK)
	check("user-manager recovers a plain person", invite(people, client.InvitationFields{Purpose: client.Recover, UserId: &plain}), http.StatusCreated)
	check("user-manager invites into a plain group", invite(people, client.InvitationFields{
		Purpose: client.Enroll, User: &client.NewPerson{Username: "new1"}, Groups: &[]uuid.UUID{staff}}), http.StatusCreated)

	// ... but not a role holder, directly or through nested groups.
	forbidden := 0
	for _, id := range []uuid.UUID{nested, direct} {
		check("user-manager changes a role holder", patch(people, id), http.StatusForbidden)
		check("user-manager disables a role holder", disable(people, id), http.StatusForbidden)
		check("user-manager deletes a role holder", del(people, id), http.StatusForbidden)
		check("user-manager recovers a role holder", invite(people, client.InvitationFields{Purpose: client.Recover, UserId: &id}), http.StatusForbidden)
		forbidden += 4
	}
	check("user-manager revokes a role holder's credential", revoke(people, nested, pw), http.StatusForbidden)
	forbidden++
	// Nor invite anyone into a group that holds a role, itself or through a parent.
	for _, g := range []uuid.UUID{admins, inner} {
		check("user-manager invites into an admin group", invite(people, client.InvitationFields{
			Purpose: client.Enroll, User: &client.NewPerson{Username: "new2"}, Groups: &[]uuid.UUID{staff, g}}), http.StatusForbidden)
		forbidden++
	}
	// Nor revoke a role holder's invitation (each person still has the
	// enrollment invitation they were made with).
	openInvitation := func(user uuid.UUID) uuid.UUID {
		t.Helper()
		res, _ := people.ListInvitationsWithResponse(ctx, &client.ListInvitationsParams{UserId: &user})
		for _, inv := range res.JSON200.Items {
			if inv.State == client.Pending {
				return inv.Id
			}
		}
		t.Fatalf("no open invitation: %s", res.Body)
		return uuid.Nil
	}
	revokeInvitation := func(c caller, id uuid.UUID) int {
		res, _ := c.RevokeInvitationWithResponse(ctx, id)
		return res.StatusCode()
	}
	check("user-manager revokes a plain person's invitation", revokeInvitation(people, openInvitation(plain)), http.StatusNoContent)
	for _, id := range []uuid.UUID{nested, root} {
		check("user-manager revokes a role holder's invitation", revokeInvitation(people, openInvitation(id)), http.StatusForbidden)
		forbidden++
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'api.request' AND result = 'denied' AND actor_id = $1`, peopleID); n != forbidden {
		t.Errorf("%d refusals audited, want %d", n, forbidden)
	}
	if n := e.count(`SELECT count(*) FROM users WHERE username = 'new2'`); n != 0 {
		t.Error("a refused invitation made a person")
	}

	// An admin may do all of that, except to an owner.
	check("admin changes a role holder", patch(boss, nested), http.StatusOK)
	check("admin recovers a role holder", invite(boss, client.InvitationFields{Purpose: client.Recover, UserId: &nested}), http.StatusCreated)
	check("admin revokes a role holder's credential", revoke(boss, nested, pw), http.StatusNoContent)
	check("admin invites into an admin group", invite(boss, client.InvitationFields{
		Purpose: client.Enroll, User: &client.NewPerson{Username: "new3"}, Groups: &[]uuid.UUID{inner}}), http.StatusCreated)
	check("admin disables a role holder", disable(boss, direct), http.StatusOK)
	check("admin deletes a role holder", del(boss, direct), http.StatusNoContent)
	check("admin changes an owner", patch(boss, root), http.StatusForbidden)
	check("admin disables an owner", disable(boss, root), http.StatusForbidden)
	check("admin deletes an owner", del(boss, root), http.StatusForbidden)
	check("admin revokes an owner's credential", revoke(boss, root, rootKey), http.StatusForbidden)
	check("admin recovers an owner", invite(boss, client.InvitationFields{Purpose: client.Recover, UserId: &root}), http.StatusForbidden)
	check("admin revokes an owner's invitation", revokeInvitation(boss, openInvitation(root)), http.StatusForbidden)
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'api.request' AND result = 'denied' AND actor_id = $1`, bossID); n != 6 {
		t.Errorf("%d refusals audited, want 6", n)
	}
	if n := e.count(`SELECT count(*) FROM invitations WHERE user_id = $1 AND revoked_time IS NULL`, root); n != 1 {
		t.Error("the owner's invitation was revoked")
	}
	if n := e.count(`SELECT count(*) FROM users WHERE id = $1 AND status = 'active'`, root); n != 1 {
		t.Error("the owner was changed")
	}

}

// q finds part of a name, literally and ignoring case, page by page.
func TestIntegrationSearch(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("reader", directory.RoleAuditor)
	for _, p := range []struct{ username, display, email string }{
		{"grace", "Grace Hopper", "g@navy.example"}, {"hopkins", "Ann", ""}, {"ada", "Ada Lovelace", "ada@shop.example"}, {"bob_x", "Bob 100%", ""},
	} {
		spec := directory.UserSpec{Username: p.username, DisplayName: p.display}
		if p.email != "" {
			spec.Email = &p.email
		}
		if _, err := e.dir.CreateUser(ctx, system, spec); err != nil {
			t.Fatal(err)
		}
	}
	people := func(q string) string {
		t.Helper()
		var names []string
		var token *string
		for {
			res, err := c.ListUsersWithResponse(ctx, &client.ListUsersParams{Q: &q, PageSize: ptr(1), PageToken: token})
			if err != nil {
				t.Fatal(err)
			}
			status(t, res, res.Body, http.StatusOK, "")
			for _, u := range res.JSON200.Items {
				names = append(names, u.Username)
			}
			if token = res.JSON200.NextPageToken; token == nil {
				return strings.Join(names, " ")
			}
		}
	}
	for q, want := range map[string]string{
		"hop": "grace hopkins ada", "HOPPER": "grace", "navy": "grace", "%": "bob_x", "_": "bob_x", "": "grace hopkins ada bob_x", "nobody": "",
	} {
		if got := people(q); got != want {
			t.Errorf("q=%q: %q, want %q", q, got, want)
		}
	}
	e.group("engineering")
	e.group("kitchen")
	groups, _ := c.ListGroupsWithResponse(ctx, &client.ListGroupsParams{Q: ptr("Gine")})
	if len(groups.JSON200.Items) != 1 || groups.JSON200.Items[0].Name != "engineering" {
		t.Errorf("groups: %s", groups.Body)
	}
	accounts, _ := c.ListServiceAccountsWithResponse(ctx, &client.ListServiceAccountsParams{Q: ptr("read")})
	policies, _ := c.ListAccessPoliciesWithResponse(ctx, &client.ListAccessPoliciesParams{Q: ptr("nothing like it")})
	if len(accounts.JSON200.Items) != 1 || len(policies.JSON200.Items) != 0 {
		t.Errorf("accounts %s, policies %s", accounts.Body, policies.Body)
	}
	both, _ := c.ListUsersWithResponse(ctx, &client.ListUsersParams{Q: ptr("a"), Name: ptr("ada")})
	status(t, both, both.Body, http.StatusUnprocessableEntity, "invalid")
	for _, bad := range []string{"\x00", "\xff"} {
		res, _ := c.ListUsersWithResponse(ctx, &client.ListUsersParams{Q: &bad})
		status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")
	}
	long, _ := c.ListUsersWithResponse(ctx, &client.ListUsersParams{Q: ptr(strings.Repeat("a", 201))})
	status(t, long, long.Body, http.StatusUnprocessableEntity, "invalid")
}

// Lists add summaries only when asked; the overview counts what there is.
func TestIntegrationSummaries(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, robot := e.account("robot", directory.RoleAuditor)
	ada, bob := e.person("ada", true), e.person("bob", false)
	staff, admins := e.group("staff"), e.group("admins")
	e.join(staff, directory.Member{Kind: directory.MemberUser, ID: ada})
	e.join(admins, directory.Member{Kind: directory.MemberUser, ID: ada})
	e.join(staff, directory.Member{Kind: directory.MemberGroup, ID: admins})
	e.bind(directory.MemberGroup, admins, directory.RoleAdmin)
	e.session(ada)
	policy, err := e.dir.CreateAccessPolicy(ctx, system, directory.AccessPolicySpec{
		Name: "staff-only", Rules: []access.Rule{{Effect: access.Allow, Groups: []uuid.UUID{staff}}, {Effect: access.Deny, Groups: []uuid.UUID{staff}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.dir.CreateApplication(ctx, system, directory.ApplicationSpec{Name: "wiki", Type: "spa", AccessPolicyID: &policy.ID}); err != nil {
		t.Fatal(err)
	}
	yes := ptr(true)
	users, _ := c.ListUsersWithResponse(ctx, &client.ListUsersParams{Summary: yes})
	for _, u := range users.JSON200.Items {
		switch u.Id {
		case ada:
			if u.Summary == nil || len(u.Summary.Groups) != 2 || u.Summary.Groups[0].Name != "admins" || u.Summary.Groups[1].Id != staff || u.Summary.LastSignInTime == nil {
				t.Errorf("ada: %+v", u.Summary)
			}
		case bob:
			if u.Summary == nil || len(u.Summary.Groups) != 0 || u.Summary.LastSignInTime != nil {
				t.Errorf("bob: %+v", u.Summary)
			}
		}
	}
	plain, _ := c.ListUsersWithResponse(ctx, &client.ListUsersParams{})
	if plain.JSON200.Items[0].Summary != nil {
		t.Error("a summary nobody asked for")
	}
	groups, _ := c.ListGroupsWithResponse(ctx, &client.ListGroupsParams{Summary: yes})
	for _, g := range groups.JSON200.Items {
		if g.Id == staff && (g.Summary.Members != 2 || g.Summary.AccessPolicies != 1 || len(g.Summary.Roles) != 0) {
			t.Errorf("staff: %+v", g.Summary)
		}
		if g.Id == admins && (g.Summary.Members != 1 || len(g.Summary.Roles) != 1 || g.Summary.Roles[0] != client.Admin) {
			t.Errorf("admins: %+v", g.Summary)
		}
	}
	policies, _ := c.ListAccessPoliciesWithResponse(ctx, &client.ListAccessPoliciesParams{Summary: yes, Q: ptr("staff")})
	if len(policies.JSON200.Items) != 1 || policies.JSON200.Items[0].Summary.Applications != 1 {
		t.Errorf("policies: %s", policies.Body)
	}
	accounts, _ := c.ListServiceAccountsWithResponse(ctx, &client.ListServiceAccountsParams{Summary: yes})
	if a := accounts.JSON200.Items[0]; a.Id != robot || len(a.Summary.Roles) != 1 {
		t.Errorf("accounts: %s", accounts.Body)
	}
	o, _ := c.GetOverviewWithResponse(ctx)
	status(t, o, o.Body, http.StatusOK, "")
	if n := o.JSON200; n.People.Active != 1 || n.People.Invited != 1 || n.Groups != 2 || n.Applications != 1 || n.ServiceAccounts != 1 {
		t.Errorf("overview: %s", o.Body)
	}
}
