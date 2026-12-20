package login_test

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/passkey/passkeytest"
	"github.com/chroniton-labs/katra/internal/totp"
)

// TestIntegrationInvitationGroups: using an invitation adds its person to the
// groups it names, in the same transaction, audited; a group deleted
// meanwhile is skipped. Both ways of enrolling do it.
func TestIntegrationInvitationGroups(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	dir := directory.New(e.st, e.rec)
	sys := audit.Actor{Type: audit.ActorSystem}
	group := func(name string) uuid.UUID {
		t.Helper()
		g, err := dir.CreateGroup(ctx, sys, directory.GroupSpec{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	isMember := func(g, user uuid.UUID) bool {
		t.Helper()
		members, err := dir.ListMembers(ctx, g)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(members, directory.Member{Kind: directory.MemberUser, ID: user})
	}
	joins := func(g, user uuid.UUID) int {
		t.Helper()
		return e.scalar(`SELECT count(*) FROM audit_events WHERE action = 'group.member.add' AND target_id = $1
			AND actor_type = 'user' AND actor_id = $2 AND details->>'invitation_id' IS NOT NULL`, g.String(), user)
	}

	family, gone := group("family"), group("gone")
	inv, token, err := dir.CreateInvitation(ctx, sys, directory.InvitationSpec{
		Purpose: identity.PurposeEnroll, User: &directory.NewPerson{Username: "ada"}, Groups: []uuid.UUID{family, gone},
	})
	if err != nil {
		t.Fatal(err)
	}
	ada := inv.UserID
	if err := dir.DeleteGroup(ctx, sys, gone, 1); err != nil {
		t.Fatal(err)
	}
	if isMember(family, ada) {
		t.Fatal("a member before using the invitation")
	}

	// Enroll with a passkey.
	b := e.browser()
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
		t.Fatalf("invitation: %d %s", code, body)
	}
	code, opts := b.call("POST", "/login/api/passkey/register/begin", map[string]any{})
	if code != 200 {
		t.Fatalf("register begin: %d %s", code, opts)
	}
	cred, _, err := passkeytest.New(origin).Register(opts, passkeytest.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := b.call("POST", "/login/api/passkey/register/finish", map[string]any{"credential": cred}); code != 200 {
		t.Fatalf("register finish: %d %s", code, body)
	}
	if !isMember(family, ada) || joins(family, ada) != 1 {
		t.Fatal("enrolling did not join the invitation's group, audited")
	}
	if got, _ := dir.GetInvitation(ctx, inv.ID); got.State != directory.InvitationUsed || len(got.Groups) != 1 {
		t.Errorf("used invitation: %+v", got)
	}

	// Recover with a password and an authenticator app: a group already
	// joined is not joined again.
	ops := group("ops")
	_, token, err = dir.CreateInvitation(ctx, sys, directory.InvitationSpec{
		Purpose: identity.PurposeRecover, UserID: &ada, Groups: []uuid.UUID{family, ops},
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollWithPassword(t, e.browser(), token, "correct horse battery staple")
	if !isMember(ops, ada) || joins(ops, ada) != 1 || joins(family, ada) != 1 {
		t.Error("recovering did not join the invitation's new group, audited, once")
	}

}

// TestIntegrationCreatedPersonEnrolls: a person added without an invitation
// (POST /users) enrolls through an enrollment invitation issued for them
// afterwards, and keeps what they were created with.
func TestIntegrationCreatedPersonEnrolls(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	dir := directory.New(e.st, e.rec)
	p := people{t, e, dir}
	manager, _ := p.account("people", directory.RoleUserManager)
	email := "ada@example.com"
	u, err := dir.CreateUser(ctx, manager, directory.UserSpec{
		Username: "ada", DisplayName: "Ada Lovelace", Email: &email, Labels: map[string]string{"team": "engines"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, token := p.invite(manager, directory.InvitationSpec{Purpose: identity.PurposeEnroll, UserID: &u.ID})
	b := e.browser()
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
		t.Fatalf("opening the invitation: %d %s", code, body)
	}
	if code, body := passkeyFinish(t, b); code != 200 {
		t.Fatalf("enrolling: %d %s", code, body)
	}
	got, err := dir.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != identity.StatusActive || got.DisplayName != "Ada Lovelace" || got.Labels["team"] != "engines" {
		t.Errorf("after enrolling: %+v", got)
	}

}

// people makes issuers and invitees for the use-time tests, through the
// directory as the management API would.
type people struct {
	t   *testing.T
	e   *env
	dir *directory.Directory
}

var sys = audit.Actor{Type: audit.ActorSystem}

// account is a service account holding role, as an issuer.
func (p people) account(name, role string) (audit.Actor, directory.ServiceAccount) {
	p.t.Helper()
	ctx := context.Background()
	sa, err := p.dir.CreateServiceAccount(ctx, sys, directory.ServiceAccountSpec{Name: name})
	if err != nil {
		p.t.Fatal(err)
	}
	if _, err := p.dir.Grant(ctx, sys, directory.Member{Kind: directory.MemberServiceAccount, ID: sa.ID}, role); err != nil {
		p.t.Fatal(err)
	}
	return audit.Actor{Type: audit.ActorServiceAccount, ID: &sa.ID}, sa
}

// person is someone who has enrolled, holding role if it is not "".
func (p people) person(name, role string) uuid.UUID {
	p.t.Helper()
	ctx := context.Background()
	inv, _, err := p.dir.CreateInvitation(ctx, sys, directory.InvitationSpec{
		Purpose: identity.PurposeEnroll, User: &directory.NewPerson{Username: name},
	})
	if err != nil {
		p.t.Fatal(err)
	}
	p.e.exec(`UPDATE users SET status = 'active' WHERE id = $1`, inv.UserID)
	p.e.exec(`UPDATE invitations SET revoked_time = now() WHERE id = $1`, inv.ID)
	if role != "" {
		p.grant(directory.Member{Kind: directory.MemberUser, ID: inv.UserID}, role)
	}
	return inv.UserID
}

func (p people) grant(m directory.Member, role string) directory.RoleBinding {
	p.t.Helper()
	b, err := p.dir.Grant(context.Background(), sys, m, role)
	if err != nil {
		p.t.Fatal(err)
	}
	return b
}

func (p people) invite(by audit.Actor, spec directory.InvitationSpec) (directory.Invitation, string) {
	p.t.Helper()
	inv, token, err := p.dir.CreateInvitation(context.Background(), by, spec)
	if err != nil {
		p.t.Fatal(err)
	}
	return inv, token
}

func (p people) group(name string) uuid.UUID {
	p.t.Helper()
	g, err := p.dir.CreateGroup(context.Background(), sys, directory.GroupSpec{Name: name})
	if err != nil {
		p.t.Fatal(err)
	}
	return g.ID
}

// passkeyFinish creates a passkey in b's enrollment and returns the answer
// to finishing it.
func passkeyFinish(t *testing.T, b *browser) (int, json.RawMessage) {
	t.Helper()
	code, opts := b.call("POST", "/login/api/passkey/register/begin", map[string]any{})
	if code != 200 {
		t.Fatalf("register begin: %d %s", code, opts)
	}
	cred, _, err := passkeytest.New(origin).Register(opts, passkeytest.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	return b.call("POST", "/login/api/passkey/register/finish", map[string]any{"credential": cred})
}

// refused checks that an invitation was refused for reason, audited, and
// left as it was.
func refused(t *testing.T, e *env, dir *directory.Directory, code int, body json.RawMessage, inv directory.Invitation, reason string) {
	t.Helper()
	if code != 409 || errType(body) != "invitation_invalid" {
		t.Fatalf("refused invitation: %d %s", code, body)
	}
	if n := e.scalar(`SELECT count(*) FROM audit_events WHERE action = 'invitation.use' AND result = 'failure'
		AND details->>'invitation_id' = $1 AND details->>'reason' = $2`, inv.ID.String(), reason); n == 0 {
		t.Errorf("refusal %q not audited", reason)
	}
	if got, _ := dir.GetInvitation(context.Background(), inv.ID); got.State != directory.InvitationPending {
		t.Errorf("refused invitation changed: %+v", got)
	}
	if n := e.scalar(`SELECT count(*) FROM credentials WHERE user_id = $1`, inv.UserID); n != 0 {
		t.Errorf("a refused invitation left %d credentials", n)
	}
}

// TestIntegrationInvitationReauthorized: an invitation is re-authorized as
// it is used. Its issuer must still be able to issue it: still there, still
// active or enabled, and still holding the role it would take now, for its
// person and groups as they are now.
func TestIntegrationInvitationReauthorized(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	dir := directory.New(e.st, e.rec)
	p := people{t, e, dir}
	manager, _ := p.account("people", directory.RoleUserManager)
	const pw = "correct horse battery staple"
	const noLonger = "issuer's roles no longer allow it"

	// Still allowed: it works.
	staff := p.group("staff")
	_, token := p.invite(manager, directory.InvitationSpec{
		Purpose: identity.PurposeEnroll, User: &directory.NewPerson{Username: "fine"}, Groups: []uuid.UUID{staff},
	})
	b := e.browser()
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
		t.Fatalf("allowed invitation: %d %s", code, body)
	}
	if code, body := passkeyFinish(t, b); code != 200 {
		t.Fatalf("allowed invitation: %d %s", code, body)
	}

	// A user-manager's recovery link for someone granted admin since.
	bob := p.person("bob", "")
	inv, token := p.invite(manager, directory.InvitationSpec{Purpose: identity.PurposeRecover, UserID: &bob, TTL: identity.MaxInvitationTTL})
	binding := p.grant(directory.Member{Kind: directory.MemberUser, ID: bob}, directory.RoleAdmin)
	code, body := e.browser().call("POST", "/login/api/invitation", map[string]string{"token": token})
	refused(t, e, dir, code, body, inv, noLonger)
	// ... or granted it between opening the link and finishing.
	if err := dir.Revoke(ctx, sys, binding.ID); err != nil {
		t.Fatal(err)
	}
	b = e.browser()
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
		t.Fatalf("open: %d %s", code, body)
	}
	p.grant(directory.Member{Kind: directory.MemberUser, ID: bob}, directory.RoleAdmin)
	code, body = passkeyFinish(t, b)
	refused(t, e, dir, code, body, inv, noLonger)

	// An admin's link, once the admin is disabled or gone.
	boss, bossAccount := p.account("boss", directory.RoleAdmin)
	carol := p.person("carol", directory.RoleAdmin)
	inv, token = p.invite(boss, directory.InvitationSpec{Purpose: identity.PurposeRecover, UserID: &carol})
	if _, err := dir.UpdateServiceAccount(ctx, sys, bossAccount.ID, bossAccount.Version,
		directory.ServiceAccountSpec{Name: bossAccount.Name, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	code, body = e.browser().call("POST", "/login/api/invitation", map[string]string{"token": token})
	refused(t, e, dir, code, body, inv, "issuer disabled")

	eve := p.person("eve", directory.RoleAdmin)
	dan := p.person("dan", directory.RoleAdmin)
	inv, token = p.invite(audit.Actor{Type: audit.ActorUser, ID: &eve}, directory.InvitationSpec{Purpose: identity.PurposeRecover, UserID: &dan})
	b = e.browser()
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
		t.Fatalf("open: %d %s", code, body)
	}
	evePerson, err := dir.GetUser(ctx, eve)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.DeleteUser(ctx, sys, eve, evePerson.Version); err != nil {
		t.Fatal(err)
	}
	if got, _ := dir.GetInvitation(ctx, inv.ID); got.CreatedByType != audit.ActorUser || got.CreatedBy != nil {
		t.Errorf("a deleted issuer: %+v", got)
	}
	// The password path checks too.
	enroll := func(b *browser) (int, json.RawMessage) {
		t.Helper()
		code, body := b.call("POST", "/login/api/enroll/totp/begin", map[string]any{})
		var setup struct{ Secret string }
		_ = json.Unmarshal(body, &setup)
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
		if code != 200 || err != nil {
			t.Fatalf("totp setup: %d %s", code, body)
		}
		return b.call("POST", "/login/api/enroll/password", map[string]string{"password": pw, "code": totp.Code(secret, totp.Step(time.Now()))})
	}
	code, body = enroll(b)
	refused(t, e, dir, code, body, inv, "issuer deleted")

	fay := p.person("fay", directory.RoleAdmin)
	inv, token = p.invite(audit.Actor{Type: audit.ActorUser, ID: &fay}, directory.InvitationSpec{Purpose: identity.PurposeRecover, UserID: &dan})
	e.exec(`UPDATE users SET status = 'disabled' WHERE id = $1`, fay)
	code, body = e.browser().call("POST", "/login/api/invitation", map[string]string{"token": token})
	refused(t, e, dir, code, body, inv, "issuer disabled")

	// A group that gains a role after the invitation was issued: itself, or
	// by being put inside one that holds a role.
	plain, nested, admins := p.group("plain"), p.group("nested"), p.group("admins")
	p.grant(directory.Member{Kind: directory.MemberGroup, ID: admins}, directory.RoleAdmin)
	inv, token = p.invite(manager, directory.InvitationSpec{
		Purpose: identity.PurposeEnroll, User: &directory.NewPerson{Username: "newbie"}, Groups: []uuid.UUID{plain},
	})
	inv2, token2 := p.invite(manager, directory.InvitationSpec{
		Purpose: identity.PurposeEnroll, User: &directory.NewPerson{Username: "newbie2"}, Groups: []uuid.UUID{nested},
	})
	p.grant(directory.Member{Kind: directory.MemberGroup, ID: plain}, directory.RoleAuditor)
	if err := dir.AddMember(ctx, sys, admins, directory.Member{Kind: directory.MemberGroup, ID: nested}); err != nil {
		t.Fatal(err)
	}
	code, body = e.browser().call("POST", "/login/api/invitation", map[string]string{"token": token})
	refused(t, e, dir, code, body, inv, noLonger)
	code, body = e.browser().call("POST", "/login/api/invitation", map[string]string{"token": token2})
	refused(t, e, dir, code, body, inv2, noLonger)
	if n := e.scalar(`SELECT count(*) FROM group_members WHERE group_id = ANY($1) AND user_id IS NOT NULL`, []uuid.UUID{plain, nested}); n != 0 {
		t.Errorf("%d people joined through refused invitations", n)
	}

}

// TestIntegrationDisabledMidEnrollment: someone disabled while enrolling or
// recovering cannot finish, by either path; disabling through the directory
// also ends the enrollment and revokes the link.
func TestIntegrationDisabledMidEnrollment(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	dir := directory.New(e.st, e.rec)
	p := people{t, e, dir}

	ada := p.person("ada", "")
	inv, token := p.invite(sys, directory.InvitationSpec{Purpose: identity.PurposeRecover, UserID: &ada})
	b1, b2 := e.browser(), e.browser()
	for _, b := range []*browser{b1, b2} {
		if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
			t.Fatalf("open: %d %s", code, body)
		}
	}
	code, body := b2.call("POST", "/login/api/enroll/totp/begin", map[string]any{})
	var setup struct{ Secret string }
	_ = json.Unmarshal(body, &setup)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if code != 200 || err != nil {
		t.Fatalf("totp setup: %d %s", code, body)
	}
	// Disabled behind the flows' backs, as a racing request would.
	e.exec(`UPDATE users SET status = 'disabled' WHERE id = $1`, ada)
	code, body = passkeyFinish(t, b1)
	refused(t, e, dir, code, body, inv, "person disabled")
	code, body = b2.call("POST", "/login/api/enroll/password", map[string]string{
		"password": "correct horse battery staple", "code": totp.Code(secret, totp.Step(time.Now())),
	})
	refused(t, e, dir, code, body, inv, "person disabled")

	// Disabled through the directory: the enrollment ends and the link dies.
	gus := p.person("gus", "")
	inv, token = p.invite(sys, directory.InvitationSpec{Purpose: identity.PurposeRecover, UserID: &gus})
	b := e.browser()
	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
		t.Fatalf("open: %d %s", code, body)
	}
	u, err := dir.GetUser(ctx, gus)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.UpdateUser(ctx, sys, gus, u.Version, directory.UserSpec{Username: u.Username, Status: identity.StatusDisabled}); err != nil {
		t.Fatal(err)
	}
	code, body = b.call("POST", "/login/api/passkey/register/begin", map[string]any{})
	if code != 409 || errType(body) != "flow_expired" {
		t.Errorf("going on after being disabled: %d %s", code, body)
	}
	if got, _ := dir.GetInvitation(ctx, inv.ID); got.State != directory.InvitationRevoked {
		t.Errorf("the link after disabling: %+v", got)
	}

}

// TestIntegrationEnrollPasskeyLimit: enrolling or recovering cannot take a
// person past passkey.MaxPasskeys; the login app gets an error it can show.
func TestIntegrationEnrollPasskeyLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	dir := directory.New(e.st, e.rec)
	inv, token, err := dir.CreateInvitation(ctx, sys, directory.InvitationSpec{
		Purpose: identity.PurposeEnroll, User: &directory.NewPerson{Username: "ada"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ada := inv.UserID
	open := func(token string) *browser {
		t.Helper()
		b := e.browser()
		if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": token}); code != 200 {
			t.Fatalf("invitation: %d %s", code, body)
		}
		return b
	}
	recoveryLink := func() string {
		t.Helper()
		_, token, err := dir.CreateInvitation(ctx, sys, directory.InvitationSpec{Purpose: identity.PurposeRecover, UserID: &ada})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	for i := range passkey.MaxPasskeys {
		if i > 0 {
			token = recoveryLink()
		}
		if code, body := passkeyFinish(t, open(token)); code != 200 {
			t.Fatalf("passkey %d: %d %s", i+1, code, body)
		}
	}
	code, body := open(recoveryLink()).call("POST", "/login/api/passkey/register/begin", map[string]any{})
	if code != 422 || errType(body) != "too_many_passkeys" {
		t.Fatalf("passkey %d: %d %s", passkey.MaxPasskeys+1, code, body)
	}

}
