package login_test

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/passkey/passkeytest"
)

// TestIntegrationInvitationGroups: using an invitation adds its person to the
// groups it names, in the same transaction, audited; a group deleted
// meanwhile is skipped. Both ways of enrolling do it.
func TestIntegrationInvitationGroups(t *testing.T) {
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
