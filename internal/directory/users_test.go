package directory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// TestSameEmail: only ASCII letters fold, as in the users_email_key index.
func TestSameEmail(t *testing.T) {
	t.Parallel()
	s := func(v string) *string { return &v }
	for _, c := range []struct {
		a, b *string
		want bool
	}{
		{s("Kim@Example.org"), s("kim@example.ORG"), true},
		{s("\u212Aim@example.org"), s("kim@example.org"), false}, // Kelvin sign
		{s("\u017Fam@example.org"), s("sam@example.org"), false}, // long s
		{s("kim@example.org"), s("kim@example.net"), false},
		{nil, nil, true},
		{nil, s("kim@example.org"), false},
	} {
		if got := directory.SameEmail(c.a, c.b); got != c.want {
			t.Errorf("SameEmail(%v, %v) = %v", c.a, c.b, got)
		}
	}

}

// TestIntegrationCreateUser: a person added directly starts invited, with
// what they were given and no invitation, audited in the same transaction.
// Their username and address are as unique as anyone's, and an enrollment
// invitation issued for them afterwards works.
func TestIntegrationCreateUser(t *testing.T) {
	t.Parallel()
	d, st := open(t)
	ctx := context.Background()
	s := func(v string) *string { return &v }
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := st.Pool().QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	u := must[directory.User](t)(d.CreateUser(ctx, admin, directory.UserSpec{
		Username: "ada", DisplayName: "Ada Lovelace", Email: s("ada@example.com"), EmailVerified: true,
		Locale: "en-GB", Labels: map[string]string{"team": "engines"},
	}))
	if u.Status != identity.StatusInvited || u.DisplayName != "Ada Lovelace" || *u.Email != "ada@example.com" ||
		!u.EmailVerified || u.Locale != "en-GB" || u.Labels["team"] != "engines" || u.Version != 1 {
		t.Fatalf("created: %+v", u)
	}
	if got := must[directory.User](t)(d.GetUser(ctx, u.ID)); got.Labels["team"] != "engines" || !got.EmailVerified {
		t.Errorf("read back: %+v", got)
	}
	if invs := must[[]directory.Invitation](t)(d.ListInvitations(ctx, &u.ID, directory.Page{})); len(invs) != 0 {
		t.Errorf("created with %d invitations", len(invs))
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE action = 'user.create' AND target_id = $1
		AND details->>'username' = 'ada' AND details->>'email_verified' = 'true'`, u.ID.String()); n != 1 {
		t.Errorf("%d user.create events, want 1", n)
	}
	plain := must[directory.User](t)(d.CreateUser(ctx, admin, directory.UserSpec{Username: "grace", Status: identity.StatusInvited}))
	if plain.Labels == nil || len(plain.Labels) != 0 || plain.Email != nil || plain.EmailVerified {
		t.Errorf("with nothing but a username: %+v", plain)
	}

	// Conflicts, as for anyone else.
	if _, err := d.CreateUser(ctx, admin, directory.UserSpec{Username: "ADA"}); !errors.Is(err, directory.ErrNameTaken) {
		t.Errorf("a taken username: %v", err)
	}
	if _, err := d.CreateUser(ctx, admin, directory.UserSpec{Username: "bob", Email: s("ADA@example.com")}); !errors.Is(err, directory.ErrEmailTaken) {
		t.Errorf("a taken address: %v", err)
	}

	// Refusals: everyone starts invited, and the fields are checked.
	for field, spec := range map[string]directory.UserSpec{
		"status":         {Username: "bob", Status: identity.StatusActive},
		"username":       {Username: "-bob"},
		"email":          {Username: "bob", Email: s("not an address")},
		"email_verified": {Username: "bob", EmailVerified: true},
		"labels":         {Username: "bob", Labels: map[string]string{"Bad Key": "x"}},
	} {
		_, err := d.CreateUser(ctx, admin, spec)
		wantInvalid(t, err, field)
	}
	if n := count(`SELECT count(*) FROM users WHERE username = 'bob'`); n != 0 {
		t.Error("a refused person was created")
	}

	// They enroll through an enrollment invitation issued for them.
	inv, token := func() (directory.Invitation, string) {
		inv, token, err := d.CreateInvitation(ctx, admin, directory.InvitationSpec{Purpose: identity.PurposeEnroll, UserID: &u.ID})
		if err != nil {
			t.Fatal(err)
		}
		return inv, token
	}()
	if inv.UserID != u.ID || inv.State != directory.InvitationPending {
		t.Fatalf("invitation: %+v", inv)
	}
	if err := st.InTx(ctx, func(q *db.Queries) error {
		got, err := q.GetUsableInvitation(ctx, session.HashToken(token))
		if err != nil {
			return err
		}
		if got.ID != inv.ID || got.UserID != u.ID || got.Purpose != identity.PurposeEnroll {
			t.Errorf("usable invitation: %+v", got)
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
