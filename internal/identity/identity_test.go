package identity_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

var rec = audit.New(storetest.Quiet)

func bootstrap(ctx context.Context, s *store.Store, name string) (db.User, identity.Invitation, error) {
	var u db.User
	var inv identity.Invitation
	err := s.InTx(ctx, func(q *db.Queries) error {
		var err error
		u, inv, err = identity.Bootstrap(ctx, q, rec, name, "")
		return err
	})
	return u, inv, err
}

func TestIntegrationBootstrap(t *testing.T) {
	t.Parallel()
	s := storetest.Open(t)
	ctx := context.Background()

	// Several at once: exactly one wins.
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for i := range 4 {
		wg.Go(func() {
			_, _, err := bootstrap(ctx, s, []string{"ada", "grace", "katherine", "margaret"}[i])
			results <- err
		})
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, identity.ErrAlreadyBootstrapped):
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d bootstraps succeeded, want 1", wins)
	}
	owners, err := s.Queries().ListRoleHolders(ctx, identity.RoleOwner)
	if err != nil || len(owners) != 1 || owners[0].Status != identity.StatusInvited {
		t.Fatalf("owners = %+v, %v", owners, err)
	}
	if _, _, err := bootstrap(ctx, s, "late"); !errors.Is(err, identity.ErrAlreadyBootstrapped) {
		t.Fatalf("second bootstrap: %v", err)
	}

}

func TestIntegrationInvitations(t *testing.T) {
	t.Parallel()
	s := storetest.Open(t)
	ctx := context.Background()
	owner, first, err := bootstrap(ctx, s, "Ada")
	if err != nil {
		t.Fatal(err)
	}
	q := s.Queries()

	link := first.Link(&url.URL{Scheme: "https", Host: "identity.example.com"})
	if !strings.HasPrefix(link, "https://identity.example.com/login/invite#") || strings.Contains(link, "?") {
		t.Fatalf("link = %s", link)
	}
	if got, err := q.GetUsableInvitation(ctx, session.HashToken(first.Token)); err != nil || got.UserID != owner.ID || got.Purpose != identity.PurposeEnroll {
		t.Fatalf("usable invitation: %+v, %v", got, err)
	}

	// The owner has not enrolled yet, so recovery issues a fresh enroll
	// link, which replaces the first one.
	var second identity.Invitation
	if err := s.InTx(ctx, func(q *db.Queries) error {
		var err error
		_, second, err = identity.RecoverOwner(ctx, q, rec, "ADA") // case-insensitive
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if second.Purpose != identity.PurposeEnroll {
		t.Fatalf("an owner who never enrolled should get an enroll link, got %s", second.Purpose)
	}
	if _, err := q.GetUsableInvitation(ctx, session.HashToken(first.Token)); err == nil {
		t.Fatal("the replaced link still works")
	}

	// Used once only.
	if n, _ := q.MarkInvitationUsed(ctx, second.ID); n != 1 {
		t.Fatal("could not use the invitation")
	}
	if n, _ := q.MarkInvitationUsed(ctx, second.ID); n != 0 {
		t.Fatal("invitation used twice")
	}

	// Recovery only for owners, and only for people who exist.
	var other db.User
	_ = s.InTx(ctx, func(q *db.Queries) error {
		var err error
		other, err = identity.NewUser(ctx, q, identity.Profile{Username: "grace", DisplayName: "Grace"})
		return err
	})
	for _, name := range []string{other.Username, "nobody"} {
		err := s.InTx(ctx, func(q *db.Queries) error {
			_, _, err := identity.RecoverOwner(ctx, q, rec, name)
			return err
		})
		if err == nil {
			t.Errorf("recover-owner for %q succeeded", name)
		}
	}

	// Lifetimes are bounded.
	err = s.InTx(ctx, func(q *db.Queries) error {
		_, err := identity.Invite(ctx, q, rec, identity.PurposeEnroll, other.ID, nil, audit.Actor{Type: audit.ActorUser, ID: &owner.ID}, 365*24*time.Hour)
		return err
	})
	if err == nil {
		t.Fatal("a year-long invitation was issued")
	}

	events, _ := q.ListAuditEvents(ctx, 50)
	actions := map[string]int{}
	for _, e := range events {
		actions[e.Action]++
	}
	if actions["installation.bootstrap"] != 1 || actions["installation.recover_owner"] != 1 || actions["invitation.create"] != 2 {
		t.Fatalf("audit actions = %v", actions)
	}

}

func TestValidUsername(t *testing.T) {
	t.Parallel()
	for name, ok := range map[string]bool{
		"ada": true, "Ada.Lovelace": true, "a_b-c": true, "1st": true,
		"": false, ".hidden": false, "has space": false, "ünïcode": false,
		strings.Repeat("a", 64): true, strings.Repeat("a", 65): false,
	} {
		if (identity.ValidUsername(name) == nil) != ok {
			t.Errorf("%q: want ok=%v", name, ok)
		}
	}

}
