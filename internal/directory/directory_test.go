package directory_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

var admin = audit.Actor{Type: audit.ActorSystem}

func open(t *testing.T) (*directory.Directory, *store.Store) {
	t.Helper()
	st := storetest.Open(t)
	return directory.New(st, audit.New(storetest.Quiet)), st
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func wantInvalid(t *testing.T, err error, field string) {
	t.Helper()
	var ie *directory.InvalidError
	if !errors.As(err, &ie) || !strings.HasPrefix(ie.Field, field) {
		t.Fatalf("error %v, want an invalid %s", err, field)
	}
}

func newUser(t *testing.T, st *store.Store, name string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := st.InTx(context.Background(), func(q *db.Queries) error {
		u, err := identity.NewUser(context.Background(), q, identity.Profile{Username: name, DisplayName: name})
		id = u.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestIntegrationGroups(t *testing.T) {
	t.Parallel()
	d, st := open(t)
	ctx := context.Background()

	g := must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "family", Labels: map[string]string{"owner": "drew"}}))
	if g.Version != 1 || g.Labels["owner"] != "drew" {
		t.Fatalf("created %+v", g)
	}
	if _, err := d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "family"}); !errors.Is(err, directory.ErrNameTaken) {
		t.Fatalf("duplicate name: %v", err)
	}
	for _, bad := range []string{"", "Family", "-x", "x-", strings.Repeat("a", 64), "a_b"} {
		_, err := d.CreateGroup(ctx, admin, directory.GroupSpec{Name: bad})
		wantInvalid(t, err, "name")
	}
	_, err := d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "x", Labels: map[string]string{"Bad Key": "v"}})
	wantInvalid(t, err, "labels")

	g2 := must[directory.Group](t)(d.UpdateGroup(ctx, admin, g.ID, g.Version, directory.GroupSpec{Name: "household", Description: "everyone at home"}))
	if g2.Version != 2 || g2.Name != "household" {
		t.Fatalf("updated %+v", g2)
	}
	if _, err := d.UpdateGroup(ctx, admin, g.ID, g.Version, directory.GroupSpec{Name: "stale"}); !errors.Is(err, directory.ErrVersionMismatch) {
		t.Fatalf("stale update: %v", err)
	}
	if _, err := d.UpdateGroup(ctx, admin, uuid.New(), 1, directory.GroupSpec{Name: "ghost"}); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("missing update: %v", err)
	}
	if err := d.DeleteGroup(ctx, admin, g.ID, 1); !errors.Is(err, directory.ErrVersionMismatch) {
		t.Fatalf("stale delete: %v", err)
	}
	if err := d.DeleteGroup(ctx, admin, g.ID, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetGroup(ctx, g.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("deleted group: %v", err)
	}

	var n int
	if err := st.Pool().QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE target_id = $1", g.ID.String()).Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d audit events for the group (%v), want create, update, delete", n, err)
	}

}

func TestIntegrationListPaging(t *testing.T) {
	t.Parallel()
	d, _ := open(t)
	ctx := context.Background()
	for _, name := range []string{"a", "b", "c"} {
		must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: name}))
	}
	first := must[[]directory.Group](t)(d.ListGroups(ctx, directory.Page{Limit: 2}))
	rest := must[[]directory.Group](t)(d.ListGroups(ctx, directory.Page{After: &first[1].ID, Limit: 2}))
	if len(first) != 2 || len(rest) != 1 || first[0].Name != "a" || rest[0].Name != "c" {
		t.Fatalf("pages %v / %v", first, rest)
	}

}

func TestIntegrationMembership(t *testing.T) {
	t.Parallel()
	d, st := open(t)
	ctx := context.Background()
	ada := newUser(t, st, "ada")
	home := must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "home"}))
	adults := must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "adults"}))
	admins := must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "admins"}))

	// admins ⊂ adults ⊂ home; ada is in admins.
	for _, step := range []struct {
		group uuid.UUID
		m     directory.Member
	}{
		{home.ID, directory.Member{Kind: directory.MemberGroup, ID: adults.ID}},
		{adults.ID, directory.Member{Kind: directory.MemberGroup, ID: admins.ID}},
		{admins.ID, directory.Member{Kind: directory.MemberUser, ID: ada}},
		{admins.ID, directory.Member{Kind: directory.MemberUser, ID: ada}}, // again: no change
	} {
		if err := d.AddMember(ctx, admin, step.group, step.m); err != nil {
			t.Fatal(err)
		}
	}
	groups := must[[]uuid.UUID](t)(d.UserGroups(ctx, ada))
	if len(groups) != 3 {
		t.Fatalf("ada is in %d groups, want 3 through nesting", len(groups))
	}

	// No cycles, however long.
	if err := d.AddMember(ctx, admin, admins.ID, directory.Member{Kind: directory.MemberGroup, ID: home.ID}); !errors.Is(err, directory.ErrGroupCycle) {
		t.Fatalf("a longer cycle: %v", err)
	}
	if err := d.AddMember(ctx, admin, home.ID, directory.Member{Kind: directory.MemberGroup, ID: home.ID}); !errors.Is(err, directory.ErrGroupCycle) {
		t.Fatalf("a group in itself: %v", err)
	}

	if err := d.AddMember(ctx, admin, home.ID, directory.Member{Kind: directory.MemberUser, ID: uuid.New()}); err == nil {
		t.Fatal("added a person who does not exist")
	}
	if err := d.RemoveMember(ctx, admin, adults.ID, directory.Member{Kind: directory.MemberGroup, ID: admins.ID}); err != nil {
		t.Fatal(err)
	}
	if groups := must[[]uuid.UUID](t)(d.UserGroups(ctx, ada)); len(groups) != 1 {
		t.Fatalf("after unnesting ada is in %d groups, want 1", len(groups))
	}
	if err := d.RemoveMember(ctx, admin, adults.ID, directory.Member{Kind: directory.MemberGroup, ID: admins.ID}); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("removing a non-member: %v", err)
	}

}

func webApp(name string) directory.ApplicationSpec {
	return directory.ApplicationSpec{Name: name, Type: directory.AppWeb, RedirectURIs: []string{"https://app.example/callback"}}
}

func TestIntegrationApplications(t *testing.T) {
	t.Parallel()
	d, _ := open(t)
	ctx := context.Background()

	app := must[directory.Application](t)(d.CreateApplication(ctx, admin, webApp("wiki")))
	if app.TokenEndpointAuthMethod != directory.AuthSecretBasic || app.SigningAlgorithm != "RS256" ||
		app.AccessTokenLifetime != 10*time.Minute || app.DisplayName != "wiki" || app.AccessPolicyID != nil ||
		app.ClientID() != app.ID.String() {
		t.Fatalf("defaults: %+v", app)
	}

	mutate := func(f func(*directory.ApplicationSpec)) directory.ApplicationSpec {
		s := webApp("x")
		f(&s)
		return s
	}
	for field, spec := range map[string]directory.ApplicationSpec{
		"type": mutate(func(s *directory.ApplicationSpec) { s.Type = "daemon" }),
		"token_endpoint_auth_method": mutate(func(s *directory.ApplicationSpec) {
			s.Type = directory.AppSPA
			s.TokenEndpointAuthMethod = directory.AuthSecretBasic
		}),
		"redirect_uris":         mutate(func(s *directory.ApplicationSpec) { s.RedirectURIs = []string{"https://*.example/cb"} }),
		"redirect_uris ":        mutate(func(s *directory.ApplicationSpec) { s.RedirectURIs = []string{"http://app.example/cb"} }),
		"redirect_uris  ":       mutate(func(s *directory.ApplicationSpec) { s.RedirectURIs = []string{"https://app.example/cb#x"} }),
		"redirect_uris   ":      mutate(func(s *directory.ApplicationSpec) { s.RedirectURIs = nil }),
		"scopes":                mutate(func(s *directory.ApplicationSpec) { s.Scopes = []string{"openid", "admin"} }),
		"scopes ":               mutate(func(s *directory.ApplicationSpec) { s.Scopes = []string{"openid", "offline_access"} }),
		"grant_types":           mutate(func(s *directory.ApplicationSpec) { s.GrantTypes = []string{"client_credentials"} }),
		"signing_algorithm":     mutate(func(s *directory.ApplicationSpec) { s.SigningAlgorithm = "HS256" }),
		"access_token_lifetime": mutate(func(s *directory.ApplicationSpec) { s.AccessTokenLifetime = 2 * time.Hour }),
		"initiate_login_uri":    mutate(func(s *directory.ApplicationSpec) { s.InitiateLoginURI = "http://app.example/login" }),
		"access_policy_id":      mutate(func(s *directory.ApplicationSpec) { s.AccessPolicyID = new(uuid.New()) }),
		"visible_groups":        mutate(func(s *directory.ApplicationSpec) { s.VisibleGroups = []uuid.UUID{uuid.New()} }),
	} {
		_, err := d.CreateApplication(ctx, admin, spec)
		wantInvalid(t, err, strings.TrimSpace(field))
	}

	// Allowed shapes.
	for _, spec := range []directory.ApplicationSpec{
		{Name: "cli", Type: directory.AppDevice},
		{Name: "phone", Type: directory.AppNative, RedirectURIs: []string{"io.example.phone:/callback", "http://127.0.0.1/cb"}},
		{Name: "spa", Type: directory.AppSPA, RedirectURIs: []string{"https://spa.example/", "http://localhost:5173/"},
			GrantTypes: []string{directory.GrantAuthorizationCode, directory.GrantRefreshToken}, Scopes: []string{"openid", "offline_access"},
			SigningAlgorithm: "ML-DSA-65"},
	} {
		if _, err := d.CreateApplication(ctx, admin, spec); err != nil {
			t.Fatalf("%s: %v", spec.Name, err)
		}
	}
	// Native apps may not use "localhost" (RFC 8252 section 8.3).
	_, err := d.CreateApplication(ctx, admin, directory.ApplicationSpec{Name: "n2", Type: directory.AppNative, RedirectURIs: []string{"http://localhost/cb"}})
	wantInvalid(t, err, "redirect_uris")

	// Visible groups round-trip; deleting a group drops it from the list.
	g := must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "readers"}))
	spec := app.ApplicationSpec
	spec.VisibleGroups = []uuid.UUID{g.ID}
	app = must[directory.Application](t)(d.UpdateApplication(ctx, admin, app.ID, app.Version, spec))
	if len(app.VisibleGroups) != 1 {
		t.Fatalf("visible groups %v", app.VisibleGroups)
	}
	if err := d.DeleteGroup(ctx, admin, g.ID, g.Version); err != nil {
		t.Fatal(err)
	}
	if got := must[directory.Application](t)(d.GetApplication(ctx, app.ID)); len(got.VisibleGroups) != 0 {
		t.Fatal("a deleted group is still visible")
	}

}

func TestIntegrationClientKeys(t *testing.T) {
	t.Parallel()
	d, st := open(t)
	ctx := context.Background()
	web := must[directory.Application](t)(d.CreateApplication(ctx, admin, webApp("web")))
	spa := must[directory.Application](t)(d.CreateApplication(ctx, admin, directory.ApplicationSpec{
		Name: "spa", Type: directory.AppSPA, RedirectURIs: []string{"https://spa.example/"}}))
	sa := must[directory.ServiceAccount](t)(d.CreateServiceAccount(ctx, admin, directory.ServiceAccountSpec{Name: "terraform"}))
	webOwner := directory.ClientOwner{Application: &web.ID}
	saOwner := directory.ClientOwner{ServiceAccount: &sa.ID}

	key, secret, err := d.AddSecret(ctx, admin, webOwner, "ci", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, directory.SecretPrefix) || len(secret) != len(directory.SecretPrefix)+43 {
		t.Fatalf("secret shape %d chars", len(secret))
	}
	var stored []byte
	if err := st.Pool().QueryRow(ctx, "SELECT secret_hash FROM client_keys WHERE id = $1", key.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256([]byte(secret)); string(stored) != string(h[:]) {
		t.Fatal("stored value is not the secret's hash")
	}

	// A public client has no keys; a secret-based client takes no public keys.
	_, _, err = d.AddSecret(ctx, admin, directory.ClientOwner{Application: &spa.ID}, "", nil)
	wantInvalid(t, err, "kind")
	mlKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	mlJWK, _ := json.Marshal(jose.JSONWebKey{Key: mlKey.Public(), Algorithm: "ML-DSA-65"})
	_, err = d.AddPublicKey(ctx, admin, webOwner, mlJWK, "", nil)
	wantInvalid(t, err, "kind")

	// Service accounts take either; ML-DSA-65 gets a thumbprint kid.
	pk, err := d.AddPublicKey(ctx, admin, saOwner, mlJWK, "terraform ci", nil)
	if err != nil {
		t.Fatal(err)
	}
	if pk.Algorithm != "ML-DSA-65" || pk.KeyID == "" {
		t.Fatalf("public key %+v", pk)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // testing that small keys are refused
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, jwk := range map[string]jose.JSONWebKey{
		"short RSA":        {Key: &rsaKey.PublicKey, Algorithm: "RS256"},
		"private key":      {Key: ecKey, Algorithm: "ES256"},
		"wrong alg":        {Key: &ecKey.PublicKey, Algorithm: "RS256"},
		"missing alg":      {Key: &ecKey.PublicKey},
		"encryption usage": {Key: &ecKey.PublicKey, Algorithm: "ES256", Use: "enc"},
	} {
		// Serial subtests: they share the test's database and service account.
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(jwk)
			_, err := d.AddPublicKey(ctx, admin, saOwner, raw, "", nil)
			wantInvalid(t, err, "public_jwk")
		})
	}
	past := time.Now().Add(-time.Hour)
	_, _, err = d.AddSecret(ctx, admin, saOwner, "", &past)
	wantInvalid(t, err, "expiry")

	// At most MaxClientKeys.
	for range directory.MaxClientKeys - 1 {
		if _, _, err := d.AddSecret(ctx, admin, saOwner, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err = d.AddSecret(ctx, admin, saOwner, "", nil)
	wantInvalid(t, err, "keys")

	// A key is only deleted through its own owner.
	if err := d.DeleteClientKey(ctx, admin, saOwner, key.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("deleting another owner's key: %v", err)
	}
	if err := d.DeleteClientKey(ctx, admin, webOwner, key.ID); err != nil {
		t.Fatal(err)
	}
	if keys := must[[]directory.ClientKey](t)(d.ListClientKeys(ctx, webOwner)); len(keys) != 0 {
		t.Fatalf("%d keys left", len(keys))
	}

}

func TestIntegrationAccessPolicies(t *testing.T) {
	t.Parallel()
	d, _ := open(t)
	ctx := context.Background()
	family := must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "family"}))
	kids := must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "kids"}))
	ci := must[directory.ServiceAccount](t)(d.CreateServiceAccount(ctx, admin, directory.ServiceAccountSpec{Name: "ci"}))
	yubikey := uuid.New()

	spec := directory.AccessPolicySpec{
		Name:            "media",
		HardwareAAGUIDs: []uuid.UUID{yubikey},
		Rules: []access.Rule{
			{Effect: access.Deny, Groups: []uuid.UUID{kids.ID}},
			{Effect: access.Allow, Groups: []uuid.UUID{family.ID}, Assurance: access.Passkey, MaxAge: 12 * time.Hour},
			{Effect: access.Allow, ServiceAccounts: []uuid.UUID{ci.ID}},
		},
	}
	p := must[directory.AccessPolicy](t)(d.CreateAccessPolicy(ctx, admin, spec))
	got := must[directory.AccessPolicy](t)(d.GetAccessPolicy(ctx, p.ID))
	if len(got.Rules) != 3 || got.Rules[0].Groups[0] != kids.ID || got.Rules[1].MaxAge != 12*time.Hour ||
		got.Rules[1].Assurance != access.Passkey || got.Rules[2].ServiceAccounts[0] != ci.ID || got.HardwareAAGUIDs[0] != yubikey {
		t.Fatalf("round trip: %+v", got.Rules)
	}
	if dec := access.Decide(got.Policy(), access.Subject{Groups: []uuid.UUID{family.ID}},
		&access.Session{Assurance: access.Passkey, AuthTime: time.Now()}, time.Now()); !dec.Allowed {
		t.Fatalf("decision %+v", dec)
	}

	// What a policy names cannot disappear from under it.
	if err := d.DeleteGroup(ctx, admin, kids.ID, kids.Version); !errors.Is(err, directory.ErrInUse) {
		t.Fatalf("deleting a group a policy names: %v", err)
	}
	if err := d.DeleteServiceAccount(ctx, admin, ci.ID, ci.Version); !errors.Is(err, directory.ErrInUse) {
		t.Fatalf("deleting a service account a policy names: %v", err)
	}
	app := webApp("jellyfin")
	app.AccessPolicyID = &p.ID
	must[directory.Application](t)(d.CreateApplication(ctx, admin, app))
	if err := d.DeleteAccessPolicy(ctx, admin, p.ID, p.Version); !errors.Is(err, directory.ErrInUse) {
		t.Fatalf("deleting a policy an application uses: %v", err)
	}

	// Rules are replaced wholesale on update.
	spec.Rules = spec.Rules[1:2]
	p = must[directory.AccessPolicy](t)(d.UpdateAccessPolicy(ctx, admin, p.ID, p.Version, spec))
	if len(p.Rules) != 1 {
		t.Fatalf("%d rules after update", len(p.Rules))
	}
	if err := d.DeleteGroup(ctx, admin, kids.ID, kids.Version); err != nil {
		t.Fatalf("kids is no longer named, so it can go: %v", err)
	}

	for field, rules := range map[string][]access.Rule{
		"rules[0]":    {{Effect: access.Deny, Everyone: true, Assurance: access.MFA}},
		"rules[0] ":   {{Effect: access.Allow}},
		"rules[1]":    {{Effect: access.Allow, Everyone: true}, {Effect: access.Allow, Everyone: true, Groups: []uuid.UUID{family.ID}}},
		"rules[0]  ":  {{Effect: "maybe", Everyone: true}},
		"rules[0]   ": {{Effect: access.Allow, Everyone: true, MaxAge: time.Second}},
	} {
		_, err := d.CreateAccessPolicy(ctx, admin, directory.AccessPolicySpec{Name: "bad", Rules: rules})
		wantInvalid(t, err, strings.TrimSpace(field))
	}
	_, err := d.CreateAccessPolicy(ctx, admin, directory.AccessPolicySpec{Name: "hw",
		Rules: []access.Rule{{Effect: access.Allow, Everyone: true, Assurance: access.Hardware}}})
	wantInvalid(t, err, "rules[0]")
	_, err = d.CreateAccessPolicy(ctx, admin, directory.AccessPolicySpec{Name: "ghost",
		Rules: []access.Rule{{Effect: access.Allow, Groups: []uuid.UUID{uuid.New()}}}})
	wantInvalid(t, err, "group_id")

}

func TestIntegrationRoleBindings(t *testing.T) {
	t.Parallel()
	d, st := open(t)
	ctx := context.Background()
	ada := newUser(t, st, "ada")
	ops := must[directory.Group](t)(d.CreateGroup(ctx, admin, directory.GroupSpec{Name: "ops"}))
	tf := must[directory.ServiceAccount](t)(d.CreateServiceAccount(ctx, admin, directory.ServiceAccountSpec{Name: "terraform"}))
	if err := d.AddMember(ctx, admin, ops.ID, directory.Member{Kind: directory.MemberUser, ID: ada}); err != nil {
		t.Fatal(err)
	}

	owner := must[directory.RoleBinding](t)(d.Grant(ctx, admin, directory.Member{Kind: directory.MemberUser, ID: ada}, directory.RoleOwner))
	must[directory.RoleBinding](t)(d.Grant(ctx, admin, directory.Member{Kind: directory.MemberGroup, ID: ops.ID}, directory.RoleAuditor))
	must[directory.RoleBinding](t)(d.Grant(ctx, admin, directory.Member{Kind: directory.MemberServiceAccount, ID: tf.ID}, directory.RoleAppManager))

	if roles := must[[]string](t)(d.UserRoles(ctx, ada)); strings.Join(roles, ",") != "auditor,owner" {
		t.Fatalf("ada's roles %v, want auditor (through ops) and owner", roles)
	}
	if roles := must[[]string](t)(d.ServiceAccountRoles(ctx, tf.ID)); strings.Join(roles, ",") != "app-manager" {
		t.Fatalf("terraform's roles %v", roles)
	}

	_, err := d.Grant(ctx, admin, directory.Member{Kind: directory.MemberGroup, ID: ops.ID}, directory.RoleOwner)
	wantInvalid(t, err, "role")
	_, err = d.Grant(ctx, admin, directory.Member{Kind: directory.MemberServiceAccount, ID: tf.ID}, directory.RoleOwner)
	wantInvalid(t, err, "role")
	_, err = d.Grant(ctx, admin, directory.Member{Kind: directory.MemberServiceAccount, ID: tf.ID}, directory.RoleAppManager)
	if !errors.Is(err, directory.ErrAlreadyGranted) {
		t.Fatalf("granting a role again: %v", err)
	}
	_, err = d.Grant(ctx, admin, directory.Member{Kind: directory.MemberUser, ID: ada}, "root")
	wantInvalid(t, err, "role")

	if err := d.Revoke(ctx, admin, owner.ID); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("revoking the last owner: %v", err)
	}
	bob := newUser(t, st, "bob")
	if _, err := st.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: bob, Status: identity.StatusActive}); err != nil {
		t.Fatal(err)
	}
	must[directory.RoleBinding](t)(d.Grant(ctx, admin, directory.Member{Kind: directory.MemberUser, ID: bob}, directory.RoleOwner))
	if err := d.Revoke(ctx, admin, owner.ID); err != nil {
		t.Fatalf("with a second, active owner: %v", err)
	}

}

// TestIntegrationLastOwner: the last active owner can be neither disabled
// nor deleted, nor lose the binding. An owner still invited does not count:
// they have no way in until someone sends them a new link.
func TestIntegrationLastOwner(t *testing.T) {
	t.Parallel()
	d, st := open(t)
	ctx := context.Background()
	activate := func(id uuid.UUID) directory.User {
		t.Helper()
		if _, err := st.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: id, Status: identity.StatusActive}); err != nil {
			t.Fatal(err)
		}
		return must[directory.User](t)(d.GetUser(ctx, id))
	}
	disable := func(u directory.User) (directory.User, error) {
		return d.UpdateUser(ctx, admin, u.ID, u.Version, directory.UserSpec{Username: u.Username, Status: identity.StatusDisabled})
	}
	ada := activate(newUser(t, st, "ada"))
	adaOwner := must[directory.RoleBinding](t)(d.Grant(ctx, admin, directory.Member{Kind: directory.MemberUser, ID: ada.ID}, directory.RoleOwner))

	if _, err := disable(ada); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("disabling the last owner: %v", err)
	}
	if err := d.DeleteUser(ctx, admin, ada.ID, ada.Version); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("deleting the last owner: %v", err)
	}
	newcomer := newUser(t, st, "newcomer") // invited
	must[directory.RoleBinding](t)(d.Grant(ctx, admin, directory.Member{Kind: directory.MemberUser, ID: newcomer}, directory.RoleOwner))
	if _, err := disable(ada); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("disabling the last active owner beside an invited one: %v", err)
	}
	if err := d.DeleteUser(ctx, admin, ada.ID, ada.Version); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("deleting the last active owner beside an invited one: %v", err)
	}
	if err := d.Revoke(ctx, admin, adaOwner.ID); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("revoking the last active owner's binding beside an invited one: %v", err)
	}

	// With a second active owner, one may go; then the other is the last.
	bob := activate(newUser(t, st, "bob"))
	must[directory.RoleBinding](t)(d.Grant(ctx, admin, directory.Member{Kind: directory.MemberUser, ID: bob.ID}, directory.RoleOwner))
	if _, err := disable(ada); err != nil {
		t.Fatalf("disabling one of two owners: %v", err)
	}
	if _, err := disable(bob); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("disabling the last owner who is not disabled: %v", err)
	}
	if err := d.DeleteUser(ctx, admin, bob.ID, bob.Version); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("deleting the last owner who is not disabled: %v", err)
	}
	bindings := must[[]directory.RoleBinding](t)(d.ListRoleBindings(ctx, directory.RoleBindingFilter{}, directory.Page{}))
	for _, b := range bindings {
		if b.Subject.ID == bob.ID {
			if err := d.Revoke(ctx, admin, b.ID); !errors.Is(err, directory.ErrLastOwner) {
				t.Fatalf("revoking the binding of the last owner who is not disabled: %v", err)
			}
		}
	}
	// The disabled owner's binding and person may go.
	if err := d.Revoke(ctx, admin, adaOwner.ID); err != nil {
		t.Fatalf("revoking a disabled owner's binding: %v", err)
	}
	ada = must[directory.User](t)(d.GetUser(ctx, ada.ID))
	if err := d.DeleteUser(ctx, admin, ada.ID, ada.Version); err != nil {
		t.Fatalf("deleting a disabled former owner: %v", err)
	}

}
