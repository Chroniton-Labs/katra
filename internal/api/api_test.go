package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/api"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/web"
)

// tokens stands in for the token endpoint: each token is a service account.
type tokens map[string]oidc.AccessClaims

func (t tokens) VerifyAccessToken(_ context.Context, token, audience string) (oidc.AccessClaims, error) {
	c, ok := t[token]
	if !ok || !c.Audience.Contains(audience) {
		return oidc.AccessClaims{}, errors.New("unknown token")
	}
	return c, nil
}

func (tokens) VerifyGrant(context.Context, oidc.AccessClaims) (db.Grant, db.User, error) {
	return db.Grant{}, db.User{}, errors.New("no grants here")
}

type env struct {
	t      *testing.T
	st     *store.Store
	dir    *directory.Directory
	tokens tokens
	srv    *httptest.Server
}

var system = audit.Actor{Type: audit.ActorSystem}

// publicURL is where invitation links point in these tests.
var publicURL = &url.URL{Scheme: "https", Host: "identity.example.com"}

func setup(t *testing.T) *env {
	t.Helper()
	return setupLibrary(t, nil)
}

// setupLibrary is setup with an icon library; nil is one turned off.
func setupLibrary(t *testing.T, library api.IconLibrary) *env {
	t.Helper()
	st := storetest.Open(t)
	rec := audit.New(storetest.Quiet)
	e := &env{t: t, st: st, dir: directory.New(st, rec), tokens: tokens{}}
	mux := http.NewServeMux()
	revoker := oidc.New(oidc.Deps{Directory: e.dir, Store: st, Audit: rec, Log: storetest.Quiet})
	api.New(api.Deps{
		Dir: e.dir, Tokens: e.tokens, Revoker: revoker, Store: st, Audit: rec, Log: storetest.Quiet, PublicURL: publicURL,
		Configuration: testConfiguration, Library: library,
	}).Register(mux)
	e.srv = httptest.NewServer(web.Middleware(web.Proxies{}, mux))
	t.Cleanup(e.srv.Close)
	return e
}

// account makes a service account holding roles and returns a client that
// calls the API as it.
func (e *env) account(name string, roles ...string) (*client.ClientWithResponses, uuid.UUID) {
	e.t.Helper()
	ctx := context.Background()
	sa, err := e.dir.CreateServiceAccount(ctx, system, directory.ServiceAccountSpec{Name: name})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, r := range roles {
		if _, err := e.dir.Grant(ctx, system, directory.Member{Kind: directory.MemberServiceAccount, ID: sa.ID}, r); err != nil {
			e.t.Fatal(err)
		}
	}
	token := "token-" + name
	e.tokens[token] = oidc.AccessClaims{Subject: sa.ID.String(), ClientID: sa.ID.String(), Audience: []string{api.Audience}, Scope: api.Audience}
	return e.client(token), sa.ID
}

func (e *env) client(token string) *client.ClientWithResponses {
	e.t.Helper()
	c, err := client.NewClientWithResponses(e.srv.URL+api.BasePath, client.WithRequestEditorFn(
		func(_ context.Context, r *http.Request) error {
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			return nil
		}))
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// status checks a response's status and, for errors, its problem type.
func status(t *testing.T, res interface{ StatusCode() int }, body []byte, want int, problem string) {
	t.Helper()
	if res.StatusCode() != want {
		t.Fatalf("status %d, want %d: %s", res.StatusCode(), want, body)
	}
	if problem == "" {
		return
	}
	var p client.Problem
	if err := json.Unmarshal(body, &p); err != nil || p.Type != "urn:katra:problem:"+problem {
		t.Fatalf("problem %q, want %s: %s", p.Type, problem, body)
	}
}

func ifMatch(etag string) *client.ReplaceGroupParams {
	return &client.ReplaceGroupParams{IfMatch: etag}
}

func TestAuthentication(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()

	res, err := e.client("").GetCallerWithResponse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	status(t, res, res.Body, http.StatusUnauthorized, "unauthorized")
	if got := res.HTTPResponse.Header.Get("WWW-Authenticate"); got != `Bearer realm="katra-api"` {
		t.Errorf("WWW-Authenticate %q", got)
	}

	res, _ = e.client("forged").GetCallerWithResponse(ctx)
	status(t, res, res.Body, http.StatusUnauthorized, "unauthorized")
	if got := res.HTTPResponse.Header.Get("WWW-Authenticate"); !strings.Contains(got, `error="invalid_token"`) {
		t.Errorf("WWW-Authenticate %q", got)
	}

	// A token without the katra-api scope.
	e.tokens["noscope"] = oidc.AccessClaims{Subject: "x", ClientID: "x", Audience: []string{api.Audience}}
	res, _ = e.client("noscope").GetCallerWithResponse(ctx)
	status(t, res, res.Body, http.StatusUnauthorized, "unauthorized")

	nobody, _ := e.account("nobody")
	res, _ = nobody.GetCallerWithResponse(ctx)
	status(t, res, res.Body, http.StatusForbidden, "forbidden")

	tf, id := e.account("terraform", directory.RoleAppManager)
	res, _ = tf.GetCallerWithResponse(ctx)
	status(t, res, res.Body, http.StatusOK, "")
	if res.JSON200.Subject.Id != id || res.JSON200.Subject.Type != client.SubjectTypeServiceAccount ||
		res.JSON200.Name != "terraform" || res.JSON200.DisplayName != nil ||
		len(res.JSON200.Roles) != 1 || res.JSON200.Roles[0] != client.AppManager {
		t.Errorf("caller %+v", res.JSON200)
	}
	if got := res.HTTPResponse.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}

	// Disabling the account cuts off its current tokens.
	sa, _ := e.dir.GetServiceAccount(ctx, id)
	if _, err := e.dir.UpdateServiceAccount(ctx, system, id, sa.Version, directory.ServiceAccountSpec{Name: sa.Name, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	res, _ = tf.GetCallerWithResponse(ctx)
	status(t, res, res.Body, http.StatusUnauthorized, "unauthorized")

}

func TestGroupLifecycle(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("people", directory.RoleUserManager)

	desc := "Everyone at home"
	created, err := c.CreateGroupWithResponse(ctx, client.GroupFields{
		Name: "family", Description: &desc, Labels: &client.Labels{"team": "home"},
	})
	if err != nil {
		t.Fatal(err)
	}
	status(t, created, created.Body, http.StatusCreated, "")
	g := created.JSON201
	if created.HTTPResponse.Header.Get("ETag") != g.Etag || g.Etag != `"1"` {
		t.Errorf("etag header %q, body %q", created.HTTPResponse.Header.Get("ETag"), g.Etag)
	}
	if loc := created.HTTPResponse.Header.Get("Location"); loc != "/api/v1/groups/"+g.Id.String() {
		t.Errorf("Location %q", loc)
	}

	dup, _ := c.CreateGroupWithResponse(ctx, client.GroupFields{Name: "family"})
	status(t, dup, dup.Body, http.StatusConflict, "name-taken")
	bad, _ := c.CreateGroupWithResponse(ctx, client.GroupFields{Name: "Not A Slug"})
	status(t, bad, bad.Body, http.StatusUnprocessableEntity, "invalid")
	if (*bad.ApplicationproblemJSONDefault.Errors)[0].Field != "name" {
		t.Errorf("problem %s", bad.Body)
	}

	byName, _ := c.ListGroupsWithResponse(ctx, &client.ListGroupsParams{Name: ptr("family")})
	status(t, byName, byName.Body, http.StatusOK, "")
	if len(byName.JSON200.Items) != 1 || byName.JSON200.Items[0].Id != g.Id || byName.JSON200.NextPageToken != nil {
		t.Errorf("by name: %s", byName.Body)
	}

	// PUT needs If-Match, and the current one.
	noMatch, _ := c.ReplaceGroupWithBodyWithResponse(ctx, g.Id, &client.ReplaceGroupParams{}, "application/json",
		strings.NewReader(`{"name":"family"}`))
	status(t, noMatch, noMatch.Body, http.StatusPreconditionRequired, "precondition-required")
	stale, _ := c.ReplaceGroupWithResponse(ctx, g.Id, ifMatch(`"7"`), client.GroupFields{Name: "family"})
	status(t, stale, stale.Body, http.StatusPreconditionFailed, "version-mismatch")
	put, _ := c.ReplaceGroupWithResponse(ctx, g.Id, ifMatch(g.Etag), client.GroupFields{Name: "household"})
	status(t, put, put.Body, http.StatusOK, "")
	if put.JSON200.Name != "household" || put.JSON200.Description == nil || *put.JSON200.Description != "" ||
		len(*put.JSON200.Labels) != 0 || put.JSON200.Etag != `"2"` {
		t.Errorf("PUT replaces every field: %s", put.Body)
	}

	// PATCH merges, and null removes.
	patch, _ := c.PatchGroupWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, g.Id, &client.PatchGroupParams{IfMatch: "*"},
		client.PatchGroupApplicationMergePatchPlusJSONRequestBody{"description": "Us", "labels": map[string]any{"a": "1", "b": "2"}})
	status(t, patch, patch.Body, http.StatusOK, "")
	patch, _ = c.PatchGroupWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, g.Id, &client.PatchGroupParams{IfMatch: patch.JSON200.Etag},
		client.PatchGroupApplicationMergePatchPlusJSONRequestBody{"labels": map[string]any{"a": nil}})
	status(t, patch, patch.Body, http.StatusOK, "")
	if *patch.JSON200.Description != "Us" || len(*patch.JSON200.Labels) != 1 || (*patch.JSON200.Labels)["b"] != "2" ||
		patch.JSON200.Name != "household" {
		t.Errorf("PATCH: %s", patch.Body)
	}
	readOnly, _ := c.PatchGroupWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, g.Id, &client.PatchGroupParams{IfMatch: "*"},
		client.PatchGroupApplicationMergePatchPlusJSONRequestBody{"id": uuid.NewString()})
	status(t, readOnly, readOnly.Body, http.StatusBadRequest, "bad-request")
	asJSON, _ := c.PatchGroupWithBodyWithResponse(ctx, g.Id, &client.PatchGroupParams{IfMatch: "*"}, "application/json",
		strings.NewReader(`{"description":"x"}`))
	status(t, asJSON, asJSON.Body, http.StatusUnsupportedMediaType, "unsupported-media-type")

	del, _ := c.DeleteGroupWithResponse(ctx, g.Id, &client.DeleteGroupParams{IfMatch: `"1"`})
	status(t, del, del.Body, http.StatusPreconditionFailed, "version-mismatch")
	del, _ = c.DeleteGroupWithResponse(ctx, g.Id, &client.DeleteGroupParams{IfMatch: "*"})
	status(t, del, del.Body, http.StatusNoContent, "")
	gone, _ := c.GetGroupWithResponse(ctx, g.Id)
	status(t, gone, gone.Body, http.StatusNotFound, "not-found")

}

func TestPaging(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("people", directory.RoleUserManager)
	for _, n := range []string{"a", "b", "c"} {
		if res, _ := c.CreateGroupWithResponse(ctx, client.GroupFields{Name: n}); res.StatusCode() != http.StatusCreated {
			t.Fatal(string(res.Body))
		}
	}
	var names []string
	var token *string
	for range 3 {
		res, err := c.ListGroupsWithResponse(ctx, &client.ListGroupsParams{PageSize: ptr(2), PageToken: token})
		if err != nil || res.StatusCode() != http.StatusOK {
			t.Fatal(err, string(res.Body))
		}
		for _, g := range res.JSON200.Items {
			names = append(names, g.Name)
		}
		if token = res.JSON200.NextPageToken; token == nil {
			break
		}
	}
	if strings.Join(names, ",") != "a,b,c" || token != nil {
		t.Errorf("pages gave %v, token %v", names, token)
	}
	bad, _ := c.ListGroupsWithResponse(ctx, &client.ListGroupsParams{PageToken: ptr("nonsense")})
	status(t, bad, bad.Body, http.StatusBadRequest, "bad-request")
	big, _ := c.ListGroupsWithResponse(ctx, &client.ListGroupsParams{PageSize: ptr(500)})
	status(t, big, big.Body, http.StatusBadRequest, "bad-request")

}

func TestRoles(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	apps, appsID := e.account("apps", directory.RoleAppManager)
	people, _ := e.account("people", directory.RoleUserManager)
	boss, _ := e.account("boss", directory.RoleAdmin)
	auditor, _ := e.account("auditor", directory.RoleAuditor)

	// Reading needs any role; writing needs the right one.
	denied, _ := apps.CreateGroupWithResponse(ctx, client.GroupFields{Name: "nope"})
	status(t, denied, denied.Body, http.StatusForbidden, "forbidden")
	var n int
	if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'api.request' AND result = 'denied' AND actor_id = $1`, appsID).Scan(&n); err != nil || n != 1 {
		t.Errorf("denied requests audited: %d, %v", n, err)
	}
	ro, _ := auditor.CreateApplicationWithResponse(ctx, client.ApplicationFields{Name: "x", Type: client.Web})
	status(t, ro, ro.Body, http.StatusForbidden, "forbidden")
	sa, _ := apps.CreateServiceAccountWithResponse(ctx, client.ServiceAccountFields{Name: "ci"})
	status(t, sa, sa.Body, http.StatusForbidden, "forbidden")

	admins, _ := people.CreateGroupWithResponse(ctx, client.GroupFields{Name: "admins"})
	plain, _ := people.CreateGroupWithResponse(ctx, client.GroupFields{Name: "plain"})
	inner, _ := people.CreateGroupWithResponse(ctx, client.GroupFields{Name: "inner"})
	list, _ := auditor.ListGroupsWithResponse(ctx, nil)
	status(t, list, list.Body, http.StatusOK, "")

	// Only admin binds roles, and nobody but an owner binds owner.
	bind := client.RoleBindingFields{Subject: client.Subject{Type: client.SubjectTypeGroup, Id: admins.JSON201.Id}, Role: client.Admin}
	rb, _ := people.CreateRoleBindingWithResponse(ctx, bind)
	status(t, rb, rb.Body, http.StatusForbidden, "forbidden")
	rb, _ = boss.CreateRoleBindingWithResponse(ctx, bind)
	status(t, rb, rb.Body, http.StatusCreated, "")
	owner, _ := boss.CreateRoleBindingWithResponse(ctx, client.RoleBindingFields{
		Subject: client.Subject{Type: client.SubjectTypeUser, Id: uuid.New()}, Role: client.Owner})
	status(t, owner, owner.Body, http.StatusForbidden, "forbidden")
	again, _ := boss.CreateRoleBindingWithResponse(ctx, bind)
	status(t, again, again.Body, http.StatusConflict, "already-granted")

	// Filtering role bindings: the four accounts' own and the admins group's.
	filtered := func(p client.ListRoleBindingsParams, want int) {
		t.Helper()
		res, _ := auditor.ListRoleBindingsWithResponse(ctx, &p)
		status(t, res, res.Body, http.StatusOK, "")
		if len(res.JSON200.Items) != want {
			t.Errorf("%+v: %s", p, res.Body)
		}
	}
	groupType, saType, userType := client.SubjectTypeGroup, client.SubjectTypeServiceAccount, client.SubjectTypeUser
	adminRole, auditorRole := client.Admin, client.Auditor
	filtered(client.ListRoleBindingsParams{}, 5)
	filtered(client.ListRoleBindingsParams{SubjectType: &groupType}, 1)
	filtered(client.ListRoleBindingsParams{SubjectType: &saType}, 4)
	filtered(client.ListRoleBindingsParams{SubjectType: &saType, SubjectId: &appsID}, 1)
	filtered(client.ListRoleBindingsParams{SubjectType: &userType, SubjectId: &appsID}, 0)
	filtered(client.ListRoleBindingsParams{Role: &adminRole}, 2)
	filtered(client.ListRoleBindingsParams{SubjectType: &groupType, SubjectId: &admins.JSON201.Id, Role: &adminRole}, 1)
	filtered(client.ListRoleBindingsParams{SubjectType: &groupType, Role: &auditorRole}, 0)
	one := 1
	first, _ := auditor.ListRoleBindingsWithResponse(ctx, &client.ListRoleBindingsParams{Role: &adminRole, PageSize: &one})
	status(t, first, first.Body, http.StatusOK, "")
	if len(first.JSON200.Items) != 1 || first.JSON200.NextPageToken == nil {
		t.Fatalf("first page %s", first.Body)
	}
	second, _ := auditor.ListRoleBindingsWithResponse(ctx, &client.ListRoleBindingsParams{Role: &adminRole, PageSize: &one, PageToken: first.JSON200.NextPageToken})
	status(t, second, second.Body, http.StatusOK, "")
	if len(second.JSON200.Items) != 1 || second.JSON200.Items[0].Id == first.JSON200.Items[0].Id || second.JSON200.Items[0].Role != client.Admin {
		t.Errorf("second page %s", second.Body)
	}
	noType, _ := auditor.ListRoleBindingsWithResponse(ctx, &client.ListRoleBindingsParams{SubjectId: &appsID})
	status(t, noType, noType.Body, http.StatusBadRequest, "bad-request")

	// A user-manager manages plain groups, but not one that grants a role,
	// directly or by nesting.
	member := client.Subject{Type: client.SubjectTypeServiceAccount, Id: appsID}
	add, _ := people.AddGroupMemberWithResponse(ctx, plain.JSON201.Id, member)
	status(t, add, add.Body, http.StatusNoContent, "")
	add, _ = people.AddGroupMemberWithResponse(ctx, admins.JSON201.Id, member)
	status(t, add, add.Body, http.StatusForbidden, "forbidden")
	add, _ = boss.AddGroupMemberWithResponse(ctx, admins.JSON201.Id, client.Subject{Type: client.SubjectTypeGroup, Id: inner.JSON201.Id})
	status(t, add, add.Body, http.StatusNoContent, "")
	add, _ = boss.AddGroupMemberWithResponse(ctx, inner.JSON201.Id, client.Subject{Type: client.SubjectTypeGroup, Id: admins.JSON201.Id})
	status(t, add, add.Body, http.StatusConflict, "group-cycle")
	add, _ = people.AddGroupMemberWithResponse(ctx, inner.JSON201.Id, member)
	status(t, add, add.Body, http.StatusForbidden, "forbidden")
	del, _ := people.DeleteGroupWithResponse(ctx, admins.JSON201.Id, &client.DeleteGroupParams{IfMatch: "*"})
	status(t, del, del.Body, http.StatusForbidden, "forbidden")
	members, _ := auditor.ListGroupMembersWithResponse(ctx, admins.JSON201.Id)
	status(t, members, members.Body, http.StatusOK, "")
	if len(members.JSON200.Items) != 1 || members.JSON200.Items[0].Id != inner.JSON201.Id {
		t.Errorf("members %s", members.Body)
	}
	got1, _ := auditor.GetGroupMemberWithResponse(ctx, admins.JSON201.Id, client.SubjectTypeGroup, inner.JSON201.Id)
	status(t, got1, got1.Body, http.StatusOK, "")
	if got1.JSON200.Id != inner.JSON201.Id || got1.JSON200.Type != client.SubjectTypeGroup {
		t.Errorf("member %s", got1.Body)
	}
	for _, c := range []struct {
		group uuid.UUID
		kind  client.SubjectType
		id    uuid.UUID
	}{
		{admins.JSON201.Id, client.SubjectTypeUser, inner.JSON201.Id}, // the right id, the wrong type
		{admins.JSON201.Id, client.SubjectTypeServiceAccount, appsID}, // a member only of plain
		{uuid.New(), client.SubjectTypeGroup, inner.JSON201.Id},       // no such group
	} {
		res, _ := auditor.GetGroupMemberWithResponse(ctx, c.group, c.kind, c.id)
		status(t, res, res.Body, http.StatusNotFound, "not-found")
	}
	rm, _ := boss.RemoveGroupMemberWithResponse(ctx, admins.JSON201.Id, client.SubjectTypeGroup, inner.JSON201.Id)
	status(t, rm, rm.Body, http.StatusNoContent, "")
	gone, _ := auditor.GetGroupMemberWithResponse(ctx, admins.JSON201.Id, client.SubjectTypeGroup, inner.JSON201.Id)
	status(t, gone, gone.Body, http.StatusNotFound, "not-found")
	rm, _ = boss.RemoveGroupMemberWithResponse(ctx, admins.JSON201.Id, client.SubjectTypeGroup, inner.JSON201.Id)
	status(t, rm, rm.Body, http.StatusNotFound, "not-found")

	// Revoking: admin may, except owner bindings.
	got, _ := auditor.GetRoleBindingWithResponse(ctx, rb.JSON201.Id)
	status(t, got, got.Body, http.StatusOK, "")
	revoke, _ := boss.DeleteRoleBindingWithResponse(ctx, rb.JSON201.Id)
	status(t, revoke, revoke.Body, http.StatusNoContent, "")
	bindings, _ := auditor.ListRoleBindingsWithResponse(ctx, nil)
	status(t, bindings, bindings.Body, http.StatusOK, "")
	if len(bindings.JSON200.Items) != 4 { // the four accounts' own
		t.Errorf("bindings %s", bindings.Body)
	}

}

func TestApplicationsAndKeys(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("terraform", directory.RoleAppManager)

	policy, _ := c.CreateAccessPolicyWithResponse(ctx, client.AccessPolicyFields{
		Name:               "everyone",
		Rules:              &[]client.Rule{{Effect: client.Allow, Everyone: ptr(true), Assurance: ptr(client.Passkey), MaxAge: ptr(3600)}},
		RequirePostQuantum: ptr(true),
	})
	status(t, policy, policy.Body, http.StatusCreated, "")
	if r := (*policy.JSON201.Rules)[0]; *r.MaxAge != 3600 || *r.Assurance != client.Passkey || !*policy.JSON201.RequirePostQuantum {
		t.Errorf("policy %s", policy.Body)
	}

	app, _ := c.CreateApplicationWithResponse(ctx, client.ApplicationFields{
		Name: "grafana", Type: client.Web, RedirectUris: &[]string{"https://grafana.example/login/generic_oauth"},
		AccessPolicyId: &policy.JSON201.Id,
	})
	status(t, app, app.Body, http.StatusCreated, "")
	a := app.JSON201
	if a.ClientId != a.Id.String() || *a.TokenEndpointAuthMethod != client.ClientSecretBasic || *a.AccessTokenLifetime != 600 ||
		*a.SigningAlgorithm != client.RS256 || len(*a.Scopes) != 3 {
		t.Errorf("defaults: %s", app.Body)
	}

	// The policy is in use.
	delPolicy, _ := c.DeleteAccessPolicyWithResponse(ctx, policy.JSON201.Id, &client.DeleteAccessPolicyParams{IfMatch: "*"})
	status(t, delPolicy, delPolicy.Body, http.StatusConflict, "in-use")

	// A secret is shown once.
	k, _ := c.CreateApplicationKeyWithResponse(ctx, a.Id, client.KeyFields{Kind: client.Secret, Description: ptr("first")})
	status(t, k, k.Body, http.StatusCreated, "")
	if k.JSON201.Secret == nil || !strings.HasPrefix(*k.JSON201.Secret, directory.SecretPrefix) {
		t.Fatalf("secret: %s", k.Body)
	}
	keys, _ := c.ListApplicationKeysWithResponse(ctx, a.Id)
	status(t, keys, keys.Body, http.StatusOK, "")
	if strings.Contains(string(keys.Body), *k.JSON201.Secret) || len(keys.JSON200.Items) != 1 {
		t.Errorf("keys: %s", keys.Body)
	}

	// This application authenticates with a secret, not a key pair.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ := json.Marshal(jose.JSONWebKey{Key: pub, Algorithm: "EdDSA"})
	var jwk map[string]any
	_ = json.Unmarshal(raw, &jwk)
	wrong, _ := c.CreateApplicationKeyWithResponse(ctx, a.Id, client.KeyFields{Kind: client.PublicKey, Jwk: &jwk})
	status(t, wrong, wrong.Body, http.StatusUnprocessableEntity, "invalid")

	// Rotating with overlap keeps the old secret, with an expiry.
	rot, _ := c.RotateApplicationSecretWithResponse(ctx, a.Id, client.RotateSecret{KeepPreviousFor: ptr(3600)})
	status(t, rot, rot.Body, http.StatusCreated, "")
	keys, _ = c.ListApplicationKeysWithResponse(ctx, a.Id)
	if len(keys.JSON200.Items) != 2 || keys.JSON200.Items[0].ExpireTime == nil || keys.JSON200.Items[1].ExpireTime != nil {
		t.Errorf("after overlapping rotation: %s", keys.Body)
	}
	// Without, the others go at once.
	rot, _ = c.RotateApplicationSecretWithResponse(ctx, a.Id, client.RotateSecret{})
	status(t, rot, rot.Body, http.StatusCreated, "")
	keys, _ = c.ListApplicationKeysWithResponse(ctx, a.Id)
	if len(keys.JSON200.Items) != 1 || keys.JSON200.Items[0].Id != rot.JSON201.Id {
		t.Errorf("after rotation: %s", keys.Body)
	}
	delKey, _ := c.DeleteApplicationKeyWithResponse(ctx, a.Id, rot.JSON201.Id)
	status(t, delKey, delKey.Body, http.StatusNoContent, "")

	// Switch to private_key_jwt with a patch; then a public key is right.
	patch, _ := c.PatchApplicationWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, a.Id, &client.PatchApplicationParams{IfMatch: a.Etag},
		client.PatchApplicationApplicationMergePatchPlusJSONRequestBody{"token_endpoint_auth_method": "private_key_jwt", "access_token_lifetime": 300}) //nolint:gosec // field names, not credentials
	status(t, patch, patch.Body, http.StatusOK, "")
	if *patch.JSON200.TokenEndpointAuthMethod != client.PrivateKeyJwt || *patch.JSON200.AccessTokenLifetime != 300 ||
		len(*patch.JSON200.RedirectUris) != 1 {
		t.Errorf("patched: %s", patch.Body)
	}
	pk, _ := c.CreateApplicationKeyWithResponse(ctx, a.Id, client.KeyFields{Kind: client.PublicKey, Jwk: &jwk})
	status(t, pk, pk.Body, http.StatusCreated, "")
	if pk.JSON201.Secret != nil || *pk.JSON201.Algorithm != "EdDSA" || pk.JSON201.Kid == nil {
		t.Errorf("public key: %s", pk.Body)
	}

	zero, _ := c.PatchApplicationWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, a.Id, &client.PatchApplicationParams{IfMatch: "*"},
		client.PatchApplicationApplicationMergePatchPlusJSONRequestBody{"access_token_lifetime": 0})
	status(t, zero, zero.Body, http.StatusUnprocessableEntity, "invalid")

	del, _ := c.DeleteApplicationWithResponse(ctx, a.Id, &client.DeleteApplicationParams{IfMatch: "*"})
	status(t, del, del.Body, http.StatusNoContent, "")

}

func TestServiceAccountKeys(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	boss, _ := e.account("boss", directory.RoleAdmin)

	sa, _ := boss.CreateServiceAccountWithResponse(ctx, client.ServiceAccountFields{Name: "backup"})
	status(t, sa, sa.Body, http.StatusCreated, "")
	if sa.JSON201.ClientId != sa.JSON201.Id.String() || *sa.JSON201.Disabled {
		t.Errorf("service account: %s", sa.Body)
	}
	k, _ := boss.CreateServiceAccountKeyWithResponse(ctx, sa.JSON201.Id, client.KeyFields{Kind: client.Secret})
	status(t, k, k.Body, http.StatusCreated, "")
	rot, _ := boss.RotateServiceAccountSecretWithResponse(ctx, sa.JSON201.Id, client.RotateSecret{KeepPreviousFor: ptr(-1)})
	status(t, rot, rot.Body, http.StatusUnprocessableEntity, "invalid")
	missing, _ := boss.ListServiceAccountKeysWithResponse(ctx, uuid.New())
	status(t, missing, missing.Body, http.StatusNotFound, "not-found")
	del, _ := boss.DeleteServiceAccountWithResponse(ctx, sa.JSON201.Id, &client.DeleteServiceAccountParams{IfMatch: sa.JSON201.Etag})
	status(t, del, del.Body, http.StatusNoContent, "")

}

func TestUnknownPath(t *testing.T) {
	t.Parallel()
	e := setup(t)
	_, _ = e.account("x", directory.RoleAuditor)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, e.srv.URL+"/api/v1/nothing", nil)
	req.Header.Set("Authorization", "Bearer token-x")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusNotFound || res.Header.Get("Content-Type") != "application/problem+json" {
		t.Errorf("status %d, type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}

}

func ptr[T any](v T) *T { return &v }
