package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/api"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/signing/signingtest"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/web"
)

// TestIntegrationRealTokens: a service account signs in at the token
// endpoint and uses the ML-DSA token it gets on the API, as Terraform will.
func TestIntegrationRealTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.Open(t)
	rec := audit.New(storetest.Quiet)
	dir := directory.New(st, rec)
	keys := signingtest.New(st, storetest.Ring(t))
	if err := keys.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewServer(web.Middleware(web.Proxies{}, mux))
	defer srv.Close()
	provider := oidc.New(oidc.Deps{Issuer: srv.URL, Keys: keys, Directory: dir, Store: st, Audit: rec, Log: storetest.Quiet})
	provider.Register(mux)
	api.New(api.Deps{Dir: dir, Tokens: provider, Store: st, Audit: rec, Log: storetest.Quiet}).Register(mux)

	sa, err := dir.CreateServiceAccount(ctx, system, directory.ServiceAccountSpec{Name: "terraform"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Grant(ctx, system, directory.Member{Kind: directory.MemberServiceAccount, ID: sa.ID}, directory.RoleAppManager); err != nil {
		t.Fatal(err)
	}
	_, secret, err := dir.AddSecret(ctx, system, directory.ClientOwner{ServiceAccount: &sa.ID}, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	form := url.Values{"grant_type": {"client_credentials"}, "scope": {api.Audience}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+oidc.TokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(sa.ID.String()), url.QueryEscape(secret))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	err = json.NewDecoder(res.Body).Decode(&tok)
	_ = res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK || tok.AccessToken == "" {
		t.Fatalf("token: status %d, %v", res.StatusCode, err)
	}

	c, err := client.NewClientWithResponses(srv.URL+api.BasePath, client.WithRequestEditorFn(
		func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+tok.AccessToken)
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	me, err := c.GetCallerWithResponse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	status(t, me, me.Body, http.StatusOK, "")
	if me.JSON200.Subject.Id != sa.ID || me.JSON200.Roles[0] != client.AppManager {
		t.Errorf("caller: %s", me.Body)
	}

	// Revoking the role takes effect on the next call, token or not.
	bindings, _ := dir.ListRoleBindings(ctx, directory.RoleBindingFilter{}, directory.Page{})
	if err := dir.Revoke(ctx, system, bindings[0].ID); err != nil {
		t.Fatal(err)
	}
	me, _ = c.GetCallerWithResponse(ctx)
	status(t, me, me.Body, http.StatusForbidden, "forbidden")

}
