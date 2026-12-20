package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/api"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/web"
)

// TestIntegrationManagedRevocation: an administrator disconnecting an
// application, or signing a person out of a browser, through the management
// API stops the tokens concerned at UserInfo, introspection and refresh.
func TestIntegrationManagedRevocation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	mux := http.NewServeMux()
	api.New(api.Deps{
		Dir: e.dir, Tokens: e.p, Revoker: e.p, Store: e.st, Audit: audit.New(storetest.Quiet), Log: storetest.Quiet,
		Now: func() time.Time { return e.clock },
	}).Register(mux)
	h := web.Middleware(web.Proxies{}, mux)

	sa := e.serviceAccount("people", directory.RoleUserManager)
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {api.Audience}}
	code, tok, _ := e.token(form, sa.ID.String(), e.secret(sa))
	if code != http.StatusOK {
		t.Fatalf("api token: %d %s", code, tok.Error)
	}
	call := func(method, path string, out any) int {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, method, api.BasePath+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
			}
		}
		return rec.Code
	}

	ada := e.person("ada")
	cookie := e.login(ada)
	c := e.rp("app", nil)
	bound := e.flow(c, cookie)
	offline := e.flow(c, cookie, "scope", "openid offline_access")

	// One entry for the application, with its session's grant and the
	// offline one.
	var apps client.ConnectedApplicationList
	if code := call(http.MethodGet, "/users/"+ada.ID.String()+"/connected-applications", &apps); code != http.StatusOK ||
		len(apps.Items) != 1 || apps.Items[0].ApplicationId != c.app.ID || apps.Items[0].Grants != 2 ||
		!slices.Equal(apps.Items[0].Scopes, []string{"offline_access", "openid", "profile"}) {
		t.Fatalf("connected applications: %d %+v", code, apps)
	}

	// Ending the session stops the grant its sign-in made; the offline one
	// stands.
	var sessions client.SessionList
	if code := call(http.MethodGet, "/users/"+ada.ID.String()+"/sessions", &sessions); code != http.StatusOK || len(sessions.Items) != 1 {
		t.Fatalf("sessions: %d %+v", code, sessions)
	}
	if code := call(http.MethodDelete, "/users/"+ada.ID.String()+"/sessions/"+sessions.Items[0].Id.String(), nil); code != http.StatusNoContent {
		t.Fatalf("end session: %d", code)
	}
	if got := e.introspect(c, bound.AccessToken); got.Active {
		t.Errorf("ended session's access token introspects as %+v", got)
	}
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+bound.AccessToken), http.StatusUnauthorized, "invalid_token")
	invalidGrant(t)(e.refresh(c, bound.RefreshToken))
	if rec := e.userinfo(http.MethodGet, "Bearer "+offline.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("the offline grant: %d %s", rec.Code, rec.Body)
	}

	// Disconnecting the application stops the rest of its tokens.
	if code := call(http.MethodDelete, "/users/"+ada.ID.String()+"/connected-applications/"+c.app.ID.String(), nil); code != http.StatusNoContent {
		t.Fatalf("disconnect: %d", code)
	}
	if got := e.introspect(c, offline.AccessToken); got.Active {
		t.Errorf("revoked grant's access token introspects as %+v", got)
	}
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+offline.AccessToken), http.StatusUnauthorized, "invalid_token")
	invalidGrant(t)(e.refresh(c, offline.RefreshToken))
	if code := call(http.MethodGet, "/users/"+ada.ID.String()+"/connected-applications", &apps); code != http.StatusOK || len(apps.Items) != 0 {
		t.Errorf("connected applications after: %d %+v", code, apps)
	}

}
