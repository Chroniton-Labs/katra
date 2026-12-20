package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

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

	var grants client.GrantList
	if code := call(http.MethodGet, "/users/"+ada.ID.String()+"/grants", &grants); code != http.StatusOK || len(grants.Items) != 2 {
		t.Fatalf("grants: %d %+v", code, grants)
	}
	var offlineID uuid.UUID
	for _, g := range grants.Items {
		if g.Offline {
			offlineID = g.Id
		}
	}

	// Disconnecting the offline grant stops its tokens; the session's stand.
	if code := call(http.MethodDelete, "/users/"+ada.ID.String()+"/grants/"+offlineID.String(), nil); code != http.StatusNoContent {
		t.Fatalf("revoke grant: %d", code)
	}
	if got := e.introspect(c, offline.AccessToken); got.Active {
		t.Errorf("revoked grant's access token introspects as %+v", got)
	}
	wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+offline.AccessToken), http.StatusUnauthorized, "invalid_token")
	invalidGrant(t)(e.refresh(c, offline.RefreshToken))
	if rec := e.userinfo(http.MethodGet, "Bearer "+bound.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("the session's grant: %d %s", rec.Code, rec.Body)
	}

	// Ending the session stops the grant its sign-in made.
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
	if code := call(http.MethodGet, "/users/"+ada.ID.String()+"/grants", &grants); code != http.StatusOK || len(grants.Items) != 0 {
		t.Errorf("grants after: %d %+v", code, grants)
	}

}
