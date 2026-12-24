package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/png"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/api"
	"github.com/chroniton-labs/katra/internal/directory"
)

var testConfiguration = api.Configuration{
	PasskeyRPID: "identity.example.com", SessionIdleTimeout: time.Hour, SessionAbsoluteTimeout: 24 * time.Hour,
}

func TestIntegrationSettings(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	admin, adminID := e.account("ops", directory.RoleAdmin)

	// Any role reads them: the defaults, and the configuration file's part.
	reader, _ := e.account("watcher", directory.RoleAuditor)
	got, _ := reader.GetSettingsWithResponse(ctx)
	status(t, got, got.Body, http.StatusOK, "")
	s := got.JSON200
	if *s.DefaultAccessTokenLifetime != 600 || *s.DefaultIdTokenLifetime != 600 || *s.DefaultRefreshTokenLifetime != 30*24*3600 ||
		*s.PasswordMinLength != 12 || s.Etag != `"1"` || got.HTTPResponse.Header.Get("ETag") != `"1"` {
		t.Fatalf("defaults: %s", got.Body)
	}
	if c := s.Configuration; c.Issuer != publicURL.String() || c.PasskeyRpId != "identity.example.com" ||
		c.SessionIdleTimeout != 3600 || c.SessionAbsoluteTimeout != 86400 || c.RequirePostQuantum {
		t.Errorf("configuration: %s", got.Body)
	}

	// Without If-Match, 428; a patch for the version read is saved.
	noMatch, _ := admin.PatchSettingsWithBodyWithResponse(ctx, &client.PatchSettingsParams{}, "application/merge-patch+json", strings.NewReader(`{"password_min_length":16}`))
	status(t, noMatch, noMatch.Body, http.StatusPreconditionRequired, "precondition-required")
	patch, _ := admin.PatchSettingsWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, &client.PatchSettingsParams{IfMatch: s.Etag},
		client.PatchSettingsApplicationMergePatchPlusJSONRequestBody{"password_min_length": 16, "default_access_token_lifetime": 300})
	status(t, patch, patch.Body, http.StatusOK, "")
	if p := patch.JSON200; *p.PasswordMinLength != 16 || *p.DefaultAccessTokenLifetime != 300 || *p.DefaultIdTokenLifetime != 600 || p.Etag != `"2"` {
		t.Fatalf("patched: %s", patch.Body)
	}

	// A stale If-Match is refused, and changes nothing.
	stale, _ := admin.PatchSettingsWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, &client.PatchSettingsParams{IfMatch: s.Etag},
		client.PatchSettingsApplicationMergePatchPlusJSONRequestBody{"password_min_length": 20})
	status(t, stale, stale.Body, http.StatusPreconditionFailed, "version-mismatch")

	// Values out of range are field errors.
	for body, field := range map[string]string{
		`{"password_min_length":8}`:                 "password_min_length",
		`{"password_min_length":65}`:                "password_min_length",
		`{"default_access_token_lifetime":30}`:      "default_access_token_lifetime",
		`{"default_id_token_lifetime":7200}`:        "default_id_token_lifetime",
		`{"default_refresh_token_lifetime":60}`:     "default_refresh_token_lifetime",
		`{"default_refresh_token_lifetime":0}`:      "default_refresh_token_lifetime",
		`{"default_access_token_lifetime":"short"}`: "",
	} {
		res, _ := admin.PatchSettingsWithBodyWithResponse(ctx, &client.PatchSettingsParams{IfMatch: "*"}, "application/merge-patch+json", strings.NewReader(body))
		if field == "" {
			status(t, res, res.Body, http.StatusBadRequest, "bad-request")
			continue
		}
		status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")
		var p client.Problem
		_ = json.Unmarshal(res.Body, &p)
		if p.Errors == nil || len(*p.Errors) != 1 || (*p.Errors)[0].Field != field {
			t.Errorf("%s: %s", body, res.Body)
		}
	}
	// So are read-only and unknown fields.
	ro, _ := admin.PatchSettingsWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, &client.PatchSettingsParams{IfMatch: "*"},
		client.PatchSettingsApplicationMergePatchPlusJSONRequestBody{"configuration": map[string]any{"issuer": "https://evil.example"}})
	status(t, ro, ro.Body, http.StatusBadRequest, "bad-request")

	// Only admin and owner change them; the refusal is audited.
	for _, role := range []string{directory.RoleAppManager, directory.RoleUserManager, directory.RoleAuditor} {
		c, _ := e.account("as-"+role, role)
		res, _ := c.PatchSettingsWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, &client.PatchSettingsParams{IfMatch: "*"},
			client.PatchSettingsApplicationMergePatchPlusJSONRequestBody{"password_min_length": 20})
		status(t, res, res.Body, http.StatusForbidden, "forbidden")
		put, _ := c.ReplaceSettingsWithResponse(ctx, &client.ReplaceSettingsParams{IfMatch: "*"}, client.SettingsFields{})
		status(t, put, put.Body, http.StatusForbidden, "forbidden")
	}

	// PUT replaces every field: those left out go back to their defaults.
	put, _ := admin.ReplaceSettingsWithResponse(ctx, &client.ReplaceSettingsParams{IfMatch: patch.JSON200.Etag},
		client.SettingsFields{DefaultRefreshTokenLifetime: ptr(7 * 24 * 3600)})
	status(t, put, put.Body, http.StatusOK, "")
	if p := put.JSON200; *p.PasswordMinLength != 12 || *p.DefaultAccessTokenLifetime != 600 || *p.DefaultRefreshTokenLifetime != 7*24*3600 {
		t.Fatalf("replaced: %s", put.Body)
	}

	// Each update is audited with what changed, from what to what.
	events, _ := reader.ListAuditEventsWithResponse(ctx, &client.ListAuditEventsParams{Action: ptr("settings.update")})
	status(t, events, events.Body, http.StatusOK, "")
	if n := len(events.JSON200.Items); n != 2 {
		t.Fatalf("%d settings.update events: %s", n, events.Body)
	}
	last, first := events.JSON200.Items[0], events.JSON200.Items[1]
	var details map[string]map[string]int
	_ = json.Unmarshal(first.Details, &details)
	if first.Actor.Id == nil || *first.Actor.Id != adminID || first.Target.Type != "settings" ||
		details["password_min_length"]["from"] != 12 || details["password_min_length"]["to"] != 16 ||
		details["default_access_token_lifetime"]["to"] != 300 || len(details) != 2 {
		t.Errorf("first update: %+v %s", first, first.Details)
	}
	details = nil
	_ = json.Unmarshal(last.Details, &details)
	if details["password_min_length"]["to"] != 12 || details["default_refresh_token_lifetime"]["to"] != 7*24*3600 || len(details) != 3 {
		t.Errorf("second update: %s", last.Details)
	}

}

// An application created or replaced without lifetimes takes the settings'
// defaults; one that names its own keeps them.
func TestIntegrationSettingsTokenDefaults(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	admin, _ := e.account("ops", directory.RoleAdmin)
	set, _ := admin.PatchSettingsWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, &client.PatchSettingsParams{IfMatch: "*"},
		client.PatchSettingsApplicationMergePatchPlusJSONRequestBody{
			"default_access_token_lifetime": 300, "default_id_token_lifetime": 120, "default_refresh_token_lifetime": 86400,
		})
	status(t, set, set.Body, http.StatusOK, "")

	app, _ := admin.CreateApplicationWithResponse(ctx, client.ApplicationFields{
		Name: "wiki", Type: client.Spa, RedirectUris: &[]string{"https://wiki.example/cb"},
	})
	status(t, app, app.Body, http.StatusCreated, "")
	if a := app.JSON201; *a.AccessTokenLifetime != 300 || *a.IdTokenLifetime != 120 || *a.RefreshTokenLifetime != 86400 {
		t.Fatalf("created: %s", app.Body)
	}
	own, _ := admin.CreateApplicationWithResponse(ctx, client.ApplicationFields{
		Name: "own", Type: client.Spa, RedirectUris: &[]string{"https://own.example/cb"}, AccessTokenLifetime: ptr(900),
	})
	status(t, own, own.Body, http.StatusCreated, "")
	if a := own.JSON201; *a.AccessTokenLifetime != 900 || *a.IdTokenLifetime != 120 {
		t.Fatalf("own lifetime: %s", own.Body)
	}

	// A later change applies to the next application, not to those made.
	set, _ = admin.PatchSettingsWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, &client.PatchSettingsParams{IfMatch: set.JSON200.Etag},
		client.PatchSettingsApplicationMergePatchPlusJSONRequestBody{"default_access_token_lifetime": 1200})
	status(t, set, set.Body, http.StatusOK, "")
	got, _ := admin.GetApplicationWithResponse(ctx, app.JSON201.Id)
	if *got.JSON200.AccessTokenLifetime != 300 {
		t.Errorf("existing application changed: %s", got.Body)
	}
	// Replacing it without a lifetime takes the default as it is now.
	put, _ := admin.ReplaceApplicationWithResponse(ctx, app.JSON201.Id, &client.ReplaceApplicationParams{IfMatch: got.JSON200.Etag},
		client.ApplicationFields{Name: "wiki", Type: client.Spa, RedirectUris: &[]string{"https://wiki.example/cb"}})
	status(t, put, put.Body, http.StatusOK, "")
	if *put.JSON200.AccessTokenLifetime != 1200 {
		t.Errorf("replaced: %s", put.Body)
	}

}

// The installation's name, colours and images: checked, versioned with the
// other settings, and an image goes once nothing shows it.
func TestIntegrationBranding(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	admin, _ := e.account("ops", directory.RoleAdmin)
	reader, _ := e.account("watcher", directory.RoleAuditor)
	patch := func(body map[string]any) *client.PatchSettingsResponse {
		t.Helper()
		res, err := admin.PatchSettingsWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, &client.PatchSettingsParams{IfMatch: "*"}, body)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := patch(map[string]any{"installation_name": " Our home ", "accent_color": "#0B6E4F"})
	status(t, res, res.Body, http.StatusOK, "")
	if s := res.JSON200; *s.InstallationName != "Our home" || *s.AccentColor != "#0b6e4f" || *s.AccentColorDark != "#7d8cff" || s.LogoUrl != nil {
		t.Errorf("settings: %s", res.Body)
	}
	for field, value := range map[string]string{"accent_color": "#ffd400", "accent_color_dark": "#101a60", "installation_name": strings.Repeat("x", 41)} {
		res := patch(map[string]any{field: value})
		status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")
		if !strings.Contains(string(res.Body), field) {
			t.Errorf("%s not named: %s", field, res.Body)
		}
	}
	res = patch(map[string]any{"installation_name": nil, "accent_color": nil})
	if s := res.JSON200; *s.InstallationName != "Katra" || *s.AccentColor != "#3b4fd8" {
		t.Errorf("back to the defaults: %s", res.Body)
	}

	set := func(c *client.ClientWithResponses, which client.SettingsImage, etag string, data []byte) *client.SetSettingsImageResponse {
		t.Helper()
		out, err := c.SetSettingsImageWithBodyWithResponse(ctx, which, &client.SetSettingsImageParams{IfMatch: etag}, "image/png", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	logo := testPNG(t, 32)
	denied := set(reader, client.ImageLogo, "*", logo)
	status(t, denied, denied.Body, http.StatusForbidden, "forbidden")
	stale := set(admin, client.ImageLogo, `"1"`, logo)
	status(t, stale, stale.Body, http.StatusPreconditionFailed, "version-mismatch")
	empty := set(admin, client.ImageLogo, "*", nil)
	status(t, empty, empty.Body, http.StatusUnprocessableEntity, "invalid")
	unknown := set(admin, "favicon", "*", logo)
	status(t, unknown, unknown.Body, http.StatusNotFound, "not-found")

	one := set(admin, client.ImageLogo, "*", logo)
	status(t, one, one.Body, http.StatusOK, "")
	two := set(admin, client.ImageBackground, one.JSON200.Etag, logo) // the same picture twice is stored once
	status(t, two, two.Body, http.StatusOK, "")
	if s := two.JSON200; s.LogoUrl == nil || s.BackgroundUrl == nil || *s.LogoUrl != *s.BackgroundUrl || s.LogoDarkUrl != nil {
		t.Fatalf("images: %s", two.Body)
	}
	if code, _, _ := e.fetch(*two.JSON200.LogoUrl); code != http.StatusOK {
		t.Errorf("the logo is served with %d", code)
	}
	for i, which := range []client.SettingsImage{client.ImageLogo, client.ImageBackground} {
		gone, _ := admin.DeleteSettingsImageWithResponse(ctx, which, &client.DeleteSettingsImageParams{IfMatch: "*"})
		status(t, gone, gone.Body, http.StatusOK, "")
		if n := e.count(`SELECT count(*) FROM icons`); n != 1-i {
			t.Errorf("%d images stored after removing %s", n, which)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action IN ('settings.image.set', 'settings.image.remove')`); n != 4 {
		t.Errorf("%d image changes audited, want 4", n)
	}
}

func testPNG(t *testing.T, size int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, size, size))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
