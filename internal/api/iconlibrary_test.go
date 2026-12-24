package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/directory/icontest"
	"github.com/chroniton-labs/katra/internal/iconlibrary"
)

// oneIcon is a library that has Immich, and Down, which can't be reached.
type oneIcon struct{}

func (oneIcon) Search(_ context.Context, q string) ([]iconlibrary.Icon, bool, error) {
	if q == "down" {
		return nil, false, iconlibrary.ErrUnavailable
	}
	return []iconlibrary.Icon{{Reference: "immich", Name: "Immich"}}, false, nil
}

func (oneIcon) Image(_ context.Context, reference string) (string, []byte, error) {
	switch reference {
	case "immich":
		return directory.IconWebP, icontest.WebPLossless(64, 64), nil
	case "down":
		return "", nil, iconlibrary.ErrUnavailable
	}
	return "", nil, iconlibrary.ErrUnknown
}

func TestIntegrationIconLibrary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := setupLibrary(t, oneIcon{})
	apps, _ := e.account("apps", directory.RoleAppManager)
	reader, _ := e.account("watcher", directory.RoleAuditor)

	found, err := apps.SearchIconLibraryWithResponse(ctx, &client.SearchIconLibraryParams{Q: "imm"})
	if err != nil {
		t.Fatal(err)
	}
	status(t, found, found.Body, http.StatusOK, "")
	if len(found.JSON200.Icons) != 1 || found.JSON200.Icons[0].Reference != "immich" {
		t.Errorf("found: %s", found.Body)
	}
	down, _ := apps.SearchIconLibraryWithResponse(ctx, &client.SearchIconLibraryParams{Q: "down"})
	status(t, down, down.Body, http.StatusServiceUnavailable, "icon-library-unavailable")
	denied, _ := reader.SearchIconLibraryWithResponse(ctx, &client.SearchIconLibraryParams{Q: "imm"})
	status(t, denied, denied.Body, http.StatusForbidden, "forbidden")
	look, _ := apps.GetLibraryIconImageWithResponse(ctx, "immich")
	if look.StatusCode() != http.StatusOK || look.HTTPResponse.Header.Get("Content-Type") != directory.IconWebP {
		t.Errorf("the image: %d, %v", look.StatusCode(), look.HTTPResponse.Header)
	}
	none, _ := apps.GetLibraryIconImageWithResponse(ctx, "nothing")
	status(t, none, none.Body, http.StatusNotFound, "not-found")
	lookDenied, _ := reader.GetLibraryIconImageWithResponse(ctx, "immich")
	status(t, lookDenied, lookDenied.Body, http.StatusForbidden, "forbidden")

	app := addApp(t, apps, "photos")
	choose := func(c *client.ClientWithResponses, etag, reference string) *client.SetApplicationIconResponse {
		t.Helper()
		res, err := c.SetApplicationIconWithResponse(ctx, app.id, &client.SetApplicationIconParams{IfMatch: etag}, client.LibraryIconChoice{Library: reference})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for reference, want := range map[string]struct {
		code int
		slug string
	}{"": {422, "invalid"}, "nothing": {422, "invalid"}, "down": {503, "icon-library-unavailable"}} {
		res := choose(apps, app.etag, reference)
		status(t, res, res.Body, want.code, want.slug)
	}
	no := choose(reader, app.etag, "immich")
	status(t, no, no.Body, http.StatusForbidden, "forbidden")
	set := choose(apps, app.etag, "immich")
	status(t, set, set.Body, http.StatusOK, "")
	if set.JSON200.IconUrl == nil {
		t.Fatalf("no icon: %s", set.Body)
	}
	// Its own from here on: served like an upload, and audited with where
	// it came from.
	if code, _, _ := e.fetch(*set.JSON200.IconUrl); code != http.StatusOK {
		t.Errorf("the icon is served with %d", code)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'application.icon.set' AND details->>'library' = 'immich'`); n != 1 {
		t.Errorf("%d events name the library's icon", n)
	}
	stale := choose(apps, app.etag, "immich")
	status(t, stale, stale.Body, http.StatusPreconditionFailed, "version-mismatch")
	settings, _ := reader.GetSettingsWithResponse(ctx)
	if !settings.JSON200.Configuration.IconLibrary {
		t.Error("the settings don't show the library")
	}
}

// A library turned off: no search, no image, no choice.
func TestIntegrationIconLibraryOff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := setup(t)
	apps, _ := e.account("apps", directory.RoleAppManager)
	app := addApp(t, apps, "photos")
	found, _ := apps.SearchIconLibraryWithResponse(ctx, &client.SearchIconLibraryParams{Q: "imm"})
	status(t, found, found.Body, http.StatusConflict, "icon-library-off")
	look, _ := apps.GetLibraryIconImageWithResponse(ctx, "immich")
	status(t, look, look.Body, http.StatusConflict, "icon-library-off")
	set, _ := apps.SetApplicationIconWithResponse(ctx, app.id, &client.SetApplicationIconParams{IfMatch: app.etag}, client.LibraryIconChoice{Library: "immich"})
	status(t, set, set.Body, http.StatusConflict, "icon-library-off")
	settings, _ := apps.GetSettingsWithResponse(ctx)
	if settings.JSON200.Configuration.IconLibrary {
		t.Error("the settings show a library")
	}
}

type addedApp struct {
	id   uuid.UUID
	etag string
}

func addApp(t *testing.T, c *client.ClientWithResponses, name string) addedApp {
	t.Helper()
	res, err := c.CreateApplicationWithBodyWithResponse(context.Background(), "application/json",
		strings.NewReader(`{"name":"`+name+`","type":"web","redirect_uris":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	status(t, res, res.Body, http.StatusCreated, "")
	return addedApp{res.JSON201.Id, res.JSON201.Etag}
}
