package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/directory/icontest"
)

func deref[T any](p *T) T {
	var zero T
	if p != nil {
		zero = *p
	}
	return zero
}

func upload(t *testing.T, c *client.ClientWithResponses, contentType string, data []byte) *client.CreateIconResponse {
	t.Helper()
	res, err := c.CreateIconWithBodyWithResponse(context.Background(), contentType, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (e *env) fetch(path string) (int, http.Header, []byte) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, e.srv.URL+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return res.StatusCode, res.Header, body
}

func TestIntegrationIcons(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("apps", directory.RoleAppManager)
	people, _ := e.account("people", directory.RoleUserManager)

	png := icontest.PNG(64, 64)
	accepted := map[string]struct {
		contentType string
		data        []byte
		w, h        int
	}{
		"png":           {directory.IconPNG, png, 64, 64},
		"webp lossy":    {directory.IconWebP, icontest.WebPLossy(32, 32), 32, 32},
		"webp lossless": {directory.IconWebP, icontest.WebPLossless(40, 20), 40, 20},
		"webp extended": {directory.IconWebP, icontest.WebPExtended(256, 256), 256, 256},
	}
	icons := map[string]client.Icon{}
	for name, a := range accepted {
		res := upload(t, c, a.contentType+"; charset=binary", a.data)
		status(t, res, res.Body, http.StatusCreated, "")
		i := res.JSON201
		// A PNG is stored encoded again; a WebP as uploaded.
		stored, _, _, err := directory.CheckIcon(a.contentType, a.data)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(stored)
		ext := map[string]string{directory.IconPNG: "png", directory.IconWebP: "webp"}[a.contentType]
		if string(i.ContentType) != a.contentType || i.Width != a.w || i.Height != a.h || i.Size != len(stored) ||
			i.Sha256 != hex.EncodeToString(sum[:]) || i.Url != "/icons/"+i.Sha256+"."+ext || i.Name != nil {
			t.Errorf("%s: %+v", name, i)
		}
		if loc := res.HTTPResponse.Header.Get("Location"); loc != "/api/v1/icons/"+i.Id.String() {
			t.Errorf("%s: Location %q", name, loc)
		}
		icons[name] = *i

		// Served to anyone, as exactly these bytes and nothing else.
		code, h, body := e.fetch(i.Url)
		if code != http.StatusOK || !bytes.Equal(body, stored) || h.Get("Content-Type") != a.contentType ||
			h.Get("X-Content-Type-Options") != "nosniff" ||
			h.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
			h.Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Errorf("%s: served %d %v", name, code, h)
		}
	}

	html := []byte("<!doctype html><script>alert(document.domain)</script>")
	for _, r := range []struct {
		name, contentType string
		data              []byte
		status            int
		problem           string
	}{
		{"html as png", directory.IconPNG, html, http.StatusUnprocessableEntity, "invalid"},
		{"png then html", directory.IconPNG, append(bytes.Clone(png), html...), http.StatusUnprocessableEntity, "invalid"},
		{"png labelled webp", directory.IconWebP, png, http.StatusUnprocessableEntity, "invalid"},
		{"truncated png", directory.IconPNG, png[:len(png)/2], http.StatusUnprocessableEntity, "invalid"},
		{"truncated webp", directory.IconWebP, icontest.WebPLossy(32, 32)[:30], http.StatusUnprocessableEntity, "invalid"},
		{"too small", directory.IconPNG, icontest.PNG(8, 8), http.StatusUnprocessableEntity, "invalid"},
		{"svg", "image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`), http.StatusUnsupportedMediaType, "unsupported-media-type"},
		{"html", "text/html", html, http.StatusUnsupportedMediaType, "unsupported-media-type"},
		{"oversized", directory.IconPNG, append(bytes.Clone(png), make([]byte, directory.MaxIconBytes)...), http.StatusRequestEntityTooLarge, "too-large"},
	} {
		res := upload(t, c, r.contentType, r.data)
		if res.StatusCode() != r.status {
			t.Errorf("%s: %d %s", r.name, res.StatusCode(), res.Body)
			continue
		}
		status(t, res, res.Body, r.status, r.problem)
	}
	if n := e.count(`SELECT count(*) FROM icons`); n != len(accepted) {
		t.Fatalf("%d icons stored", n)
	}

	// Only application managers upload; anyone with a role reads.
	res := upload(t, people, directory.IconPNG, png)
	status(t, res, res.Body, http.StatusForbidden, "forbidden")
	list, _ := people.ListIconsWithResponse(ctx, nil)
	status(t, list, list.Body, http.StatusOK, "")
	if len(list.JSON200.Items) != len(accepted) {
		t.Fatalf("listed %d icons", len(list.JSON200.Items))
	}

	// Naming and labelling: metadata only.
	icon := icons["png"]
	patched, _ := c.PatchIconWithBodyWithResponse(ctx, icon.Id, &client.PatchIconParams{IfMatch: icon.Etag},
		"application/merge-patch+json", strings.NewReader(`{"name":"proxmox","labels":{"team":"lab"}}`))
	status(t, patched, patched.Body, http.StatusOK, "")
	if deref(patched.JSON200.Name) != "proxmox" || patched.JSON200.Sha256 != icon.Sha256 {
		t.Fatalf("patched %+v", patched.JSON200)
	}
	named, _ := c.ListIconsWithResponse(ctx, &client.ListIconsParams{Name: ptr("proxmox")})
	if len(named.JSON200.Items) != 1 || named.JSON200.Items[0].Id != icon.Id {
		t.Fatalf("by name: %s", named.Body)
	}
	other := icons["webp lossy"]
	dup, _ := c.PatchIconWithBodyWithResponse(ctx, other.Id, &client.PatchIconParams{IfMatch: "*"},
		"application/merge-patch+json", strings.NewReader(`{"name":"proxmox"}`))
	status(t, dup, dup.Body, http.StatusConflict, "name-taken")
	byPeople, _ := people.PatchIconWithBodyWithResponse(ctx, other.Id, &client.PatchIconParams{IfMatch: "*"},
		"application/merge-patch+json", strings.NewReader(`{"name":"other"}`))
	status(t, byPeople, byPeople.Body, http.StatusForbidden, "forbidden")

	// In use by a link or an application: not deleted.
	link, _ := c.CreateLinkWithResponse(ctx, client.LinkFields{
		Name: "router", Url: "https://router.example", IconId: &icon.Id,
		Audience: client.LinkAudience{Everyone: ptr(true)},
	})
	status(t, link, link.Body, http.StatusCreated, "")
	del, _ := c.DeleteIconWithResponse(ctx, icon.Id, &client.DeleteIconParams{IfMatch: "*"})
	status(t, del, del.Body, http.StatusConflict, "in-use")
	app, _ := c.CreateApplicationWithResponse(ctx, client.ApplicationFields{
		Name: "wiki", Type: client.Spa, RedirectUris: &[]string{"https://wiki.example/cb"}, IconId: &other.Id,
	})
	status(t, app, app.Body, http.StatusCreated, "")
	del, _ = c.DeleteIconWithResponse(ctx, other.Id, &client.DeleteIconParams{IfMatch: "*"})
	status(t, del, del.Body, http.StatusConflict, "in-use")
	missing, _ := c.CreateLinkWithResponse(ctx, client.LinkFields{
		Name: "nas", Url: "https://nas.example", IconId: ptr(uuid.New()), Audience: client.LinkAudience{Everyone: ptr(true)},
	})
	status(t, missing, missing.Body, http.StatusUnprocessableEntity, "invalid")

	unused := icons["webp lossless"]
	del, _ = c.DeleteIconWithResponse(ctx, unused.Id, &client.DeleteIconParams{IfMatch: unused.Etag})
	status(t, del, del.Body, http.StatusNoContent, "")
	for _, path := range []string{
		unused.Url,
		"/icons/" + strings.Repeat("0", 64) + ".png",
		strings.TrimSuffix(icon.Url, ".png") + ".webp", // the right hash, the wrong type
		strings.ToUpper(strings.TrimSuffix(icon.Url, ".png")) + ".png",
		"/icons/" + icon.Sha256,
		"/icons/not-a-hash.png",
	} {
		if code, _, _ := e.fetch(path); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}

}

func TestIntegrationLinks(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("apps", directory.RoleAppManager)
	people, _ := e.account("people", directory.RoleUserManager)
	family, err := e.dir.CreateGroup(ctx, system, directory.GroupSpec{Name: "family"})
	if err != nil {
		t.Fatal(err)
	}

	created, _ := c.CreateLinkWithResponse(ctx, client.LinkFields{
		Name: "router", Url: "https://router.example/admin", Category: ptr("Network"),
		Audience: client.LinkAudience{Groups: &[]uuid.UUID{family.ID}},
	})
	status(t, created, created.Body, http.StatusCreated, "")
	l := created.JSON201
	if deref(l.DisplayName) != "router" || !deref(l.ShowInLauncher) || l.Audience.Everyone != nil ||
		len(deref(l.Audience.Groups)) != 1 || l.IconId != nil {
		t.Fatalf("created %s", created.Body)
	}

	for _, bad := range []client.LinkFields{
		{Name: "a", Url: "http://router.example", Audience: client.LinkAudience{Everyone: ptr(true)}},
		{Name: "b", Url: "javascript:alert(1)", Audience: client.LinkAudience{Everyone: ptr(true)}},
		{Name: "c", Url: "https://admin@router.example", Audience: client.LinkAudience{Everyone: ptr(true)}},
		{Name: "d", Url: "/relative", Audience: client.LinkAudience{Everyone: ptr(true)}},
		{Name: "e", Url: "https://router.example"},
		{Name: "f", Url: "https://router.example", Audience: client.LinkAudience{Everyone: ptr(true), Groups: &[]uuid.UUID{family.ID}}},
		{Name: "g", Url: "https://router.example", Audience: client.LinkAudience{Groups: &[]uuid.UUID{uuid.New()}}},
	} {
		res, _ := c.CreateLinkWithResponse(ctx, bad)
		status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")
	}
	loopback, _ := c.CreateLinkWithResponse(ctx, client.LinkFields{
		Name: "local", Url: "http://127.0.0.1:8006/", ShowInLauncher: ptr(false), Audience: client.LinkAudience{Everyone: ptr(true)},
	})
	status(t, loopback, loopback.Body, http.StatusCreated, "")
	if deref(loopback.JSON201.ShowInLauncher) {
		t.Error("show_in_launcher: false was not kept")
	}
	dup, _ := c.CreateLinkWithResponse(ctx, client.LinkFields{Name: "router", Url: "https://x.example", Audience: client.LinkAudience{Everyone: ptr(true)}})
	status(t, dup, dup.Body, http.StatusConflict, "name-taken")

	// The group cannot go while the link names it.
	gdel, _ := people.DeleteGroupWithResponse(ctx, family.ID, &client.DeleteGroupParams{IfMatch: "*"})
	status(t, gdel, gdel.Body, http.StatusConflict, "in-use")

	// A patched audience replaces the old one whole.
	patched, _ := c.PatchLinkWithBodyWithResponse(ctx, l.Id, &client.PatchLinkParams{IfMatch: created.HTTPResponse.Header.Get("ETag")},
		"application/merge-patch+json", strings.NewReader(`{"audience":{"everyone":true},"display_name":"Router"}`))
	status(t, patched, patched.Body, http.StatusOK, "")
	if !deref(patched.JSON200.Audience.Everyone) || patched.JSON200.Audience.Groups != nil || deref(patched.JSON200.DisplayName) != "Router" {
		t.Fatalf("patched %s", patched.Body)
	}
	stale, _ := c.PatchLinkWithBodyWithResponse(ctx, l.Id, &client.PatchLinkParams{IfMatch: l.Etag},
		"application/merge-patch+json", strings.NewReader(`{"category":"x"}`))
	status(t, stale, stale.Body, http.StatusPreconditionFailed, "version-mismatch")
	gdel, _ = people.DeleteGroupWithResponse(ctx, family.ID, &client.DeleteGroupParams{IfMatch: "*"})
	status(t, gdel, gdel.Body, http.StatusNoContent, "")

	// Application managers write links; people managers only read them.
	denied, _ := people.CreateLinkWithResponse(ctx, client.LinkFields{Name: "nas", Url: "https://nas.example", Audience: client.LinkAudience{Everyone: ptr(true)}})
	status(t, denied, denied.Body, http.StatusForbidden, "forbidden")
	read, _ := people.GetLinkWithResponse(ctx, l.Id)
	status(t, read, read.Body, http.StatusOK, "")
	del, _ := people.DeleteLinkWithResponse(ctx, l.Id, &client.DeleteLinkParams{IfMatch: "*"})
	status(t, del, del.Body, http.StatusForbidden, "forbidden")
	del, _ = c.DeleteLinkWithResponse(ctx, l.Id, &client.DeleteLinkParams{IfMatch: "*"})
	status(t, del, del.Body, http.StatusNoContent, "")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action LIKE 'link.%'`); n != 4 {
		t.Errorf("%d link events audited", n)
	}

}

func TestIntegrationApplicationLauncherFields(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("apps", directory.RoleAppManager)
	app := func(name, launch string) *client.CreateApplicationResponse {
		res, _ := c.CreateApplicationWithResponse(ctx, client.ApplicationFields{
			Name: name, Type: client.Spa, RedirectUris: &[]string{"https://" + name + ".example/cb"}, LaunchUrl: &launch,
		})
		return res
	}
	res := app("wiki", "https://wiki.example/")
	status(t, res, res.Body, http.StatusCreated, "")
	if !deref(res.JSON201.ShowInLauncher) {
		t.Error("show_in_launcher does not default to true")
	}
	res = app("local", "http://localhost:3000/")
	status(t, res, res.Body, http.StatusCreated, "")
	res = app("plain", "http://wiki.example/")
	status(t, res, res.Body, http.StatusUnprocessableEntity, "invalid")

}
