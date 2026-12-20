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

func setLinkIcon(t *testing.T, c *client.ClientWithResponses, id uuid.UUID, etag, contentType string, data []byte) *client.SetLinkIconResponse {
	t.Helper()
	res, err := c.SetLinkIconWithBodyWithResponse(context.Background(), id, &client.SetLinkIconParams{IfMatch: etag}, contentType, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func setAppIcon(t *testing.T, c *client.ClientWithResponses, id uuid.UUID, etag, contentType string, data []byte) *client.SetApplicationIconResponse {
	t.Helper()
	res, err := c.SetApplicationIconWithBodyWithResponse(context.Background(), id, &client.SetApplicationIconParams{IfMatch: etag},
		contentType, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// served checks that url serves exactly data as an image of contentType,
// with the headers that keep it an image.
func (e *env) served(url, contentType string, data []byte) {
	e.t.Helper()
	code, h, body := e.fetch(url)
	if code != http.StatusOK || !bytes.Equal(body, data) || h.Get("Content-Type") != contentType ||
		h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
		h.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		e.t.Errorf("%s: served %d %v", url, code, h)
	}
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

// Icons belong to the application or link they show: set, replaced and
// removed as a versioned write of their owner, stored once however many
// owners show the same image, and deleted once none does.
func TestIntegrationIcons(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("apps", directory.RoleAppManager)
	people, _ := e.account("people", directory.RoleUserManager)

	created, _ := c.CreateLinkWithResponse(ctx, client.LinkFields{
		Name: "router", Url: "https://router.example", Audience: client.LinkAudience{Everyone: ptr(true)},
	})
	status(t, created, created.Body, http.StatusCreated, "")
	link := *created.JSON201
	if link.IconUrl != nil || link.IconSha256 != nil {
		t.Fatalf("a new link shows an icon: %s", created.Body)
	}
	madeApp, _ := c.CreateApplicationWithResponse(ctx, client.ApplicationFields{
		Name: "wiki", Type: client.Spa, RedirectUris: &[]string{"https://wiki.example/cb"},
	})
	status(t, madeApp, madeApp.Body, http.StatusCreated, "")
	app := *madeApp.JSON201

	// Each accepted image replaces the last; the one before, which nothing
	// else shows, is gone at once.
	png := icontest.PNG(64, 64)
	var previous string
	for _, a := range []struct {
		name, contentType string
		data              []byte
	}{
		{"png", directory.IconPNG, png},
		{"webp lossy", directory.IconWebP, icontest.WebPLossy(32, 32)},
		{"webp lossless", directory.IconWebP, icontest.WebPLossless(40, 20)},
		{"webp extended", directory.IconWebP, icontest.WebPExtended(256, 256)},
	} {
		res := setLinkIcon(t, c, link.Id, link.Etag, a.contentType+"; charset=binary", a.data)
		status(t, res, res.Body, http.StatusOK, "")
		l := res.JSON200
		// A PNG is stored encoded again; a WebP as uploaded.
		stored, _, _, err := directory.CheckIcon(a.contentType, a.data)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(stored)
		ext := map[string]string{directory.IconPNG: "png", directory.IconWebP: "webp"}[a.contentType]
		if deref(l.IconSha256) != hex.EncodeToString(sum[:]) || deref(l.IconUrl) != "/icons/"+deref(l.IconSha256)+"."+ext {
			t.Errorf("%s: %s", a.name, res.Body)
		}
		if l.Etag == link.Etag || res.HTTPResponse.Header.Get("ETag") != l.Etag {
			t.Errorf("%s: the link's etag did not move on: %s", a.name, l.Etag)
		}
		e.served(deref(l.IconUrl), a.contentType, stored)
		if previous != "" {
			if code, _, _ := e.fetch(previous); code != http.StatusNotFound {
				t.Errorf("%s: the image it replaced is still served: %d", a.name, code)
			}
		}
		previous, link = deref(l.IconUrl), *l
	}
	if n := e.count(`SELECT count(*) FROM icons`); n != 1 {
		t.Fatalf("%d images stored, want the link's only", n)
	}

	// Changing the link's fields keeps its icon.
	patched, _ := c.PatchLinkWithBodyWithResponse(ctx, link.Id, &client.PatchLinkParams{IfMatch: link.Etag},
		"application/merge-patch+json", strings.NewReader(`{"display_name":"Router"}`))
	status(t, patched, patched.Body, http.StatusOK, "")
	if deref(patched.JSON200.IconUrl) != previous {
		t.Fatalf("a patch dropped the icon: %s", patched.Body)
	}
	link = *patched.JSON200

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
		res := setAppIcon(t, c, app.Id, app.Etag, r.contentType, r.data)
		if res.StatusCode() != r.status {
			t.Errorf("%s: %d %s", r.name, res.StatusCode(), res.Body)
			continue
		}
		status(t, res, res.Body, r.status, r.problem)
	}
	// Like any write of the application: If-Match, and its current etag.
	noMatch := setAppIcon(t, c, app.Id, "", directory.IconPNG, png)
	status(t, noMatch, noMatch.Body, http.StatusPreconditionRequired, "precondition-required")
	stale := setAppIcon(t, c, app.Id, `"999"`, directory.IconPNG, png)
	status(t, stale, stale.Body, http.StatusPreconditionFailed, "version-mismatch")
	// Only the writers of applications and links change their icons.
	denied := setAppIcon(t, people, app.Id, "*", directory.IconPNG, png)
	status(t, denied, denied.Body, http.StatusForbidden, "forbidden")
	deniedDel, _ := people.DeleteLinkIconWithResponse(ctx, link.Id, &client.DeleteLinkIconParams{IfMatch: "*"})
	status(t, deniedDel, deniedDel.Body, http.StatusForbidden, "forbidden")
	console := setAppIcon(t, c, directory.ConsoleID, "*", directory.IconPNG, png)
	status(t, console, console.Body, http.StatusConflict, "reserved")
	consoleDel, _ := c.DeleteApplicationIconWithResponse(ctx, directory.ConsoleID, &client.DeleteApplicationIconParams{IfMatch: "*"})
	status(t, consoleDel, consoleDel.Body, http.StatusConflict, "reserved")
	gone := setAppIcon(t, c, uuid.New(), "*", directory.IconPNG, png)
	status(t, gone, gone.Body, http.StatusNotFound, "not-found")
	unchanged, _ := c.GetApplicationWithResponse(ctx, app.Id)
	if unchanged.JSON200.Etag != app.Etag || unchanged.JSON200.IconUrl != nil {
		t.Fatalf("a refused upload changed the application: %s", unchanged.Body)
	}

	// The same image on the application and on the link is stored once,
	// at one URL.
	res := setLinkIcon(t, c, link.Id, link.Etag, directory.IconPNG, png)
	status(t, res, res.Body, http.StatusOK, "")
	link = *res.JSON200
	set := setAppIcon(t, c, app.Id, app.Etag, directory.IconPNG, png)
	status(t, set, set.Body, http.StatusOK, "")
	app = *set.JSON200
	shared := deref(app.IconUrl)
	if shared == "" || deref(link.IconUrl) != shared || deref(app.IconSha256) != deref(link.IconSha256) {
		t.Fatalf("one image, two URLs: %s and %s", deref(app.IconUrl), deref(link.IconUrl))
	}
	if n := e.count(`SELECT count(*) FROM icons`); n != 1 {
		t.Fatalf("%d images stored, want 1", n)
	}
	if code, _, _ := e.fetch(previous); code != http.StatusNotFound {
		t.Errorf("the link's last image is still served: %d", code)
	}
	stored, _, _, err := directory.CheckIcon(directory.IconPNG, png)
	if err != nil {
		t.Fatal(err)
	}

	// Removing the link's icon keeps the image the application still shows.
	removed, _ := c.DeleteLinkIconWithResponse(ctx, link.Id, &client.DeleteLinkIconParams{IfMatch: link.Etag})
	status(t, removed, removed.Body, http.StatusOK, "")
	if removed.JSON200.IconUrl != nil || removed.JSON200.IconSha256 != nil || removed.JSON200.Etag == link.Etag {
		t.Fatalf("removed: %s", removed.Body)
	}
	e.served(shared, directory.IconPNG, stored)
	read, _ := people.GetLinkWithResponse(ctx, link.Id)
	if read.JSON200.IconUrl != nil {
		t.Fatalf("read after removing: %s", read.Body)
	}

	// Deleting the last owner deletes the image.
	del, _ := c.DeleteApplicationWithResponse(ctx, app.Id, &client.DeleteApplicationParams{IfMatch: app.Etag})
	status(t, del, del.Body, http.StatusNoContent, "")
	if n := e.count(`SELECT count(*) FROM icons`); n != 0 {
		t.Errorf("%d images left with no owner", n)
	}
	for _, path := range []string{
		shared,
		"/icons/" + strings.Repeat("0", 64) + ".png",
		strings.TrimSuffix(shared, ".png") + ".webp", // the right hash, the wrong type
		"/icons/" + strings.ToUpper(strings.TrimSuffix(strings.TrimPrefix(shared, "/icons/"), ".png")) + ".png",
		strings.TrimSuffix(shared, ".png"),
		"/icons/not-a-hash.png",
	} {
		// Not cached: the same image may be uploaded again.
		if code, h, _ := e.fetch(path); code != http.StatusNotFound || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d, Cache-Control %q", path, code, h.Get("Cache-Control"))
		}
	}

	// Each change is audited on its owner.
	for action, want := range map[string]int{"link.icon.set": 5, "link.icon.remove": 1, "application.icon.set": 1} {
		if n := e.count(`SELECT count(*) FROM audit_events WHERE action = $1 AND target_type = $2`, action, strings.Split(action, ".")[0]); n != want {
			t.Errorf("%d %s events, want %d", n, action, want)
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
		len(deref(l.Audience.Groups)) != 1 || l.IconUrl != nil {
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
