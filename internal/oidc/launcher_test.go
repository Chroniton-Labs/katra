package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/directory/icontest"
	"github.com/chroniton-labs/katra/internal/session"
)

// tile is the part of a /me/apps entry a test compares.
type tile struct {
	kind, name, category, open string
	icon                       any
	signsIn                    bool
}

func (e *env) myApps(token string) []tile {
	e.t.Helper()
	var out []tile
	for _, it := range items(e.wantCall(http.MethodGet, "/me/apps", token, "", http.StatusOK, "")) {
		out = append(out, tile{
			kind: it["kind"].(string), name: it["display_name"].(string), category: it["category"].(string),
			open: it["open_url"].(string), icon: it["icon_url"], signsIn: it["signs_in"].(bool),
		})
	}
	return out
}

// Pins are the person's own order of what their launcher holds: kept across
// sign-ins, without a step-up, and never holding or revealing anything else.
func TestIntegrationLauncherPins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	staff, err := e.dir.CreateGroup(ctx, system, directory.GroupSpec{Name: "staff"})
	if err != nil {
		t.Fatal(err)
	}
	ada, bob := e.person("ada"), e.person("bob")
	member := directory.Member{Kind: directory.MemberUser, ID: ada.ID}
	if err := e.dir.AddMember(ctx, system, staff.ID, member); err != nil {
		t.Fatal(err)
	}
	wiki := e.app("wiki", func(s *directory.ApplicationSpec) {
		s.LaunchURL, s.ShowInLauncher = "https://wiki.example/", true
		s.AccessPolicyID = e.policy("staff", nil, access.Rule{Effect: access.Allow, Groups: []uuid.UUID{staff.ID}})
	})
	docs, err := e.dir.CreateLink(ctx, system, directory.LinkSpec{Name: "docs", URL: "https://docs.example/", ShowInLauncher: true, Everyone: true})
	if err != nil {
		t.Fatal(err)
	}
	put := func(token string, status int, problem string, ids ...uuid.UUID) map[string]any {
		t.Helper()
		body, err := json.Marshal(map[string]any{"pinned": ids})
		if err != nil {
			t.Fatal(err)
		}
		return e.wantCall(http.MethodPut, "/me/launcher", token, string(body), status, problem)
	}
	pins := func(out map[string]any) []string {
		got := []string{}
		for _, id := range out["pinned"].([]any) {
			got = append(got, id.(string))
		}
		return got
	}
	read := func(token string) []string {
		t.Helper()
		return pins(e.wantCall(http.MethodGet, "/me/apps", token, "", http.StatusOK, ""))
	}
	adas := e.consoleSignIn(e.signIn(ada, session.AssuranceMFA, e.clock.Add(-2*time.Hour), nil)).AccessToken
	bobs := e.consoleSignIn(e.signIn(bob, session.AssurancePasskey, e.clock, nil)).AccessToken

	if got := read(adas); len(got) != 0 {
		t.Errorf("pinned before pinning: %v", got)
	}
	// An old sign-in is enough here, though not for the rest of /me/. An
	// unknown ID and one of an app Bob can't see are left out alike.
	want := []string{docs.ID.String(), wiki.ID.String()}
	if got := pins(put(adas, http.StatusOK, "", docs.ID, uuid.New(), wiki.ID)); !slices.Equal(got, want) {
		t.Errorf("pinned %v, want %v", got, want)
	}
	e.wantCall(http.MethodPost, "/me/sessions:endOthers", adas, `{}`, http.StatusForbidden, "step-up-required")
	if got := pins(put(bobs, http.StatusOK, "", wiki.ID, uuid.New(), docs.ID)); !slices.Equal(got, want[:1]) {
		t.Errorf("Bob pinned %v, want only the link", got)
	}
	put(adas, http.StatusUnprocessableEntity, "invalid", docs.ID, docs.ID)
	put(adas, http.StatusConflict, "pin-limit", make([]uuid.UUID, directory.MaxPins+1)...)
	e.wantCall(http.MethodPut, "/me/launcher", adas, `{}`, http.StatusUnprocessableEntity, "invalid")
	e.wantCall(http.MethodPut, "/me/launcher", e.serviceToken(e.serviceAccount("robot", directory.RoleAdmin)), `{"pinned":[]}`, http.StatusForbidden, "forbidden")

	// They follow the person to another browser, in order.
	other := e.consoleSignIn(e.signIn(ada, session.AssurancePasskey, e.clock, nil)).AccessToken
	if got := read(other); !slices.Equal(got, want) {
		t.Errorf("on another browser: %v, want %v", got, want)
	}
	// Once the policy no longer admits her, the pin is gone from view.
	if err := e.dir.RemoveMember(ctx, system, staff.ID, member); err != nil {
		t.Fatal(err)
	}
	if got := read(other); !slices.Equal(got, want[:1]) {
		t.Errorf("after losing the wiki: %v", got)
	}
	// A change she makes meanwhile keeps the hidden pin, which returns with
	// her access; the app's deletion ends it.
	if got := pins(put(other, http.StatusOK, "", docs.ID)); !slices.Equal(got, want[:1]) {
		t.Errorf("a change while the wiki is hidden: %v", got)
	}
	if err := e.dir.AddMember(ctx, system, staff.ID, member); err != nil {
		t.Fatal(err)
	}
	if got := read(other); !slices.Equal(got, want) {
		t.Errorf("with the wiki back: %v, want %v", got, want)
	}
	if err := e.dir.DeleteApplication(ctx, system, wiki.ID, wiki.Version); err != nil {
		t.Fatal(err)
	}
	put(other, http.StatusOK, "", docs.ID)
	if n := e.count(`SELECT cardinality(pinned) FROM launcher_preferences WHERE user_id = $1`, ada.ID); n != 1 {
		t.Errorf("%d pins stored after the wiki was deleted", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action LIKE '%launcher%'`); n != 0 {
		t.Errorf("%d pin changes audited", n)
	}
}

func TestIntegrationMyApps(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	group := func(name string) uuid.UUID {
		g, err := e.dir.CreateGroup(ctx, system, directory.GroupSpec{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	join := func(g uuid.UUID, m directory.Member) {
		if err := e.dir.AddMember(ctx, system, g, m); err != nil {
			t.Fatal(err)
		}
	}
	family, kids, admins := group("family"), group("kids"), group("admins")
	ada, bob := e.person("ada"), e.person("bob")
	// Ada is in family only through kids.
	join(kids, directory.Member{Kind: directory.MemberUser, ID: ada.ID})
	join(family, directory.Member{Kind: directory.MemberGroup, ID: kids})

	launcher := func(category string, mod func(*directory.ApplicationSpec)) func(*directory.ApplicationSpec) {
		return func(s *directory.ApplicationSpec) {
			s.LaunchURL, s.ShowInLauncher, s.Category = "https://"+s.Name+".example/", true, category
			if mod != nil {
				mod(s)
			}
		}
	}
	// A policy's requirements do not hide a tile; its subjects do.
	wiki := e.app("wiki", launcher("Knowledge", func(s *directory.ApplicationSpec) {
		s.AccessPolicyID = e.policy("wiki-family", nil,
			access.Rule{Effect: access.Allow, Groups: []uuid.UUID{family}, Assurance: access.Passkey, MaxAge: time.Minute})
	}))
	wiki, err := e.dir.SetApplicationIcon(ctx, system, wiki.ID, wiki.Version, directory.IconUpload{ContentType: directory.IconPNG, Data: icontest.PNG(32, 32)})
	if err != nil {
		t.Fatal(err)
	}
	e.app("media", launcher("", func(s *directory.ApplicationSpec) {
		s.AccessPolicyID = e.policy("media-no-kids", nil,
			access.Rule{Effect: access.Deny, Groups: []uuid.UUID{kids}}, everyone)
	}))
	e.app("sso", launcher("Knowledge", func(s *directory.ApplicationSpec) {
		s.InitiateLoginURI = "https://sso.example/start"
	}))
	e.app("off", launcher("", func(s *directory.ApplicationSpec) { s.Disabled = true }))
	e.app("hidden", launcher("", func(s *directory.ApplicationSpec) { s.ShowInLauncher = false }))
	e.app("nowhere", launcher("", func(s *directory.ApplicationSpec) { s.LaunchURL = "" }))
	e.app("nobody", launcher("", func(s *directory.ApplicationSpec) { s.AccessPolicyID = nil }))
	// The console admits everyone; with a launch URL it would still not be listed.
	if _, err := e.st.Pool().Exec(ctx, `UPDATE applications SET launch_url = 'https://console.example/', show_in_launcher = true WHERE id = $1`,
		directory.ConsoleID); err != nil {
		t.Fatal(err)
	}

	link := func(name, category string, show bool, groups ...uuid.UUID) {
		if _, err := e.dir.CreateLink(ctx, system, directory.LinkSpec{
			Name: strings.ToLower(name), DisplayName: name, URL: "https://" + strings.ToLower(name) + ".example/", Category: category,
			ShowInLauncher: show, Everyone: len(groups) == 0, Groups: groups,
		}); err != nil {
			t.Fatal(err)
		}
	}
	link("Router", "Network", true, family)
	link("Docs", "", true)
	link("Vault", "Network", true, admins)
	link("Old", "", false)

	adas := e.consoleSignIn(e.signIn(ada, session.AssuranceMFA, e.clock, nil)).AccessToken
	bobs := e.consoleSignIn(e.signIn(bob, session.AssurancePasskey, e.clock, nil)).AccessToken
	iconURL := wiki.Icon.Path()
	want := []tile{
		{"application", "The sso", "Knowledge", "/oauth2/launch/sso", nil, true},
		{"application", "The wiki", "Knowledge", "https://wiki.example/", iconURL, true},
		{"link", "Router", "Network", "https://router.example/", nil, false},
		{"link", "Docs", "", "https://docs.example/", nil, false},
	}
	if got := e.myApps(adas); !slices.Equal(got, want) {
		t.Errorf("Ada's apps:\n got %v\nwant %v", got, want)
	}
	want = []tile{
		{"application", "The sso", "Knowledge", "/oauth2/launch/sso", nil, true},
		{"link", "Docs", "", "https://docs.example/", nil, false},
		{"application", "The media", "", "https://media.example/", nil, true},
	}
	if got := e.myApps(bobs); !slices.Equal(got, want) {
		t.Errorf("Bob's apps:\n got %v\nwant %v", got, want)
	}

	// Only people have a launcher.
	sa := e.serviceAccount("terraform", directory.RoleAdmin)
	e.wantCall(http.MethodGet, "/me/apps", e.serviceToken(sa), "", http.StatusForbidden, "forbidden")

}
