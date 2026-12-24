package api_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/directory"
)

// What people may open and why, and what a group unlocks. staff contains
// engineering, which contains Ada; Bob is in no group.
func TestIntegrationAccess(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("robot", directory.RoleAuditor)
	nobody, _ := e.account("nobody")
	ada, bob := e.person("ada", true), e.person("bob", true)
	staff, eng, guests := e.group("staff"), e.group("engineering"), e.group("guests")
	e.join(staff, directory.Member{Kind: directory.MemberGroup, ID: eng})
	e.join(eng, directory.Member{Kind: directory.MemberUser, ID: ada})
	e.bind(directory.MemberGroup, staff, directory.RoleAuditor)
	policy := func(name string, pq bool, rules ...access.Rule) *uuid.UUID {
		t.Helper()
		p, err := e.dir.CreateAccessPolicy(ctx, system, directory.AccessPolicySpec{Name: name, Rules: rules, RequirePostQuantum: pq})
		if err != nil {
			t.Fatal(err)
		}
		return &p.ID
	}
	allow := func(g ...uuid.UUID) access.Rule { return access.Rule{Effect: access.Allow, Groups: g} }
	everyone := access.Rule{Effect: access.Allow, Everyone: true}
	strict := allow(staff, guests)
	strict.Assurance, strict.MaxAge = access.Passkey, time.Hour
	staffOnly := policy("staff-only", false, access.Rule{Effect: access.Deny, Groups: []uuid.UUID{guests}}, strict)
	keyOnly := allow(staff)
	keyOnly.Assurance = access.Hardware
	hw, err := e.dir.CreateAccessPolicy(ctx, system, directory.AccessPolicySpec{Name: "hw", Rules: []access.Rule{keyOnly}, HardwareAAGUIDs: []uuid.UUID{uuid.New()}})
	if err != nil {
		t.Fatal(err)
	}
	hardware := &hw.ID
	for _, a := range []directory.ApplicationSpec{
		{Name: "for-all", AccessPolicyID: policy("anyone", false, everyone)},
		{Name: "for-staff", AccessPolicyID: staffOnly},
		{Name: "no-eng", AccessPolicyID: policy("no-eng", false, access.Rule{Effect: access.Deny, Groups: []uuid.UUID{eng}}, everyone)},
		{Name: "off", AccessPolicyID: staffOnly, Disabled: true},
		{Name: "open-to-none"},
		{Name: "hardware", AccessPolicyID: hardware},
		{Name: "half-made", AccessPolicyID: staffOnly, RedirectURIs: []string{}},
		{Name: "easier-without", AccessPolicyID: policy("easier", false, allow(eng), everyone)},
		{Name: "classical", AccessPolicyID: policy("pq", true, allow(eng)), SigningAlgorithm: "RS256"},
	} {
		a.Type = "spa"
		if a.RedirectURIs == nil {
			a.RedirectURIs = []string{"https://app.example.com/cb"}
		}
		if _, err := e.dir.CreateApplication(ctx, system, a); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range []directory.LinkSpec{
		{Name: "router", URL: "https://router.example.com", ShowInLauncher: true, Everyone: true},
		{Name: "nas", URL: "https://nas.example.com", ShowInLauncher: true, Groups: []uuid.UUID{staff, guests}},
	} {
		if _, err := e.dir.CreateLink(ctx, system, l); err != nil {
			t.Fatal(err)
		}
	}

	outcomes := func(apps []client.ApplicationAccess) map[string]client.AccessOutcome {
		out := map[string]client.AccessOutcome{}
		for _, a := range apps {
			out[a.Application.Name] = a.Outcome
		}
		return out
	}
	check := func(who string, got, want map[string]client.AccessOutcome) {
		t.Helper()
		for name, o := range want {
			if got[name] != o {
				t.Errorf("%s, %s: %q, want %q", who, name, got[name], o)
			}
		}
	}
	res, _ := c.GetUserAccessWithResponse(ctx, ada)
	status(t, res, res.Body, http.StatusOK, "")
	a := res.JSON200
	check("ada", outcomes(a.Applications), map[string]client.AccessOutcome{
		"for-all": client.OutcomeAllowed, "for-staff": client.OutcomeAllowed, "no-eng": client.OutcomeDenied,
		"off": client.OutcomeDisabled, "open-to-none": client.OutcomeNoPolicy, "classical": client.OutcomeNotPostQuantum,
		"hardware": client.OutcomeUnattainable, "half-made": client.OutcomeNoRedirectURI, "easier-without": client.OutcomeAllowed,
		"Katra console": client.OutcomeAllowed,
	})
	for _, x := range a.Applications {
		if x.Application.Name != "for-staff" {
			continue
		}
		// The second rule, through staff, which she is in only by way of engineering.
		if x.Rule == nil || *x.Rule != 2 || len(x.Groups) != 1 || x.Groups[0].Name != "staff" || x.AccessPolicy.Name != "staff-only" ||
			x.Assurance == nil || *x.Assurance != "passkey" || x.MaxAge == nil || *x.MaxAge != 3600 {
			t.Errorf("why ada opens for-staff: %+v", x)
		}
	}
	if len(a.Groups) != 2 || a.Groups[0].Name != "engineering" || !a.Groups[0].Direct || a.Groups[1].Direct {
		t.Errorf("ada's groups: %+v", a.Groups)
	}
	if len(a.Roles) != 1 || a.Roles[0].Group == nil || a.Roles[0].Group.Id != staff {
		t.Errorf("ada's roles: %+v", a.Roles)
	}
	if len(a.Links) != 2 || a.Links[0].Link.Name != "nas" || len(a.Links[0].Groups) != 1 || a.Links[0].Groups[0].Id != staff || len(a.Links[1].Groups) != 0 {
		t.Errorf("ada's links: %+v", a.Links)
	}
	res, _ = c.GetUserAccessWithResponse(ctx, bob)
	check("bob", outcomes(res.JSON200.Applications), map[string]client.AccessOutcome{
		"for-all": client.OutcomeAllowed, "for-staff": client.OutcomeNoRule, "no-eng": client.OutcomeAllowed,
	})

	// Engineering unlocks what staff does; not what everyone gets, nor what
	// it is refused.
	g, _ := c.GetGroupAccessWithResponse(ctx, eng)
	status(t, g, g.Body, http.StatusOK, "")
	if u := g.JSON200; len(u.Applications) != 1 || u.Applications[0].Application.Name != "for-staff" || len(u.Links) != 1 || u.Links[0].Link.Name != "nas" ||
		len(u.Roles) != 1 || len(u.Inside) != 1 || u.Inside[0].Id != staff {
		t.Errorf("engineering unlocks %s", g.Body)
	}
	// Guests are denied by the first rule before the second would allow them.
	g, _ = c.GetGroupAccessWithResponse(ctx, guests)
	if u := g.JSON200; len(u.Applications) != 0 || len(u.Links) != 1 || len(u.Roles) != 0 || len(u.Inside) != 0 {
		t.Errorf("guests unlock %s", g.Body)
	}

	// Reading takes a role, and a person or group that exists.
	denied, _ := nobody.GetUserAccessWithResponse(ctx, ada)
	status(t, denied, denied.Body, http.StatusForbidden, "forbidden")
	gone, _ := c.GetUserAccessWithResponse(ctx, uuid.New())
	status(t, gone, gone.Body, http.StatusNotFound, "not-found")
	noGroup, _ := c.GetGroupAccessWithResponse(ctx, uuid.New())
	status(t, noGroup, noGroup.Body, http.StatusNotFound, "not-found")

	// One person's activity, for whoever reads the log, on its own.
	events, _ := c.ListAuditEventsWithResponse(ctx, &client.ListAuditEventsParams{UserId: &ada})
	status(t, events, events.Body, http.StatusOK, "")
	both, _ := c.ListAuditEventsWithResponse(ctx, &client.ListAuditEventsParams{UserId: &ada, Action: ptr("user.create")})
	status(t, both, both.Body, http.StatusBadRequest, "bad-request")
}

// The post-quantum posture and the first-steps checklist, from what is there.
func TestIntegrationPosture(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	c, _ := e.account("robot", directory.RoleAuditor)
	for _, a := range []directory.ApplicationSpec{
		{Name: "modern", Type: "spa", SigningAlgorithm: "ML-DSA-65"}, {Name: "legacy", Type: "spa", SigningAlgorithm: "RS256"},
		{Name: "off", Type: "spa", SigningAlgorithm: "ES256", Disabled: true},
	} {
		if _, err := e.dir.CreateApplication(ctx, system, a); err != nil {
			t.Fatal(err)
		}
	}
	ada, bob, off := e.person("ada", true), e.person("bob", true), e.person("off", true)
	e.credential(ada, "passkey", -7)
	e.credential(ada, "passkey", -49)
	e.credential(bob, "passkey", -7)
	e.credential(off, "passkey", -7)
	e.exec(`UPDATE users SET status = 'disabled' WHERE id = $1`, off)
	_, robot := e.account("signer")
	for alg, expiry := range map[string]any{"ES256": nil, "ML-DSA-65": nil, "RS256": time.Now().Add(-time.Hour)} {
		e.exec(`INSERT INTO client_keys (id, service_account_id, kind, public_jwk, algorithm, expiry) VALUES ($1, $2, 'public_key', '{}', $3, $4)`, uuid.New(), robot, alg, expiry)
	}
	res, _ := c.GetPostQuantumWithResponse(ctx)
	status(t, res, res.Body, http.StatusOK, "")
	p := res.JSON200
	if len(p.ClassicalApplications) != 1 || p.ClassicalApplications[0].Name != "legacy" {
		t.Errorf("classical applications: %+v", p.ClassicalApplications)
	}
	// The console and modern; not the one that is off.
	if len(p.Signing) != 2 || p.Signing[0].Algorithm != "ML-DSA-65" || !p.Signing[0].PostQuantum || p.Signing[0].Applications != 2 || p.Signing[1].PostQuantum {
		t.Errorf("signing: %+v", p.Signing)
	}
	if len(p.ClassicalKeys) != 1 || p.ClassicalKeys[0].Owner.Name != "signer" || p.ClassicalKeys[0].Algorithm != "ES256" {
		t.Errorf("classical keys: %+v", p.ClassicalKeys)
	}
	if k := p.Passkeys; k.PostQuantum != 1 || k.Classical != 2 || len(k.ClassicalOnly) != 1 || k.ClassicalOnly[0].Id != bob {
		t.Errorf("passkeys: %+v", k)
	}
	if !p.Database.PostQuantum || p.Database.KeyExchange == "" {
		t.Errorf("the test database is post-quantum, said to be %+v", p.Database)
	}
}
