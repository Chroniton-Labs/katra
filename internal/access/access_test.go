package access

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDecide(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	family, kids, robots := uuid.New(), uuid.New(), uuid.New()
	ci := uuid.New()
	yubikey := uuid.New()

	policy := &Policy{
		HardwareAAGUIDs: []uuid.UUID{yubikey},
		Rules: []Rule{
			{Effect: Deny, Groups: []uuid.UUID{kids}},
			{Effect: Allow, Groups: []uuid.UUID{family}, Assurance: Passkey, MaxAge: 12 * time.Hour},
			{Effect: Allow, ServiceAccounts: []uuid.UUID{ci}},
			{Effect: Allow, Groups: []uuid.UUID{robots}, Assurance: MFA},
		},
	}
	person := func(groups ...uuid.UUID) Subject { return Subject{Groups: groups} }
	passkey := &Session{Assurance: Passkey, AuthTime: now.Add(-time.Hour)}

	cases := map[string]struct {
		policy  *Policy
		subject Subject
		session *Session
		allowed bool
		rule    int
		stepUp  *Requirement
	}{
		"no policy denies":                    {nil, person(family), passkey, false, -1, nil},
		"no matching rule denies":             {policy, person(uuid.New()), passkey, false, -1, nil},
		"first match wins: deny before allow": {policy, person(family, kids), passkey, false, 0, nil},
		"allow when requirements are met":     {policy, person(family), passkey, true, 1, nil},
		"too weak asks for a step-up": {policy, person(family), &Session{Assurance: MFA, AuthTime: now},
			false, 1, &Requirement{Assurance: Passkey, MaxAge: 12 * time.Hour}},
		"too old asks for a step-up": {policy, person(family), &Session{Assurance: Passkey, AuthTime: now.Add(-13 * time.Hour)},
			false, 1, &Requirement{Assurance: Passkey, MaxAge: 12 * time.Hour}},
		"service account named directly": {policy, Subject{ServiceAccountID: &ci}, nil, true, 2, nil},
		"service account cannot step up": {policy, Subject{ServiceAccountID: new(uuid.New()), Groups: []uuid.UUID{robots}}, nil, false, 3, nil},
		"everyone matches anyone":        {&Policy{Rules: []Rule{{Effect: Allow, Everyone: true}}}, person(), passkey, true, 0, nil},
		"everyone deny blocks the rest":  {&Policy{Rules: []Rule{{Effect: Deny, Everyone: true}, {Effect: Allow, Groups: []uuid.UUID{family}}}}, person(family), passkey, false, 0, nil},
		"empty policy denies":            {&Policy{}, person(family), passkey, false, -1, nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := Decide(c.policy, c.subject, c.session, now)
			if d.Allowed != c.allowed || d.Rule != c.rule {
				t.Fatalf("allowed %v by rule %d, want %v by rule %d", d.Allowed, d.Rule, c.allowed, c.rule)
			}
			if (d.StepUp == nil) != (c.stepUp == nil) || (d.StepUp != nil && *d.StepUp != *c.stepUp) {
				t.Fatalf("step-up %+v, want %+v", d.StepUp, c.stepUp)
			}
		})
	}

}

func TestHardwareIsPerPolicy(t *testing.T) {
	t.Parallel()
	now := time.Now()
	yubikey, phone := uuid.New(), uuid.New()
	p := &Policy{HardwareAAGUIDs: []uuid.UUID{yubikey}, Rules: []Rule{{Effect: Allow, Everyone: true, Assurance: Hardware}}}

	if d := Decide(p, Subject{}, &Session{Assurance: Passkey, AAGUID: &yubikey, AuthTime: now}, now); !d.Allowed {
		t.Fatal("a listed authenticator should count as hardware")
	}
	if d := Decide(p, Subject{}, &Session{Assurance: Passkey, AAGUID: &phone, AuthTime: now}, now); d.Allowed || d.StepUp == nil {
		t.Fatal("an unlisted authenticator should need a step-up")
	}
	// A session cannot claim hardware on its own: only a policy grants it.
	if d := Decide(p, Subject{}, &Session{Assurance: Hardware, AuthTime: now}, now); d.Allowed {
		t.Fatal("a session's own hardware claim was trusted")
	}

}

func TestRank(t *testing.T) {
	t.Parallel()
	if MFA.Rank() >= Passkey.Rank() || Passkey.Rank() >= Hardware.Rank() || Assurance("x").Valid() {
		t.Fatal("levels out of order")
	}
	if Passkey.ACR() != "urn:katra:acr:passkey" {
		t.Fatal(Passkey.ACR())
	}

}

func TestAdmits(t *testing.T) {
	t.Parallel()
	family, kids := uuid.New(), uuid.New()
	policy := &Policy{Rules: []Rule{
		{Effect: Deny, Groups: []uuid.UUID{kids}},
		{Effect: Allow, Groups: []uuid.UUID{family}, Assurance: Hardware, MaxAge: time.Minute},
	}}
	for name, c := range map[string]struct {
		policy *Policy
		groups []uuid.UUID
		want   bool
	}{
		"requirements do not matter": {policy, []uuid.UUID{family}, true},
		"a deny rule hides":          {policy, []uuid.UUID{family, kids}, false},
		"no matching rule":           {policy, []uuid.UUID{uuid.New()}, false},
		"no policy":                  {nil, []uuid.UUID{family}, false},
	} {
		if got := Admits(c.policy, Subject{Groups: c.groups}); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}

}
