// Package access decides whether a subject may use an application, under the
// application's access policy (DESIGN.md sections 5 and 6). It is pure: the
// caller resolves group membership and the session first.
//
// Rules are evaluated in order and the first whose subjects match decides.
// A matching deny rule denies. A matching allow rule allows if its
// requirements (assurance level, freshness) are met, and otherwise asks for a
// step-up: signing in again, more strongly or more recently. No matching rule,
// or no policy at all, denies.
package access

import (
	"slices"
	"time"

	"github.com/google/uuid"
)

// Assurance is how strongly a person signed in (section 6).
type Assurance string

// Assurance levels, weakest first.
const (
	MFA      Assurance = "mfa"
	Passkey  Assurance = "passkey"
	Hardware Assurance = "hardware"
)

// Rank orders levels; 0 for an unknown one.
func (a Assurance) Rank() int {
	switch a {
	case MFA:
		return 1
	case Passkey:
		return 2
	case Hardware:
		return 3
	}
	return 0
}

// Valid reports whether a is a known level.
func (a Assurance) Valid() bool { return a.Rank() > 0 }

// ACR is the acr claim value for a level.
func (a Assurance) ACR() string { return "urn:katra:acr:" + string(a) }

// Effects.
const (
	Allow = "allow"
	Deny  = "deny"
)

// Rule is one line of a policy.
type Rule struct {
	Effect          string
	Everyone        bool
	Groups          []uuid.UUID
	ServiceAccounts []uuid.UUID
	// Requirements, allow rules only. Zero values mean none.
	Assurance Assurance
	MaxAge    time.Duration
}

// Policy is an ordered list of rules.
type Policy struct {
	Rules []Rule
	// HardwareAAGUIDs are the authenticator models that count as hardware.
	HardwareAAGUIDs []uuid.UUID
	// RequirePostQuantum withholds tokens from applications that sign with
	// a classical algorithm (DESIGN.md section 7). The caller enforces it.
	RequirePostQuantum bool
}

// Subject is who is asking: a person or a service account, with every group
// they are in, nesting resolved.
type Subject struct {
	ServiceAccountID *uuid.UUID // nil for a person
	Groups           []uuid.UUID
}

// Session is a person's current sign-in. Service accounts have none.
type Session struct {
	Assurance Assurance
	AuthTime  time.Time
	// AAGUID is the authenticator model of the passkey used, if one was.
	AAGUID *uuid.UUID
}

// Requirement is what a step-up must achieve.
type Requirement struct {
	Assurance Assurance
	MaxAge    time.Duration
}

// Decision is the outcome.
type Decision struct {
	Allowed bool
	// Rule is the index of the deciding rule, -1 when none matched.
	Rule int
	// StepUp is set when an allow rule matched but its requirements were not
	// met: signing in again to meet it would allow.
	StepUp *Requirement
}

// Decide applies p to subject s with session sess (nil for a service account)
// at time now. A nil policy denies.
func Decide(p *Policy, s Subject, sess *Session, now time.Time) Decision {
	if p == nil {
		return Decision{Rule: -1}
	}
	i := Deciding(p, s)
	if i < 0 {
		return Decision{Rule: -1}
	}
	r := p.Rules[i]
	if r.Effect != Allow {
		return Decision{Rule: i}
	}
	if r.Assurance == "" && r.MaxAge == 0 {
		return Decision{Allowed: true, Rule: i}
	}
	if sess == nil {
		// A service account cannot sign in again more strongly.
		return Decision{Rule: i}
	}
	if met(r, p, sess, now) {
		return Decision{Allowed: true, Rule: i}
	}
	return Decision{Rule: i, StepUp: &Requirement{Assurance: r.Assurance, MaxAge: r.MaxAge}}
}

// Deciding is the index of the rule that decides for s, the first whose
// subjects match; -1 for none, or a nil policy.
func Deciding(p *Policy, s Subject) int {
	if p == nil {
		return -1
	}
	return slices.IndexFunc(p.Rules, func(r Rule) bool { return r.matches(s) })
}

// Attainable reports whether some sign-in can meet what the rule requires.
// None reaches Hardware until passkey attestation is verified (DESIGN.md
// section 6), so a rule that requires it admits nobody.
func (r Rule) Attainable() bool { return r.Assurance != Hardware }

// Admits reports whether p lets s in by its subjects alone: the first rule
// whose subjects match is an allow rule, whatever it requires of a sign-in.
// The Apps launcher shows a tile on this (DESIGN.md section 11): a step-up
// can meet a requirement, so it does not hide one. A nil policy admits no
// one.
func Admits(p *Policy, s Subject) bool {
	i := Deciding(p, s)
	return i >= 0 && p.Rules[i].Effect == Allow
}

func (r Rule) matches(s Subject) bool {
	if r.Everyone {
		return true
	}
	if s.ServiceAccountID != nil && slices.Contains(r.ServiceAccounts, *s.ServiceAccountID) {
		return true
	}
	for _, g := range r.Groups {
		if slices.Contains(s.Groups, g) {
			return true
		}
	}
	return false
}

// Effective is the level a session reaches under p: a passkey from one of the
// policy's hardware models counts as hardware.
func Effective(p *Policy, sess *Session) Assurance {
	if sess.Assurance == Passkey && sess.AAGUID != nil && p != nil && slices.Contains(p.HardwareAAGUIDs, *sess.AAGUID) {
		return Hardware
	}
	if sess.Assurance == Hardware {
		// Hardware is decided per policy, never carried by the session alone.
		return Passkey
	}
	return sess.Assurance
}

func met(r Rule, p *Policy, sess *Session, now time.Time) bool {
	if r.Assurance != "" && Effective(p, sess).Rank() < r.Assurance.Rank() {
		return false
	}
	if r.MaxAge > 0 && now.Sub(sess.AuthTime) > r.MaxAge {
		return false
	}
	return true
}
