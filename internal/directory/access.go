package directory

import (
	"context"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Outcomes of asking whether a person may open an application, before they
// sign in: what a rule requires of the sign-in is listed, not judged.
const (
	AccessAllowed        = "allowed"
	AccessDenied         = "denied"           // the deciding rule denies
	AccessNoRule         = "no-rule"          // no rule names them
	AccessNoPolicy       = "no-policy"        // nobody may
	AccessDisabled       = "disabled"         // the application is off
	AccessNotPostQuantum = "not-post-quantum" // it signs classically where that is refused
	AccessUnattainable   = "unattainable"     // the rule requires what no sign-in reaches
	AccessNoRedirect     = "no-redirect-uri"  // it has no address to return to yet
)

// AccessConfiguration is what of the configuration file decides access.
type AccessConfiguration struct {
	// RequirePostQuantum is oidc.require_post_quantum.
	RequirePostQuantum bool
	// ConsoleDisabled is the opposite of console.enabled.
	ConsoleDisabled bool
}

// ApplicationAccess is one application, and why it opens or does not.
type ApplicationAccess struct {
	Application Application
	Outcome     string
	// Policy is nil when the application has none.
	Policy *AccessPolicy
	// Rule is the index of the deciding rule in Policy, -1 for none.
	Rule int
	// Groups are those of the subject's that the deciding rule names.
	Groups []uuid.UUID
}

// RoleHeld is a role, and the group it comes through (nil: their own).
type RoleHeld struct {
	Role  string
	Group *uuid.UUID
}

// Access is what a person, or the members of a group, may open.
type Access struct {
	// Groups are every group they are in, nesting resolved.
	Groups []uuid.UUID
	// Direct are the groups a person is in by themselves.
	Direct       []uuid.UUID
	Roles        []RoleHeld
	Applications []ApplicationAccess
	Links        []Link
	// Names of the groups mentioned.
	Names map[uuid.UUID]string
}

// PersonAccess says what a person may open and why, deciding as a sign-in
// does.
func (d *Directory) PersonAccess(ctx context.Context, userID uuid.UUID, cfg AccessConfiguration) (Access, error) {
	q := d.st.Queries()
	if _, err := q.GetUser(ctx, userID); err != nil {
		return Access{}, mapErr(err)
	}
	groups, err := q.UserGroupIDs(ctx, &userID)
	if err != nil {
		return Access{}, mapErr(err)
	}
	out, err := accessOf(ctx, q, &userID, groups, cfg)
	if err != nil {
		return Access{}, mapErr(err)
	}
	out.Direct, err = q.UserDirectGroupIDs(ctx, &userID)
	return out, mapErr(err)
}

// GroupAccess says what being in a group unlocks: what its members may open
// because of it, or of a group it is inside, and not because everyone may.
func (d *Directory) GroupAccess(ctx context.Context, groupID uuid.UUID, cfg AccessConfiguration) (Access, error) {
	q := d.st.Queries()
	if _, err := q.GetGroup(ctx, groupID); err != nil {
		return Access{}, mapErr(err)
	}
	groups, err := q.GroupAndContaining(ctx, groupID)
	if err != nil {
		return Access{}, mapErr(err)
	}
	out, err := accessOf(ctx, q, nil, groups, cfg)
	if err != nil {
		return Access{}, mapErr(err)
	}
	out.Applications = slices.DeleteFunc(out.Applications, func(a ApplicationAccess) bool {
		return a.Outcome != AccessAllowed || len(a.Groups) == 0 || opensToAll(a.Policy.Policy())
	})
	out.Links = slices.DeleteFunc(out.Links, func(l Link) bool { return l.Everyone })
	return out, nil
}

// opensToAll reports whether someone in no group gets in too.
func opensToAll(p *access.Policy) bool {
	i := access.Deciding(p, access.Subject{})
	return i >= 0 && p.Rules[i].Effect == access.Allow && p.Rules[i].Attainable()
}

func accessOf(ctx context.Context, q *db.Queries, userID *uuid.UUID, groups []uuid.UUID, cfg AccessConfiguration) (Access, error) {
	if groups == nil {
		groups = []uuid.UUID{}
	}
	out := Access{Groups: groups}
	roles, err := q.RolesHeld(ctx, db.RolesHeldParams{UserID: userID, Groups: groups})
	if err != nil {
		return out, err
	}
	for _, r := range roles {
		out.Roles = append(out.Roles, RoleHeld{Role: r.Role, Group: r.GroupID})
	}
	apps, err := q.AllApplications(ctx)
	if err != nil {
		return out, err
	}
	policies := map[uuid.UUID]*AccessPolicy{}
	for _, row := range apps {
		a := ApplicationAccess{Application: applicationFrom(row, nil), Rule: -1}
		if id := row.AccessPolicyID; id != nil {
			if policies[*id] == nil {
				stored, err := q.GetAccessPolicy(ctx, *id)
				if err != nil {
					return out, err
				}
				p, err := readPolicy(ctx, q, stored)
				if err != nil {
					return out, err
				}
				policies[*id] = &p
			}
			a.Policy = policies[*id]
		}
		a.decide(groups, cfg)
		out.Applications = append(out.Applications, a)
	}
	links, err := q.LauncherLinks(ctx, groups)
	if err != nil {
		return out, err
	}
	shownThrough, err := q.LinkGroupsAmong(ctx, groups)
	if err != nil {
		return out, err
	}
	through := map[uuid.UUID][]uuid.UUID{}
	for _, g := range shownThrough {
		through[g.LinkID] = append(through[g.LinkID], g.GroupID)
	}
	for _, l := range links {
		out.Links = append(out.Links, linkFrom(l, through[l.ID]))
	}
	names, err := q.AuditNames(ctx, groups)
	if err != nil {
		return out, err
	}
	out.Names = make(map[uuid.UUID]string, len(names))
	for _, n := range names {
		out.Names[n.ID] = n.Name
	}
	return out, nil
}

// decide sets the outcome for someone in groups.
func (a *ApplicationAccess) decide(groups []uuid.UUID, cfg AccessConfiguration) {
	if a.Policy != nil {
		p := a.Policy.Policy()
		if a.Rule = access.Deciding(p, access.Subject{Groups: groups}); a.Rule >= 0 {
			for _, g := range p.Rules[a.Rule].Groups {
				if slices.Contains(groups, g) {
					a.Groups = append(a.Groups, g)
				}
			}
		}
	}
	app := a.Application
	console := app.ID == ConsoleID
	classical := !signing.Algorithm(a.Application.SigningAlgorithm).PostQuantum()
	switch {
	case app.Disabled || console && cfg.ConsoleDisabled:
		a.Outcome = AccessDisabled
	case a.Policy == nil:
		a.Outcome = AccessNoPolicy
	case a.Rule < 0:
		a.Outcome = AccessNoRule
	case a.Policy.Rules[a.Rule].Effect != access.Allow:
		a.Outcome = AccessDenied
	case !a.Policy.Rules[a.Rule].Attainable():
		a.Outcome = AccessUnattainable
	case !console && slices.Contains(app.GrantTypes, GrantAuthorizationCode) && len(app.RedirectURIs) == 0:
		// The console's are derived, not stored.
		a.Outcome = AccessNoRedirect
	case classical && (cfg.RequirePostQuantum || a.Policy.RequirePostQuantum):
		a.Outcome = AccessNotPostQuantum
	default:
		a.Outcome = AccessAllowed
	}
}

// maxPasskeyName is passkey.MaxNicknameLen, which registration enforces.
const maxPasskeyName = 64

// RenameOwnPasskey changes what a person calls one of their passkeys.
func (d *Directory) RenameOwnPasskey(ctx context.Context, actor audit.Actor, userID, credentialID uuid.UUID, name string) error {
	name = strings.TrimSpace(name)
	switch {
	case name == "" || utf8.RuneCountInString(name) > maxPasskeyName:
		return invalid("nickname", "1 to %d characters", maxPasskeyName)
	case !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl):
		return invalid("nickname", "plain text on one line")
	}
	return d.tx(ctx, func(q *db.Queries) error {
		n, err := q.RenamePasskey(ctx, db.RenamePasskeyParams{ID: credentialID, UserID: userID, Nickname: name})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return d.rec.Record(ctx, q, actor.Event("passkey.rename", "user", userID.String(), map[string]any{"credential_id": credentialID.String()}))
	})
}
