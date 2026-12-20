package directory

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Invitation states, derived from its times.
const (
	InvitationPending = "pending"
	InvitationUsed    = "used"
	InvitationExpired = "expired"
	InvitationRevoked = "revoked"
)

// maxInvitationGroups caps the groups one invitation adds its person to.
const maxInvitationGroups = 100

// Invitation is a one-time link to enroll or recover. Its token is shown
// only when it is created.
type Invitation struct {
	ID      uuid.UUID
	Purpose string // identity.PurposeEnroll or PurposeRecover
	UserID  uuid.UUID
	Groups  []uuid.UUID
	State   string
	// CreatedBy is the person or service account that issued it; nil for
	// the system (katra bootstrap) or an issuer since deleted.
	CreatedBy   *Member
	CreateTime  time.Time
	Expiry      time.Time
	UsedTime    *time.Time
	RevokedTime *time.Time
}

// NewPerson is who an enrollment invitation creates.
type NewPerson struct {
	Username    string
	DisplayName string
	Email       *string
	Locale      string
}

// InvitationSpec is a new invitation: for a new person (User, enroll only)
// or an existing one (UserID: an active person to recover, or one still
// invited for a new enrollment link).
type InvitationSpec struct {
	Purpose string
	User    *NewPerson
	UserID  *uuid.UUID
	Groups  []uuid.UUID
	// TTL is how long the link works; zero means
	// identity.DefaultInvitationTTL.
	TTL time.Duration
}

func invitationFrom(i db.Invitation, expired bool, groups []uuid.UUID) Invitation {
	out := Invitation{
		ID: i.ID, Purpose: i.Purpose, UserID: i.UserID, Groups: groups,
		CreateTime: i.CreateTime, Expiry: i.Expiry, UsedTime: i.UsedTime, RevokedTime: i.RevokedTime,
	}
	switch {
	case i.UsedTime != nil:
		out.State = InvitationUsed
	case i.RevokedTime != nil:
		out.State = InvitationRevoked
	case expired:
		out.State = InvitationExpired
	default:
		out.State = InvitationPending
	}
	switch {
	case i.CreatedBy != nil:
		out.CreatedBy = &Member{Kind: MemberUser, ID: *i.CreatedBy}
	case i.CreatedByServiceAccount != nil:
		out.CreatedBy = &Member{Kind: MemberServiceAccount, ID: *i.CreatedByServiceAccount}
	}
	return out
}

func (s InvitationSpec) check() (time.Duration, error) {
	ttl := s.TTL
	if ttl == 0 {
		ttl = identity.DefaultInvitationTTL
	}
	if ttl < time.Minute || ttl > identity.MaxInvitationTTL {
		return 0, invalid("expires_in", "between 60 seconds and 30 days")
	}
	if len(s.Groups) > maxInvitationGroups {
		return 0, invalid("groups", "at most %d", maxInvitationGroups)
	}
	switch s.Purpose {
	case identity.PurposeEnroll, identity.PurposeRecover:
	default:
		return 0, invalid("purpose", "enroll or recover")
	}
	switch {
	case s.User != nil && s.UserID != nil:
		return 0, invalid("user_id", "send user or user_id, not both")
	case s.User == nil && s.UserID == nil && s.Purpose == identity.PurposeRecover:
		return 0, invalid("user_id", "required: the person who is to recover their account")
	case s.User == nil && s.UserID == nil:
		return 0, invalid("user", "required: the person to invite")
	case s.User != nil && s.Purpose == identity.PurposeRecover:
		return 0, invalid("user", "a recovery is for an existing person: send user_id")
	case s.User != nil:
		return ttl, checkProfile(s.User.Username, s.User.DisplayName, s.User.Email, s.User.Locale)
	}
	return ttl, nil
}

// CreateInvitation issues an invitation and returns it with its token, the
// only time the token is available. An enrollment invitation for a new
// person creates them, invited. Any other invitation still open for the same
// person and purpose is revoked.
func (d *Directory) CreateInvitation(ctx context.Context, actor audit.Actor, spec InvitationSpec) (Invitation, string, error) {
	ttl, err := spec.check()
	if err != nil {
		return Invitation{}, "", err
	}
	var out Invitation
	var token string
	err = d.tx(ctx, func(q *db.Queries) error {
		var userID uuid.UUID
		if p := spec.User; p != nil {
			u, err := identity.NewUser(ctx, q, identity.Profile{
				Username: p.Username, DisplayName: p.DisplayName, Email: p.Email, Locale: p.Locale,
			})
			if store.IsUniqueViolation(err) {
				return ErrNameTaken
			}
			if err != nil {
				return err
			}
			if err := d.rec.Record(ctx, q, actor.Event("user.create", "user", u.ID.String(), map[string]any{"username": u.Username})); err != nil {
				return err
			}
			userID = u.ID
		} else {
			u, err := q.LockUser(ctx, *spec.UserID)
			if errors.Is(err, pgx.ErrNoRows) {
				return invalid("user_id", "there is no such person")
			}
			if err != nil {
				return err
			}
			want := identity.StatusActive
			if spec.Purpose == identity.PurposeEnroll {
				want = identity.StatusInvited
			}
			if u.Status != want {
				return invalid("user_id", "the person is %s: a %s invitation is for someone %s", u.Status, spec.Purpose, want)
			}
			userID = u.ID
		}
		groups := slices.Clone(spec.Groups)
		slices.SortFunc(groups, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
		groups = slices.Compact(groups)
		for _, g := range groups {
			if _, err := q.GetGroup(ctx, g); errors.Is(err, pgx.ErrNoRows) {
				return invalid("groups", "there is no group %s", g)
			} else if err != nil {
				return err
			}
		}
		inv, err := identity.Invite(ctx, q, d.rec, spec.Purpose, userID, groups, actor, ttl)
		if err != nil {
			return err
		}
		token = inv.Token
		out = invitationFrom(inv.Invitation, false, groups)
		if out.Groups == nil {
			out.Groups = []uuid.UUID{}
		}
		return nil
	})
	return out, token, err
}

// GetInvitation reads an invitation.
func (d *Directory) GetInvitation(ctx context.Context, id uuid.UUID) (Invitation, error) {
	r, err := d.st.Queries().GetInvitationDetail(ctx, id)
	if err != nil {
		return Invitation{}, mapErr(err)
	}
	return invitationFrom(r.Invitation, r.Expired, r.GroupIds), nil
}

// ListInvitations lists invitations in creation order, all of them or one
// person's.
func (d *Directory) ListInvitations(ctx context.Context, userID *uuid.UUID, p Page) ([]Invitation, error) {
	rows, err := d.st.Queries().ListInvitationDetails(ctx, db.ListInvitationDetailsParams{UserID: userID, After: p.After, Lim: p.limit()})
	out := make([]Invitation, len(rows))
	for i, r := range rows {
		out[i] = invitationFrom(r.Invitation, r.Expired, r.GroupIds)
	}
	return out, mapErr(err)
}

// RevokeInvitation stops an invitation's link from working. The invitation
// stays, revoked. Revoking one already used or revoked changes nothing.
func (d *Directory) RevokeInvitation(ctx context.Context, actor audit.Actor, id uuid.UUID) error {
	return d.tx(ctx, func(q *db.Queries) error {
		inv, err := q.GetInvitation(ctx, id)
		if err != nil {
			return err
		}
		n, err := q.RevokeInvitation(ctx, id)
		if err != nil || n == 0 {
			return err
		}
		return d.rec.Record(ctx, q, actor.Event("invitation.revoke", "user", inv.UserID.String(),
			map[string]any{"invitation_id": id.String(), "purpose": inv.Purpose}))
	})
}
