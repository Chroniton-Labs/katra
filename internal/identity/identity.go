// Package identity is Katra's people: creating them, inviting them, and the
// first-run bootstrap (DESIGN.md sections 5, 6 and 16).
package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// User statuses.
const (
	StatusInvited  = "invited"
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// Invitation purposes.
const (
	PurposeEnroll  = "enroll"
	PurposeRecover = "recover"
)

// RoleOwner is the built-in role that can do everything, including manage
// other owners.
const RoleOwner = "owner"

// Invitation lifetimes.
const (
	BootstrapInvitationTTL = 24 * time.Hour
	DefaultInvitationTTL   = 7 * 24 * time.Hour
	MaxInvitationTTL       = 30 * 24 * time.Hour
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidUsername reports whether name can be a username: 1-64 of letters,
// digits, dot, underscore and hyphen, starting with a letter or digit.
// Usernames are matched case-insensitively.
func ValidUsername(name string) error {
	if !usernamePattern.MatchString(name) {
		return errors.New("a username is 1-64 letters, digits, dots, underscores or hyphens, starting with a letter or digit")
	}
	return nil
}

// Profile is what a new person starts with.
type Profile struct {
	Username      string
	DisplayName   string
	Email         *string
	EmailVerified bool
	Locale        string
	Labels        []byte // a JSON object; nil for none
}

// NewUser creates a person in the invited state, in q's transaction.
func NewUser(ctx context.Context, q *db.Queries, p Profile) (db.User, error) {
	if err := ValidUsername(p.Username); err != nil {
		return db.User{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return db.User{}, err
	}
	handle := make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return db.User{}, err
	}
	return q.CreateUser(ctx, db.CreateUserParams{
		ID: id, Username: p.Username, DisplayName: p.DisplayName, Email: p.Email, EmailVerified: p.EmailVerified,
		Locale: p.Locale, Labels: p.Labels, Status: StatusInvited, WebauthnHandle: handle,
	})
}

// Invitation is a newly issued invitation; Token is shown once.
type Invitation struct {
	db.Invitation
	Token string
}

// Link is where the invitation is redeemed. The token travels in the fragment,
// which browsers never send to a server: it stays out of access logs, proxy
// logs and Referer headers. The page reads it and posts it.
func (i Invitation) Link(publicOrigin *url.URL) string {
	u := *publicOrigin
	u.Path = "/login/invite"
	u.Fragment = i.Token
	return u.String()
}

// Invite issues an invitation for userID on behalf of by (a person, a
// service account, or the system for bootstrap), replacing any still open
// for the same purpose. Using it adds the person to groups.
func Invite(ctx context.Context, q *db.Queries, rec *audit.Recorder, purpose string, userID uuid.UUID, groups []uuid.UUID, by audit.Actor, ttl time.Duration) (Invitation, error) {
	if purpose != PurposeEnroll && purpose != PurposeRecover {
		return Invitation{}, fmt.Errorf("unknown invitation purpose %q", purpose)
	}
	if ttl <= 0 || ttl > MaxInvitationTTL {
		return Invitation{}, fmt.Errorf("an invitation lasts between a minute and %s", MaxInvitationTTL)
	}
	if _, err := q.RevokeOpenInvitations(ctx, db.RevokeOpenInvitationsParams{UserID: userID, Purpose: purpose}); err != nil {
		return Invitation{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Invitation{}, err
	}
	token, hash := session.NewToken()
	params := db.CreateInvitationParams{
		ID: id, TokenHash: hash, Purpose: purpose, UserID: userID, Expiry: time.Now().Add(ttl), CreatedByType: by.Type,
	}
	switch by.Type {
	case audit.ActorUser:
		params.CreatedBy = by.ID
	case audit.ActorServiceAccount:
		params.CreatedByServiceAccount = by.ID
	case audit.ActorSystem:
	default:
		return Invitation{}, fmt.Errorf("an invitation cannot be issued by a %s", by.Type)
	}
	inv, err := q.CreateInvitation(ctx, params)
	if err != nil {
		return Invitation{}, err
	}
	details := map[string]any{"purpose": purpose, "invitation_id": id.String(), "expiry": inv.Expiry}
	if len(groups) > 0 {
		names := make([]string, len(groups))
		for i, g := range groups {
			if err := q.AddInvitationGroup(ctx, db.AddInvitationGroupParams{InvitationID: id, GroupID: g}); err != nil {
				return Invitation{}, err
			}
			names[i] = g.String()
		}
		details["groups"] = names
	}
	if err := rec.Record(ctx, q, by.Event("invitation.create", "user", userID.String(), details)); err != nil {
		return Invitation{}, err
	}
	return Invitation{Invitation: inv, Token: token}, nil
}

// ErrAlreadyBootstrapped means the installation already has people.
var ErrAlreadyBootstrapped = errors.New("this installation already has people; bootstrap only runs on an empty one (use --recover-owner to regain access)")

// Bootstrap creates the first owner and their enrollment invitation, on an
// installation with no people. It never sets or prints a password.
func Bootstrap(ctx context.Context, q *db.Queries, rec *audit.Recorder, username, displayName string) (db.User, Invitation, error) {
	if err := q.LockBootstrap(ctx); err != nil {
		return db.User{}, Invitation{}, err
	}
	n, err := q.CountUsers(ctx)
	if err != nil {
		return db.User{}, Invitation{}, err
	}
	if n > 0 {
		return db.User{}, Invitation{}, ErrAlreadyBootstrapped
	}
	u, err := NewUser(ctx, q, Profile{Username: username, DisplayName: displayName})
	if err != nil {
		return db.User{}, Invitation{}, err
	}
	if err := grant(ctx, q, u.ID, RoleOwner); err != nil {
		return db.User{}, Invitation{}, err
	}
	if err := rec.Record(ctx, q, audit.Event{
		ActorType: audit.ActorSystem, Action: "installation.bootstrap",
		TargetType: "user", TargetID: u.ID.String(), Result: audit.Success,
		Details: map[string]any{"username": u.Username, "role": RoleOwner},
	}); err != nil {
		return db.User{}, Invitation{}, err
	}
	inv, err := Invite(ctx, q, rec, PurposeEnroll, u.ID, nil, system, BootstrapInvitationTTL)
	return u, inv, err
}

// system is the actor for what `katra bootstrap` does.
var system = audit.Actor{Type: audit.ActorSystem}

// RecoverOwner issues a recovery invitation for an existing owner: the
// break-glass path for someone with database access (section 16). Using it
// ends the owner's existing sessions and revokes every grant they hold.
func RecoverOwner(ctx context.Context, q *db.Queries, rec *audit.Recorder, username string) (db.User, Invitation, error) {
	u, err := q.GetUserByUsername(ctx, username)
	if err != nil {
		return db.User{}, Invitation{}, fmt.Errorf("no person named %q", username)
	}
	roles, err := q.UserRoles(ctx, &u.ID)
	if err != nil {
		return db.User{}, Invitation{}, err
	}
	isOwner := false
	for _, r := range roles {
		isOwner = isOwner || r == RoleOwner
	}
	if !isOwner {
		return db.User{}, Invitation{}, fmt.Errorf("%s is not an owner", u.Username)
	}
	if err := rec.Record(ctx, q, audit.Event{
		ActorType: audit.ActorSystem, Action: "installation.recover_owner",
		TargetType: "user", TargetID: u.ID.String(), Result: audit.Success,
	}); err != nil {
		return db.User{}, Invitation{}, err
	}
	purpose := PurposeRecover
	if u.Status == StatusInvited {
		purpose = PurposeEnroll // never finished enrolling: start again
	}
	inv, err := Invite(ctx, q, rec, purpose, u.ID, nil, system, BootstrapInvitationTTL)
	return u, inv, err
}

func grant(ctx context.Context, q *db.Queries, userID uuid.UUID, role string) error {
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	return q.CreateRoleBinding(ctx, db.CreateRoleBindingParams{ID: id, UserID: &userID, Role: role})
}
