package directory

import (
	"context"
	"errors"
	"net/mail"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// User is a person. People are created invited, by an enrollment invitation
// for a new person (CreateInvitation) or directly (CreateUser), and become
// active by enrolling.
type User struct {
	ID            uuid.UUID
	Username      string
	DisplayName   string
	Email         *string
	EmailVerified bool
	Locale        string
	Labels        map[string]string
	Status        string // identity.StatusInvited, StatusActive or StatusDisabled
	Version       int64
	CreateTime    time.Time
	UpdateTime    time.Time
}

// UserSpec is what a caller sets on a person. Status may be active or
// disabled; invited only for someone who still is.
type UserSpec struct {
	Username      string
	DisplayName   string
	Email         *string
	EmailVerified bool
	Locale        string
	Labels        map[string]string
	Status        string
}

// Limits on a person's fields; display names are held to maxDisplayName.
const (
	maxEmail  = 254
	maxLocale = 35
)

var localePattern = regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$`)

// ErrEmailTaken means another person has that email address, ignoring case.
var ErrEmailTaken = errors.New("another person has that email address")

// uniqueUser names the unique rule a change to a person broke: their
// username or their email address, both unique ignoring case.
func uniqueUser(err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23505" {
		return err
	}
	if pg.ConstraintName == "users_email_key" {
		return ErrEmailTaken
	}
	return ErrNameTaken
}

// Roles that may write people (DESIGN.md section 9): anyone who holds none,
// someone who holds a role, and an owner. Each list is contained in the one
// before it.
var (
	PeopleWriters = []string{RoleOwner, RoleAdmin, RoleUserManager}
	AdminWriters  = []string{RoleOwner, RoleAdmin}
	OwnerOnly     = []string{RoleOwner}
)

// stricter returns whichever of PeopleWriters, AdminWriters and OwnerOnly
// fewer roles may use.
func stricter(a, b []string) []string {
	if len(b) < len(a) {
		return b
	}
	return a
}

// RolesToChange is what changing a person who holds roles (directly or
// through any group they are in) takes: a person who holds any administers
// Katra, so AdminWriters, and an owner OwnerOnly. Nil for someone who holds
// none.
func RolesToChange(roles []string) []string {
	switch {
	case slices.Contains(roles, RoleOwner):
		return OwnerOnly
	case len(roles) > 0:
		return AdminWriters
	}
	return nil
}

// SameEmail reports whether two optional addresses are the same address,
// ignoring the case of ASCII letters only, as the users_email_key index does:
// K (U+212A) is not k.
func SameEmail(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, y := *a, *b
	if len(x) != len(y) {
		return false
	}
	for i := range len(x) {
		if asciiLower(x[i]) != asciiLower(y[i]) {
			return false
		}
	}
	return true
}

func asciiLower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// VerifiesEmail reports whether a change from cur to next vouches for an
// address that was not vouched for before, which takes AdminWriters: a
// verified address is what relying parties may link accounts by.
func VerifiesEmail(cur, next UserSpec) bool {
	return next.EmailVerified && (!cur.EmailVerified || !SameEmail(cur.Email, next.Email))
}

// checkProfile checks what a person is created with and can later change.
func checkProfile(username, displayName string, email *string, locale string) error {
	if err := identity.ValidUsername(username); err != nil {
		return invalid("username", "%s", err.Error())
	}
	if utf8.RuneCountInString(displayName) > maxDisplayName || !utf8.ValidString(displayName) {
		return invalid("display_name", "at most %d characters", maxDisplayName)
	}
	if email != nil {
		a, err := mail.ParseAddress(*email)
		if err != nil || a.Address != *email || len(*email) > maxEmail {
			return invalid("email", "an address alone, such as ada@example.com, of at most %d characters", maxEmail)
		}
	}
	if locale != "" && (len(locale) > maxLocale || !localePattern.MatchString(locale)) {
		return invalid("locale", "a BCP 47 language tag, such as en or pt-BR")
	}
	return nil
}

func (s UserSpec) check() ([]byte, error) {
	if err := checkProfile(s.Username, s.DisplayName, s.Email, s.Locale); err != nil {
		return nil, err
	}
	if s.EmailVerified && s.Email == nil {
		return nil, invalid("email_verified", "there is no email to have verified")
	}
	switch s.Status {
	case identity.StatusActive, identity.StatusDisabled, identity.StatusInvited:
	case "":
		return nil, invalid("status", "required: active or disabled")
	default:
		return nil, invalid("status", "active or disabled")
	}
	return labelsJSON(s.Labels)
}

// statusChange checks a status change: invited is where a person starts, and
// enrolling is the only way out of it, so invited always means never
// enrolled and nobody becomes active without enrolling.
func statusChange(from, to string) error {
	switch {
	case from == to:
		return nil
	case to == identity.StatusInvited:
		return invalid("status", "a person is invited only until they enroll; set active or disabled")
	case from == identity.StatusInvited && to == identity.StatusActive:
		return invalid("status", "an invited person becomes active by enrolling")
	case from == identity.StatusInvited:
		return invalid("status", "an invited person cannot be disabled: revoke their invitation or delete them instead")
	}
	return nil
}

func userFrom(u db.User) User {
	return User{
		ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, EmailVerified: u.EmailVerified,
		Locale: u.Locale, Labels: parseLabels(u.Labels), Status: u.Status,
		Version: u.Version, CreateTime: u.CreateTime, UpdateTime: u.UpdateTime,
	}
}

// GetUser reads a person.
func (d *Directory) GetUser(ctx context.Context, id uuid.UUID) (User, error) {
	u, err := d.st.Queries().GetUser(ctx, id)
	return userFrom(u), mapErr(err)
}

// GetUserByUsername reads a person by username, ignoring case.
func (d *Directory) GetUserByUsername(ctx context.Context, username string) (User, error) {
	u, err := d.st.Queries().GetUserByUsername(ctx, username)
	return userFrom(u), mapErr(err)
}

// ListUsers lists people in creation order.
func (d *Directory) ListUsers(ctx context.Context, p Page) ([]User, error) {
	rows, err := d.st.Queries().ListUsers(ctx, db.ListUsersParams{After: p.After, Lim: p.limit(), Q: p.Q})
	out := make([]User, len(rows))
	for i, u := range rows {
		out[i] = userFrom(u)
	}
	return out, mapErr(err)
}

// CreateUser adds a person, invited and with no invitation: they enroll
// through an enrollment invitation issued for them afterwards. spec.Status
// must be empty or invited, where everyone starts.
func (d *Directory) CreateUser(ctx context.Context, actor audit.Actor, spec UserSpec) (User, error) {
	if spec.Status != "" && spec.Status != identity.StatusInvited {
		return User{}, invalid("status", "a person starts invited and becomes active by enrolling")
	}
	spec.Status = identity.StatusInvited
	labels, err := spec.check()
	if err != nil {
		return User{}, err
	}
	var out User
	err = d.tx(ctx, func(q *db.Queries) error {
		u, err := identity.NewUser(ctx, q, identity.Profile{
			Username: spec.Username, DisplayName: spec.DisplayName, Email: spec.Email,
			EmailVerified: spec.EmailVerified, Locale: spec.Locale, Labels: labels,
		})
		if err != nil {
			return uniqueUser(err)
		}
		out = userFrom(u)
		details := map[string]any{"username": u.Username}
		if u.EmailVerified {
			details["email_verified"] = true
		}
		return d.rec.Record(ctx, q, actor.Event("user.create", "user", u.ID.String(), details))
	})
	return out, err
}

// lockUser reads a person for a change at version, and holds them until the
// transaction ends.
func lockUser(ctx context.Context, q *db.Queries, id uuid.UUID, version int64) (db.User, error) {
	u, err := q.LockUser(ctx, id)
	if err != nil {
		return u, err
	}
	if u.Version != version {
		return u, ErrVersionMismatch
	}
	return u, nil
}

// keepAnOwner refuses, with ErrLastOwner, to take away the last active owner,
// if that is userID.
func keepAnOwner(ctx context.Context, q *db.Queries, userID uuid.UUID) error {
	roles, err := q.UserRoles(ctx, &userID)
	if err != nil || !slices.Contains(roles, RoleOwner) {
		return err
	}
	if err := q.LockOwnerBindings(ctx); err != nil {
		return err
	}
	n, err := q.CountOtherOwners(ctx, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLastOwner
	}
	return nil
}

// UpdateUser replaces a person's settings if they are still at version.
// Disabling someone ends their sessions, sign-ins in progress and open
// invitations, and revokes every grant they hold, offline and device grants
// included. The last active owner cannot be disabled.
func (d *Directory) UpdateUser(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, spec UserSpec) (User, error) {
	labels, err := spec.check()
	if err != nil {
		return User{}, err
	}
	var out User
	err = d.tx(ctx, func(q *db.Queries) error {
		cur, err := lockUser(ctx, q, id, version)
		if err != nil {
			return err
		}
		if err := statusChange(cur.Status, spec.Status); err != nil {
			return err
		}
		disabling := spec.Status == identity.StatusDisabled && cur.Status != identity.StatusDisabled
		if disabling {
			if err := keepAnOwner(ctx, q, id); err != nil {
				return err
			}
		}
		u, err := q.UpdateUser(ctx, db.UpdateUserParams{
			ID: id, Version: version, Username: spec.Username, DisplayName: spec.DisplayName, Email: spec.Email,
			EmailVerified: spec.EmailVerified, Locale: spec.Locale, Labels: labels, Status: spec.Status,
		})
		if err != nil {
			return uniqueUser(err)
		}
		out = userFrom(u)
		details := map[string]any{"username": u.Username}
		if cur.Status != u.Status {
			details["status"] = u.Status
		}
		if !SameEmail(cur.Email, u.Email) || cur.EmailVerified != u.EmailVerified {
			details["email_verified"] = u.EmailVerified
		}
		if err := d.rec.Record(ctx, q, actor.Event("user.update", "user", id.String(), details)); err != nil {
			return err
		}
		if disabling {
			return d.disable(ctx, q, actor, id)
		}
		return nil
	})
	return out, err
}

const reasonDisabled = "account disabled"

// disable ends what a person being disabled has in progress or outstanding:
// sessions, grants, sign-ins and enrollments in progress, and open
// invitations, which would otherwise work again if they are enabled.
func (d *Directory) disable(ctx context.Context, q *db.Queries, actor audit.Actor, userID uuid.UUID) error {
	if err := d.signOut(ctx, q, actor, userID, true, reasonDisabled); err != nil {
		return err
	}
	invitations, err := q.RevokeUserOpenInvitations(ctx, userID)
	if err != nil {
		return err
	}
	for _, inv := range invitations {
		if err := d.rec.Record(ctx, q, actor.Event("invitation.revoke", "user", userID.String(),
			map[string]any{"invitation_id": inv.String(), "reason": reasonDisabled})); err != nil {
			return err
		}
	}
	flows, err := q.DeleteUserLoginFlows(ctx, &userID)
	if err != nil || flows == 0 {
		return err
	}
	return d.rec.Record(ctx, q, actor.Event("login_flow.end", "user", userID.String(),
		map[string]any{"count": flows, "reason": reasonDisabled}))
}

// signOut ends every session a person has, and revokes either every grant
// they hold (all) or those their sessions made.
func (d *Directory) signOut(ctx context.Context, q *db.Queries, actor audit.Actor, userID uuid.UUID, all bool, reason string) error {
	sessions, err := q.RevokeUserSessions(ctx, userID)
	if err != nil {
		return err
	}
	for _, s := range sessions {
		if err := d.rec.Record(ctx, q, actor.Event("session.end", "user", userID.String(),
			map[string]any{"session_id": s.String(), "reason": reason})); err != nil {
			return err
		}
	}
	var grants []db.RevokeUserGrantsRow
	if all {
		grants, err = q.RevokeUserGrants(ctx, db.RevokeUserGrantsParams{UserID: userID, RevokedTime: time.Now()})
	} else {
		var ofSessions []db.RevokeUserSessionGrantsRow
		ofSessions, err = q.RevokeUserSessionGrants(ctx, db.RevokeUserSessionGrantsParams{UserID: userID, RevokedTime: time.Now()})
		for _, g := range ofSessions {
			grants = append(grants, db.RevokeUserGrantsRow(g))
		}
	}
	if err != nil {
		return err
	}
	for _, g := range grants {
		ev := actor.Event("grant.revoke", "grant", g.ID.String(), audit.GrantRevoked(g.UserID, g.ApplicationID, reason, "session.end"))
		if err := d.rec.Record(ctx, q, ev); err != nil {
			return err
		}
	}
	return nil
}

// DeleteUser deletes a person if they are still at version, with their
// credentials, sessions, invitations, grants, role bindings and group
// memberships. The last active owner cannot be deleted (ErrLastOwner).
func (d *Directory) DeleteUser(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) error {
	return d.tx(ctx, func(q *db.Queries) error {
		u, err := lockUser(ctx, q, id, version)
		if err != nil {
			return err
		}
		if err := keepAnOwner(ctx, q, id); err != nil {
			return err
		}
		roles, err := q.UserRoles(ctx, &id)
		if err != nil {
			return err
		}
		groups, err := q.UserDirectGroupIDs(ctx, &id)
		if err != nil {
			return err
		}
		if _, err := q.DeleteUser(ctx, db.DeleteUserParams{ID: id, Version: version}); err != nil {
			return err
		}
		return d.rec.Record(ctx, q, actor.Event("user.delete", "user", id.String(),
			map[string]any{"username": u.Username, "roles": roles, "groups": groups}))
	})
}

// Credential is one way a person signs in. Its secret never leaves Katra.
type Credential struct {
	ID         uuid.UUID
	Type       string // passkey, password, totp or recovery_codes
	Nickname   string
	CreateTime time.Time
	LastUsed   *time.Time
	// Passkeys only: the COSE algorithm's name, and whether it is ML-DSA.
	Algorithm   string
	PostQuantum bool
	// Recovery codes only: how many are unused.
	UnusedCodes *int64
}

// HasPasskey reports whether a person holds at least one passkey.
func (d *Directory) HasPasskey(ctx context.Context, userID uuid.UUID) (bool, error) {
	has, err := d.st.Queries().HasCredentialOfType(ctx, db.HasCredentialOfTypeParams{UserID: userID, Type: "passkey"})
	return has, mapErr(err)
}

// ListCredentials lists a person's credentials, oldest first.
func (d *Directory) ListCredentials(ctx context.Context, userID uuid.UUID) ([]Credential, error) {
	q := d.st.Queries()
	if _, err := q.GetUser(ctx, userID); err != nil {
		return nil, mapErr(err)
	}
	rows, err := q.ListUserCredentialDetails(ctx, userID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]Credential, len(rows))
	for i, r := range rows {
		c := r.Credential
		out[i] = Credential{ID: c.ID, Type: c.Type, Nickname: c.Nickname, CreateTime: c.CreateTime, LastUsed: c.LastUsed}
		if r.Algorithm != nil {
			alg := webauthncose.COSEAlgorithmIdentifier(*r.Algorithm)
			out[i].Algorithm, out[i].PostQuantum = alg.String(), passkey.IsPostQuantum(alg)
		}
		if c.Type == "recovery_codes" {
			n, err := q.CountUnusedRecoveryCodes(ctx, userID)
			if err != nil {
				return nil, mapErr(err)
			}
			out[i].UnusedCodes = &n
		}
	}
	return out, nil
}

// Why a person cannot remove a credential of their own.
var (
	ErrOnlyPasskeys = &InvalidError{Field: "credential_id",
		Reason: "only passkeys can be removed here; recovery codes are replaced by making new ones"}
	// ErrLastSignInMethod means the removal would leave the person unable to
	// sign in. A refusal of its own, not a field error, so clients can tell it
	// from any other.
	ErrLastSignInMethod = errors.New("this is the person's only way to sign in")
)

// RemoveOwnPasskey deletes one of a person's own passkeys, at their request,
// unless it would leave them unable to sign in: another passkey, or a
// password with an authenticator app, must remain. Unlike RevokeCredential
// it ends no session: the person is removing a passkey, not reporting it
// stolen.
func (d *Directory) RemoveOwnPasskey(ctx context.Context, actor audit.Actor, userID, credentialID uuid.UUID) error {
	return d.tx(ctx, func(q *db.Queries) error {
		creds, err := q.LockUserCredentials(ctx, userID)
		if err != nil {
			return err
		}
		var found *db.Credential
		otherPasskeys, password, app := 0, false, false
		for _, c := range creds {
			switch {
			case c.ID == credentialID:
				found = &c
			case c.Type == "passkey":
				otherPasskeys++
			case c.Type == "password":
				password = true
			case c.Type == "totp":
				app = true
			}
		}
		switch {
		case found == nil:
			return ErrNotFound
		case found.Type != "passkey":
			return ErrOnlyPasskeys
		case otherPasskeys == 0 && (!password || !app):
			return ErrLastSignInMethod
		}
		if _, err := q.DeleteCredential(ctx, db.DeleteCredentialParams{ID: credentialID, UserID: userID}); err != nil {
			return err
		}
		return d.rec.Record(ctx, q, actor.Event("passkey.remove", "user", userID.String(),
			map[string]any{"credential_id": credentialID.String()}))
	})
}

// RevokeCredential deletes one of a person's credentials and ends their
// sessions, with the grants those sessions made: sessions do not record the
// credential they were signed in with, so any of them may rest on it.
// Offline grants stay.
func (d *Directory) RevokeCredential(ctx context.Context, actor audit.Actor, userID, credentialID uuid.UUID) error {
	return d.tx(ctx, func(q *db.Queries) error {
		typ, err := q.RevokeCredential(ctx, db.RevokeCredentialParams{ID: credentialID, UserID: userID})
		if err != nil {
			return err
		}
		if err := d.rec.Record(ctx, q, actor.Event("credential.revoke", "user", userID.String(),
			map[string]any{"credential_id": credentialID.String(), "type": typ})); err != nil {
			return err
		}
		return d.signOut(ctx, q, actor, userID, false, "credential revoked")
	})
}
