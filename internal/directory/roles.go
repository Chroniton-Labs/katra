package directory

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Built-in roles (section 5), instance-wide.
const (
	RoleOwner       = "owner"
	RoleAdmin       = "admin"
	RoleUserManager = "user-manager"
	RoleAppManager  = "app-manager"
	RoleAuditor     = "auditor"
)

// Roles lists every role.
var Roles = []string{RoleOwner, RoleAdmin, RoleUserManager, RoleAppManager, RoleAuditor}

// ErrLastOwner refuses to revoke the last owner binding held by someone
// active, or to disable or delete its holder: the last person who can
// recover the installation without database access. A refusal of its own,
// not a field error, so clients can tell it from any other.
var ErrLastOwner = errors.New("the last active owner must remain; grant owner to someone else first")

// ErrAlreadyGranted refuses to bind a role the subject already holds
// directly. A refusal of its own, not a field error, so clients can word it.
var ErrAlreadyGranted = errors.New("the subject already holds this role")

// RoleBindingFilter narrows ListRoleBindings. Every field is optional and
// matches exactly.
type RoleBindingFilter struct {
	SubjectKind *string
	SubjectID   *uuid.UUID
	Role        *string
}

// RoleBinding gives a subject a role.
type RoleBinding struct {
	ID         uuid.UUID
	Subject    Member // kind user, service_account or group
	Role       string
	CreateTime time.Time
}

func roleBindingFrom(r db.RoleBinding) RoleBinding {
	out := RoleBinding{ID: r.ID, Role: r.Role, CreateTime: r.CreateTime}
	switch {
	case r.UserID != nil:
		out.Subject = Member{MemberUser, *r.UserID}
	case r.ServiceAccountID != nil:
		out.Subject = Member{MemberServiceAccount, *r.ServiceAccountID}
	case r.GroupID != nil:
		out.Subject = Member{MemberGroup, *r.GroupID}
	}
	return out
}

// Grant binds a role to a subject. Owner can only be held by a person
// directly: it is the break-glass role, so it does not travel with group
// membership or automation credentials.
func (d *Directory) Grant(ctx context.Context, actor audit.Actor, subject Member, role string) (RoleBinding, error) {
	if !slices.Contains(Roles, role) {
		return RoleBinding{}, invalid("role", "want one of owner, admin, user-manager, app-manager, auditor")
	}
	if role == RoleOwner && subject.Kind != MemberUser {
		return RoleBinding{}, invalid("role", "owner can only be granted to a person")
	}
	user, sa, grp, err := subject.columns()
	if err != nil {
		return RoleBinding{}, err
	}
	var out RoleBinding
	err = d.tx(ctx, func(q *db.Queries) error {
		r, err := q.CreateSubjectRoleBinding(ctx, db.CreateSubjectRoleBindingParams{
			ID: newID(), UserID: user, ServiceAccountID: sa, GroupID: grp, Role: role,
		})
		if err != nil {
			if store.IsUniqueViolation(err) {
				return ErrAlreadyGranted
			}
			return err
		}
		out = roleBindingFrom(r)
		return d.rec.Record(ctx, q, actor.Event("role_binding.create", subject.Kind, subject.ID.String(), map[string]any{"role": role}))
	})
	return out, err
}

// Revoke deletes a role binding. The last owner binding of someone active
// cannot be removed.
func (d *Directory) Revoke(ctx context.Context, actor audit.Actor, id uuid.UUID) error {
	return d.tx(ctx, func(q *db.Queries) error {
		r, err := q.GetRoleBinding(ctx, id)
		if err != nil {
			return err
		}
		if r.Role == RoleOwner {
			if err := q.LockOwnerBindings(ctx); err != nil {
				return err
			}
			n, err := q.CountOtherOwners(ctx, *r.UserID) // owner is always a person's
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrLastOwner
			}
		}
		if _, err := q.DeleteRoleBinding(ctx, id); err != nil {
			return err
		}
		b := roleBindingFrom(r)
		return d.rec.Record(ctx, q, actor.Event("role_binding.delete", b.Subject.Kind, b.Subject.ID.String(), map[string]any{"role": r.Role}))
	})
}

// GetRoleBinding reads a role binding.
func (d *Directory) GetRoleBinding(ctx context.Context, id uuid.UUID) (RoleBinding, error) {
	r, err := d.st.Queries().GetRoleBinding(ctx, id)
	if err != nil {
		return RoleBinding{}, mapErr(err)
	}
	return roleBindingFrom(r), nil
}

// GroupHoldsRole reports whether a group, or a group it is inside, holds any
// role, so that changing its members changes who administers Katra.
func (d *Directory) GroupHoldsRole(ctx context.Context, groupID uuid.UUID) (bool, error) {
	ok, err := d.st.Queries().GroupHoldsRole(ctx, groupID)
	return ok, mapErr(err)
}

// ListRoleBindings lists the bindings that match f, in id order.
func (d *Directory) ListRoleBindings(ctx context.Context, f RoleBindingFilter, p Page) ([]RoleBinding, error) {
	rows, err := d.st.Queries().ListRoleBindings(ctx, db.ListRoleBindingsParams{
		After: p.After, SubjectType: f.SubjectKind, SubjectID: f.SubjectID, Role: f.Role, Lim: p.limit(),
	})
	out := make([]RoleBinding, len(rows))
	for i, r := range rows {
		out[i] = roleBindingFrom(r)
	}
	return out, mapErr(err)
}

// UserRoles is every role a person holds, directly or through a group.
func (d *Directory) UserRoles(ctx context.Context, userID uuid.UUID) ([]string, error) {
	roles, err := d.st.Queries().EffectiveUserRoles(ctx, &userID)
	return roles, mapErr(err)
}

// ServiceAccountRoles is every role a service account holds.
func (d *Directory) ServiceAccountRoles(ctx context.Context, id uuid.UUID) ([]string, error) {
	roles, err := d.st.Queries().EffectiveServiceAccountRoles(ctx, &id)
	return roles, mapErr(err)
}
