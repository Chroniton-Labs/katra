package directory

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Group is a set of people, service accounts and other groups.
type Group struct {
	ID          uuid.UUID
	Name        string
	Description string
	Labels      map[string]string
	Version     int64
	CreateTime  time.Time
	UpdateTime  time.Time
}

// GroupSpec is what a caller sets on a group.
type GroupSpec struct {
	Name        string
	Description string
	Labels      map[string]string
}

func (s GroupSpec) check() ([]byte, error) {
	if err := ValidName(s.Name); err != nil {
		return nil, err
	}
	if err := checkDescription(s.Description); err != nil {
		return nil, err
	}
	return labelsJSON(s.Labels)
}

func groupFrom(g db.Group) Group {
	return Group{
		ID: g.ID, Name: g.Name, Description: g.Description, Labels: parseLabels(g.Labels),
		Version: g.Version, CreateTime: g.CreateTime, UpdateTime: g.UpdateTime,
	}
}

// CreateGroup makes a group.
func (d *Directory) CreateGroup(ctx context.Context, actor audit.Actor, spec GroupSpec) (Group, error) {
	labels, err := spec.check()
	if err != nil {
		return Group{}, err
	}
	var out Group
	err = d.tx(ctx, func(q *db.Queries) error {
		g, err := q.CreateGroup(ctx, db.CreateGroupParams{ID: newID(), Name: spec.Name, Description: spec.Description, Labels: labels})
		if err != nil {
			return err
		}
		out = groupFrom(g)
		return d.rec.Record(ctx, q, actor.Event("group.create", "group", g.ID.String(), map[string]any{"name": spec.Name}))
	})
	return out, err
}

// GetGroup reads a group.
func (d *Directory) GetGroup(ctx context.Context, id uuid.UUID) (Group, error) {
	g, err := d.st.Queries().GetGroup(ctx, id)
	return groupFrom(g), mapErr(err)
}

// GetGroupByName reads a group by name.
func (d *Directory) GetGroupByName(ctx context.Context, name string) (Group, error) {
	g, err := d.st.Queries().GetGroupByName(ctx, name)
	return groupFrom(g), mapErr(err)
}

// ListGroups lists groups in creation order.
func (d *Directory) ListGroups(ctx context.Context, p Page) ([]Group, error) {
	rows, err := d.st.Queries().ListGroups(ctx, db.ListGroupsParams{After: p.After, Lim: p.limit(), Q: p.Q})
	out := make([]Group, len(rows))
	for i, g := range rows {
		out[i] = groupFrom(g)
	}
	return out, mapErr(err)
}

// UpdateGroup replaces a group's settings if it is still at version.
func (d *Directory) UpdateGroup(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, spec GroupSpec) (Group, error) {
	labels, err := spec.check()
	if err != nil {
		return Group{}, err
	}
	var out Group
	err = d.tx(ctx, func(q *db.Queries) error {
		g, err := q.UpdateGroup(ctx, db.UpdateGroupParams{ID: id, Version: version, Name: spec.Name, Description: spec.Description, Labels: labels})
		if err != nil {
			if errors.Is(mapErr(err), ErrNotFound) {
				return changed(ctx, func(ctx context.Context) error { _, err := q.GetGroup(ctx, id); return err })
			}
			return err
		}
		out = groupFrom(g)
		return d.rec.Record(ctx, q, actor.Event("group.update", "group", id.String(), map[string]any{"name": spec.Name}))
	})
	return out, err
}

// DeleteGroup deletes a group if it is still at version. A group an access
// policy or a link's audience names cannot be deleted (ErrInUse).
func (d *Directory) DeleteGroup(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) error {
	return d.tx(ctx, func(q *db.Queries) error {
		n, err := q.DeleteGroup(ctx, db.DeleteGroupParams{ID: id, Version: version})
		if err != nil {
			return err
		}
		if n == 0 {
			return changed(ctx, func(ctx context.Context) error { _, err := q.GetGroup(ctx, id); return err })
		}
		return d.rec.Record(ctx, q, actor.Event("group.delete", "group", id.String(), nil))
	})
}

// Member kinds.
const (
	MemberUser           = "user"
	MemberServiceAccount = "service_account"
	MemberGroup          = "group"
)

// Member is one direct member of a group.
type Member struct {
	Kind string
	ID   uuid.UUID
}

func (m Member) columns() (user, sa, group *uuid.UUID, err error) {
	id := m.ID
	switch m.Kind {
	case MemberUser:
		return &id, nil, nil, nil
	case MemberServiceAccount:
		return nil, &id, nil, nil
	case MemberGroup:
		return nil, nil, &id, nil
	}
	return nil, nil, nil, invalid("kind", "want user, service_account or group")
}

// AddMember adds a direct member. Adding one that is already there changes
// nothing. A group cannot contain itself, directly or through others
// (ErrGroupCycle).
func (d *Directory) AddMember(ctx context.Context, actor audit.Actor, groupID uuid.UUID, m Member) error {
	user, sa, grp, err := m.columns()
	if err != nil {
		return err
	}
	return d.tx(ctx, func(q *db.Queries) error {
		if err := q.LockGroupMembership(ctx); err != nil {
			return err
		}
		if _, err := q.GetGroup(ctx, groupID); err != nil {
			return err
		}
		if grp != nil {
			// groupID must not already be inside the group being added.
			inside, err := q.GroupDescendants(ctx, *grp)
			if err != nil {
				return err
			}
			if slices.Contains(inside, groupID) {
				return ErrGroupCycle
			}
		}
		n, err := q.AddGroupMember(ctx, db.AddGroupMemberParams{GroupID: groupID, UserID: user, ServiceAccountID: sa, MemberGroupID: grp})
		if err != nil || n == 0 {
			return err
		}
		return d.rec.Record(ctx, q, actor.Event("group.member.add", "group", groupID.String(),
			map[string]any{"member_kind": m.Kind, "member_id": m.ID.String()}))
	})
}

// RemoveMember removes a direct member. ErrNotFound if it was not one.
func (d *Directory) RemoveMember(ctx context.Context, actor audit.Actor, groupID uuid.UUID, m Member) error {
	user, sa, grp, err := m.columns()
	if err != nil {
		return err
	}
	return d.tx(ctx, func(q *db.Queries) error {
		if err := q.LockGroupMembership(ctx); err != nil {
			return err
		}
		n, err := q.RemoveGroupMember(ctx, db.RemoveGroupMemberParams{GroupID: groupID, UserID: user, ServiceAccountID: sa, MemberGroupID: grp})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return d.rec.Record(ctx, q, actor.Event("group.member.remove", "group", groupID.String(),
			map[string]any{"member_kind": m.Kind, "member_id": m.ID.String()}))
	})
}

// GetMember reads one direct member of a group: ErrNotFound when the subject
// is not a direct member or the group does not exist.
func (d *Directory) GetMember(ctx context.Context, groupID uuid.UUID, m Member) (Member, error) {
	user, sa, grp, err := m.columns()
	if err != nil {
		return Member{}, err
	}
	ok, err := d.st.Queries().HasGroupMember(ctx, db.HasGroupMemberParams{GroupID: groupID, UserID: user, ServiceAccountID: sa, MemberGroupID: grp})
	if err != nil {
		return Member{}, mapErr(err)
	}
	if !ok {
		return Member{}, ErrNotFound
	}
	return m, nil
}

// ListMembers lists a group's direct members.
func (d *Directory) ListMembers(ctx context.Context, groupID uuid.UUID) ([]Member, error) {
	if _, err := d.st.Queries().GetGroup(ctx, groupID); err != nil {
		return nil, mapErr(err)
	}
	rows, err := d.st.Queries().ListGroupMembers(ctx, groupID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]Member, 0, len(rows))
	for _, r := range rows {
		switch {
		case r.UserID != nil:
			out = append(out, Member{MemberUser, *r.UserID})
		case r.ServiceAccountID != nil:
			out = append(out, Member{MemberServiceAccount, *r.ServiceAccountID})
		case r.MemberGroupID != nil:
			out = append(out, Member{MemberGroup, *r.MemberGroupID})
		}
	}
	return out, nil
}

// UserGroups returns every group a person is in, directly or through nesting.
func (d *Directory) UserGroups(ctx context.Context, userID uuid.UUID) ([]uuid.UUID, error) {
	ids, err := d.st.Queries().UserGroupIDs(ctx, &userID)
	return ids, mapErr(err)
}

// ServiceAccountGroups returns every group a service account is in.
func (d *Directory) ServiceAccountGroups(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error) {
	ids, err := d.st.Queries().ServiceAccountGroupIDs(ctx, &id)
	return ids, mapErr(err)
}
