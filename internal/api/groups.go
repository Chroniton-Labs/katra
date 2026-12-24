package api

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

func (s *Server) groupResource() *resource[apigen.GroupFields, directory.GroupSpec, directory.Group] {
	return &resource[apigen.GroupFields, directory.GroupSpec, directory.Group]{
		path:    "/groups/",
		writers: peopleWriters,
		guard:   s.groupGuard,
		get:     s.dir.GetGroup,
		byName:  s.dir.GetGroupByName,
		list:    s.dir.ListGroups,
		create:  s.dir.CreateGroup,
		update:  s.dir.UpdateGroup,
		delete:  s.dir.DeleteGroup,
		id:      func(g directory.Group) uuid.UUID { return g.ID },
		version: func(g directory.Group) int64 { return g.Version },
		spec: func(g directory.Group) directory.GroupSpec {
			return directory.GroupSpec{Name: g.Name, Description: g.Description, Labels: g.Labels}
		},
		toFields: func(g directory.GroupSpec) apigen.GroupFields {
			return apigen.GroupFields{Name: g.Name, Description: &g.Description, Labels: labelsOut(g.Labels)}
		},
		fromFields: func(f apigen.GroupFields) (directory.GroupSpec, error) {
			return directory.GroupSpec{Name: f.Name, Description: deref(f.Description), Labels: deref(f.Labels)}, nil
		},
		summarize: s.groupSummaries,
		render: func(g directory.Group) any {
			return compose[apigen.Group](
				apigen.GroupFields{Name: g.Name, Description: &g.Description, Labels: labelsOut(g.Labels)},
				apigen.Metadata{Id: g.ID, Etag: etag(g.Version), CreateTime: g.CreateTime, UpdateTime: g.UpdateTime})
		},
	}
}

// groupGuard: changing who is in a group that holds a role (itself or through
// a group it is inside) changes who administers Katra, so it takes admin.
func (s *Server) groupGuard(ctx context.Context, id uuid.UUID) ([]string, error) {
	holds, err := s.dir.GroupHoldsRole(ctx, id)
	if err != nil || !holds {
		return nil, err
	}
	return adminWriters, nil
}

func labelsOut(l map[string]string) *apigen.Labels {
	if l == nil {
		l = map[string]string{}
	}
	out := apigen.Labels(l)
	return &out
}

// ListGroups is GET /groups.
func (s *Server) ListGroups(w http.ResponseWriter, r *http.Request, p apigen.ListGroupsParams) {
	s.groups.doList(s, w, r, p.PageSize, p.PageToken, p.Name, p.Q, p.Summary)
}

// CreateGroup is POST /groups.
func (s *Server) CreateGroup(w http.ResponseWriter, r *http.Request) { s.groups.doCreate(s, w, r) }

// GetGroup is GET /groups/{id}.
func (s *Server) GetGroup(w http.ResponseWriter, r *http.Request, id apigen.GroupID) {
	s.groups.doGet(s, w, r, id)
}

// ReplaceGroup is PUT /groups/{id}.
func (s *Server) ReplaceGroup(w http.ResponseWriter, r *http.Request, id apigen.GroupID, p apigen.ReplaceGroupParams) {
	s.groups.doReplace(s, w, r, id, p.IfMatch)
}

// PatchGroup is PATCH /groups/{id}.
func (s *Server) PatchGroup(w http.ResponseWriter, r *http.Request, id apigen.GroupID, p apigen.PatchGroupParams) {
	s.groups.doPatch(s, w, r, id, p.IfMatch)
}

// DeleteGroup is DELETE /groups/{id}.
func (s *Server) DeleteGroup(w http.ResponseWriter, r *http.Request, id apigen.GroupID, p apigen.DeleteGroupParams) {
	s.groups.doDelete(s, w, r, id, p.IfMatch)
}

// ListGroupMembers is GET /groups/{id}/members.
func (s *Server) ListGroupMembers(w http.ResponseWriter, r *http.Request, id apigen.GroupID) {
	members, err := s.dir.ListMembers(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.MemberList{Items: make([]apigen.Subject, len(members))}
	for i, m := range members {
		out.Items[i] = subjectOut(m)
	}
	writeJSON(w, http.StatusOK, out)
}

// GetGroupMember is GET /groups/{id}/members/{type}/{member_id}.
func (s *Server) GetGroupMember(w http.ResponseWriter, r *http.Request, id apigen.GroupID, kind apigen.SubjectType, member uuid.UUID) {
	m, err := s.dir.GetMember(r.Context(), id, directory.Member{Kind: string(kind), ID: member})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, subjectOut(m))
}

// AddGroupMember is POST /groups/{id}/members.
func (s *Server) AddGroupMember(w http.ResponseWriter, r *http.Request, id apigen.GroupID) {
	c, ok := s.groups.authorize(s, w, r, id)
	if !ok {
		return
	}
	var sub apigen.Subject
	if err := decode(w, r, mediaJSON, &sub); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.dir.AddMember(r.Context(), c.actor, id, memberIn(sub)); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RemoveGroupMember is DELETE /groups/{id}/members/{type}/{member_id}.
func (s *Server) RemoveGroupMember(w http.ResponseWriter, r *http.Request, id apigen.GroupID, kind apigen.SubjectType, member uuid.UUID) {
	c, ok := s.groups.authorize(s, w, r, id)
	if !ok {
		return
	}
	if err := s.dir.RemoveMember(r.Context(), c.actor, id, directory.Member{Kind: string(kind), ID: member}); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
