package api

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

func roleBindingOut(b directory.RoleBinding) apigen.RoleBinding {
	return apigen.RoleBinding{Id: b.ID, Subject: subjectOut(b.Subject), Role: apigen.Role(b.Role), CreateTime: b.CreateTime}
}

// rolesToManage is who may grant or revoke role: owner only for owner.
func rolesToManage(role string) []string {
	if role == directory.RoleOwner {
		return ownerOnly
	}
	return adminWriters
}

// ListRoleBindings is GET /role-bindings.
func (s *Server) ListRoleBindings(w http.ResponseWriter, r *http.Request, params apigen.ListRoleBindingsParams) {
	p, err := page(params.PageSize, params.PageToken)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var f directory.RoleBindingFilter
	if t := params.SubjectType; t != nil {
		if !t.Valid() {
			s.fail(w, r, problemBadRequest("subject_type must be user, service_account or group."))
			return
		}
		f.SubjectKind = (*string)(t)
	}
	if params.SubjectId != nil {
		if f.SubjectKind == nil {
			s.fail(w, r, problemBadRequest("subject_id needs subject_type."))
			return
		}
		f.SubjectID = params.SubjectId
	}
	if role := params.Role; role != nil {
		if !role.Valid() {
			s.fail(w, r, problemBadRequest("role must be owner, admin, user-manager, app-manager or auditor."))
			return
		}
		f.Role = (*string)(role)
	}
	bindings, err := s.dir.ListRoleBindings(r.Context(), f, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.RoleBindingList{Items: make([]apigen.RoleBinding, len(bindings))}
	for i, b := range bindings {
		out.Items[i] = roleBindingOut(b)
	}
	if len(bindings) > 0 {
		out.NextPageToken = nextToken(p, len(bindings), bindings[len(bindings)-1].ID)
	}
	writeJSON(w, http.StatusOK, out)
}

// CreateRoleBinding is POST /role-bindings.
func (s *Server) CreateRoleBinding(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, adminWriters); !ok {
		return
	}
	var f apigen.RoleBindingFields
	if err := decode(w, r, mediaJSON, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	c, ok := s.allow(w, r, rolesToManage(string(f.Role)))
	if !ok {
		return
	}
	b, err := s.dir.Grant(r.Context(), c.actor, memberIn(f.Subject), string(f.Role))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", BasePath+"/role-bindings/"+b.ID.String())
	writeJSON(w, http.StatusCreated, roleBindingOut(b))
}

// GetRoleBinding is GET /role-bindings/{id}.
func (s *Server) GetRoleBinding(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	b, err := s.dir.GetRoleBinding(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, roleBindingOut(b))
}

// DeleteRoleBinding is DELETE /role-bindings/{id}.
func (s *Server) DeleteRoleBinding(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	if _, ok := s.allow(w, r, adminWriters); !ok {
		return
	}
	b, err := s.dir.GetRoleBinding(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, ok := s.allow(w, r, rolesToManage(b.Role))
	if !ok {
		return
	}
	if err := s.dir.Revoke(r.Context(), c.actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
