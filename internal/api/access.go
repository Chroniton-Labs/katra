package api

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

// GetUserAccess is GET /users/{id}/access.
func (s *Server) GetUserAccess(w http.ResponseWriter, r *http.Request, id apigen.UserID) {
	a, err := s.dir.PersonAccess(r.Context(), id, s.config.access())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	groups := make([]apigen.MemberOf, len(a.Groups))
	for i, g := range a.Groups {
		groups[i] = apigen.MemberOf{Id: g, Name: a.Names[g], Direct: slices.Contains(a.Direct, g)}
	}
	slices.SortFunc(groups, func(a, b apigen.MemberOf) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	writeJSON(w, http.StatusOK, apigen.PersonAccess{
		Groups: groups, Roles: rolesHeld(a), Applications: applicationAccess(a), Links: linkAccess(a),
	})
}

// GetGroupAccess is GET /groups/{id}/access.
func (s *Server) GetGroupAccess(w http.ResponseWriter, r *http.Request, id apigen.GroupID) {
	a, err := s.dir.GroupAccess(r.Context(), id, s.config.access())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	inside := slices.DeleteFunc(slices.Clone(a.Groups), func(g uuid.UUID) bool { return g == id })
	writeJSON(w, http.StatusOK, apigen.GroupAccess{
		Inside: namedGroups(a, inside), Roles: rolesHeld(a), Applications: applicationAccess(a), Links: linkAccess(a),
	})
}

func namedGroups(a directory.Access, ids []uuid.UUID) []apigen.NamedRef {
	out := make([]apigen.NamedRef, len(ids))
	for i, id := range ids {
		out[i] = apigen.NamedRef{Id: id, Name: a.Names[id]}
	}
	slices.SortFunc(out, func(a, b apigen.NamedRef) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

func rolesHeld(a directory.Access) []apigen.RoleAccess {
	out := make([]apigen.RoleAccess, len(a.Roles))
	for i, r := range a.Roles {
		out[i].Role = apigen.Role(r.Role)
		if r.Group != nil {
			out[i].Group = &apigen.NamedRef{Id: *r.Group, Name: a.Names[*r.Group]}
		}
	}
	return out
}

func applicationAccess(a directory.Access) []apigen.ApplicationAccess {
	out := make([]apigen.ApplicationAccess, len(a.Applications))
	for i, x := range a.Applications {
		o := apigen.ApplicationAccess{
			Application: apigen.NamedRef{Id: x.Application.ID, Name: cmp.Or(x.Application.DisplayName, x.Application.Name)},
			IconUrl:     launcherIcon(x.Application.Icon).IconUrl, Outcome: apigen.AccessOutcome(x.Outcome), Groups: namedGroups(a, x.Groups),
		}
		if x.Policy != nil {
			o.AccessPolicy = &apigen.NamedRef{Id: x.Policy.ID, Name: x.Policy.Name}
			if x.Rule >= 0 {
				rule := x.Policy.Rules[x.Rule]
				o.Rule = ptr(x.Rule + 1)
				if rule.Assurance != "" {
					o.Assurance = ptr(apigen.Assurance(rule.Assurance))
				}
				if rule.MaxAge > 0 {
					o.MaxAge = ptr(int(rule.MaxAge / time.Second))
				}
			}
		}
		out[i] = o
	}
	return out
}

func linkAccess(a directory.Access) []apigen.LinkAccess {
	out := make([]apigen.LinkAccess, len(a.Links))
	for i, l := range a.Links {
		out[i] = apigen.LinkAccess{Link: apigen.NamedRef{Id: l.ID, Name: cmp.Or(l.DisplayName, l.Name)}, Groups: namedGroups(a, l.Groups)}
	}
	slices.SortFunc(out, func(a, b apigen.LinkAccess) int {
		return cmp.Compare(strings.ToLower(a.Link.Name), strings.ToLower(b.Link.Name))
	})
	return out
}

// RenameMyPasskey is PATCH /me/credentials/{id}.
func (s *Server) RenameMyPasskey(w http.ResponseWriter, r *http.Request, credentialID uuid.UUID) {
	var body apigen.PasskeyName
	if err := decode(w, r, mediaMergePatch, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	c := me(r)
	if err := s.dir.RenameOwnPasskey(r.Context(), c.actor, c.subject.ID, credentialID, body.Nickname); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
