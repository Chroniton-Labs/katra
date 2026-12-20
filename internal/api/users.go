package api

import (
	"context"
	"net/http"
	"slices"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
)

func userFields(u directory.UserSpec) apigen.UserFields {
	status := apigen.UserStatus(u.Status)
	return apigen.UserFields{
		Username: u.Username, DisplayName: &u.DisplayName, Email: u.Email, EmailVerified: &u.EmailVerified,
		Locale: &u.Locale, Labels: labelsOut(u.Labels), Status: &status,
	}
}

func (s *Server) userResource() *resource[apigen.UserFields, directory.UserSpec, directory.User] {
	spec := func(u directory.User) directory.UserSpec {
		return directory.UserSpec{
			Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, EmailVerified: u.EmailVerified,
			Locale: u.Locale, Labels: u.Labels, Status: u.Status,
		}
	}
	return &resource[apigen.UserFields, directory.UserSpec, directory.User]{
		path:     "/users/",
		writers:  peopleWriters,
		guard:    s.personGuard,
		get:      s.dir.GetUser,
		byName:   s.dir.GetUserByUsername,
		list:     s.dir.ListUsers,
		update:   s.dir.UpdateUser,
		delete:   s.dir.DeleteUser,
		id:       func(u directory.User) uuid.UUID { return u.ID },
		version:  func(u directory.User) int64 { return u.Version },
		spec:     spec,
		toFields: userFields,
		fromFields: func(f apigen.UserFields) (directory.UserSpec, error) {
			status := identity.StatusActive
			if f.Status != nil {
				status = string(*f.Status)
			}
			return directory.UserSpec{
				Username: f.Username, DisplayName: deref(f.DisplayName), Email: f.Email, EmailVerified: deref(f.EmailVerified),
				Locale: deref(f.Locale), Labels: deref(f.Labels), Status: status,
			}, nil
		},
		render: func(u directory.User) any {
			return compose[apigen.User](userFields(spec(u)),
				apigen.Metadata{Id: u.ID, Etag: etag(u.Version), CreateTime: u.CreateTime, UpdateTime: u.UpdateTime})
		},
	}
}

// personGuard: a person who holds a role, directly or through any group they
// are in, administers Katra, so changing them (or their credentials, or
// letting them recover their account) takes admin; one who holds owner takes
// owner.
func (s *Server) personGuard(ctx context.Context, id uuid.UUID) ([]string, error) {
	roles, err := s.dir.UserRoles(ctx, id)
	switch {
	case err != nil:
		return nil, err
	case slices.Contains(roles, directory.RoleOwner):
		return ownerOnly, nil
	case len(roles) > 0:
		return adminWriters, nil
	}
	return nil, nil
}

// ListUsers is GET /users.
func (s *Server) ListUsers(w http.ResponseWriter, r *http.Request, p apigen.ListUsersParams) {
	s.users.doList(s, w, r, p.PageSize, p.PageToken, p.Name)
}

// GetUser is GET /users/{id}.
func (s *Server) GetUser(w http.ResponseWriter, r *http.Request, id apigen.UserID) {
	s.users.doGet(s, w, r, id)
}

// ReplaceUser is PUT /users/{id}.
func (s *Server) ReplaceUser(w http.ResponseWriter, r *http.Request, id apigen.UserID, p apigen.ReplaceUserParams) {
	s.users.doReplace(s, w, r, id, p.IfMatch)
}

// PatchUser is PATCH /users/{id}.
func (s *Server) PatchUser(w http.ResponseWriter, r *http.Request, id apigen.UserID, p apigen.PatchUserParams) {
	s.users.doPatch(s, w, r, id, p.IfMatch)
}

// DeleteUser is DELETE /users/{id}.
func (s *Server) DeleteUser(w http.ResponseWriter, r *http.Request, id apigen.UserID, p apigen.DeleteUserParams) {
	s.users.doDelete(s, w, r, id, p.IfMatch)
}

// ListUserCredentials is GET /users/{id}/credentials.
func (s *Server) ListUserCredentials(w http.ResponseWriter, r *http.Request, id apigen.UserID) {
	creds, err := s.dir.ListCredentials(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.CredentialList{Items: make([]apigen.Credential, len(creds))}
	for i, c := range creds {
		out.Items[i] = apigen.Credential{
			Id: c.ID, Type: apigen.CredentialType(c.Type), Nickname: c.Nickname, CreateTime: c.CreateTime, LastUseTime: c.LastUsed,
		}
		if c.Type == "passkey" {
			out.Items[i].Algorithm, out.Items[i].PostQuantum = &c.Algorithm, &c.PostQuantum
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// RevokeUserCredential is DELETE /users/{id}/credentials/{credential_id}.
func (s *Server) RevokeUserCredential(w http.ResponseWriter, r *http.Request, id apigen.UserID, credential uuid.UUID) {
	c, ok := s.users.authorize(s, w, r, id)
	if !ok {
		return
	}
	if err := s.dir.RevokeCredential(r.Context(), c.actor, id, credential); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
