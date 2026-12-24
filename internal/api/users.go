package api

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

func userFields(u directory.UserSpec) apigen.UserFields {
	return apigen.UserFields{
		Username: u.Username, DisplayName: &u.DisplayName, Email: u.Email, EmailVerified: &u.EmailVerified,
		Locale: &u.Locale, Labels: labelsOut(u.Labels), Status: apigen.UserStatus(u.Status),
	}
}

// verifiedEmailGuard: marking an address verified, which relying parties may
// link accounts by, takes admin; personGuard already asks owner for an owner.
func verifiedEmailGuard(cur, next directory.UserSpec) []string {
	if directory.VerifiesEmail(cur, next) {
		return adminWriters
	}
	return nil
}

// clearVerifiedOnNewEmail: a patch that changes the address and does not
// say whether the new one is verified makes it unverified, rather than
// carrying the old address's verification over.
func clearVerifiedOnNewEmail(cur directory.UserSpec, patch map[string]any) {
	email, changes := patch["email"]
	if _, says := patch["email_verified"]; !changes || says {
		return
	}
	var next *string
	if s, ok := email.(string); ok {
		next = &s
	}
	if !directory.SameEmail(cur.Email, next) {
		patch["email_verified"] = false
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
		path:        "/users/",
		writers:     peopleWriters,
		guard:       s.personGuard,
		changeGuard: verifiedEmailGuard,
		adjustPatch: clearVerifiedOnNewEmail,
		get:         s.dir.GetUser,
		byName:      s.dir.GetUserByUsername,
		list:        s.dir.ListUsers,
		update:      s.dir.UpdateUser,
		delete:      s.dir.DeleteUser,
		id:          func(u directory.User) uuid.UUID { return u.ID },
		version:     func(u directory.User) int64 { return u.Version },
		spec:        spec,
		toFields:    userFields,
		fromFields: func(f apigen.UserFields) (directory.UserSpec, error) {
			return directory.UserSpec{
				Username: f.Username, DisplayName: deref(f.DisplayName), Email: f.Email, EmailVerified: deref(f.EmailVerified),
				Locale: deref(f.Locale), Labels: deref(f.Labels), Status: string(f.Status),
			}, nil
		},
		summarize: s.userSummaries,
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
	if err != nil {
		return nil, err
	}
	return directory.RolesToChange(roles), nil
}

// ListUsers is GET /users.
func (s *Server) ListUsers(w http.ResponseWriter, r *http.Request, p apigen.ListUsersParams) {
	s.users.doList(s, w, r, p.PageSize, p.PageToken, p.Name, p.Q, p.Summary)
}

// CreateUser is POST /users: a person, invited, with no invitation. It takes
// what inviting a new person takes (directory.RolesToInvite, which grants no
// role), and marking their address verified what verifiedEmailGuard says.
func (s *Server) CreateUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, peopleWriters); !ok {
		return
	}
	var f apigen.NewUserFields
	if err := decode(w, r, mediaJSON, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	spec := directory.UserSpec{
		Username: f.Username, DisplayName: deref(f.DisplayName), Email: f.Email, EmailVerified: deref(f.EmailVerified),
		Locale: deref(f.Locale), Labels: deref(f.Labels),
	}
	need, err := s.dir.RolesToInvite(r.Context(), nil, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if v := verifiedEmailGuard(directory.UserSpec{}, spec); v != nil {
		need = v
	}
	c, ok := s.allow(w, r, need)
	if !ok {
		return
	}
	u, err := s.dir.CreateUser(r.Context(), c.actor, spec)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", BasePath+s.users.path+u.ID.String())
	s.users.send(w, http.StatusCreated, u)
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
		out.Items[i] = credentialOut(c)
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
