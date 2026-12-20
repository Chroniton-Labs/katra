package api

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
)

func invitationOut(i directory.Invitation) apigen.Invitation {
	out := apigen.Invitation{
		Id: i.ID, Purpose: apigen.InvitationPurpose(i.Purpose), UserId: i.UserID, Groups: *idList(i.Groups),
		State: apigen.InvitationState(i.State), CreatedByType: apigen.IssuerType(i.CreatedByType),
		CreateTime: i.CreateTime, ExpireTime: i.Expiry, UseTime: i.UsedTime, RevokeTime: i.RevokedTime,
	}
	if i.CreatedBy != nil {
		by := subjectOut(*i.CreatedBy)
		out.CreatedBy = &by
	}
	return out
}

// invitationGuard names the roles an invitation needs: one for an existing
// person is held to personGuard, and adding the person to a group that holds
// a role makes them an administrator, which takes admin. The same rule is
// checked again when the invitation is used (directory.InvitationRefusal).
func (s *Server) invitationGuard(ctx context.Context, f apigen.InvitationFields) ([]string, error) {
	return s.dir.RolesToInvite(ctx, f.UserId, ids(f.Groups))
}

// maxExpiresIn is the longest expires_in, in seconds.
const maxExpiresIn = int(identity.MaxInvitationTTL / time.Second)

// ListInvitations is GET /invitations.
func (s *Server) ListInvitations(w http.ResponseWriter, r *http.Request, params apigen.ListInvitationsParams) {
	p, err := page(params.PageSize, params.PageToken)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	invs, err := s.dir.ListInvitations(r.Context(), params.UserId, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.InvitationList{Items: make([]apigen.Invitation, len(invs))}
	for i, inv := range invs {
		out.Items[i] = invitationOut(inv)
	}
	if len(invs) > 0 {
		out.NextPageToken = nextToken(p, len(invs), invs[len(invs)-1].ID)
	}
	writeJSON(w, http.StatusOK, out)
}

// CreateInvitation is POST /invitations.
func (s *Server) CreateInvitation(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, peopleWriters); !ok {
		return
	}
	var f apigen.InvitationFields
	if err := decode(w, r, mediaJSON, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	need, err := s.invitationGuard(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, ok := s.allow(w, r, need)
	if !ok {
		return
	}
	spec := directory.InvitationSpec{Purpose: string(f.Purpose), UserID: f.UserId, Groups: ids(f.Groups)}
	if n := f.ExpiresIn; n != nil {
		if *n <= 0 || *n > maxExpiresIn {
			s.fail(w, r, problemInvalid("expires_in", "between 60 seconds and 30 days"))
			return
		}
		spec.TTL = time.Duration(*n) * time.Second
	}
	if p := f.User; p != nil {
		spec.User = &directory.NewPerson{Username: p.Username, DisplayName: deref(p.DisplayName), Email: p.Email, Locale: deref(p.Locale)}
	}
	inv, token, err := s.dir.CreateInvitation(r.Context(), c.actor, spec)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	link := identity.Invitation{Token: token}.Link(s.publicURL)
	w.Header().Set("Location", BasePath+"/invitations/"+inv.ID.String())
	writeJSON(w, http.StatusCreated, compose[apigen.CreatedInvitation](invitationOut(inv), map[string]string{"url": link}))
}

// GetInvitation is GET /invitations/{id}.
func (s *Server) GetInvitation(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	inv, err := s.dir.GetInvitation(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, invitationOut(inv))
}

// RevokeInvitation is DELETE /invitations/{id}. It takes what changing the
// invitation's person takes: revoking an administrator's recovery link is
// an attack on them.
func (s *Server) RevokeInvitation(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	inv, err := s.dir.GetInvitation(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, ok := s.users.authorize(s, w, r, inv.UserID)
	if !ok {
		return
	}
	if err := s.dir.RevokeInvitation(r.Context(), c.actor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
