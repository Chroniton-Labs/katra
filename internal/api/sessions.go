package api

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// revokedByAdmin is the audited reason for sessions and grants ended
// through the API.
const revokedByAdmin = "revoked by an administrator"

// ListUserSessions is GET /users/{id}/sessions.
func (s *Server) ListUserSessions(w http.ResponseWriter, r *http.Request, id apigen.UserID, params apigen.ListUserSessionsParams) {
	if out, ok := s.sessionList(w, r, id, params.PageSize, params.PageToken); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

// sessionList reads a page of a person's live sessions, or answers with
// the problem.
func (s *Server) sessionList(w http.ResponseWriter, r *http.Request, id uuid.UUID, size *int, token *string) (apigen.SessionList, bool) {
	p, err := page(size, token)
	if err != nil {
		s.fail(w, r, err)
		return apigen.SessionList{}, false
	}
	sessions, err := s.dir.ListSessions(r.Context(), id, s.now(), p)
	if err != nil {
		s.fail(w, r, err)
		return apigen.SessionList{}, false
	}
	out := apigen.SessionList{Items: make([]apigen.Session, len(sessions))}
	for i, x := range sessions {
		out.Items[i] = apigen.Session{
			Id: x.ID, UserId: x.UserID, UserAgent: x.UserAgent, SourceAddress: x.SourceAddr,
			Assurance: apigen.Assurance(x.Assurance), CreateTime: x.CreateTime, LastUseTime: x.LastUseTime,
			AuthTime: x.AuthTime, ExpireTime: x.ExpireTime,
		}
	}
	if len(sessions) > 0 {
		out.NextPageToken = nextToken(p, len(sessions), sessions[len(sessions)-1].ID)
	}
	return out, true
}

// RevokeUserSession is DELETE /users/{id}/sessions/{session_id}: it signs the
// person out of that browser as signing out there would, ending the grants
// its sign-in made. A session that has ended already is left as it is.
func (s *Server) RevokeUserSession(w http.ResponseWriter, r *http.Request, id apigen.UserID, sessionID uuid.UUID) {
	c, ok := s.users.authorize(s, w, r, id)
	if !ok {
		return
	}
	ctx := r.Context()
	x, err := s.dir.GetSession(ctx, id, sessionID, s.now())
	if err == nil && x.Live {
		err = s.revoker.EndSession(ctx, db.Session{ID: x.ID, UserID: x.UserID}, c.actor, oidc.SessionEnd{Reason: revokedByAdmin})
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ListUserGrants is GET /users/{id}/grants.
func (s *Server) ListUserGrants(w http.ResponseWriter, r *http.Request, id apigen.UserID, params apigen.ListUserGrantsParams) {
	s.grantList(w, r, id, nil, params.PageSize, params.PageToken)
}

// grantList answers with a page of a person's live grants, but not those
// to application exclude.
func (s *Server) grantList(w http.ResponseWriter, r *http.Request, id uuid.UUID, exclude *uuid.UUID, size *int, token *string) {
	p, err := page(size, token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	grants, err := s.dir.ListGrants(r.Context(), id, exclude, s.now(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.GrantList{Items: make([]apigen.Grant, len(grants))}
	for i, g := range grants {
		out.Items[i] = apigen.Grant{
			Id: g.ID, Application: apigen.GrantApplication{Id: g.ApplicationID, Name: g.ApplicationName},
			Scopes: g.Scopes, CreateTime: g.CreateTime, AuthTime: g.AuthTime, Acr: g.Acr,
			Offline: g.SessionID == nil, SessionId: g.SessionID,
		}
	}
	if len(grants) > 0 {
		out.NextPageToken = nextToken(p, len(grants), grants[len(grants)-1].ID)
	}
	writeJSON(w, http.StatusOK, out)
}

// RevokeUserGrant is DELETE /users/{id}/grants/{grant_id}: its refresh
// tokens stop working and its access tokens fail at UserInfo. Revoking one
// already revoked changes nothing.
func (s *Server) RevokeUserGrant(w http.ResponseWriter, r *http.Request, id apigen.UserID, grantID uuid.UUID) {
	c, ok := s.users.authorize(s, w, r, id)
	if !ok {
		return
	}
	ctx := r.Context()
	err := s.dir.CheckGrant(ctx, id, grantID, nil)
	if err == nil {
		err = s.revoker.RevokeGrant(ctx, grantID, c.actor, revokedByAdmin)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
