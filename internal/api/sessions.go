package api

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// revokedByAdmin is the audited reason for sessions ended and applications
// disconnected through the API.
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

// ListUserConnectedApplications is GET /users/{id}/connected-applications.
func (s *Server) ListUserConnectedApplications(w http.ResponseWriter, r *http.Request, id apigen.UserID, params apigen.ListUserConnectedApplicationsParams) {
	s.connectedList(w, r, id, nil, params.PageSize, params.PageToken)
}

// connectedList answers with a page of the applications a person is
// connected to, but not application exclude.
func (s *Server) connectedList(w http.ResponseWriter, r *http.Request, id uuid.UUID, exclude *uuid.UUID, size *int, token *string) {
	p, err := page(size, token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	apps, err := s.dir.ListConnectedApplications(r.Context(), id, exclude, s.now(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.ConnectedApplicationList{Items: make([]apigen.ConnectedApplication, len(apps))}
	for i, a := range apps {
		out.Items[i] = apigen.ConnectedApplication{
			ApplicationId: a.ApplicationID, Name: a.Name, DisplayName: a.DisplayName, CreateTime: a.CreateTime,
			LastUseTime: a.LastUseTime, Scopes: a.Scopes, Grants: a.Grants,
		}
	}
	if len(apps) > 0 {
		out.NextPageToken = nextToken(p, len(apps), apps[len(apps)-1].ApplicationID)
	}
	writeJSON(w, http.StatusOK, out)
}

// DisconnectUserApplication is DELETE
// /users/{id}/connected-applications/{application_id}: every grant the person
// holds for it is revoked, so its refresh tokens stop working and its access
// tokens fail at UserInfo.
func (s *Server) DisconnectUserApplication(w http.ResponseWriter, r *http.Request, id apigen.UserID, appID uuid.UUID) {
	c, ok := s.users.authorize(s, w, r, id)
	if !ok {
		return
	}
	s.disconnect(w, r, id, appID, c.actor, revokedByAdmin)
}

// disconnect revokes a person's grants for an application and answers 204,
// or 404 when they held none.
func (s *Server) disconnect(w http.ResponseWriter, r *http.Request, userID, appID uuid.UUID, actor audit.Actor, reason string) {
	n, err := s.revoker.DisconnectApplication(r.Context(), userID, appID, actor, reason)
	if err == nil && n == 0 {
		err = directory.ErrNotFound
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
