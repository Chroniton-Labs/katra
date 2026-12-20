package directory

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/store/db"
)

// Session is a browser a person is signed in on, as the management API sees
// it. Ending one goes through the protocol layer (oidc.Provider.EndSession),
// as signing out does.
type Session struct {
	ID          uuid.UUID
	UserID      uuid.UUID
	UserAgent   string
	SourceAddr  string
	Assurance   string
	CreateTime  time.Time
	LastUseTime time.Time
	AuthTime    time.Time
	// ExpireTime is when it ends unless used again: the earlier of its idle
	// and absolute expiry.
	ExpireTime time.Time
	// Live is false once it is revoked or expired.
	Live bool
}

func sessionFrom(s db.Session, now time.Time) Session {
	expire := s.IdleExpiry
	if s.AbsoluteExpiry.Before(expire) {
		expire = s.AbsoluteExpiry
	}
	return Session{
		ID: s.ID, UserID: s.UserID, UserAgent: s.UserAgent, SourceAddr: s.SourceAddr, Assurance: s.Assurance,
		CreateTime: s.CreateTime, LastUseTime: s.LastSeen, AuthTime: s.AuthTime, ExpireTime: expire,
		Live: s.RevokedTime == nil && now.Before(expire),
	}
}

// ListSessions lists a person's live sessions at now, in creation order.
func (d *Directory) ListSessions(ctx context.Context, userID uuid.UUID, now time.Time, p Page) ([]Session, error) {
	q := d.st.Queries()
	if _, err := q.GetUser(ctx, userID); err != nil {
		return nil, mapErr(err)
	}
	rows, err := q.ListLiveUserSessions(ctx, db.ListLiveUserSessionsParams{UserID: userID, Now: now, After: p.After, Lim: p.limit()})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]Session, len(rows))
	for i, s := range rows {
		out[i] = sessionFrom(s, now)
	}
	return out, nil
}

// GetSession reads one of a person's sessions, live or not, as it is at now.
func (d *Directory) GetSession(ctx context.Context, userID, id uuid.UUID, now time.Time) (Session, error) {
	s, err := d.st.Queries().GetUserSession(ctx, db.GetUserSessionParams{ID: id, UserID: userID})
	if err != nil {
		return Session{}, mapErr(err)
	}
	return sessionFrom(s, now), nil
}

// ConnectedApplication is an application a person is connected to, from
// their live grants for it: one per browser session it signed in through,
// plus one per offline or device authorization. Disconnecting goes through
// the protocol layer (oidc.Provider.DisconnectApplication).
type ConnectedApplication struct {
	ApplicationID uuid.UUID
	Name          string
	DisplayName   string
	// CreateTime is when the oldest of the grants was made.
	CreateTime time.Time
	// LastUseTime is the latest authorization or refresh on any of them.
	LastUseTime time.Time
	// Scopes are those of every grant, sorted.
	Scopes []string
	Grants int
}

// ListConnectedApplications lists the applications a person is connected to
// at now, in application ID order, from their live grants: not revoked, and
// either bound to a live session or offline with a live refresh token.
// Application exclude, if not nil, is left out.
func (d *Directory) ListConnectedApplications(ctx context.Context, userID uuid.UUID, exclude *uuid.UUID, now time.Time, p Page) ([]ConnectedApplication, error) {
	q := d.st.Queries()
	if _, err := q.GetUser(ctx, userID); err != nil {
		return nil, mapErr(err)
	}
	rows, err := q.ListConnectedApplications(ctx, db.ListConnectedApplicationsParams{
		UserID: userID, ExcludeApplication: exclude, Now: now, After: p.After, Lim: p.limit(),
	})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]ConnectedApplication, len(rows))
	for i, r := range rows {
		out[i] = ConnectedApplication{
			ApplicationID: r.ID, Name: r.Name, DisplayName: r.DisplayName, CreateTime: r.CreateTime,
			LastUseTime: r.LastUseTime, Scopes: r.Scopes, Grants: int(r.Grants),
		}
	}
	return out, nil
}
