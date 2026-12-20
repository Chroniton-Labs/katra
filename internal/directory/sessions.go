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

// Grant is an application a person is connected to: what they consented to
// at a sign-in. Revoking one goes through the protocol layer
// (oidc.Provider.RevokeGrant).
type Grant struct {
	ID              uuid.UUID
	ApplicationID   uuid.UUID
	ApplicationName string
	Scopes          []string
	CreateTime      time.Time
	AuthTime        time.Time
	Acr             string
	// SessionID is the session it ends with; nil for an offline grant.
	SessionID *uuid.UUID
}

// ListGrants lists a person's live grants at now, in creation order: not
// revoked, and either bound to a live session or offline with a live
// refresh token. Grants to application exclude, if not nil, are left out.
func (d *Directory) ListGrants(ctx context.Context, userID uuid.UUID, exclude *uuid.UUID, now time.Time, p Page) ([]Grant, error) {
	q := d.st.Queries()
	if _, err := q.GetUser(ctx, userID); err != nil {
		return nil, mapErr(err)
	}
	rows, err := q.ListLiveUserGrants(ctx, db.ListLiveUserGrantsParams{
		UserID: userID, ExcludeApplication: exclude, Now: now, After: p.After, Lim: p.limit(),
	})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]Grant, len(rows))
	for i, r := range rows {
		g := r.Grant
		out[i] = Grant{
			ID: g.ID, ApplicationID: g.ApplicationID, ApplicationName: r.ApplicationName, Scopes: g.Scopes,
			CreateTime: g.CreateTime, AuthTime: g.AuthTime, Acr: g.Acr, SessionID: g.SessionID,
		}
	}
	return out, nil
}

// CheckGrant returns ErrNotFound unless grant id is the person's, whatever
// state it is in, and (if exclude is not nil) not to application exclude.
func (d *Directory) CheckGrant(ctx context.Context, userID, id uuid.UUID, exclude *uuid.UUID) error {
	ok, err := d.st.Queries().UserGrantExists(ctx, db.UserGrantExistsParams{ID: id, UserID: userID, ExcludeApplication: exclude})
	if err != nil {
		return mapErr(err)
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}
