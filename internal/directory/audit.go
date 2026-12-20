package directory

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/store/db"
)

// AuditEvent is one entry of the audit log.
type AuditEvent struct {
	ID         uuid.UUID
	Time       time.Time
	Action     string
	Result     string
	ActorType  string
	ActorID    *uuid.UUID
	TargetType string
	TargetID   string
	SourceAddr string
	Details    json.RawMessage
}

// AuditFilter selects audit events. Each field that is set must match
// exactly; Since and Until select the half-open range [Since, Until).
type AuditFilter struct {
	ActorType  *string
	ActorID    *uuid.UUID
	TargetType *string
	TargetID   *string
	Action     *string
	Result     *string
	Since      *time.Time
	Until      *time.Time
}

// AuditCursor is the last event of a page: the next page starts after it.
type AuditCursor struct {
	Time time.Time
	ID   uuid.UUID
}

// ListAuditEvents lists the audit log newest first, by time then ID, from
// after the cursor (nil: the newest). New events land before any cursor, so
// pages read on are not disturbed by them.
func (d *Directory) ListAuditEvents(ctx context.Context, f AuditFilter, after *AuditCursor, limit int) ([]AuditEvent, error) {
	arg := db.SearchAuditEventsParams{
		ActorType: f.ActorType, ActorID: f.ActorID, TargetType: f.TargetType, TargetID: f.TargetID,
		Action: f.Action, Result: f.Result, Since: f.Since, Until: f.Until, Lim: Page{Limit: limit}.limit(),
	}
	if after != nil {
		arg.BeforeTime, arg.BeforeID = &after.Time, &after.ID
	}
	rows, err := d.st.Queries().SearchAuditEvents(ctx, arg)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]AuditEvent, len(rows))
	for i, e := range rows {
		out[i] = AuditEvent{
			ID: e.ID, Time: e.Time, Action: e.Action, Result: e.Result, ActorType: e.ActorType, ActorID: e.ActorID,
			TargetType: e.TargetType, TargetID: e.TargetID, SourceAddr: e.SourceAddr, Details: e.Details,
		}
	}
	return out, nil
}
