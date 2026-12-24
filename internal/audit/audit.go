// Package audit records security-relevant events: every sign-in (success and
// failure), step-up, recovery and administrative change (DESIGN.md section
// 15). Each event is written to the database, queryable later through the
// API, and to the structured log.
package audit

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/store/db"
)

// Actor types.
const (
	ActorUser           = "user"
	ActorServiceAccount = "service_account"
	ActorSystem         = "system"
	ActorAnonymous      = "anonymous"
)

// Results.
const (
	Success = "success"
	Failure = "failure"
	Denied  = "denied"
)

// Event is one audited action.
type Event struct {
	ActorType  string
	ActorID    *uuid.UUID
	Action     string // dotted, e.g. "session.create", "passkey.register"
	TargetType string
	TargetID   string
	Result     string
	SourceAddr string
	UserAgent  string
	// Details must never hold secrets: no tokens, codes, passwords or keys.
	Details map[string]any
}

// Recorder writes events.
type Recorder struct{ log *slog.Logger }

// New returns a Recorder that also logs to log.
func New(log *slog.Logger) *Recorder { return &Recorder{log: log} }

// Record writes ev through q. Pass the Queries of the transaction that makes
// the change, so the event is stored if and only if the change is.
func (r *Recorder) Record(ctx context.Context, q *db.Queries, ev Event) error {
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	details, err := json.Marshal(ev.Details)
	if err != nil {
		return err
	}
	if ev.Details == nil {
		details = []byte("{}")
	}
	if err := q.InsertAuditEvent(ctx, db.InsertAuditEventParams{
		ID: id, ActorType: ev.ActorType, ActorID: ev.ActorID, Action: ev.Action,
		TargetType: ev.TargetType, TargetID: ev.TargetID, Result: ev.Result,
		SourceAddr: ev.SourceAddr, UserAgent: ev.UserAgent, Details: details,
	}); err != nil {
		return err
	}
	attrs := []any{
		"audit_id", id.String(), "action", ev.Action, "result", ev.Result,
		"actor_type", ev.ActorType, "target_type", ev.TargetType, "target_id", ev.TargetID,
		"source_addr", ev.SourceAddr,
	}
	if ev.ActorID != nil {
		attrs = append(attrs, "actor_id", ev.ActorID.String())
	}
	if len(ev.Details) > 0 {
		attrs = append(attrs, "details", ev.Details)
	}
	r.log.LogAttrs(ctx, slog.LevelInfo, "audit", slog.Group("", attrs...))
	return nil
}

// Actor is who is making a change, and from where. It turns into the actor
// half of an Event.
type Actor struct {
	Type       string
	ID         *uuid.UUID
	SourceAddr string
	UserAgent  string
}

// Event starts an event for this actor.
func (a Actor) Event(action, targetType, targetID string, details map[string]any) Event {
	return Event{
		ActorType: a.Type, ActorID: a.ID, SourceAddr: a.SourceAddr, UserAgent: a.UserAgent,
		Action: action, TargetType: targetType, TargetID: targetID, Result: Success, Details: details,
	}
}

// GrantRevoked are the details of a grant.revoke: whose grant it was, for
// which application, and why. partOf is the action it only followed from
// (signing out ends the session's grants), or "" when it was the point.
func GrantRevoked(userID, applicationID uuid.UUID, reason, partOf string) map[string]any {
	d := map[string]any{"user_id": userID.String(), "application_id": applicationID.String(), "reason": reason}
	if partOf != "" {
		d["part_of"] = partOf
	}
	return d
}
