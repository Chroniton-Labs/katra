package directory

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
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
	UserAgent  string
	// PostQuantumGap marks an event that records something not
	// post-quantum.
	PostQuantumGap bool
	// Names are what the things the event mentions are called now, by ID;
	// one that no longer exists has none.
	Names map[string]string
}

// Audit categories: views of the log that no single filter gives.
const (
	AuditSignIns  = "sign-ins"
	AuditRefusals = "refusals"
	AuditChanges  = "changes"
	AuditGaps     = "post-quantum-gaps"
)

var signInActions = []string{
	"session.create", "session.end", "password.verify", "totp.verify", "recovery_code.verify", "passkey.register", "user.enroll", "user.recover",
	"authorization.grant", "authorization.consent", "device.authorize",
}

var changeActions = []string{
	"access_policy.create", "access_policy.update", "access_policy.delete",
	"application.create", "application.update", "application.delete", "application.icon.set", "application.icon.remove",
	"client_key.create", "client_key.rotate", "client_key.delete",
	"credential.revoke", "group.create", "group.update", "group.delete", "group.member.add", "group.member.remove",
	"installation.bootstrap", "installation.recover_owner", "invitation.create", "invitation.revoke",
	"link.create", "link.update", "link.delete", "link.icon.set", "link.icon.remove", "passkey.add", "passkey.rename", "passkey.remove", "recovery_codes.create",
	"role_binding.create", "role_binding.delete",
	"service_account.create", "service_account.update", "service_account.delete",
	"settings.update", "settings.image.set", "settings.image.remove", "user.create", "user.update", "user.delete",
}

// activityActions are those a person sees in their own account: their
// sign-ins and what changed about it, not every token an application got.
var activityActions = append([]string{
	"passkey.add", "passkey.rename", "passkey.remove", "credential.revoke", "recovery_codes.create", "grant.revoke",
	"invitation.create", "user.create", "user.update", "role_binding.create", "role_binding.delete",
}, signInActions...)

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
	// Category is one of the audit categories, or "" for every event.
	Category string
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
	switch f.Category {
	case AuditSignIns:
		arg.Actions = signInActions
	case AuditChanges:
		arg.Actions = changeActions
	case AuditRefusals:
		arg.Refusals = true
	case AuditGaps:
		arg.Gaps = true
	}
	if after != nil {
		arg.BeforeTime, arg.BeforeID = &after.Time, &after.ID
	}
	rows, err := d.st.Queries().SearchAuditEvents(ctx, arg)
	if err != nil {
		return nil, mapErr(err)
	}
	return d.auditEvents(ctx, rows)
}

// ListActivity lists what a person did and what was done to their account,
// newest first, paged as ListAuditEvents is.
func (d *Directory) ListActivity(ctx context.Context, userID uuid.UUID, after *AuditCursor, limit int) ([]AuditEvent, error) {
	arg := db.ListActivityParams{UserID: userID, TargetID: userID.String(), Actions: activityActions, Lim: Page{Limit: limit}.limit()}
	if after != nil {
		arg.BeforeTime, arg.BeforeID = &after.Time, &after.ID
	}
	rows, err := d.st.Queries().ListActivity(ctx, arg)
	if err != nil {
		return nil, mapErr(err)
	}
	same := make([]db.SearchAuditEventsRow, len(rows))
	for i, r := range rows {
		same[i] = db.SearchAuditEventsRow(r)
	}
	return d.auditEvents(ctx, same)
}

// auditEvents are rows with the names of what they mention, in one query.
func (d *Directory) auditEvents(ctx context.Context, rows []db.SearchAuditEventsRow) ([]AuditEvent, error) {
	out := make([]AuditEvent, len(rows))
	mentions := make([][]uuid.UUID, len(rows))
	var ids []uuid.UUID
	for i, e := range rows {
		out[i] = AuditEvent{
			ID: e.ID, Time: e.Time, Action: e.Action, Result: e.Result, ActorType: e.ActorType, ActorID: e.ActorID,
			TargetType: e.TargetType, TargetID: e.TargetID, SourceAddr: e.SourceAddr, Details: e.Details,
			UserAgent: e.UserAgent, PostQuantumGap: e.PostQuantumGap,
		}
		mentions[i] = mentioned(e)
		ids = append(ids, mentions[i]...)
	}
	if len(ids) == 0 {
		return out, nil
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	named, err := d.st.Queries().AuditNames(ctx, slices.Compact(ids))
	if err != nil {
		return nil, mapErr(err)
	}
	names := make(map[uuid.UUID]string, len(named))
	for _, n := range named {
		names[n.ID] = n.Name
	}
	for i := range out {
		for _, id := range mentions[i] {
			if n, ok := names[id]; ok {
				if out[i].Names == nil {
					out[i].Names = map[string]string{}
				}
				out[i].Names[id.String()] = n
			}
		}
	}
	return out, nil
}

// mentioned are the IDs an event names: who acted, on what, and those among
// its details.
func mentioned(e db.SearchAuditEventsRow) []uuid.UUID {
	var ids []uuid.UUID
	if e.ActorID != nil {
		ids = append(ids, *e.ActorID)
	}
	if id, err := uuid.Parse(e.TargetID); err == nil {
		ids = append(ids, id)
	}
	var details any
	if json.Unmarshal(e.Details, &details) != nil {
		return ids
	}
	return detailIDs(ids, details)
}

// detailIDs adds to ids those anywhere in v.
func detailIDs(ids []uuid.UUID, v any) []uuid.UUID {
	switch v := v.(type) {
	case string:
		if id, err := uuid.Parse(v); err == nil {
			ids = append(ids, id)
		}
	case []any:
		for _, x := range v {
			ids = detailIDs(ids, x)
		}
	case map[string]any:
		for _, x := range v {
			ids = detailIDs(ids, x)
		}
	}
	return ids
}
