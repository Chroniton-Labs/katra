package api

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

// auditToken encodes the last event of a page: its time in microseconds
// (PostgreSQL's precision), then its ID.
func auditToken(c directory.AuditCursor) string {
	b := make([]byte, 8, 24)
	binary.BigEndian.PutUint64(b, uint64(c.Time.UnixMicro())) //nolint:gosec // a time's bits, decoded the same way
	return base64.RawURLEncoding.EncodeToString(append(b, c.ID[:]...))
}

func auditCursor(token *string) (*directory.AuditCursor, error) {
	if token == nil || *token == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(*token)
	if err != nil || len(raw) != 24 {
		return nil, problemBadRequest("page_token is not one this API issued.")
	}
	id, _ := uuid.FromBytes(raw[8:])
	micros := int64(binary.BigEndian.Uint64(raw[:8])) //nolint:gosec // see auditToken
	return &directory.AuditCursor{Time: time.UnixMicro(micros), ID: id}, nil
}

// ListAuditEvents is GET /audit-events. Reading the log is not itself
// audited, unless refused.
func (s *Server) ListAuditEvents(w http.ResponseWriter, r *http.Request, params apigen.ListAuditEventsParams) {
	if _, ok := s.allow(w, r, auditReaders); !ok {
		return
	}
	p, err := page(params.PageSize, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	after, err := auditCursor(params.PageToken)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f := directory.AuditFilter{
		ActorID: params.ActorId, TargetType: params.TargetType, TargetID: params.TargetId, Action: params.Action,
		Since: params.Since, Until: params.Until,
	}
	if t := params.ActorType; t != nil {
		if !t.Valid() {
			s.fail(w, r, problemBadRequest("actor_type must be user, service_account, system or anonymous."))
			return
		}
		f.ActorType = (*string)(t)
	}
	if res := params.Result; res != nil {
		if !res.Valid() {
			s.fail(w, r, problemBadRequest("result must be success, failure or denied."))
			return
		}
		f.Result = (*string)(res)
	}
	if c := params.Category; c != nil {
		if !c.Valid() {
			s.fail(w, r, problemBadRequest("category must be sign-ins, refusals, changes or post-quantum-gaps."))
			return
		}
		f.Category = string(*c)
	}
	var events []directory.AuditEvent
	switch {
	case params.UserId == nil:
		events, err = s.dir.ListAuditEvents(r.Context(), f, after, p.Limit)
	case f != directory.AuditFilter{}:
		err = problemBadRequest("user_id cannot be combined with another filter.")
	default:
		events, err = s.dir.ListActivity(r.Context(), *params.UserId, after, p.Limit)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.AuditEventList{Items: make([]apigen.AuditEvent, len(events))}
	for i, e := range events {
		if e.Names == nil {
			e.Names = map[string]string{}
		}
		out.Items[i] = apigen.AuditEvent{
			Id: e.ID, Time: e.Time, Action: e.Action, Result: apigen.AuditResult(e.Result),
			Actor:  apigen.AuditActor{Type: apigen.ActorType(e.ActorType), Id: e.ActorID},
			Target: apigen.AuditTarget{Type: e.TargetType, Id: e.TargetID}, SourceAddress: e.SourceAddr, Details: e.Details,
			Names: e.Names, PostQuantumGap: e.PostQuantumGap,
		}
	}
	out.NextPageToken = nextAudit(events, p.Limit)
	writeJSON(w, http.StatusOK, out)
}

// nextAudit is the token of the page after events, nil after a short one.
func nextAudit(events []directory.AuditEvent, limit int) *string {
	n := len(events)
	if n == 0 || n < limit {
		return nil
	}
	return ptr(auditToken(directory.AuditCursor{Time: events[n-1].Time, ID: events[n-1].ID}))
}

// ListMyActivity is GET /me/activity. It says that somebody else changed the
// account, not who or from where: members don't learn who administers Katra
// from it, nor details meant for the audit log.
func (s *Server) ListMyActivity(w http.ResponseWriter, r *http.Request, params apigen.ListMyActivityParams) {
	c := me(r)
	p, err := page(params.PageSize, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	after, err := auditCursor(params.PageToken)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	events, err := s.dir.ListActivity(r.Context(), c.subject.ID, after, p.Limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.ActivityEventList{Items: make([]apigen.ActivityEvent, len(events)), NextPageToken: nextAudit(events, p.Limit)}
	for i, e := range events {
		a := apigen.ActivityEvent{Id: e.ID, Time: e.Time, Action: e.Action, Result: apigen.AuditResult(e.Result)}
		var d struct {
			Method        string `json:"method"`
			ApplicationID string `json:"application_id"`
		}
		if err := json.Unmarshal(e.Details, &d); err != nil {
			s.fail(w, r, err)
			return
		}
		if e.ActorID != nil && *e.ActorID == c.subject.ID {
			a.Self = true
			a.SourceAddress, a.UserAgent = optional(e.SourceAddr), optional(e.UserAgent)
			a.Method = optional(d.Method)
		}
		switch e.TargetType {
		case "application":
			a.ApplicationName = optional(e.Names[e.TargetID])
		case "grant":
			a.ApplicationName = optional(e.Names[d.ApplicationID])
		}
		out.Items[i] = a
	}
	writeJSON(w, http.StatusOK, out)
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
