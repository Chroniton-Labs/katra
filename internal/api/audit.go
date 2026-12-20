package api

import (
	"encoding/base64"
	"encoding/binary"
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
	events, err := s.dir.ListAuditEvents(r.Context(), f, after, p.Limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.AuditEventList{Items: make([]apigen.AuditEvent, len(events))}
	for i, e := range events {
		out.Items[i] = apigen.AuditEvent{
			Id: e.ID, Time: e.Time, Action: e.Action, Result: apigen.AuditResult(e.Result),
			Actor:  apigen.AuditActor{Type: apigen.ActorType(e.ActorType), Id: e.ActorID},
			Target: apigen.AuditTarget{Type: e.TargetType, Id: e.TargetID}, SourceAddress: e.SourceAddr, Details: e.Details,
		}
	}
	if n := len(events); n > 0 && n == p.Limit {
		last := events[n-1]
		t := auditToken(directory.AuditCursor{Time: last.Time, ID: last.ID})
		out.NextPageToken = &t
	}
	writeJSON(w, http.StatusOK, out)
}
