package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

func TestIntegrationRecord(t *testing.T) {
	t.Parallel()
	s := storetest.Open(t)
	ctx := context.Background()
	var logs bytes.Buffer
	r := audit.New(slog.New(slog.NewJSONHandler(&logs, nil)))
	actor := uuid.New()

	err := s.InTx(ctx, func(q *db.Queries) error {
		return r.Record(ctx, q, audit.Event{
			ActorType: audit.ActorUser, ActorID: &actor, Action: "session.create",
			TargetType: "session", TargetID: "s1", Result: audit.Success,
			SourceAddr: "192.0.2.1", Details: map[string]any{"method": "passkey"},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	// An event recorded in a transaction that rolls back is not stored.
	errRollback := errors.New("roll back")
	_ = s.InTx(ctx, func(q *db.Queries) error {
		_ = r.Record(ctx, q, audit.Event{ActorType: audit.ActorSystem, Action: "never.stored", Result: audit.Success})
		return errRollback
	})

	events, err := s.Queries().ListAuditEvents(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != "session.create" || *events[0].ActorID != actor {
		t.Fatalf("events = %+v", events)
	}
	var details map[string]string
	if err := json.Unmarshal(events[0].Details, &details); err != nil || details["method"] != "passkey" {
		t.Fatalf("details = %s, %v", events[0].Details, err)
	}
	if !strings.Contains(logs.String(), `"action":"session.create"`) {
		t.Fatalf("not logged: %s", logs.String())
	}

}
