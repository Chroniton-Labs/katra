// Package jobs runs Katra's background work: deleting expired rows now, and
// signing-key rotation later (DESIGN.md section 12). Every replica runs the
// loop, but each round runs only on the replica that wins a PostgreSQL
// advisory lock, so the work is never done twice at once.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// lockKey is the advisory lock a round holds. Distinct from the migration
// lock: "katrj", one letter on from "katra".
const lockKey = 0x6b6174726a

// Task is one piece of background work. Run returns how many rows it changed,
// for the log.
type Task struct {
	Name string
	Run  func(ctx context.Context, q *db.Queries) (int64, error)
}

// Runner runs its tasks every interval.
type Runner struct {
	st       *store.Store
	log      *slog.Logger
	interval time.Duration
	tasks    []Task
}

// New returns a Runner.
func New(st *store.Store, log *slog.Logger, interval time.Duration, tasks ...Task) *Runner {
	return &Runner{st: st, log: log, interval: interval, tasks: tasks}
}

// Run runs rounds until ctx is cancelled: the first shortly after start, then
// every interval, give or take a tenth so replicas drift apart.
func (r *Runner) Run(ctx context.Context) {
	next := time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
		if _, err := r.RunOnce(ctx); err != nil && ctx.Err() == nil {
			r.log.Error("background jobs", "error", err)
		}
		jitter := time.Duration(rand.Int64N(int64(r.interval/5)+1)) - r.interval/10 //nolint:gosec // scheduling jitter, not a secret
		next = r.interval + jitter
	}
}

// RunOnce runs every task if this replica wins the lock. It reports whether it
// did; another replica holding the lock is not an error. A failing task is
// logged and does not stop the others.
func (r *Runner) RunOnce(ctx context.Context) (bool, error) {
	conn, err := r.st.Pool().Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("acquiring a connection: %w", err)
	}
	defer conn.Release()

	var won bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockKey).Scan(&won); err != nil {
		return false, fmt.Errorf("taking the jobs lock: %w", err)
	}
	if !won {
		return false, nil
	}
	defer func() {
		// The lock belongs to this connection's session: release it on the
		// same connection, even when ctx is already cancelled.
		ctx := context.WithoutCancel(ctx)
		if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lockKey); err != nil {
			r.log.Error("releasing the jobs lock", "error", err)
			conn.Conn().Close(ctx) //nolint:errcheck,gosec // closing ends the session, which drops the lock
		}
	}()

	q := db.New(conn)
	var errs []error
	for _, t := range r.tasks {
		n, err := t.Run(ctx, q)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.Name, err))
			continue
		}
		if n > 0 {
			r.log.Info("background job", "task", t.Name, "rows", n)
		}
	}
	return true, errors.Join(errs...)
}

// Cleanup returns the tasks that delete rows nothing needs any more.
func Cleanup() []Task {
	return []Task{
		{"delete dead sessions", func(ctx context.Context, q *db.Queries) (int64, error) { return q.DeleteDeadSessions(ctx) }},
		{"delete expired login flows", func(ctx context.Context, q *db.Queries) (int64, error) { return q.DeleteExpiredLoginFlows(ctx) }},
		{"delete stale throttles", func(ctx context.Context, q *db.Queries) (int64, error) { return q.DeleteStaleThrottles(ctx) }},
		{"delete ended invitations", func(ctx context.Context, q *db.Queries) (int64, error) { return q.DeleteEndedInvitations(ctx) }},
		{"delete expired client assertions", func(ctx context.Context, q *db.Queries) (int64, error) { return q.DeleteExpiredClientAssertions(ctx) }},
		{"delete expired authorization requests", func(ctx context.Context, q *db.Queries) (int64, error) {
			return q.DeleteExpiredAuthorizationRequests(ctx)
		}},
		{"delete expired authorization codes", func(ctx context.Context, q *db.Queries) (int64, error) {
			return q.DeleteExpiredAuthorizationCodes(ctx)
		}},
		{"delete expired refresh tokens", func(ctx context.Context, q *db.Queries) (int64, error) { return q.DeleteExpiredRefreshTokens(ctx) }},
		{"delete old icon library files", func(ctx context.Context, q *db.Queries) (int64, error) { return q.DeleteOldLibraryFiles(ctx) }},
		{"delete ended grants", func(ctx context.Context, q *db.Queries) (int64, error) { return q.DeleteEndedGrants(ctx) }},
		{"delete expired device authorizations", func(ctx context.Context, q *db.Queries) (int64, error) {
			return q.DeleteExpiredDeviceAuthorizations(ctx)
		}},
	}
}
