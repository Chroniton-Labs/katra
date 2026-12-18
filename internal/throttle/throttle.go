// Package throttle slows down guessing (DESIGN.md section 6, abuse
// controls). Failed credential checks are counted per account and per
// source address, in PostgreSQL so every replica sees the same counts. Too
// many failures in a window lock the key for a while; repeated lockouts
// lengthen it, up to a cap. Nothing is locked forever: an administrator is
// never needed to let someone back in.
//
// Account keys use the username as typed, whether or not it exists, so a
// lockout reveals nothing about which accounts do.
package throttle

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Limit is a policy for one kind of key.
type Limit struct {
	Max      int32         // failures allowed in Window
	Window   time.Duration // counting window
	BaseLock time.Duration // first lockout; doubles with each further one
	MaxLock  time.Duration // longest lockout
}

// Policies.
var (
	Account = Limit{Max: 5, Window: 15 * time.Minute, BaseLock: time.Minute, MaxLock: time.Hour}
	Address = Limit{Max: 30, Window: 15 * time.Minute, BaseLock: 5 * time.Minute, MaxLock: time.Hour}
)

// lockoutMemory is how long after its last failure a key's lockout history
// is forgotten.
const lockoutMemory = 24 * time.Hour

// AccountKey is the key for a username as typed.
func AccountKey(username string) string { return "account:" + strings.ToLower(username) }

// AddressKey is the key for a client address. IPv6 addresses are counted per
// /64, the block one client typically controls.
func AddressKey(a netip.Addr) string {
	if a.Is6() && !a.Is4In6() {
		p, _ := a.Prefix(64)
		return "addr:" + p.String()
	}
	return "addr:" + a.Unmap().String()
}

// Throttle reads and writes counters.
type Throttle struct{ st *store.Store }

// New returns a Throttle.
func New(st *store.Store) *Throttle { return &Throttle{st: st} }

// LockedUntil returns the latest lockout among keys still in force, or the
// zero time.
func (t *Throttle) LockedUntil(ctx context.Context, keys ...string) (time.Time, error) {
	until, err := t.st.Queries().ThrottleLockedUntil(ctx, keys)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (until == nil || until.Before(time.Now()))) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return *until, nil
}

// Fail counts a failure against key under l, locking it when l.Max is
// reached. It runs in its own transaction, so a failure is counted even when
// the caller's transaction rolls back.
func (t *Throttle) Fail(ctx context.Context, key string, l Limit) error {
	return t.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.EnsureThrottle(ctx, key); err != nil {
			return err
		}
		row, err := q.LockThrottle(ctx, key)
		if err != nil {
			return err
		}
		now := time.Now()
		if now.Sub(row.UpdateTime) > lockoutMemory {
			row.Lockouts = 0
		}
		if now.Sub(row.WindowStart) > l.Window {
			row.Failures, row.WindowStart = 0, now
		}
		row.Failures++
		if row.Failures >= l.Max {
			lock := l.BaseLock << min(row.Lockouts, 16)
			if lock > l.MaxLock || lock <= 0 {
				lock = l.MaxLock
			}
			until := now.Add(lock)
			row.LockedUntil = &until
			row.Lockouts++
			row.Failures, row.WindowStart = 0, now
		}
		return q.SaveThrottle(ctx, db.SaveThrottleParams{
			Key: key, Failures: row.Failures, WindowStart: row.WindowStart,
			LockedUntil: row.LockedUntil, Lockouts: row.Lockouts,
		})
	})
}

// Succeed clears key's failure count (not its lockout history).
func (t *Throttle) Succeed(ctx context.Context, key string) error {
	return t.st.Queries().ResetThrottle(ctx, key)
}
