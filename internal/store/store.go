// Package store is Katra's PostgreSQL access: the connection pool, its TLS
// policy, and schema migrations.
package store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/pqtls"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Store is an open connection pool.
type Store struct {
	pool        *pgxpool.Pool
	keyExchange atomic.Value // string: the last negotiated TLS group, for /readyz
}

// Open connects to PostgreSQL. With RequirePostQuantum (the default), it
// refuses connection strings that could ever connect unencrypted, offers only
// post-quantum key exchange groups, and checks every new connection actually
// negotiated one (DESIGN.md section 14).
func Open(ctx context.Context, cfg config.Database, log *slog.Logger) (*Store, error) {
	if cfg.URL == "" {
		return nil, errors.New("database.url is not set")
	}
	pcfg, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		// pgx's error can quote the connection string, password included.
		return nil, errors.New("database.url could not be parsed")
	}
	if cfg.MaxConns > 0 {
		pcfg.MaxConns = cfg.MaxConns
	}
	if err := applyTLSPolicy(pcfg.ConnConfig, cfg.RequirePostQuantum); err != nil {
		return nil, err
	}
	if tc := pcfg.ConnConfig.TLSConfig; tc != nil && tc.InsecureSkipVerify {
		log.Warn("database server certificate is not verified; use sslmode=verify-full outside tests")
	}

	s := &Store{}
	s.keyExchange.Store("")
	require := cfg.RequirePostQuantum
	pcfg.AfterConnect = func(_ context.Context, conn *pgx.Conn) error {
		state, encrypted := tlsState(conn.PgConn())
		if !encrypted {
			if require {
				return errors.New("database connection is not encrypted; post-quantum key exchange is required")
			}
			s.keyExchange.Store("none")
			return nil
		}
		if err := pqtls.Check(state, require); err != nil {
			return fmt.Errorf("database connection: %w", err)
		}
		s.keyExchange.Store(state.CurveID.String())
		return nil
	}

	pool, err := pgxpool.NewWithConfig(ctx, pcfg)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	s.pool = pool
	return s, nil
}

// applyTLSPolicy sets Katra's TLS policy on the primary connection config and
// every fallback pgx derived from sslmode.
func applyTLSPolicy(cc *pgx.ConnConfig, requirePostQuantum bool) error {
	if requirePostQuantum {
		if cc.TLSConfig == nil {
			return errors.New("database.url does not use TLS, and post-quantum key exchange is required: set sslmode=verify-full")
		}
		for _, fb := range cc.Fallbacks {
			if fb.TLSConfig == nil {
				return errors.New("database.url allows an unencrypted fallback (sslmode=prefer or allow): set sslmode=verify-full")
			}
		}
	}
	if cc.TLSConfig != nil {
		pqtls.Apply(cc.TLSConfig, requirePostQuantum)
	}
	for _, fb := range cc.Fallbacks {
		if fb.TLSConfig != nil && fb.TLSConfig != cc.TLSConfig {
			pqtls.Apply(fb.TLSConfig, requirePostQuantum)
		}
	}
	return nil
}

func tlsState(pc *pgconn.PgConn) (tls.ConnectionState, bool) {
	tc, ok := pc.Conn().(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, false
	}
	return tc.ConnectionState(), true
}

// IsUniqueViolation reports whether err is PostgreSQL refusing a duplicate.
func IsUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Queries runs generated queries outside a transaction.
func (s *Store) Queries() *db.Queries { return db.New(s.pool) }

// InTx runs fn in a transaction, committing if it returns nil.
func (s *Store) InTx(ctx context.Context, fn func(q *db.Queries) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return fn(db.New(tx)) })
}

// Pool returns the underlying pool.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// KeyExchange returns the TLS key exchange group the most recent connection
// negotiated, "none" for an unencrypted one, or "" before any connection.
func (s *Store) KeyExchange() string { return s.keyExchange.Load().(string) }

// Ping checks the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Close closes every connection.
func (s *Store) Close() { s.pool.Close() }
