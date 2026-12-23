// Package directory manages the resources an administrator configures
// (DESIGN.md section 5): people, their credentials and invitations, groups,
// service accounts, applications and their credentials, access policies and
// role bindings. The management API is a thin layer over it.
//
// Every change runs in one transaction with its audit event, and updates and
// deletes name the version they expect (the API's ETag), so two editors cannot
// silently overwrite each other.
package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Errors callers map to HTTP statuses.
var (
	ErrNotFound        = errors.New("not found")
	ErrVersionMismatch = errors.New("the resource has changed since it was read")
	ErrNameTaken       = errors.New("the name is already in use")
	ErrInUse           = errors.New("the resource is still referenced")
	ErrReserved        = errors.New("the resource is built in and cannot be changed")
	// ErrGroupCycle refuses a membership that would put a group inside
	// itself, directly or through other groups.
	ErrGroupCycle = errors.New("a group cannot contain itself")
)

// InvalidError is a request that breaks a rule about one field.
type InvalidError struct {
	Field  string
	Reason string
}

func (e *InvalidError) Error() string { return e.Field + ": " + e.Reason }

func invalid(field, format string, args ...any) error {
	return &InvalidError{Field: field, Reason: fmt.Sprintf(format, args...)}
}

// Directory is the resource store.
type Directory struct {
	st  *store.Store
	rec *audit.Recorder
}

// New returns a Directory.
func New(st *store.Store, rec *audit.Recorder) *Directory { return &Directory{st: st, rec: rec} }

// MaxPage is the most items one List call returns.
const MaxPage = 200

// Page selects part of a list: items after the given ID, in creation order.
type Page struct {
	After *uuid.UUID
	Limit int
	// Q keeps only what contains it, ignoring case: a person's username,
	// display name or email address, another resource's name or description.
	// Lists of applications and links ignore it.
	Q *string
}

func (p Page) limit() int32 {
	if p.Limit <= 0 || p.Limit > MaxPage {
		return MaxPage
	}
	return int32(p.Limit) //nolint:gosec // bounded above
}

var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidName checks a resource name: a lowercase slug of at most 63 characters.
func ValidName(name string) error {
	if !namePattern.MatchString(name) {
		return invalid("name", "use 1-63 lowercase letters, digits and hyphens, starting and ending with a letter or digit")
	}
	return nil
}

var labelKeyPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9._/-]{0,61}[a-z0-9])?$`)

// Limits on free text.
const (
	maxLabels      = 32
	maxLabelValue  = 256
	maxDescription = 1024
)

func labelsJSON(labels map[string]string) ([]byte, error) {
	if len(labels) > maxLabels {
		return nil, invalid("labels", "at most %d", maxLabels)
	}
	for k, v := range labels {
		if !labelKeyPattern.MatchString(k) {
			return nil, invalid("labels", "key %q: use lowercase letters, digits, '.', '_', '/' and '-'", k)
		}
		if len(v) > maxLabelValue || !utf8.ValidString(v) {
			return nil, invalid("labels", "value for %q: at most %d bytes of UTF-8", k, maxLabelValue)
		}
	}
	if labels == nil {
		labels = map[string]string{}
	}
	return json.Marshal(labels)
}

func parseLabels(raw []byte) map[string]string {
	m := map[string]string{}
	_ = json.Unmarshal(raw, &m)
	return m
}

func checkDescription(s string) error {
	if len(s) > maxDescription || !utf8.ValidString(s) {
		return invalid("description", "at most %d bytes of UTF-8", maxDescription)
	}
	return nil
}

// mapErr turns database errors into the package's errors.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505": // unique_violation
			if strings.HasSuffix(pg.ConstraintName, "_name_key") {
				return ErrNameTaken
			}
		case "23001": // restrict_violation: ON DELETE RESTRICT
			return ErrInUse
		case "23503": // foreign_key_violation
			if strings.Contains(pg.Message, "update or delete") {
				return ErrInUse
			}
			return invalid(column(pg), "refers to something that does not exist")
		}
	}
	return err
}

// column names the field a foreign key error is about. PostgreSQL puts it in
// the detail: `Key (access_policy_id)=(...) is not present in table ...`.
func column(pg *pgconn.PgError) string {
	if pg.ColumnName != "" {
		return pg.ColumnName
	}
	if _, rest, ok := strings.Cut(pg.Detail, "Key ("); ok {
		if col, _, ok := strings.Cut(rest, ")"); ok {
			return col
		}
	}
	return "reference"
}

// tx runs fn in a transaction and maps its error.
func (d *Directory) tx(ctx context.Context, fn func(q *db.Queries) error) error {
	return mapErr(d.st.InTx(ctx, fn))
}

// changed reports the outcome of a versioned update or delete that touched no
// row: the resource is gone, or its version moved on.
func changed(ctx context.Context, exists func(context.Context) error) error {
	if err := exists(ctx); err != nil {
		return mapErr(err)
	}
	return ErrVersionMismatch
}

func newID() uuid.UUID { return uuid.Must(uuid.NewV7()) }
