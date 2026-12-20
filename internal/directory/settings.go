package directory

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/password"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Settings are the installation-wide settings changed at run time (DESIGN.md
// sections 5 and 9): the defaults the configuration file does not hold. One
// exists, versioned like every resource.
type Settings struct {
	Version    int64
	UpdateTime time.Time
	SettingsSpec
}

// SettingsSpec is what a caller sets. A zero field takes its default.
type SettingsSpec struct {
	// Token lifetimes for an application that does not set its own, when it
	// is created or replaced.
	DefaultAccessTokenLifetime  time.Duration
	DefaultIDTokenLifetime      time.Duration
	DefaultRefreshTokenLifetime time.Duration
	// PasswordMinLength is the fewest characters a new password may have,
	// from password.MinLength to password.MaxMinLength.
	PasswordMinLength int
}

func (s SettingsSpec) withDefaults() SettingsSpec {
	if s.DefaultAccessTokenLifetime == 0 {
		s.DefaultAccessTokenLifetime = DefaultAccessTokenLifetime
	}
	if s.DefaultIDTokenLifetime == 0 {
		s.DefaultIDTokenLifetime = DefaultIDTokenLifetime
	}
	if s.DefaultRefreshTokenLifetime == 0 {
		s.DefaultRefreshTokenLifetime = DefaultRefreshTokenLifetime
	}
	if s.PasswordMinLength == 0 {
		s.PasswordMinLength = password.MinLength
	}
	return s
}

func (s SettingsSpec) check() error {
	if err := between("default_access_token_lifetime", s.DefaultAccessTokenLifetime, minTokenLifetime, maxTokenLifetime); err != nil {
		return err
	}
	if err := between("default_id_token_lifetime", s.DefaultIDTokenLifetime, minTokenLifetime, maxTokenLifetime); err != nil {
		return err
	}
	if err := between("default_refresh_token_lifetime", s.DefaultRefreshTokenLifetime, minRefreshLifetime, maxRefreshLifetime); err != nil {
		return err
	}
	if s.PasswordMinLength < password.MinLength || s.PasswordMinLength > password.MaxMinLength {
		return invalid("password_min_length", "between %d and %d characters", password.MinLength, password.MaxMinLength)
	}
	return nil
}

// SettingsFrom reads a settings row.
func SettingsFrom(r db.Setting) Settings {
	return Settings{
		Version: r.Version, UpdateTime: r.UpdateTime,
		SettingsSpec: SettingsSpec{
			DefaultAccessTokenLifetime:  time.Duration(r.DefaultAccessTokenLifetime) * time.Second,
			DefaultIDTokenLifetime:      time.Duration(r.DefaultIDTokenLifetime) * time.Second,
			DefaultRefreshTokenLifetime: time.Duration(r.DefaultRefreshTokenLifetime) * time.Second,
			PasswordMinLength:           int(r.PasswordMinLength),
		},
	}
}

// GetSettings reads the settings.
func (d *Directory) GetSettings(ctx context.Context) (Settings, error) {
	r, err := d.st.Queries().GetSettings(ctx)
	if err != nil {
		return Settings{}, mapErr(err)
	}
	return SettingsFrom(r), nil
}

// settingsChanges is what an update changed, each field in the API's units
// (seconds, characters) from its old value to its new one.
func settingsChanges(from, to SettingsSpec) map[string]any {
	out := map[string]any{}
	add := func(field string, a, b int64) {
		if a != b {
			out[field] = map[string]any{"from": a, "to": b}
		}
	}
	add("default_access_token_lifetime", int64(from.DefaultAccessTokenLifetime/time.Second), int64(to.DefaultAccessTokenLifetime/time.Second))
	add("default_id_token_lifetime", int64(from.DefaultIDTokenLifetime/time.Second), int64(to.DefaultIDTokenLifetime/time.Second))
	add("default_refresh_token_lifetime", int64(from.DefaultRefreshTokenLifetime/time.Second), int64(to.DefaultRefreshTokenLifetime/time.Second))
	add("password_min_length", int64(from.PasswordMinLength), int64(to.PasswordMinLength))
	return out
}

// UpdateSettings replaces the settings if they are still at version. The
// audit event (settings.update) records each change from its old value.
func (d *Directory) UpdateSettings(ctx context.Context, actor audit.Actor, version int64, spec SettingsSpec) (Settings, error) {
	spec = spec.withDefaults()
	if err := spec.check(); err != nil {
		return Settings{}, err
	}
	var out Settings
	err := d.tx(ctx, func(q *db.Queries) error {
		cur, err := q.GetSettings(ctx)
		if err != nil {
			return err
		}
		r, err := q.UpdateSettings(ctx, db.UpdateSettingsParams{
			Version:                     version,
			DefaultAccessTokenLifetime:  seconds(spec.DefaultAccessTokenLifetime),
			DefaultIDTokenLifetime:      seconds(spec.DefaultIDTokenLifetime),
			DefaultRefreshTokenLifetime: seconds(spec.DefaultRefreshTokenLifetime),
			PasswordMinLength:           int32(spec.PasswordMinLength), //nolint:gosec // check bounds it
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVersionMismatch
		}
		if err != nil {
			return err
		}
		out = SettingsFrom(r)
		return d.rec.Record(ctx, q, actor.Event("settings.update", "settings", "settings",
			settingsChanges(SettingsFrom(cur).SettingsSpec, out.SettingsSpec)))
	})
	return out, err
}
