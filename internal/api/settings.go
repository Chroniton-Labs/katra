package api

import (
	"net/http"
	"time"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

// Configuration is what Katra's configuration file holds among the settings
// DESIGN.md section 5 lists: GET /settings shows it, and only the file
// changes it.
type Configuration struct {
	PasskeyRPID            string
	SessionIdleTimeout     time.Duration
	SessionAbsoluteTimeout time.Duration
	RequirePostQuantum     bool
	// ConsoleDisabled is the opposite of console.enabled: nobody signs in to
	// the console.
	ConsoleDisabled bool
	// TLSTerminated is whether Katra ends the browser's TLS itself, with no
	// proxy in front; the others are
	// server.tls and database.require_post_quantum.
	TLSTerminated              bool
	TLSRequirePostQuantum      bool
	DatabaseRequirePostQuantum bool
}

func (c Configuration) access() directory.AccessConfiguration {
	return directory.AccessConfiguration{RequirePostQuantum: c.RequirePostQuantum, ConsoleDisabled: c.ConsoleDisabled}
}

// settingsWriters may change the settings.
var settingsWriters = adminWriters

func settingsFields(s directory.SettingsSpec) apigen.SettingsFields {
	return apigen.SettingsFields{
		DefaultAccessTokenLifetime:  secondsOut(s.DefaultAccessTokenLifetime),
		DefaultIdTokenLifetime:      secondsOut(s.DefaultIDTokenLifetime),
		DefaultRefreshTokenLifetime: secondsOut(s.DefaultRefreshTokenLifetime),
		PasswordMinLength:           &s.PasswordMinLength,
		InstallationName:            &s.InstallationName, AccentColor: &s.AccentColor, AccentColorDark: &s.AccentColorDark,
	}
}

func settingsSpec(f apigen.SettingsFields) (directory.SettingsSpec, error) {
	for field, v := range map[string]*int{
		"default_access_token_lifetime": f.DefaultAccessTokenLifetime, "default_id_token_lifetime": f.DefaultIdTokenLifetime,
		"default_refresh_token_lifetime": f.DefaultRefreshTokenLifetime, "password_min_length": f.PasswordMinLength,
	} {
		if v != nil && *v <= 0 {
			return directory.SettingsSpec{}, problemInvalid(field, "a positive number; leave it out for the default")
		}
	}
	return directory.SettingsSpec{
		DefaultAccessTokenLifetime:  secondsIn(f.DefaultAccessTokenLifetime),
		DefaultIDTokenLifetime:      secondsIn(f.DefaultIdTokenLifetime),
		DefaultRefreshTokenLifetime: secondsIn(f.DefaultRefreshTokenLifetime),
		PasswordMinLength:           deref(f.PasswordMinLength),
		InstallationName:            deref(f.InstallationName), AccentColor: deref(f.AccentColor), AccentColorDark: deref(f.AccentColorDark),
	}, nil
}

func (s *Server) sendSettings(w http.ResponseWriter, set directory.Settings) {
	issuer := ""
	if s.publicURL != nil {
		issuer = s.publicURL.String()
	}
	w.Header().Set("ETag", etag(set.Version))
	images := map[string]any{}
	for field, i := range map[string]*directory.Icon{"logo_url": set.Logo, "logo_dark_url": set.LogoDark, "background_url": set.Background} {
		if i != nil {
			images[field] = i.Path()
		}
	}
	writeJSON(w, http.StatusOK, compose[apigen.Settings](settingsFields(set.SettingsSpec), images, map[string]any{
		"etag": etag(set.Version), "update_time": set.UpdateTime,
		"configuration": apigen.SettingsConfiguration{
			Issuer:                 issuer,
			PasskeyRpId:            s.config.PasskeyRPID,
			SessionIdleTimeout:     int(s.config.SessionIdleTimeout / time.Second),
			SessionAbsoluteTimeout: int(s.config.SessionAbsoluteTimeout / time.Second),
			RequirePostQuantum:     s.config.RequirePostQuantum,
			IconLibrary:            s.library != nil,
		},
	}))
}

// GetSettings is GET /settings.
func (s *Server) GetSettings(w http.ResponseWriter, r *http.Request) {
	set, err := s.dir.GetSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.sendSettings(w, set)
}

// settingsTarget reads the settings a change is about and checks If-Match
// against them.
func (s *Server) settingsTarget(w http.ResponseWriter, r *http.Request, match string) (directory.Settings, bool) {
	set, err := s.dir.GetSettings(r.Context())
	if err == nil {
		var version int64
		var star bool
		version, star, err = ifMatch(match)
		if err == nil && !star && version != set.Version {
			err = directory.ErrVersionMismatch
		}
	}
	if err != nil {
		s.fail(w, r, err)
		return set, false
	}
	return set, true
}

// ReplaceSettings is PUT /settings.
func (s *Server) ReplaceSettings(w http.ResponseWriter, r *http.Request, p apigen.ReplaceSettingsParams) {
	c, ok := s.allow(w, r, settingsWriters)
	if !ok {
		return
	}
	var f apigen.SettingsFields
	if err := decode(w, r, mediaJSON, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	cur, ok := s.settingsTarget(w, r, p.IfMatch)
	if !ok {
		return
	}
	s.saveSettings(w, r, c, cur, f)
}

// PatchSettings is PATCH /settings.
func (s *Server) PatchSettings(w http.ResponseWriter, r *http.Request, p apigen.PatchSettingsParams) {
	c, ok := s.allow(w, r, settingsWriters)
	if !ok {
		return
	}
	var patch map[string]any
	if err := decode(w, r, mediaMergePatch, &patch); err != nil {
		s.fail(w, r, err)
		return
	}
	cur, ok := s.settingsTarget(w, r, p.IfMatch)
	if !ok {
		return
	}
	var f apigen.SettingsFields
	if err := patched(settingsFields(cur.SettingsSpec), patch, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	s.saveSettings(w, r, c, cur, f)
}

// saveSettings writes new fields, but only over the version of cur the
// caller saw.
func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request, c caller, cur directory.Settings, f apigen.SettingsFields) {
	spec, err := settingsSpec(f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	set, err := s.dir.UpdateSettings(r.Context(), c.actor, cur.Version, spec)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.sendSettings(w, set)
}

// SetSettingsImage is PUT /settings/images/{image}.
func (s *Server) SetSettingsImage(w http.ResponseWriter, r *http.Request, image apigen.SettingsImage, p apigen.SetSettingsImageParams) {
	c, ok := s.allow(w, r, settingsWriters)
	if !ok {
		return
	}
	mt, data, err := imageBody(w, r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.changeSettingsImage(w, r, c, image, p.IfMatch, mt, data)
}

// DeleteSettingsImage is DELETE /settings/images/{image}.
func (s *Server) DeleteSettingsImage(w http.ResponseWriter, r *http.Request, image apigen.SettingsImage, p apigen.DeleteSettingsImageParams) {
	if c, ok := s.allow(w, r, settingsWriters); ok {
		s.changeSettingsImage(w, r, c, image, p.IfMatch, "", nil)
	}
}

func (s *Server) changeSettingsImage(w http.ResponseWriter, r *http.Request, c caller, image apigen.SettingsImage, match, contentType string, data []byte) {
	if !image.Valid() {
		s.fail(w, r, problemNotFound("There is no such image: logo, logo-dark or background."))
		return
	}
	cur, ok := s.settingsTarget(w, r, match)
	if !ok {
		return
	}
	set, err := s.dir.SetSettingsImage(r.Context(), c.actor, string(image), cur.Version, contentType, data)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.sendSettings(w, set)
}
