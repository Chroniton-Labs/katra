package directory

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Application types (section 5).
const (
	AppWeb    = "web"    // a server-side application that can keep a secret
	AppSPA    = "spa"    // a browser application: a public client
	AppNative = "native" // a desktop or mobile application: a public client
	AppDevice = "device" // a TV or CLI using the device flow: a public client
)

// Grant types.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
)

// Client authentication methods at the token endpoint.
const (
	AuthSecretBasic   = "client_secret_basic"
	AuthPrivateKeyJWT = "private_key_jwt"
	AuthNone          = "none"
)

// Scopes Katra knows.
var Scopes = []string{"openid", "profile", "email", "groups", "offline_access"}

// Lifetime bounds, and the defaults an installation's settings start with
// (an application that sets no lifetime takes the settings').
const (
	DefaultAccessTokenLifetime  = 10 * time.Minute
	DefaultIDTokenLifetime      = 10 * time.Minute
	DefaultRefreshTokenLifetime = 30 * 24 * time.Hour
	minTokenLifetime            = time.Minute
	maxTokenLifetime            = time.Hour
	minRefreshLifetime          = time.Hour
	maxRefreshLifetime          = 90 * 24 * time.Hour
)

// Limits on lists.
const (
	maxURIs          = 20
	maxURILength     = 2048
	maxVisibleGroups = 100
	maxDisplayName   = 100
)

// The console (DESIGN.md section 11) is a built-in application, created by
// migration 0013 with these fixed IDs, with an access policy that admits
// everyone. Both are reserved: they are read like any other resource but
// never changed or deleted, and the application has no keys.
var (
	ConsoleID       = uuid.MustParse("00000000-0000-7000-8000-000000000001")
	ConsolePolicyID = uuid.MustParse("00000000-0000-7000-8000-000000000002")
)

// ConsoleName is the console application's name, and its policy's.
const ConsoleName = "katra-console"

// The console's paths on Katra's public origin: it is served under
// ConsolePath, which people return to when they sign out, and receives its
// authorization responses at ConsoleCallbackPath. Its redirect URIs are not
// stored: ConsoleRedirectURI and ConsolePostLogoutURI derive them.
const (
	ConsolePath         = "/console/"
	ConsoleCallbackPath = "/console/callback"
)

// ConsoleRedirectURI is the console's only redirect URI for an installation
// whose public origin (server.public_url) is origin.
func ConsoleRedirectURI(origin string) string {
	return strings.TrimSuffix(origin, "/") + ConsoleCallbackPath
}

// ConsolePostLogoutURI is the console's only post-logout redirect URI for an
// installation whose public origin is origin.
func ConsolePostLogoutURI(origin string) string {
	return strings.TrimSuffix(origin, "/") + ConsolePath
}

// Application is a relying party: something people sign in to through Katra.
type Application struct {
	ID         uuid.UUID
	Version    int64
	CreateTime time.Time
	UpdateTime time.Time
	// Icon is the launcher tile's icon, set apart from the spec; nil shows
	// the name's initials.
	Icon *Icon
	ApplicationSpec
}

// ClientID is the OAuth client_id: the application's ID.
func (a Application) ClientID() string { return a.ID.String() }

// ApplicationSpec is what a caller sets on an application. Empty fields take
// defaults that depend on the type.
type ApplicationSpec struct {
	Name                    string
	DisplayName             string
	Description             string
	Labels                  map[string]string
	Type                    string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	GrantTypes              []string
	Scopes                  []string
	TokenEndpointAuthMethod string
	SigningAlgorithm        string
	AccessTokenLifetime     time.Duration
	IDTokenLifetime         time.Duration
	RefreshTokenLifetime    time.Duration
	Consent                 string // implicit (first-party) or explicit
	// AccessPolicyID nil means nobody may sign in: deny by default.
	AccessPolicyID *uuid.UUID
	// RequirePKCE nil means true. Only a web application may set false, for
	// a client known to check the nonce (section 7); a request that sends a
	// code_challenge is held to it either way.
	RequirePKCE *bool
	// VisibleGroups are the groups this application may see in the groups claim.
	VisibleGroups    []uuid.UUID
	LaunchURL        string
	InitiateLoginURI string
	Category         string
	// ShowInLauncher puts a tile in the Apps launcher, once there is a
	// LaunchURL to open (section 5).
	ShowInLauncher bool
	Disabled       bool
}

// withDefaults fills empty fields, token lifetimes from the installation's
// settings.
func (s ApplicationSpec) withDefaults(set SettingsSpec) ApplicationSpec {
	if s.DisplayName == "" {
		s.DisplayName = s.Name
	}
	if len(s.GrantTypes) == 0 {
		s.GrantTypes = []string{GrantAuthorizationCode}
		if s.Type == AppDevice {
			s.GrantTypes = []string{GrantDeviceCode}
		}
	}
	if len(s.Scopes) == 0 {
		s.Scopes = []string{"openid", "profile", "email"}
	}
	if s.TokenEndpointAuthMethod == "" {
		s.TokenEndpointAuthMethod = AuthNone
		if s.Type == AppWeb {
			s.TokenEndpointAuthMethod = AuthSecretBasic
		}
	}
	if s.SigningAlgorithm == "" {
		// Third-party applications verify RS256 and little else (section 14).
		s.SigningAlgorithm = string(signing.RS256)
	}
	if s.AccessTokenLifetime == 0 {
		s.AccessTokenLifetime = set.DefaultAccessTokenLifetime
	}
	if s.IDTokenLifetime == 0 {
		s.IDTokenLifetime = set.DefaultIDTokenLifetime
	}
	if s.RefreshTokenLifetime == 0 {
		s.RefreshTokenLifetime = set.DefaultRefreshTokenLifetime
	}
	if s.Consent == "" {
		s.Consent = "implicit"
	}
	if s.RequirePKCE == nil {
		required := true
		s.RequirePKCE = &required
	}
	return s
}

// PKCERequired reports whether every authorization request must carry a
// PKCE challenge.
func (s ApplicationSpec) PKCERequired() bool { return s.RequirePKCE == nil || *s.RequirePKCE }

func (s ApplicationSpec) check() ([]byte, error) {
	if err := ValidName(s.Name); err != nil {
		return nil, err
	}
	if s.DisplayName == "" || utf8.RuneCountInString(s.DisplayName) > maxDisplayName || !utf8.ValidString(s.DisplayName) {
		return nil, invalid("display_name", "1-%d characters", maxDisplayName)
	}
	if err := checkDescription(s.Description); err != nil {
		return nil, err
	}
	if err := checkCategory(s.Category); err != nil {
		return nil, err
	}

	var allowedGrants []string
	switch s.Type {
	case AppWeb, AppSPA, AppNative:
		allowedGrants = []string{GrantAuthorizationCode, GrantRefreshToken}
		if !slices.Contains(s.GrantTypes, GrantAuthorizationCode) {
			return nil, invalid("grant_types", "a %s application needs authorization_code", s.Type)
		}
	case AppDevice:
		allowedGrants = []string{GrantDeviceCode, GrantRefreshToken}
		if !slices.Contains(s.GrantTypes, GrantDeviceCode) {
			return nil, invalid("grant_types", "a device application needs %s", GrantDeviceCode)
		}
	default:
		return nil, invalid("type", "want web, spa, native or device")
	}
	if err := subset("grant_types", s.GrantTypes, allowedGrants); err != nil {
		return nil, err
	}

	switch {
	case s.Type == AppWeb && (s.TokenEndpointAuthMethod == AuthSecretBasic || s.TokenEndpointAuthMethod == AuthPrivateKeyJWT):
	case s.Type != AppWeb && s.TokenEndpointAuthMethod == AuthNone:
	default:
		return nil, invalid("token_endpoint_auth_method",
			"a web application uses client_secret_basic or private_key_jwt; spa, native and device applications are public clients (none)")
	}

	if err := subset("scopes", s.Scopes, Scopes); err != nil {
		return nil, err
	}
	if slices.Contains(s.Scopes, "offline_access") && !slices.Contains(s.GrantTypes, GrantRefreshToken) {
		return nil, invalid("scopes", "offline_access needs the refresh_token grant type")
	}

	if !signing.Algorithm(s.SigningAlgorithm).Valid() {
		return nil, invalid("signing_algorithm", "want ML-DSA-65, RS256, ES256 or EdDSA")
	}
	if err := between("access_token_lifetime", s.AccessTokenLifetime, minTokenLifetime, maxTokenLifetime); err != nil {
		return nil, err
	}
	if err := between("id_token_lifetime", s.IDTokenLifetime, minTokenLifetime, maxTokenLifetime); err != nil {
		return nil, err
	}
	if err := between("refresh_token_lifetime", s.RefreshTokenLifetime, minRefreshLifetime, maxRefreshLifetime); err != nil {
		return nil, err
	}
	if s.Consent != "implicit" && s.Consent != "explicit" {
		return nil, invalid("consent", "want implicit or explicit")
	}
	if !s.PKCERequired() && s.Type != AppWeb {
		return nil, invalid("require_pkce", "only a web application may turn PKCE off; public clients always use it")
	}

	if s.Type == AppDevice {
		if len(s.RedirectURIs) > 0 || len(s.PostLogoutRedirectURIs) > 0 {
			return nil, invalid("redirect_uris", "a device application has no redirect URIs")
		}
	} else {
		// None is fine: the authorization endpoint refuses any redirect URI
		// that is not listed, so nobody can sign in until one is added.
		if err := checkRedirects("redirect_uris", s.RedirectURIs, s.Type); err != nil {
			return nil, err
		}
		if err := checkRedirects("post_logout_redirect_uris", s.PostLogoutRedirectURIs, s.Type); err != nil {
			return nil, err
		}
	}
	if s.LaunchURL != "" {
		if err := checkLauncherURL("launch_url", s.LaunchURL); err != nil {
			return nil, err
		}
	}
	if s.InitiateLoginURI != "" {
		if err := checkLauncherURL("initiate_login_uri", s.InitiateLoginURI); err != nil {
			return nil, err
		}
	}
	if len(s.VisibleGroups) > maxVisibleGroups {
		return nil, invalid("visible_groups", "at most %d", maxVisibleGroups)
	}
	return labelsJSON(s.Labels)
}

func subset(field string, got, allowed []string) error {
	seen := map[string]bool{}
	for _, g := range got {
		if !slices.Contains(allowed, g) {
			return invalid(field, "%q is not allowed here; want %s", g, strings.Join(allowed, ", "))
		}
		if seen[g] {
			return invalid(field, "%q is listed twice", g)
		}
		seen[g] = true
	}
	return nil
}

func between(field string, d, lo, hi time.Duration) error {
	if d < lo || d > hi {
		return invalid(field, "between %s and %s", lo, hi)
	}
	return nil
}

// checkRedirects enforces exact, absolute redirect URIs: no wildcards, no
// fragments, no credentials. https everywhere, plus http on a loopback
// address; native applications may also use a private-use scheme named after
// a domain they control (RFC 8252), such as com.example.app:/callback.
func checkRedirects(field string, uris []string, appType string) error {
	if len(uris) > maxURIs {
		return invalid(field, "at most %d", maxURIs)
	}
	seen := map[string]bool{}
	for _, raw := range uris {
		if len(raw) > maxURILength || strings.Contains(raw, "*") {
			return invalid(field, "%q: an exact URI of at most %d characters, no wildcards", raw, maxURILength)
		}
		u, err := url.Parse(raw)
		if err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(raw, "#") || u.User != nil {
			return invalid(field, "%q: an absolute URI with no fragment or credentials", raw)
		}
		switch {
		case u.Scheme == "https" && u.Host != "":
		case u.Scheme == "http" && isLoopbackHost(u.Hostname(), appType):
		case appType == AppNative && strings.Contains(u.Scheme, ".") && u.Host == "" && u.Opaque == "":
		default:
			return invalid(field, "%q: use https, http on a loopback address, or (native only) a private-use scheme like com.example.app:/callback", raw)
		}
		if seen[raw] {
			return invalid(field, "%q is listed twice", raw)
		}
		seen[raw] = true
	}
	return nil
}

// isLoopbackHost: an IP loopback address, or "localhost" except for native
// applications, which RFC 8252 section 8.3 steers to the literal address.
func isLoopbackHost(host, appType string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.IsLoopback()
	}
	return host == "localhost" && appType != AppNative
}

// checkLauncherURL enforces the URLs the launcher sends people to (section
// 11): absolute https, or http on a loopback address, with no credentials.
func checkLauncherURL(field, raw string) error {
	u, err := url.Parse(raw)
	ok := err == nil && len(raw) <= maxURILength && u.User == nil && u.Host != "" &&
		(u.Scheme == "https" || u.Scheme == "http" && isLoopbackHost(u.Hostname(), ""))
	if !ok {
		return invalid(field, "%q: an https URL (http only on a loopback address), with no credentials", raw)
	}
	return nil
}

func checkCategory(s string) error {
	if utf8.RuneCountInString(s) > maxDisplayName || !utf8.ValidString(s) {
		return invalid("category", "at most %d characters", maxDisplayName)
	}
	return nil
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func seconds(d time.Duration) int32 { return int32(d / time.Second) } //nolint:gosec // bounded by check

func applicationFrom(a db.Application, groups []uuid.UUID) Application {
	return Application{
		ID: a.ID, Version: a.Version, CreateTime: a.CreateTime, UpdateTime: a.UpdateTime,
		Icon: iconOf(a.IconSha256, a.IconContentType),
		ApplicationSpec: ApplicationSpec{
			Name: a.Name, DisplayName: a.DisplayName, Description: a.Description, Labels: parseLabels(a.Labels),
			Type: a.Type, RedirectURIs: a.RedirectUris, PostLogoutRedirectURIs: a.PostLogoutRedirectUris,
			GrantTypes: a.GrantTypes, Scopes: a.Scopes, TokenEndpointAuthMethod: a.TokenEndpointAuthMethod,
			SigningAlgorithm:     a.SigningAlgorithm,
			AccessTokenLifetime:  time.Duration(a.AccessTokenLifetime) * time.Second,
			IDTokenLifetime:      time.Duration(a.IDTokenLifetime) * time.Second,
			RefreshTokenLifetime: time.Duration(a.RefreshTokenLifetime) * time.Second,
			Consent:              a.Consent, AccessPolicyID: a.AccessPolicyID, VisibleGroups: groups,
			RequirePKCE: &a.RequirePkce,
			LaunchURL:   deref(a.LaunchUrl), InitiateLoginURI: deref(a.InitiateLoginUri),
			Category: a.Category, ShowInLauncher: a.ShowInLauncher, Disabled: a.Disabled,
		},
	}
}

func setVisibleGroups(ctx context.Context, q *db.Queries, appID uuid.UUID, groups []uuid.UUID) ([]uuid.UUID, error) {
	if err := q.ClearApplicationGroups(ctx, appID); err != nil {
		return nil, err
	}
	for _, g := range groups {
		if err := q.AddApplicationGroup(ctx, db.AddApplicationGroupParams{ApplicationID: appID, GroupID: g}); err != nil {
			if errors.Is(mapErr(err), ErrNotFound) || isInvalid(mapErr(err)) {
				return nil, invalid("visible_groups", "group %s does not exist", g)
			}
			return nil, err
		}
	}
	return q.ApplicationGroupIDs(ctx, appID)
}

func isInvalid(err error) bool {
	_, ok := err.(*InvalidError) //nolint:errorlint // mapErr returns it unwrapped
	return ok
}

// CreateApplication registers an application. It has no client keys yet: add
// a secret or public key if it is a confidential client.
func (d *Directory) CreateApplication(ctx context.Context, actor audit.Actor, spec ApplicationSpec) (Application, error) {
	set, err := d.GetSettings(ctx)
	if err != nil {
		return Application{}, err
	}
	spec = spec.withDefaults(set.SettingsSpec)
	labels, err := spec.check()
	if err != nil {
		return Application{}, err
	}
	var out Application
	err = d.tx(ctx, func(q *db.Queries) error {
		a, err := q.CreateApplication(ctx, db.CreateApplicationParams{
			ID: newID(), Name: spec.Name, DisplayName: spec.DisplayName, Description: spec.Description, Labels: labels,
			Type: spec.Type, RedirectUris: nonNil(spec.RedirectURIs), PostLogoutRedirectUris: nonNil(spec.PostLogoutRedirectURIs),
			GrantTypes: spec.GrantTypes, Scopes: spec.Scopes, TokenEndpointAuthMethod: spec.TokenEndpointAuthMethod,
			SigningAlgorithm: spec.SigningAlgorithm, AccessTokenLifetime: seconds(spec.AccessTokenLifetime),
			IDTokenLifetime: seconds(spec.IDTokenLifetime), RefreshTokenLifetime: seconds(spec.RefreshTokenLifetime),
			Consent: spec.Consent, AccessPolicyID: spec.AccessPolicyID, LaunchUrl: optional(spec.LaunchURL),
			InitiateLoginUri: optional(spec.InitiateLoginURI), Category: spec.Category,
			ShowInLauncher: spec.ShowInLauncher, Disabled: spec.Disabled, RequirePkce: spec.PKCERequired(),
		})
		if err != nil {
			return err
		}
		groups, err := setVisibleGroups(ctx, q, a.ID, spec.VisibleGroups)
		if err != nil {
			return err
		}
		out = applicationFrom(a, groups)
		return d.rec.Record(ctx, q, actor.Event("application.create", "application", a.ID.String(), appDetails(out)))
	})
	return out, err
}

func appDetails(a Application) map[string]any {
	d := map[string]any{
		"name": a.Name, "type": a.Type, "signing_algorithm": a.SigningAlgorithm,
		"post_quantum_tokens": signing.Algorithm(a.SigningAlgorithm).PostQuantum(),
		"require_pkce":        a.PKCERequired(),
	}
	if a.AccessPolicyID != nil {
		d["access_policy_id"] = a.AccessPolicyID.String()
	}
	return d
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// GetApplication reads an application.
func (d *Directory) GetApplication(ctx context.Context, id uuid.UUID) (Application, error) {
	q := d.st.Queries()
	a, err := q.GetApplication(ctx, id)
	if err != nil {
		return Application{}, mapErr(err)
	}
	groups, err := q.ApplicationGroupIDs(ctx, id)
	return applicationFrom(a, groups), mapErr(err)
}

// GetApplicationByName reads an application by name.
func (d *Directory) GetApplicationByName(ctx context.Context, name string) (Application, error) {
	a, err := d.st.Queries().GetApplicationByName(ctx, name)
	if err != nil {
		return Application{}, mapErr(err)
	}
	return d.GetApplication(ctx, a.ID)
}

// ListApplications lists applications in creation order.
func (d *Directory) ListApplications(ctx context.Context, p Page) ([]Application, error) {
	q := d.st.Queries()
	rows, err := q.ListApplications(ctx, db.ListApplicationsParams{After: p.After, Lim: p.limit()})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]Application, len(rows))
	for i, a := range rows {
		groups, err := q.ApplicationGroupIDs(ctx, a.ID)
		if err != nil {
			return nil, mapErr(err)
		}
		out[i] = applicationFrom(a, groups)
	}
	return out, nil
}

// UpdateApplication replaces an application's settings if it is still at
// version. Changing how it authenticates does not delete its keys; keys of
// the wrong kind simply stop working, and can be deleted.
func (d *Directory) UpdateApplication(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, spec ApplicationSpec) (Application, error) {
	if id == ConsoleID {
		return Application{}, ErrReserved
	}
	set, err := d.GetSettings(ctx)
	if err != nil {
		return Application{}, err
	}
	spec = spec.withDefaults(set.SettingsSpec)
	labels, err := spec.check()
	if err != nil {
		return Application{}, err
	}
	var out Application
	err = d.tx(ctx, func(q *db.Queries) error {
		a, err := q.UpdateApplication(ctx, db.UpdateApplicationParams{
			ID: id, Version: version, Name: spec.Name, DisplayName: spec.DisplayName, Description: spec.Description,
			Labels: labels, Type: spec.Type, RedirectUris: nonNil(spec.RedirectURIs),
			PostLogoutRedirectUris: nonNil(spec.PostLogoutRedirectURIs), GrantTypes: spec.GrantTypes, Scopes: spec.Scopes,
			TokenEndpointAuthMethod: spec.TokenEndpointAuthMethod, SigningAlgorithm: spec.SigningAlgorithm,
			AccessTokenLifetime: seconds(spec.AccessTokenLifetime), IDTokenLifetime: seconds(spec.IDTokenLifetime),
			RefreshTokenLifetime: seconds(spec.RefreshTokenLifetime), Consent: spec.Consent,
			AccessPolicyID: spec.AccessPolicyID, LaunchUrl: optional(spec.LaunchURL),
			InitiateLoginUri: optional(spec.InitiateLoginURI), Category: spec.Category,
			ShowInLauncher: spec.ShowInLauncher, Disabled: spec.Disabled, RequirePkce: spec.PKCERequired(),
		})
		if err != nil {
			if errors.Is(mapErr(err), ErrNotFound) {
				return changed(ctx, func(ctx context.Context) error { _, err := q.GetApplication(ctx, id); return err })
			}
			return err
		}
		groups, err := setVisibleGroups(ctx, q, id, spec.VisibleGroups)
		if err != nil {
			return err
		}
		out = applicationFrom(a, groups)
		return d.rec.Record(ctx, q, actor.Event("application.update", "application", id.String(), appDetails(out)))
	})
	return out, err
}

// DeleteApplication deletes an application and its keys if it is still at
// version, and its icon's image if nothing else shows it.
func (d *Directory) DeleteApplication(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) error {
	if id == ConsoleID {
		return ErrReserved
	}
	return d.tx(ctx, func(q *db.Queries) error {
		row, err := q.DeleteApplication(ctx, db.DeleteApplicationParams{ID: id, Version: version})
		if err != nil {
			if errors.Is(mapErr(err), ErrNotFound) {
				return changed(ctx, func(ctx context.Context) error { _, err := q.GetApplication(ctx, id); return err })
			}
			return err
		}
		if err := releaseIcon(ctx, q, iconOf(row.IconSha256, row.IconContentType)); err != nil {
			return err
		}
		return d.rec.Record(ctx, q, actor.Event("application.delete", "application", id.String(), nil))
	})
}

// SetApplicationIcon makes an image, which CheckIcon must accept, the
// application's icon if it is still at version. Its version moves on, as
// for any change to it.
func (d *Directory) SetApplicationIcon(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, contentType string, data []byte) (Application, error) {
	if id == ConsoleID {
		return Application{}, ErrReserved
	}
	img, err := newIconImage(contentType, data)
	if err != nil {
		return Application{}, err
	}
	return d.changeApplicationIcon(ctx, actor, id, version, img)
}

// RemoveApplicationIcon removes the application's icon if it is still at
// version: its tile shows the name's initials.
func (d *Directory) RemoveApplicationIcon(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) (Application, error) {
	return d.changeApplicationIcon(ctx, actor, id, version, nil)
}

func (d *Directory) changeApplicationIcon(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, img *iconImage) (Application, error) {
	if id == ConsoleID {
		return Application{}, ErrReserved
	}
	var out Application
	err := d.tx(ctx, func(q *db.Queries) error {
		a, err := changeIcon(ctx, q, img,
			func() (*Icon, error) {
				r, err := q.ApplicationIconAt(ctx, db.ApplicationIconAtParams{ID: id, Version: version})
				return iconOf(r.IconSha256, r.IconContentType), err
			},
			func(sum []byte, contentType *string) (db.Application, error) {
				return q.SetApplicationIcon(ctx, db.SetApplicationIconParams{ID: id, Version: version, IconSha256: sum, IconContentType: contentType})
			},
			func(ctx context.Context) error { _, err := q.GetApplication(ctx, id); return err })
		if err != nil {
			return err
		}
		groups, err := q.ApplicationGroupIDs(ctx, id)
		if err != nil {
			return err
		}
		out = applicationFrom(a, groups)
		return d.rec.Record(ctx, q, iconEvent(actor, "application", id.String(), img))
	})
	return out, err
}
