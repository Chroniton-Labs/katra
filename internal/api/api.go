// Package api serves the management API (DESIGN.md section 9) at /api/v1.
// api/openapi.yaml is its source of truth: routing, parameter parsing and the
// wire types are generated from it into package apigen, and this package
// implements apigen.ServerInterface over the directory.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/web"
)

// Audience is the access token audience the API accepts.
const Audience = "katra-api"

// BasePath is where the API is mounted.
const BasePath = "/api/v1"

// Verifier checks access tokens: oidc.Provider.
type Verifier interface {
	// VerifyAccessToken checks an ML-DSA access token for audience.
	VerifyAccessToken(ctx context.Context, token, audience string) (oidc.AccessClaims, error)
	// VerifyGrant checks that the grant a person's token came from still
	// stands: not revoked, its session alive, the person active.
	VerifyGrant(ctx context.Context, c oidc.AccessClaims) (db.Grant, db.User, error)
}

// Step-up for people's writes (DESIGN.md sections 6 and 9): a passkey
// sign-in within the last StepUpMaxAge, or for the account (under /me/) of
// a person who holds no passkey, a sign-in of any level within it.
const (
	StepUpLevel  = access.Passkey
	StepUpMaxAge = 15 * time.Minute
)

// Revoker ends sessions and grants the way the protocol layer does when a
// person signs out or an application revokes a token: oidc.Provider.
type Revoker interface {
	EndSession(ctx context.Context, s db.Session, actor audit.Actor, end oidc.SessionEnd) error
	// DisconnectApplication revokes every grant a person holds for an
	// application and says how many there were.
	DisconnectApplication(ctx context.Context, userID, appID uuid.UUID, actor audit.Actor, reason string) (int, error)
}

// Deps is what the API needs.
type Deps struct {
	Dir     *directory.Directory
	Tokens  Verifier
	Revoker Revoker
	Store   *store.Store
	Audit   *audit.Recorder
	Log     *slog.Logger
	// Passkeys registers a person's passkeys under /me/, with the login
	// app's RP ID and origin.
	Passkeys *passkey.Service
	// Ring MACs recovery codes.
	Ring *kek.Ring
	// PublicURL is Katra's public origin, where invitation links point.
	PublicURL *url.URL
	// Configuration is what GET /settings shows of the configuration file.
	Configuration Configuration
	// Library is nil when icons.library is off.
	Library IconLibrary
	Now     func() time.Time // nil: time.Now
}

// Server implements apigen.ServerInterface.
type Server struct {
	dir       *directory.Directory
	tokens    Verifier
	revoker   Revoker
	now       func() time.Time
	st        *store.Store
	rec       *audit.Recorder
	log       *slog.Logger
	publicURL *url.URL
	config    Configuration
	library   IconLibrary
	passkeys  *passkey.Service
	ring      *kek.Ring

	users           *resource[apigen.UserFields, directory.UserSpec, directory.User]
	groups          *resource[apigen.GroupFields, directory.GroupSpec, directory.Group]
	serviceAccounts *resource[apigen.ServiceAccountFields, directory.ServiceAccountSpec, directory.ServiceAccount]
	applications    *resource[apigen.ApplicationFields, directory.ApplicationSpec, directory.Application]
	policies        *resource[apigen.AccessPolicyFields, directory.AccessPolicySpec, directory.AccessPolicy]
	links           *resource[apigen.LinkFields, directory.LinkSpec, directory.Link]
}

var _ apigen.ServerInterface = (*Server)(nil)

// New returns the API.
func New(d Deps) *Server {
	now := d.Now
	if now == nil {
		now = time.Now
	}
	s := &Server{
		dir: d.Dir, tokens: d.Tokens, revoker: d.Revoker, now: now, st: d.Store, rec: d.Audit, log: d.Log,
		publicURL: d.PublicURL, config: d.Configuration, library: d.Library, passkeys: d.Passkeys, ring: d.Ring,
	}
	s.users = s.userResource()
	s.groups = s.groupResource()
	s.serviceAccounts = s.serviceAccountResource()
	s.applications = s.applicationResource()
	s.policies = s.policyResource()
	s.links = s.linkResource()
	return s
}

// Register mounts the API on mux, and the icons' public URLs beside it.
func (s *Server) Register(mux interface{ Handle(string, http.Handler) }) {
	routes := http.NewServeMux()
	apigen.HandlerWithOptions(s, apigen.StdHTTPServerOptions{
		BaseURL:          BasePath,
		BaseRouter:       routes,
		ErrorHandlerFunc: s.paramError,
	})
	routes.HandleFunc(BasePath+"/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, problemNotFound("There is no such API path."))
	})
	mux.Handle(BasePath+"/", s.authenticate(routes))
	mux.Handle(http.MethodGet+" "+directory.IconPathPrefix+"{file}", http.HandlerFunc(s.serveIcon))
}

// Roles allowed to change each kind of resource (the table in openapi.yaml).
var (
	peopleWriters = directory.PeopleWriters // people, their invitations, groups
	appWriters    = []string{directory.RoleOwner, directory.RoleAdmin, directory.RoleAppManager}
	adminWriters  = directory.AdminWriters
	auditReaders  = []string{directory.RoleOwner, directory.RoleAdmin, directory.RoleAuditor}
	ownerOnly     = directory.OwnerOnly
)

// caller is who made a request. A person's token also says how and when
// they signed in.
type caller struct {
	subject directory.Member
	// name is a person's username or a service account's name;
	// displayName is a person's display name, if any.
	name, displayName string
	email             *string
	roles             []string
	actor             audit.Actor
	acr               string
	authTime          time.Time
	// session is the browser session a person's token came from, if any.
	session *uuid.UUID
}

func (c caller) person() bool { return c.subject.Kind == directory.MemberUser }

// steppedUp reports whether a person's sign-in is strong and recent enough
// to change things at now: recent enough when anyLevel (their own account,
// while they hold no passkey), and also at least StepUpLevel otherwise.
func (c caller) steppedUp(now time.Time, anyLevel bool) bool {
	if c.authTime.Before(now.Add(-StepUpMaxAge)) {
		return false
	}
	level, ok := strings.CutPrefix(c.acr, acrPrefix)
	return anyLevel || ok && access.Assurance(level).Rank() >= StepUpLevel.Rank()
}

// selfService reports whether path is under /me/, a person's own account.
func selfService(path string) bool { return strings.HasPrefix(path, BasePath+"/me/") }

// preference reports whether r only sets how the console looks to the
// caller: the order of their launcher, their checklist put away. These are
// the writes that need no step-up: they grant nothing, reveal nothing, and
// pinning a tile must not ask for a passkey.
func preference(r *http.Request) bool {
	return r.Method == http.MethodPut && (r.URL.Path == BasePath+"/me/launcher" || r.URL.Path == BasePath+"/me/getting-started")
}

const acrPrefix = "urn:katra:acr:"

// reads are the methods that never change anything.
func reads(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func (c caller) has(roles []string) bool {
	return slices.ContainsFunc(c.roles, func(r string) bool { return slices.Contains(roles, r) })
}

type callerKey struct{}

func callerFrom(ctx context.Context) caller {
	c, _ := ctx.Value(callerKey{}).(caller)
	return c
}

// authenticate admits requests with a valid access token for a principal that
// holds a role; a person who holds none may still ask who they are. Roles are
// read on every request, so revoking one, or disabling the service account
// or person, takes effect at once. A person's writes also need a step-up:
// a passkey one, except under /me/ for a person who holds no passkey (read
// on every request too), where a recent sign-in of any level will do.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+Audience+`"`)
			writeProblem(w, r, problemUnauthorized("An access token for "+Audience+" is required."))
			return
		}
		c, err := s.identify(r, strings.TrimSpace(token))
		if err != nil {
			s.log.InfoContext(r.Context(), "api token rejected", "reason", err.Error())
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+Audience+`", error="invalid_token"`)
			writeProblem(w, r, problemUnauthorized("The access token is not valid."))
			return
		}
		self := selfService(r.URL.Path)
		if self && !c.person() {
			s.deny(r, c, denyPerson)
			writeProblem(w, r, problemForbidden("Only people have an account to manage under /me/."))
			return
		}
		whoAmI := c.person() && (self || r.Method == http.MethodGet && r.URL.Path == BasePath+"/me")
		if len(c.roles) == 0 && !whoAmI {
			s.deny(r, c, denyRole)
			writeProblem(w, r, problemForbidden("The caller holds no role."))
			return
		}
		if c.person() && !reads(r.Method) && !preference(r) {
			anyLevel := false
			if self {
				has, err := s.dir.HasPasskey(r.Context(), c.subject.ID)
				if err != nil {
					s.fail(w, r, err)
					return
				}
				anyLevel = !has
			}
			if !c.steppedUp(s.now(), anyLevel) {
				s.deny(r, c, denyStepUp)
				writeStepUp(w, r, anyLevel)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	})
}

var errTokenSubject = errors.New("the token's subject is not a usable service account")

var errNotAPIClient = errors.New("the token was issued to an application other than the console")

func (s *Server) identify(r *http.Request, token string) (caller, error) {
	ctx := r.Context()
	claims, err := s.tokens.VerifyAccessToken(ctx, token, Audience)
	if err != nil {
		return caller{}, err
	}
	if !slices.Contains(strings.Fields(claims.Scope), Audience) {
		return caller{}, errors.New("the token lacks scope " + Audience)
	}
	cl := web.ClientFrom(ctx)
	if claims.GrantID != "" {
		// A person's token: only the console's, and only while the grant it
		// came from stands.
		if claims.ClientID != directory.ConsoleID.String() {
			return caller{}, errNotAPIClient
		}
		g, u, err := s.tokens.VerifyGrant(ctx, claims)
		if err != nil {
			return caller{}, err
		}
		if !slices.Contains(g.Scopes, Audience) || claims.AuthTime == nil {
			return caller{}, errors.New("the grant lacks scope " + Audience)
		}
		roles, err := s.dir.UserRoles(ctx, u.ID)
		if err != nil {
			return caller{}, err
		}
		return caller{
			subject:     directory.Member{Kind: directory.MemberUser, ID: u.ID},
			name:        u.Username,
			displayName: u.DisplayName,
			email:       u.Email,
			roles:       roles,
			actor:       audit.Actor{Type: audit.ActorUser, ID: &u.ID, SourceAddr: cl.Addr.String(), UserAgent: cl.UserAgent},
			acr:         claims.ACR,
			authTime:    claims.AuthTime.Time(),
			session:     g.SessionID,
		}, nil
	}
	// A service account's own token: its client_id is its subject.
	id, err := uuid.Parse(claims.Subject)
	if err != nil || claims.ClientID != claims.Subject {
		return caller{}, errTokenSubject
	}
	sa, err := s.dir.GetServiceAccount(ctx, id)
	if err != nil || sa.Disabled {
		return caller{}, errTokenSubject
	}
	roles, err := s.dir.ServiceAccountRoles(ctx, id)
	if err != nil {
		return caller{}, err
	}
	return caller{
		subject: directory.Member{Kind: directory.MemberServiceAccount, ID: id},
		name:    sa.Name,
		roles:   roles,
		actor:   audit.Actor{Type: audit.ActorServiceAccount, ID: &id, SourceAddr: cl.Addr.String(), UserAgent: cl.UserAgent},
	}, nil
}

// allow reports whether the caller holds one of roles, and answers 403 if not.
func (s *Server) allow(w http.ResponseWriter, r *http.Request, roles []string) (caller, bool) {
	c := callerFrom(r.Context())
	if c.has(roles) {
		return c, true
	}
	s.deny(r, c, denyRole)
	writeProblem(w, r, problemForbidden("The caller's roles do not allow this. It needs one of: "+strings.Join(roles, ", ")+"."))
	return c, false
}

// Why a request is refused, as audited.
const (
	denyRole   = "role"
	denyStepUp = "step_up"
	denyPerson = "not_a_person"
)

// deny records a refused request.
func (s *Server) deny(r *http.Request, c caller, reason string) {
	ev := c.actor.Event("api.request", "api", r.Method+" "+r.URL.Path, map[string]any{"roles": c.roles, "reason": reason})
	ev.Result = audit.Denied
	if err := s.rec.Record(r.Context(), s.st.Queries(), ev); err != nil {
		s.log.ErrorContext(r.Context(), "recording a denied API request", "error", err)
	}
}

// GetCaller is GET /me.
func (s *Server) GetCaller(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r.Context())
	roles := make([]apigen.Role, len(c.roles))
	for i, role := range c.roles {
		roles[i] = apigen.Role(role)
	}
	out := apigen.Caller{Subject: subjectOut(c.subject), Name: c.name, Roles: roles}
	if c.person() {
		out.Acr, out.AuthTime = &c.acr, &c.authTime
		if c.displayName != "" {
			out.DisplayName = &c.displayName
		}
		out.Email = c.email
	}
	writeJSON(w, http.StatusOK, out)
}
