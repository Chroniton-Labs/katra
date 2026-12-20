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

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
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
	VerifyAccessToken(ctx context.Context, token, audience string) (oidc.AccessClaims, error)
}

// Revoker ends sessions and grants the way the protocol layer does when a
// person signs out or an application revokes a token: oidc.Provider.
type Revoker interface {
	EndSession(ctx context.Context, s db.Session, actor audit.Actor, end oidc.SessionEnd) error
	RevokeGrant(ctx context.Context, grantID uuid.UUID, actor audit.Actor, reason string) error
}

// Deps is what the API needs.
type Deps struct {
	Dir     *directory.Directory
	Tokens  Verifier
	Revoker Revoker
	Store   *store.Store
	Audit   *audit.Recorder
	Log     *slog.Logger
	// PublicURL is Katra's public origin, where invitation links point.
	PublicURL *url.URL
	Now       func() time.Time // nil: time.Now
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

	users           *resource[apigen.UserFields, directory.UserSpec, directory.User]
	groups          *resource[apigen.GroupFields, directory.GroupSpec, directory.Group]
	serviceAccounts *resource[apigen.ServiceAccountFields, directory.ServiceAccountSpec, directory.ServiceAccount]
	applications    *resource[apigen.ApplicationFields, directory.ApplicationSpec, directory.Application]
	policies        *resource[apigen.AccessPolicyFields, directory.AccessPolicySpec, directory.AccessPolicy]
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
		publicURL: d.PublicURL,
	}
	s.users = s.userResource()
	s.groups = s.groupResource()
	s.serviceAccounts = s.serviceAccountResource()
	s.applications = s.applicationResource()
	s.policies = s.policyResource()
	return s
}

// Register mounts the API on mux.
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
}

// Roles allowed to change each kind of resource (the table in openapi.yaml).
var (
	peopleWriters = []string{directory.RoleOwner, directory.RoleAdmin, directory.RoleUserManager} // people, their invitations, groups
	appWriters    = []string{directory.RoleOwner, directory.RoleAdmin, directory.RoleAppManager}
	adminWriters  = []string{directory.RoleOwner, directory.RoleAdmin}
	auditReaders  = []string{directory.RoleOwner, directory.RoleAdmin, directory.RoleAuditor}
	ownerOnly     = []string{directory.RoleOwner}
)

// stricter returns whichever of peopleWriters, adminWriters and ownerOnly
// fewer roles may use: each of those is contained in the one before it.
func stricter(a, b []string) []string {
	if len(b) < len(a) {
		return b
	}
	return a
}

// caller is who made a request.
type caller struct {
	subject directory.Member
	roles   []string
	actor   audit.Actor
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
// holds a role. Roles are read on every request, so revoking one, or
// disabling the service account, takes effect at once.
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
		if len(c.roles) == 0 {
			s.deny(r, c)
			writeProblem(w, r, problemForbidden("The caller holds no role."))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	})
}

var errTokenSubject = errors.New("the token's subject is not a usable service account")

func (s *Server) identify(r *http.Request, token string) (caller, error) {
	ctx := r.Context()
	claims, err := s.tokens.VerifyAccessToken(ctx, token, Audience)
	if err != nil {
		return caller{}, err
	}
	if !slices.Contains(strings.Fields(claims.Scope), Audience) {
		return caller{}, errors.New("the token lacks scope " + Audience)
	}
	// Only service accounts hold API tokens until the console signs people
	// in (M3): their client_id is their subject.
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
	cl := web.ClientFrom(ctx)
	return caller{
		subject: directory.Member{Kind: directory.MemberServiceAccount, ID: id},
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
	s.deny(r, c)
	writeProblem(w, r, problemForbidden("The caller's roles do not allow this. It needs one of: "+strings.Join(roles, ", ")+"."))
	return c, false
}

// deny records a refused request.
func (s *Server) deny(r *http.Request, c caller) {
	ev := c.actor.Event("api.request", "api", r.Method+" "+r.URL.Path, map[string]any{"roles": c.roles})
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
	writeJSON(w, http.StatusOK, apigen.Caller{Subject: subjectOut(c.subject), Roles: roles})
}
