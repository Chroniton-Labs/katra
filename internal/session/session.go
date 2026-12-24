// Package session manages signed-in browsers and sign-ins in progress
// (DESIGN.md section 6, Sessions).
//
// Both are server-side records found by a random token held in a cookie. Only
// a SHA-256 hash of the token is stored, so a copy of the database cannot be
// replayed as cookies. The cookies are __Host- prefixed (Secure, Path=/, no
// Domain), HttpOnly and SameSite=Lax.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/web"
)

// Cookie names.
const (
	CookieName     = "__Host-katra_session"
	FlowCookieName = "__Host-katra_flow"
)

// Assurance levels (section 6).
const (
	AssuranceMFA      = "mfa"
	AssurancePasskey  = "passkey"
	AssuranceHardware = "hardware"
)

// FlowTTL is how long a sign-in in progress lasts.
const FlowTTL = 15 * time.Minute

// touchEvery limits how often a busy session's last-seen time is written.
const touchEvery = time.Minute

// ErrNoSession means the request has no live session.
var ErrNoSession = errors.New("no live session")

// ErrNoFlow means the request has no sign-in in progress, or it expired.
var ErrNoFlow = errors.New("no sign-in in progress")

// Manager creates and finds sessions and flows.
type Manager struct {
	st       *store.Store
	idle     time.Duration
	absolute time.Duration
}

// NewManager returns a Manager with the given timeouts.
func NewManager(st *store.Store, idle, absolute time.Duration) *Manager {
	return &Manager{st: st, idle: idle, absolute: absolute}
}

// NewToken returns a random token and its hash.
func NewToken() (token string, hash []byte) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token)
}

// HashToken is how tokens are stored.
func HashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// Create starts a session for userID, in the caller's transaction (so it
// commits with the audit event and whatever completed the sign-in). aaguid is
// the authenticator model of the passkey that signed in, nil for other
// methods; a policy's hardware list is matched against it. Set the returned
// token with SetCookie.
func (m *Manager) Create(ctx context.Context, q *db.Queries, userID uuid.UUID, assurance string, amr []string, aaguid *uuid.UUID, c web.Client) (string, db.Session, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", db.Session{}, err
	}
	token, hash := NewToken()
	now := time.Now()
	s, err := q.CreateSession(ctx, db.CreateSessionParams{
		ID: id, TokenHash: hash, UserID: userID, Assurance: assurance, Amr: amr, AuthTime: now,
		IdleExpiry: now.Add(m.idle), AbsoluteExpiry: now.Add(m.absolute),
		UserAgent: truncate(c.UserAgent, 512), SourceAddr: addr(c), Aaguid: aaguid,
	})
	return token, s, err
}

// Lookup returns the live session the request's cookie names, and keeps it
// alive.
func (m *Manager) Lookup(ctx context.Context, r *http.Request) (db.Session, error) {
	ck, err := r.Cookie(CookieName)
	if err != nil || ck.Value == "" {
		return db.Session{}, ErrNoSession
	}
	row, err := m.st.Queries().GetLiveSession(ctx, HashToken(ck.Value))
	if errors.Is(err, pgx.ErrNoRows) {
		return db.Session{}, ErrNoSession
	}
	if err != nil {
		return db.Session{}, err
	}
	s := row.Session
	if time.Since(s.LastSeen) > touchEvery {
		if err := m.st.Queries().TouchSession(ctx, db.TouchSessionParams{ID: s.ID, IdleExpiry: time.Now().Add(m.idle)}); err != nil {
			return db.Session{}, err
		}
	}
	return s, nil
}

// Elevate raises a session's assurance after a step-up and gives it a new
// token, so a token captured before the step-up is worthless after it. aaguid
// is the authenticator model of the passkey used, nil for other methods; it
// replaces the one the session started with.
func (m *Manager) Elevate(ctx context.Context, q *db.Queries, sessionID uuid.UUID, assurance string, amr []string, aaguid *uuid.UUID) (string, error) {
	token, hash := NewToken()
	err := q.ElevateSession(ctx, db.ElevateSessionParams{ID: sessionID, TokenHash: hash, Assurance: assurance, Amr: amr, Aaguid: aaguid})
	return token, err
}

// SetCookie sets a session or flow cookie. maxAge 0 makes a browser-session
// cookie; the server-side expiry is what counts either way.
func SetCookie(w http.ResponseWriter, name, token string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: token, Path: "/", MaxAge: int(maxAge.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes a session or flow cookie.
func ClearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// CookieMaxAge is how long the browser should keep a new session's cookie.
func (m *Manager) CookieMaxAge() time.Duration { return m.absolute }

// FlowState is what a sign-in in progress remembers between requests. Fields
// are added as methods need them; it is stored as JSON.
type FlowState struct {
	// WebAuthn is go-webauthn's session data for an open ceremony.
	WebAuthn json.RawMessage `json:"webauthn,omitempty"`
	// Proven lists the factors already proven in this flow ("password").
	Proven []string `json:"proven,omitempty"`
	// TOTPSecret is a TOTP secret being set up, sealed under the key ring
	// until enrollment completes.
	TOTPSecret []byte `json:"totp_secret,omitempty"`
	// ReturnTo is where to go when the flow completes (a path on Katra).
	ReturnTo string `json:"return_to,omitempty"`
}

// Flow is a sign-in, enrollment, recovery or step-up in progress.
type Flow struct {
	ID           uuid.UUID
	Kind         string
	UserID       *uuid.UUID
	InvitationID *uuid.UUID
	State        FlowState
	Expiry       time.Time
}

// Flow kinds.
const (
	FlowSignIn  = "signin"
	FlowEnroll  = "enroll"
	FlowRecover = "recover"
	// FlowManage adds a passkey for someone signed in: from the console's My
	// account, as the management API's ceremony handle (/me/passkeys:begin),
	// or the login app's backup passkey.
	FlowManage = "manage"
	FlowStepUp = "stepup"
)

// StartFlow begins a flow. Set the returned token with SetCookie(w,
// FlowCookieName, token, FlowTTL).
func (m *Manager) StartFlow(ctx context.Context, q *db.Queries, kind string, userID, invitationID *uuid.UUID) (string, Flow, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", Flow{}, err
	}
	token, hash := NewToken()
	row, err := q.CreateLoginFlow(ctx, db.CreateLoginFlowParams{
		ID: id, TokenHash: hash, Kind: kind, UserID: userID, InvitationID: invitationID,
		State: json.RawMessage("{}"), Expiry: time.Now().Add(FlowTTL),
	})
	if err != nil {
		return "", Flow{}, err
	}
	f, err := flowFromRow(row)
	return token, f, err
}

// CeremonyTTL is how long a signed-in person's passkey ceremony stays usable.
const CeremonyTTL = 5 * time.Minute

// MaxCeremonies is how many such ceremonies a person may have begun and not
// yet used or let expire, wherever they began them.
const MaxCeremonies = 5

// ErrTooManyCeremonies means the person has MaxCeremonies open.
var ErrTooManyCeremonies = errors.New("too many passkey ceremonies open")

// StartCeremony stores a FlowManage flow holding state for userID and
// returns its single-use handle. The caller has locked the person in q's
// transaction, so concurrent begins cannot pass MaxCeremonies.
func StartCeremony(ctx context.Context, q *db.Queries, userID uuid.UUID, state FlowState, now time.Time) (string, error) {
	live, err := q.CountLiveLoginFlows(ctx, db.CountLiveLoginFlowsParams{UserID: &userID, Kind: FlowManage, Now: now})
	if err != nil {
		return "", err
	}
	if live >= MaxCeremonies {
		return "", ErrTooManyCeremonies
	}
	data, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	token, hash := NewToken()
	_, err = q.CreateLoginFlow(ctx, db.CreateLoginFlowParams{
		ID: id, TokenHash: hash, Kind: FlowManage, UserID: &userID, State: data, Expiry: now.Add(CeremonyTTL),
	})
	return token, err
}

// TakeCeremony uses up userID's ceremony, so a failed attempt cannot be
// retried with it. It returns ErrNoFlow for a handle that is unknown,
// expired, used or another person's.
func (m *Manager) TakeCeremony(ctx context.Context, handle string, userID uuid.UUID, now time.Time) (FlowState, error) {
	row, err := m.st.Queries().TakeLoginFlow(ctx, db.TakeLoginFlowParams{TokenHash: HashToken(handle), Kind: FlowManage, UserID: &userID, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return FlowState{}, ErrNoFlow
	}
	if err != nil {
		return FlowState{}, err
	}
	f, err := flowFromRow(row)
	if err == nil && f.State.WebAuthn == nil {
		err = ErrNoFlow
	}
	return f.State, err
}

// LookupFlow returns the flow the request's flow cookie names.
func (m *Manager) LookupFlow(ctx context.Context, r *http.Request) (Flow, error) {
	ck, err := r.Cookie(FlowCookieName)
	if err != nil || ck.Value == "" {
		return Flow{}, ErrNoFlow
	}
	row, err := m.st.Queries().GetLoginFlow(ctx, HashToken(ck.Value))
	if errors.Is(err, pgx.ErrNoRows) {
		return Flow{}, ErrNoFlow
	}
	if err != nil {
		return Flow{}, err
	}
	return flowFromRow(row)
}

// SaveFlow stores a flow's user and state.
func (m *Manager) SaveFlow(ctx context.Context, q *db.Queries, f Flow) error {
	state, err := json.Marshal(f.State)
	if err != nil {
		return err
	}
	return q.UpdateLoginFlow(ctx, db.UpdateLoginFlowParams{ID: f.ID, UserID: f.UserID, State: state})
}

// EndFlow deletes a flow. Clear its cookie with ClearCookie.
func (m *Manager) EndFlow(ctx context.Context, q *db.Queries, f Flow) error {
	return q.DeleteLoginFlow(ctx, f.ID)
}

func flowFromRow(row db.LoginFlow) (Flow, error) {
	f := Flow{ID: row.ID, Kind: row.Kind, UserID: row.UserID, InvitationID: row.InvitationID, Expiry: row.Expiry}
	if err := json.Unmarshal(row.State, &f.State); err != nil {
		return Flow{}, err
	}
	return f, nil
}

func addr(c web.Client) string {
	if !c.Addr.IsValid() {
		return ""
	}
	return c.Addr.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
