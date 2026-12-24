// Package login is the JSON API behind the login app (DESIGN.md section 11):
// redeeming invitations, passkey enrollment and sign-in, signing out, and the
// current session. It talks only to these endpoints, never the management
// API, so signing in works even when the API is degraded.
//
// Every endpoint is under /login/api/, takes and returns JSON, and refuses
// cross-origin requests (package web).
package login

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/password"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

// Deps are what the login API works with.
type Deps struct {
	Store     *store.Store
	Sessions  *session.Manager
	Passkeys  *passkey.Service
	Passwords *password.Hasher
	Throttle  *throttle.Throttle
	Ring      *kek.Ring
	Audit     *audit.Recorder
	Log       *slog.Logger
	// Issuer names Katra in authenticator apps (the TOTP issuer).
	Issuer string
	// Authorizations serves the consent page.
	Authorizations Authorizations
	// Devices serves the device page.
	Devices Devices
	// Logouts serves the logout confirmation page.
	Logouts Logouts
}

// Handler serves the login API.
type Handler struct {
	st        *store.Store
	sessions  *session.Manager
	passkeys  *passkey.Service
	passwords *password.Hasher
	throttle  *throttle.Throttle
	ring      *kek.Ring
	rec       *audit.Recorder
	log       *slog.Logger
	issuer    string
	authz     Authorizations
	devices   Devices
	logouts   Logouts
}

// New returns a Handler.
func New(d Deps) *Handler {
	return &Handler{
		st: d.Store, sessions: d.Sessions, passkeys: d.Passkeys, passwords: d.Passwords,
		throttle: d.Throttle, ring: d.Ring, rec: d.Audit, log: d.Log, issuer: d.Issuer,
		authz: d.Authorizations, devices: d.Devices, logouts: d.Logouts,
	}
}

// Register mounts the API on mux.
func (h *Handler) Register(mux interface{ Handle(string, http.Handler) }) {
	route := func(pattern string, fn http.HandlerFunc) { mux.Handle(pattern, web.RequireJSON(fn)) }
	route("POST /login/api/invitation", h.openInvitation)
	route("POST /login/api/passkey/register/begin", h.registerBegin)
	route("POST /login/api/passkey/register/finish", h.registerFinish)
	route("POST /login/api/passkey/backup/begin", h.backupBegin)
	route("POST /login/api/passkey/backup/finish", h.backupFinish)
	route("POST /login/api/passkey/signin/begin", h.signInBegin)
	route("POST /login/api/passkey/signin/finish", h.signInFinish)
	route("POST /login/api/password", h.passwordSignIn)
	route("POST /login/api/totp", h.totpSignIn)
	route("POST /login/api/recovery-code", h.recoveryCodeSignIn)
	route("POST /login/api/enroll/totp/begin", h.enrollTOTPBegin)
	route("POST /login/api/enroll/password", h.enrollPassword)
	route("POST /login/api/recovery-codes", h.newRecoveryCodes)
	route("POST /login/api/signout", h.signOut)
	h.registerAuthorization(route)
	h.registerDevice(route)
	h.registerLogout(route)
	route("GET /login/api/session", h.currentSession)
}

// Error types the login app understands.
const (
	errInvitation  = "invitation_invalid"
	errNoFlow      = "flow_expired"
	errVerify      = "passkey_rejected"
	errUnknownKey  = "passkey_unknown"
	errCloned      = "passkey_cloned"
	errNoSession   = "unauthenticated"
	errUnavailable = "unavailable"
	errCredentials = "invalid_credentials" //nolint:gosec // an error type name, not a credential
	errTooMany     = "too_many_attempts"
	errPolicy      = "password_policy"
	errCode        = "invalid_code"
	errStale       = "reauthenticate"
)

func (h *Handler) internal(w http.ResponseWriter, r *http.Request, err error) {
	h.log.ErrorContext(r.Context(), "login API", "path", r.URL.Path, "error", err)
	web.Error(w, http.StatusInternalServerError, errUnavailable, "Something went wrong on our side. Try again in a moment.")
}

func (h *Handler) event(r *http.Request, action, result string, user *uuid.UUID, details map[string]any) audit.Event {
	c := web.ClientFrom(r.Context())
	ev := audit.Event{
		ActorType: audit.ActorAnonymous, Action: action, Result: result,
		SourceAddr: addr(c), UserAgent: c.UserAgent, Details: details,
	}
	if user != nil {
		ev.ActorType, ev.ActorID = audit.ActorUser, user
		ev.TargetType, ev.TargetID = "user", user.String()
	}
	return ev
}

// recordFailure audits a failed attempt outside the failed transaction.
func (h *Handler) recordFailure(r *http.Request, action string, user *uuid.UUID, reason string) {
	err := h.rec.Record(r.Context(), h.st.Queries(), h.event(r, action, audit.Failure, user, map[string]any{"reason": reason}))
	if err != nil {
		h.log.ErrorContext(r.Context(), "audit", "error", err)
	}
}

// --- invitations ---

type invitationRequest struct {
	Token string `json:"token"`
}

type invitationResponse struct {
	Purpose     string `json:"purpose"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

func (h *Handler) openInvitation(w http.ResponseWriter, r *http.Request) {
	var req invitationRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	inv, err := h.st.Queries().GetUsableInvitation(ctx, session.HashToken(req.Token))
	var u db.User
	if err == nil {
		u, err = h.st.Queries().GetUser(ctx, inv.UserID)
	}
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && u.Status == identity.StatusDisabled) {
		web.Error(w, http.StatusNotFound, errInvitation, "This link has expired or has already been used. Ask for a new one.")
		return
	}
	var reason string
	if err == nil {
		// Checked again as it is used; this spares the person making a
		// passkey for a link that will not work.
		reason, err = directory.InvitationRefusal(ctx, h.st.Queries(), inv)
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if reason != "" {
		h.refuseInvitation(w, r, inv.ID, inv.UserID, reason)
		return
	}
	kind := session.FlowEnroll
	if inv.Purpose == identity.PurposeRecover {
		kind = session.FlowRecover
	}
	var token string
	if err := h.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		token, _, err = h.sessions.StartFlow(ctx, q, kind, &u.ID, &inv.ID)
		return err
	}); err != nil {
		h.internal(w, r, err)
		return
	}
	session.SetCookie(w, session.FlowCookieName, token, session.FlowTTL)
	web.WriteJSON(w, http.StatusOK, invitationResponse{Purpose: inv.Purpose, Username: u.Username, DisplayName: u.DisplayName})
}

// --- passkey registration (enrollment and recovery) ---

// enrollFlow returns the enroll or recover flow in progress and its person.
func (h *Handler) enrollFlow(w http.ResponseWriter, r *http.Request) (session.Flow, db.User, bool) {
	f, err := h.sessions.LookupFlow(r.Context(), r)
	if err == nil && (f.Kind != session.FlowEnroll && f.Kind != session.FlowRecover || f.UserID == nil) {
		err = session.ErrNoFlow
	}
	if errors.Is(err, session.ErrNoFlow) {
		web.Error(w, http.StatusConflict, errNoFlow, "This page has expired. Open your invitation link again.")
		return f, db.User{}, false
	}
	if err != nil {
		h.internal(w, r, err)
		return f, db.User{}, false
	}
	u, err := h.st.Queries().GetUser(r.Context(), *f.UserID)
	if err != nil {
		h.internal(w, r, err)
		return f, db.User{}, false
	}
	return f, u, true
}

func (h *Handler) registerBegin(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	f, u, ok := h.enrollFlow(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	opts, sd, err := h.passkeys.BeginRegistration(ctx, h.st.Queries(), u)
	if err == nil {
		f.State.WebAuthn = sd
		err = h.sessions.SaveFlow(ctx, h.st.Queries(), f)
	}
	if errors.Is(err, passkey.ErrTooManyPasskeys) {
		tooManyPasskeys(w)
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	writeRaw(w, opts)
}

// tooManyPasskeys refuses a registration for a person who holds
// passkey.MaxPasskeys already.
func tooManyPasskeys(w http.ResponseWriter) {
	web.Error(w, http.StatusUnprocessableEntity, "too_many_passkeys",
		fmt.Sprintf("This account already has %d passkeys, the most it can hold. Ask an administrator to remove one.", passkey.MaxPasskeys))
}

type registerFinishRequest struct {
	Credential json.RawMessage `json:"credential"`
	Nickname   string          `json:"nickname"`
}

// PasskeyInfo describes a passkey to the login app.
type PasskeyInfo struct {
	ID          string `json:"id"`
	Algorithm   int    `json:"algorithm"`
	PostQuantum bool   `json:"post_quantum"`
	Synced      bool   `json:"synced"`
}

func (h *Handler) registerFinish(w http.ResponseWriter, r *http.Request) {
	var req registerFinishRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	f, u, ok := h.enrollFlow(w, r)
	if !ok {
		return
	}
	if f.State.WebAuthn == nil {
		web.Error(w, http.StatusConflict, errNoFlow, "Start creating the passkey again.")
		return
	}
	ctx := r.Context()
	var reg passkey.Registered
	var token string
	err := h.st.InTx(ctx, func(q *db.Queries) error {
		// The invitation is spent in the same transaction that registers
		// the passkey: two tabs racing cannot both enroll.
		var err error
		if u, err = h.useInvitation(ctx, q, r, *f.InvitationID, u.ID); err != nil {
			return err
		}
		if reg, err = h.passkeys.FinishRegistration(ctx, q, u, f.State.WebAuthn, req.Credential, req.Nickname); err != nil {
			return err
		}
		if f.Kind == session.FlowRecover {
			if err := h.endEverything(ctx, q, r, u.ID); err != nil {
				return err
			}
		}
		if u.Status == identity.StatusInvited {
			if u, err = q.SetUserStatus(ctx, db.SetUserStatusParams{ID: u.ID, Status: identity.StatusActive}); err != nil {
				return err
			}
		}
		details := map[string]any{"credential_id": reg.CredentialID.String(), "algorithm": int(reg.Algorithm), "post_quantum": reg.PostQuantum()}
		action := "user.enroll"
		if f.Kind == session.FlowRecover {
			action = "user.recover"
		}
		if err := h.rec.Record(ctx, q, h.event(r, action, audit.Success, &u.ID, details)); err != nil {
			return err
		}
		token, err = h.startSession(ctx, q, r, u.ID, session.AssurancePasskey, passkey.AMR(reg.Synced), &reg.AAGUID)
		if err != nil {
			return err
		}
		return h.sessions.EndFlow(ctx, q, f)
	})
	if h.invitationFailed(w, r, err, *f.InvitationID, u.ID) {
		return
	}
	if h.registrationFailed(w, r, err, "passkey.register", u.ID) {
		return
	}
	session.ClearCookie(w, session.FlowCookieName)
	session.SetCookie(w, session.CookieName, token, h.sessions.CookieMaxAge())
	web.WriteJSON(w, http.StatusOK, map[string]any{
		"user":    userInfo(u),
		"passkey": passkeyInfo(reg),
	})
}

func passkeyInfo(reg passkey.Registered) PasskeyInfo {
	return PasskeyInfo{ID: reg.CredentialID.String(), Algorithm: int(reg.Algorithm), PostQuantum: reg.PostQuantum(), Synced: reg.Synced}
}

// registrationFailed answers for a passkey that could not be registered, a
// failed verification being audited as action, and reports whether it did.
func (h *Handler) registrationFailed(w http.ResponseWriter, r *http.Request, err error, action string, userID uuid.UUID) bool {
	switch {
	case errors.Is(err, passkey.ErrVerification):
		h.recordFailure(r, action, &userID, "verification failed")
		web.Error(w, http.StatusBadRequest, errVerify, "Your device's response could not be verified. Try again.")
	case errors.Is(err, passkey.ErrInvalidNickname):
		web.Error(w, http.StatusBadRequest, "invalid_nickname", "Use a name of at most 64 characters.")
	case errors.Is(err, passkey.ErrAlreadyRegistered):
		web.Error(w, http.StatusConflict, "passkey_exists", "That passkey is already registered.")
	case errors.Is(err, passkey.ErrTooManyPasskeys):
		tooManyPasskeys(w)
	case err != nil:
		h.internal(w, r, err)
	default:
		return false
	}
	return true
}

// --- passkey sign-in ---

type signInBeginRequest struct {
	// Conditional asks for passkey autofill on the username field rather
	// than a dialog.
	Conditional bool `json:"conditional"`
}

func (h *Handler) signInBegin(w http.ResponseWriter, r *http.Request) {
	var req signInBeginRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	opts, sd, err := h.passkeys.BeginSignIn(req.Conditional)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	var token string
	err = h.st.InTx(ctx, func(q *db.Queries) error {
		var f session.Flow
		var err error
		if token, f, err = h.sessions.StartFlow(ctx, q, session.FlowSignIn, nil, nil); err != nil {
			return err
		}
		f.State.WebAuthn = sd
		return h.sessions.SaveFlow(ctx, q, f)
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	session.SetCookie(w, session.FlowCookieName, token, session.FlowTTL)
	writeRaw(w, opts)
}

type signInFinishRequest struct {
	Credential json.RawMessage `json:"credential"`
}

func (h *Handler) signInFinish(w http.ResponseWriter, r *http.Request) {
	var req signInFinishRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	f, err := h.sessions.LookupFlow(ctx, r)
	if err == nil && (f.Kind != session.FlowSignIn || f.State.WebAuthn == nil) {
		err = session.ErrNoFlow
	}
	if errors.Is(err, session.ErrNoFlow) {
		web.Error(w, http.StatusConflict, errNoFlow, "This sign-in has expired. Try again.")
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	var si passkey.SignedIn
	var token string
	err = h.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		if si, err = h.passkeys.FinishSignIn(ctx, q, f.State.WebAuthn, req.Credential); err != nil {
			return err
		}
		if err := h.rec.Record(ctx, q, h.event(r, "session.create", audit.Success, &si.User.ID,
			map[string]any{"method": "passkey", "credential_id": si.CredentialID.String()})); err != nil {
			return err
		}
		if token, err = h.startSession(ctx, q, r, si.User.ID, session.AssurancePasskey, si.AMR(), &si.AAGUID); err != nil {
			return err
		}
		return h.sessions.EndFlow(ctx, q, f)
	})
	var user *uuid.UUID
	if si.User.ID != uuid.Nil {
		user = &si.User.ID
	}
	switch {
	case errors.Is(err, passkey.ErrCloned):
		h.recordFailure(r, "session.create", user, "passkey counter went backwards (possible clone)")
		web.Error(w, http.StatusForbidden, errCloned, "This passkey looks like it was copied, so it was refused. Use another passkey, and tell your administrator.")
		return
	case errors.Is(err, passkey.ErrUnknownPasskey):
		h.recordFailure(r, "session.create", nil, "unknown passkey or inactive account")
		web.Error(w, http.StatusUnauthorized, errUnknownKey, "That passkey isn't registered here. Try another, or sign in another way.")
		return
	case errors.Is(err, passkey.ErrVerification):
		h.recordFailure(r, "session.create", user, "passkey verification failed")
		web.Error(w, http.StatusUnauthorized, errVerify, "Your passkey couldn't be verified. Try again.")
		return
	case err != nil:
		h.internal(w, r, err)
		return
	}
	session.ClearCookie(w, session.FlowCookieName)
	session.SetCookie(w, session.CookieName, token, h.sessions.CookieMaxAge())
	web.WriteJSON(w, http.StatusOK, map[string]any{"user": userInfo(si.User)})
}

// --- the session ---

// signedIn returns the request's session, or writes a 401.
func (h *Handler) signedIn(w http.ResponseWriter, r *http.Request) (db.Session, bool) {
	s, err := h.sessions.Lookup(r.Context(), r)
	if errors.Is(err, session.ErrNoSession) {
		web.Error(w, http.StatusUnauthorized, errNoSession, "You are not signed in.")
		return s, false
	}
	if err != nil {
		h.internal(w, r, err)
		return s, false
	}
	return s, true
}

func (h *Handler) signOut(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	s, err := h.sessions.Lookup(ctx, r)
	session.ClearCookie(w, session.CookieName)
	if errors.Is(err, session.ErrNoSession) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	err = h.st.InTx(ctx, func(q *db.Queries) error {
		if _, err := q.RevokeSession(ctx, db.RevokeSessionParams{ID: s.ID, UserID: s.UserID}); err != nil {
			return err
		}
		return h.rec.Record(ctx, q, h.event(r, "session.end", audit.Success, &s.UserID, map[string]any{"session_id": s.ID.String()}))
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// UserInfo is a person as the login app sees them.
type UserInfo struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

func userInfo(u db.User) UserInfo {
	return UserInfo{ID: u.ID.String(), Username: u.Username, DisplayName: u.DisplayName}
}

type sessionResponse struct {
	User      UserInfo  `json:"user"`
	Assurance string    `json:"assurance"`
	AuthTime  time.Time `json:"auth_time"`
	Roles     []string  `json:"roles"`
}

func (h *Handler) currentSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := h.sessions.Lookup(ctx, r)
	if errors.Is(err, session.ErrNoSession) {
		web.Error(w, http.StatusUnauthorized, errNoSession, "You are not signed in.")
		return
	}
	var u db.User
	var roles []string
	if err == nil {
		u, err = h.st.Queries().GetUser(ctx, s.UserID)
	}
	if err == nil {
		roles, err = h.st.Queries().EffectiveUserRoles(ctx, &s.UserID)
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, sessionResponse{User: userInfo(u), Assurance: s.Assurance, AuthTime: s.AuthTime, Roles: roles})
}

// startSession creates a session for userID, whose cookie the caller sets.
// The cookie replaces any session this browser already had (signing in again
// to refresh it, or as someone else), so that session is ended rather than
// left live on the server with no browser holding it. aaguid is the passkey's
// authenticator model, nil when no passkey was used.
//
// When the same person signs in again (a step-up, prompt=login, max_age),
// the old session's grants move to the new one, so one application asking
// for a fresh sign-in does not end every other application's grant. Someone
// else signing in leaves them to end with the old session.
func (h *Handler) startSession(ctx context.Context, q *db.Queries, r *http.Request, userID uuid.UUID, assurance string, amr []string, aaguid *uuid.UUID) (string, error) {
	old, err := h.sessions.Lookup(ctx, r)
	if err == nil {
		if _, err := q.RevokeSession(ctx, db.RevokeSessionParams{ID: old.ID, UserID: old.UserID}); err != nil {
			return "", err
		}
	} else if !errors.Is(err, session.ErrNoSession) {
		return "", err
	}
	token, s, err := h.sessions.Create(ctx, q, userID, assurance, amr, aaguid, web.ClientFrom(r.Context()))
	if err != nil {
		return "", err
	}
	if old.UserID == userID {
		if _, err := q.MoveSessionGrants(ctx, db.MoveSessionGrantsParams{OldSessionID: old.ID, NewSessionID: s.ID}); err != nil {
			return "", err
		}
	}
	return token, nil
}

// endEverything ends every session and revokes every grant a person holds,
// offline and device grants included, in the caller's transaction: their
// account is being recovered, so whatever was signed in or approved before
// may be someone else's doing.
func (h *Handler) endEverything(ctx context.Context, q *db.Queries, r *http.Request, userID uuid.UUID) error {
	const reason = "account recovered"
	sessions, err := q.RevokeUserSessions(ctx, userID)
	if err != nil {
		return err
	}
	for _, id := range sessions {
		ev := h.event(r, "session.end", audit.Success, &userID, map[string]any{"session_id": id.String(), "reason": reason, "part_of": "user.recover"})
		if err := h.rec.Record(ctx, q, ev); err != nil {
			return err
		}
	}
	grants, err := q.RevokeUserGrants(ctx, db.RevokeUserGrantsParams{UserID: userID, RevokedTime: time.Now()})
	if err != nil {
		return err
	}
	for _, g := range grants {
		ev := h.event(r, "grant.revoke", audit.Success, &userID, audit.GrantRevoked(g.UserID, g.ApplicationID, reason, "user.recover"))
		ev.TargetType, ev.TargetID = "grant", g.ID.String()
		if err := h.rec.Record(ctx, q, ev); err != nil {
			return err
		}
	}
	return nil
}

// Why an invitation in use is refused at the last step.
var (
	errInvitationUsed = errors.New("invitation already used")
	errPersonDisabled = errors.New("person disabled")
)

// invitationRefused is an invitation its issuer may no longer have issued
// (directory.InvitationRefusal).
type invitationRefused struct{ reason string }

func (e invitationRefused) Error() string { return "invitation refused: " + e.reason }

// useInvitation spends an invitation for its person, in q's transaction: it
// locks the person, refuses one who is disabled, re-authorizes the
// invitation, marks it used (exactly once) and adds the person to its
// groups. It returns the person as locked.
func (h *Handler) useInvitation(ctx context.Context, q *db.Queries, r *http.Request, invitationID, userID uuid.UUID) (db.User, error) {
	u, err := q.LockUser(ctx, userID)
	if err != nil {
		return u, err
	}
	if u.Status == identity.StatusDisabled {
		return u, errPersonDisabled
	}
	inv, err := q.GetInvitation(ctx, invitationID)
	if err != nil {
		return u, err
	}
	reason, err := directory.InvitationRefusal(ctx, q, inv)
	if err != nil {
		return u, err
	}
	if reason != "" {
		return u, invitationRefused{reason}
	}
	if n, err := q.MarkInvitationUsed(ctx, invitationID); err != nil {
		return u, err
	} else if n != 1 {
		return u, errInvitationUsed
	}
	return u, h.joinGroups(ctx, q, r, invitationID, u.ID)
}

// invitationFailed answers for an invitation useInvitation refused, after
// its transaction rolled back, and reports whether it did.
func (h *Handler) invitationFailed(w http.ResponseWriter, r *http.Request, err error, invitationID, userID uuid.UUID) bool {
	var refused invitationRefused
	switch {
	case errors.Is(err, errInvitationUsed):
		web.Error(w, http.StatusConflict, errInvitation, "This link has already been used. Ask for a new one.")
	case errors.Is(err, errPersonDisabled):
		h.refuseInvitation(w, r, invitationID, userID, "person disabled")
	case errors.As(err, &refused):
		h.refuseInvitation(w, r, invitationID, userID, refused.reason)
	default:
		return false
	}
	return true
}

// refuseInvitation audits an invitation that may not be used, and tells the
// person the link no longer works. Nothing else changes.
func (h *Handler) refuseInvitation(w http.ResponseWriter, r *http.Request, invitationID, userID uuid.UUID, reason string) {
	ev := h.event(r, "invitation.use", audit.Failure, nil, map[string]any{"invitation_id": invitationID.String(), "reason": reason})
	ev.TargetType, ev.TargetID = "user", userID.String()
	if err := h.rec.Record(r.Context(), h.st.Queries(), ev); err != nil {
		h.log.ErrorContext(r.Context(), "audit", "error", err)
	}
	web.Error(w, http.StatusConflict, errInvitation, "This link can no longer be used. Ask for a new one.")
}

// joinGroups adds a person to the groups their invitation names, as they use
// it. A group deleted since the invitation was issued is no longer named.
func (h *Handler) joinGroups(ctx context.Context, q *db.Queries, r *http.Request, invitationID, userID uuid.UUID) error {
	groups, err := q.JoinInvitationGroups(ctx, db.JoinInvitationGroupsParams{UserID: userID, InvitationID: invitationID})
	if err != nil {
		return err
	}
	for _, g := range groups {
		ev := h.event(r, "group.member.add", audit.Success, &userID, map[string]any{
			"member_kind": "user", "member_id": userID.String(), "invitation_id": invitationID.String(),
		})
		ev.TargetType, ev.TargetID = "group", g.String()
		if err := h.rec.Record(ctx, q, ev); err != nil {
			return err
		}
	}
	return nil
}

func writeRaw(w http.ResponseWriter, body json.RawMessage) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body) //nolint:gosec // JSON Katra marshalled itself, served as application/json
}

func addr(c web.Client) string {
	if !c.Addr.IsValid() {
		return ""
	}
	return c.Addr.String()
}
