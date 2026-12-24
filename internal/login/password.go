package login

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rsc.io/qr"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/password"
	"github.com/chroniton-labs/katra/internal/recovery"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/totp"
	"github.com/chroniton-labs/katra/internal/web"
)

// Factors proven within a flow.
const provenPassword = "pwd"

// freshFor is how recent a sign-in must be for sensitive account changes.
const freshFor = 15 * time.Minute

// --- shared ---

// throttled writes a 429 if any key is locked out, and reports whether it did.
func (h *Handler) throttled(w http.ResponseWriter, r *http.Request, keys ...string) bool {
	until, err := h.throttle.LockedUntil(r.Context(), keys...)
	if err != nil {
		h.internal(w, r, err)
		return true
	}
	if until.IsZero() {
		return false
	}
	wait := time.Until(until)
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	web.Error(w, http.StatusTooManyRequests, errTooMany,
		fmt.Sprintf("Too many attempts. Try again in %s.", humanDuration(wait)))
	return true
}

func (h *Handler) countFailure(r *http.Request, keys map[string]throttle.Limit) {
	for k, l := range keys {
		if err := h.throttle.Fail(r.Context(), k, l); err != nil {
			h.log.ErrorContext(r.Context(), "throttle", "error", err)
		}
	}
}

func humanDuration(d time.Duration) string {
	switch m := int(math.Ceil(d.Minutes())); {
	case d < time.Minute:
		return "a minute"
	case m < 60:
		return fmt.Sprintf("%d minutes", m)
	default:
		return "an hour"
	}
}

func addrKey(r *http.Request) string { return throttle.AddressKey(web.ClientFrom(r.Context()).Addr) }

// passwordFlow returns the sign-in flow in which a password was proven.
func (h *Handler) passwordFlow(w http.ResponseWriter, r *http.Request) (session.Flow, db.User, bool) {
	f, err := h.sessions.LookupFlow(r.Context(), r)
	if err == nil && (f.Kind != session.FlowSignIn || f.UserID == nil || !proven(f, provenPassword)) {
		err = session.ErrNoFlow
	}
	if errors.Is(err, session.ErrNoFlow) {
		web.Error(w, http.StatusConflict, errNoFlow, "This sign-in has expired. Enter your password again.")
		return f, db.User{}, false
	}
	var u db.User
	if err == nil {
		u, err = h.st.Queries().GetUser(r.Context(), *f.UserID)
	}
	if err != nil {
		h.internal(w, r, err)
		return f, db.User{}, false
	}
	return f, u, true
}

func proven(f session.Flow, factor string) bool {
	for _, p := range f.State.Proven {
		if p == factor {
			return true
		}
	}
	return false
}

// --- signing in with a password and a second factor ---

type passwordRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// passwordSignIn checks the first factor. Every way it can fail - no such
// person, not active, no password, no second factor, wrong password - gives
// the same answer after the same work, so it reveals nothing about accounts.
func (h *Handler) passwordSignIn(w http.ResponseWriter, r *http.Request) {
	var req passwordRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	acct, addr := throttle.AccountKey(req.Username), addrKey(r)
	if h.throttled(w, r, acct, addr) {
		return
	}

	q := h.st.Queries()
	var u db.User
	var credID uuid.UUID
	hash := ""
	usable := false
	if identity.ValidUsername(req.Username) == nil {
		var err error
		u, err = q.GetUserByUsername(ctx, req.Username)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			h.internal(w, r, err)
			return
		case u.Status == identity.StatusActive:
			pw, err := q.GetUserPassword(ctx, u.ID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				h.internal(w, r, err)
				return
			}
			hasTOTP, err := q.HasCredentialOfType(ctx, db.HasCredentialOfTypeParams{UserID: u.ID, Type: "totp"})
			if err != nil {
				h.internal(w, r, err)
				return
			}
			credID, hash = pw.ID, pw.Hash
			usable = hash != "" && hasTOTP
		}
	}
	if !usable {
		hash = "" // checked against the dummy hash: same time, never matches
	}
	ok, rehash, err := h.passwords.Verify(ctx, req.Password, hash)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if !ok {
		h.countFailure(r, map[string]throttle.Limit{acct: throttle.Account, addr: throttle.Address})
		var who *uuid.UUID
		if usable {
			who = &u.ID
		}
		// The username only of someone who exists: what was typed may be a
		// password in the wrong field.
		var details map[string]any
		if u.ID != uuid.Nil {
			details = map[string]any{"username": u.Username}
		}
		h.recordFailureDetails(r, "password.verify", who, details)
		web.Error(w, http.StatusUnauthorized, errCredentials, "That username and password don't match.")
		return
	}
	if err := h.throttle.Succeed(ctx, acct); err != nil {
		h.internal(w, r, err)
		return
	}
	if rehash {
		if fresh, err := h.passwords.Hash(ctx, req.Password); err == nil {
			_ = q.UpdatePasswordHash(ctx, db.UpdatePasswordHashParams{CredentialID: credID, Hash: fresh})
		}
	}
	var token string
	err = h.st.InTx(ctx, func(q *db.Queries) error {
		var f session.Flow
		var err error
		if token, f, err = h.sessions.StartFlow(ctx, q, session.FlowSignIn, &u.ID, nil); err != nil {
			return err
		}
		f.State.Proven = []string{provenPassword}
		return h.sessions.SaveFlow(ctx, q, f)
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	session.SetCookie(w, session.FlowCookieName, token, session.FlowTTL)
	web.WriteJSON(w, http.StatusOK, map[string]any{"next": []string{"totp", "recovery_code"}})
}

type codeRequest struct {
	Code string `json:"code"`
}

func (h *Handler) totpSignIn(w http.ResponseWriter, r *http.Request) {
	var req codeRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	f, u, ok := h.passwordFlow(w, r)
	if !ok {
		return
	}
	acct, addr := throttle.AccountKey(u.Username), addrKey(r)
	if h.throttled(w, r, acct, addr) {
		return
	}
	ctx := r.Context()
	var token string
	errWrong := errors.New("wrong code")
	err := h.st.InTx(ctx, func(q *db.Queries) error {
		t, err := q.LockUserTOTP(ctx, u.ID)
		if err != nil {
			return err
		}
		secret, err := h.ring.Open(t.Secret, totpContext(t.ID))
		if err != nil {
			return err
		}
		step, ok := totp.Verify(secret, req.Code, time.Now(), t.LastStep)
		if !ok {
			return errWrong
		}
		if err := q.SetTOTPLastStep(ctx, db.SetTOTPLastStepParams{CredentialID: t.ID, LastStep: step}); err != nil {
			return err
		}
		if err := q.TouchCredential(ctx, t.ID); err != nil {
			return err
		}
		if err := h.rec.Record(ctx, q, h.event(r, "session.create", audit.Success, &u.ID, map[string]any{"method": "password+totp"})); err != nil {
			return err
		}
		if token, err = h.startSession(ctx, q, r, u.ID, session.AssuranceMFA, []string{"pwd", "otp", "mfa"}, nil); err != nil {
			return err
		}
		return h.sessions.EndFlow(ctx, q, f)
	})
	if errors.Is(err, errWrong) {
		h.countFailure(r, map[string]throttle.Limit{acct: throttle.Account, addr: throttle.Address})
		h.recordFailure(r, "totp.verify", &u.ID, "wrong or reused code")
		web.Error(w, http.StatusUnauthorized, errCode, "That code didn't work. Codes change every 30 seconds; use the current one.")
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	h.finishSignIn(w, r, token, u, nil)
}

func (h *Handler) recoveryCodeSignIn(w http.ResponseWriter, r *http.Request) {
	var req codeRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	f, u, ok := h.passwordFlow(w, r)
	if !ok {
		return
	}
	acct, addr := throttle.AccountKey(u.Username), addrKey(r)
	if h.throttled(w, r, acct, addr) {
		return
	}
	ctx := r.Context()
	var token string
	var remaining int
	errWrong := errors.New("wrong code")
	err := h.st.InTx(ctx, func(q *db.Queries) error {
		codes, err := q.ListUnusedRecoveryCodes(ctx, u.ID)
		if err != nil {
			return err
		}
		stored := make([]recovery.Code, len(codes))
		for i, c := range codes {
			stored[i] = recovery.Code{MAC: c.Mac, KeyID: c.MacKeyID}
		}
		i := recovery.Match(h.ring, req.Code, stored)
		if i < 0 {
			return errWrong
		}
		if n, err := q.UseRecoveryCode(ctx, db.UseRecoveryCodeParams{CredentialID: codes[i].CredentialID, Mac: codes[i].Mac}); err != nil {
			return err
		} else if n != 1 {
			return errWrong // used concurrently
		}
		remaining = len(codes) - 1
		if err := h.rec.Record(ctx, q, h.event(r, "session.create", audit.Success, &u.ID,
			map[string]any{"method": "password+recovery_code", "recovery_codes_left": remaining})); err != nil {
			return err
		}
		if token, err = h.startSession(ctx, q, r, u.ID, session.AssuranceMFA, []string{"pwd", "otp", "mfa"}, nil); err != nil {
			return err
		}
		return h.sessions.EndFlow(ctx, q, f)
	})
	if errors.Is(err, errWrong) {
		h.countFailure(r, map[string]throttle.Limit{acct: throttle.Account, addr: throttle.Address})
		h.recordFailure(r, "recovery_code.verify", &u.ID, "wrong or used code")
		web.Error(w, http.StatusUnauthorized, errCode, "That recovery code didn't work. Each code works once.")
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	h.finishSignIn(w, r, token, u, map[string]any{"recovery_codes_left": remaining})
}

func (h *Handler) finishSignIn(w http.ResponseWriter, r *http.Request, token string, u db.User, extra map[string]any) {
	if err := h.throttle.Succeed(r.Context(), throttle.AccountKey(u.Username)); err != nil {
		h.log.ErrorContext(r.Context(), "throttle", "error", err)
	}
	session.ClearCookie(w, session.FlowCookieName)
	session.SetCookie(w, session.CookieName, token, h.sessions.CookieMaxAge())
	body := map[string]any{"user": userInfo(u)}
	for k, v := range extra {
		body[k] = v
	}
	web.WriteJSON(w, http.StatusOK, body)
}

func totpContext(credentialID uuid.UUID) string { return "totp-secret:" + credentialID.String() }

// --- enrolling with a password and an authenticator app ---

func (h *Handler) enrollTOTPBegin(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	f, u, ok := h.enrollFlow(w, r)
	if !ok {
		return
	}
	secret := totp.NewSecret()
	sealed, err := h.ring.Seal(secret, "flow-totp:"+f.ID.String())
	if err != nil {
		h.internal(w, r, err)
		return
	}
	f.State.TOTPSecret = sealed
	if err := h.sessions.SaveFlow(r.Context(), h.st.Queries(), f); err != nil {
		h.internal(w, r, err)
		return
	}
	settings, err := h.st.Queries().GetSettings(r.Context())
	if err != nil {
		h.internal(w, r, err)
		return
	}
	// The page says to look for the installation's name in the app.
	uri := totp.URI(secret, settings.InstallationName, u.Username)
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, map[string]any{
		"secret": totp.Encode(secret), "uri": uri,
		"qr":                  "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()),
		"password_min_length": int(settings.PasswordMinLength),
	})
}

// passwordMinLength is the fewest characters a new password may have, as the
// installation's settings say now.
func (h *Handler) passwordMinLength(ctx context.Context) (int, error) {
	s, err := h.st.Queries().GetSettings(ctx)
	return int(s.PasswordMinLength), err
}

type enrollPasswordRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (h *Handler) enrollPassword(w http.ResponseWriter, r *http.Request) {
	var req enrollPasswordRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	f, u, ok := h.enrollFlow(w, r)
	if !ok {
		return
	}
	if f.State.TOTPSecret == nil {
		web.Error(w, http.StatusConflict, errNoFlow, "Set up your authenticator app first.")
		return
	}
	ctx := r.Context()
	minLength, err := h.passwordMinLength(ctx)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if err := password.Check(req.Password, u.Username, minLength); err != nil {
		web.Error(w, http.StatusBadRequest, errPolicy, sentence(err))
		return
	}
	secret, err := h.ring.Open(f.State.TOTPSecret, "flow-totp:"+f.ID.String())
	if err != nil {
		h.internal(w, r, err)
		return
	}
	step, ok := totp.Verify(secret, req.Code, time.Now(), 0)
	if !ok {
		web.Error(w, http.StatusBadRequest, errCode, "That code didn't match. Check you're using the entry you just added, and its current code.")
		return
	}
	hash, err := h.passwords.Hash(ctx, req.Password)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	var token string
	err = h.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		if u, err = h.useInvitation(ctx, q, r, *f.InvitationID, u.ID); err != nil {
			return err
		}
		if f.Kind == session.FlowRecover {
			if err := h.endEverything(ctx, q, r, u.ID); err != nil {
				return err
			}
		}
		// A new password and app replace any existing ones.
		for _, typ := range []string{"password", "totp"} {
			if err := q.DeleteUserCredentialsOfType(ctx, db.DeleteUserCredentialsOfTypeParams{UserID: u.ID, Type: typ}); err != nil {
				return err
			}
		}
		pwID, err := h.newCredential(ctx, q, u.ID, "password", "")
		if err != nil {
			return err
		}
		if err := q.CreatePassword(ctx, db.CreatePasswordParams{CredentialID: pwID, Hash: hash}); err != nil {
			return err
		}
		totpID, err := h.newCredential(ctx, q, u.ID, "totp", "Authenticator app")
		if err != nil {
			return err
		}
		sealed, err := h.ring.Seal(secret, totpContext(totpID))
		if err != nil {
			return err
		}
		if err := q.CreateTOTP(ctx, db.CreateTOTPParams{CredentialID: totpID, Secret: sealed, LastStep: step}); err != nil {
			return err
		}
		if u.Status == identity.StatusInvited {
			if u, err = q.SetUserStatus(ctx, db.SetUserStatusParams{ID: u.ID, Status: identity.StatusActive}); err != nil {
				return err
			}
		}
		action := "user.enroll"
		if f.Kind == session.FlowRecover {
			action = "user.recover"
		}
		if err := h.rec.Record(ctx, q, h.event(r, action, audit.Success, &u.ID, map[string]any{"method": "password+totp"})); err != nil {
			return err
		}
		if token, err = h.startSession(ctx, q, r, u.ID, session.AssuranceMFA, []string{"pwd", "otp", "mfa"}, nil); err != nil {
			return err
		}
		return h.sessions.EndFlow(ctx, q, f)
	})
	if h.invitationFailed(w, r, err, *f.InvitationID, u.ID) {
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	session.ClearCookie(w, session.FlowCookieName)
	session.SetCookie(w, session.CookieName, token, h.sessions.CookieMaxAge())
	web.WriteJSON(w, http.StatusOK, map[string]any{"user": userInfo(u)})
}

func (h *Handler) newCredential(ctx context.Context, q *db.Queries, userID uuid.UUID, typ, nickname string) (uuid.UUID, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, err
	}
	_, err = q.CreateCredential(ctx, db.CreateCredentialParams{ID: id, UserID: userID, Type: typ, Nickname: nickname})
	return id, err
}

// --- recovery codes ---

// newRecoveryCodes replaces the signed-in person's recovery codes and shows
// the new ones once. It needs a recent sign-in.
func (h *Handler) newRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	s, ok := h.freshSession(w, r)
	if !ok {
		return
	}
	var shown []string
	err := h.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		if shown, err = recovery.Replace(ctx, q, h.ring, s.UserID); err != nil {
			return err
		}
		return h.rec.Record(ctx, q, h.event(r, "recovery_codes.create", audit.Success, &s.UserID, nil))
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, map[string]any{"codes": shown})
}

// freshSession returns the request's session if its sign-in is recent.
func (h *Handler) freshSession(w http.ResponseWriter, r *http.Request) (db.Session, bool) {
	s, err := h.sessions.Lookup(r.Context(), r)
	if errors.Is(err, session.ErrNoSession) {
		web.Error(w, http.StatusUnauthorized, errNoSession, "You are not signed in.")
		return s, false
	}
	if err != nil {
		h.internal(w, r, err)
		return s, false
	}
	if time.Since(s.AuthTime) > freshFor {
		web.Error(w, http.StatusForbidden, errStale, "For this, sign in again first.")
		return s, false
	}
	return s, true
}

func (h *Handler) recordFailureDetails(r *http.Request, action string, user *uuid.UUID, details map[string]any) {
	err := h.rec.Record(r.Context(), h.st.Queries(), h.event(r, action, audit.Failure, user, details))
	if err != nil {
		h.log.ErrorContext(r.Context(), "audit", "error", err)
	}
}

// sentence turns a policy error into text for a person.
func sentence(err error) string {
	msg := err.Error()
	if i := bytes.IndexByte([]byte(msg), ':'); i >= 0 && i+2 <= len(msg) {
		msg = msg[i+2:]
	}
	if msg == "" {
		return "That password can't be used."
	}
	return "Choose another password: " + msg + "."
}
