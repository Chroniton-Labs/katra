package login

import (
	"errors"
	"net/http"
	"time"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/web"
)

// A backup passkey is a second one, offered straight after enrolling or
// recovering with the first (DESIGN.md section 11). It takes what adding one
// in My account takes: a recent sign-in with a passkey.

const errNeedsPasskey = "passkey_required"

// passkeySession returns the request's session if it began recently and with
// a passkey: a password and code must not be enough to add one.
func (h *Handler) passkeySession(w http.ResponseWriter, r *http.Request) (db.Session, bool) {
	s, ok := h.freshSession(w, r)
	if ok && s.Assurance == session.AssuranceMFA {
		web.Error(w, http.StatusForbidden, errNeedsPasskey, "For this, sign in with a passkey first.")
		return s, false
	}
	return s, ok
}

func (h *Handler) backupBegin(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	s, ok := h.passkeySession(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var opts []byte
	var token string
	now := time.Now()
	// A retry replaces the ceremony this browser had open, rather than using
	// up what the person may have open.
	if old, err := r.Cookie(session.FlowCookieName); err == nil {
		if _, err := h.sessions.TakeCeremony(ctx, old.Value, s.UserID, now); err != nil && !errors.Is(err, session.ErrNoFlow) {
			h.internal(w, r, err)
			return
		}
	}
	err := h.st.InTx(ctx, func(q *db.Queries) error {
		u, err := q.LockUser(ctx, s.UserID)
		if err != nil {
			return err
		}
		o, sd, err := h.passkeys.BeginRegistration(ctx, q, u)
		if err != nil {
			return err
		}
		opts = o
		token, err = session.StartCeremony(ctx, q, u.ID, session.FlowState{WebAuthn: sd}, now)
		return err
	})
	if errors.Is(err, session.ErrTooManyCeremonies) {
		web.Error(w, http.StatusTooManyRequests, errTooMany, "You've started this several times already. Wait a few minutes, then try again.")
		return
	}
	if errors.Is(err, passkey.ErrTooManyPasskeys) {
		tooManyPasskeys(w)
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	session.SetCookie(w, session.FlowCookieName, token, session.CeremonyTTL)
	writeRaw(w, opts)
}

func (h *Handler) backupFinish(w http.ResponseWriter, r *http.Request) {
	var req registerFinishRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	s, ok := h.passkeySession(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var state session.FlowState
	ck, err := r.Cookie(session.FlowCookieName)
	if err != nil {
		err = session.ErrNoFlow
	} else {
		state, err = h.sessions.TakeCeremony(ctx, ck.Value, s.UserID, time.Now())
	}
	if errors.Is(err, session.ErrNoFlow) {
		web.Error(w, http.StatusConflict, errNoFlow, "That took too long. Try again.")
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	var reg passkey.Registered
	err = h.st.InTx(ctx, func(q *db.Queries) error {
		// Locked, so that someone being disabled meanwhile gains no passkey.
		u, err := q.LockUser(ctx, s.UserID)
		if err != nil {
			return err
		}
		if u.Status == identity.StatusDisabled {
			return errPersonDisabled
		}
		if reg, err = h.passkeys.FinishRegistration(ctx, q, u, state.WebAuthn, req.Credential, req.Nickname); err != nil {
			return err
		}
		return h.rec.Record(ctx, q, h.event(r, "passkey.add", audit.Success, &u.ID, map[string]any{
			"credential_id": reg.CredentialID.String(), "algorithm": int(reg.Algorithm), "post_quantum": reg.PostQuantum(),
		}))
	})
	if errors.Is(err, errPersonDisabled) {
		web.Error(w, http.StatusUnauthorized, errNoSession, "You are not signed in.")
		return
	}
	if h.registrationFailed(w, r, err, "passkey.add", s.UserID) {
		return
	}
	session.ClearCookie(w, session.FlowCookieName)
	web.WriteJSON(w, http.StatusOK, map[string]any{"passkey": passkeyInfo(reg)})
}
