package login

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/web"
)

// The account page's API: a signed-in person's own credentials and sessions.
// Reading needs a session; changing credentials needs a recent sign-in
// (freshFor). Ending sessions needs only a session: it only ever reduces
// access.

const errLastMethod = "last_sign_in_method"

type accountPasskey struct {
	ID          string     `json:"id"`
	Nickname    string     `json:"nickname"`
	Algorithm   int        `json:"algorithm"`
	PostQuantum bool       `json:"post_quantum"`
	Synced      bool       `json:"synced"`
	Created     time.Time  `json:"created"`
	LastUsed    *time.Time `json:"last_used"`
}

type accountSession struct {
	ID        string    `json:"id"`
	Current   bool      `json:"current"`
	Assurance string    `json:"assurance"`
	Created   time.Time `json:"created"`
	LastSeen  time.Time `json:"last_seen"`
	UserAgent string    `json:"user_agent"`
	Address   string    `json:"address"`
}

type accountResponse struct {
	User              UserInfo         `json:"user"`
	Fresh             bool             `json:"fresh"`
	FreshUntil        time.Time        `json:"fresh_until"`
	Passkeys          []accountPasskey `json:"passkeys"`
	Password          bool             `json:"password"`
	AuthenticatorApp  bool             `json:"authenticator_app"`
	RecoveryCodesLeft *int64           `json:"recovery_codes_left"`
	Sessions          []accountSession `json:"sessions"`
}

func (h *Handler) registerAccount(route func(string, http.HandlerFunc)) {
	route("GET /login/api/account", h.account)
	route("POST /login/api/account/passkeys/begin", h.addPasskeyBegin)
	route("POST /login/api/account/passkeys/finish", h.addPasskeyFinish)
	route("POST /login/api/account/passkeys/remove", h.removePasskey)
	route("POST /login/api/account/sessions/end", h.endSession)
}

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

func (h *Handler) account(w http.ResponseWriter, r *http.Request) {
	s, ok := h.signedIn(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	q := h.st.Queries()
	u, err := q.GetUser(ctx, s.UserID)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	resp := accountResponse{
		User: userInfo(u), Fresh: time.Since(s.AuthTime) <= freshFor, FreshUntil: s.AuthTime.Add(freshFor),
		Passkeys: []accountPasskey{}, Sessions: []accountSession{},
	}
	pks, err := q.ListUserPasskeys(ctx, s.UserID)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	for _, p := range pks {
		resp.Passkeys = append(resp.Passkeys, accountPasskey{
			ID: p.Credential.ID.String(), Nickname: p.Credential.Nickname,
			Algorithm: int(p.Passkey.Algorithm), PostQuantum: passkey.IsPostQuantum(webauthncose.COSEAlgorithmIdentifier(p.Passkey.Algorithm)),
			Synced: p.Passkey.BackupEligible, Created: p.Credential.CreateTime, LastUsed: p.Credential.LastUsed,
		})
	}
	creds, err := q.ListUserCredentials(ctx, s.UserID)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	for _, c := range creds {
		switch c.Type {
		case "password":
			resp.Password = true
		case "totp":
			resp.AuthenticatorApp = true
		case "recovery_codes":
			n, err := q.CountUnusedRecoveryCodes(ctx, s.UserID)
			if err != nil {
				h.internal(w, r, err)
				return
			}
			resp.RecoveryCodesLeft = &n
		}
	}
	sessions, err := q.ListUserSessions(ctx, s.UserID)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	for _, x := range sessions {
		resp.Sessions = append(resp.Sessions, accountSession{
			ID: x.ID.String(), Current: x.ID == s.ID, Assurance: x.Assurance,
			Created: x.CreateTime, LastSeen: x.LastSeen, UserAgent: x.UserAgent, Address: x.SourceAddr,
		})
	}
	web.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) addPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	s, ok := h.freshSession(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var token string
	var opts []byte
	err := h.st.InTx(ctx, func(q *db.Queries) error {
		u, err := q.GetUser(ctx, s.UserID)
		if err != nil {
			return err
		}
		o, sd, err := h.passkeys.BeginRegistration(ctx, q, u)
		if err != nil {
			return err
		}
		var f session.Flow
		if token, f, err = h.sessions.StartFlow(ctx, q, session.FlowManage, &u.ID, nil); err != nil {
			return err
		}
		f.State.WebAuthn = sd
		opts = o
		return h.sessions.SaveFlow(ctx, q, f)
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	session.SetCookie(w, session.FlowCookieName, token, session.FlowTTL)
	writeRaw(w, opts)
}

func (h *Handler) addPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var req registerFinishRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	s, ok := h.freshSession(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	f, err := h.sessions.LookupFlow(ctx, r)
	if err == nil && (f.Kind != session.FlowManage || f.UserID == nil || *f.UserID != s.UserID || f.State.WebAuthn == nil) {
		err = session.ErrNoFlow
	}
	if errors.Is(err, session.ErrNoFlow) {
		web.Error(w, http.StatusConflict, errNoFlow, "Start adding the passkey again.")
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	var reg passkey.Registered
	err = h.st.InTx(ctx, func(q *db.Queries) error {
		u, err := q.GetUser(ctx, s.UserID)
		if err != nil {
			return err
		}
		if reg, err = h.passkeys.FinishRegistration(ctx, q, u, f.State.WebAuthn, req.Credential, req.Nickname); err != nil {
			return err
		}
		if err := h.rec.Record(ctx, q, h.event(r, "passkey.add", audit.Success, &u.ID, map[string]any{
			"credential_id": reg.CredentialID.String(), "algorithm": int(reg.Algorithm), "post_quantum": reg.PostQuantum(),
		})); err != nil {
			return err
		}
		return h.sessions.EndFlow(ctx, q, f)
	})
	switch {
	case errors.Is(err, passkey.ErrVerification):
		h.recordFailure(r, "passkey.add", &s.UserID, "verification failed")
		web.Error(w, http.StatusBadRequest, errVerify, "Your device's response could not be verified. Try again.")
		return
	case errors.Is(err, passkey.ErrInvalidNickname):
		web.Error(w, http.StatusBadRequest, "invalid_nickname", "Use a name of at most 64 characters.")
		return
	case errors.Is(err, passkey.ErrAlreadyRegistered):
		web.Error(w, http.StatusConflict, "passkey_exists", "That passkey is already registered.")
		return
	case err != nil:
		h.internal(w, r, err)
		return
	}
	session.ClearCookie(w, session.FlowCookieName)
	web.WriteJSON(w, http.StatusOK, map[string]any{
		"passkey": PasskeyInfo{ID: reg.CredentialID.String(), Algorithm: int(reg.Algorithm), PostQuantum: reg.PostQuantum(), Synced: reg.Synced},
	})
}

type idRequest struct {
	ID string `json:"id"`
}

// removePasskey deletes one of the person's passkeys, unless it is their
// last way to sign in: another passkey, or a password with an authenticator
// app, must remain.
func (h *Handler) removePasskey(w http.ResponseWriter, r *http.Request) {
	var req idRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	id, err := uuid.Parse(req.ID)
	if err != nil {
		web.Error(w, http.StatusNotFound, "not_found", "There is no such passkey.")
		return
	}
	s, ok := h.freshSession(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	errNotFound, errLast := errors.New("not found"), errors.New("last method")
	err = h.st.InTx(ctx, func(q *db.Queries) error {
		creds, err := q.LockUserCredentials(ctx, s.UserID)
		if err != nil {
			return err
		}
		found, otherPasskeys, password, app := false, 0, false, false
		for _, c := range creds {
			switch {
			case c.ID == id && c.Type == "passkey":
				found = true
			case c.Type == "passkey":
				otherPasskeys++
			case c.Type == "password":
				password = true
			case c.Type == "totp":
				app = true
			}
		}
		if !found {
			return errNotFound
		}
		if otherPasskeys == 0 && (!password || !app) {
			return errLast
		}
		if _, err := q.DeleteCredential(ctx, db.DeleteCredentialParams{ID: id, UserID: s.UserID}); err != nil {
			return err
		}
		return h.rec.Record(ctx, q, h.event(r, "passkey.remove", audit.Success, &s.UserID, map[string]any{"credential_id": id.String()}))
	})
	switch {
	case errors.Is(err, errNotFound):
		web.Error(w, http.StatusNotFound, "not_found", "There is no such passkey.")
	case errors.Is(err, errLast):
		web.Error(w, http.StatusConflict, errLastMethod, "This is your only way to sign in. Add another passkey first.")
	case err != nil:
		h.internal(w, r, err)
	default:
		web.WriteJSON(w, http.StatusOK, map[string]any{})
	}
}

type endSessionRequest struct {
	ID string `json:"id"`
	// Others ends every session but this one.
	Others bool `json:"others"`
}

func (h *Handler) endSession(w http.ResponseWriter, r *http.Request) {
	var req endSessionRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	s, ok := h.signedIn(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var ended []uuid.UUID
	err := h.st.InTx(ctx, func(q *db.Queries) error {
		if req.Others {
			all, err := q.ListUserSessions(ctx, s.UserID)
			if err != nil {
				return err
			}
			for _, x := range all {
				if x.ID != s.ID {
					ended = append(ended, x.ID)
				}
			}
		} else {
			id, err := uuid.Parse(req.ID)
			if err != nil {
				return nil //nolint:nilerr // an unparseable ID ends nothing
			}
			ended = append(ended, id)
		}
		var done []uuid.UUID
		for _, id := range ended {
			n, err := q.RevokeSession(ctx, db.RevokeSessionParams{ID: id, UserID: s.UserID})
			if err != nil {
				return err
			}
			if n == 1 {
				done = append(done, id)
				if err := h.rec.Record(ctx, q, h.event(r, "session.end", audit.Success, &s.UserID, map[string]any{"session_id": id.String()})); err != nil {
					return err
				}
			}
		}
		ended = done
		return nil
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	for _, id := range ended {
		if id == s.ID {
			session.ClearCookie(w, session.CookieName)
		}
	}
	web.WriteJSON(w, http.StatusOK, map[string]any{"ended": len(ended)})
}
