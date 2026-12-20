package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/recovery"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// A person's own account, under /me/ (DESIGN.md sections 9 and 11). Only
// people reach these handlers (authenticate refuses service accounts), and
// each acts only on the caller's own things: another person's are not found.

// CeremonyTTL is how long a passkey ceremony handle from /me/passkeys:begin
// stays usable.
const CeremonyTTL = 5 * time.Minute

// MaxCeremonies is how many passkey ceremonies a person may have begun and
// not yet used or let expire.
const MaxCeremonies = 5

// endedBySelf is the audited reason for sessions and grants a person ends
// from their own account.
const endedBySelf = "ended by the person"

// me is the calling person.
func me(r *http.Request) caller { return callerFrom(r.Context()) }

// ListMyCredentials is GET /me/credentials.
func (s *Server) ListMyCredentials(w http.ResponseWriter, r *http.Request) {
	s.ListUserCredentials(w, r, me(r).subject.ID)
}

// RemoveMyCredential is DELETE /me/credentials/{credential_id}.
func (s *Server) RemoveMyCredential(w http.ResponseWriter, r *http.Request, credentialID uuid.UUID) {
	c := me(r)
	if err := s.dir.RemoveOwnPasskey(r.Context(), c.actor, c.subject.ID, credentialID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// BeginMyPasskey is POST /me/passkeys:begin. The ceremony's WebAuthn state
// waits in a login flow of kind manage, bound to the person, named by a
// random handle of which only the hash is stored.
func (s *Server) BeginMyPasskey(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if err := decode(w, r, mediaJSON, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	c := me(r)
	ctx := r.Context()
	var out apigen.PasskeyCeremony
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		// Locked, so that concurrent begins cannot pass MaxCeremonies.
		u, err := q.LockUser(ctx, c.subject.ID)
		if err != nil {
			return err
		}
		live, err := q.CountLiveLoginFlows(ctx, db.CountLiveLoginFlowsParams{UserID: &u.ID, Kind: session.FlowManage, Now: s.now()})
		if err != nil {
			return err
		}
		if live >= MaxCeremonies {
			return &problem{http.StatusTooManyRequests, "too-many-ceremonies", "Too many requests",
				fmt.Sprintf("At most %d passkey ceremonies may be open at once: finish one, or wait %d minutes for them to expire.",
					MaxCeremonies, int(CeremonyTTL/time.Minute)), nil}
		}
		opts, sd, err := s.passkeys.BeginRegistration(ctx, q, u)
		if errors.Is(err, passkey.ErrTooManyPasskeys) {
			return tooManyPasskeys()
		}
		if err != nil {
			return err
		}
		state, err := json.Marshal(session.FlowState{WebAuthn: sd})
		if err != nil {
			return err
		}
		token, hash := session.NewToken()
		if _, err := q.CreateLoginFlow(ctx, db.CreateLoginFlowParams{
			ID: uuid.Must(uuid.NewV7()), TokenHash: hash, Kind: session.FlowManage, UserID: &u.ID,
			State: state, Expiry: s.now().Add(CeremonyTTL),
		}); err != nil {
			return err
		}
		out = apigen.PasskeyCeremony{Ceremony: token, Options: opts}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// FinishMyPasskey is POST /me/passkeys:finish. The ceremony is used up
// before the response is checked, so a failed attempt cannot be retried
// with it.
func (s *Server) FinishMyPasskey(w http.ResponseWriter, r *http.Request) {
	var req apigen.PasskeyRegistration
	if err := decode(w, r, mediaJSON, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	c := me(r)
	ctx := r.Context()
	flow, err := s.st.Queries().TakeLoginFlow(ctx, db.TakeLoginFlowParams{
		TokenHash: session.HashToken(req.Ceremony), Kind: session.FlowManage, UserID: &c.subject.ID, Now: s.now(),
	})
	var state session.FlowState
	if err == nil {
		err = json.Unmarshal(flow.State, &state)
	}
	if errors.Is(err, pgx.ErrNoRows) || err == nil && state.WebAuthn == nil {
		s.fail(w, r, problemNotFound("There is no such passkey ceremony, or it has expired or been used: begin again."))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var reg passkey.Registered
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		// Locked, so a person disabled since the request was authenticated
		// cannot gain a passkey that works once they are enabled again.
		u, err := q.LockUser(ctx, c.subject.ID)
		if err != nil {
			return err
		}
		if u.Status != identity.StatusActive {
			return problemForbidden("The account is not active.")
		}
		if reg, err = s.passkeys.FinishRegistration(ctx, q, u, state.WebAuthn, req.Credential, deref(req.Nickname)); err != nil {
			return err
		}
		return s.rec.Record(ctx, q, c.actor.Event("passkey.add", "user", u.ID.String(), map[string]any{
			"credential_id": reg.CredentialID.String(), "algorithm": int(reg.Algorithm), "post_quantum": reg.PostQuantum(),
		}))
	})
	switch {
	case errors.Is(err, passkey.ErrVerification):
		s.recordFailure(ctx, c, "passkey.add", "verification failed")
		err = &problem{http.StatusUnprocessableEntity, "passkey-unverified", "Passkey not verified",
			"The authenticator's response could not be verified.", nil}
	case errors.Is(err, passkey.ErrInvalidNickname):
		err = problemInvalid("nickname", "at most 64 characters")
	case errors.Is(err, passkey.ErrAlreadyRegistered):
		err = &problem{http.StatusConflict, "passkey-registered", "Passkey already registered",
			"That passkey is already registered to this account.", nil}
	case errors.Is(err, passkey.ErrTooManyPasskeys):
		err = tooManyPasskeys()
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cred, err := s.dir.ListCredentials(ctx, c.subject.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, x := range cred {
		if x.ID == reg.CredentialID {
			writeJSON(w, http.StatusCreated, credentialOut(x))
			return
		}
	}
	s.fail(w, r, directory.ErrNotFound)
}

// tooManyPasskeys refuses a registration for a person who holds
// passkey.MaxPasskeys already. A type of its own, so a client words it
// without working out why from anything else.
func tooManyPasskeys() *problem {
	return &problem{http.StatusConflict, "passkey-limit", "Passkey limit reached",
		fmt.Sprintf("A person may hold at most %d passkeys: remove one first.", passkey.MaxPasskeys), nil}
}

// recordFailure audits a refused self-service change outside its rolled
// back transaction.
func (s *Server) recordFailure(ctx context.Context, c caller, action, reason string) {
	ev := c.actor.Event(action, "user", c.subject.ID.String(), map[string]any{"reason": reason})
	ev.Result = audit.Failure
	if err := s.rec.Record(ctx, s.st.Queries(), ev); err != nil {
		s.log.ErrorContext(ctx, "audit", "error", err)
	}
}

// ListMySessions is GET /me/sessions.
func (s *Server) ListMySessions(w http.ResponseWriter, r *http.Request, params apigen.ListMySessionsParams) {
	c := me(r)
	out, ok := s.sessionList(w, r, c.subject.ID, params.PageSize, params.PageToken)
	if !ok {
		return
	}
	for i := range out.Items {
		current := c.session != nil && out.Items[i].Id == *c.session
		out.Items[i].Current = &current
	}
	writeJSON(w, http.StatusOK, out)
}

// EndMySession is DELETE /me/sessions/{session_id}.
func (s *Server) EndMySession(w http.ResponseWriter, r *http.Request, sessionID uuid.UUID) {
	c := me(r)
	ctx := r.Context()
	x, err := s.dir.GetSession(ctx, c.subject.ID, sessionID, s.now())
	if err == nil && x.Live {
		err = s.revoker.EndSession(ctx, db.Session{ID: x.ID, UserID: x.UserID}, c.actor, oidc.SessionEnd{Reason: endedBySelf})
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// EndMyOtherSessions is POST /me/sessions:endOthers: every live session but
// the one the caller's token came from.
func (s *Server) EndMyOtherSessions(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if err := decode(w, r, mediaJSON, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	c := me(r)
	ctx := r.Context()
	now := s.now()
	ended := 0
	p := directory.Page{Limit: directory.MaxPage}
	for {
		sessions, err := s.dir.ListSessions(ctx, c.subject.ID, now, p)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, x := range sessions {
			if c.session != nil && x.ID == *c.session {
				continue
			}
			if err := s.revoker.EndSession(ctx, db.Session{ID: x.ID, UserID: x.UserID}, c.actor, oidc.SessionEnd{Reason: endedBySelf}); err != nil {
				s.fail(w, r, err)
				return
			}
			ended++
		}
		if len(sessions) < p.Limit {
			break
		}
		p.After = &sessions[len(sessions)-1].ID
	}
	writeJSON(w, http.StatusOK, apigen.EndedSessions{Ended: ended})
}

// ListMyGrants is GET /me/grants: the applications the person is connected
// to, but not the console they are using to look.
func (s *Server) ListMyGrants(w http.ResponseWriter, r *http.Request, params apigen.ListMyGrantsParams) {
	s.grantList(w, r, me(r).subject.ID, &directory.ConsoleID, params.PageSize, params.PageToken)
}

// RevokeMyGrant is DELETE /me/grants/{grant_id}. The console's grants are
// not found here: signing out or ending a session ends them.
func (s *Server) RevokeMyGrant(w http.ResponseWriter, r *http.Request, grantID uuid.UUID) {
	c := me(r)
	ctx := r.Context()
	err := s.dir.CheckGrant(ctx, c.subject.ID, grantID, &directory.ConsoleID)
	if err == nil {
		err = s.revoker.RevokeGrant(ctx, grantID, c.actor, endedBySelf)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RegenerateMyRecoveryCodes is POST /me/recovery-codes:regenerate.
func (s *Server) RegenerateMyRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if err := decode(w, r, mediaJSON, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	c := me(r)
	ctx := r.Context()
	var codes []string
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		if codes, err = recovery.Replace(ctx, q, s.ring, c.subject.ID); err != nil {
			return err
		}
		return s.rec.Record(ctx, q, c.actor.Event("recovery_codes.create", "user", c.subject.ID.String(), nil))
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apigen.RecoveryCodes{Codes: codes})
}

func credentialOut(c directory.Credential) apigen.Credential {
	out := apigen.Credential{
		Id: c.ID, Type: apigen.CredentialType(c.Type), Nickname: c.Nickname, CreateTime: c.CreateTime, LastUseTime: c.LastUsed,
	}
	if c.Type == "passkey" {
		out.Algorithm, out.PostQuantum = &c.Algorithm, &c.PostQuantum
	}
	if c.UnusedCodes != nil {
		out.UnusedCodes = ptr(int(*c.UnusedCodes))
	}
	return out
}
