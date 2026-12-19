package login

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/web"
)

// Logouts is what the logout confirmation page needs from the logout
// endpoint (package oidc).
type Logouts interface {
	LogoutRequest(ctx context.Context, token string) (oidc.LogoutRequest, error)
	EndSession(ctx context.Context, s db.Session, appID *uuid.UUID, actor audit.Actor) error
}

func (h *Handler) registerLogout(route func(string, http.HandlerFunc)) {
	route("GET /login/api/logout", h.logoutRequest)
	route("POST /login/api/logout", h.logout)
}

type logoutResponse struct {
	// Application asked for the logout; "" when none was named.
	Application string `json:"application"`
	// SignedIn is false when there is nothing left to sign out.
	SignedIn bool `json:"signed_in"`
}

func (h *Handler) logoutExpired(w http.ResponseWriter) {
	web.Error(w, http.StatusNotFound, errRequestExpired, "This sign-out request has expired. Go back to the application and try again.")
}

// logoutRequest describes a logout to its confirmation page. Without a
// request it is the browser's own sign-out.
func (h *Handler) logoutRequest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var lr oidc.LogoutRequest
	if token := r.URL.Query().Get("request"); token != "" {
		var err error
		lr, err = h.logouts.LogoutRequest(ctx, token)
		if errors.Is(err, oidc.ErrNoRequest) {
			h.logoutExpired(w)
			return
		}
		if err != nil {
			h.internal(w, r, err)
			return
		}
	}
	_, err := h.sessions.Lookup(ctx, r)
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		h.internal(w, r, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, logoutResponse{Application: lr.Application, SignedIn: err == nil})
}

type logoutBody struct {
	Request string `json:"request"`
}

// logout signs the browser out once the person confirmed: the session ends
// with the grants its sign-in made. The browser then resumes the request at
// the logout endpoint, which sends it on.
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	var req logoutBody
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	var lr oidc.LogoutRequest
	if req.Request != "" {
		var err error
		lr, err = h.logouts.LogoutRequest(ctx, req.Request)
		if errors.Is(err, oidc.ErrNoRequest) {
			h.logoutExpired(w)
			return
		}
		if err != nil {
			h.internal(w, r, err)
			return
		}
	}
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
	c := web.ClientFrom(ctx)
	actor := audit.Actor{Type: audit.ActorUser, ID: &s.UserID, SourceAddr: addr(c), UserAgent: c.UserAgent}
	if err := h.logouts.EndSession(ctx, s, lr.ApplicationID, actor); err != nil {
		h.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
