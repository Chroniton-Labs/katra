package login

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/web"
)

// Authorizations is what the consent page needs from the authorization
// endpoint (package oidc).
type Authorizations interface {
	ConsentRequest(ctx context.Context, handle, browser string, userID uuid.UUID) (oidc.ConsentRequest, error)
	RequestApplication(ctx context.Context, handle, browser string) (name, icon string, err error)
	RecordConsent(ctx context.Context, handle, browser string, userID uuid.UUID, approve bool, actor audit.Actor) error
}

const errRequestExpired = "request_expired"

func (h *Handler) registerAuthorization(route func(string, http.HandlerFunc)) {
	route("GET /login/api/authorization", h.authorizationRequest)
	route("GET /login/api/authorization/application", h.requestApplication)
	route("POST /login/api/authorization/consent", h.consent)
}

type authorizationResponse struct {
	Application string   `json:"application"`
	IconURL     string   `json:"icon_url,omitempty"`
	Scopes      []string `json:"scopes"`
	// ConsentNeeded is false when the request can resume without an answer.
	ConsentNeeded bool `json:"consent_needed"`
}

func (h *Handler) requestExpired(w http.ResponseWriter) {
	web.Error(w, http.StatusNotFound, errRequestExpired, "This sign-in request has expired. Go back to the application and try again.")
}

// authorizationRequest describes a pending authorization request to the
// consent page.
func (h *Handler) authorizationRequest(w http.ResponseWriter, r *http.Request) {
	s, ok := h.signedIn(w, r)
	if !ok {
		return
	}
	cr, err := h.authz.ConsentRequest(r.Context(), r.URL.Query().Get("request"), oidc.BrowserBinding(r), s.UserID)
	if errors.Is(err, oidc.ErrNoRequest) {
		h.requestExpired(w)
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, authorizationResponse{Application: cr.Application, IconURL: cr.IconURL, Scopes: cr.Scopes, ConsentNeeded: cr.Needed})
}

type applicationResponse struct {
	Application string `json:"application"`
	IconURL     string `json:"icon_url,omitempty"`
}

// requestApplication names the application a person is signing in to, before
// they have signed in.
func (h *Handler) requestApplication(w http.ResponseWriter, r *http.Request) {
	name, icon, err := h.authz.RequestApplication(r.Context(), r.URL.Query().Get("request"), oidc.BrowserBinding(r))
	if errors.Is(err, oidc.ErrNoRequest) {
		h.requestExpired(w)
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, applicationResponse{Application: name, IconURL: icon})
}

type consentRequest struct {
	Request string `json:"request"`
	Approve bool   `json:"approve"`
}

// consent records the person's answer. The browser then resumes the request
// at the authorization endpoint.
func (h *Handler) consent(w http.ResponseWriter, r *http.Request) {
	var req consentRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	s, ok := h.signedIn(w, r)
	if !ok {
		return
	}
	c := web.ClientFrom(r.Context())
	actor := audit.Actor{Type: audit.ActorUser, ID: &s.UserID, SourceAddr: addr(c), UserAgent: c.UserAgent}
	err := h.authz.RecordConsent(r.Context(), req.Request, oidc.BrowserBinding(r), s.UserID, req.Approve, actor)
	if errors.Is(err, oidc.ErrNoRequest) {
		h.requestExpired(w)
		return
	}
	if err != nil {
		h.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
