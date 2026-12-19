package login

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

// Devices is what the device page needs from the device flow (package oidc).
type Devices interface {
	DeviceRequest(ctx context.Context, userCode string) (oidc.DeviceRequest, error)
	AnswerDevice(ctx context.Context, userCode string, s db.Session, approve bool, actor audit.Actor) (oidc.DeviceOutcome, error)
}

// DeviceCodeEntry limits wrong user codes per source address. A user code
// is one of about 2^34, so 10 wrong ones in 15 minutes leave guessing
// hopeless while allowing for typos; past it the address waits 5 minutes,
// doubling up to an hour.
var DeviceCodeEntry = throttle.Limit{Max: 10, Window: 15 * time.Minute, BaseLock: 5 * time.Minute, MaxLock: time.Hour}

// Error types of the device page.
const (
	errDeviceCode = "device_code_invalid"
	errDenied     = "access_denied"
)

// Device answers.
const (
	deviceApproved = "approved"
	deviceDenied   = "denied"
	deviceStepUp   = "step_up"
)

func (h *Handler) registerDevice(route func(string, http.HandlerFunc)) {
	route("POST /login/api/device", h.deviceRequest)
	route("POST /login/api/device/answer", h.deviceAnswer)
}

func deviceCodeKey(r *http.Request) string { return "device-code:" + addrKey(r) }

// deviceCodeChecked runs fn for a user code unless this address is locked
// out, and counts an unknown code against it. It reports whether fn found
// the code; otherwise the response is written.
func (h *Handler) deviceCodeChecked(w http.ResponseWriter, r *http.Request, fn func() error) bool {
	if h.throttled(w, r, deviceCodeKey(r)) {
		return false
	}
	err := fn()
	if errors.Is(err, oidc.ErrNoDevice) {
		h.countFailure(r, map[string]throttle.Limit{deviceCodeKey(r): DeviceCodeEntry})
		web.Error(w, http.StatusNotFound, errDeviceCode,
			"That code isn't valid. Check it against the code on your device; if it has expired, start again there.")
		return false
	}
	if err != nil {
		h.internal(w, r, err)
		return false
	}
	return true
}

type deviceCodeRequest struct {
	Code string `json:"code"`
}

type deviceResponse struct {
	Application string   `json:"application"`
	Scopes      []string `json:"scopes"`
	UserCode    string   `json:"user_code"`
}

// deviceRequest describes the device authorization a user code names, so
// the person sees which application they are letting in.
func (h *Handler) deviceRequest(w http.ResponseWriter, r *http.Request) {
	var req deviceCodeRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	if _, ok := h.signedIn(w, r); !ok {
		return
	}
	var dr oidc.DeviceRequest
	if !h.deviceCodeChecked(w, r, func() (err error) {
		dr, err = h.devices.DeviceRequest(r.Context(), req.Code)
		return err
	}) {
		return
	}
	web.WriteJSON(w, http.StatusOK, deviceResponse{Application: dr.Application, Scopes: dr.Scopes, UserCode: dr.UserCode})
}

type deviceAnswerRequest struct {
	Code    string `json:"code"`
	Approve bool   `json:"approve"`
}

type deviceAnswerResponse struct {
	// Outcome is approved, denied, or step_up: sign in again (at ACR, when
	// set) and answer again.
	Outcome string `json:"outcome"`
	ACR     string `json:"acr,omitempty"`
}

// deviceAnswer records the person's answer. Approving runs the access policy,
// which may need a step-up first or refuse.
func (h *Handler) deviceAnswer(w http.ResponseWriter, r *http.Request) {
	var req deviceAnswerRequest
	if !web.DecodeJSON(w, r, &req) {
		return
	}
	s, ok := h.signedIn(w, r)
	if !ok {
		return
	}
	c := web.ClientFrom(r.Context())
	actor := audit.Actor{Type: audit.ActorUser, ID: &s.UserID, SourceAddr: addr(c), UserAgent: c.UserAgent}
	var out oidc.DeviceOutcome
	if !h.deviceCodeChecked(w, r, func() (err error) {
		out, err = h.devices.AnswerDevice(r.Context(), req.Code, s, req.Approve, actor)
		return err
	}) {
		return
	}
	switch {
	case out.Refusal != "":
		web.Error(w, http.StatusForbidden, errDenied, out.Refusal)
	case out.StepUp != nil:
		web.WriteJSON(w, http.StatusOK, deviceAnswerResponse{Outcome: deviceStepUp, ACR: string(out.StepUp.Assurance)})
	case req.Approve:
		web.WriteJSON(w, http.StatusOK, deviceAnswerResponse{Outcome: deviceApproved})
	default:
		web.WriteJSON(w, http.StatusOK, deviceAnswerResponse{Outcome: deviceDenied})
	}
}
