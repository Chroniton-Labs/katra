package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// MaxBody caps request bodies Katra decodes. WebAuthn responses are the
// largest thing it accepts, and even with ML-DSA keys they are a few KB.
const MaxBody = 64 << 10

// ErrorBody is every error response: a machine-readable type and a sentence
// a person can read (DESIGN.md principle 6).
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the inside of ErrorBody.
type ErrorDetail struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// WriteJSON writes v with status. Responses that carry secrets or session
// state must never be cached.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	WriteJSONBody(w, status, v)
}

// WriteJSONBody writes v with status and leaves the headers as the caller set
// them, for public documents that may be cached.
func WriteJSONBody(w http.ResponseWriter, status int, v any) {
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Error writes an ErrorBody.
func Error(w http.ResponseWriter, status int, typ, message string) {
	WriteJSON(w, status, ErrorBody{Error: ErrorDetail{Type: typ, Message: message}})
}

// DecodeJSON reads a JSON request body into v: at most MaxBody bytes, one
// value, no unknown fields. On failure it has already written a 400.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("more than one JSON value")
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			Error(w, http.StatusRequestEntityTooLarge, "too_large", "The request is too large.")
		} else {
			Error(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("The request could not be read: %v", err))
		}
		return false
	}
	return true
}
