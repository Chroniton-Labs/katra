package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

// maxBody caps request bodies. An application with every list at its limit
// is the largest thing the API accepts.
const maxBody = 256 << 10

// Media types.
const (
	mediaJSON       = "application/json"
	mediaMergePatch = "application/merge-patch+json"
	mediaProblem    = "application/problem+json"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", mediaJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// problem is an RFC 9457 error response.
type problem struct {
	status int
	slug   string
	title  string
	detail string
	fields []apigen.FieldError
}

func (p *problem) Error() string { return p.slug + ": " + p.detail }

func problemNotFound(detail string) *problem {
	return &problem{http.StatusNotFound, "not-found", "Not found", detail, nil}
}

func problemUnauthorized(detail string) *problem {
	return &problem{http.StatusUnauthorized, "unauthorized", "Unauthorized", detail, nil}
}

func problemForbidden(detail string) *problem {
	return &problem{http.StatusForbidden, "forbidden", "Forbidden", detail, nil}
}

func problemBadRequest(detail string) *problem {
	return &problem{http.StatusBadRequest, "bad-request", "Bad request", detail, nil}
}

func problemInvalid(field, reason string) *problem {
	return &problem{http.StatusUnprocessableEntity, "invalid", "Invalid", "The request breaks a rule: see errors.",
		[]apigen.FieldError{{Field: field, Reason: reason}}}
}

// writeStepUp answers with the problem asking a person to sign in again
// before a write. It carries the parameters to authorize with: max_age, and
// acr_values unless any level will do (anyLevel: a change to the account
// of a person who holds no passkey).
func writeStepUp(w http.ResponseWriter, r *http.Request, anyLevel bool) {
	detail := fmt.Sprintf("Changes need a passkey sign-in within the last %d minutes: authorize again with acr_values and max_age.",
		int(StepUpMaxAge/time.Minute))
	if anyLevel {
		detail = fmt.Sprintf("Changes to your account need a sign-in within the last %d minutes: authorize again with max_age.",
			int(StepUpMaxAge/time.Minute))
	}
	out := problemOut(r, &problem{http.StatusForbidden, "step-up-required", "Step-up required", detail, nil})
	out.MaxAge = ptr(int(StepUpMaxAge / time.Second))
	if !anyLevel {
		out.AcrValues = ptr(StepUpLevel.ACR())
	}
	sendProblem(w, out)
}

func writeProblem(w http.ResponseWriter, r *http.Request, p *problem) {
	sendProblem(w, problemOut(r, p))
}

func problemOut(r *http.Request, p *problem) apigen.Problem {
	out := apigen.Problem{Type: "urn:katra:problem:" + p.slug, Title: p.title, Status: p.status}
	if p.detail != "" {
		out.Detail = &p.detail
	}
	if len(p.fields) > 0 {
		out.Errors = &p.fields
	}
	instance := r.URL.Path
	out.Instance = &instance
	return out
}

func sendProblem(w http.ResponseWriter, out apigen.Problem) {
	w.Header().Set("Content-Type", mediaProblem)
	w.WriteHeader(out.Status)
	_ = json.NewEncoder(w).Encode(out)
}

// apiFields renames directory fields that the API spells differently.
var apiFields = map[string]string{"expiry": "expire_time", "public_jwk": "jwk"}

// fail answers with the problem err stands for.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var p *problem
	var inv *directory.InvalidError
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &p):
	case errors.As(err, &inv):
		field := inv.Field
		if f, ok := apiFields[field]; ok {
			field = f
		}
		p = problemInvalid(field, inv.Reason)
	case errors.Is(err, directory.ErrNotFound):
		p = problemNotFound("The resource does not exist.")
	case errors.Is(err, directory.ErrVersionMismatch):
		p = &problem{http.StatusPreconditionFailed, "version-mismatch", "Precondition failed",
			"The resource has changed since it was read: read it again and retry.", nil}
	case errors.Is(err, directory.ErrNameTaken):
		p = &problem{http.StatusConflict, "name-taken", "Conflict", "Another resource of this kind has that name.", nil}
	case errors.Is(err, directory.ErrEmailTaken):
		p = &problem{http.StatusConflict, "email-taken", "Conflict", "Another person has that email address.", nil}
	case errors.Is(err, directory.ErrReserved):
		p = &problem{status: http.StatusConflict, slug: "reserved", title: "Conflict",
			detail: "The resource is built into Katra and cannot be changed or deleted."}
	case errors.Is(err, directory.ErrInUse):
		p = &problem{http.StatusConflict, "in-use", "Conflict", "Something still refers to the resource: remove the reference first.", nil}
	case errors.Is(err, directory.ErrPinLimit):
		p = &problem{http.StatusConflict, "pin-limit", "Too many pins",
			fmt.Sprintf("At most %d apps can be pinned.", directory.MaxPins), nil}
	case errors.Is(err, directory.ErrLastOwner):
		p = &problem{http.StatusConflict, "last-owner", "Conflict",
			"This is the last active owner: make someone else an owner first.", nil}
	case errors.Is(err, directory.ErrAlreadyGranted):
		p = &problem{http.StatusConflict, "already-granted", "Conflict", "The subject already holds this role.", nil}
	case errors.Is(err, directory.ErrGroupCycle):
		p = &problem{http.StatusConflict, "group-cycle", "Conflict",
			"A group cannot contain itself, directly or through another group.", nil}
	case errors.Is(err, directory.ErrLastSignInMethod):
		p = &problem{http.StatusConflict, "last-sign-in-method", "Conflict",
			"This is the only way left to sign in: add another passkey first.", nil}
	case errors.As(err, &tooBig):
		p = &problem{http.StatusRequestEntityTooLarge, "too-large", "Content too large",
			fmt.Sprintf("The request body is over %d bytes.", maxBody), nil}
	default:
		s.log.ErrorContext(r.Context(), "api request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		p = &problem{http.StatusInternalServerError, "internal", "Internal error", "Something went wrong; it has been logged.", nil}
	}
	writeProblem(w, r, p)
}

// paramError answers for parameters the generated router could not parse.
func (s *Server) paramError(w http.ResponseWriter, r *http.Request, err error) {
	var missing *apigen.RequiredHeaderError
	var empty *apigen.InvalidParamFormatError
	if errors.As(err, &missing) && strings.EqualFold(missing.ParamName, "If-Match") ||
		errors.As(err, &empty) && strings.EqualFold(empty.ParamName, "If-Match") && r.Header.Get("If-Match") == "" {
		writeProblem(w, r, errNoIfMatch)
		return
	}
	writeProblem(w, r, problemBadRequest(err.Error()))
}

// decode reads a request body of media type want into v: one JSON value, no
// unknown fields.
func decode(w http.ResponseWriter, r *http.Request, want string, v any) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != want {
		return &problem{http.StatusUnsupportedMediaType, "unsupported-media-type", "Unsupported media type",
			"The body must be " + want + ".", nil}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return err
	}
	return strictJSON(body, v)
}

func strictJSON(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("more than one JSON value")
	}
	if err != nil {
		return problemBadRequest("The body could not be read: " + err.Error())
	}
	return nil
}

var errNoIfMatch = &problem{http.StatusPreconditionRequired, "precondition-required", "Precondition required",
	"Send If-Match with the resource's etag (or *).", nil}

// ETags are the resource version, quoted: a strong validator.
func etag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

// ifMatch parses If-Match: a single strong ETag, or "*" (star).
func ifMatch(h string) (version int64, star bool, err error) {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0, false, errNoIfMatch
	}
	if h == "*" {
		return 0, true, nil
	}
	if strings.HasPrefix(h, "W/") {
		return 0, false, problemBadRequest("If-Match needs a strong ETag, not a weak one.")
	}
	n, err := strconv.ParseInt(strings.Trim(h, `"`), 10, 64)
	if err != nil || len(h) < 3 || h[0] != '"' || h[len(h)-1] != '"' {
		return 0, false, problemBadRequest(`If-Match must be one ETag, such as "3", or *.`)
	}
	return n, false, nil
}

// Paging.
const defaultPageSize = 100

func page(size *int, token *string) (directory.Page, error) {
	p := directory.Page{Limit: defaultPageSize}
	if size != nil {
		if *size < 1 || *size > directory.MaxPage {
			return p, problemBadRequest(fmt.Sprintf("page_size must be between 1 and %d.", directory.MaxPage))
		}
		p.Limit = *size
	}
	if token != nil && *token != "" {
		raw, err := base64.RawURLEncoding.DecodeString(*token)
		id, err2 := uuid.FromBytes(raw)
		if err != nil || err2 != nil {
			return p, problemBadRequest("page_token is not one this API issued.")
		}
		p.After = &id
	}
	return p, nil
}

// nextToken is the token for the page after one that ended at last, if the
// page was full: a full page may be the last, and then the next is empty.
func nextToken(p directory.Page, n int, last uuid.UUID) *string {
	if n < p.Limit {
		return nil
	}
	t := base64.RawURLEncoding.EncodeToString(last[:])
	return &t
}

// mergePatch applies an RFC 7386 JSON Merge Patch to target.
func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for k, v := range p {
		if v == nil {
			delete(t, k)
			continue
		}
		t[k] = mergePatch(t[k], v)
	}
	return t
}

// patched applies patch to current, a value of the resource's fields type,
// and decodes the result into out, so it obeys the same rules as a PUT.
func patched(current any, patch map[string]any, out any) error {
	raw, err := json.Marshal(current)
	if err != nil {
		return err
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	merged, err := json.Marshal(mergePatch(doc, patch))
	if err != nil {
		return err
	}
	return strictJSON(merged, out)
}

// compose builds a wire type from parts with matching JSON fields: the
// resource's fields, its metadata, and anything else it shows.
func compose[R any](parts ...any) R {
	var out R
	for _, p := range parts {
		raw, err := json.Marshal(p)
		if err != nil {
			panic(err) // only plain data is passed
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			panic(err)
		}
	}
	return out
}

func ptr[T any](v T) *T { return &v }

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// strs converts a list of a string type.
func strs[T ~string](p *[]T) []string {
	if p == nil {
		return nil
	}
	out := make([]string, len(*p))
	for i, v := range *p {
		out[i] = string(v)
	}
	return out
}

// typed converts to a list of a string type.
func typed[T ~string](in []string) *[]T {
	out := make([]T, len(in))
	for i, v := range in {
		out[i] = T(v)
	}
	return &out
}

func ids(p *[]uuid.UUID) []uuid.UUID {
	if p == nil {
		return nil
	}
	return *p
}

func idList(in []uuid.UUID) *[]uuid.UUID {
	if in == nil {
		in = []uuid.UUID{}
	}
	return &in
}

func subjectOut(m directory.Member) apigen.Subject {
	return apigen.Subject{Type: apigen.SubjectType(m.Kind), Id: m.ID}
}

func memberIn(s apigen.Subject) directory.Member {
	return directory.Member{Kind: string(s.Type), ID: s.Id}
}
