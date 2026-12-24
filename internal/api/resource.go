package api

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
)

// resource is the CRUD every versioned resource shares (groups, service
// accounts, applications, access policies). F is its writable fields on the
// wire, S the directory's spec, D the directory's resource.
type resource[F, S, D any] struct {
	path    string   // under BasePath, e.g. "/groups/"
	writers []string // roles that may change it

	// guard, if set, names stricter roles needed to change or delete one.
	guard func(ctx context.Context, id uuid.UUID) ([]string, error)
	// changeGuard, if set, names stricter roles a particular change, from
	// cur to next, takes; nil when it takes none.
	changeGuard func(cur, next S) []string
	// adjustPatch, if set, amends a merge patch, given what it applies to,
	// before it is applied.
	adjustPatch func(cur S, patch map[string]any)

	get    func(ctx context.Context, id uuid.UUID) (D, error)
	byName func(ctx context.Context, name string) (D, error)
	list   func(ctx context.Context, p directory.Page) ([]D, error)
	// summarize, for lists that offer ?summary, is what each of ids shows as summary.
	summarize func(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]any, error)
	create    func(ctx context.Context, a audit.Actor, spec S) (D, error)
	update    func(ctx context.Context, a audit.Actor, id uuid.UUID, version int64, spec S) (D, error)
	delete    func(ctx context.Context, a audit.Actor, id uuid.UUID, version int64) error
	// setIcon and removeIcon, for applications and links, change the
	// launcher icon of the resource at version.
	setIcon    func(ctx context.Context, a audit.Actor, id uuid.UUID, version int64, up directory.IconUpload) (D, error)
	removeIcon func(ctx context.Context, a audit.Actor, id uuid.UUID, version int64) (D, error)

	id      func(D) uuid.UUID
	version func(D) int64
	spec    func(D) S

	toFields   func(S) F
	fromFields func(F) (S, error)
	render     func(D) any // the wire resource
}

// listOut is every list response (GroupList, ApplicationList and so on).
type listOut struct {
	Items         []any   `json:"items"`
	NextPageToken *string `json:"next_page_token,omitempty"`
}

func (rs *resource[F, S, D]) send(w http.ResponseWriter, status int, d D) {
	w.Header().Set("ETag", etag(rs.version(d)))
	writeJSON(w, status, rs.render(d))
}

func (rs *resource[F, S, D]) doList(s *Server, w http.ResponseWriter, r *http.Request,
	size *int, token *string, name, q *string, summary *bool) {
	if name != nil && q != nil {
		s.fail(w, r, &directory.InvalidError{Field: "q", Reason: "not together with name"})
		return
	}
	if q != nil && (!utf8.ValidString(*q) || strings.ContainsRune(*q, 0)) {
		// PostgreSQL holds no such text.
		s.fail(w, r, &directory.InvalidError{Field: "q", Reason: "not valid UTF-8 text"})
		return
	}
	if q != nil && utf8.RuneCountInString(*q) > 200 {
		s.fail(w, r, &directory.InvalidError{Field: "q", Reason: "at most 200 characters"})
		return
	}
	var items []D
	var next *string
	if name != nil {
		d, err := rs.byName(r.Context(), *name)
		switch {
		case err == nil:
			items = []D{d}
		case !errors.Is(err, directory.ErrNotFound):
			s.fail(w, r, err)
			return
		}
	} else {
		p, err := page(size, token)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		p.Q = q
		if items, err = rs.list(r.Context(), p); err != nil {
			s.fail(w, r, err)
			return
		}
		if len(items) > 0 {
			next = nextToken(p, len(items), rs.id(items[len(items)-1]))
		}
	}
	out := make([]any, len(items))
	for i, d := range items {
		out[i] = rs.render(d)
	}
	if deref(summary) && len(items) > 0 {
		ids := make([]uuid.UUID, len(items))
		for i, d := range items {
			ids[i] = rs.id(d)
		}
		found, err := rs.summarize(r.Context(), ids)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for i, id := range ids {
			// None for one deleted since the list was read.
			if sum, ok := found[id]; ok {
				out[i] = compose[map[string]any](out[i], map[string]any{"summary": sum})
			}
		}
	}
	writeJSON(w, http.StatusOK, listOut{Items: out, NextPageToken: next})
}

func (rs *resource[F, S, D]) doGet(s *Server, w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	d, err := rs.get(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rs.send(w, http.StatusOK, d)
}

func (rs *resource[F, S, D]) doCreate(s *Server, w http.ResponseWriter, r *http.Request) {
	c, ok := s.allow(w, r, rs.writers)
	if !ok {
		return
	}
	var f F
	if err := decode(w, r, mediaJSON, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	spec, err := rs.fromFields(f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := rs.create(r.Context(), c.actor, spec)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", BasePath+rs.path+rs.id(d).String())
	rs.send(w, http.StatusCreated, d)
}

// authorize checks the caller may change resource id.
func (rs *resource[F, S, D]) authorize(s *Server, w http.ResponseWriter, r *http.Request, id uuid.UUID) (caller, bool) {
	c, ok := s.allow(w, r, rs.writers)
	if !ok || rs.guard == nil {
		return c, ok
	}
	roles, err := rs.guard(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return c, false
	}
	if roles != nil {
		return s.allow(w, r, roles)
	}
	return c, true
}

// target reads the resource a change is about and checks If-Match against it.
func (rs *resource[F, S, D]) target(s *Server, w http.ResponseWriter, r *http.Request, id uuid.UUID, match string) (D, bool) {
	d, err := rs.get(r.Context(), id)
	if err == nil {
		var version int64
		var star bool
		version, star, err = ifMatch(match)
		if err == nil && !star && version != rs.version(d) {
			err = directory.ErrVersionMismatch
		}
	}
	if err != nil {
		s.fail(w, r, err)
		return d, false
	}
	return d, true
}

func (rs *resource[F, S, D]) doReplace(s *Server, w http.ResponseWriter, r *http.Request, id uuid.UUID, match string) {
	c, ok := rs.authorize(s, w, r, id)
	if !ok {
		return
	}
	var f F
	if err := decode(w, r, mediaJSON, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	cur, ok := rs.target(s, w, r, id, match)
	if !ok {
		return
	}
	rs.save(s, w, r, c, id, cur, f)
}

func (rs *resource[F, S, D]) doPatch(s *Server, w http.ResponseWriter, r *http.Request, id uuid.UUID, match string) {
	c, ok := rs.authorize(s, w, r, id)
	if !ok {
		return
	}
	var patch map[string]any
	if err := decode(w, r, mediaMergePatch, &patch); err != nil {
		s.fail(w, r, err)
		return
	}
	cur, ok := rs.target(s, w, r, id, match)
	if !ok {
		return
	}
	if rs.adjustPatch != nil {
		rs.adjustPatch(rs.spec(cur), patch)
	}
	var f F
	if err := patched(rs.toFields(rs.spec(cur)), patch, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	rs.save(s, w, r, c, id, cur, f)
}

// save writes new fields, but only over the version of cur the caller saw.
func (rs *resource[F, S, D]) save(s *Server, w http.ResponseWriter, r *http.Request, c caller, id uuid.UUID, cur D, f F) {
	spec, err := rs.fromFields(f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rs.changeGuard != nil {
		if roles := rs.changeGuard(rs.spec(cur), spec); roles != nil {
			if _, ok := s.allow(w, r, roles); !ok {
				return
			}
		}
	}
	d, err := rs.update(r.Context(), c.actor, id, rs.version(cur), spec)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rs.send(w, http.StatusOK, d)
}

// doSetIcon is PUT …/{id}/icon: the body is the image, PNG or WebP, or
// names one of the icon library's. A write
// of the resource itself, authorized, versioned and answered as one.
func (rs *resource[F, S, D]) doSetIcon(s *Server, w http.ResponseWriter, r *http.Request, id uuid.UUID, match string) {
	c, ok := rs.authorize(s, w, r, id)
	if !ok {
		return
	}
	up, err := iconBody(w, r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cur, ok := rs.target(s, w, r, id, match)
	if !ok {
		return
	}
	if up.Library != "" {
		if up.ContentType, up.Data, err = s.libraryImage(r.Context(), up.Library); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	d, err := rs.setIcon(r.Context(), c.actor, id, rs.version(cur), up)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rs.send(w, http.StatusOK, d)
}

// iconBody reads an icon: an image sent as itself, or {"library":
// "<reference>"}, whose image is yet to be read.
func iconBody(w http.ResponseWriter, r *http.Request) (directory.IconUpload, error) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == mediaJSON {
		var body apigen.LibraryIconChoice
		if err := decode(w, r, mediaJSON, &body); err != nil {
			return directory.IconUpload{}, err
		}
		if body.Library == "" {
			return directory.IconUpload{}, &directory.InvalidError{Field: "library", Reason: "required"}
		}
		return directory.IconUpload{Library: body.Library}, nil
	}
	mt, data, err := imageBody(w, r)
	return directory.IconUpload{ContentType: mt, Data: data}, err
}

// imageBody reads an image sent as itself, never empty: its type and bytes,
// which directory.CheckIcon has yet to look at.
func imageBody(w http.ResponseWriter, r *http.Request) (string, []byte, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != directory.IconPNG && mt != directory.IconWebP {
		return "", nil, &problem{http.StatusUnsupportedMediaType, "unsupported-media-type", "Unsupported media type",
			"The body must be an image/png or image/webp image.", nil}
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, directory.MaxIconBytes))
	return mt, data, err
}

// doRemoveIcon is DELETE …/{id}/icon: a change to the resource, answered
// with it as it now is.
func (rs *resource[F, S, D]) doRemoveIcon(s *Server, w http.ResponseWriter, r *http.Request, id uuid.UUID, match string) {
	c, ok := rs.authorize(s, w, r, id)
	if !ok {
		return
	}
	cur, ok := rs.target(s, w, r, id, match)
	if !ok {
		return
	}
	d, err := rs.removeIcon(r.Context(), c.actor, id, rs.version(cur))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rs.send(w, http.StatusOK, d)
}

func (rs *resource[F, S, D]) doDelete(s *Server, w http.ResponseWriter, r *http.Request, id uuid.UUID, match string) {
	c, ok := rs.authorize(s, w, r, id)
	if !ok {
		return
	}
	cur, ok := rs.target(s, w, r, id, match)
	if !ok {
		return
	}
	if err := rs.delete(r.Context(), c.actor, id, rs.version(cur)); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
