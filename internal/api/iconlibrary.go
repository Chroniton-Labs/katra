package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/iconlibrary"
)

// IconLibrary is where launcher icons are found: iconlibrary.Library.
type IconLibrary interface {
	Search(ctx context.Context, q string) (found []iconlibrary.Icon, more bool, err error)
	Image(ctx context.Context, reference string) (contentType string, data []byte, err error)
}

var errLibraryOff = &problem{http.StatusConflict, "icon-library-off", "Conflict",
	"The icon library is turned off in Katra's configuration (icons.library).", nil}

// libraryError is err as the API answers it.
func libraryError(err error) error {
	if errors.Is(err, iconlibrary.ErrUnavailable) {
		return &problem{http.StatusServiceUnavailable, "icon-library-unavailable", "Service unavailable",
			"The icon library could not be reached, or that icon could not be used. Try again later, or upload an image.", nil}
	}
	return err
}

// libraryImage is the image of an icon chosen from the library.
func (s *Server) libraryImage(ctx context.Context, reference string) (string, []byte, error) {
	if s.library == nil {
		return "", nil, errLibraryOff
	}
	ct, data, err := s.library.Image(ctx, reference)
	if errors.Is(err, iconlibrary.ErrUnknown) {
		return "", nil, &directory.InvalidError{Field: "library", Reason: "the icon library has no such icon"}
	}
	return ct, data, libraryError(err)
}

// SearchIconLibrary is GET /icon-library.
func (s *Server) SearchIconLibrary(w http.ResponseWriter, r *http.Request, p apigen.SearchIconLibraryParams) {
	if _, ok := s.allow(w, r, appWriters); !ok {
		return
	}
	if s.library == nil {
		s.fail(w, r, errLibraryOff)
		return
	}
	found, more, err := s.library.Search(r.Context(), p.Q)
	if err != nil {
		s.fail(w, r, libraryError(err))
		return
	}
	out := apigen.LibraryIconList{Icons: make([]apigen.LibraryIcon, len(found)), More: more}
	for i, f := range found {
		out.Icons[i] = apigen.LibraryIcon{Reference: f.Reference, Name: f.Name}
	}
	writeJSON(w, http.StatusOK, out)
}

// GetLibraryIconImage is GET /icon-library/{reference}/image: only those who
// may choose an icon see it from here, since showing it may fetch it.
func (s *Server) GetLibraryIconImage(w http.ResponseWriter, r *http.Request, reference string) {
	if _, ok := s.allow(w, r, appWriters); !ok {
		return
	}
	ct, data, err := s.libraryImage(r.Context(), reference)
	if inv := (*directory.InvalidError)(nil); errors.As(err, &inv) {
		err = problemNotFound("The icon library has no such icon.")
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = w.Write(data)
}
