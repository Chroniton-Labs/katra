package login

import (
	"bytes"
	"io/fs"
	"net/http"
	"strings"

	"github.com/chroniton-labs/katra/internal/web"
)

// noncePlaceholder is what the login app's build writes where each
// response's Content-Security-Policy nonce goes (web/vite.config.ts).
const noncePlaceholder = "KATRA_CSP_NONCE"

// Pages serves the login app: its index page for every page path under
// /login/ (the app routes in the browser) and its hashed assets.
type Pages struct {
	index  []byte
	assets http.Handler
}

// NewPages serves the built app in dist (webui.Dist()). If the app was not
// built, every page says so.
func NewPages(dist fs.FS) *Pages {
	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		index = []byte(`<!doctype html><meta charset="utf-8"><title>Katra</title>` +
			`<p>Katra's sign-in pages were not built into this binary. Build them with <code>task web</code>, then rebuild katra.</p>`)
	}
	return &Pages{index: index, assets: http.StripPrefix("/login/", http.FileServerFS(dist))}
}

// Register mounts the pages.
func (p *Pages) Register(mux interface{ Handle(string, http.Handler) }) {
	mux.Handle("GET /login/assets/", http.HandlerFunc(p.serveAsset))
	mux.Handle("GET /login/", http.HandlerFunc(p.serveIndex))
	// Unknown API paths get a JSON 404, not the app's page.
	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		web.Error(w, http.StatusNotFound, "not_found", "No such API endpoint.")
	})
	mux.Handle("GET /login/api/", notFound)
	mux.Handle("POST /login/api/", notFound)
	mux.Handle("GET /{$}", http.RedirectHandler("/login/", http.StatusFound))
}

func (p *Pages) serveAsset(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/") {
		http.NotFound(w, r)
		return
	}
	// Asset names carry a content hash, so they never change.
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	p.assets.ServeHTTP(w, r)
}

func (p *Pages) serveIndex(w http.ResponseWriter, r *http.Request) {
	nonce := web.ClientFrom(r.Context()).Nonce
	h := w.Header()
	h.Set("Content-Security-Policy", web.HTMLPolicy(nonce))
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(bytes.ReplaceAll(p.index, []byte(noncePlaceholder), []byte(nonce)))
}
