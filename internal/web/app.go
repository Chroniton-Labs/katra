package web

import (
	"bytes"
	"context"
	"io/fs"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// noncePlaceholder is what the web apps' builds write where each response's
// Content-Security-Policy nonce goes (web/vite.config.ts).
const noncePlaceholder = "KATRA_CSP_NONCE"

// App serves one of Katra's built single-page apps under a path prefix: its
// hashed assets, and its index page for every other page path under the
// prefix (the app routes in the browser), with HTMLPolicy and a fresh nonce.
type App struct {
	prefix string
	index  []byte
	assets http.Handler
	brand  Brander
	// last is the branding last read, for when it can't be.
	last atomic.Pointer[Branding]
}

// brandingTimeout bounds how long a page waits to learn how it looks.
const brandingTimeout = 500 * time.Millisecond

// Brand has the app's pages carry what brand reads for each of them.
func (a *App) Brand(brand Brander) { a.brand = brand }

// NewApp serves the app built into dist (index.html and assets/) under
// prefix, which starts and ends with "/". If the app was not built, every
// page shows notBuilt, an HTML fragment.
func NewApp(prefix string, dist fs.FS, notBuilt string) *App {
	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		index = []byte(`<!doctype html><meta charset="utf-8"><title>Katra</title>` + notBuilt)
	}
	return &App{prefix: prefix, index: index, assets: http.StripPrefix(prefix, http.FileServerFS(dist))}
}

// Register mounts the app.
func (a *App) Register(mux interface{ Handle(string, http.Handler) }) {
	mux.Handle("GET "+a.prefix+"assets/", http.HandlerFunc(a.serveAsset))
	mux.Handle("GET "+a.prefix, http.HandlerFunc(a.serveIndex))
}

func (a *App) serveAsset(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/") {
		http.NotFound(w, r)
		return
	}
	// Asset names carry a content hash, so they never change.
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	a.assets.ServeHTTP(w, r)
}

func (a *App) serveIndex(w http.ResponseWriter, r *http.Request) {
	nonce := ClientFrom(r.Context()).Nonce
	h := w.Header()
	h.Set("Content-Security-Policy", HTMLPolicy(nonce))
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	page := bytes.ReplaceAll(a.index, []byte(noncePlaceholder), []byte(nonce))
	if a.brand != nil {
		// Signing in must not depend on how the page looks.
		ctx, cancel := context.WithTimeout(r.Context(), brandingTimeout)
		b, err := a.brand(ctx)
		cancel()
		if err == nil {
			a.last.Store(&b)
		}
		if last := a.last.Load(); last != nil {
			page = bytes.Replace(page, []byte(brandingPlaceholder), []byte(last.head(nonce)), 1)
		}
	}
	_, _ = w.Write(page)
}
