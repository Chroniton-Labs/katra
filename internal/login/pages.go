package login

import (
	"io/fs"
	"net/http"

	"github.com/chroniton-labs/katra/internal/web"
)

// Pages serves the login app under /login/ (web.App), keeps unknown login
// API paths from getting its page, and sends Katra's root there.
type Pages struct {
	app *web.App
}

// NewPages serves the built app in dist (webui.Login()). If the app was not
// built, every page says so.
func NewPages(dist fs.FS) *Pages {
	return &Pages{app: web.NewApp("/login/", dist,
		`<p>Katra's sign-in pages were not built into this binary. Build them with <code>task web</code>, then rebuild katra.</p>`)}
}

// Brand has the pages carry what brand reads.
func (p *Pages) Brand(brand web.Brander) *Pages {
	p.app.Brand(brand)
	return p
}

// Register mounts the pages.
func (p *Pages) Register(mux interface{ Handle(string, http.Handler) }) {
	p.app.Register(mux)
	// Unknown API paths get a JSON 404, not the app's page.
	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		web.Error(w, http.StatusNotFound, "not_found", "No such API endpoint.")
	})
	mux.Handle("GET /login/api/", notFound)
	mux.Handle("POST /login/api/", notFound)
	mux.Handle("GET /{$}", http.RedirectHandler("/login/", http.StatusFound))
}
