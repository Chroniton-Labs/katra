// Package console serves the console (DESIGN.md section 11), the web app
// under /console/ for every member of an installation. It is an OIDC client
// of Katra like any other, the built-in katra-console application, and uses
// only the management API; this package only serves its pages.
package console

import (
	"io/fs"
	"net/http"

	"github.com/chroniton-labs/katra/internal/web"
)

// Pages serves the console's pages, or nothing at all when it is turned off.
type Pages struct {
	app     *web.App
	enabled bool
}

// NewPages serves the built console in dist (webui.Console()) when enabled
// (console.enabled). If it was not built, every page says so.
func NewPages(dist fs.FS, enabled bool) *Pages {
	return &Pages{
		app: web.NewApp("/console/", dist,
			`<p>Katra's console was not built into this binary. Build it with <code>task web</code>, then rebuild katra.</p>`),
		enabled: enabled,
	}
}

// Brand has the pages carry what brand reads.
func (p *Pages) Brand(brand web.Brander) *Pages {
	p.app.Brand(brand)
	return p
}

// Register mounts the pages. Turned off, the console has none: every path
// under /console/ is not found, as the application itself is refused.
func (p *Pages) Register(mux interface{ Handle(string, http.Handler) }) {
	if p.enabled {
		p.app.Register(mux)
	}
}
