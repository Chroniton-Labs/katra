// Package webui holds Katra's built web apps (web/dist), embedded in the
// katra binary: the login app and the console. Build them with `task web`
// before `go build`; without them katra still runs, and their pages say the
// UI was not built.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Login is the built login app: index.html and assets/.
func Login() fs.FS { return app("login") }

// Console is the built console: index.html and assets/.
func Console() fs.FS { return app("console") }

func app(name string) fs.FS {
	sub, err := fs.Sub(dist, "dist/"+name)
	if err != nil {
		panic(err)
	}
	return sub
}
