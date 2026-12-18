// Package webui holds the built login app (web/dist), embedded in the katra
// binary. Build it with `task web` before `go build`; without it katra still
// runs, and its pages say the UI was not built.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist is the built app: index.html and assets/.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err)
	}
	return sub
}
