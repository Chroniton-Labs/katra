// Package version reports which build of Katra is running.
package version

import "runtime/debug"

// Version is set at build time with
// -ldflags "-X github.com/chroniton-labs/katra/internal/version.Version=...".
var Version = "dev"

// Commit returns the VCS revision the binary was built from, if known.
func Commit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}
