// Package pqtls holds Katra's TLS policy: TLS 1.3, with post-quantum key
// exchange required by default (DESIGN.md section 14).
//
// Key exchange is where "harvest now, decrypt later" is stopped, so it is the
// one part of TLS Katra can and does make post-quantum today. Certificates
// stay classical until the Web PKI moves.
package pqtls

import (
	"crypto/tls"
	"fmt"
	"slices"
)

// PostQuantumGroups are the key exchange groups Katra accepts when post-quantum
// key exchange is required, in order of preference. The hybrids combine ML-KEM
// with a classical group, so they are no weaker than the classical group alone.
var PostQuantumGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
}

// IsPostQuantum reports whether a negotiated key exchange group is post-quantum.
func IsPostQuantum(id tls.CurveID) bool {
	return slices.Contains(PostQuantumGroups, id)
}

// NamesPostQuantum reports whether name, a group as store.KeyExchange or a
// readiness check shows it, is post-quantum.
func NamesPostQuantum(name string) bool {
	return slices.ContainsFunc(PostQuantumGroups, func(id tls.CurveID) bool { return id.String() == name })
}

// Apply sets Katra's policy on cfg: TLS 1.3 at minimum and, if
// requirePostQuantum is set, only post-quantum key exchange groups. A peer
// that offers none of them fails the handshake.
//
// Without requirePostQuantum, Go's defaults apply; they already prefer
// X25519MLKEM768 and fall back to classical groups.
func Apply(cfg *tls.Config, requirePostQuantum bool) {
	cfg.MinVersion = tls.VersionTLS13
	if requirePostQuantum {
		cfg.CurvePreferences = slices.Clone(PostQuantumGroups)
	}
}

// Check returns an error if a connection's negotiated group is not post-quantum
// and post-quantum key exchange is required. It is the belt to Apply's braces:
// it catches a TLS stack or configuration path that ignored the preferences.
func Check(state tls.ConnectionState, requirePostQuantum bool) error {
	if state.Version < tls.VersionTLS13 {
		return fmt.Errorf("negotiated %s, Katra requires TLS 1.3", tls.VersionName(state.Version))
	}
	if requirePostQuantum && !IsPostQuantum(state.CurveID) {
		return fmt.Errorf("negotiated key exchange %s is not post-quantum", state.CurveID)
	}
	return nil
}
