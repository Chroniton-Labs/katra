// Package signingtest gives tests signing keys without generating new ones
// for every test: RSA-3072 key generation dominates an integration test's run
// time, more so under the race detector.
package signingtest

import (
	"crypto"
	"sync"

	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

var (
	mu   sync.Mutex
	pool = map[signing.Algorithm][]crypto.Signer{}
)

// Generator returns a key generator for one signing.Keys. It hands out an
// algorithm's keys in order from a pool shared by the whole test binary,
// generating only when the pool runs short: every key one Keys gets is
// different, as rotation needs, while separate tests reuse the same keys.
// Two Keys sharing a database would get the same keys, so tests of that use
// signing.New.
func Generator() signing.Generator {
	used := map[signing.Algorithm]int{} // under mu
	return func(alg signing.Algorithm) (crypto.Signer, error) {
		mu.Lock()
		defer mu.Unlock()
		i := used[alg]
		for len(pool[alg]) <= i {
			k, err := signing.Generate(alg)
			if err != nil {
				return nil, err
			}
			pool[alg] = append(pool[alg], k)
		}
		used[alg] = i + 1
		return pool[alg][i], nil
	}
}

// New is signing.New with Generator and a discarding logger.
func New(st *store.Store, ring *kek.Ring) *signing.Keys {
	return signing.NewWith(st, ring, storetest.Quiet, Generator())
}
