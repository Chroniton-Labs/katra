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

// pooled is one key of the pool, generated in the background.
type pooled struct {
	done chan struct{}
	key  crypto.Signer
	err  error
}

var (
	mu   sync.Mutex
	pool = map[signing.Algorithm][]*pooled{}
)

// The first Rotate needs two keys of each algorithm (active and next). They
// are generated in parallel as soon as the test binary starts, while the first
// test is still creating its database, so no test waits for RSA-3072 key
// generation unless it uses more keys than that.
func init() {
	mu.Lock()
	defer mu.Unlock()
	for _, alg := range signing.Algorithms {
		fill(alg, 2)
	}
}

// fill starts generating alg's keys until the pool holds n of them. The
// caller holds mu.
func fill(alg signing.Algorithm, n int) {
	for len(pool[alg]) < n {
		p := &pooled{done: make(chan struct{})}
		pool[alg] = append(pool[alg], p)
		go func() {
			defer close(p.done)
			p.key, p.err = signing.Generate(alg)
		}()
	}
}

// Generator returns a key generator for one signing.Keys. It hands out an
// algorithm's keys in order from a pool shared by the whole test binary,
// generating only when the pool runs short: every key one Keys gets is
// different, as rotation needs, while separate tests reuse the same keys. Two
// Keys sharing a database would get the same keys, so tests of that use
// signing.New.
func Generator() signing.Generator {
	used := map[signing.Algorithm]int{} // under mu
	return func(alg signing.Algorithm) (crypto.Signer, error) {
		mu.Lock()
		i := used[alg]
		used[alg] = i + 1
		fill(alg, i+1)
		p := pool[alg][i]
		mu.Unlock()
		<-p.done
		return p.key, p.err
	}
}

// New is signing.New with Generator and a discarding logger.
func New(st *store.Store, ring *kek.Ring) *signing.Keys {
	return signing.NewWith(st, ring, storetest.Quiet, Generator())
}
