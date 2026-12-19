// Package signing holds the keys Katra signs tokens with (DESIGN.md sections 7
// and 14): one key set per algorithm, ML-DSA-65 for Katra's own clients and
// classical algorithms for third-party applications that cannot verify
// anything else.
//
// Each algorithm has an active key, which signs, and a next key, published in
// the JWKS from the moment it is made so relying parties already hold it when
// it takes over. Rotation promotes next to active and retires the old active
// key, which stays published until every token it signed has expired. Private
// keys are sealed under the KEK and never leave this package.
package signing

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // crypto.SHA256, for key thumbprints
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/jobs"
	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Algorithm is a JWS signature algorithm Katra signs with.
type Algorithm string

// The algorithms Katra keeps keys for.
const (
	MLDSA65 Algorithm = "ML-DSA-65" // FIPS 204, RFC 9964: post-quantum
	RS256   Algorithm = "RS256"     // RSA 3072: what nearly every OIDC library verifies
	ES256   Algorithm = "ES256"     // ECDSA P-256
	EdDSA   Algorithm = "EdDSA"     // Ed25519
)

// Algorithms lists every supported algorithm, post-quantum first.
var Algorithms = []Algorithm{MLDSA65, RS256, ES256, EdDSA}

// PostQuantum reports whether a is a post-quantum signature algorithm.
func (a Algorithm) PostQuantum() bool { return a == MLDSA65 }

// Valid reports whether Katra supports a.
func (a Algorithm) Valid() bool { return slices.Contains(Algorithms, a) }

// Rotation timing.
const (
	// RotateAfter is how long a key signs before it is replaced.
	RotateAfter = 90 * 24 * time.Hour
	// MinPublished is the least time a next key is in the JWKS before it signs,
	// so caches everywhere have picked it up. A new next key is made at every
	// rotation, so in practice it has been published for RotateAfter.
	MinPublished = 7 * 24 * time.Hour
	// Retain is how long a retired key stays published. Tokens live minutes;
	// this also covers ID tokens sent back later as logout hints.
	Retain = 14 * 24 * time.Hour
	// reloadAfter bounds how stale one replica's view of the keys may be
	// after another rotates them. Harmless: the new key was published long
	// before, and the old one stays published.
	reloadAfter = time.Minute
)

// ErrNoKey means there is no active key for an algorithm: the keys have not
// been made yet, or a private key could not be opened.
var ErrNoKey = errors.New("no active signing key")

type activeKey struct {
	kid string
	key crypto.Signer
}

// Keys signs with the active keys and publishes the JWKS.
type Keys struct {
	st       *store.Store
	ring     *kek.Ring
	log      *slog.Logger
	now      func() time.Time
	generate Generator

	mu     sync.Mutex
	loaded time.Time
	active map[Algorithm]activeKey
	public jose.JSONWebKeySet
	jwks   []byte
}

// New returns Keys. Call Rotate before first use: it makes any missing keys.
func New(st *store.Store, ring *kek.Ring, log *slog.Logger) *Keys {
	return NewWith(st, ring, log, Generate)
}

// Generator makes a new private key for an algorithm.
type Generator func(Algorithm) (crypto.Signer, error)

// NewWith is New with another key generator than Generate. Tests use it to
// reuse keys (signingtest), because RSA-3072 key generation dominates their
// run time.
func NewWith(st *store.Store, ring *kek.Ring, log *slog.Logger, gen Generator) *Keys {
	return &Keys{st: st, ring: ring, log: log, now: time.Now, generate: gen}
}

// Rotate brings every algorithm's keys up to date, then reloads them: it makes
// missing keys, promotes next keys that are due, and deletes retired keys past
// their expiry. It is safe to run on every replica at once; a transaction-level
// advisory lock serializes them.
func (k *Keys) Rotate(ctx context.Context) error {
	err := k.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockSigningKeys(ctx); err != nil {
			return err
		}
		rows, err := q.ListPublishedSigningKeys(ctx)
		if err != nil {
			return err
		}
		now := k.now()
		for _, alg := range Algorithms {
			if err := k.rotateOne(ctx, q, alg, rows, now); err != nil {
				return fmt.Errorf("%s: %w", alg, err)
			}
		}
		if n, err := q.DeleteExpiredSigningKeys(ctx); err != nil {
			return err
		} else if n > 0 {
			k.log.Info("deleted expired signing keys", "count", n)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("rotating signing keys: %w", err)
	}
	return k.Reload(ctx)
}

func (k *Keys) rotateOne(ctx context.Context, q *db.Queries, alg Algorithm, rows []db.SigningKey, now time.Time) error {
	var active, next *db.SigningKey
	for i := range rows {
		if Algorithm(rows[i].Algorithm) != alg {
			continue
		}
		switch rows[i].State {
		case "active":
			active = &rows[i]
		case "next":
			next = &rows[i]
		}
	}
	switch {
	case active == nil && next != nil:
		// Nothing is signing, so there is no reason to wait.
		if err := q.ActivateSigningKey(ctx, next.ID); err != nil {
			return err
		}
		k.log.Info("activated signing key", "algorithm", alg, "kid", next.Kid)
		next = nil
	case active == nil:
		kid, err := k.create(ctx, q, alg, "active")
		if err != nil {
			return err
		}
		k.log.Info("created signing key", "algorithm", alg, "kid", kid, "state", "active")
	case next != nil && active.ActivateTime != nil &&
		now.Sub(*active.ActivateTime) >= RotateAfter && now.Sub(next.CreateTime) >= MinPublished:
		expiry := now.Add(Retain)
		if err := q.RetireSigningKey(ctx, db.RetireSigningKeyParams{ID: active.ID, Expiry: &expiry}); err != nil {
			return err
		}
		if err := q.ActivateSigningKey(ctx, next.ID); err != nil {
			return err
		}
		k.log.Info("rotated signing key", "algorithm", alg, "retired", active.Kid, "active", next.Kid)
		next = nil
	}
	if next == nil {
		kid, err := k.create(ctx, q, alg, "next")
		if err != nil {
			return err
		}
		k.log.Info("created signing key", "algorithm", alg, "kid", kid, "state", "next")
	}
	return nil
}

func (k *Keys) create(ctx context.Context, q *db.Queries, alg Algorithm, state string) (string, error) {
	priv, err := k.generate(alg)
	if err != nil {
		return "", err
	}
	kid, err := thumbprint(priv.Public())
	if err != nil {
		return "", err
	}
	pub, err := json.Marshal(jose.JSONWebKey{Key: priv.Public(), KeyID: kid, Algorithm: string(alg), Use: "sig"})
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	id := uuid.Must(uuid.NewV7())
	sealed, err := k.ring.Seal(der, sealContext(id))
	clear(der)
	if err != nil {
		return "", err
	}
	return kid, q.CreateSigningKey(ctx, db.CreateSigningKeyParams{
		ID: id, Kid: kid, Algorithm: string(alg), State: state, PublicJwk: pub, PrivateKey: sealed,
	})
}

// Reload reads the published keys and opens the active private keys.
func (k *Keys) Reload(ctx context.Context) error {
	rows, err := k.st.Queries().ListPublishedSigningKeys(ctx)
	if err != nil {
		return fmt.Errorf("loading signing keys: %w", err)
	}
	active := make(map[Algorithm]activeKey)
	var set jose.JSONWebKeySet
	var errs []error
	for _, r := range rows {
		var jwk jose.JSONWebKey
		if err := jwk.UnmarshalJSON(r.PublicJwk); err != nil {
			errs = append(errs, fmt.Errorf("signing key %s: public key: %w", r.Kid, err))
			continue
		}
		set.Keys = append(set.Keys, jwk)
		if r.State != "active" {
			continue
		}
		der, err := k.ring.Open(r.PrivateKey, sealContext(r.ID))
		if err != nil {
			errs = append(errs, fmt.Errorf("signing key %s: %w", r.Kid, err))
			continue
		}
		priv, err := x509.ParsePKCS8PrivateKey(der)
		clear(der)
		if err != nil {
			errs = append(errs, fmt.Errorf("signing key %s: %w", r.Kid, err))
			continue
		}
		signer, ok := priv.(crypto.Signer)
		if !ok {
			errs = append(errs, fmt.Errorf("signing key %s: %T is not a signer", r.Kid, priv))
			continue
		}
		active[Algorithm(r.Algorithm)] = activeKey{kid: r.Kid, key: signer}
	}
	doc, err := json.Marshal(set)
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.active, k.public, k.jwks, k.loaded = active, set, doc, k.now()
	k.mu.Unlock()
	return errors.Join(errs...)
}

// fresh returns the current state, reloading it first if it is stale. A failed
// reload keeps serving the last good state.
func (k *Keys) fresh(ctx context.Context) (map[Algorithm]activeKey, jose.JSONWebKeySet, []byte) {
	k.mu.Lock()
	stale := k.now().Sub(k.loaded) > reloadAfter
	k.mu.Unlock()
	if stale {
		if err := k.Reload(ctx); err != nil {
			k.log.Error("reloading signing keys", "error", err)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.active, k.public, k.jwks
}

// JWKS returns the published key set as JSON: next, active and retired keys.
func (k *Keys) JWKS(ctx context.Context) []byte {
	_, _, doc := k.fresh(ctx)
	return doc
}

// Sign signs payload with alg's active key and returns a compact JWS. typ is
// the JOSE "typ" header, for example "JWT" or "at+jwt".
func (k *Keys) Sign(ctx context.Context, alg Algorithm, typ string, payload []byte) (string, error) {
	active, _, _ := k.fresh(ctx)
	ak, ok := active[alg]
	if !ok {
		return "", fmt.Errorf("%w for %s", ErrNoKey, alg)
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	s, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(alg),
		Key:       jose.JSONWebKey{Key: ak.key, KeyID: ak.kid, Algorithm: string(alg)},
	}, opts)
	if err != nil {
		return "", err
	}
	jws, err := s.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

// Verify checks a compact JWS Katra signed, accepting only the algorithms in
// algs, and returns its payload. Any published key verifies, retired ones
// included.
func (k *Keys) Verify(ctx context.Context, compact string, algs ...Algorithm) ([]byte, error) {
	payload, _, err := k.VerifyHeader(ctx, compact, algs...)
	return payload, err
}

// VerifyHeader is Verify that also returns the protected header, for callers
// that check "typ".
func (k *Keys) VerifyHeader(ctx context.Context, compact string, algs ...Algorithm) ([]byte, jose.Header, error) {
	allowed := make([]jose.SignatureAlgorithm, len(algs))
	for i, a := range algs {
		allowed[i] = jose.SignatureAlgorithm(a)
	}
	jws, err := jose.ParseSignedCompact(compact, allowed)
	if err != nil {
		return nil, jose.Header{}, err
	}
	if len(jws.Signatures) != 1 {
		return nil, jose.Header{}, errors.New("want exactly one signature")
	}
	_, set, _ := k.fresh(ctx)
	h := jws.Signatures[0].Header
	for _, key := range set.Key(h.KeyID) {
		if key.Algorithm == h.Algorithm {
			payload, err := jws.Verify(key)
			return payload, h, err
		}
	}
	return nil, jose.Header{}, fmt.Errorf("unknown signing key %q", h.KeyID)
}

// Ready reports whether every algorithm has an active key, for /readyz.
func (k *Keys) Ready(ctx context.Context) (map[string]string, error) {
	active, _, _ := k.fresh(ctx)
	detail := map[string]string{}
	var missing []string
	for _, a := range Algorithms {
		if ak, ok := active[a]; ok {
			detail[string(a)] = ak.kid
		} else {
			missing = append(missing, string(a))
		}
	}
	if len(missing) > 0 {
		return detail, fmt.Errorf("%w: %v", ErrNoKey, missing)
	}
	return detail, nil
}

// Task is the background job that rotates keys.
func (k *Keys) Task() jobs.Task {
	return jobs.Task{Name: "rotate signing keys", Run: func(ctx context.Context, _ *db.Queries) (int64, error) {
		return 0, k.Rotate(ctx)
	}}
}

// Generate makes a new private key for alg from the system's secure random
// source. It is the Generator Katra uses.
func Generate(alg Algorithm) (crypto.Signer, error) {
	switch alg {
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case RS256:
		return rsa.GenerateKey(rand.Reader, 3072)
	case ES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case EdDSA:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	}
	return nil, fmt.Errorf("unsupported algorithm %q", alg)
}

func thumbprint(pub crypto.PublicKey) (string, error) {
	t, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(t), nil
}

func sealContext(id uuid.UUID) string { return "signing-key:" + id.String() }
