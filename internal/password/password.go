// Package password hashes and checks passwords with Argon2id (DESIGN.md
// section 6). A password alone never completes a sign-in: Katra pairs it with
// a second factor.
//
// Hashing is deliberately expensive in memory, so concurrent hashes are
// capped: a burst of sign-in attempts queues instead of exhausting the
// process's memory.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Params are Argon2id cost parameters.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
}

// Default follows RFC 9106's second recommended option: 64 MiB, 3 passes.
var Default = Params{Memory: 64 * 1024, Time: 3, Threads: 2}

const (
	saltLen = 16
	keyLen  = 32
)

// Length bounds for a password, in characters. No composition rules (NIST SP
// 800-63B): length is what matters. MinLength is Katra's own minimum and the
// default; the installation's settings may raise it, up to MaxMinLength.
const (
	MinLength    = 12
	MaxMinLength = 64
	MaxLength    = 256
)

// Hasher hashes and verifies passwords, at most N at a time.
type Hasher struct {
	params Params
	slots  chan struct{}
	dummy  string
}

// NewHasher returns a Hasher running at most concurrent hashes at once.
func NewHasher(p Params, concurrent int) *Hasher {
	if concurrent < 1 {
		concurrent = 1
	}
	h := &Hasher{params: p, slots: make(chan struct{}, concurrent)}
	// A hash of nothing in particular, checked when there is no real hash, so
	// "no such person" takes as long as "wrong password".
	h.dummy = encode(p, make([]byte, saltLen), argon2.IDKey([]byte("katra"), make([]byte, saltLen), p.Time, p.Memory, p.Threads, keyLen))
	return h
}

// ErrPolicy wraps a password that breaks the length rules.
var ErrPolicy = errors.New("password does not meet the policy")

// Check applies the password policy: at least minLength characters (never
// fewer than MinLength), at most MaxLength. username is refused as a
// password.
func Check(password, username string, minLength int) error {
	minLength = max(minLength, MinLength)
	n := utf8.RuneCountInString(password)
	switch {
	case !utf8.ValidString(password):
		return fmt.Errorf("%w: it is not valid text", ErrPolicy)
	case n < minLength:
		return fmt.Errorf("%w: use at least %d characters", ErrPolicy, minLength)
	case n > MaxLength:
		return fmt.Errorf("%w: use at most %d characters", ErrPolicy, MaxLength)
	case username != "" && strings.EqualFold(password, username):
		return fmt.Errorf("%w: it must not be your username", ErrPolicy)
	}
	return nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.slots }

// Hash returns the PHC string for password.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	key := argon2.IDKey([]byte(password), salt, h.params.Time, h.params.Memory, h.params.Threads, keyLen)
	return encode(h.params, salt, key), nil
}

// Verify reports whether password matches encoded, and whether encoded should
// be replaced with a fresh hash under the current parameters. An empty
// encoded is checked against a dummy hash, taking the same time, and never
// matches.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (ok, rehash bool, err error) {
	real := encoded != ""
	if !real {
		encoded = h.dummy
	}
	p, salt, want, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(want))) //nolint:gosec // decode bounds the length
	match := subtle.ConstantTimeCompare(got, want) == 1
	return match && real, match && real && p != h.params, nil
}

func encode(p Params, salt, key []byte) string {
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads, b64(salt), b64(key))
}

func decode(s string) (Params, []byte, []byte, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return Params{}, nil, nil, errors.New("not an argon2id hash")
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return Params{}, nil, nil, errors.New("unsupported argon2 version")
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return Params{}, nil, nil, errors.New("malformed argon2 parameters")
	}
	if p.Memory == 0 || p.Memory > 1<<21 || p.Time == 0 || p.Time > 16 || p.Threads == 0 {
		return Params{}, nil, nil, errors.New("argon2 parameters out of range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Params{}, nil, nil, errors.New("malformed salt")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return Params{}, nil, nil, errors.New("malformed hash")
	}
	return p, salt, key, nil
}
