// Package kek holds Katra's key-encryption keys (KEKs): the keys, kept outside
// the database, that protect sensitive columns inside it (DESIGN.md section
// 12).
//
// A key ring is a small text file, one key per line:
//
//	# The first key encrypts; every key decrypts.
//	2026-12 <base64 of 32 random bytes>
//	2025-06 <base64 of 32 random bytes>
//
// To rotate, put a new key first and keep the old ones until every value has
// been re-encrypted. Each sealed value records the ID of the key that sealed
// it.
//
// Keys are AES-256 (256-bit symmetric keys keep a wide margin against
// Grover's algorithm, section 14).
package kek

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// KeySize is the length of every key, in bytes.
const KeySize = 32

// formatV1 starts every sealed value: AES-256-GCM, a 12-byte random nonce.
const formatV1 = 0x01

var keyID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// Ring is a set of keys; the first one is active.
type Ring struct {
	ids  []string
	keys map[string][]byte
}

// Parse reads a key ring from its text form.
func Parse(text string) (*Ring, error) {
	r := &Ring{keys: map[string][]byte{}}
	sc := bufio.NewScanner(strings.NewReader(text))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("key ring line %d: want \"<id> <base64 key>\"", n)
		}
		id := fields[0]
		if !keyID.MatchString(id) {
			return nil, fmt.Errorf("key ring line %d: key ID must be 1-32 of A-Z a-z 0-9 . _ -", n)
		}
		if _, dup := r.keys[id]; dup {
			return nil, fmt.Errorf("key ring line %d: key ID %q appears twice", n, id)
		}
		key, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(key) != KeySize {
			// Never quote the key material in the error.
			return nil, fmt.Errorf("key ring line %d (key %q): want base64 of exactly %d bytes", n, id, KeySize)
		}
		r.ids = append(r.ids, id)
		r.keys[id] = key
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(r.ids) == 0 {
		return nil, errors.New("key ring has no keys")
	}
	return r, nil
}

// Generate returns a new key line, ready to put at the top of a key ring.
func Generate(id string) (string, error) {
	if !keyID.MatchString(id) {
		return "", errors.New("key ID must be 1-32 of A-Z a-z 0-9 . _ -")
	}
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return id + " " + base64.StdEncoding.EncodeToString(key), nil
}

// ActiveID is the ID of the key that seals new values.
func (r *Ring) ActiveID() string { return r.ids[0] }

// IDs lists every key ID, active first.
func (r *Ring) IDs() []string { return append([]string(nil), r.ids...) }

// Seal encrypts plaintext under the active key. context names what the value
// is and where it lives (for example "passkey-public-key:<credential id>"): it
// is authenticated but not stored, so a sealed value copied to another row or
// column fails to open.
func (r *Ring) Seal(plaintext []byte, context string) ([]byte, error) {
	id := r.ActiveID()
	aead, err := newGCM(r.keys[id])
	if err != nil {
		return nil, err
	}
	header := append([]byte{formatV1, byte(len(id))}, id...) //nolint:gosec // Parse caps IDs at 32 bytes
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte(nil), header...), nonce...)
	return aead.Seal(out, nonce, plaintext, aad(header, context)), nil
}

// ErrUnknownKey means a value was sealed under a key no longer in the ring.
var ErrUnknownKey = errors.New("sealed with a key that is not in the key ring")

// Open decrypts a value from Seal, under whichever key sealed it. The context
// must match the one it was sealed with.
func (r *Ring) Open(sealed []byte, context string) ([]byte, error) {
	if len(sealed) < 2 || sealed[0] != formatV1 {
		return nil, errors.New("not a sealed value")
	}
	idLen := int(sealed[1])
	if len(sealed) < 2+idLen {
		return nil, errors.New("sealed value is truncated")
	}
	header, rest := sealed[:2+idLen], sealed[2+idLen:]
	key, ok := r.keys[string(header[2:])]
	if !ok {
		return nil, ErrUnknownKey
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(rest) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("sealed value is truncated")
	}
	plaintext, err := aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], aad(header, context))
	if err != nil {
		return nil, errors.New("sealed value failed to open: wrong context, or tampered with")
	}
	return plaintext, nil
}

// SealedKeyID returns the ID of the key a value was sealed under, so values
// under an old key can be found and re-sealed.
func SealedKeyID(sealed []byte) (string, error) {
	if len(sealed) < 2 || sealed[0] != formatV1 || len(sealed) < 2+int(sealed[1]) {
		return "", errors.New("not a sealed value")
	}
	return string(sealed[2 : 2+int(sealed[1])]), nil
}

// MAC returns a keyed hash of msg for purpose under the active key, and that
// key's ID. It is for secrets too weak to store under a plain hash (recovery
// codes, for instance): without the key ring, a stolen database cannot test
// guesses offline. Store the key ID beside the MAC and verify with Verify.
func (r *Ring) MAC(purpose string, msg []byte) (mac []byte, keyID string, err error) {
	keyID = r.ActiveID()
	mac, err = r.mac(keyID, purpose, msg)
	return mac, keyID, err
}

// Verify checks a MAC from MAC in constant time.
func (r *Ring) Verify(keyID, purpose string, msg, mac []byte) (bool, error) {
	want, err := r.mac(keyID, purpose, msg)
	if err != nil {
		return false, err
	}
	return hmac.Equal(want, mac), nil
}

func (r *Ring) mac(keyID, purpose string, msg []byte) ([]byte, error) {
	key, ok := r.keys[keyID]
	if !ok {
		return nil, ErrUnknownKey
	}
	// A separate key per purpose, so a MAC for one use is never valid for
	// another, and the KEK itself is only ever used for encryption.
	sub, err := hkdf.Key(sha256.New, key, nil, "katra mac "+purpose, KeySize)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, sub)
	h.Write(msg)
	return h.Sum(nil), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// aad binds the format, key ID and context together.
func aad(header []byte, context string) []byte {
	return append(append([]byte(nil), header...), context...)
}
