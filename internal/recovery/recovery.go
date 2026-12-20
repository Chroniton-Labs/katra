// Package recovery makes and checks recovery codes: ten single-use codes a
// person keeps somewhere safe, each usable with their password when their
// other factor is lost (DESIGN.md section 6).
//
// A code is 12 characters (60 bits) from an alphabet without look-alikes,
// shown as XXXX-XXXX-XXXX. Only a MAC under the key ring is stored, so a
// stolen database cannot test guesses offline.
package recovery

import (
	"context"
	"crypto/rand"
	"strings"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Count is how many codes a set holds.
const Count = 10

// Purpose names the key ring MAC.
const Purpose = "recovery-code"

// Crockford's base32: no I, L, O or U.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Code is one stored code.
type Code struct {
	MAC   []byte
	KeyID string
}

// Generate returns new codes to show once, and what to store.
func Generate(ring *kek.Ring) (shown []string, stored []Code, err error) {
	for range Count {
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		var raw strings.Builder
		for _, x := range b {
			raw.WriteByte(alphabet[x&31])
		}
		r := raw.String()
		mac, keyID, err := ring.MAC(Purpose, []byte(r))
		if err != nil {
			return nil, nil, err
		}
		shown = append(shown, r[0:4]+"-"+r[4:8]+"-"+r[8:12])
		stored = append(stored, Code{MAC: mac, KeyID: keyID})
	}
	return shown, stored, nil
}

// Normalize turns what a person typed into the stored form: case and
// separators ignored, and look-alikes read as the character they resemble.
func Normalize(typed string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(typed) {
		switch r {
		case '-', ' ', '\t':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		case 'U':
			r = 'V'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Match returns the index in stored of the code typed, or -1.
func Match(ring *kek.Ring, typed string, stored []Code) int {
	n := Normalize(typed)
	if len(n) != 12 {
		return -1
	}
	for i, c := range stored {
		if ok, err := ring.Verify(c.KeyID, Purpose, []byte(n), c.MAC); err == nil && ok {
			return i
		}
	}
	return -1
}

// Replace gives a person a new set of codes in the caller's transaction:
// their old codes stop working, and the new ones are returned to show once.
func Replace(ctx context.Context, q *db.Queries, ring *kek.Ring, userID uuid.UUID) ([]string, error) {
	shown, stored, err := Generate(ring)
	if err != nil {
		return nil, err
	}
	if err := q.DeleteUserCredentialsOfType(ctx, db.DeleteUserCredentialsOfTypeParams{UserID: userID, Type: "recovery_codes"}); err != nil {
		return nil, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	if _, err := q.CreateCredential(ctx, db.CreateCredentialParams{ID: id, UserID: userID, Type: "recovery_codes", Nickname: "Recovery codes"}); err != nil {
		return nil, err
	}
	for _, c := range stored {
		if err := q.CreateRecoveryCode(ctx, db.CreateRecoveryCodeParams{CredentialID: id, Mac: c.MAC, MacKeyID: c.KeyID}); err != nil {
			return nil, err
		}
	}
	return shown, nil
}
