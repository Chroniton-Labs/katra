// Package totp is RFC 6238 time-based one-time passwords: HMAC-SHA1, six
// digits, 30-second steps, the parameters every authenticator app supports.
// One step of clock drift either way is accepted, and a step, once used,
// never verifies again.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238's default; HMAC-SHA1 remains sound
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// SecretSize is 160 bits, as RFC 4226 recommends.
	SecretSize = 20
	period     = 30
	digits     = 6
	skew       = 1
)

// NewSecret returns a random secret.
func NewSecret() []byte {
	b := make([]byte, SecretSize)
	_, _ = rand.Read(b)
	return b
}

// Encode is the secret as people type it into an app: unpadded base32.
func Encode(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// URI is the otpauth:// link an app reads from a QR code.
func URI(secret []byte, issuer, account string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{
		"secret": {Encode(secret)}, "issuer": {issuer},
		"algorithm": {"SHA1"}, "digits": {fmt.Sprint(digits)}, "period": {fmt.Sprint(period)},
	}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// Step is the time step t falls in.
func Step(t time.Time) int64 { return t.Unix() / period }

// Code is the code for a step.
func Code(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", digits, n%1_000_000)
}

// Verify checks code at time now. It returns the step that matched, which
// the caller stores: a step at or before lastStep is refused, so each code
// works once.
func Verify(secret []byte, code string, now time.Time, lastStep int64) (step int64, ok bool) {
	code = strings.Join(strings.Fields(code), "") // "123 456" from apps that space it
	if len(code) != digits {
		return 0, false
	}
	cur := Step(now)
	for s := cur - skew; s <= cur+skew; s++ {
		if s <= lastStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}
