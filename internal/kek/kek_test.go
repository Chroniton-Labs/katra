package kek

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func ring(t *testing.T, ids ...string) *Ring {
	t.Helper()
	var lines []string
	for _, id := range ids {
		l, err := Generate(id)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	r, err := Parse("# comment\n\n" + strings.Join(lines, "\n") + "\n")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSealOpen(t *testing.T) {
	t.Parallel()
	r := ring(t, "k1")
	sealed, err := r.Seal([]byte("secret"), "ctx:a")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("secret")) {
		t.Fatal("plaintext visible in sealed value")
	}
	got, err := r.Open(sealed, "ctx:a")
	if err != nil || string(got) != "secret" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := r.Open(sealed, "ctx:b"); err == nil {
		t.Fatal("opened under the wrong context")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1
	if _, err := r.Open(tampered, "ctx:a"); err == nil {
		t.Fatal("opened a tampered value")
	}
	again, _ := r.Seal([]byte("secret"), "ctx:a")
	if bytes.Equal(again, sealed) {
		t.Fatal("two seals of the same value are identical: nonce reused")
	}

}

func TestRotation(t *testing.T) {
	t.Parallel()
	old := ring(t, "old")
	sealed, _ := old.Seal([]byte("v"), "c")

	// The new ring has a new active key and still holds the old one.
	oldLine := strings.Join(strings.Fields(mustLine(t, old, "old")), " ")
	newLine, _ := Generate("new")
	rotated, err := Parse(newLine + "\n" + oldLine)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.ActiveID() != "new" {
		t.Fatalf("active = %q", rotated.ActiveID())
	}
	if got, err := rotated.Open(sealed, "c"); err != nil || string(got) != "v" {
		t.Fatalf("old value under rotated ring: %q, %v", got, err)
	}
	if id, _ := SealedKeyID(sealed); id != "old" {
		t.Fatalf("SealedKeyID = %q", id)
	}
	fresh, _ := rotated.Seal([]byte("v"), "c")
	if id, _ := SealedKeyID(fresh); id != "new" {
		t.Fatalf("new value sealed under %q", id)
	}

	// Once the old key is dropped, its values report that clearly.
	newOnly, _ := Parse(newLine)
	if _, err := newOnly.Open(sealed, "c"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey", err)
	}

}

// mustLine recovers a key's text line, for building a rotated ring in tests.
func mustLine(t *testing.T, r *Ring, id string) string {
	t.Helper()
	k := r.keys[id]
	if k == nil {
		t.Fatalf("no key %q", id)
	}
	return id + " " + encode(k)
}

func TestMAC(t *testing.T) {
	t.Parallel()
	r := ring(t, "k1")
	mac, id, err := r.MAC("recovery-code", []byte("ABCD-EFGH"))
	if err != nil || id != "k1" {
		t.Fatal(id, err)
	}
	if ok, _ := r.Verify(id, "recovery-code", []byte("ABCD-EFGH"), mac); !ok {
		t.Fatal("valid MAC rejected")
	}
	if ok, _ := r.Verify(id, "recovery-code", []byte("ABCD-EFGX"), mac); ok {
		t.Fatal("MAC of a different message accepted")
	}
	if ok, _ := r.Verify(id, "other-purpose", []byte("ABCD-EFGH"), mac); ok {
		t.Fatal("MAC accepted for a different purpose")
	}

}

func TestParseRejects(t *testing.T) {
	t.Parallel()
	good, _ := Generate("a")
	for name, text := range map[string]string{
		"empty":        "# nothing\n",
		"short key":    "a c2hvcnQ=",
		"bad base64":   "a !!!",
		"bad id":       strings.Replace(good, "a ", "a/b ", 1),
		"three fields": good + " extra",
		"duplicate":    good + "\n" + good,
	} {
		if _, err := Parse(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

}

func TestParseErrorHidesKey(t *testing.T) {
	t.Parallel()
	_, err := Parse("a c2VjcmV0LWtleS1tYXRlcmlhbA==")
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("err = %v", err)
	}

}

func encode(k []byte) string { return base64.StdEncoding.EncodeToString(k) }
