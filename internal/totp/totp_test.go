package totp

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1 (codes truncated to six digits).
func TestRFC6238Vectors(t *testing.T) {
	t.Parallel()
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := Code(secret, Step(time.Unix(unix, 0))); got != want {
			t.Errorf("t=%d: %s, want %s", unix, got, want)
		}
	}

}

func TestVerify(t *testing.T) {
	t.Parallel()
	secret := NewSecret()
	now := time.Unix(1_800_000_000, 0)
	code := Code(secret, Step(now))
	step, ok := Verify(secret, code, now, 0)
	if !ok || step != Step(now) {
		t.Fatal("current code refused")
	}
	if _, ok := Verify(secret, code, now, step); ok {
		t.Fatal("a used code verified again")
	}
	if _, ok := Verify(secret, Code(secret, Step(now)-1), now, 0); !ok {
		t.Fatal("previous step (clock drift) refused")
	}
	if _, ok := Verify(secret, Code(secret, Step(now)-2), now, 0); ok {
		t.Fatal("a code two steps old accepted")
	}
	if _, ok := Verify(secret, code[:3]+" "+code[3:], now, 0); !ok {
		t.Fatal("spaced code refused")
	}
	if _, ok := Verify(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}

}

func TestURI(t *testing.T) {
	t.Parallel()
	u := URI(make([]byte, 20), "Katra", "ada lovelace")
	if !strings.HasPrefix(u, "otpauth://totp/Katra:ada%20lovelace?") || !strings.Contains(u, "secret=AAAAAAAA") || !strings.Contains(u, "issuer=Katra") {
		t.Fatal(u)
	}

}
