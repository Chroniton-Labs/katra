package recovery

import (
	"regexp"
	"strings"
	"testing"

	"github.com/chroniton-labs/katra/internal/kek"
)

func ring(t *testing.T) *kek.Ring {
	l, _ := kek.Generate("k")
	r, err := kek.Parse(l)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestGenerateAndMatch(t *testing.T) {
	t.Parallel()
	r := ring(t)
	shown, stored, err := Generate(r)
	if err != nil || len(shown) != Count || len(stored) != Count {
		t.Fatal(len(shown), len(stored), err)
	}
	format := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)
	seen := map[string]bool{}
	for i, s := range shown {
		if !format.MatchString(s) || seen[s] {
			t.Fatalf("code %q", s)
		}
		seen[s] = true
		if bytesContain(stored[i].MAC, s) {
			t.Fatal("code stored in the clear")
		}
	}
	// Typed casually: lowercase, spaces, O for 0.
	casual := strings.ToLower(strings.ReplaceAll(shown[3], "-", " "))
	casual = strings.ReplaceAll(casual, "0", "o")
	if Match(r, casual, stored) != 3 {
		t.Fatalf("%q did not match", casual)
	}
	if Match(r, "AAAA-AAAA-AAAA", stored) != -1 || Match(r, "short", stored) != -1 {
		t.Fatal("a wrong code matched")
	}
	// Another installation's key ring cannot check them.
	if Match(ring(t), shown[0], stored) != -1 {
		t.Fatal("matched under a different key ring")
	}

}

func bytesContain(b []byte, s string) bool {
	return strings.Contains(string(b), strings.ReplaceAll(s, "-", ""))
}
