package directory_test

import (
	"testing"

	"github.com/chroniton-labs/katra/internal/directory"
)

// TestSameEmail: only ASCII letters fold, as in the users_email_key index.
func TestSameEmail(t *testing.T) {
	s := func(v string) *string { return &v }
	for _, c := range []struct {
		a, b *string
		want bool
	}{
		{s("Kim@Example.org"), s("kim@example.ORG"), true},
		{s("\u212Aim@example.org"), s("kim@example.org"), false}, // Kelvin sign
		{s("\u017Fam@example.org"), s("sam@example.org"), false}, // long s
		{s("kim@example.org"), s("kim@example.net"), false},
		{nil, nil, true},
		{nil, s("kim@example.org"), false},
	} {
		if got := directory.SameEmail(c.a, c.b); got != c.want {
			t.Errorf("SameEmail(%v, %v) = %v", c.a, c.b, got)
		}
	}
}
