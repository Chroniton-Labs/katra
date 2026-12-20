package signing_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/signing/signingtest"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

// newKeys returns Keys on a fresh database, made by a first Rotate. The keys
// come from signingtest's pool; TestIntegrationConcurrentFirstRotate covers
// signing.New's own key generation.
func newKeys(t *testing.T) (*signing.Keys, *store.Store) {
	t.Helper()
	st := storetest.Open(t)
	k := signingtest.New(st, storetest.Ring(t))
	if err := k.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return k, st
}

func published(t *testing.T, k *signing.Keys) []jose.JSONWebKey {
	t.Helper()
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(k.JWKS(context.Background()), &set); err != nil {
		t.Fatal(err)
	}
	return set.Keys
}

func countByAlg(keys []jose.JSONWebKey) map[string]int {
	n := map[string]int{}
	for _, key := range keys {
		n[key.Algorithm]++
	}
	return n
}

func TestIntegrationFirstRotateMakesKeys(t *testing.T) {
	t.Parallel()
	k, st := newKeys(t)
	ctx := context.Background()

	keys := published(t, k)
	for _, a := range signing.Algorithms {
		if n := countByAlg(keys)[string(a)]; n != 2 {
			t.Errorf("%s: %d published keys, want 2 (active and next)", a, n)
		}
	}
	for _, key := range keys {
		if !key.IsPublic() || key.Use != "sig" || key.KeyID == "" {
			t.Errorf("published key %q: public %v, use %q", key.KeyID, key.IsPublic(), key.Use)
		}
	}
	if _, err := k.Ready(ctx); err != nil {
		t.Fatal(err)
	}

	// Running again changes nothing.
	if err := k.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(published(t, k)); got != len(keys) {
		t.Fatalf("second rotate: %d keys, want %d", got, len(keys))
	}

	// Private keys are stored sealed, not as PKCS #8.
	rows, err := st.Queries().ListPublishedSigningKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if _, err := x509.ParsePKCS8PrivateKey(r.PrivateKey); err == nil {
			t.Fatalf("%s private key is stored in the clear", r.Kid)
		}
	}

}

func TestIntegrationSignAndVerify(t *testing.T) {
	t.Parallel()
	k, _ := newKeys(t)
	ctx := context.Background()
	payload := []byte(`{"sub":"ada"}`)

	for _, a := range signing.Algorithms {
		tok, err := k.Sign(ctx, a, "JWT", payload)
		if err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		got, err := k.Verify(ctx, tok, a)
		if err != nil || string(got) != string(payload) {
			t.Fatalf("%s: verify %q, %v", a, got, err)
		}
		// An algorithm the caller does not allow is refused.
		other := signing.MLDSA65
		if a == signing.MLDSA65 {
			other = signing.RS256
		}
		if _, err := k.Verify(ctx, tok, other); err == nil {
			t.Fatalf("%s token verified when only %s was allowed", a, other)
		}
		// So is a changed payload.
		parts := strings.Split(tok, ".")
		parts[1] = "eyJzdWIiOiJtYWxsb3J5In0"
		if _, err := k.Verify(ctx, strings.Join(parts, "."), a); err == nil {
			t.Fatalf("%s: tampered token verified", a)
		}
	}

	tok, _ := k.Sign(ctx, signing.MLDSA65, "at+jwt", payload)
	jws, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.MLDSA65})
	if err != nil {
		t.Fatal(err)
	}
	if typ := jws.Signatures[0].Header.ExtraHeaders["typ"]; typ != "at+jwt" {
		t.Fatalf("typ %v, want at+jwt", typ)
	}

}

func TestIntegrationRotation(t *testing.T) {
	t.Parallel()
	k, st := newKeys(t)
	ctx := context.Background()
	before, err := k.Sign(ctx, signing.ES256, "JWT", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	ready, _ := k.Ready(ctx)
	oldKid := ready[string(signing.ES256)]

	// Due, but the next key is too new: nothing happens.
	age(t, st, "activate_time", "state = 'active'", signing.RotateAfter+time.Hour)
	if err := k.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ := k.Ready(ctx); r[string(signing.ES256)] != oldKid {
		t.Fatal("rotated before the next key had been published long enough")
	}

	// Due, and the next key has been published long enough.
	age(t, st, "create_time", "state = 'next'", signing.MinPublished+time.Hour)
	if err := k.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	r, _ := k.Ready(ctx)
	if r[string(signing.ES256)] == oldKid {
		t.Fatal("did not rotate")
	}
	if n := countByAlg(published(t, k))[string(signing.ES256)]; n != 3 {
		t.Fatalf("%d ES256 keys published, want 3 (retired, active, next)", n)
	}
	if _, err := k.Verify(ctx, before, signing.ES256); err != nil {
		t.Fatalf("a token signed by the retired key no longer verifies: %v", err)
	}
	after, _ := k.Sign(ctx, signing.ES256, "JWT", []byte(`{}`))
	if kid := header(t, after); kid != r[string(signing.ES256)] {
		t.Fatalf("signed with %s, want the new active key %s", kid, r[string(signing.ES256)])
	}

	// Past its expiry, the retired key is deleted and stops verifying.
	if _, err := st.Pool().Exec(ctx, "UPDATE signing_keys SET expiry = now() - interval '1 second' WHERE state = 'retired'"); err != nil {
		t.Fatal(err)
	}
	if err := k.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countByAlg(published(t, k))[string(signing.ES256)]; n != 2 {
		t.Fatalf("%d ES256 keys after expiry, want 2", n)
	}
	if _, err := k.Verify(ctx, before, signing.ES256); err == nil {
		t.Fatal("a token from a deleted key still verifies")
	}

}

func TestIntegrationConcurrentFirstRotate(t *testing.T) {
	t.Parallel()
	st := storetest.Open(t)
	ring := storetest.Ring(t)
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Go(func() { errs <- signing.New(st, ring, storetest.Quiet).Rotate(context.Background()) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	k := signing.New(st, ring, storetest.Quiet)
	if err := k.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := len(published(t, k)); got != 2*len(signing.Algorithms) {
		t.Fatalf("%d keys after five replicas started at once, want %d", got, 2*len(signing.Algorithms))
	}

}

// age moves a timestamp column back by d on the rows matching where.
func age(t *testing.T, st *store.Store, column, where string, d time.Duration) {
	t.Helper()
	sql := "UPDATE signing_keys SET " + column + " = " + column + " - make_interval(secs => $1) WHERE " + where
	if _, err := st.Pool().Exec(context.Background(), sql, d.Seconds()); err != nil {
		t.Fatal(err)
	}
}

func header(t *testing.T, tok string) string {
	t.Helper()
	jws, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	return jws.Signatures[0].Header.KeyID
}
