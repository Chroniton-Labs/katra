package passkey_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"testing"

	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/passkey/passkeytest"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

const origin = "https://identity.example.com"

type fixture struct {
	t   *testing.T
	ctx context.Context
	st  *store.Store
	svc *passkey.Service
}

func setup(t *testing.T) *fixture {
	t.Helper()
	st := storetest.Open(t)
	u, _ := url.Parse(origin)
	svc, err := passkey.New("identity.example.com", "Katra", u, storetest.Ring(t))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, ctx: context.Background(), st: st, svc: svc}
}

func (f *fixture) person(name string) db.User {
	f.t.Helper()
	var u db.User
	if err := f.st.InTx(f.ctx, func(q *db.Queries) error {
		var err error
		if u, err = identity.NewUser(f.ctx, q, identity.Profile{Username: name}); err != nil {
			return err
		}
		u, err = q.SetUserStatus(f.ctx, db.SetUserStatusParams{ID: u.ID, Status: identity.StatusActive})
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *fixture) register(u db.User, a *passkeytest.Authenticator, alg int) (passkey.Registered, *passkeytest.Key, error) {
	f.t.Helper()
	opts, sess, err := f.svc.BeginRegistration(f.ctx, f.st.Queries(), u)
	if err != nil {
		f.t.Fatal(err)
	}
	resp, key, err := a.Register(opts, alg)
	if err != nil {
		f.t.Fatal(err)
	}
	var reg passkey.Registered
	err = f.st.InTx(f.ctx, func(q *db.Queries) error {
		var err error
		reg, err = f.svc.FinishRegistration(f.ctx, q, u, sess, resp, "test key")
		return err
	})
	return reg, key, err
}

func (f *fixture) signIn(a *passkeytest.Authenticator, k *passkeytest.Key, mutate func(json.RawMessage) json.RawMessage) (passkey.SignedIn, error) {
	f.t.Helper()
	opts, sess, err := f.svc.BeginSignIn(false)
	if err != nil {
		f.t.Fatal(err)
	}
	resp, err := a.SignIn(opts, k)
	if err != nil {
		f.t.Fatal(err)
	}
	if mutate != nil {
		resp = mutate(resp)
	}
	var si passkey.SignedIn
	err = f.st.InTx(f.ctx, func(q *db.Queries) error {
		var err error
		si, err = f.svc.FinishSignIn(f.ctx, q, sess, resp)
		return err
	})
	return si, err
}

func TestIntegrationPasskeys(t *testing.T) {
	t.Parallel()
	// One database for both algorithms; each registers for its own person.
	f := setup(t)
	for _, tc := range []struct {
		name   string
		person string
		alg    int
		pq     bool
	}{
		{"ES256", "ada", passkeytest.ES256, false},
		{"ML-DSA-65", "grace", passkeytest.MLDSA65, true},
	} {
		// Serial subtests: they share the test's database.
		t.Run(tc.name, func(t *testing.T) {
			f := &fixture{t: t, ctx: f.ctx, st: f.st, svc: f.svc}
			u := f.person(tc.person)
			a := passkeytest.New(origin)
			reg, key, err := f.register(u, a, tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			if int(reg.Algorithm) != tc.alg || reg.PostQuantum() != tc.pq {
				t.Fatalf("registered %+v", reg)
			}

			// The public key is sealed, not stored as is.
			rows, _ := f.st.Queries().ListUserPasskeys(f.ctx, u.ID)
			if len(rows) != 1 || rows[0].Passkey.Algorithm != int32(tc.alg) { //nolint:gosec // small constants
				t.Fatalf("stored %+v", rows)
			}
			if bytes.Contains(rows[0].Passkey.PublicKey, rows[0].Passkey.WebauthnID) || rows[0].Passkey.PublicKey[0] != 0x01 {
				t.Fatal("public key does not look sealed")
			}

			si, err := f.signIn(a, key, nil)
			if err != nil {
				t.Fatal(err)
			}
			if si.User.ID != u.ID || si.CredentialID != reg.CredentialID {
				t.Fatalf("signed in as %+v", si)
			}

			// A forged signature fails.
			if _, err := f.signIn(a, key, passkeytest.Tamper); !errors.Is(err, passkey.ErrVerification) {
				t.Fatalf("tampered: %v", err)
			}
		})
	}

}

func TestIntegrationRegistrationOffersPostQuantumFirst(t *testing.T) {
	t.Parallel()
	f := setup(t)
	opts, _, err := f.svc.BeginRegistration(f.ctx, f.st.Queries(), f.person("ada"))
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			PubKeyCredParams       []struct{ Alg int } `json:"pubKeyCredParams"`
			AuthenticatorSelection struct {
				ResidentKey      string `json:"residentKey"`
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &o); err != nil {
		t.Fatal(err)
	}
	algs := o.PublicKey.PubKeyCredParams
	if len(algs) < 4 || algs[0].Alg != -48 || algs[1].Alg != -49 || algs[2].Alg != -50 {
		t.Fatalf("algorithms offered: %+v", algs)
	}
	sel := o.PublicKey.AuthenticatorSelection
	if sel.ResidentKey != "required" || sel.UserVerification != "required" {
		t.Fatalf("selection: %+v", sel)
	}

}

func TestIntegrationPasskeyRefusals(t *testing.T) {
	t.Parallel()
	f := setup(t)
	u := f.person("ada")
	a := passkeytest.New(origin)
	_, key, err := f.register(u, a, passkeytest.ES256)
	if err != nil {
		t.Fatal(err)
	}

	// Serial subtests: they share the test's database and person, in order.
	t.Run("wrong origin", func(t *testing.T) {
		// The real key, answering a page on a look-alike origin.
		phish := *a
		phish.Origin = "https://identity.example.com.evil.test"
		if _, err := f.signIn(&phish, key, nil); err == nil {
			t.Fatal("a sign-in from another origin was accepted")
		}
	})

	t.Run("no user verification", func(t *testing.T) {
		a.SkipUV = true
		defer func() { a.SkipUV = false }()
		if _, err := f.signIn(a, key, nil); err == nil {
			t.Fatal("a sign-in without user verification was accepted")
		}
	})

	t.Run("registration without user verification", func(t *testing.T) {
		b := passkeytest.New(origin)
		b.SkipUV = true
		if _, _, err := f.register(f.person("bob"), b, passkeytest.ES256); err == nil {
			t.Fatal("a passkey without user verification was registered")
		}
	})

	t.Run("cloned authenticator", func(t *testing.T) {
		if _, err := f.signIn(a, key, nil); err != nil {
			t.Fatal(err)
		}
		key.Count = 0 // a copy of the key that has not seen the later sign-ins
		if _, err := f.signIn(a, key, nil); !errors.Is(err, passkey.ErrCloned) {
			t.Fatalf("clone: %v", err)
		}
	})

	t.Run("disabled person", func(t *testing.T) {
		if _, err := f.st.Queries().SetUserStatus(f.ctx, db.SetUserStatusParams{ID: u.ID, Status: identity.StatusDisabled}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_, _ = f.st.Queries().SetUserStatus(f.ctx, db.SetUserStatusParams{ID: u.ID, Status: identity.StatusActive})
		}()
		if _, err := f.signIn(a, key, nil); !errors.Is(err, passkey.ErrUnknownPasskey) {
			t.Fatalf("disabled: %v", err)
		}
	})

	t.Run("a second passkey", func(t *testing.T) {
		opts, sess, _ := f.svc.BeginRegistration(f.ctx, f.st.Queries(), u)
		resp, _, _ := a.Register(opts, passkeytest.ES256)
		finish := func() error {
			return f.st.InTx(f.ctx, func(q *db.Queries) error {
				_, err := f.svc.FinishRegistration(f.ctx, q, u, sess, resp, "second")
				return err
			})
		}
		if err := finish(); err != nil {
			t.Fatalf("a second, different passkey must be allowed: %v", err)
		}
		// Replaying the same response must not register the key twice.
		if err := finish(); err == nil {
			t.Fatal("the same passkey was registered twice")
		}
		rows, _ := f.st.Queries().ListUserPasskeys(f.ctx, u.ID)
		if len(rows) != 2 {
			t.Fatalf("%d passkeys stored, want 2", len(rows))
		}
	})

	t.Run("nickname too long", func(t *testing.T) {
		opts, sess, _ := f.svc.BeginRegistration(f.ctx, f.st.Queries(), u)
		resp, _, _ := a.Register(opts, passkeytest.ES256)
		err := f.st.InTx(f.ctx, func(q *db.Queries) error {
			_, err := f.svc.FinishRegistration(f.ctx, q, u, sess, resp, string(make([]byte, 65)))
			return err
		})
		if err == nil {
			t.Fatal("over-long nickname accepted")
		}
	})

}
