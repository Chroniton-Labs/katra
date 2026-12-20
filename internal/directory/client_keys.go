package directory

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Client key kinds.
const (
	KeySecret    = "secret"     // client_secret_basic
	KeyPublicKey = "public_key" // private_key_jwt
)

// MaxClientKeys is how many keys one application or service account may hold:
// enough to rotate without a gap, few enough to notice a leak.
const MaxClientKeys = 10

// SecretPrefix starts every client secret, so secret scanners recognise one.
const SecretPrefix = "katra_cs_"

// ClientOwner is the application or the service account a key belongs to.
// Exactly one is set.
type ClientOwner struct {
	Application    *uuid.UUID
	ServiceAccount *uuid.UUID
}

func (o ClientOwner) target() (string, string) {
	if o.Application != nil {
		return "application", o.Application.String()
	}
	if o.ServiceAccount != nil {
		return "service_account", o.ServiceAccount.String()
	}
	return "", ""
}

// ClientKey is a key as it may be shown: never the secret or its hash.
type ClientKey struct {
	ID          uuid.UUID
	Kind        string
	Algorithm   string          // public keys only
	KeyID       string          // public keys only: the JWK "kid"
	PublicJWK   json.RawMessage // public keys only
	Description string
	CreateTime  time.Time
	Expiry      *time.Time
	LastUsed    *time.Time
}

func clientKeyFrom(k db.ClientKey) ClientKey {
	out := ClientKey{
		ID: k.ID, Kind: k.Kind, Description: k.Description, CreateTime: k.CreateTime,
		Expiry: k.Expiry, LastUsed: k.LastUsed, PublicJWK: k.PublicJwk,
	}
	if k.Algorithm != nil {
		out.Algorithm = *k.Algorithm
	}
	if len(k.PublicJwk) > 0 {
		var jwk struct {
			KID string `json:"kid"`
		}
		_ = json.Unmarshal(k.PublicJwk, &jwk)
		out.KeyID = jwk.KID
	}
	return out
}

// HashSecret is how a client secret is stored and looked up.
func HashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// reservedOwner refuses key changes for the built-in console.
func reservedOwner(o ClientOwner) error {
	if o.Application != nil && *o.Application == ConsoleID {
		return ErrReserved
	}
	return nil
}

// checkOwnerExists confirms the owner exists.
func checkOwnerExists(ctx context.Context, q *db.Queries, o ClientOwner) error {
	switch {
	case o.Application != nil && o.ServiceAccount == nil:
		_, err := q.GetApplication(ctx, *o.Application)
		return err
	case o.ServiceAccount != nil && o.Application == nil:
		_, err := q.GetServiceAccount(ctx, *o.ServiceAccount)
		return err
	}
	return invalid("owner", "exactly one of application and service account")
}

// checkOwner confirms the owner exists and may hold a key of kind.
func checkOwner(ctx context.Context, q *db.Queries, o ClientOwner, kind string) error {
	switch {
	case o.Application != nil && o.ServiceAccount == nil:
		app, err := q.GetApplication(ctx, *o.Application)
		if err != nil {
			return err
		}
		want := map[string]string{"client_secret_basic": KeySecret, "private_key_jwt": KeyPublicKey}[app.TokenEndpointAuthMethod]
		if want == "" {
			return invalid("kind", "a public client (token_endpoint_auth_method none) has no keys")
		}
		if kind != want {
			return invalid("kind", "this application authenticates with %s, so its keys are of kind %s", app.TokenEndpointAuthMethod, want)
		}
	case o.ServiceAccount != nil && o.Application == nil:
		if _, err := q.GetServiceAccount(ctx, *o.ServiceAccount); err != nil {
			return err
		}
	default:
		return invalid("owner", "exactly one of application and service account")
	}
	n, err := q.CountClientKeys(ctx, db.CountClientKeysParams{ApplicationID: o.Application, ServiceAccountID: o.ServiceAccount})
	if err != nil {
		return err
	}
	if n >= MaxClientKeys {
		return invalid("keys", "at most %d; delete an old one first", MaxClientKeys)
	}
	return nil
}

func checkExpiry(expiry *time.Time) error {
	if expiry != nil && !expiry.After(time.Now()) {
		return invalid("expiry", "must be in the future")
	}
	return nil
}

// AddSecret makes a client secret and returns it. This is the only time the
// secret exists outside the caller: Katra keeps its hash.
func (d *Directory) AddSecret(ctx context.Context, actor audit.Actor, owner ClientOwner, description string, expiry *time.Time) (ClientKey, string, error) {
	return d.newSecret(ctx, actor, owner, description, expiry, nil)
}

// MaxSecretOverlap is the longest RotateSecret keeps the old secrets working.
const MaxSecretOverlap = 30 * 24 * time.Hour

// RotateSecret makes a new client secret and retires the owner's others:
// at once when overlap is zero, otherwise after overlap (they keep an
// earlier expiry), so clients can switch over without a gap.
func (d *Directory) RotateSecret(ctx context.Context, actor audit.Actor, owner ClientOwner, description string, expiry *time.Time, overlap time.Duration) (ClientKey, string, error) {
	if overlap < 0 || overlap > MaxSecretOverlap {
		return ClientKey{}, "", invalid("keep_previous_for", "between 0 and %d seconds", int(MaxSecretOverlap/time.Second))
	}
	return d.newSecret(ctx, actor, owner, description, expiry, &overlap)
}

// newSecret adds a secret; with overlap set, it also retires the others.
func (d *Directory) newSecret(ctx context.Context, actor audit.Actor, owner ClientOwner, description string, expiry *time.Time, overlap *time.Duration) (ClientKey, string, error) {
	if err := reservedOwner(owner); err != nil {
		return ClientKey{}, "", err
	}
	if err := checkDescription(description); err != nil {
		return ClientKey{}, "", err
	}
	if err := checkExpiry(expiry); err != nil {
		return ClientKey{}, "", err
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	secret := SecretPrefix + base64.RawURLEncoding.EncodeToString(raw)
	id := newID()
	var out ClientKey
	err := d.tx(ctx, func(q *db.Queries) error {
		var retired int64
		if overlap != nil && *overlap == 0 {
			// Delete first, so a full set of keys can still be rotated.
			if err := checkOwnerExists(ctx, q, owner); err != nil {
				return err
			}
			n, err := q.DeleteOtherSecrets(ctx, db.DeleteOtherSecretsParams{Keep: id, ApplicationID: owner.Application, ServiceAccountID: owner.ServiceAccount})
			if err != nil {
				return err
			}
			retired = n
		}
		if err := checkOwner(ctx, q, owner, KeySecret); err != nil {
			return err
		}
		k, err := q.CreateClientKey(ctx, db.CreateClientKeyParams{
			ID: id, ApplicationID: owner.Application, ServiceAccountID: owner.ServiceAccount,
			Kind: KeySecret, SecretHash: HashSecret(secret), Description: description, Expiry: expiry,
		})
		if err != nil {
			return err
		}
		out = clientKeyFrom(k)
		action, details := "client_key.create", map[string]any{"key_id": k.ID.String(), "kind": KeySecret}
		if overlap != nil {
			if *overlap > 0 {
				n, err := q.ExpireOtherSecrets(ctx, db.ExpireOtherSecretsParams{
					Expiry: time.Now().Add(*overlap), Keep: id, ApplicationID: owner.Application, ServiceAccountID: owner.ServiceAccount,
				})
				if err != nil {
					return err
				}
				retired = n
			}
			action = "client_key.rotate"
			details["retired"], details["overlap_seconds"] = retired, int64(*overlap/time.Second)
		}
		typ, oid := owner.target()
		return d.rec.Record(ctx, q, actor.Event(action, typ, oid, details))
	})
	if err != nil {
		return ClientKey{}, "", err
	}
	return out, secret, nil
}

// AddPublicKey registers a public key, as a JWK, for private_key_jwt. Its
// "alg" must be set and match the key: ML-DSA-65, RS256 (2048 bits or more),
// ES256 (P-256) or EdDSA (Ed25519). A missing "kid" becomes the key's RFC 7638
// thumbprint.
func (d *Directory) AddPublicKey(ctx context.Context, actor audit.Actor, owner ClientOwner, jwkJSON []byte, description string, expiry *time.Time) (ClientKey, error) {
	if err := reservedOwner(owner); err != nil {
		return ClientKey{}, err
	}
	if err := checkDescription(description); err != nil {
		return ClientKey{}, err
	}
	if err := checkExpiry(expiry); err != nil {
		return ClientKey{}, err
	}
	jwk, alg, err := parsePublicJWK(jwkJSON)
	if err != nil {
		return ClientKey{}, err
	}
	canonical, err := json.Marshal(jwk)
	if err != nil {
		return ClientKey{}, invalid("public_jwk", "%v", err)
	}
	algorithm := string(alg)
	var out ClientKey
	err = d.tx(ctx, func(q *db.Queries) error {
		if err := checkOwner(ctx, q, owner, KeyPublicKey); err != nil {
			return err
		}
		k, err := q.CreateClientKey(ctx, db.CreateClientKeyParams{
			ID: newID(), ApplicationID: owner.Application, ServiceAccountID: owner.ServiceAccount,
			Kind: KeyPublicKey, PublicJwk: canonical, Algorithm: &algorithm, Description: description, Expiry: expiry,
		})
		if err != nil {
			return err
		}
		out = clientKeyFrom(k)
		typ, id := owner.target()
		return d.rec.Record(ctx, q, actor.Event("client_key.create", typ, id, map[string]any{
			"key_id": k.ID.String(), "kind": KeyPublicKey, "algorithm": algorithm, "kid": jwk.KeyID,
			"post_quantum": alg.PostQuantum(),
		}))
	})
	return out, err
}

func parsePublicJWK(raw []byte) (jose.JSONWebKey, signing.Algorithm, error) {
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(raw); err != nil {
		return jwk, "", invalid("public_jwk", "not a JWK: %v", err)
	}
	if !jwk.IsPublic() {
		return jwk, "", invalid("public_jwk", "send only the public key")
	}
	if !jwk.Valid() {
		return jwk, "", invalid("public_jwk", "not a valid key")
	}
	alg := signing.Algorithm(jwk.Algorithm)
	ok := false
	switch k := jwk.Key.(type) {
	case *mldsa.PublicKey:
		ok = alg == signing.MLDSA65
	case *rsa.PublicKey:
		ok = alg == signing.RS256 && k.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		ok = alg == signing.ES256 && k.Curve == elliptic.P256()
	case ed25519.PublicKey:
		ok = alg == signing.EdDSA
	}
	if !ok {
		return jwk, "", invalid("public_jwk", `"alg" must be ML-DSA-65, RS256 (at least 2048 bits), ES256 (P-256) or EdDSA (Ed25519), matching the key`)
	}
	if jwk.Use != "" && jwk.Use != "sig" {
		return jwk, "", invalid("public_jwk", `"use" must be "sig"`)
	}
	jwk.Use = "sig"
	if strings.TrimSpace(jwk.KeyID) == "" {
		t, err := jwk.Thumbprint(crypto.SHA256)
		if err != nil {
			return jwk, "", invalid("public_jwk", "%v", err)
		}
		jwk.KeyID = base64.RawURLEncoding.EncodeToString(t)
	}
	jwk.Certificates = nil
	return jwk, alg, nil
}

// ListClientKeys lists an owner's keys.
func (d *Directory) ListClientKeys(ctx context.Context, owner ClientOwner) ([]ClientKey, error) {
	rows, err := d.st.Queries().ListClientKeys(ctx, db.ListClientKeysParams{ApplicationID: owner.Application, ServiceAccountID: owner.ServiceAccount})
	out := make([]ClientKey, len(rows))
	for i, k := range rows {
		out[i] = clientKeyFrom(k)
	}
	return out, mapErr(err)
}

// DeleteClientKey deletes one of an owner's keys. It takes effect at once.
func (d *Directory) DeleteClientKey(ctx context.Context, actor audit.Actor, owner ClientOwner, keyID uuid.UUID) error {
	if err := reservedOwner(owner); err != nil {
		return err
	}
	return d.tx(ctx, func(q *db.Queries) error {
		k, err := q.GetClientKey(ctx, keyID)
		if err != nil {
			return err
		}
		if !sameID(k.ApplicationID, owner.Application) || !sameID(k.ServiceAccountID, owner.ServiceAccount) {
			return ErrNotFound
		}
		if _, err := q.DeleteClientKey(ctx, keyID); err != nil {
			return err
		}
		typ, id := owner.target()
		return d.rec.Record(ctx, q, actor.Event("client_key.delete", typ, id, map[string]any{"key_id": keyID.String()}))
	})
}

func sameID(a, b *uuid.UUID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// ErrBadCredentials is any client authentication failure. Callers say nothing
// more specific to the client.
var ErrBadCredentials = errors.New("client authentication failed")

// SecretOwner returns the key a client secret belongs to, if it is current and
// belongs to the client named clientID.
func (d *Directory) SecretOwner(ctx context.Context, clientID uuid.UUID, secret string) (ClientKey, error) {
	if !strings.HasPrefix(secret, SecretPrefix) {
		return ClientKey{}, ErrBadCredentials
	}
	k, err := d.st.Queries().GetClientKeyBySecretHash(ctx, HashSecret(secret))
	if err != nil {
		if errors.Is(mapErr(err), ErrNotFound) {
			return ClientKey{}, ErrBadCredentials
		}
		return ClientKey{}, mapErr(err)
	}
	if !sameID(k.ServiceAccountID, &clientID) && !sameID(k.ApplicationID, &clientID) {
		return ClientKey{}, ErrBadCredentials
	}
	return clientKeyFrom(k), nil
}

// VerificationKey is a client's public key, ready to verify an assertion.
type VerificationKey struct {
	ID  uuid.UUID
	JWK jose.JSONWebKey
}

// ActivePublicKeys returns an owner's current public keys.
func (d *Directory) ActivePublicKeys(ctx context.Context, owner ClientOwner) ([]VerificationKey, error) {
	rows, err := d.st.Queries().ListActivePublicKeys(ctx, db.ListActivePublicKeysParams{
		ApplicationID: owner.Application, ServiceAccountID: owner.ServiceAccount,
	})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]VerificationKey, 0, len(rows))
	for _, r := range rows {
		var jwk jose.JSONWebKey
		if err := jwk.UnmarshalJSON(r.PublicJwk); err != nil {
			continue
		}
		out = append(out, VerificationKey{ID: r.ID, JWK: jwk})
	}
	return out, nil
}

// TouchClientKey records that a key was just used.
func (d *Directory) TouchClientKey(ctx context.Context, id uuid.UUID) error {
	return mapErr(d.st.Queries().TouchClientKey(ctx, id))
}
