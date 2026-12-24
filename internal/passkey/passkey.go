// Package passkey registers passkeys and signs people in with them
// (DESIGN.md section 6), on go-webauthn.
//
// Policy:
//   - Discoverable credentials and user verification are required: a passkey
//     alone is both factors, and sign-in needs no username.
//   - Registration offers ML-DSA first (ML-DSA-44/65/87), then EdDSA, ES256
//     and RS256, so a post-quantum authenticator is used the moment one exists
//     (section 14). None ship today.
//   - Attestation is not requested.
//   - Public keys are sealed under the key ring, bound to their credential:
//     with a classical key, a future quantum attacker holding the database
//     could otherwise derive the private key.
//   - A sign counter that goes backwards means a cloned authenticator: the
//     sign-in is refused and audited.
package passkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Errors a sign-in can end with. Their text is safe to show.
var (
	ErrUnknownPasskey = errors.New("this passkey is not registered here, or its account is not active")
	ErrCloned         = errors.New("this passkey's counter went backwards, which suggests it was copied; it has been refused")
	ErrVerification   = errors.New("the passkey could not be verified")
)

// Errors a registration can end with, besides ErrVerification.
var (
	ErrInvalidNickname   = errors.New("a passkey's name is too long")
	ErrAlreadyRegistered = errors.New("this passkey is already registered")
	ErrTooManyPasskeys   = fmt.Errorf("a person may hold at most %d passkeys", MaxPasskeys)
)

// MaxNicknameLen caps a passkey's nickname.
const MaxNicknameLen = 64

// MaxPasskeys is how many passkeys one person may hold. Every registration
// and sign-in for a person loads and unseals all of theirs.
const MaxPasskeys = 20

// Service performs WebAuthn ceremonies.
type Service struct {
	wa   *webauthn.WebAuthn
	ring *kek.Ring
}

// New returns a Service for passkeys bound to rpID, used from origin.
func New(rpID, rpName string, origin *url.URL, ring *kek.Ring) (*Service, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         rpName,
		RPOrigins:             []string{origin.String()},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: %w", err)
	}
	return &Service{wa: wa, ring: ring}, nil
}

// person adapts a user and their passkeys to go-webauthn.
type person struct {
	u     db.User
	creds []webauthn.Credential
	rows  map[string]uuid.UUID // webauthn ID -> credential row ID
}

func (p *person) WebAuthnID() []byte                         { return p.u.WebauthnHandle }
func (p *person) WebAuthnName() string                       { return p.u.Username }
func (p *person) WebAuthnCredentials() []webauthn.Credential { return p.creds }
func (p *person) WebAuthnDisplayName() string {
	if p.u.DisplayName != "" {
		return p.u.DisplayName
	}
	return p.u.Username
}

func (s *Service) load(ctx context.Context, q *db.Queries, u db.User) (*person, error) {
	rows, err := q.ListUserPasskeys(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	p := &person{u: u, rows: map[string]uuid.UUID{}}
	for _, r := range rows {
		pub, err := s.ring.Open(r.Passkey.PublicKey, sealContext(r.Credential.ID))
		if err != nil {
			return nil, fmt.Errorf("passkey %s: %w", r.Credential.ID, err)
		}
		transports := make([]protocol.AuthenticatorTransport, len(r.Passkey.Transports))
		for i, t := range r.Passkey.Transports {
			transports[i] = protocol.AuthenticatorTransport(t)
		}
		p.creds = append(p.creds, webauthn.Credential{
			ID: r.Passkey.WebauthnID, PublicKey: pub, AttestationFormat: r.Passkey.AttestationFmt,
			Transport: transports,
			Flags: webauthn.CredentialFlags{
				UserPresent: true, UserVerified: r.Passkey.UserVerified,
				BackupEligible: r.Passkey.BackupEligible, BackupState: r.Passkey.BackupState,
			},
			Authenticator: webauthn.Authenticator{AAGUID: r.Passkey.Aaguid[:], SignCount: uint32(r.Passkey.SignCount)}, //nolint:gosec // stored from a uint32
		})
		p.rows[string(r.Passkey.WebauthnID)] = r.Credential.ID
	}
	return p, nil
}

func sealContext(credentialID uuid.UUID) string { return "passkey-public-key:" + credentialID.String() }

// BeginRegistration returns the options for navigator.credentials.create and
// the session data to keep until FinishRegistration. The person's existing
// passkeys are excluded, so an authenticator is not registered twice. A
// person who holds MaxPasskeys already gets ErrTooManyPasskeys.
func (s *Service) BeginRegistration(ctx context.Context, q *db.Queries, u db.User) (options, session json.RawMessage, err error) {
	p, err := s.load(ctx, q, u)
	if err != nil {
		return nil, nil, err
	}
	if len(p.creds) >= MaxPasskeys {
		return nil, nil, ErrTooManyPasskeys
	}
	exclude := make([]protocol.CredentialDescriptor, len(p.creds))
	for i, c := range p.creds {
		exclude[i] = c.Descriptor()
	}
	creation, sd, err := s.wa.BeginRegistration(p,
		webauthn.WithCredentialParameters(webauthn.CredentialParametersPQCRecommendedL3()),
		webauthn.WithExclusions(exclude),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
	)
	if err != nil {
		return nil, nil, err
	}
	return marshalPair(creation, sd)
}

// Registered describes a newly registered passkey.
type Registered struct {
	CredentialID uuid.UUID
	Algorithm    webauthncose.COSEAlgorithmIdentifier
	// AAGUID is the authenticator model.
	AAGUID uuid.UUID
	Synced bool
}

// PostQuantum reports whether the passkey signs with ML-DSA.
func (r Registered) PostQuantum() bool { return IsPostQuantum(r.Algorithm) }

// PostQuantumAlgorithms are the COSE algorithms of post-quantum passkeys.
var PostQuantumAlgorithms = []webauthncose.COSEAlgorithmIdentifier{webauthncose.AlgMLDSA44, webauthncose.AlgMLDSA65, webauthncose.AlgMLDSA87}

// IsPostQuantum reports whether a COSE algorithm is post-quantum.
func IsPostQuantum(alg webauthncose.COSEAlgorithmIdentifier) bool {
	return slices.Contains(PostQuantumAlgorithms, alg)
}

// FinishRegistration verifies the browser's response and stores the passkey,
// in q's transaction, which should hold the person locked so that the
// MaxPasskeys check cannot race another registration.
func (s *Service) FinishRegistration(ctx context.Context, q *db.Queries, u db.User, session, response json.RawMessage, nickname string) (Registered, error) {
	if utf8.RuneCountInString(nickname) > MaxNicknameLen {
		return Registered{}, fmt.Errorf("%w: at most %d characters", ErrInvalidNickname, MaxNicknameLen)
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		return Registered{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return Registered{}, ErrVerification
	}
	p, err := s.load(ctx, q, u)
	if err != nil {
		return Registered{}, err
	}
	if len(p.creds) >= MaxPasskeys {
		return Registered{}, ErrTooManyPasskeys
	}
	cred, err := s.wa.CreateCredential(p, sd, parsed)
	if err != nil {
		return Registered{}, ErrVerification
	}
	if _, err := webauthncose.ParsePublicKey(cred.PublicKey); err != nil {
		return Registered{}, ErrVerification
	}
	alg := algorithmOf(cred.PublicKey)
	aaguid, err := uuid.FromBytes(cred.Authenticator.AAGUID)
	if err != nil {
		return Registered{}, ErrVerification
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Registered{}, err
	}
	if _, err := q.CreateCredential(ctx, db.CreateCredentialParams{ID: id, UserID: u.ID, Type: "passkey", Nickname: nickname}); err != nil {
		return Registered{}, err
	}
	sealed, err := s.ring.Seal(cred.PublicKey, sealContext(id))
	if err != nil {
		return Registered{}, err
	}
	transports := make([]string, len(cred.Transport))
	for i, t := range cred.Transport {
		transports[i] = string(t)
	}
	if err := q.CreatePasskey(ctx, db.CreatePasskeyParams{
		CredentialID: id, WebauthnID: cred.ID, PublicKey: sealed, Algorithm: int32(alg), //nolint:gosec // COSE identifiers are small
		Aaguid: aaguid, SignCount: int64(cred.Authenticator.SignCount), Transports: transports,
		UserVerified: cred.Flags.UserVerified, BackupEligible: cred.Flags.BackupEligible,
		BackupState: cred.Flags.BackupState, AttestationFmt: cred.AttestationFormat,
	}); err != nil {
		if store.IsUniqueViolation(err) {
			return Registered{}, ErrAlreadyRegistered
		}
		return Registered{}, err
	}
	return Registered{
		CredentialID: id, Algorithm: webauthncose.COSEAlgorithmIdentifier(alg),
		AAGUID: aaguid, Synced: cred.Flags.BackupEligible,
	}, nil
}

// BeginSignIn returns the options for navigator.credentials.get and the
// session data to keep. With conditional, the browser offers passkeys as
// autofill on the username field instead of a dialog.
func (s *Service) BeginSignIn(conditional bool) (options, session json.RawMessage, err error) {
	mediation := protocol.MediationDefault
	if conditional {
		mediation = protocol.MediationConditional
	}
	assertion, sd, err := s.wa.BeginDiscoverableMediatedLogin(mediation,
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, nil, err
	}
	return marshalPair(assertion, sd)
}

// SignedIn describes a successful passkey sign-in.
type SignedIn struct {
	User         db.User
	CredentialID uuid.UUID
	AAGUID       uuid.UUID
	Synced       bool
}

// AMR is the RFC 8176 authentication methods reference for the sign-in.
func (si SignedIn) AMR() []string { return AMR(si.Synced) }

// AMR is the RFC 8176 authentication methods reference for a user-verified
// passkey: "hwk" for a key bound to one device, "swk" for one a passkey
// manager syncs between devices.
func AMR(synced bool) []string {
	key := "hwk"
	if synced {
		key = "swk"
	}
	return []string{key, "user", "mfa"}
}

// FinishSignIn verifies the browser's response, finds whose passkey it is,
// and records its use, in q's transaction. Only active people can sign in.
func (s *Service) FinishSignIn(ctx context.Context, q *db.Queries, session, response json.RawMessage) (SignedIn, error) {
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		return SignedIn{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return SignedIn{}, ErrVerification
	}
	var found *person
	var lookupErr error
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := q.GetUserByWebAuthnHandle(ctx, userHandle)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && u.Status != "active") {
			lookupErr = ErrUnknownPasskey
			return nil, lookupErr
		}
		if err != nil {
			lookupErr = err
			return nil, err
		}
		p, err := s.load(ctx, q, u)
		if err != nil {
			lookupErr = err
			return nil, err
		}
		if _, ok := p.rows[string(rawID)]; !ok {
			lookupErr = ErrUnknownPasskey
			return nil, lookupErr
		}
		found = p
		return p, nil
	}
	_, cred, err := s.wa.ValidatePasskeyLogin(handler, sd, parsed)
	if err != nil {
		if lookupErr != nil {
			return SignedIn{}, lookupErr
		}
		return SignedIn{}, ErrVerification
	}
	rowID := found.rows[string(cred.ID)]
	aaguid, _ := uuid.FromBytes(cred.Authenticator.AAGUID)
	si := SignedIn{User: found.u, CredentialID: rowID, AAGUID: aaguid, Synced: cred.Flags.BackupEligible}
	if cred.Authenticator.CloneWarning {
		return si, ErrCloned
	}
	if err := q.RecordPasskeyUse(ctx, db.RecordPasskeyUseParams{
		CredentialID: rowID, SignCount: int64(cred.Authenticator.SignCount), BackupState: cred.Flags.BackupState,
	}); err != nil {
		return SignedIn{}, err
	}
	return si, nil
}

func marshalPair(options any, session *webauthn.SessionData) (json.RawMessage, json.RawMessage, error) {
	o, err := json.Marshal(options)
	if err != nil {
		return nil, nil, err
	}
	sd, err := json.Marshal(session)
	return o, sd, err
}

// algorithmOf reads the COSE "alg" parameter (label 3) from a key.
func algorithmOf(cose []byte) int64 {
	var m map[int64]any
	if err := webauthncbor.Unmarshal(cose, &m); err != nil {
		return 0
	}
	switch v := m[3].(type) {
	case int64:
		return v
	case uint64:
		return int64(v) //nolint:gosec // COSE identifiers are small
	}
	return 0
}
