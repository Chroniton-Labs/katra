// Package passkeytest is a software WebAuthn authenticator for tests. It
// answers the same JSON options a browser receives with the same JSON a
// browser sends back (PublicKeyCredential.toJSON()), using ES256 or ML-DSA
// keys, so Katra's passkey handling can be tested end to end, the
// post-quantum path included, without a browser or a real authenticator.
package passkeytest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// COSE algorithm identifiers.
const (
	ES256     = -7
	MLDSA65   = -49
	flagUP    = 0x01
	flagUV    = 0x04
	flagBE    = 0x08
	flagBS    = 0x10
	flagAT    = 0x40
	coseEC2   = 2
	coseAKP   = 7
	curveP256 = 1
)

// Authenticator holds passkeys, one per Register call.
type Authenticator struct {
	Origin string
	// AAGUID identifies the authenticator model.
	AAGUID [16]byte
	// SkipUV leaves out user verification, as a security key without a PIN
	// would.
	SkipUV bool
	// Synced marks passkeys as backed up (BE and BS flags), as a platform
	// passkey manager's would be.
	Synced bool
	keys   []*Key
}

// Key is one passkey.
type Key struct {
	ID         []byte
	UserHandle []byte
	RPID       string
	Alg        int
	Count      uint32
	signer     crypto.Signer
}

// New returns an authenticator for pages on origin.
func New(origin string) *Authenticator { return &Authenticator{Origin: origin} }

// Keys returns the passkeys created so far.
func (a *Authenticator) Keys() []*Key { return a.keys }

type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		PubKeyCredParams []struct {
			Alg int `json:"alg"`
		} `json:"pubKeyCredParams"`
	} `json:"publicKey"`
}

// Register answers credential creation options (the JSON for
// navigator.credentials.create) with a new passkey of algorithm alg, which
// must be among the algorithms the options offer.
func (a *Authenticator) Register(optionsJSON []byte, alg int) (json.RawMessage, *Key, error) {
	var opts creationOptions
	if err := json.Unmarshal(optionsJSON, &opts); err != nil {
		return nil, nil, err
	}
	offered := false
	for _, p := range opts.PublicKey.PubKeyCredParams {
		offered = offered || p.Alg == alg
	}
	if !offered {
		return nil, nil, fmt.Errorf("algorithm %d not offered", alg)
	}
	handle, err := base64.RawURLEncoding.DecodeString(opts.PublicKey.User.ID)
	if err != nil {
		return nil, nil, err
	}
	k := &Key{ID: random(32), UserHandle: handle, RPID: opts.PublicKey.RP.ID, Alg: alg}
	var cose []byte
	switch alg {
	case ES256:
		sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		k.signer = sk
		pub, err := sk.PublicKey.Bytes() // 0x04 || X || Y
		if err != nil {
			return nil, nil, err
		}
		cose, err = webauthncbor.Marshal(map[int]any{1: coseEC2, 3: ES256, -1: curveP256, -2: pub[1:33], -3: pub[33:65]})
		if err != nil {
			return nil, nil, err
		}
	case MLDSA65:
		sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, nil, err
		}
		k.signer = sk
		cose, err = webauthncbor.Marshal(map[int]any{1: coseAKP, 3: MLDSA65, -1: sk.PublicKey().Bytes()})
		if err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, fmt.Errorf("algorithm %d not supported", alg)
	}

	authData := a.authData(k.RPID, flagAT, 0)
	authData = append(authData, a.AAGUID[:]...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(k.ID))) //nolint:gosec // 32-byte IDs
	authData = append(authData, k.ID...)
	authData = append(authData, cose...)
	attObj, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		return nil, nil, err
	}
	clientData := a.clientData("webauthn.create", opts.PublicKey.Challenge)
	a.keys = append(a.keys, k)
	out, err := json.Marshal(map[string]any{
		"id": b64(k.ID), "rawId": b64(k.ID), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON": b64(clientData), "attestationObject": b64(attObj),
			"transports": []string{"internal", "hybrid"},
		},
		"clientExtensionResults": map[string]any{},
	})
	return out, k, err
}

type requestOptions struct {
	PublicKey struct {
		Challenge        string `json:"challenge"`
		RPID             string `json:"rpId"`
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
	} `json:"publicKey"`
}

// SignIn answers credential request options (navigator.credentials.get) with
// an assertion from k. Tampered flips a bit of the signature.
func (a *Authenticator) SignIn(optionsJSON []byte, k *Key) (json.RawMessage, error) {
	var opts requestOptions
	if err := json.Unmarshal(optionsJSON, &opts); err != nil {
		return nil, err
	}
	if opts.PublicKey.RPID != k.RPID {
		return nil, errors.New("the passkey belongs to a different RP ID")
	}
	k.Count++
	authData := a.authData(k.RPID, 0, k.Count)
	clientData := a.clientData("webauthn.get", opts.PublicKey.Challenge)
	sig, err := k.sign(authData, clientData)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id": b64(k.ID), "rawId": b64(k.ID), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON": b64(clientData), "authenticatorData": b64(authData),
			"signature": b64(sig), "userHandle": b64(k.UserHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
}

// Tamper changes one byte of a response's signature.
func Tamper(response json.RawMessage) json.RawMessage {
	var m map[string]any
	_ = json.Unmarshal(response, &m)
	r := m["response"].(map[string]any)
	sig, _ := base64.RawURLEncoding.DecodeString(r["signature"].(string))
	sig[len(sig)/2] ^= 0xff
	r["signature"] = b64(sig)
	out, _ := json.Marshal(m)
	return out
}

func (k *Key) sign(authData, clientData []byte) ([]byte, error) {
	cdh := sha256.Sum256(clientData)
	msg := append(append([]byte(nil), authData...), cdh[:]...)
	switch k.Alg {
	case ES256:
		h := sha256.Sum256(msg)
		return ecdsa.SignASN1(rand.Reader, k.signer.(*ecdsa.PrivateKey), h[:])
	case MLDSA65:
		return k.signer.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	return nil, errors.New("unsupported algorithm")
}

func (a *Authenticator) authData(rpID string, extraFlags byte, count uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	flags := flagUP | extraFlags
	if !a.SkipUV {
		flags |= flagUV
	}
	if a.Synced {
		flags |= flagBE | flagBS
	}
	out := append([]byte(nil), rpHash[:]...)
	out = append(out, flags)
	return binary.BigEndian.AppendUint32(out, count)
}

func (a *Authenticator) clientData(typ, challenge string) []byte {
	out, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return out
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
