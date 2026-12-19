package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

func keyOut(k directory.ClientKey) apigen.Key {
	out := apigen.Key{
		Id: k.ID, Kind: apigen.KeyKind(k.Kind), Description: k.Description,
		CreateTime: k.CreateTime, ExpireTime: k.Expiry, LastUseTime: k.LastUsed,
	}
	if k.Kind == directory.KeyPublicKey {
		out.Algorithm, out.Kid = &k.Algorithm, &k.KeyID
		var jwk map[string]any
		if json.Unmarshal(k.PublicJWK, &jwk) == nil {
			out.Jwk = &jwk
		}
	}
	return out
}

// listKeys answers with an owner's keys; exists reports a missing owner.
func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, owner directory.ClientOwner, exists func() error) {
	if err := exists(); err != nil {
		s.fail(w, r, err)
		return
	}
	keys, err := s.dir.ListClientKeys(r.Context(), owner)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.KeyList{Items: make([]apigen.Key, len(keys))}
	for i, k := range keys {
		out.Items[i] = keyOut(k)
	}
	writeJSON(w, http.StatusOK, out)
}

// sendCreatedKey answers with a new key and, for a secret, its only copy.
func sendCreatedKey(w http.ResponseWriter, k directory.ClientKey, secret string) {
	out := compose[apigen.CreatedKey](keyOut(k))
	if secret != "" {
		out.Secret = &secret
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request, writers []string, owner directory.ClientOwner) {
	c, ok := s.allow(w, r, writers)
	if !ok {
		return
	}
	var f apigen.KeyFields
	if err := decode(w, r, mediaJSON, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	switch f.Kind {
	case apigen.Secret:
		if f.Jwk != nil {
			s.fail(w, r, problemInvalid("jwk", "a secret has no jwk: Katra makes the secret"))
			return
		}
		k, secret, err := s.dir.AddSecret(r.Context(), c.actor, owner, deref(f.Description), f.ExpireTime)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		sendCreatedKey(w, k, secret)
	case apigen.PublicKey:
		if f.Jwk == nil {
			s.fail(w, r, problemInvalid("jwk", "required for a public key"))
			return
		}
		raw, err := json.Marshal(*f.Jwk)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		k, err := s.dir.AddPublicKey(r.Context(), c.actor, owner, raw, deref(f.Description), f.ExpireTime)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		sendCreatedKey(w, k, "")
	default:
		s.fail(w, r, problemInvalid("kind", "secret or public_key"))
	}
}

func (s *Server) rotateSecret(w http.ResponseWriter, r *http.Request, writers []string, owner directory.ClientOwner) {
	c, ok := s.allow(w, r, writers)
	if !ok {
		return
	}
	var f apigen.RotateSecret
	if err := decode(w, r, mediaJSON, &f); err != nil {
		s.fail(w, r, err)
		return
	}
	overlap := time.Duration(deref(f.KeepPreviousFor)) * time.Second
	k, secret, err := s.dir.RotateSecret(r.Context(), c.actor, owner, deref(f.Description), f.ExpireTime, overlap)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sendCreatedKey(w, k, secret)
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request, writers []string, owner directory.ClientOwner, key uuid.UUID) {
	c, ok := s.allow(w, r, writers)
	if !ok {
		return
	}
	if err := s.dir.DeleteClientKey(r.Context(), c.actor, owner, key); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
