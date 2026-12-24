package api

import (
	"net/http"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/pqtls"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// GetPostQuantum is GET /post-quantum: every place Katra knows of where the
// installation is, or is not, post-quantum (DESIGN.md section 14).
func (s *Server) GetPostQuantum(w http.ResponseWriter, r *http.Request) {
	ctx, q := r.Context(), s.st.Queries()
	apps, err := q.SigningApplications(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	algs := make([]int32, len(passkey.PostQuantumAlgorithms))
	for i, a := range passkey.PostQuantumAlgorithms {
		algs[i] = int32(a) //nolint:gosec // COSE algorithm identifiers are small
	}
	keys, err := q.PasskeyAlgorithms(ctx, algs)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	people, err := q.ClassicalOnlyPeople(ctx, algs)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	classicalKeys, err := q.ClassicalClientKeys(ctx, db.ClassicalClientKeysParams{PostQuantum: string(signing.MLDSA65), Now: s.now()})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apigen.PostQuantum{
		TokensRequired: s.config.RequirePostQuantum, ClassicalApplications: []apigen.NamedRef{}, Signing: []apigen.SigningUse{},
		ClassicalKeys: make([]apigen.ClassicalKey, len(classicalKeys)),
	}
	for i, k := range classicalKeys {
		owner := apigen.KeyOwnerServiceAccount
		if k.IsApplication {
			owner = apigen.KeyOwnerApplication
		}
		out.ClassicalKeys[i] = apigen.ClassicalKey{OwnerType: owner, Owner: apigen.NamedRef{Id: k.OwnerID, Name: k.OwnerName}, Algorithm: k.KeyAlgorithm}
	}
	out.Passkeys.ClassicalOnly = make([]apigen.NamedRef, len(people))
	for i, p := range people {
		out.Passkeys.ClassicalOnly[i] = apigen.NamedRef{Id: p.ID, Name: p.Name}
	}
	out.Tls.Terminated, out.Tls.Required = s.config.TLSTerminated, s.config.TLSRequirePostQuantum
	out.Database.KeyExchange = s.st.KeyExchange()
	out.Database.PostQuantum = pqtls.NamesPostQuantum(out.Database.KeyExchange)
	out.Database.Required = s.config.DatabaseRequirePostQuantum
	out.Passkeys.PostQuantum, out.Passkeys.Classical = int(keys.PostQuantum), int(keys.Classical)
	uses := map[string]int{}
	for _, a := range apps {
		if a.ID == directory.ConsoleID && s.config.ConsoleDisabled {
			continue
		}
		uses[a.SigningAlgorithm]++
		if !signing.Algorithm(a.SigningAlgorithm).PostQuantum() {
			out.ClassicalApplications = append(out.ClassicalApplications, apigen.NamedRef{Id: a.ID, Name: a.Name})
		}
	}
	for _, alg := range signing.Algorithms {
		if n := uses[string(alg)]; n > 0 {
			out.Signing = append(out.Signing, apigen.SigningUse{Algorithm: string(alg), PostQuantum: alg.PostQuantum(), Applications: n})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// GetGettingStarted is GET /me/getting-started, for those who can do what it
// asks for.
func (s *Server) GetGettingStarted(w http.ResponseWriter, r *http.Request) {
	c, ok := s.allow(w, r, adminWriters)
	if !ok {
		return
	}
	g, err := s.st.Queries().GettingStarted(r.Context(), db.GettingStartedParams{UserID: c.subject.ID, ConsoleID: directory.ConsoleID})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apigen.GettingStarted{Dismissed: g.Dismissed, Steps: []apigen.GettingStartedStep{
		{Step: apigen.StepBackup, Done: g.Backup}, {Step: apigen.StepPerson, Done: g.Person},
		{Step: apigen.StepGroup, Done: g.Group}, {Step: apigen.StepApplication, Done: g.Application},
		{Step: apigen.StepBranding, Done: g.Branding},
	}})
}

// DismissGettingStarted is PUT /me/getting-started.
func (s *Server) DismissGettingStarted(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Dismissed *bool `json:"dismissed"`
	}
	err := decode(w, r, mediaJSON, &body)
	if err == nil && body.Dismissed == nil {
		err = &directory.InvalidError{Field: "dismissed", Reason: "required"}
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.Queries().SetStarted(r.Context(), db.SetStartedParams{UserID: me(r).subject.ID, Started: *body.Dismissed}); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
