package api

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

func serviceAccountFields(s directory.ServiceAccountSpec) apigen.ServiceAccountFields {
	return apigen.ServiceAccountFields{Name: s.Name, Description: &s.Description, Labels: labelsOut(s.Labels), Disabled: &s.Disabled}
}

func (s *Server) serviceAccountResource() *resource[apigen.ServiceAccountFields, directory.ServiceAccountSpec, directory.ServiceAccount] {
	spec := func(a directory.ServiceAccount) directory.ServiceAccountSpec {
		return directory.ServiceAccountSpec{Name: a.Name, Description: a.Description, Labels: a.Labels, Disabled: a.Disabled}
	}
	return &resource[apigen.ServiceAccountFields, directory.ServiceAccountSpec, directory.ServiceAccount]{
		path:     "/service-accounts/",
		writers:  adminWriters,
		get:      s.dir.GetServiceAccount,
		byName:   s.dir.GetServiceAccountByName,
		list:     s.dir.ListServiceAccounts,
		create:   s.dir.CreateServiceAccount,
		update:   s.dir.UpdateServiceAccount,
		delete:   s.dir.DeleteServiceAccount,
		id:       func(a directory.ServiceAccount) uuid.UUID { return a.ID },
		version:  func(a directory.ServiceAccount) int64 { return a.Version },
		spec:     spec,
		toFields: serviceAccountFields,
		fromFields: func(f apigen.ServiceAccountFields) (directory.ServiceAccountSpec, error) {
			return directory.ServiceAccountSpec{
				Name: f.Name, Description: deref(f.Description), Labels: deref(f.Labels), Disabled: deref(f.Disabled),
			}, nil
		},
		summarize: s.serviceAccountSummaries,
		render: func(a directory.ServiceAccount) any {
			return compose[apigen.ServiceAccount](serviceAccountFields(spec(a)),
				apigen.Metadata{Id: a.ID, Etag: etag(a.Version), CreateTime: a.CreateTime, UpdateTime: a.UpdateTime},
				map[string]string{"client_id": a.ID.String()})
		},
	}
}

// ListServiceAccounts is GET /service-accounts.
func (s *Server) ListServiceAccounts(w http.ResponseWriter, r *http.Request, p apigen.ListServiceAccountsParams) {
	s.serviceAccounts.doList(s, w, r, p.PageSize, p.PageToken, p.Name, p.Q, p.Summary)
}

// CreateServiceAccount is POST /service-accounts.
func (s *Server) CreateServiceAccount(w http.ResponseWriter, r *http.Request) {
	s.serviceAccounts.doCreate(s, w, r)
}

// GetServiceAccount is GET /service-accounts/{id}.
func (s *Server) GetServiceAccount(w http.ResponseWriter, r *http.Request, id apigen.ServiceAccountID) {
	s.serviceAccounts.doGet(s, w, r, id)
}

// ReplaceServiceAccount is PUT /service-accounts/{id}.
func (s *Server) ReplaceServiceAccount(w http.ResponseWriter, r *http.Request, id apigen.ServiceAccountID, p apigen.ReplaceServiceAccountParams) {
	s.serviceAccounts.doReplace(s, w, r, id, p.IfMatch)
}

// PatchServiceAccount is PATCH /service-accounts/{id}.
func (s *Server) PatchServiceAccount(w http.ResponseWriter, r *http.Request, id apigen.ServiceAccountID, p apigen.PatchServiceAccountParams) {
	s.serviceAccounts.doPatch(s, w, r, id, p.IfMatch)
}

// DeleteServiceAccount is DELETE /service-accounts/{id}.
func (s *Server) DeleteServiceAccount(w http.ResponseWriter, r *http.Request, id apigen.ServiceAccountID, p apigen.DeleteServiceAccountParams) {
	s.serviceAccounts.doDelete(s, w, r, id, p.IfMatch)
}

func saOwner(id uuid.UUID) directory.ClientOwner { return directory.ClientOwner{ServiceAccount: &id} }

// ListServiceAccountKeys is GET /service-accounts/{id}/keys.
func (s *Server) ListServiceAccountKeys(w http.ResponseWriter, r *http.Request, id apigen.ServiceAccountID) {
	s.listKeys(w, r, saOwner(id), func() error { _, err := s.dir.GetServiceAccount(r.Context(), id); return err })
}

// CreateServiceAccountKey is POST /service-accounts/{id}/keys.
func (s *Server) CreateServiceAccountKey(w http.ResponseWriter, r *http.Request, id apigen.ServiceAccountID) {
	s.createKey(w, r, adminWriters, saOwner(id))
}

// RotateServiceAccountSecret is POST /service-accounts/{id}/keys:rotateSecret.
func (s *Server) RotateServiceAccountSecret(w http.ResponseWriter, r *http.Request, id apigen.ServiceAccountID) {
	s.rotateSecret(w, r, adminWriters, saOwner(id))
}

// DeleteServiceAccountKey is DELETE /service-accounts/{id}/keys/{key_id}.
func (s *Server) DeleteServiceAccountKey(w http.ResponseWriter, r *http.Request, id apigen.ServiceAccountID, key apigen.KeyID) {
	s.deleteKey(w, r, adminWriters, saOwner(id), key)
}
