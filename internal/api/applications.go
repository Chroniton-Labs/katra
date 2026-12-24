package api

import (
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

func secondsOut(d time.Duration) *int { return ptr(int(d / time.Second)) }

func secondsIn(p *int) time.Duration { return time.Duration(deref(p)) * time.Second }

func applicationFields(a directory.ApplicationSpec) apigen.ApplicationFields {
	return apigen.ApplicationFields{
		Name:                    a.Name,
		DisplayName:             &a.DisplayName,
		Description:             &a.Description,
		Labels:                  labelsOut(a.Labels),
		Type:                    apigen.ApplicationType(a.Type),
		RedirectUris:            typed[string](a.RedirectURIs),
		PostLogoutRedirectUris:  typed[string](a.PostLogoutRedirectURIs),
		GrantTypes:              typed[apigen.GrantType](a.GrantTypes),
		Scopes:                  typed[apigen.Scope](a.Scopes),
		TokenEndpointAuthMethod: ptr(apigen.TokenEndpointAuthMethod(a.TokenEndpointAuthMethod)),
		SigningAlgorithm:        ptr(apigen.SigningAlgorithm(a.SigningAlgorithm)),
		AccessTokenLifetime:     secondsOut(a.AccessTokenLifetime),
		IdTokenLifetime:         secondsOut(a.IDTokenLifetime),
		RefreshTokenLifetime:    secondsOut(a.RefreshTokenLifetime),
		Consent:                 ptr(apigen.Consent(a.Consent)),
		RequirePkce:             a.RequirePKCE,
		AccessPolicyId:          a.AccessPolicyID,
		VisibleGroups:           idList(a.VisibleGroups),
		LaunchUrl:               &a.LaunchURL,
		InitiateLoginUri:        &a.InitiateLoginURI,
		Category:                &a.Category,
		ShowInLauncher:          &a.ShowInLauncher,
		Disabled:                &a.Disabled,
	}
}

func applicationSpec(f apigen.ApplicationFields) (directory.ApplicationSpec, error) {
	for field, v := range map[string]*int{
		"access_token_lifetime": f.AccessTokenLifetime, "id_token_lifetime": f.IdTokenLifetime,
		"refresh_token_lifetime": f.RefreshTokenLifetime,
	} {
		if v != nil && *v <= 0 {
			return directory.ApplicationSpec{}, problemInvalid(field, "a positive number of seconds; leave it out for the default")
		}
	}
	return directory.ApplicationSpec{
		Name:                    f.Name,
		DisplayName:             deref(f.DisplayName),
		Description:             deref(f.Description),
		Labels:                  deref(f.Labels),
		Type:                    string(f.Type),
		RedirectURIs:            deref(f.RedirectUris),
		PostLogoutRedirectURIs:  deref(f.PostLogoutRedirectUris),
		GrantTypes:              strs(f.GrantTypes),
		Scopes:                  strs(f.Scopes),
		TokenEndpointAuthMethod: string(deref(f.TokenEndpointAuthMethod)),
		SigningAlgorithm:        string(deref(f.SigningAlgorithm)),
		AccessTokenLifetime:     secondsIn(f.AccessTokenLifetime),
		IDTokenLifetime:         secondsIn(f.IdTokenLifetime),
		RefreshTokenLifetime:    secondsIn(f.RefreshTokenLifetime),
		Consent:                 string(deref(f.Consent)),
		RequirePKCE:             f.RequirePkce,
		AccessPolicyID:          f.AccessPolicyId,
		VisibleGroups:           ids(f.VisibleGroups),
		LaunchURL:               deref(f.LaunchUrl),
		InitiateLoginURI:        deref(f.InitiateLoginUri),
		Category:                deref(f.Category),
		ShowInLauncher:          f.ShowInLauncher == nil || *f.ShowInLauncher,
		Disabled:                deref(f.Disabled),
	}, nil
}

func (s *Server) applicationResource() *resource[apigen.ApplicationFields, directory.ApplicationSpec, directory.Application] {
	return &resource[apigen.ApplicationFields, directory.ApplicationSpec, directory.Application]{
		path:       "/applications/",
		writers:    appWriters,
		get:        s.dir.GetApplication,
		byName:     s.dir.GetApplicationByName,
		list:       s.dir.ListApplications,
		create:     s.dir.CreateApplication,
		update:     s.dir.UpdateApplication,
		delete:     s.dir.DeleteApplication,
		setIcon:    s.dir.SetApplicationIcon,
		removeIcon: s.dir.RemoveApplicationIcon,
		id:         func(a directory.Application) uuid.UUID { return a.ID },
		version:    func(a directory.Application) int64 { return a.Version },
		spec:       func(a directory.Application) directory.ApplicationSpec { return a.ApplicationSpec },
		toFields:   applicationFields,
		fromFields: applicationSpec,
		render: func(a directory.Application) any {
			if a.ID == directory.ConsoleID && s.publicURL != nil {
				// Derived from the public URL, not stored.
				a.RedirectURIs = []string{directory.ConsoleRedirectURI(s.publicURL.String())}
				a.PostLogoutRedirectURIs = []string{directory.ConsolePostLogoutURI(s.publicURL.String())}
			}
			return compose[apigen.Application](applicationFields(a.ApplicationSpec),
				apigen.Metadata{Id: a.ID, Etag: etag(a.Version), CreateTime: a.CreateTime, UpdateTime: a.UpdateTime},
				launcherIcon(a.Icon), map[string]string{"client_id": a.ClientID()})
		},
	}
}

// ListApplications is GET /applications.
func (s *Server) ListApplications(w http.ResponseWriter, r *http.Request, p apigen.ListApplicationsParams) {
	s.applications.doList(s, w, r, p.PageSize, p.PageToken, p.Name, nil, nil)
}

// CreateApplication is POST /applications.
func (s *Server) CreateApplication(w http.ResponseWriter, r *http.Request) {
	s.applications.doCreate(s, w, r)
}

// GetApplication is GET /applications/{id}.
func (s *Server) GetApplication(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID) {
	s.applications.doGet(s, w, r, id)
}

// ReplaceApplication is PUT /applications/{id}.
func (s *Server) ReplaceApplication(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID, p apigen.ReplaceApplicationParams) {
	s.applications.doReplace(s, w, r, id, p.IfMatch)
}

// PatchApplication is PATCH /applications/{id}.
func (s *Server) PatchApplication(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID, p apigen.PatchApplicationParams) {
	s.applications.doPatch(s, w, r, id, p.IfMatch)
}

// DeleteApplication is DELETE /applications/{id}.
func (s *Server) DeleteApplication(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID, p apigen.DeleteApplicationParams) {
	s.applications.doDelete(s, w, r, id, p.IfMatch)
}

// SetApplicationIcon is PUT /applications/{id}/icon.
func (s *Server) SetApplicationIcon(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID, p apigen.SetApplicationIconParams) {
	s.applications.doSetIcon(s, w, r, id, p.IfMatch)
}

// DeleteApplicationIcon is DELETE /applications/{id}/icon.
func (s *Server) DeleteApplicationIcon(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID, p apigen.DeleteApplicationIconParams) {
	s.applications.doRemoveIcon(s, w, r, id, p.IfMatch)
}

func appOwner(id uuid.UUID) directory.ClientOwner { return directory.ClientOwner{Application: &id} }

// ListApplicationKeys is GET /applications/{id}/keys.
func (s *Server) ListApplicationKeys(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID) {
	s.listKeys(w, r, appOwner(id), func() error { _, err := s.dir.GetApplication(r.Context(), id); return err })
}

// CreateApplicationKey is POST /applications/{id}/keys.
func (s *Server) CreateApplicationKey(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID) {
	s.createKey(w, r, appWriters, appOwner(id))
}

// RotateApplicationSecret is POST /applications/{id}/keys:rotateSecret.
func (s *Server) RotateApplicationSecret(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID) {
	s.rotateSecret(w, r, appWriters, appOwner(id))
}

// DeleteApplicationKey is DELETE /applications/{id}/keys/{key_id}.
func (s *Server) DeleteApplicationKey(w http.ResponseWriter, r *http.Request, id apigen.ApplicationID, key apigen.KeyID) {
	s.deleteKey(w, r, appWriters, appOwner(id), key)
}
