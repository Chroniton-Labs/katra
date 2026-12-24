package api

import (
	"cmp"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
)

// The Apps launcher's content (DESIGN.md sections 5 and 11): links, the
// icons of applications and links, and a person's launcher under /me/apps.

func linkFields(l directory.LinkSpec) apigen.LinkFields {
	audience := apigen.LinkAudience{}
	if l.Everyone {
		audience.Everyone = ptr(true)
	} else {
		audience.Groups = idList(l.Groups)
	}
	return apigen.LinkFields{
		Name: l.Name, DisplayName: &l.DisplayName, Description: &l.Description, Labels: labelsOut(l.Labels),
		Url: l.URL, Category: &l.Category, ShowInLauncher: &l.ShowInLauncher, Audience: audience,
	}
}

func linkSpec(f apigen.LinkFields) (directory.LinkSpec, error) {
	return directory.LinkSpec{
		Name: f.Name, DisplayName: deref(f.DisplayName), Description: deref(f.Description), Labels: deref(f.Labels),
		URL: f.Url, Category: deref(f.Category),
		ShowInLauncher: f.ShowInLauncher == nil || *f.ShowInLauncher,
		Everyone:       deref(f.Audience.Everyone), Groups: ids(f.Audience.Groups),
	}, nil
}

func (s *Server) linkResource() *resource[apigen.LinkFields, directory.LinkSpec, directory.Link] {
	return &resource[apigen.LinkFields, directory.LinkSpec, directory.Link]{
		path:    "/links/",
		writers: appWriters,
		// A patch's audience replaces the audience whole: switching from
		// everyone to groups needs no explicit null.
		adjustPatch: func(_ directory.LinkSpec, patch map[string]any) {
			if a, ok := patch["audience"].(map[string]any); ok {
				for _, k := range []string{"everyone", "groups"} {
					if _, set := a[k]; !set {
						a[k] = nil
					}
				}
			}
		},
		get:        s.dir.GetLink,
		byName:     s.dir.GetLinkByName,
		list:       s.dir.ListLinks,
		create:     s.dir.CreateLink,
		update:     s.dir.UpdateLink,
		delete:     s.dir.DeleteLink,
		setIcon:    s.dir.SetLinkIcon,
		removeIcon: s.dir.RemoveLinkIcon,
		id:         func(l directory.Link) uuid.UUID { return l.ID },
		version:    func(l directory.Link) int64 { return l.Version },
		spec:       func(l directory.Link) directory.LinkSpec { return l.LinkSpec },
		toFields:   linkFields,
		fromFields: linkSpec,
		render: func(l directory.Link) any {
			return compose[apigen.Link](linkFields(l.LinkSpec),
				apigen.Metadata{Id: l.ID, Etag: etag(l.Version), CreateTime: l.CreateTime, UpdateTime: l.UpdateTime},
				launcherIcon(l.Icon))
		},
	}
}

// ListLinks is GET /links.
func (s *Server) ListLinks(w http.ResponseWriter, r *http.Request, p apigen.ListLinksParams) {
	s.links.doList(s, w, r, p.PageSize, p.PageToken, p.Name, nil, nil)
}

// CreateLink is POST /links.
func (s *Server) CreateLink(w http.ResponseWriter, r *http.Request) { s.links.doCreate(s, w, r) }

// GetLink is GET /links/{id}.
func (s *Server) GetLink(w http.ResponseWriter, r *http.Request, id apigen.LinkID) {
	s.links.doGet(s, w, r, id)
}

// ReplaceLink is PUT /links/{id}.
func (s *Server) ReplaceLink(w http.ResponseWriter, r *http.Request, id apigen.LinkID, p apigen.ReplaceLinkParams) {
	s.links.doReplace(s, w, r, id, p.IfMatch)
}

// PatchLink is PATCH /links/{id}.
func (s *Server) PatchLink(w http.ResponseWriter, r *http.Request, id apigen.LinkID, p apigen.PatchLinkParams) {
	s.links.doPatch(s, w, r, id, p.IfMatch)
}

// DeleteLink is DELETE /links/{id}.
func (s *Server) DeleteLink(w http.ResponseWriter, r *http.Request, id apigen.LinkID, p apigen.DeleteLinkParams) {
	s.links.doDelete(s, w, r, id, p.IfMatch)
}

// SetLinkIcon is PUT /links/{id}/icon.
func (s *Server) SetLinkIcon(w http.ResponseWriter, r *http.Request, id apigen.LinkID, p apigen.SetLinkIconParams) {
	s.links.doSetIcon(s, w, r, id, p.IfMatch)
}

// DeleteLinkIcon is DELETE /links/{id}/icon.
func (s *Server) DeleteLinkIcon(w http.ResponseWriter, r *http.Request, id apigen.LinkID, p apigen.DeleteLinkIconParams) {
	s.links.doRemoveIcon(s, w, r, id, p.IfMatch)
}

// launcherIcon is how an application or link shows its icon: its public
// URL and hash, both null for none.
func launcherIcon(i *directory.Icon) apigen.LauncherIcon {
	if i == nil {
		return apigen.LauncherIcon{}
	}
	return apigen.LauncherIcon{IconUrl: ptr(i.Path()), IconSha256: ptr(hex.EncodeToString(i.SHA256))}
}

// serveIcon is GET /icons/{sha256}.{png|webp}, outside the API: anyone may
// fetch an icon, named by its content, so it never changes. The response is
// only ever the image: its exact type, no sniffing, and a policy that lets
// nothing in it run if it is opened as a page.
func (s *Server) serveIcon(w http.ResponseWriter, r *http.Request) {
	name, ext, _ := strings.Cut(r.PathValue("file"), ".")
	contentType := map[string]string{"png": directory.IconPNG, "webp": directory.IconWebP}[ext]
	sum, err := hex.DecodeString(name)
	// Not found is not for keeping: the image may be uploaded later.
	notFound := func() {
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
	}
	if contentType == "" || err != nil || len(sum) != 32 || name != strings.ToLower(name) {
		notFound()
		return
	}
	data, err := s.dir.IconContent(r.Context(), sum, contentType)
	if errors.Is(err, directory.ErrNotFound) {
		notFound()
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "serving an icon failed", "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	// Not HTML: an image checked on upload, sent with its exact type, no
	// sniffing and a sandboxing policy.
	_, _ = w.Write(data) //nolint:gosec // see above
}

// ListMyApps is GET /me/apps: the caller's launcher, by category (the
// uncategorized last), then display name.
func (s *Server) ListMyApps(w http.ResponseWriter, r *http.Request) {
	l, err := s.dir.LauncherFor(r.Context(), me(r).subject.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	items := make([]apigen.LauncherEntry, 0, len(l.Applications)+len(l.Links))
	for _, a := range l.Applications {
		open := a.LaunchURL
		if a.InitiateLoginURI != "" && slices.Contains(a.GrantTypes, directory.GrantAuthorizationCode) {
			open = oidc.LaunchPath + a.Name
		}
		e := apigen.LauncherEntry{
			Kind: apigen.LauncherKindApplication, Id: a.ID, DisplayName: a.DisplayName, Description: a.Description,
			Category: a.Category, IconUrl: launcherIcon(a.Icon).IconUrl, OpenUrl: open, SignsIn: true,
		}
		if t, ok := l.LastUse[a.ID]; ok {
			e.LastUseTime = &t
		}
		items = append(items, e)
	}
	for _, k := range l.Links {
		items = append(items, apigen.LauncherEntry{
			Kind: apigen.LauncherKindLink, Id: k.ID, DisplayName: k.DisplayName, Description: k.Description,
			Category: k.Category, IconUrl: launcherIcon(k.Icon).IconUrl, OpenUrl: k.URL, SignsIn: false,
		})
	}
	slices.SortStableFunc(items, func(a, b apigen.LauncherEntry) int {
		if (a.Category == "") != (b.Category == "") {
			if a.Category == "" {
				return 1
			}
			return -1
		}
		return cmp.Or(
			cmp.Compare(strings.ToLower(a.Category), strings.ToLower(b.Category)),
			cmp.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName)),
			cmp.Compare(a.DisplayName, b.DisplayName),
		)
	})
	writeJSON(w, http.StatusOK, apigen.LauncherList{Items: items, Pinned: l.Pinned})
}

// SetMyLauncher is PUT /me/launcher: what the caller pinned. authenticate
// asks no step-up for it (launcherPreference).
func (s *Server) SetMyLauncher(w http.ResponseWriter, r *http.Request) {
	var body apigen.LauncherPreferences
	if err := decode(w, r, mediaJSON, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	if body.Pinned == nil {
		s.fail(w, r, &directory.InvalidError{Field: "pinned", Reason: "required"})
		return
	}
	pinned, err := s.dir.SetPins(r.Context(), me(r).subject.ID, body.Pinned)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apigen.LauncherPreferences{Pinned: pinned})
}
