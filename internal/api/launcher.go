package api

import (
	"cmp"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
)

// The Apps launcher's content (DESIGN.md sections 5 and 11): links, icons
// and a person's launcher under /me/apps.

func linkFields(l directory.LinkSpec) apigen.LinkFields {
	audience := apigen.LinkAudience{}
	if l.Everyone {
		audience.Everyone = ptr(true)
	} else {
		audience.Groups = idList(l.Groups)
	}
	return apigen.LinkFields{
		Name: l.Name, DisplayName: &l.DisplayName, Description: &l.Description, Labels: labelsOut(l.Labels),
		Url: l.URL, IconId: l.IconID, Category: &l.Category, ShowInLauncher: &l.ShowInLauncher, Audience: audience,
	}
}

func linkSpec(f apigen.LinkFields) (directory.LinkSpec, error) {
	return directory.LinkSpec{
		Name: f.Name, DisplayName: deref(f.DisplayName), Description: deref(f.Description), Labels: deref(f.Labels),
		URL: f.Url, IconID: f.IconId, Category: deref(f.Category),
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
		id:         func(l directory.Link) uuid.UUID { return l.ID },
		version:    func(l directory.Link) int64 { return l.Version },
		spec:       func(l directory.Link) directory.LinkSpec { return l.LinkSpec },
		toFields:   linkFields,
		fromFields: linkSpec,
		render: func(l directory.Link) any {
			return compose[apigen.Link](linkFields(l.LinkSpec),
				apigen.Metadata{Id: l.ID, Etag: etag(l.Version), CreateTime: l.CreateTime, UpdateTime: l.UpdateTime})
		},
	}
}

// ListLinks is GET /links.
func (s *Server) ListLinks(w http.ResponseWriter, r *http.Request, p apigen.ListLinksParams) {
	s.links.doList(s, w, r, p.PageSize, p.PageToken, p.Name)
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

func iconFields(i directory.IconSpec) apigen.IconFields {
	f := apigen.IconFields{Labels: labelsOut(i.Labels)}
	if i.Name != "" {
		f.Name = &i.Name
	}
	return f
}

func iconSpec(f apigen.IconFields) (directory.IconSpec, error) {
	return directory.IconSpec{Name: deref(f.Name), Labels: deref(f.Labels)}, nil
}

func (s *Server) iconResource() *resource[apigen.IconFields, directory.IconSpec, directory.Icon] {
	return &resource[apigen.IconFields, directory.IconSpec, directory.Icon]{
		path:       "/icons/",
		writers:    appWriters,
		get:        s.dir.GetIcon,
		byName:     s.dir.GetIconByName,
		list:       s.dir.ListIcons,
		update:     s.dir.UpdateIcon,
		delete:     s.dir.DeleteIcon,
		id:         func(i directory.Icon) uuid.UUID { return i.ID },
		version:    func(i directory.Icon) int64 { return i.Version },
		spec:       func(i directory.Icon) directory.IconSpec { return i.IconSpec },
		toFields:   iconFields,
		fromFields: iconSpec,
		render: func(i directory.Icon) any {
			return compose[apigen.Icon](iconFields(i.IconSpec),
				apigen.Metadata{Id: i.ID, Etag: etag(i.Version), CreateTime: i.CreateTime, UpdateTime: i.UpdateTime},
				map[string]any{
					"content_type": i.ContentType, "sha256": hex.EncodeToString(i.SHA256),
					"width": i.Width, "height": i.Height, "size": i.Size, "url": i.Path(),
				})
		},
	}
}

// ListIcons is GET /icons.
func (s *Server) ListIcons(w http.ResponseWriter, r *http.Request, p apigen.ListIconsParams) {
	s.icons.doList(s, w, r, p.PageSize, p.PageToken, p.Name)
}

// CreateIcon is POST /icons: the body is the image, PNG or WebP.
func (s *Server) CreateIcon(w http.ResponseWriter, r *http.Request) {
	c, ok := s.allow(w, r, appWriters)
	if !ok {
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != directory.IconPNG && mt != directory.IconWebP {
		s.fail(w, r, &problem{http.StatusUnsupportedMediaType, "unsupported-media-type", "Unsupported media type",
			"The body must be an image/png or image/webp image.", nil})
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, directory.MaxIconBytes))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	icon, err := s.dir.CreateIcon(r.Context(), c.actor, mt, data)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", BasePath+s.icons.path+icon.ID.String())
	s.icons.send(w, http.StatusCreated, icon)
}

// GetIcon is GET /icons/{id}.
func (s *Server) GetIcon(w http.ResponseWriter, r *http.Request, id apigen.IconID) {
	s.icons.doGet(s, w, r, id)
}

// ReplaceIcon is PUT /icons/{id}.
func (s *Server) ReplaceIcon(w http.ResponseWriter, r *http.Request, id apigen.IconID, p apigen.ReplaceIconParams) {
	s.icons.doReplace(s, w, r, id, p.IfMatch)
}

// PatchIcon is PATCH /icons/{id}.
func (s *Server) PatchIcon(w http.ResponseWriter, r *http.Request, id apigen.IconID, p apigen.PatchIconParams) {
	s.icons.doPatch(s, w, r, id, p.IfMatch)
}

// DeleteIcon is DELETE /icons/{id}.
func (s *Server) DeleteIcon(w http.ResponseWriter, r *http.Request, id apigen.IconID, p apigen.DeleteIconParams) {
	s.icons.doDelete(s, w, r, id, p.IfMatch)
}

// serveIcon is GET /icons/{sha256}.{png|webp}, outside the API: anyone may
// fetch an icon, named by its content, so it never changes. The response is
// only ever the image: its exact type, no sniffing, and a policy that lets
// nothing in it run if it is opened as a page.
func (s *Server) serveIcon(w http.ResponseWriter, r *http.Request) {
	name, ext, _ := strings.Cut(r.PathValue("file"), ".")
	contentType := map[string]string{"png": directory.IconPNG, "webp": directory.IconWebP}[ext]
	sum, err := hex.DecodeString(name)
	if contentType == "" || err != nil || len(sum) != 32 || name != strings.ToLower(name) {
		http.NotFound(w, r)
		return
	}
	data, err := s.dir.IconContent(r.Context(), sum, contentType)
	if errors.Is(err, directory.ErrNotFound) {
		http.NotFound(w, r)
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
	iconURL := func(id *uuid.UUID) *string {
		if id == nil {
			return nil
		}
		if i, ok := l.Icons[*id]; ok {
			return ptr(i.Path())
		}
		return nil
	}
	items := make([]apigen.LauncherEntry, 0, len(l.Applications)+len(l.Links))
	for _, a := range l.Applications {
		open := a.LaunchURL
		if a.InitiateLoginURI != "" && slices.Contains(a.GrantTypes, directory.GrantAuthorizationCode) {
			open = oidc.LaunchPath + a.Name
		}
		items = append(items, apigen.LauncherEntry{
			Kind: apigen.LauncherKindApplication, Id: a.ID, DisplayName: a.DisplayName, Description: a.Description,
			Category: a.Category, IconUrl: iconURL(a.IconID), OpenUrl: open, SignsIn: true,
		})
	}
	for _, k := range l.Links {
		items = append(items, apigen.LauncherEntry{
			Kind: apigen.LauncherKindLink, Id: k.ID, DisplayName: k.DisplayName, Description: k.Description,
			Category: k.Category, IconUrl: iconURL(k.IconID), OpenUrl: k.URL, SignsIn: false,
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
	writeJSON(w, http.StatusOK, apigen.LauncherList{Items: items})
}
