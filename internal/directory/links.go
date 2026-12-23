package directory

import (
	"context"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// maxAudienceGroups caps a link's audience.
const maxAudienceGroups = 100

// Link is a launcher entry for something that does not sign in through
// Katra (DESIGN.md section 5). It grants nothing.
type Link struct {
	ID         uuid.UUID
	Version    int64
	CreateTime time.Time
	UpdateTime time.Time
	// Icon is the tile's icon, set apart from the spec; nil shows the
	// name's initials.
	Icon *Icon
	LinkSpec
}

// LinkSpec is what a caller sets on a link.
type LinkSpec struct {
	Name        string
	DisplayName string // default: the name
	Description string
	Labels      map[string]string
	URL         string
	Category    string
	// ShowInLauncher defaults to true at the API.
	ShowInLauncher bool
	// The audience: everyone, or the people in these groups (nesting
	// resolved). Exactly one.
	Everyone bool
	Groups   []uuid.UUID
}

func (s LinkSpec) withDefaults() LinkSpec {
	if s.DisplayName == "" {
		s.DisplayName = s.Name
	}
	return s
}

func (s LinkSpec) check() ([]byte, error) {
	if err := ValidName(s.Name); err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(s.DisplayName) > maxDisplayName || !utf8.ValidString(s.DisplayName) {
		return nil, invalid("display_name", "1-%d characters", maxDisplayName)
	}
	if err := checkDescription(s.Description); err != nil {
		return nil, err
	}
	if err := checkCategory(s.Category); err != nil {
		return nil, err
	}
	if err := checkLauncherURL("url", s.URL); err != nil {
		return nil, err
	}
	switch {
	case s.Everyone && len(s.Groups) > 0:
		return nil, invalid("audience", "everyone already includes every group")
	case !s.Everyone && len(s.Groups) == 0:
		return nil, invalid("audience", "name groups, or everyone")
	case len(s.Groups) > maxAudienceGroups:
		return nil, invalid("audience.groups", "at most %d", maxAudienceGroups)
	case hasDuplicates(s.Groups):
		return nil, invalid("audience.groups", "a group is listed twice")
	}
	return labelsJSON(s.Labels)
}

func linkFrom(l db.Link, groups []uuid.UUID) Link {
	return Link{
		ID: l.ID, Version: l.Version, CreateTime: l.CreateTime, UpdateTime: l.UpdateTime,
		Icon: iconOf(l.IconSha256, l.IconContentType),
		LinkSpec: LinkSpec{
			Name: l.Name, DisplayName: l.DisplayName, Description: l.Description, Labels: parseLabels(l.Labels),
			URL: l.Url, Category: l.Category, ShowInLauncher: l.ShowInLauncher,
			Everyone: l.Everyone, Groups: groups,
		},
	}
}

func setLinkGroups(ctx context.Context, q *db.Queries, linkID uuid.UUID, groups []uuid.UUID) ([]uuid.UUID, error) {
	if err := q.ClearLinkGroups(ctx, linkID); err != nil {
		return nil, err
	}
	for _, g := range groups {
		if err := q.AddLinkGroup(ctx, db.AddLinkGroupParams{LinkID: linkID, GroupID: g}); err != nil {
			if isInvalid(mapErr(err)) {
				return nil, invalid("audience.groups", "group %s does not exist", g)
			}
			return nil, err
		}
	}
	return q.LinkGroupIDs(ctx, linkID)
}

func linkDetails(s LinkSpec) map[string]any {
	return map[string]any{"name": s.Name, "url": s.URL, "everyone": s.Everyone, "groups": len(s.Groups)}
}

// CreateLink makes a link.
func (d *Directory) CreateLink(ctx context.Context, actor audit.Actor, spec LinkSpec) (Link, error) {
	spec = spec.withDefaults()
	labels, err := spec.check()
	if err != nil {
		return Link{}, err
	}
	var out Link
	err = d.tx(ctx, func(q *db.Queries) error {
		l, err := q.CreateLink(ctx, db.CreateLinkParams{
			ID: newID(), Name: spec.Name, DisplayName: spec.DisplayName, Description: spec.Description, Labels: labels,
			Url: spec.URL, Category: spec.Category, ShowInLauncher: spec.ShowInLauncher,
			Everyone: spec.Everyone,
		})
		if err != nil {
			return err
		}
		groups, err := setLinkGroups(ctx, q, l.ID, spec.Groups)
		if err != nil {
			return err
		}
		out = linkFrom(l, groups)
		return d.rec.Record(ctx, q, actor.Event("link.create", "link", l.ID.String(), linkDetails(spec)))
	})
	return out, err
}

func readLink(ctx context.Context, q *db.Queries, l db.Link, err error) (Link, error) {
	if err != nil {
		return Link{}, mapErr(err)
	}
	groups, err := q.LinkGroupIDs(ctx, l.ID)
	return linkFrom(l, groups), mapErr(err)
}

// GetLink reads a link.
func (d *Directory) GetLink(ctx context.Context, id uuid.UUID) (Link, error) {
	q := d.st.Queries()
	l, err := q.GetLink(ctx, id)
	return readLink(ctx, q, l, err)
}

// GetLinkByName reads a link by name.
func (d *Directory) GetLinkByName(ctx context.Context, name string) (Link, error) {
	q := d.st.Queries()
	l, err := q.GetLinkByName(ctx, name)
	return readLink(ctx, q, l, err)
}

// ListLinks lists links in creation order.
func (d *Directory) ListLinks(ctx context.Context, p Page) ([]Link, error) {
	q := d.st.Queries()
	rows, err := q.ListLinks(ctx, db.ListLinksParams{After: p.After, Lim: p.limit()})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]Link, len(rows))
	for i, r := range rows {
		if out[i], err = readLink(ctx, q, r, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// UpdateLink replaces a link if it is still at version.
func (d *Directory) UpdateLink(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, spec LinkSpec) (Link, error) {
	spec = spec.withDefaults()
	labels, err := spec.check()
	if err != nil {
		return Link{}, err
	}
	var out Link
	err = d.tx(ctx, func(q *db.Queries) error {
		l, err := q.UpdateLink(ctx, db.UpdateLinkParams{
			ID: id, Version: version, Name: spec.Name, DisplayName: spec.DisplayName, Description: spec.Description,
			Labels: labels, Url: spec.URL, Category: spec.Category,
			ShowInLauncher: spec.ShowInLauncher, Everyone: spec.Everyone,
		})
		if err != nil {
			if errors.Is(mapErr(err), ErrNotFound) {
				return changed(ctx, func(ctx context.Context) error { _, err := q.GetLink(ctx, id); return err })
			}
			return err
		}
		groups, err := setLinkGroups(ctx, q, id, spec.Groups)
		if err != nil {
			return err
		}
		out = linkFrom(l, groups)
		return d.rec.Record(ctx, q, actor.Event("link.update", "link", id.String(), linkDetails(spec)))
	})
	return out, err
}

// DeleteLink deletes a link if it is still at version, and its icon's image
// if nothing else shows it.
func (d *Directory) DeleteLink(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) error {
	return d.tx(ctx, func(q *db.Queries) error {
		row, err := q.DeleteLink(ctx, db.DeleteLinkParams{ID: id, Version: version})
		if err != nil {
			if errors.Is(mapErr(err), ErrNotFound) {
				return changed(ctx, func(ctx context.Context) error { _, err := q.GetLink(ctx, id); return err })
			}
			return err
		}
		if err := releaseIcon(ctx, q, iconOf(row.IconSha256, row.IconContentType)); err != nil {
			return err
		}
		return d.rec.Record(ctx, q, actor.Event("link.delete", "link", id.String(), nil))
	})
}

// SetLinkIcon makes an image, which CheckIcon must accept, the link's icon
// if it is still at version. Its version moves on, as for any change to it.
func (d *Directory) SetLinkIcon(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, contentType string, data []byte) (Link, error) {
	img, err := newIconImage(contentType, data)
	if err != nil {
		return Link{}, err
	}
	return d.changeLinkIcon(ctx, actor, id, version, img)
}

// RemoveLinkIcon removes the link's icon if it is still at version: its
// tile shows the name's initials.
func (d *Directory) RemoveLinkIcon(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) (Link, error) {
	return d.changeLinkIcon(ctx, actor, id, version, nil)
}

func (d *Directory) changeLinkIcon(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, img *iconImage) (Link, error) {
	var out Link
	err := d.tx(ctx, func(q *db.Queries) error {
		l, err := changeIcon(ctx, q, img,
			func() (*Icon, error) {
				r, err := q.LinkIconAt(ctx, db.LinkIconAtParams{ID: id, Version: version})
				return iconOf(r.IconSha256, r.IconContentType), err
			},
			func(sum []byte, contentType *string) (db.Link, error) {
				return q.SetLinkIcon(ctx, db.SetLinkIconParams{ID: id, Version: version, IconSha256: sum, IconContentType: contentType})
			},
			func(ctx context.Context) error { _, err := q.GetLink(ctx, id); return err })
		if err != nil {
			return err
		}
		if out, err = readLink(ctx, q, l, nil); err != nil {
			return err
		}
		return d.rec.Record(ctx, q, iconEvent(actor, "link", id.String(), img))
	})
	return out, err
}

// LauncherAdmits reports whether app's access policy admits a person's
// groups, as LauncherFor decides: a missing policy admits nobody.
func (d *Directory) LauncherAdmits(ctx context.Context, app Application, userID uuid.UUID) (bool, error) {
	if app.AccessPolicyID == nil {
		return false, nil
	}
	q := d.st.Queries()
	groups, err := q.UserGroupIDs(ctx, &userID)
	if err != nil {
		return false, mapErr(err)
	}
	if groups == nil {
		groups = []uuid.UUID{}
	}
	row, err := q.GetAccessPolicy(ctx, *app.AccessPolicyID)
	if err != nil {
		return false, mapErr(err)
	}
	policy, err := readPolicy(ctx, q, row)
	if err != nil {
		return false, mapErr(err)
	}
	return access.Admits(policy.Policy(), access.Subject{Groups: groups}), nil
}

// Launcher is what a person's Apps page shows (section 11), before it is
// put in order: the applications whose access policy admits the person's
// groups and the links whose audience includes them.
type Launcher struct {
	Applications []Application
	Links        []Link
	// Pinned are the IDs of those above the person pinned, in their order.
	Pinned []uuid.UUID
	// LastUse is when the person last used each application, if known.
	LastUse map[uuid.UUID]time.Time
}

// MaxPins is how many tiles a person can pin.
const MaxPins = 100

// ErrPinLimit is returned for more pins than MaxPins.
var ErrPinLimit = errors.New("directory: too many pins")

// visible are those of ids that are in l, in their order.
func (l Launcher) visible(ids []uuid.UUID) []uuid.UUID {
	shown := map[uuid.UUID]bool{}
	for _, a := range l.Applications {
		shown[a.ID] = true
	}
	for _, k := range l.Links {
		shown[k.ID] = true
	}
	out := []uuid.UUID{}
	for _, id := range ids {
		if shown[id] {
			out = append(out, id)
		}
	}
	return out
}

// SetPins keeps ids as what a person pinned to the top of their launcher, in
// that order, and returns them without those their launcher does not hold:
// it neither pins nor tells apart what they can't see. Pins hidden for now
// (an application disabled, a group left) are kept after the others, so they
// return with what they pin. A preference, so the last write wins and it is
// not audited.
func (d *Directory) SetPins(ctx context.Context, userID uuid.UUID, ids []uuid.UUID) ([]uuid.UUID, error) {
	if len(ids) > MaxPins {
		return nil, ErrPinLimit
	}
	asked := map[uuid.UUID]bool{}
	for _, id := range ids {
		if asked[id] {
			return nil, invalid("pinned", "each at most once")
		}
		asked[id] = true
	}
	var pinned []uuid.UUID
	err := d.st.InTx(ctx, func(q *db.Queries) error {
		stored, err := q.LockLauncherPins(ctx, userID)
		if err != nil {
			return err
		}
		l, err := launcherVisible(ctx, q, userID)
		if err != nil {
			return err
		}
		pinned = l.visible(ids)
		shown := map[uuid.UUID]bool{}
		for _, id := range l.visible(stored) {
			shown[id] = true
		}
		hidden := slices.DeleteFunc(stored, func(id uuid.UUID) bool { return shown[id] })
		existing, err := q.ExistingLauncherIDs(ctx, hidden)
		if err != nil {
			return err
		}
		keep := slices.Clone(pinned)
		for _, id := range hidden {
			if len(keep) < MaxPins && slices.Contains(existing, id) {
				keep = append(keep, id)
			}
		}
		return q.SetLauncherPins(ctx, db.SetLauncherPinsParams{UserID: userID, Pinned: keep})
	})
	return pinned, mapErr(err)
}

// LauncherFor gathers a person's launcher. An application needs to be
// enabled, shown, have a launch_url, and be admitted by its policy's
// subjects: requirements such as assurance or max_age, which a sign-in can
// meet, do not hide it. The console is never listed.
func (d *Directory) LauncherFor(ctx context.Context, userID uuid.UUID) (Launcher, error) {
	q := d.st.Queries()
	out, err := launcherVisible(ctx, q, userID)
	if err != nil {
		return out, err
	}
	used, err := q.LauncherLastUse(ctx, db.LauncherLastUseParams{UserID: userID, ConsoleID: ConsoleID})
	if err != nil {
		return out, mapErr(err)
	}
	out.LastUse = make(map[uuid.UUID]time.Time, len(used))
	for _, u := range used {
		out.LastUse[u.ApplicationID] = u.LastUseTime
	}
	pinned, err := q.LauncherPins(ctx, userID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return out, mapErr(err)
	}
	out.Pinned = out.visible(pinned)
	return out, nil
}

// launcherVisible is what a person's launcher shows, without their pins and
// last use.
func launcherVisible(ctx context.Context, q *db.Queries, userID uuid.UUID) (Launcher, error) {
	out := Launcher{}
	groups, err := q.UserGroupIDs(ctx, &userID)
	if err != nil {
		return out, mapErr(err)
	}
	if groups == nil {
		groups = []uuid.UUID{}
	}
	apps, err := q.LauncherApplications(ctx, ConsoleID)
	if err != nil {
		return out, mapErr(err)
	}
	subject := access.Subject{Groups: groups}
	policies := map[uuid.UUID]*access.Policy{}
	for _, a := range apps {
		if a.AccessPolicyID == nil {
			continue
		}
		p, ok := policies[*a.AccessPolicyID]
		if !ok {
			row, err := q.GetAccessPolicy(ctx, *a.AccessPolicyID)
			if err != nil {
				return out, mapErr(err)
			}
			policy, err := readPolicy(ctx, q, row)
			if err != nil {
				return out, mapErr(err)
			}
			p = policy.Policy()
			policies[*a.AccessPolicyID] = p
		}
		if !access.Admits(p, subject) {
			continue
		}
		out.Applications = append(out.Applications, applicationFrom(a, nil))
	}
	links, err := q.LauncherLinks(ctx, groups)
	if err != nil {
		return out, mapErr(err)
	}
	for _, l := range links {
		out.Links = append(out.Links, linkFrom(l, nil))
	}
	return out, nil
}
