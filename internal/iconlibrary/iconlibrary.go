// Package iconlibrary finds launcher icons in the selfh.st library
// (DESIGN.md section 11). It is the one place Katra connects to the internet
// on its own account, so it is narrow: one host fixed here, never an address
// anyone supplies; TLS with a post-quantum key exchange; no redirects;
// bounded in size and time; and only when someone who may change
// applications asks. What it fetches it keeps in the database: the index
// for a week, an icon until package jobs clears it after three months. An
// icon someone chose is its owner's own, and asks nothing of the library again.
package iconlibrary

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/pqtls"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// source is the library: github.com/selfhst/icons (CC BY 4.0), as jsDelivr
// serves it.
const source = "https://cdn.jsdelivr.net/gh/selfhst/icons/"

const (
	indexFile = "index.json"
	// maxIndex is several times today's index.
	maxIndex     = 8 << 20
	fetchTimeout = 10 * time.Second
	// flightTimeout is how long one piece of work may take in all: the
	// database, waiting for a turn and the fetches.
	flightTimeout = 15 * time.Second
	// maxIcons is several times what the library has.
	maxIcons = 20000
	// indexAge is when the index is fetched again, for new icons.
	indexAge = 7 * 24 * time.Hour
	// retryAfter spaces the attempts while the library can't be reached;
	// badFor is how long an icon it can't provide isn't asked for again.
	retryAfter = time.Minute
	badFor     = time.Hour
	// fetches is how many icons are fetched at once.
	fetches = 8
	// maxResults is how many icons a search finds at most.
	maxResults = 24
)

var (
	// ErrUnavailable is a library that could not be reached, or that answered
	// with something else than its files.
	ErrUnavailable = errors.New("the icon library could not be reached")
	// errDown is a library that doesn't answer, whatever is asked of it.
	errDown = errors.New("the library doesn't answer")
	// ErrUnknown is an icon the library does not have.
	ErrUnknown = errors.New("no such icon in the library")
)

// Icon is one of the library's icons.
type Icon struct {
	// Reference is its name in the library's addresses.
	Reference string
	Name      string
	// What a search looks through, in lower case.
	name, tags string
}

// Deps is what a Library needs. Source and Roots are for tests.
type Deps struct {
	Store  *store.Store
	Log    *slog.Logger
	Source string         // "": the selfh.st library
	Roots  *x509.CertPool // nil: the system's
	Now    func() time.Time
}

// Library is the selfh.st icon library, as far as Katra has fetched it.
type Library struct {
	st     *store.Store
	log    *slog.Logger
	source string
	client *http.Client
	now    func() time.Time
	slots  chan struct{}

	mu    sync.Mutex
	index []Icon
	// next is when to look at the index again; until then index stands, or
	// its absence does.
	next time.Time
	// down is until when the library is taken not to answer; bad, by
	// reference, until when an icon is taken to be unusable.
	down time.Time
	bad  map[string]time.Time
	// flights are the work under way, by file, for all who want it.
	flights map[string]*flight
}

// flight is one piece of work: its result stands once done is closed.
type flight struct {
	done chan struct{}
	err  error
}

// New returns the library. It connects to nothing until asked.
func New(d Deps) *Library {
	l := &Library{st: d.Store, log: d.Log, source: cmp.Or(d.Source, source), now: d.Now, slots: make(chan struct{}, fetches),
		bad: map[string]time.Time{}, flights: map[string]*flight{}}
	if l.now == nil {
		l.now = time.Now
	}
	cfg := &tls.Config{
		RootCAs:          d.Roots,
		VerifyConnection: func(s tls.ConnectionState) error { return pqtls.Check(s, true) },
	}
	pqtls.Apply(cfg, true)
	l.client = &http.Client{
		Transport:     &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, MaxIdleConns: fetches, IdleConnTimeout: time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return l
}

// Search finds the icons q names, best first: a name that starts with q, one
// with a word that does, one that contains it, then tags. more says there are
// others. Nothing for "".
func (l *Library) Search(ctx context.Context, q string) (found []Icon, more bool, err error) {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil, false, nil
	}
	index, err := l.icons(ctx)
	if err != nil {
		return nil, false, err
	}
	var ranks [4][]Icon
	for _, i := range index {
		switch {
		case strings.HasPrefix(i.name, q) || strings.HasPrefix(i.Reference, q):
			ranks[0] = append(ranks[0], i)
		case strings.Contains(i.name, " "+q):
			ranks[1] = append(ranks[1], i)
		case strings.Contains(i.name, q) || strings.Contains(i.Reference, q):
			ranks[2] = append(ranks[2], i)
		case strings.Contains(i.tags, q):
			ranks[3] = append(ranks[3], i)
		}
	}
	found = slices.Concat(ranks[:]...)
	return found[:min(len(found), maxResults)], len(found) > maxResults, nil
}

// Image is an icon, as directory.CheckIcon accepts it: ErrUnknown when the
// index has no such reference, so nothing else is ever asked for.
func (l *Library) Image(ctx context.Context, reference string) (contentType string, data []byte, err error) {
	index, err := l.icons(ctx)
	if err != nil {
		return "", nil, err
	}
	if !slices.ContainsFunc(index, func(i Icon) bool { return i.Reference == reference }) {
		return "", nil, ErrUnknown
	}
	// Looked up again in flight: another may have kept it meanwhile.
	kept, err := l.st.Queries().LibraryFile(ctx, reference)
	if errors.Is(err, pgx.ErrNoRows) {
		if err = l.fly(ctx, reference, func(ctx context.Context) error { return l.getImage(ctx, reference) }); err != nil {
			return "", nil, err
		}
		kept, err = l.st.Queries().LibraryFile(ctx, reference)
	}
	return kept.ContentType, kept.Content, err
}

// fly waits for the work on file that is under way, or starts it. It is
// bounded and nobody's own: whoever asked may leave, and it still serves the
// next.
func (l *Library) fly(ctx context.Context, file string, work func(ctx context.Context) error) error {
	f := l.start(ctx, file, work)
	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Library) start(ctx context.Context, file string, work func(ctx context.Context) error) *flight {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f, ok := l.flights[file]; ok {
		return f
	}
	f := &flight{done: make(chan struct{})}
	l.flights[file] = f
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightTimeout)
		defer cancel()
		f.err = work(ctx)
		l.mu.Lock()
		delete(l.flights, file)
		l.mu.Unlock()
		close(f.done)
	}()
	return f
}

// getImage fetches and keeps an icon, unless it is kept already.
func (l *Library) getImage(ctx context.Context, reference string) error {
	if _, err := l.st.Queries().LibraryFile(ctx, reference); !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	select {
	case l.slots <- struct{}{}:
		defer func() { <-l.slots }()
	case <-ctx.Done():
		return ErrUnavailable
	}
	l.mu.Lock()
	until := l.bad[reference]
	if l.down.After(until) {
		until = l.down
	}
	l.mu.Unlock()
	if l.now().Before(until) {
		return ErrUnavailable
	}
	// WebP is a fraction of the size; the PNG if that one can't be used.
	var err error
	for _, contentType := range []string{directory.IconWebP, directory.IconPNG} {
		var data []byte
		ext := directory.IconExtension(contentType)
		data, err = l.fetch(ctx, ext+"/"+reference+"."+ext, directory.MaxIconBytes)
		if errors.Is(err, errDown) {
			break
		}
		if err == nil {
			data, _, _, err = directory.CheckIcon(contentType, data)
		}
		if err == nil {
			return l.keep(ctx, reference, contentType, data)
		}
	}
	l.log.WarnContext(ctx, "fetching a library icon", "icon", reference, "error", err)
	if !errors.Is(err, errDown) {
		l.mu.Lock()
		l.bad[reference] = l.now().Add(badFor)
		l.mu.Unlock()
	}
	return ErrUnavailable
}

func (l *Library) keep(ctx context.Context, name, contentType string, data []byte) error {
	return l.st.Queries().PutLibraryFile(ctx, db.PutLibraryFileParams{Name: name, ContentType: contentType, Content: data, FetchedTime: l.now()})
}

// icons is the library's index. One in memory answers at once, and is
// renewed behind the answer when it is due.
func (l *Library) icons(ctx context.Context) ([]Icon, error) {
	index, due := l.known()
	if index != nil {
		if due {
			l.start(ctx, indexFile, l.getIndex)
		}
		return index, nil
	}
	if !due {
		return nil, ErrUnavailable
	}
	if err := l.fly(ctx, indexFile, l.getIndex); err != nil {
		return nil, err
	}
	if index, _ = l.known(); index == nil {
		return nil, ErrUnavailable
	}
	return index, nil
}

func (l *Library) known() (index []Icon, due bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.index, !l.now().Before(l.next)
}

func (l *Library) setIndex(index []Icon, next time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if index != nil {
		l.index = index
	}
	l.next = next
}

// getIndex reads the index from the database, or from the library when there
// is none or it is old. One that can't be renewed stands.
func (l *Library) getIndex(ctx context.Context) error {
	now := l.now()
	kept, err := l.st.Queries().LibraryFile(ctx, indexFile)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil {
		if index, perr := parseIndex(kept.Content); perr == nil {
			renew := kept.FetchedTime.Add(indexAge)
			l.setIndex(index, renew)
			if now.Before(renew) {
				return nil
			}
		}
	}
	data, err := l.fetch(ctx, indexFile, maxIndex)
	var index []Icon
	if err == nil {
		index, err = parseIndex(data)
	}
	if err != nil {
		l.setIndex(nil, now.Add(retryAfter))
		l.log.WarnContext(ctx, "fetching the icon library's index", "error", err)
		return nil
	}
	l.setIndex(index, now.Add(indexAge))
	return l.keep(ctx, indexFile, "application/json", data)
}

// fetch gets one of the library's files, of at most limit bytes. After
// errDown nothing is asked of the library for a while.
func (l *Library) fetch(ctx context.Context, file string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.source+file, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "katra")
	res, err := l.client.Do(req)
	if err != nil {
		return nil, l.isDown(err)
	}
	defer res.Body.Close() //nolint:errcheck // read only
	if res.StatusCode >= http.StatusInternalServerError || res.StatusCode == http.StatusTooManyRequests {
		return nil, l.isDown(fmt.Errorf("%s: %s", file, res.Status))
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", file, res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, l.isDown(err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is over %d bytes", file, limit)
	}
	return data, nil
}

func (l *Library) isDown(err error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = l.now().Add(retryAfter)
	return fmt.Errorf("%w: %w", errDown, err)
}

// reference is what a reference may be: it goes into an address.
var reference = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// parseIndex reads the icons of an index, leaving out any it can't use. It
// reads one at a time, so an index made to be large costs little.
func parseIndex(data []byte) ([]Icon, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, errors.New("the icon library's index is not a list")
	}
	var icons []Icon
	for n := 0; d.More(); n++ {
		var i struct{ Name, Reference, Tags string }
		if err := d.Decode(&i); err != nil {
			return nil, fmt.Errorf("the icon library's index: %w", err)
		}
		if n == maxIcons {
			return nil, fmt.Errorf("the icon library's index has over %d icons", maxIcons)
		}
		if reference.MatchString(i.Reference) && i.Name != "" && utf8.RuneCountInString(i.Name) <= 100 && len(i.Tags) <= 1000 {
			icons = append(icons, Icon{Reference: i.Reference, Name: i.Name, name: strings.ToLower(i.Name), tags: strings.ToLower(i.Tags)})
		}
	}
	if _, err := d.Token(); err != nil {
		return nil, fmt.Errorf("the icon library's index: %w", err)
	}
	if len(icons) == 0 {
		return nil, errors.New("the icon library's index has no icons")
	}
	return icons, nil
}
