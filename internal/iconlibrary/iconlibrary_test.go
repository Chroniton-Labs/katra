package iconlibrary_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/directory/icontest"
	"github.com/chroniton-labs/katra/internal/iconlibrary"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

// library is a stand-in for the selfh.st library that counts what is asked.
type library struct {
	srv *httptest.Server
	mu  sync.Mutex
	hit map[string]int
	// files are what it serves; anything else is not found.
	files map[string][]byte
}

const index = `[
	{"Name": "Immich", "Reference": "immich", "Tags": "Photos"},
	{"Name": "Immich Power Tools", "Reference": "immich-power-tools"},
	{"Name": "My Immortal", "Reference": "my-immortal"},
	{"Name": "Broken WebP", "Reference": "broken"},
	{"Name": "Moved", "Reference": "moved"},
	{"Name": "Huge", "Reference": "huge"},
	{"Name": "Escape", "Reference": "../../etc/passwd"}
]`

func serve(t *testing.T, cfg *tls.Config) *library {
	t.Helper()
	l := &library{hit: map[string]int{}, files: map[string][]byte{
		"/index.json":       []byte(index),
		"/webp/immich.webp": icontest.WebPLossless(64, 64),
		"/webp/broken.webp": []byte("not found upstream"),
		"/png/broken.png":   icontest.PNG(64, 64),
		"/webp/huge.webp":   make([]byte, directory.MaxIconBytes+1),
		"/elsewhere.webp":   icontest.WebPLossless(64, 64),
	}}
	l.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.hit[r.URL.Path]++
		if r.URL.Path == "/webp/moved.webp" {
			http.Redirect(w, r, "/elsewhere.webp", http.StatusFound)
			return
		}
		data, ok := l.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	l.srv.TLS = cfg
	l.srv.StartTLS()
	t.Cleanup(l.srv.Close)
	return l
}

func (l *library) hits(path string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hit[path]
}

func (l *library) open(st *store.Store, now func() time.Time) *iconlibrary.Library {
	roots := x509.NewCertPool()
	roots.AddCert(l.srv.Certificate())
	return iconlibrary.New(iconlibrary.Deps{Store: st, Log: storetest.Quiet, Source: l.srv.URL + "/", Roots: roots, Now: now})
}

func TestIntegrationLibrary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.Open(t)
	src := serve(t, nil)
	now := time.Now()
	clock := func() time.Time { return now }
	lib := src.open(st, clock)

	if found, _, err := lib.Search(ctx, " "); err != nil || len(found) != 0 || src.hits("/index.json") != 0 {
		t.Errorf("nothing typed: %v, %v, %d fetches", found, err, src.hits("/index.json"))
	}
	found, _, err := lib.Search(ctx, "IMM")
	if err != nil || len(found) != 3 || found[0].Reference != "immich" || found[2].Reference != "my-immortal" {
		t.Fatalf("imm: %v, %v", found, err)
	}
	if found, _, _ := lib.Search(ctx, "photos"); len(found) != 1 || found[0].Name != "Immich" {
		t.Errorf("by tag: %v", found)
	}
	// Fetched once, also for the next replica or restart.
	for _, l := range []*iconlibrary.Library{lib, lib, src.open(st, clock)} {
		ct, data, err := l.Image(ctx, "immich")
		if err != nil || ct != directory.IconWebP || !bytes.Equal(data, icontest.WebPLossless(64, 64)) {
			t.Fatalf("immich: %s, %d bytes, %v", ct, len(data), err)
		}
	}
	if a, b := src.hits("/index.json"), src.hits("/webp/immich.webp"); a != 1 || b != 1 {
		t.Errorf("fetched the index %d times and the icon %d times, want once each", a, b)
	}
	if ct, _, err := lib.Image(ctx, "broken"); err != nil || ct != directory.IconPNG {
		t.Errorf("a broken WebP: %s, %v; want the PNG", ct, err)
	}
	for _, ref := range []string{"../../etc/passwd", "nothing", "", "index.json"} {
		if _, _, err := lib.Image(ctx, ref); !errors.Is(err, iconlibrary.ErrUnknown) {
			t.Errorf("%q: %v, want unknown", ref, err)
		}
	}
	for _, ref := range []string{"moved", "huge"} {
		if _, _, err := lib.Image(ctx, ref); !errors.Is(err, iconlibrary.ErrUnavailable) {
			t.Errorf("%s: %v, want unavailable", ref, err)
		}
	}
	if src.hits("/elsewhere.webp") != 0 {
		t.Error("followed a redirect")
	}

	// A week on the index is renewed, and stands while it can't be.
	src.mu.Lock()
	src.files["/index.json"] = []byte("<html>")
	src.mu.Unlock()
	now = now.Add(8 * 24 * time.Hour)
	for range 100 {
		if found, _, err := lib.Search(ctx, "immich"); err != nil || len(found) != 2 {
			t.Fatalf("a stale index: %v, %v", found, err)
		}
		time.Sleep(5 * time.Millisecond) // it is renewed behind the answers
	}
	if n := src.hits("/index.json"); n != 2 {
		t.Errorf("%d index fetches, want one more and then a pause", n)
	}
	// An icon that can't be used isn't asked for at every look.
	before := src.hits("/webp/huge.webp")
	_, _, _ = lib.Image(ctx, "huge")
	_, _, _ = lib.Image(ctx, "huge")
	if n := src.hits("/webp/huge.webp") - before; n != 1 {
		t.Errorf("a bad icon was fetched %d times in a row", n)
	}
}

// Without post-quantum key exchange there is no library.
func TestIntegrationLibraryPostQuantum(t *testing.T) {
	t.Parallel()
	src := serve(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	lib := src.open(storetest.Open(t), nil)
	if _, _, err := lib.Search(context.Background(), "immich"); !errors.Is(err, iconlibrary.ErrUnavailable) {
		t.Errorf("a classical key exchange: %v, want unavailable", err)
	}
	if src.hits("/index.json") != 0 {
		t.Error("asked over a classical key exchange")
	}
}

// Many who want the same icon at once wait for one fetch, also when the first
// of them leaves; and a library that stops answering is left alone.
func TestIntegrationLibraryTogether(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	src := serve(t, nil)
	lib := src.open(storetest.Open(t), nil)
	if _, _, err := lib.Search(ctx, "immich"); err != nil {
		t.Fatal(err)
	}
	gone, leave := context.WithCancel(ctx)
	src.mu.Lock() // the library is slow
	var wg sync.WaitGroup
	wg.Go(func() {
		if _, _, err := lib.Image(gone, "immich"); !errors.Is(err, context.Canceled) {
			t.Errorf("who left: %v", err)
		}
	})
	for range 5 {
		wg.Go(func() {
			if _, _, err := lib.Image(ctx, "immich"); err != nil {
				t.Errorf("who stayed: %v", err)
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	leave()
	src.mu.Unlock()
	wg.Wait()
	if n := src.hits("/webp/immich.webp"); n != 1 {
		t.Errorf("%d fetches, want one", n)
	}

	src.srv.Close()
	for _, ref := range []string{"broken", "moved"} {
		start := time.Now()
		if _, _, err := lib.Image(ctx, ref); !errors.Is(err, iconlibrary.ErrUnavailable) || time.Since(start) > 5*time.Second {
			t.Errorf("%s from a closed library: %v after %s", ref, err, time.Since(start))
		}
	}
	if _, _, err := lib.Image(ctx, "immich"); err != nil {
		t.Errorf("a kept icon needs the library: %v", err)
	}
}

// An index made to exhaust memory is refused.
func TestIntegrationLibraryHugeIndex(t *testing.T) {
	t.Parallel()
	src := serve(t, nil)
	src.files["/index.json"] = append(append([]byte("["), bytes.Repeat([]byte("{},"), 1<<20)...), []byte(`{"Name":"a","Reference":"a"}]`)...)
	if _, _, err := src.open(storetest.Open(t), nil).Search(context.Background(), "a"); !errors.Is(err, iconlibrary.ErrUnavailable) {
		t.Errorf("a million entries: %v", err)
	}
}
