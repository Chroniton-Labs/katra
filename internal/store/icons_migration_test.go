package store_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/migrations"
)

// Migration 19 makes icons part of the applications and links that show
// them: each owner keeps the image it referenced, an image is stored once,
// and images nothing referenced are gone.
func TestIntegrationOwnedIconsMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(ctx, config.Database{URL: storetest.URL(t), RequirePostQuantum: true}, storetest.Quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := goose.NewProvider(goose.DialectPostgres, stdlib.OpenDBFromPool(s.Pool()), migrations.FS,
		goose.WithTableName("katra_schema_migrations"), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if _, err := p.UpTo(ctx, 18); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := s.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := s.Pool().QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}
	id := func() uuid.UUID { return uuid.Must(uuid.NewV7()) }
	// An icon as migration 15 stored it: metadata, and its bytes apart.
	icon := func(contentType string, data []byte) uuid.UUID {
		t.Helper()
		i, sum := id(), sha256.Sum256(data)
		exec(`INSERT INTO icons (id, content_type, sha256, width, height, size) VALUES ($1, $2, $3, 32, 32, $4)`,
			i, contentType, sum[:], len(data))
		exec(`INSERT INTO icon_data (icon_id, data) VALUES ($1, $2)`, i, data)
		return i
	}
	app := func(name string, iconID *uuid.UUID) uuid.UUID {
		t.Helper()
		a := id()
		exec(`INSERT INTO applications (id, name, display_name, type, grant_types, scopes, token_endpoint_auth_method,
			signing_algorithm, access_token_lifetime, id_token_lifetime, refresh_token_lifetime, consent, icon_id)
			VALUES ($1, $2, $3, 'spa', '{authorization_code}', '{openid}', 'none', 'RS256', 600, 600, 3600, 'implicit', $4)`,
			a, name, name, iconID)
		return a
	}
	link := func(name string, iconID *uuid.UUID) uuid.UUID {
		t.Helper()
		l := id()
		exec(`INSERT INTO links (id, name, display_name, url, everyone, icon_id) VALUES ($1, $2, $3, 'https://x.example/', true, $4)`,
			l, name, name, iconID)
		return l
	}

	wiki, router := []byte("the wiki's image"), []byte("the router's image")
	shared := icon("image/png", wiki)
	again := icon("image/png", wiki) // the same image, uploaded twice
	webp := icon("image/webp", router)
	icon("image/png", []byte("nothing shows this"))
	icon("image/png", []byte("nothing shows this"))

	wikiApp, otherApp, plainApp := app("wiki", &shared), app("wiki-two", &again), app("plain", nil)
	wikiLink, routerLink, plainLink := link("wiki-link", &shared), link("router", &webp), link("plain-link", nil)

	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	wikiSum, routerSum := sha256.Sum256(wiki), sha256.Sum256(router)
	for _, o := range []struct {
		table       string
		id          uuid.UUID
		sum         []byte
		contentType string
	}{
		{"applications", wikiApp, wikiSum[:], "image/png"},
		{"applications", otherApp, wikiSum[:], "image/png"},
		{"links", wikiLink, wikiSum[:], "image/png"},
		{"links", routerLink, routerSum[:], "image/webp"},
	} {
		var sum []byte
		var contentType string
		if err := s.Pool().QueryRow(ctx, `SELECT icon_sha256, icon_content_type FROM `+o.table+` WHERE id = $1`, o.id).
			Scan(&sum, &contentType); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sum, o.sum) || contentType != o.contentType {
			t.Errorf("%s %s shows %x (%s), want %x (%s)", o.table, o.id, sum, contentType, o.sum, o.contentType)
		}
	}
	if n := count(`SELECT count(*) FROM applications WHERE id = $1 AND icon_sha256 IS NULL AND icon_content_type IS NULL`, plainApp); n != 1 {
		t.Error("an application without an icon gained one")
	}
	if n := count(`SELECT count(*) FROM links WHERE id = $1 AND icon_sha256 IS NULL AND icon_content_type IS NULL`, plainLink); n != 1 {
		t.Error("a link without an icon gained one")
	}

	// One row per image shown, with its bytes; nothing else.
	if n := count(`SELECT count(*) FROM icons`); n != 2 {
		t.Errorf("%d images kept, want 2", n)
	}
	for sum, data := range map[[32]byte][]byte{wikiSum: wiki, routerSum: router} {
		if n := count(`SELECT count(*) FROM icons WHERE sha256 = $1 AND data = $2`, sum[:], data); n != 1 {
			t.Errorf("image %x: %d rows with its bytes", sum, n)
		}
	}

	// From now on an owner names a stored image, and a shown image stays.
	if _, err := s.Pool().Exec(ctx, `UPDATE links SET icon_sha256 = $1, icon_content_type = 'image/png' WHERE id = $2`,
		make([]byte, 32), plainLink); err == nil {
		t.Error("a link took up an image that is not stored")
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE links SET icon_sha256 = $1 WHERE id = $2`, wikiSum[:], plainLink); err == nil {
		t.Error("a link named an image without its type")
	}
	if _, err := s.Pool().Exec(ctx, `DELETE FROM icons WHERE sha256 = $1`, routerSum[:]); err == nil {
		t.Error("an image a link shows was deleted")
	}
}
