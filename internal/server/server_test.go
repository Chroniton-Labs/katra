package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/chroniton-labs/katra/internal/config"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func get(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: body is not JSON: %q", path, rec.Body.String())
	}
	return rec.Code, body
}

func TestHealthz(t *testing.T) {
	t.Parallel()
	code, body := get(t, mustNew(t, config.Server{}).Handler(), "/healthz")
	if code != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("got %d %v", code, body)
	}

}

func TestReadyzAllPass(t *testing.T) {
	t.Parallel()
	s := mustNew(t, config.Server{}, ReadyCheck{
		Name: "database",
		Check: func(context.Context) (map[string]string, error) {
			return map[string]string{"key_exchange": "X25519MLKEM768"}, nil
		},
	})
	code, body := get(t, s.Handler(), "/readyz")
	if code != http.StatusOK || body["status"] != "ready" {
		t.Fatalf("got %d %v", code, body)
	}
	db := body["checks"].(map[string]any)["database"].(map[string]any)
	if db["detail"].(map[string]any)["key_exchange"] != "X25519MLKEM768" {
		t.Fatalf("detail not reported: %v", db)
	}

}

func TestReadyzOneFails(t *testing.T) {
	t.Parallel()
	s := mustNew(t, config.Server{},
		ReadyCheck{Name: "ok", Check: func(context.Context) (map[string]string, error) { return nil, nil }},
		ReadyCheck{Name: "migrations", Check: func(context.Context) (map[string]string, error) {
			return nil, errors.New("database schema is behind this binary")
		}},
	)
	code, body := get(t, s.Handler(), "/readyz")
	if code != http.StatusServiceUnavailable || body["status"] != "not ready" {
		t.Fatalf("got %d %v", code, body)
	}

}

func mustNew(t *testing.T, cfg config.Server, checks ...ReadyCheck) *Server {
	t.Helper()
	s, err := New(cfg, quiet, checks...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestHandlerHasSecurityHeaders(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	mustNew(t, config.Server{}).Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "GET", "/healthz", nil))
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers: %v", rec.Header())
	}

}
