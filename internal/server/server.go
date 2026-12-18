// Package server runs Katra's HTTP listener. In M0 it serves only the health
// endpoints; protocol, login and API handlers mount here in later milestones.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/pqtls"
	"github.com/chroniton-labs/katra/internal/version"
	"github.com/chroniton-labs/katra/internal/web"
)

// ReadyCheck is one dependency /readyz reports on. Check returns details to
// show and an error whose text is safe to show unauthenticated callers.
type ReadyCheck struct {
	Name  string
	Check func(ctx context.Context) (map[string]string, error)
}

// Server is Katra's HTTP server.
type Server struct {
	cfg     config.Server
	log     *slog.Logger
	checks  []ReadyCheck
	mux     *http.ServeMux
	proxies web.Proxies
}

// New builds a server. Nothing listens until Run.
func New(cfg config.Server, log *slog.Logger, checks ...ReadyCheck) (*Server, error) {
	proxies, err := web.ParseProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, log: log, checks: checks, mux: http.NewServeMux(), proxies: proxies}
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("GET /readyz", s.readyz)
	return s, nil
}

// Handle mounts h at pattern (http.ServeMux syntax).
func (s *Server) Handle(pattern string, h http.Handler) { s.mux.Handle(pattern, h) }

// Handler returns every route behind the shared middleware: security
// headers, the client's address, and cross-origin protection.
func (s *Server) Handler() http.Handler { return web.Middleware(s.proxies, s.mux) }

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version.Version})
}

type checkResult struct {
	OK     bool              `json:"ok"`
	Error  string            `json:"error,omitempty"`
	Detail map[string]string `json:"detail,omitempty"`
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	results := make(map[string]checkResult, len(s.checks))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, c := range s.checks {
		wg.Go(func() {
			detail, err := c.Check(ctx)
			res := checkResult{OK: err == nil, Detail: detail}
			if err != nil {
				res.Error = err.Error()
			}
			mu.Lock()
			results[c.Name] = res
			mu.Unlock()
		})
	}
	wg.Wait()

	status, code := "ready", http.StatusOK
	for _, res := range results {
		if !res.OK {
			status, code = "not ready", http.StatusServiceUnavailable
		}
	}
	writeJSON(w, code, map[string]any{"status": status, "checks": results})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Run listens until ctx is cancelled, then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}

	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	if s.cfg.TLS.Enabled() {
		certs, err := newCertReloader(s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
		if err != nil {
			_ = ln.Close()
			return err
		}
		tcfg := &tls.Config{GetCertificate: certs.get}
		pqtls.Apply(tcfg, s.cfg.TLS.RequirePostQuantum)
		ln = tls.NewListener(ln, tcfg)
		s.log.Info("listening", "address", ln.Addr().String(), "tls", true,
			"require_post_quantum", s.cfg.TLS.RequirePostQuantum)
	} else {
		s.log.Warn("listening without TLS: the reverse proxy in front must terminate TLS and negotiate a post-quantum key exchange",
			"address", ln.Addr().String())
	}

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutting down: %w", err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// certReloader serves the certificate on disk, re-reading it when the files
// change, so a renewal (cert-manager, certbot) takes effect without a restart.
type certReloader struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
	checked time.Time
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile}
	if _, err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) load() (*tls.Certificate, error) {
	st, err := os.Stat(r.certFile)
	if err != nil {
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	r.cert, r.modTime = &cert, st.ModTime()
	return r.cert, nil
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.checked) < 30*time.Second {
		return r.cert, nil
	}
	r.checked = time.Now()
	if st, err := os.Stat(r.certFile); err == nil && !st.ModTime().Equal(r.modTime) {
		if _, err := r.load(); err != nil {
			// Keep serving the old certificate rather than failing handshakes.
			return r.cert, nil //nolint:nilerr // deliberate: a half-written renewal must not take the listener down
		}
	}
	return r.cert, nil
}
