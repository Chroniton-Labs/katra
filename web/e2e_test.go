package webui_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

// The harness runs the binary it just built and reads files it just wrote, so
// gosec's warnings about variable commands and paths are expected here.

// TestE2E runs the Playwright tests in web/e2e against the real katra binary
// with the built login app, on a fresh database. It runs when KATRATEST_E2E is set
// (and KATRATEST_DATABASE_URL, for the database): `task e2e`.
//
// The tests get KATRATEST_E2E_URL (the server) and KATRATEST_E2E_BIN (the binary,
// with the server's configuration in the environment, to make invitation
// links with `katra bootstrap`).
func TestE2E(t *testing.T) {
	if os.Getenv("KATRATEST_E2E") == "" {
		t.Skip("KATRATEST_E2E is not set; skipping the browser tests")
	}
	if _, err := os.Stat("dist/index.html"); err != nil {
		t.Fatal("the login app is not built: run `task web` first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	dir := t.TempDir()
	bin := filepath.Join(dir, "katra")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, "../cmd/katra") //nolint:gosec // see above
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}

	ring, err := kek.Generate("e2e")
	if err != nil {
		t.Fatal(err)
	}
	ringFile := filepath.Join(dir, "kek")
	if err := os.WriteFile(ringFile, []byte(ring+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	url := fmt.Sprintf("http://localhost:%d", port)
	env := append(os.Environ(),
		"KATRA_DATABASE_URL="+storetest.URL(t),
		"KATRA_DATABASE_REQUIRE_POST_QUANTUM=true",
		"KATRA_CRYPTO_KEK_FILE="+ringFile,
		"KATRA_SERVER_LISTEN="+fmt.Sprintf("127.0.0.1:%d", port),
		"KATRA_SERVER_PUBLIC_URL="+url,
	)

	run := func(args ...string) {
		c := exec.CommandContext(ctx, bin, args...) //nolint:gosec // see above
		c.Env, c.Stdout, c.Stderr = env, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			t.Fatalf("katra %v: %v", args, err)
		}
	}
	run("migrate")

	logFile, err := os.Create(filepath.Join(dir, "katra.log")) //nolint:gosec // see above
	if err != nil {
		t.Fatal(err)
	}
	srv := exec.CommandContext(ctx, bin, "serve") //nolint:gosec // see above
	srv.Env, srv.Stdout, srv.Stderr = env, logFile, logFile
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Process.Signal(os.Interrupt)
		_ = srv.Wait()
		if t.Failed() {
			dumpLog(t, logFile.Name())
		}
	})
	waitReady(t, url+"/readyz")

	pw := exec.CommandContext(ctx, "pnpm", "exec", "playwright", "test")
	pw.Env = append(env, "KATRATEST_E2E_URL="+url, "KATRATEST_E2E_BIN="+bin)
	pw.Stdout, pw.Stderr = os.Stdout, os.Stderr
	if err := pw.Run(); err != nil {
		t.Fatalf("playwright: %v", err)
	}
}

func freePort(t *testing.T) int {
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func waitReady(t *testing.T, url string) {
	for range 100 {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		if res, err := http.DefaultClient.Do(req); err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("katra did not become ready")
}

func dumpLog(t *testing.T, name string) {
	f, err := os.Open(name) //nolint:gosec // see above
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		t.Log(s.Text())
	}
}
