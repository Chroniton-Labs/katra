package webui_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/kek"
)

// Helpers shared by the browser harnesses (TestE2E, TestConformance). They
// run the binary they just built and read files they just wrote, so gosec's
// warnings about variable commands and paths are expected here.

// buildKatra builds ./cmd/katra into dir, statically like a release build, so
// the binary also runs in another container.
func buildKatra(ctx context.Context, t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "katra")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, "../cmd/katra") //nolint:gosec // see above
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	return bin
}

// writeKEK writes a fresh one-key ring to dir and returns its path.
func writeKEK(t *testing.T, dir, id string) string {
	t.Helper()
	ring, err := kek.Generate(id)
	if err != nil {
		t.Fatal(err)
	}
	ringFile := filepath.Join(dir, "kek")
	if err := os.WriteFile(ringFile, []byte(ring+"\n"), 0o600); err != nil { //nolint:gosec // see above
		t.Fatal(err)
	}
	return ringFile
}

// runKatra runs a katra subcommand to completion.
func runKatra(ctx context.Context, t *testing.T, bin string, env []string, args ...string) {
	t.Helper()
	c := exec.CommandContext(ctx, bin, args...) //nolint:gosec // see above
	c.Env, c.Stdout, c.Stderr = env, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		t.Fatalf("katra %v: %v", args, err)
	}
}

// startKatra runs `katra serve` until the test ends, logging to dir/katra.log,
// which is printed if the test fails.
func startKatra(ctx context.Context, t *testing.T, bin string, env []string, dir string) {
	t.Helper()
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

// waitReady polls url until it answers 200, for at most wait.
func waitReady(t *testing.T, client *http.Client, url string, wait time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil) //nolint:gosec // the Katra this test started
		if res, err := client.Do(req); err == nil {                                          //nolint:gosec // the Katra this test started
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
	}
	t.Fatalf("katra did not become ready at %s", url)
}

// serviceAccount creates a service account with role the way an operator
// would, with `katra service-account create`, and returns its client ID and
// secret.
func serviceAccount(ctx context.Context, t *testing.T, bin string, env []string, name, role string) (id, secret string) {
	t.Helper()
	var out bytes.Buffer
	sa := exec.CommandContext(ctx, bin, "service-account", "create", "--name", name, "--role", role) //nolint:gosec // see above
	sa.Env, sa.Stdout, sa.Stderr = env, &out, os.Stderr
	if err := sa.Run(); err != nil {
		t.Fatalf("katra service-account create: %v", err)
	}
	saID := regexp.MustCompile(`client_id:\s+(\S+)`).FindStringSubmatch(out.String())
	saSecret := regexp.MustCompile(`client_secret:\s+(\S+)`).FindStringSubmatch(out.String())
	if saID == nil || saSecret == nil {
		t.Fatal("no client_id and client_secret in the output of katra service-account create")
	}
	return saID[1], saSecret[1]
}

// managementAPI sets up a caller for the management API as the service
// account id (see serviceAccount): a client_credentials token for it. The
// caller sends body as JSON, expects 201 Created and decodes the response
// into into. The token is returned too, for the generated client.
func managementAPI(ctx context.Context, t *testing.T, client *http.Client, katraURL, id, secret string) (func(method, path string, body, into any), string) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"katra-api"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, katraURL+"/oauth2/token", strings.NewReader(form.Encode())) //nolint:gosec // the Katra this test started
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	var token struct {
		AccessToken string `json:"access_token"`
	}
	doJSON(t, client, req, http.StatusOK, &token)

	return func(method, path string, body, into any) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, method, katraURL+"/api/v1"+path, bytes.NewReader(data)) //nolint:gosec // the Katra this test started
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token.AccessToken)
		doJSON(t, client, req, http.StatusCreated, into)
	}, token.AccessToken
}

// doJSON sends req, expects want and decodes the body into into. Error
// bodies (problem+json, OAuth errors) carry no secrets and are shown.
func doJSON(t *testing.T, client *http.Client, req *http.Request, want int, into any) {
	t.Helper()
	res, err := client.Do(req) //nolint:gosec // the Katra this test started
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want {
		t.Fatalf("%s %s: %s: %s", req.Method, req.URL.Path, res.Status, body)
	}
	if err := json.Unmarshal(body, into); err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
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
